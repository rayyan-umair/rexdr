"""
rexdr - Detection Validation Runner
runner.py - Run store, execution engine and rule-change regression

Author  : Rayyan Umair
Date    : 2026-12-08
Purpose : Executes a validation test: checks it is signed, allowed and
          confirmed, runs its steps, polls the owning engine until the
          expected detection appears (or the timeout passes), always runs
          cleanup, then records the outcome and detection latency in
          validation.duckdb and the evidence vault. A watcher fingerprints
          the SIEM's loaded Sigma rules and queues every replay test
          whenever the rule set changes - the automatic regression run.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Coverage is proven, not declared."

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import asyncio
import hashlib
import ipaddress
import json
import logging
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# -- Third Party -------------------------------------------------------------
import yaml

# -- Internal ----------------------------------------------------------------
from rexdr_core.database import BaseDatabase
from rexdr_core.engine_api import EngineAPI
from rexdr_core.identity import EngineID
from rexdr_core.security import internal_headers, utcnow
from rexdr_core.vault_client import EvidenceKind, VaultClient
from validation.catalog import ValidationTest, load_catalog
from validation.config import settings
from validation.steps import EXECUTORS, Lab, LabViolation

# ============================================================================

logger = logging.getLogger(__name__)
RUN_COLUMNS = ["run_id", "test_id", "detection_code", "method", "status", "requested_by", "queued_at",
               "started_at", "finished_at", "detection_latency_s", "log", "evidence_id", "reason"]


class ValidationDatabase(BaseDatabase):

    def __init__(self, data_dir: Path) -> None:
        super().__init__(engine_id=EngineID.VALIDATION, data_dir=data_dir)

    def schema_init(self) -> None:
        self.conn.execute("""CREATE TABLE IF NOT EXISTS runs (
            run_id VARCHAR PRIMARY KEY, test_id VARCHAR NOT NULL, detection_code VARCHAR NOT NULL,
            method VARCHAR NOT NULL, status VARCHAR NOT NULL, requested_by VARCHAR NOT NULL,
            queued_at TIMESTAMPTZ NOT NULL, started_at TIMESTAMPTZ, finished_at TIMESTAMPTZ,
            detection_latency_s DOUBLE, log VARCHAR, evidence_id VARCHAR, reason VARCHAR)""")

    def insert(self, row: dict) -> None:
        self.execute(f"INSERT INTO runs ({', '.join(RUN_COLUMNS)}) VALUES ({', '.join('?' for _ in RUN_COLUMNS)})",
                     [row.get(c) for c in RUN_COLUMNS])

    def update(self, run_id: str, **fields: Any) -> None:
        if "log" in fields and not isinstance(fields["log"], str):
            fields["log"] = json.dumps(fields["log"])
        self.execute(f"UPDATE runs SET {', '.join(f'{k} = ?' for k in fields)} WHERE run_id = ?",
                     [*fields.values(), run_id])

    def runs(self, limit: int = 200, test_id: str | None = None) -> list[dict]:
        clause, params = ("WHERE test_id = ?", [test_id]) if test_id else ("", [])
        rows = self.query_dicts(f"SELECT * FROM runs {clause} ORDER BY queued_at DESC LIMIT ?", [*params, limit])
        for r in rows:
            r["log"] = json.loads(r["log"]) if r.get("log") else []
        return rows

    def latest_for(self, detection_code: str) -> dict | None:
        rows = self.query_dicts("SELECT * FROM runs WHERE detection_code = ? AND status IN ('passed', 'failed') "
                                "ORDER BY finished_at DESC LIMIT 1", [detection_code])
        if rows:
            rows[0]["log"] = json.loads(rows[0]["log"]) if rows[0].get("log") else []
        return rows[0] if rows else None


def load_lab() -> Lab:
    if not settings.lab_config_path.exists():
        return Lab(hosts={}, allowed=[])
    data = (yaml.safe_load(settings.lab_config_path.read_text()) or {}).get("lab", {})
    return Lab(hosts=data.get("hosts") or {},
               allowed=[ipaddress.ip_network(c, strict=False) for c in data.get("allowed_cidrs") or []])


class ValidationRunner:

    def __init__(self, db: ValidationDatabase, vault: VaultClient) -> None:
        self.db = db
        self.vault = vault
        self.tests: dict[str, ValidationTest] = {}
        self.queue: asyncio.Queue[str] = asyncio.Queue()
        self.rules_fingerprint: str | None = None
        self.reload()

    def reload(self) -> None:
        self.tests = load_catalog(settings.tests_dir, settings.signing_public_key)

    # -------------------------------------------------------------------------
    # Queueing with safety gates
    # -------------------------------------------------------------------------

    def gate(self, test: ValidationTest, confirm_lab: bool) -> str | None:
        """Return the reason a test may not run, or None when it may."""
        if settings.require_signed_tests and not test.signed:
            return f"Test content is not trusted: {test.signature_error}"
        if test.touches_hosts:
            if not settings.emulation_enabled:
                return "Live emulation is disabled (VALIDATION_EMULATION_ENABLED=false)."
            if not confirm_lab:
                return "Live emulation needs explicit confirmation that the targets are the lab."
        return None

    def enqueue(self, test_ids: list[str], requested_by: str, confirm_lab: bool) -> list[dict]:
        queued = []
        for test_id in test_ids:
            test = self.tests.get(test_id)
            if not test:
                continue
            reason = self.gate(test, confirm_lab)
            row = {"run_id": str(uuid.uuid4()), "test_id": test.id, "detection_code": test.detection_code,
                   "method": test.method, "status": "blocked" if reason else "queued", "requested_by": requested_by,
                   "queued_at": utcnow(), "reason": reason, "log": "[]"}
            self.db.insert(row)
            if not reason:
                self.queue.put_nowait(row["run_id"])
            queued.append(row)
        return queued

    # -------------------------------------------------------------------------
    # Execution
    # -------------------------------------------------------------------------

    async def worker(self) -> None:
        while True:
            run_id = await self.queue.get()
            try:
                await self.execute(run_id)
            except Exception:
                logger.exception("Validation run crashed - run_id=%s", run_id)
                self.db.update(run_id, status="error", finished_at=utcnow(), reason="Runner error; see service log.")
            finally:
                self.queue.task_done()

    async def execute(self, run_id: str) -> dict:
        row = next(r for r in self.db.runs(5000) if r["run_id"] == run_id)
        test = self.tests[row["test_id"]]
        lab = load_lab()
        started = utcnow()
        self.db.update(run_id, status="running", started_at=started)
        log: list[dict] = []
        status, reason, latency = "failed", None, None
        try:
            for step in test.steps:
                log.append({"at": utcnow().isoformat(), "step": step["type"],
                            "result": await EXECUTORS[step["type"]](lab, step)})
            if test.method == "replay":
                replay = next((s.get("_result") for s in test.steps if s["type"] == "sigma_replay"), {}) or {}
                rule_id = test.expect.get("sigma_rule_id")
                fired = (replay.get("matches_by_rule_id") or {}).get(rule_id, 0)
                status = "passed" if fired >= int(test.expect.get("min_matches", 1)) else "failed"
                latency = 0.0
                reason = None if status == "passed" else f"Rule {rule_id} matched {fired} time(s)."
            else:
                latency = await self.wait_for_detection(test, started)
                status = "passed" if latency is not None else "failed"
                reason = None if latency is not None else \
                    f"{test.detection_code} did not fire within {test.expect.get('timeout_s', 300)}s."
        except LabViolation as e:
            status, reason = "blocked", str(e)
        except Exception as e:
            status, reason = "error", f"{type(e).__name__}: {e}"
        finally:
            for step in test.cleanup:
                try:
                    log.append({"at": utcnow().isoformat(), "step": f"cleanup:{step['type']}",
                                "result": await EXECUTORS[step["type"]](lab, step)})
                except Exception as e:
                    log.append({"at": utcnow().isoformat(), "step": f"cleanup:{step['type']}", "result": f"FAILED: {e}"})

        finished = utcnow()
        payload = {"run_id": run_id, "test_id": f"VAL-{test.detection_code}", "validation_test": test.id,
                   "detection_code": test.detection_code, "technique": test.technique, "method": test.method,
                   "status": "pass" if status == "passed" else "fail", "run_status": status, "reason": reason,
                   "detection_latency_s": latency, "log": log, "started_at": started.isoformat(),
                   "finished_at": finished.isoformat(), "requested_by": row["requested_by"]}
        evidence_id = await self.vault.record(EvidenceKind.VALIDATION_RUN, subject=test.id, payload=payload,
                                              actor=row["requested_by"], observed_at=started)
        self.db.update(run_id, status=status, finished_at=finished, detection_latency_s=latency, log=log,
                       evidence_id=evidence_id, reason=reason)
        logger.info("Validation run finished - test=%s status=%s latency=%s", test.id, status, latency)
        return payload

    async def wait_for_detection(self, test: ValidationTest, since: datetime) -> float | None:
        expect = test.expect
        engine = expect["engine"]
        code = expect.get("detection_code", test.detection_code)
        entity = expect.get("entity_contains")
        deadline = asyncio.get_event_loop().time() + int(expect.get("timeout_s", 300))
        api = EngineAPI(headers=internal_headers("validation"))
        while asyncio.get_event_loop().time() < deadline:
            data = await api.get(engine, "/detections", {"limit": 500})
            for d in (data or {}).get("detections", []):
                ts = d.get("timestamp")
                when = datetime.fromisoformat(str(ts).replace("Z", "+00:00")) if ts else None
                if when and when.tzinfo is None:
                    when = when.replace(tzinfo=timezone.utc)
                if d.get("detection_code") == code and when and when >= since \
                        and (not entity or entity.lower() in str(d.get("entity_id", "")).lower()):
                    return round((when - since).total_seconds(), 1)
            await asyncio.sleep(settings.poll_seconds)
        return None

    # -------------------------------------------------------------------------
    # Rule-change regression
    # -------------------------------------------------------------------------

    async def watch_rules(self) -> None:
        """Queue every replay test when the SIEM's compiled rule set changes."""
        api = EngineAPI(urls={"siem": settings.siem_url}, headers=internal_headers("validation"))
        while True:
            data = await api.get("siem", "/rules")
            if data:
                fingerprint = hashlib.sha256(json.dumps(sorted(
                    (r["rule_id"], r.get("path", ""), r.get("fingerprint", "")) for r in data.get("rules", [])
                )).encode()).hexdigest()
                if self.rules_fingerprint and fingerprint != self.rules_fingerprint:
                    replay_tests = [t.id for t in self.tests.values() if t.method == "replay"]
                    logger.info("Sigma rule set changed - queueing %d regression test(s)", len(replay_tests))
                    self.enqueue(replay_tests, "rule-change-regression", confirm_lab=False)
                self.rules_fingerprint = fingerprint
            await asyncio.sleep(settings.rule_watch_seconds)
