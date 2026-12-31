"""
rexdr - Control Assurance
runner.py - Continuous control testing scheduler

Author  : Rayyan Umair
Date    : 2026-12-08
Purpose : Runs every automated and validation test when it falls due,
          for every tenant. Each result is written to the evidence vault
          first and the working database second. When a test changes
          state the runner notifies the integrations hub, and keeps the
          risk register in step: a new failure opens (or reopens) an
          automatic risk with a FAIR simulation; a recovery closes it with
          the evidence that proved the fix. Daily posture snapshots for
          trends and exception expiry also run here.
Updated : 2026-12-13 - tenants.yaml has its own setting, because the setup
          wizard moves zones and targets to /settings.
Updated : 2026-12-09 - A tenant can name its own validation service in
          tenants.yaml, like its engines.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Annual sampling is a photograph. This is the film."

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import asyncio
import logging
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

# -- Third Party -------------------------------------------------------------
import httpx
import yaml

# -- Internal ----------------------------------------------------------------
from assurance import checks, posture, risk
from assurance.catalog import Catalog, TestDef
from assurance.config import settings
from assurance.database import AssuranceDatabase
from rexdr_core.engine_api import EngineAPI
from rexdr_core.security import DEFAULT_TENANT, internal_headers, utcnow
from rexdr_core.vault_client import EvidenceKind, VaultClient

# ============================================================================

logger = logging.getLogger(__name__)


class AssuranceRunner:

    def __init__(self, db: AssuranceDatabase, catalog: Catalog, vault: VaultClient) -> None:
        self.db = db
        self.catalog = catalog
        self.vault = vault
        self._running: set[tuple[str, str]] = set()
        self._last_snapshot: dict[str, str] = {}
        self._reminded: dict[tuple[str, str], str] = {}

    # -------------------------------------------------------------------------
    # Tenancy
    # -------------------------------------------------------------------------

    def tenant_engines(self) -> dict[str, dict[str, str]]:
        """
        Engine URLs per tenant. A single-tenant install uses the defaults. An
        MSSP install runs one data-plane stack per client and lists each in
        /config/tenants.yaml; the control plane stays shared.
        """
        path = settings.tenants_config_path
        tenants: dict[str, dict[str, str]] = {DEFAULT_TENANT: {}}
        if path.exists():
            for tenant_id, cfg in ((yaml.safe_load(path.read_text()) or {}).get("tenants") or {}).items():
                tenants[str(tenant_id)] = (cfg or {}).get("engines") or {}
        return tenants

    def organisation_name(self, tenant_id: str) -> str:
        """The name on this organisation's screens and reports: the wizard's, or a hosted one's from tenants.yaml."""
        if tenant_id == DEFAULT_TENANT:
            return settings.organisation_name
        path = settings.tenants_config_path
        tenants = ((yaml.safe_load(path.read_text()) or {}).get("tenants") or {}) if path.exists() else {}
        return (tenants.get(tenant_id) or {}).get("name") or tenant_id

    def context(self, tenant_id: str, engine_urls: dict[str, str]) -> checks.CheckContext:
        excepted = {ex["scope_id"] for ex in self.db.exceptions(tenant_id, active_only=True)
                    if ex["scope_type"] in ("asset", "finding", "detection", "zone")}
        # The provider's own zones and servers must not show up in a hosted
        # organisation's results: each has its own folder of the same files.
        config_dir = (settings.targets_config_path.parent if tenant_id == DEFAULT_TENANT
                      else settings.tenants_config_path.parent / "tenants" / tenant_id)
        return checks.CheckContext(
            tenant_id=tenant_id,
            engines=EngineAPI(urls=engine_urls, headers=internal_headers("assurance", tenant_id)),
            # A tenant's own data plane may run its own validation service
            # (tenants.yaml engines.validation); vault and gateway stay shared.
            services={"vault": settings.vault_url, "gateway": settings.gateway_url,
                      "validation": engine_urls.get("validation", settings.validation_url)},
            excepted=excepted,
            config_dir=config_dir,
            validation_max_age_days=settings.validation_max_age_days,
        )

    # -------------------------------------------------------------------------
    # Running tests
    # -------------------------------------------------------------------------

    def due_tests(self, tenant_id: str) -> list[TestDef]:
        latest = self.db.latest_results(tenant_id)
        now = utcnow()
        due = []
        for test in self.catalog.tests.values():
            if test.kind == "attestation":
                continue
            last = latest.get(test.id)
            if not last or last["finished_at"] + timedelta(minutes=test.every_minutes) <= now:
                due.append(test)
        return due

    async def run_test(self, tenant_id: str, test: TestDef, engine_urls: dict[str, str] | None = None,
                       actor: str = "scheduler") -> dict[str, Any]:
        key = (tenant_id, test.id)
        if key in self._running:
            return {"test_id": test.id, "status": "already_running"}
        self._running.add(key)
        started = utcnow()
        try:
            fn = checks.REGISTRY[test.check]
            try:
                result = await fn(self.context(tenant_id, engine_urls or {}), **test.params)
            except Exception as e:
                logger.exception("Check crashed - test=%s", test.id)
                result = checks.CheckResult(checks.ERROR, f"Check failed to run: {e}")

            previous = self.db.latest_results(tenant_id).get(test.id)
            payload = {
                "test_id": test.id, "test_name": test.name, "kind": test.kind, "check": test.check,
                "params": test.params, "status": result.status, "summary": result.summary,
                "findings": result.findings, "metrics": result.metrics,
                "started_at": started.isoformat(), "finished_at": utcnow().isoformat(), "triggered_by": actor,
            }
            evidence_id = await self.vault.record(
                EvidenceKind.CONTROL_TEST if test.kind == "automated" else EvidenceKind.VALIDATION_RUN,
                subject=test.id, payload=payload, control_ids=test.controls, tenant_id=tenant_id,
                observed_at=started, actor=actor,
            )
            self.db.add_result(tenant_id, test.id, result.status, result.summary, result.findings,
                               result.metrics, evidence_id, started)
            await self._on_transition(tenant_id, test, previous, result, evidence_id)
            return {"test_id": test.id, "status": result.status, "summary": result.summary, "evidence_id": evidence_id}
        finally:
            self._running.discard(key)

    async def _on_transition(self, tenant_id: str, test: TestDef, previous: dict | None,
                             result: checks.CheckResult, evidence_id: str) -> None:
        before = (previous or {}).get("status")
        if result.status == checks.FAIL:
            await self.sync_risk(tenant_id, test, result, evidence_id)
            if before != checks.FAIL:
                await self.notify("control.failed", "high", tenant_id, {
                    "test_id": test.id, "test": test.name, "summary": result.summary,
                    "controls": test.controls, "evidence_id": evidence_id})
        elif result.status == checks.PASS and before == checks.FAIL:
            self.close_auto_risk(tenant_id, test.id, evidence_id)
            await self.notify("control.recovered", "info", tenant_id, {
                "test_id": test.id, "test": test.name, "summary": result.summary, "evidence_id": evidence_id})

    # -------------------------------------------------------------------------
    # Risk register synchronisation
    # -------------------------------------------------------------------------

    async def sync_risk(self, tenant_id: str, test: TestDef, result: checks.CheckResult, evidence_id: str) -> None:
        template = risk.template_for(test.id)
        assets = self.db.assets(tenant_id)
        affected = sorted({str(f.get("asset")) for f in result.findings if f.get("asset")})
        values = [float(assets[a]["value_usd"]) for a in affected if a in assets and assets[a].get("value_usd")]
        existing = self.db.risk_by_source(tenant_id, test.id)
        if existing:
            inputs = existing.get("fair_inputs") or {}
            if not inputs.get("customised"):
                inputs = {"tef": template["tef"], "vuln": template["vuln"],
                          "lm": risk.scale_magnitude(template["lm"], values), "customised": False}
            results = risk.simulate(existing["risk_id"], {k: inputs[k] for k in ("tef", "vuln", "lm")},
                                    settings.risk_simulations)
            likelihood, impact = risk.qualitative(results["p50"], results["prob_any_loss"])
            self.db.update_risk(tenant_id, existing["risk_id"], asset_ids=affected, fair_inputs=inputs,
                                fair_results=results, likelihood=likelihood, impact=impact,
                                description=f"{template['scenario']}. Latest result: {result.summary}")
            return
        risk_id = str(uuid.uuid4())
        inputs = {"tef": template["tef"], "vuln": template["vuln"],
                  "lm": risk.scale_magnitude(template["lm"], values), "customised": False}
        results = risk.simulate(risk_id, {k: inputs[k] for k in ("tef", "vuln", "lm")}, settings.risk_simulations)
        likelihood, impact = risk.qualitative(results["p50"], results["prob_any_loss"])
        now = utcnow()
        self.db.add_risk({
            "risk_id": risk_id, "tenant_id": tenant_id, "title": f"{test.name} - control failure",
            "description": f"{template['scenario']}. Latest result: {result.summary}", "source": "auto",
            "source_ref": test.id, "controls": test.controls, "asset_ids": affected, "owner": None,
            "status": "open", "treatment": "mitigate", "treatment_plan": None, "due_date": None,
            "likelihood": likelihood, "impact": impact, "fair_inputs": inputs, "fair_results": results,
            "created_at": now, "updated_at": now,
        })
        await self.vault.record(EvidenceKind.RISK_CHANGE, subject=risk_id, tenant_id=tenant_id,
                                control_ids=test.controls, payload={"event": "opened", "risk_id": risk_id,
                                "source_ref": test.id, "trigger_evidence": evidence_id, "ale": results})

    def close_auto_risk(self, tenant_id: str, test_id: str, evidence_id: str) -> None:
        existing = self.db.risk_by_source(tenant_id, test_id)
        if existing and existing["treatment"] != "accept":
            self.db.update_risk(tenant_id, existing["risk_id"], status="closed",
                                treatment_plan=(existing.get("treatment_plan") or "")
                                + f"\nClosed automatically: control test passed (evidence {evidence_id}).")

    # -------------------------------------------------------------------------
    # Housekeeping
    # -------------------------------------------------------------------------

    async def notify(self, event: str, severity: str, tenant_id: str, data: dict) -> None:
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                await client.post(f"{settings.integrations_url}/dispatch",
                                  json={"event": event, "severity": severity, "tenant_id": tenant_id, "data": data},
                                  headers=internal_headers("assurance", tenant_id))
        except httpx.HTTPError:
            logger.debug("Integrations hub unreachable - event=%s", event)

    def current_inputs(self, tenant_id: str, at: datetime | None = None) -> posture.PostureInputs:
        return posture.PostureInputs(
            at=at or utcnow(),
            results=self.db.latest_results(tenant_id),
            submissions=self.db.latest_submissions(tenant_id),
            exceptions=self.db.exceptions(tenant_id),
            applicability=self.db.applicability(tenant_id),
            stale_factor=settings.stale_result_factor,
        )

    async def daily_snapshot(self, tenant_id: str) -> None:
        today = datetime.now(timezone.utc).date().isoformat()
        if self._last_snapshot.get(tenant_id) == today:
            return
        inputs = self.current_inputs(tenant_id)
        for fw_id in settings.enabled_frameworks:
            if fw_id in self.catalog.frameworks:
                fp = posture.framework_posture(fw_id, self.catalog, inputs)
                self.db.save_snapshot(tenant_id, datetime.now(timezone.utc).date(), fw_id, fp["score"], fp["counts"])
        self._last_snapshot[tenant_id] = today

    async def attestation_reminders(self, tenant_id: str) -> None:
        inputs = self.current_inputs(tenant_id)
        today = datetime.now(timezone.utc).date().isoformat()
        for test in self.catalog.tests.values():
            if test.kind != "attestation":
                continue
            state = posture.test_state(test, inputs)
            sub = inputs.submissions.get(test.id) or {}
            due_soon = state["state"] == "current" and sub.get("valid_until") and \
                posture._ts(sub["valid_until"]) - inputs.at < timedelta(days=14)
            if state["state"] in ("due", "overdue") or due_soon:
                key = (tenant_id, test.id)
                if self._reminded.get(key) != today:
                    self._reminded[key] = today
                    await self.notify("attestation.due", "medium" if state["state"] == "overdue" else "info",
                                      tenant_id, {"attestation_id": test.id, "name": test.name,
                                                  "owner_role": test.owner_role, "state": state["state"]})

    async def expire_exceptions(self) -> None:
        for tenant_id in self.tenant_engines():
            for ex in self.db.exceptions(tenant_id):
                if ex["status"] == "active" and ex["expires_at"] <= utcnow():
                    self.db.update_exception(tenant_id, ex["exception_id"], status="expired")
                    await self.vault.record(EvidenceKind.EXCEPTION, subject=ex["exception_id"], tenant_id=tenant_id,
                                            payload={**ex, "status": "expired"}, control_ids=[ex["scope_id"]]
                                            if ex["scope_type"] == "control" else [])
                    await self.notify("exception.expired", "medium", tenant_id,
                                      {"exception_id": ex["exception_id"], "title": ex["title"]})

    async def loop(self) -> None:
        logger.info("Continuous control testing started - tests=%d", len(self.catalog.tests))
        while True:
            try:
                for tenant_id, urls in self.tenant_engines().items():
                    for test in self.due_tests(tenant_id):
                        await self.run_test(tenant_id, test, urls)
                    await self.daily_snapshot(tenant_id)
                    await self.attestation_reminders(tenant_id)
                await self.expire_exceptions()
                await self.vault.flush()
            except Exception:
                logger.exception("Scheduler pass failed")
            await asyncio.sleep(settings.scheduler_tick_seconds)
