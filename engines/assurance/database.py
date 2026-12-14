"""
rexdr - Control Assurance
database.py - Assurance working state

Author  : Rayyan Umair
Date    : 2026-12-08
Purpose : Owns assurance.duckdb - the working state of the control engine:
          test results, attestation submissions, exceptions, policies,
          asset context, the risk register, audits, applicability
          decisions for the Statement of Applicability, and daily posture
          snapshots for trends. This is the fast, queryable copy; the
          evidence vault holds the tamper-evident record of every result
          and decision, and each row here carries its vault evidence id.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Is it working, and what is the proof?"

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import json
import uuid
from datetime import date, datetime
from pathlib import Path
from typing import Any

# -- Internal ----------------------------------------------------------------
from rexdr_core.database import BaseDatabase
from rexdr_core.identity import EngineID
from rexdr_core.security import canonical_json, utcnow

# ============================================================================

JSON_FIELDS = {"details", "metrics", "files", "controls", "asset_ids", "fair_inputs", "fair_results", "counts"}


def _decode(row: dict) -> dict:
    for key in JSON_FIELDS & set(row):
        if isinstance(row[key], str):
            try:
                row[key] = json.loads(row[key])
            except ValueError:
                pass
    return row


class AssuranceDatabase(BaseDatabase):

    def __init__(self, data_dir: Path) -> None:
        super().__init__(engine_id=EngineID.ASSURANCE, data_dir=data_dir)

    def schema_init(self) -> None:
        statements = [
            """CREATE TABLE IF NOT EXISTS test_results (
                result_id VARCHAR PRIMARY KEY, tenant_id VARCHAR NOT NULL, test_id VARCHAR NOT NULL,
                status VARCHAR NOT NULL, summary VARCHAR, details VARCHAR, metrics VARCHAR,
                evidence_id VARCHAR, started_at TIMESTAMPTZ NOT NULL, finished_at TIMESTAMPTZ NOT NULL)""",
            "CREATE INDEX IF NOT EXISTS idx_results_test ON test_results (tenant_id, test_id, finished_at)",
            """CREATE TABLE IF NOT EXISTS attestation_submissions (
                submission_id VARCHAR PRIMARY KEY, tenant_id VARCHAR NOT NULL, test_id VARCHAR NOT NULL,
                submitted_by VARCHAR NOT NULL, submitted_at TIMESTAMPTZ NOT NULL, notes VARCHAR,
                files VARCHAR, valid_until TIMESTAMPTZ NOT NULL, status VARCHAR NOT NULL,
                reviewed_by VARCHAR, reviewed_at TIMESTAMPTZ, evidence_id VARCHAR)""",
            """CREATE TABLE IF NOT EXISTS exceptions (
                exception_id VARCHAR PRIMARY KEY, tenant_id VARCHAR NOT NULL, scope_type VARCHAR NOT NULL,
                scope_id VARCHAR NOT NULL, title VARCHAR NOT NULL, reason VARCHAR NOT NULL,
                compensating_control VARCHAR, risk_owner VARCHAR NOT NULL, requested_by VARCHAR NOT NULL,
                approved_by VARCHAR, created_at TIMESTAMPTZ NOT NULL, expires_at TIMESTAMPTZ NOT NULL,
                status VARCHAR NOT NULL, evidence_id VARCHAR)""",
            """CREATE TABLE IF NOT EXISTS policies (
                policy_id VARCHAR PRIMARY KEY, tenant_id VARCHAR NOT NULL, title VARCHAR NOT NULL,
                version VARCHAR NOT NULL, owner VARCHAR NOT NULL, approved_by VARCHAR, approved_at TIMESTAMPTZ,
                review_due DATE NOT NULL, location VARCHAR, controls VARCHAR NOT NULL, evidence_id VARCHAR,
                created_at TIMESTAMPTZ NOT NULL)""",
            """CREATE TABLE IF NOT EXISTS asset_context (
                tenant_id VARCHAR NOT NULL, asset_id VARCHAR NOT NULL, owner VARCHAR, criticality INTEGER,
                classification VARCHAR, business_service VARCHAR, value_usd DOUBLE, updated_by VARCHAR,
                updated_at TIMESTAMPTZ NOT NULL, PRIMARY KEY (tenant_id, asset_id))""",
            """CREATE TABLE IF NOT EXISTS risks (
                risk_id VARCHAR PRIMARY KEY, tenant_id VARCHAR NOT NULL, title VARCHAR NOT NULL,
                description VARCHAR, source VARCHAR NOT NULL, source_ref VARCHAR, controls VARCHAR NOT NULL,
                asset_ids VARCHAR NOT NULL, owner VARCHAR, status VARCHAR NOT NULL, treatment VARCHAR NOT NULL,
                treatment_plan VARCHAR, due_date DATE, likelihood INTEGER, impact INTEGER,
                fair_inputs VARCHAR, fair_results VARCHAR, created_at TIMESTAMPTZ NOT NULL,
                updated_at TIMESTAMPTZ NOT NULL)""",
            """CREATE TABLE IF NOT EXISTS audits (
                audit_id VARCHAR PRIMARY KEY, tenant_id VARCHAR NOT NULL, name VARCHAR NOT NULL,
                framework_id VARCHAR NOT NULL, period_start DATE NOT NULL, period_end DATE NOT NULL,
                auditor_firm VARCHAR, status VARCHAR NOT NULL, created_by VARCHAR NOT NULL,
                created_at TIMESTAMPTZ NOT NULL)""",
            """CREATE TABLE IF NOT EXISTS applicability (
                tenant_id VARCHAR NOT NULL, control_uid VARCHAR NOT NULL, applicable BOOLEAN NOT NULL,
                justification VARCHAR NOT NULL, implementation VARCHAR, updated_by VARCHAR NOT NULL,
                updated_at TIMESTAMPTZ NOT NULL, PRIMARY KEY (tenant_id, control_uid))""",
            """CREATE TABLE IF NOT EXISTS posture_snapshots (
                tenant_id VARCHAR NOT NULL, snapshot_date DATE NOT NULL, framework_id VARCHAR NOT NULL,
                score DOUBLE NOT NULL, counts VARCHAR NOT NULL,
                PRIMARY KEY (tenant_id, snapshot_date, framework_id))""",
        ]
        for statement in statements:
            self.conn.execute(statement)

    # -------------------------------------------------------------------------
    # Generic helpers
    # -------------------------------------------------------------------------

    def _insert(self, table: str, row: dict[str, Any]) -> None:
        values = [canonical_json(v) if k in JSON_FIELDS and not isinstance(v, str) else v for k, v in row.items()]
        self.execute(f"INSERT INTO {table} ({', '.join(row)}) VALUES ({', '.join('?' for _ in row)})", values)

    def _update(self, table: str, key: str, key_value: str, tenant_id: str, fields: dict[str, Any]) -> None:
        if not fields:
            return
        values = [canonical_json(v) if k in JSON_FIELDS and not isinstance(v, str) else v for k, v in fields.items()]
        self.execute(f"UPDATE {table} SET {', '.join(f'{k} = ?' for k in fields)} WHERE {key} = ? AND tenant_id = ?",
                     [*values, key_value, tenant_id])

    def _select(self, sql: str, params: list | None = None) -> list[dict]:
        return [_decode(r) for r in self.query_dicts(sql, params)]

    # -------------------------------------------------------------------------
    # Test results
    # -------------------------------------------------------------------------

    def add_result(self, tenant_id: str, test_id: str, status: str, summary: str, details: Any,
                   metrics: dict, evidence_id: str | None, started_at: datetime) -> str:
        result_id = str(uuid.uuid4())
        self._insert("test_results", {
            "result_id": result_id, "tenant_id": tenant_id, "test_id": test_id, "status": status,
            "summary": summary, "details": details, "metrics": metrics, "evidence_id": evidence_id,
            "started_at": started_at, "finished_at": utcnow(),
        })
        return result_id

    def latest_results(self, tenant_id: str) -> dict[str, dict]:
        rows = self._select("""
            SELECT * EXCLUDE (rn) FROM (
                SELECT *, ROW_NUMBER() OVER (PARTITION BY test_id ORDER BY finished_at DESC) AS rn
                FROM test_results WHERE tenant_id = ?) WHERE rn = 1
        """, [tenant_id])
        return {r["test_id"]: r for r in rows}

    def result_history(self, tenant_id: str, test_id: str, limit: int = 50) -> list[dict]:
        return self._select("SELECT * FROM test_results WHERE tenant_id = ? AND test_id = ? "
                            "ORDER BY finished_at DESC LIMIT ?", [tenant_id, test_id, limit])

    def tenants_with_activity(self) -> list[str]:
        rows = self.query_all("SELECT DISTINCT tenant_id FROM test_results")
        return sorted({r[0] for r in rows} | {"default"})

    # -------------------------------------------------------------------------
    # Attestations
    # -------------------------------------------------------------------------

    def add_submission(self, row: dict) -> None:
        self._insert("attestation_submissions", row)

    def submissions(self, tenant_id: str, test_id: str | None = None) -> list[dict]:
        if test_id:
            return self._select("SELECT * FROM attestation_submissions WHERE tenant_id = ? AND test_id = ? "
                                "ORDER BY submitted_at DESC", [tenant_id, test_id])
        return self._select("SELECT * FROM attestation_submissions WHERE tenant_id = ? ORDER BY submitted_at DESC",
                            [tenant_id])

    def latest_submissions(self, tenant_id: str) -> dict[str, dict]:
        rows = self._select("""
            SELECT * EXCLUDE (rn) FROM (
                SELECT *, ROW_NUMBER() OVER (PARTITION BY test_id ORDER BY submitted_at DESC) AS rn
                FROM attestation_submissions WHERE tenant_id = ? AND status != 'rejected') WHERE rn = 1
        """, [tenant_id])
        return {r["test_id"]: r for r in rows}

    def review_submission(self, tenant_id: str, submission_id: str, status: str, reviewer: str) -> None:
        self._update("attestation_submissions", "submission_id", submission_id, tenant_id,
                     {"status": status, "reviewed_by": reviewer, "reviewed_at": utcnow()})

    # -------------------------------------------------------------------------
    # Exceptions
    # -------------------------------------------------------------------------

    def add_exception(self, row: dict) -> None:
        self._insert("exceptions", row)

    def exceptions(self, tenant_id: str, active_only: bool = False) -> list[dict]:
        clause = "AND status = 'active' AND expires_at > now()" if active_only else ""
        return self._select(f"SELECT * FROM exceptions WHERE tenant_id = ? {clause} ORDER BY created_at DESC",
                            [tenant_id])

    def update_exception(self, tenant_id: str, exception_id: str, **fields: Any) -> None:
        self._update("exceptions", "exception_id", exception_id, tenant_id, fields)

    def expire_exceptions(self) -> int:
        before = self.query_one("SELECT COUNT(*) FROM exceptions WHERE status = 'active' AND expires_at <= now()")[0]
        self.execute("UPDATE exceptions SET status = 'expired' WHERE status = 'active' AND expires_at <= now()")
        return int(before)

    # -------------------------------------------------------------------------
    # Policies, assets, audits, applicability
    # -------------------------------------------------------------------------

    def add_policy(self, row: dict) -> None:
        self._insert("policies", row)

    def policies(self, tenant_id: str) -> list[dict]:
        return self._select("SELECT * FROM policies WHERE tenant_id = ? ORDER BY title", [tenant_id])

    def upsert_asset(self, tenant_id: str, asset_id: str, fields: dict, actor: str) -> None:
        self.execute("DELETE FROM asset_context WHERE tenant_id = ? AND asset_id = ?", [tenant_id, asset_id])
        self._insert("asset_context", {"tenant_id": tenant_id, "asset_id": asset_id, **fields,
                                       "updated_by": actor, "updated_at": utcnow()})

    def assets(self, tenant_id: str) -> dict[str, dict]:
        return {r["asset_id"]: r for r in self._select("SELECT * FROM asset_context WHERE tenant_id = ?", [tenant_id])}

    def add_audit(self, row: dict) -> None:
        self._insert("audits", row)

    def audits(self, tenant_id: str) -> list[dict]:
        return self._select("SELECT * FROM audits WHERE tenant_id = ? ORDER BY period_end DESC", [tenant_id])

    def set_applicability(self, tenant_id: str, uid: str, applicable: bool, justification: str,
                          implementation: str | None, actor: str) -> None:
        self.execute("DELETE FROM applicability WHERE tenant_id = ? AND control_uid = ?", [tenant_id, uid])
        self._insert("applicability", {"tenant_id": tenant_id, "control_uid": uid, "applicable": applicable,
                                       "justification": justification, "implementation": implementation,
                                       "updated_by": actor, "updated_at": utcnow()})

    def applicability(self, tenant_id: str) -> dict[str, dict]:
        return {r["control_uid"]: r for r in self._select("SELECT * FROM applicability WHERE tenant_id = ?", [tenant_id])}

    # -------------------------------------------------------------------------
    # Risks
    # -------------------------------------------------------------------------

    def add_risk(self, row: dict) -> None:
        self._insert("risks", row)

    def risks(self, tenant_id: str) -> list[dict]:
        return self._select("SELECT * FROM risks WHERE tenant_id = ? ORDER BY updated_at DESC", [tenant_id])

    def risk(self, tenant_id: str, risk_id: str) -> dict | None:
        rows = self._select("SELECT * FROM risks WHERE tenant_id = ? AND risk_id = ?", [tenant_id, risk_id])
        return rows[0] if rows else None

    def risk_by_source(self, tenant_id: str, source_ref: str) -> dict | None:
        rows = self._select("SELECT * FROM risks WHERE tenant_id = ? AND source = 'auto' AND source_ref = ? "
                            "AND status != 'closed'", [tenant_id, source_ref])
        return rows[0] if rows else None

    def update_risk(self, tenant_id: str, risk_id: str, **fields: Any) -> None:
        fields["updated_at"] = utcnow()
        self._update("risks", "risk_id", risk_id, tenant_id, fields)

    # -------------------------------------------------------------------------
    # Posture snapshots (trends)
    # -------------------------------------------------------------------------

    def save_snapshot(self, tenant_id: str, day: date, framework_id: str, score: float, counts: dict) -> None:
        self.execute("DELETE FROM posture_snapshots WHERE tenant_id = ? AND snapshot_date = ? AND framework_id = ?",
                     [tenant_id, day, framework_id])
        self._insert("posture_snapshots", {"tenant_id": tenant_id, "snapshot_date": day, "framework_id": framework_id,
                                           "score": score, "counts": counts})

    def snapshots(self, tenant_id: str, framework_id: str, days: int = 90) -> list[dict]:
        return self._select("SELECT * FROM posture_snapshots WHERE tenant_id = ? AND framework_id = ? "
                            "AND snapshot_date >= current_date - CAST(? AS INTEGER) ORDER BY snapshot_date",
                            [tenant_id, framework_id, days])
