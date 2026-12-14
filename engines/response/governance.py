"""
rexdr - Incident Response Orchestration Engine
governance.py - Approval gates, case workflow, notes and SLAs

Author  : Rayyan Umair
Date    : 2026-12-08
Purpose : The v2 governance layer over v1 response. Containment actions
          become approval requests with a requester, an approver, a
          decision note, an expiry and an outcome; an approver can never
          approve their own request. Cases gain a status workflow, an
          owner, an SLA deadline from their severity, analyst notes with
          evidence attachments, and a timeline of everything that
          happened to them. Lives in response.duckdb beside the v1 tables.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Verify the threat. Execute the isolation. Preserve the evidence."

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

# -- Internal ----------------------------------------------------------------
from response.database import ResponseDatabase

# ============================================================================

CASE_STATES = ("open", "investigating", "contained", "eradicated", "closed")
REVERSIBLE = {"disable_ad_account": "enable_ad_account"}


def _now() -> datetime:
    return datetime.now(timezone.utc)


class GovernanceStore:
    """Approval, case-workflow and timeline storage, sharing the response engine's DuckDB connection."""

    def __init__(self, db: ResponseDatabase) -> None:
        self.db = db

    def schema_init(self) -> None:
        for statement in (
            """CREATE TABLE IF NOT EXISTS approvals (
                approval_id VARCHAR PRIMARY KEY, chain_id VARCHAR, case_id VARCHAR, entity_id VARCHAR NOT NULL,
                playbook_id VARCHAR, action_type VARCHAR NOT NULL, action_def VARCHAR NOT NULL,
                status VARCHAR NOT NULL, reason VARCHAR, requested_by VARCHAR NOT NULL,
                requested_at TIMESTAMPTZ NOT NULL, expires_at TIMESTAMPTZ NOT NULL, decided_by VARCHAR,
                decided_at TIMESTAMPTZ, decision_note VARCHAR, executed_at TIMESTAMPTZ, result VARCHAR,
                rollback_of VARCHAR, rolled_back_by VARCHAR)""",
            """CREATE TABLE IF NOT EXISTS case_meta (
                case_id VARCHAR PRIMARY KEY, status VARCHAR NOT NULL, owner VARCHAR,
                sla_due_at TIMESTAMPTZ NOT NULL, updated_at TIMESTAMPTZ NOT NULL)""",
            """CREATE TABLE IF NOT EXISTS case_notes (
                note_id VARCHAR PRIMARY KEY, case_id VARCHAR NOT NULL, author VARCHAR NOT NULL,
                created_at TIMESTAMPTZ NOT NULL, body VARCHAR NOT NULL, attachments VARCHAR NOT NULL,
                evidence_id VARCHAR)""",
            """CREATE TABLE IF NOT EXISTS case_timeline (
                event_id VARCHAR PRIMARY KEY, case_id VARCHAR NOT NULL, ts TIMESTAMPTZ NOT NULL,
                actor VARCHAR NOT NULL, kind VARCHAR NOT NULL, summary VARCHAR NOT NULL)""",
        ):
            self.db.execute(statement)

    # -------------------------------------------------------------------------
    # Approvals
    # -------------------------------------------------------------------------

    def request(self, *, entity_id: str, action_type: str, action_def: dict, requested_by: str, ttl_hours: int,
                chain_id: str | None = None, case_id: str | None = None, playbook_id: str | None = None,
                reason: str | None = None, rollback_of: str | None = None) -> dict:
        row = {
            "approval_id": str(uuid.uuid4()), "chain_id": chain_id, "case_id": case_id, "entity_id": entity_id,
            "playbook_id": playbook_id, "action_type": action_type, "action_def": json.dumps(action_def),
            "status": "pending", "reason": reason, "requested_by": requested_by, "requested_at": _now(),
            "expires_at": _now() + timedelta(hours=ttl_hours), "rollback_of": rollback_of,
        }
        self.db.execute(f"INSERT INTO approvals ({', '.join(row)}) VALUES ({', '.join('?' for _ in row)})",
                        list(row.values()))
        if case_id:
            self.timeline(case_id, requested_by, "approval_requested",
                          f"Approval requested to {action_type.replace('_', ' ')} '{entity_id}'")
        return self.get(row["approval_id"])

    def get(self, approval_id: str) -> dict | None:
        rows = self.db.query_dicts("SELECT * FROM approvals WHERE approval_id = ?", [approval_id])
        if not rows:
            return None
        row = rows[0]
        row["action_def"] = json.loads(row["action_def"])
        row["reversible"] = row["action_type"] in REVERSIBLE
        return row

    def list_approvals(self, status: str | None = None, limit: int = 200) -> list[dict]:
        clause, params = ("WHERE status = ?", [status]) if status else ("", [])
        rows = self.db.query_dicts(f"SELECT approval_id FROM approvals {clause} ORDER BY requested_at DESC LIMIT ?",
                                   [*params, limit])
        return [self.get(r["approval_id"]) for r in rows]

    def decide(self, approval_id: str, approver: str, approve: bool, note: str | None) -> dict:
        approval = self.get(approval_id)
        if not approval:
            raise KeyError("approval not found")
        if approval["status"] != "pending":
            raise ValueError(f"This request is already {approval['status']}.")
        if approval["expires_at"] <= _now():
            self.db.execute("UPDATE approvals SET status = 'expired' WHERE approval_id = ?", [approval_id])
            raise ValueError("This request expired before a decision was made.")
        if approval["requested_by"] == approver:
            raise PermissionError("Requests must be approved by someone other than the requester.")
        status = "approved" if approve else "rejected"
        self.db.execute("UPDATE approvals SET status = ?, decided_by = ?, decided_at = ?, decision_note = ? "
                        "WHERE approval_id = ?", [status, approver, _now(), note, approval_id])
        if approval.get("case_id"):
            self.timeline(approval["case_id"], approver, f"approval_{status}",
                          f"{approver} {status} {approval['action_type'].replace('_', ' ')} for '{approval['entity_id']}'"
                          + (f": {note}" if note else ""))
        return self.get(approval_id)

    def record_execution(self, approval_id: str, succeeded: bool, result: str) -> dict:
        self.db.execute("UPDATE approvals SET status = ?, executed_at = ?, result = ? WHERE approval_id = ?",
                        ["executed" if succeeded else "failed", _now(), result, approval_id])
        approval = self.get(approval_id)
        if approval.get("case_id"):
            self.timeline(approval["case_id"], "response-engine", "action_executed" if succeeded else "action_failed",
                          result)
        return approval

    def mark_rolled_back(self, approval_id: str, actor: str) -> None:
        self.db.execute("UPDATE approvals SET status = 'rolled_back', rolled_back_by = ? WHERE approval_id = ?",
                        [actor, approval_id])

    def expire_overdue(self) -> list[dict]:
        rows = self.db.query_dicts("SELECT approval_id FROM approvals WHERE status = 'pending' AND expires_at <= now()")
        expired = []
        for r in rows:
            self.db.execute("UPDATE approvals SET status = 'expired' WHERE approval_id = ?", [r["approval_id"]])
            approval = self.get(r["approval_id"])
            if approval.get("case_id"):
                self.timeline(approval["case_id"], "response-engine", "approval_expired",
                              f"Request to {approval['action_type'].replace('_', ' ')} expired without a decision")
            expired.append(approval)
        return expired

    # -------------------------------------------------------------------------
    # Cases
    # -------------------------------------------------------------------------

    def open_case(self, case_id: str, severity: str, sla_hours: dict[str, int]) -> None:
        due = _now() + timedelta(hours=sla_hours.get(severity, 72))
        self.db.execute("INSERT INTO case_meta VALUES (?, 'open', NULL, ?, ?) ON CONFLICT (case_id) DO NOTHING",
                        [case_id, due, _now()])
        self.timeline(case_id, "response-engine", "case_opened", f"Case opened; {severity} SLA due {due:%Y-%m-%d %H:%M} UTC")

    def meta(self, case_id: str) -> dict:
        rows = self.db.query_dicts("SELECT * FROM case_meta WHERE case_id = ?", [case_id])
        return rows[0] if rows else {"status": "open", "owner": None, "sla_due_at": None}

    def all_meta(self) -> dict[str, dict]:
        return {r["case_id"]: r for r in self.db.query_dicts("SELECT * FROM case_meta")}

    def update_case(self, case_id: str, actor: str, status: str | None = None, owner: str | None = None) -> dict:
        current = self.meta(case_id)
        if status and status not in CASE_STATES:
            raise ValueError(f"Status must be one of {', '.join(CASE_STATES)}.")
        if status and status != current.get("status"):
            self.timeline(case_id, actor, "status_changed", f"Status {current.get('status')} → {status}")
        if owner and owner != current.get("owner"):
            self.timeline(case_id, actor, "owner_changed", f"Owner set to {owner}")
        self.db.execute("UPDATE case_meta SET status = COALESCE(?, status), owner = COALESCE(?, owner), updated_at = ? "
                        "WHERE case_id = ?", [status, owner, _now(), case_id])
        return self.meta(case_id)

    def add_note(self, case_id: str, author: str, body: str, attachments: list[dict], evidence_id: str | None) -> dict:
        note = {"note_id": str(uuid.uuid4()), "case_id": case_id, "author": author, "created_at": _now(),
                "body": body, "attachments": json.dumps(attachments), "evidence_id": evidence_id}
        self.db.execute(f"INSERT INTO case_notes ({', '.join(note)}) VALUES ({', '.join('?' for _ in note)})",
                        list(note.values()))
        self.timeline(case_id, author, "note_added", body[:140])
        return note | {"attachments": attachments}

    def notes(self, case_id: str) -> list[dict]:
        rows = self.db.query_dicts("SELECT * FROM case_notes WHERE case_id = ? ORDER BY created_at", [case_id])
        for r in rows:
            r["attachments"] = json.loads(r["attachments"])
        return rows

    def timeline(self, case_id: str, actor: str, kind: str, summary: str) -> None:
        self.db.execute("INSERT INTO case_timeline VALUES (?, ?, ?, ?, ?, ?)",
                        [str(uuid.uuid4()), case_id, _now(), actor, kind, summary[:500]])

    def events(self, case_id: str) -> list[dict]:
        return self.db.query_dicts("SELECT * FROM case_timeline WHERE case_id = ? ORDER BY ts", [case_id])

    @staticmethod
    def sla_state(meta: dict) -> dict[str, Any]:
        due = meta.get("sla_due_at")
        if not due or meta.get("status") == "closed":
            return {"sla_due_at": due, "sla_breached": False, "sla_remaining_minutes": None}
        remaining = int((due - _now()).total_seconds() // 60)
        return {"sla_due_at": due, "sla_breached": remaining < 0, "sla_remaining_minutes": remaining}
