"""
rexdr - Shared Core
detection_store.py - Detection table and API helpers for v2 detection engines

Author  : Rayyan Umair
Date    : 2026-12-08
Purpose : The cloud-sources and threat-intel engines produce detections in
          exactly the shape the v1 engines do (same columns, same ENGINE-NNN
          codes, same open/false_positive lifecycle), so the SIEM correlates
          them, the frontend lists them and analysts triage them without a
          special case. Ongoing behaviour is deduplicated: the same code on
          the same entity inside the window stays one open detection.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"One detection model, however many engines."

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

# -- Third Party -------------------------------------------------------------
from fastapi import Depends, FastAPI, HTTPException, Query
from pydantic import BaseModel

# -- Internal ----------------------------------------------------------------
from rexdr_core.database import BaseDatabase
from rexdr_core.engine_api import MAX_ROWS
from rexdr_core.schemas import DetectionStatus
from rexdr_core.security import Principal, Role, get_principal, require_roles

# ============================================================================

DETECTION_DDL = """
    CREATE TABLE IF NOT EXISTS detections (
        detection_id      VARCHAR PRIMARY KEY,
        detection_code    VARCHAR NOT NULL,
        engine_id         VARCHAR NOT NULL,
        timestamp         TIMESTAMPTZ NOT NULL,
        severity          VARCHAR NOT NULL,
        title             VARCHAR NOT NULL,
        description       VARCHAR NOT NULL,
        entity_id         VARCHAR NOT NULL,
        entity_type       VARCHAR NOT NULL,
        evidence          VARCHAR DEFAULT '[]',
        mitre_tactic      VARCHAR,
        mitre_technique   VARCHAR,
        status            VARCHAR DEFAULT 'open',
        risk_contribution DOUBLE DEFAULT 0.0,
        created_at        TIMESTAMPTZ NOT NULL
    )
"""
SEVERITY_RISK = {"info": 5, "low": 15, "medium": 35, "high": 60, "critical": 85}


class DetectionStore:
    """Detection persistence bound to an engine's BaseDatabase."""

    def __init__(self, db: BaseDatabase, engine_id: str, dedup_minutes: int = 60) -> None:
        self.db = db
        self.engine_id = engine_id
        self.dedup = timedelta(minutes=dedup_minutes)

    def schema_init(self) -> None:
        self.db.execute(DETECTION_DDL)

    def record(self, code: str, severity: str, title: str, description: str, entity_id: str, entity_type: str,
               technique: str, tactic: str, evidence: list[dict] | None = None,
               when: datetime | None = None) -> str | None:
        """Insert a detection unless an open one with the same code and entity exists within the window."""
        when = when or datetime.now(timezone.utc)
        existing = self.db.query_one(
            "SELECT detection_id FROM detections WHERE detection_code = ? AND entity_id = ? AND status = 'open' "
            "AND timestamp >= ?", [code, entity_id, when - self.dedup])
        if existing:
            return None
        detection_id = str(uuid.uuid4())
        self.db.execute(
            "INSERT INTO detections VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?)",
            [detection_id, code, self.engine_id, when, severity, title, description, entity_id, entity_type,
             json.dumps(evidence or [], default=str)[:200_000], tactic, technique, SEVERITY_RISK.get(severity, 20),
             datetime.now(timezone.utc)])
        return detection_id

    def list(self, limit: int = 100, severity: str | None = None, include_closed: bool = False) -> list[dict]:
        clauses, params = [], []
        if severity:
            clauses.append("severity = ?"); params.append(severity)
        if not include_closed:
            clauses.append("status = 'open'")
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self.db.query_dicts(f"SELECT * FROM detections {where} ORDER BY timestamp DESC LIMIT ?",
                                   [*params, limit])
        for r in rows:
            r["evidence"] = json.loads(r["evidence"] or "[]")
        return rows

    def set_status(self, detection_id: str, status: DetectionStatus) -> bool:
        if not self.db.query_one("SELECT 1 FROM detections WHERE detection_id = ?", [detection_id]):
            return False
        self.db.execute("UPDATE detections SET status = ? WHERE detection_id = ?", [status.value, detection_id])
        return True

    def stats(self) -> dict[str, Any]:
        rows = self.db.query_dicts("SELECT severity, COUNT(*) AS n FROM detections WHERE status = 'open' GROUP BY severity")
        by = {r["severity"]: r["n"] for r in rows}
        return {"open_detections": sum(by.values()), "critical_detections": by.get("critical", 0), "by_severity": by}


class StatusUpdate(BaseModel):
    status: DetectionStatus


def mount_detection_routes(app: FastAPI, store: DetectionStore, stats_route: bool = True) -> None:
    """
    Add the standard /detections endpoints, identical in shape to the v1
    engines. Reading needs a session (or the internal token); changing a
    detection's status needs an analyst. An engine with a /stats of its own
    passes stats_route=False.
    """

    @app.get("/detections", tags=["Detections"])
    async def detections(limit: int = Query(100, ge=1, le=MAX_ROWS), severity: str | None = None,
                         principal: Principal = Depends(get_principal)) -> dict:
        items = store.list(limit, severity)
        return {"engine": store.engine_id, "count": len(items), "detections": items,
                "timestamp": datetime.now(timezone.utc).isoformat()}

    @app.patch("/detections/{detection_id}", tags=["Detections"])
    async def update(detection_id: str, body: StatusUpdate,
                     principal: Principal = Depends(require_roles(Role.ANALYST, Role.RESPONDER))) -> dict:
        if not store.set_status(detection_id, body.status):
            raise HTTPException(status_code=404, detail="Detection not found.")
        return {"detection_id": detection_id, "status": body.status.value}

    if not stats_route:
        return

    @app.get("/stats", tags=["Platform"])
    async def stats(principal: Principal = Depends(get_principal)) -> dict:
        return {"engine": store.engine_id, "stats": store.stats(), "timestamp": datetime.now(timezone.utc).isoformat()}
