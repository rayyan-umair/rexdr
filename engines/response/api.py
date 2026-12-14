"""
rexdr - Incident Response Orchestration Engine
api.py - FastAPI REST and WebSocket API for the Response engine

Author  : Rayyan Umair
Date    : 2026-06-18
Updated : 2026-12-08 - REXDR v2. Added approval-gated containment
          (request, approve, reject, roll back), case workflow (status,
          owner, SLA, notes with attachments, timeline) and principal
          checks on every write. Removed the wildcard CORS policy - the
          browser reaches this engine only through the same-origin nginx
          gateway. Fixed _resolve_chain, which v1 had indented inside
          ConnectionManager, so closing a case raised NameError.
          Every route now needs a session or the internal service token
          (ServiceAuthMiddleware); only /health and /info stay public.
Purpose : Exposes case files, response actions, and playbook status
          to the REXDR frontend. The WebSocket stream pushes new case
          files to the frontend the moment they are created.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Verify the threat. Execute the isolation. Preserve the evidence."

--- Part of the REXDR platform. ---
"""

# -- Standard Library --------------------------------------------------------
import asyncio
import logging
import httpx
from datetime import datetime, timezone
from typing import Any

# -- Third Party -------------------------------------------------------------
from fastapi import Depends, FastAPI, WebSocket, WebSocketDisconnect, HTTPException
from pydantic import BaseModel, Field

# -- Internal ----------------------------------------------------------------
from rexdr_core.identity import METADATA, VERSION, EngineID
from response.config import settings
from response.database import ResponseDatabase
from response.governance import GovernanceStore
from response.orchestrator import ResponseOrchestrator
from response.playbook_engine import PlaybookEngine
from rexdr_core.security import Principal, Role, ServiceAuthMiddleware, internal_headers, require_roles
from rexdr_core.vault_client import EvidenceKind

# ============================================================================

logger = logging.getLogger(__name__)


class HealthResponse(BaseModel):
    status:         str
    engine:         str
    version:        str
    timestamp:      datetime
    db_healthy:     bool
    playbook_count: int
    stats:          dict[str, Any]


class CasesResponse(BaseModel):
    engine:    str
    count:     int
    cases:     list[dict[str, Any]]
    timestamp: datetime

class CloseCaseRequest(BaseModel):
    resolution: str


class CaseUpdate(BaseModel):
    status: str | None = None
    owner: str | None = Field(default=None, max_length=128)


class NoteIn(BaseModel):
    body: str = Field(..., min_length=1, max_length=8000)
    evidence_ids: list[str] = Field(default_factory=list, description="Vault evidence ids to attach")


class DecisionIn(BaseModel):
    note: str | None = Field(default=None, max_length=2000)


class ActionRequestIn(BaseModel):
    entity_id: str = Field(..., min_length=1, max_length=256)
    action_type: str = Field(..., pattern="^(disable_ad_account|revoke_kerberos_tickets)$")
    case_id: str | None = None
    reason: str = Field(..., min_length=5, max_length=2000)

class ActionsResponse(BaseModel):
    engine:    str
    count:     int
    actions:   list[dict[str, Any]]
    timestamp: datetime


class StatsResponse(BaseModel):
    engine:    str
    stats:     dict[str, Any]
    timestamp: datetime


class ConnectionManager:
    def __init__(self) -> None:
        self.active_connections: list[WebSocket] = []

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        self.active_connections.append(websocket)
        logger.info("WebSocket client connected - total=%d", len(self.active_connections))

    def disconnect(self, websocket: WebSocket) -> None:
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)
        logger.info("WebSocket client disconnected - total=%d", len(self.active_connections))

    async def broadcast(self, message: dict) -> None:
        disconnected = []
        for connection in self.active_connections:
            try:
                await connection.send_json(message)
            except Exception:
                disconnected.append(connection)
        for connection in disconnected:
            self.disconnect(connection)



async def _resolve_chain(chain_id: str | None, case_id: str) -> bool:
    """
    Tell SIEM the chain behind a closed case is no longer active. Also
    passes the case id so SIEM can backfill case_file_id on chains that
    predate the back-reference. Returns False rather than raising - the
    case is already closed either way.
    """
    if not chain_id:
        return False
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            response = await client.post(
                f"{settings.siem_engine_url}/chains/{chain_id}/resolve",
                json={"case_file_id": case_id},
                headers=internal_headers("response"),
            )
            response.raise_for_status()
        logger.info("Chain resolved via case closure - chain_id=%s", chain_id)
        return True
    except Exception as e:
        logger.warning("Failed to resolve chain after case closure - chain_id=%s error=%s", chain_id, str(e))
        return False


def create_app(db: ResponseDatabase, playbook_engine: PlaybookEngine,
               orchestrator: ResponseOrchestrator, governance: GovernanceStore) -> FastAPI:
    app = FastAPI(
        title       = "REXDR - Incident Response Orchestration",
        description = "Incident Response Orchestration engine API",
        version     = VERSION,
        docs_url    = "/docs",
        redoc_url   = "/redoc",
    )
    app.add_middleware(ServiceAuthMiddleware)


    manager = ConnectionManager()
    app.state.ws_manager = manager
    app.state.db = db

    @app.get("/health", response_model=HealthResponse, tags=["Platform"])
    async def health() -> HealthResponse:
        db_healthy = db.is_healthy()
        stats = db.get_stats() if db_healthy else {}
        return HealthResponse(
            status         = "healthy" if db_healthy else "degraded",
            engine         = EngineID.RESPONSE.value,
            version        = VERSION,
            timestamp      = datetime.now(timezone.utc),
            db_healthy     = db_healthy,
            playbook_count = playbook_engine.playbook_count(),
            stats          = stats,
        )

    @app.get("/cases", response_model=CasesResponse, tags=["Cases"])
    async def get_cases(limit: int = 50) -> CasesResponse:
        if limit > 500:
            raise HTTPException(status_code=400, detail="Limit cannot exceed 500.")
        cases = _with_meta(db.get_recent_cases(limit=limit))
        return CasesResponse(
            engine    = EngineID.RESPONSE.value,
            count     = len(cases),
            cases     = cases,
            timestamp = datetime.now(timezone.utc),
        )

    @app.get("/cases/{case_id}", tags=["Cases"])
    async def get_case(case_id: str) -> dict:
        case = _find_case(case_id)
        return case | {
            "notes": governance.notes(case_id),
            "timeline": governance.events(case_id),
            "approvals": [a for a in governance.list_approvals(limit=1000) if a.get("case_id") == case_id],
            "actions": [a for a in db.get_recent_actions(limit=1000) if a.get("case_id") == case_id
                        or a.get("chain_id") == case.get("chain_id")],
        }

    @app.post("/cases/{case_id}/close", tags=["Cases"])
    async def close_case(case_id: str, body: CloseCaseRequest,
                         principal: Principal = Depends(require_roles(Role.RESPONDER, Role.ANALYST))) -> dict:
        """
        Close a case with a resolution note, then resolve its linked chain
        in SIEM. Chain resolution is best-effort - the case closure has
        already committed and is the source of truth, so a SIEM outage
        must not fail the request or leave the case half-closed.
        """
        cases = db.get_recent_cases(limit=1000)
        case = next((c for c in cases if c.get("case_id") == case_id), None)

        if case is None:
            raise HTTPException(status_code=404, detail=f"Case {case_id} not found.")

        closed = db.close_case(case_id, body.resolution)
        if not closed:
            raise HTTPException(status_code=404, detail=f"Case {case_id} not found.")

        chain_resolved = await _resolve_chain(case.get("chain_id"), case_id)
        governance.update_case(case_id, principal.username, status="closed")
        governance.timeline(case_id, principal.username, "case_closed", body.resolution[:300])
        await orchestrator.vault.record(EvidenceKind.CASE_FILE, subject=case_id, actor=principal.username,
                                        control_ids=["CSF:RS.MA-02", "ISO27001:A.5.26"],
                                        payload={"case_id": case_id, "event": "closed", "resolution": body.resolution})

        return {
            "case_id":        case_id,
            "is_closed":      True,
            "resolution":     body.resolution,
            "chain_resolved": chain_resolved,
        }

    # -------------------------------------------------------------------------
    # Case workflow (v2)
    # -------------------------------------------------------------------------

    def _with_meta(cases: list[dict]) -> list[dict]:
        meta = governance.all_meta()
        out = []
        for c in cases:
            m = meta.get(c["case_id"]) or {"status": "closed" if c.get("is_closed") else "open",
                                           "owner": None, "sla_due_at": None}
            out.append(c | {"status": m["status"], "owner": m.get("owner")} | governance.sla_state(m))
        return out

    def _find_case(case_id: str) -> dict:
        case = next((c for c in _with_meta(db.get_recent_cases(limit=5000)) if c.get("case_id") == case_id), None)
        if case is None:
            raise HTTPException(status_code=404, detail=f"Case {case_id} not found.")
        return case

    @app.patch("/cases/{case_id}", tags=["Cases"])
    async def update_case(case_id: str, body: CaseUpdate,
                          principal: Principal = Depends(require_roles(Role.RESPONDER, Role.ANALYST))) -> dict:
        _find_case(case_id)
        try:
            return governance.update_case(case_id, principal.username, body.status, body.owner)
        except ValueError as e:
            raise HTTPException(status_code=422, detail=str(e))

    @app.post("/cases/{case_id}/notes", tags=["Cases"])
    async def add_note(case_id: str, body: NoteIn,
                       principal: Principal = Depends(require_roles(Role.RESPONDER, Role.ANALYST))) -> dict:
        _find_case(case_id)
        evidence_id = await orchestrator.vault.record(
            EvidenceKind.CASE_FILE, subject=case_id, actor=principal.username,
            control_ids=["CSF:RS.AN-06", "ISO27001:A.5.28"],
            payload={"case_id": case_id, "event": "note", "body": body.body, "attachments": body.evidence_ids})
        return governance.add_note(case_id, principal.username, body.body,
                                   [{"evidence_id": e} for e in body.evidence_ids], evidence_id)

    # -------------------------------------------------------------------------
    # Approval-gated containment (v2)
    # -------------------------------------------------------------------------

    @app.get("/approvals", tags=["Approvals"])
    async def list_approvals(status: str | None = None, limit: int = 200) -> dict:
        items = governance.list_approvals(status, min(limit, 2000))
        return {"count": len(items), "approvals": items}

    @app.post("/approvals", tags=["Approvals"])
    async def request_action(body: ActionRequestIn,
                             principal: Principal = Depends(require_roles(Role.ANALYST, Role.RESPONDER))) -> dict:
        approval = governance.request(entity_id=body.entity_id, action_type=body.action_type,
                                      action_def={"type": body.action_type}, requested_by=principal.username,
                                      ttl_hours=settings.approval_ttl_hours, case_id=body.case_id, reason=body.reason)
        await orchestrator._record_approval(approval, "requested")
        return approval

    @app.post("/approvals/{approval_id}/approve", tags=["Approvals"])
    async def approve(approval_id: str, body: DecisionIn,
                      principal: Principal = Depends(require_roles(Role.RESPONDER))) -> dict:
        try:
            approval = governance.decide(approval_id, principal.username, True, body.note)
        except KeyError:
            raise HTTPException(status_code=404, detail="Approval request not found.")
        except PermissionError as e:
            raise HTTPException(status_code=403, detail=str(e))
        except ValueError as e:
            raise HTTPException(status_code=409, detail=str(e))
        await orchestrator._record_approval(approval, "approved")
        return await orchestrator.execute_approved(approval)

    @app.post("/approvals/{approval_id}/reject", tags=["Approvals"])
    async def reject(approval_id: str, body: DecisionIn,
                     principal: Principal = Depends(require_roles(Role.RESPONDER))) -> dict:
        try:
            approval = governance.decide(approval_id, principal.username, False, body.note)
        except KeyError:
            raise HTTPException(status_code=404, detail="Approval request not found.")
        except PermissionError as e:
            raise HTTPException(status_code=403, detail=str(e))
        except ValueError as e:
            raise HTTPException(status_code=409, detail=str(e))
        await orchestrator._record_approval(approval, "rejected")
        return approval

    @app.post("/actions/{approval_id}/rollback", tags=["Approvals"])
    async def rollback(approval_id: str, principal: Principal = Depends(require_roles(Role.RESPONDER))) -> dict:
        approval = governance.get(approval_id)
        if not approval:
            raise HTTPException(status_code=404, detail="Action not found.")
        try:
            return await orchestrator.rollback(approval, principal.username)
        except ValueError as e:
            raise HTTPException(status_code=409, detail=str(e))

    @app.get("/actions", response_model=ActionsResponse, tags=["Actions"])
    async def get_actions(limit: int = 100) -> ActionsResponse:
        if limit > 1000:
            raise HTTPException(status_code=400, detail="Limit cannot exceed 1000.")
        actions = db.get_recent_actions(limit=limit)
        return ActionsResponse(
            engine    = EngineID.RESPONSE.value,
            count     = len(actions),
            actions   = actions,
            timestamp = datetime.now(timezone.utc),
        )

    @app.get("/playbooks", tags=["Playbooks"])
    async def get_playbooks() -> dict:
        return {
            "playbook_count": playbook_engine.playbook_count(),
            "playbooks": [
                {
                    "playbook_id": p.playbook_id,
                    "name": p.name,
                    "min_severity": p.min_severity,
                    "action_count": len(p.actions),
                }
                for p in playbook_engine.playbooks
            ],
        }

    @app.post("/playbooks/reload", tags=["Playbooks"])
    async def reload_playbooks() -> dict:
        playbook_engine.load_playbooks()
        return {"reloaded": True, "playbook_count": playbook_engine.playbook_count()}

    @app.get("/stats", response_model=StatsResponse, tags=["Platform"])
    async def get_stats() -> StatsResponse:
        return StatsResponse(
            engine    = EngineID.RESPONSE.value,
            stats     = db.get_stats(),
            timestamp = datetime.now(timezone.utc),
        )

    @app.get("/info", tags=["Platform"])
    async def get_info() -> dict:
        return {
            "platform": METADATA["name"],
            "engine":   EngineID.RESPONSE.value,
            "version":  VERSION,
            "port":     settings.api_port,
        }

    @app.websocket("/ws/cases")
    async def websocket_cases(websocket: WebSocket) -> None:
        await manager.connect(websocket)
        try:
            while True:
                await asyncio.sleep(30)
                await websocket.send_json({"type": "ping"})
        except WebSocketDisconnect:
            manager.disconnect(websocket)
        except Exception as e:
            logger.error("WebSocket error - error=%s", str(e))
            manager.disconnect(websocket)

    return app