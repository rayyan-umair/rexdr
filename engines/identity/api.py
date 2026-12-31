"""
rexdr - Active Directory Intelligence Engine
api.py - FastAPI REST and WebSocket API for the Identity engine

Author  : Rayyan Umair
Date    : 2026-06-18
Updated : 2026-12-14 - The directory account is written name@domain however
          it was entered (rexdr_core.accounts); LDAP calls time out instead
          of hanging; domain controllers are chosen by role.
Updated : 2026-12-08 - REXDR v2: every route now needs a session or the
          internal service token (ServiceAuthMiddleware); only /health and
          /info stay public.
Purpose : Exposes all Identity engine data to the REXDR frontend and
          other engines via REST endpoints and a WebSocket stream.
          Also exposes the account lockdown endpoints used by the
          Response engine during automated containment - disabling
          compromised accounts and revoking Kerberos tickets via LDAP.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Trust, but verify the keys."

--- Part of the REXDR platform. ---
"""

# -- Standard Library --------------------------------------------------------
import asyncio
import logging
from datetime import datetime, timezone
from typing import Any

# -- Third Party -------------------------------------------------------------
import yaml
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, HTTPException, Depends, Query
from pydantic import BaseModel

# -- Internal ----------------------------------------------------------------
from rexdr_core.engine_api import MAX_ROWS
from rexdr_core.collector import CollectorState
from rexdr_core.accounts import is_domain_controller
from identity.lockdown import AccountNotFound, LockdownFailed, reset_password, set_enabled
from rexdr_core.identity import METADATA, VERSION, EngineID
from rexdr_core.security import ServiceAuthMiddleware, require_internal
from rexdr_core.schemas import AlertSeverity, DetectionStatus
from identity.config import settings
from identity.database import IdentityDatabase

# ============================================================================

logger = logging.getLogger(__name__)


# ============================================================================
# Response / request models
# ============================================================================

class HealthResponse(BaseModel):
    status:     str
    engine:     str
    version:    str
    timestamp:  datetime
    db_healthy: bool
    collector:  dict[str, Any] | None = None
    stats:      dict[str, Any]


class DetectionsResponse(BaseModel):
    engine:     str
    count:      int
    detections: list[dict[str, Any]]
    timestamp:  datetime

class StatusUpdateRequest(BaseModel):
    status: DetectionStatus

class EntitiesResponse(BaseModel):
    engine:    str
    count:     int
    entities:  list[dict[str, Any]]
    timestamp: datetime

class ComputersResponse(BaseModel):
    engine:    str
    count:     int
    computers: list[dict[str, Any]]
    timestamp: datetime

class StatsResponse(BaseModel):
    engine:    str
    stats:     dict[str, Any]
    timestamp: datetime


class LockdownRequest(BaseModel):
    username: str


# ============================================================================
# WebSocket connection manager
# ============================================================================

class ConnectionManager:
    """Manages active WebSocket connections to the Identity engine."""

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


# ============================================================================
# Lockdown targets
# ============================================================================

def _load_dc_targets() -> list[str]:
    """Load domain controller IPs from targets.yaml."""
    if not settings.winrm_targets_path.exists():
        return []

    with open(settings.winrm_targets_path, "r") as f:
        data = yaml.safe_load(f) or {}

    targets = data.get("targets", [])
    return [
        t["ip"] for t in targets
        if t.get("enabled", True) and is_domain_controller(t)
    ]


# ============================================================================
# App factory
# ============================================================================

def create_app(db: IdentityDatabase, collector: CollectorState | None = None) -> FastAPI:
    """Create and configure the FastAPI application for the Identity engine."""

    app = FastAPI(
        title       = "REXDR - Active Directory Intelligence",
        description = "Active Directory Intelligence engine API",
        version     = VERSION,
        docs_url    = "/docs",
        redoc_url   = "/redoc",
    )
    app.add_middleware(ServiceAuthMiddleware)

    # v2: no CORS - the browser reaches engines only through the same-origin nginx gateway.

    manager = ConnectionManager()
    app.state.ws_manager = manager
    app.state.db = db

    # -------------------------------------------------------------------------
    # Health
    # -------------------------------------------------------------------------

    @app.get("/health", response_model=HealthResponse, tags=["Platform"])
    async def health() -> HealthResponse:
        """Health check endpoint for Docker and the Tkinter launcher."""
        db_healthy = db.is_healthy()
        stats = db.get_stats() if db_healthy else {}

        return HealthResponse(
            status     = "healthy" if db_healthy else "degraded",
            engine     = EngineID.IDENTITY.value,
            version    = VERSION,
            timestamp  = datetime.now(timezone.utc),
            db_healthy = db_healthy,
            collector  = collector.as_dict() if collector else None,
            stats      = stats,
        )

    # -------------------------------------------------------------------------
    # Detections
    # -------------------------------------------------------------------------

    @app.get("/detections", response_model=DetectionsResponse, tags=["Detections"])
    async def get_detections(limit: int = Query(50, ge=1, le=MAX_ROWS), severity: str | None = None) -> DetectionsResponse:
        """Get recent detections, optionally filtered by severity."""

        severity_filter = None
        if severity:
            try:
                severity_filter = AlertSeverity(severity.lower())
            except ValueError:
                raise HTTPException(status_code=400, detail=f"Invalid severity: {severity}.")

        detections = db.get_recent_detections(limit=limit, severity=severity_filter)
        return DetectionsResponse(
            engine     = EngineID.IDENTITY.value,
            count      = len(detections),
            detections = detections,
            timestamp  = datetime.now(timezone.utc),
        )

    @app.patch("/detections/{detection_id}", tags=["Detections"])
    async def update_detection(detection_id: str, body: StatusUpdateRequest) -> dict:
        """
        Update a detection's status. Marking one false_positive is how an
        analyst clears benign noise - the record is kept for audit, but every
        open-detection count stops including it.
        """
        updated = db.update_detection_status(detection_id, body.status.value)
        if not updated:
            raise HTTPException(status_code=404, detail=f"Detection {detection_id} not found.")
        return {"detection_id": detection_id, "status": body.status.value}

    # -------------------------------------------------------------------------
    # Entities
    # -------------------------------------------------------------------------

    @app.get("/entities", response_model=EntitiesResponse, tags=["Entities"])
    async def get_entities(limit: int = Query(200, ge=1, le=MAX_ROWS)) -> EntitiesResponse:
        """
        Get every account this engine is tracking, highest risk first,
        including group membership and authentication history.
        """

        entities = db.get_entities(limit=limit)
        return EntitiesResponse(
            engine    = EngineID.IDENTITY.value,
            count     = len(entities),
            entities  = entities,
            timestamp = datetime.now(timezone.utc),
        )

    @app.get("/computers", response_model=ComputersResponse, tags=["Entities"])
    async def get_computers(limit: int = Query(500, ge=1, le=MAX_ROWS)) -> ComputersResponse:
        """Get every computer object joined to the domain."""

        computers = db.get_computers(limit=limit)
        return ComputersResponse(
            engine    = EngineID.IDENTITY.value,
            count     = len(computers),
            computers = computers,
            timestamp = datetime.now(timezone.utc),
        )

    # -------------------------------------------------------------------------
    # Stats
    # -------------------------------------------------------------------------

    @app.get("/stats", response_model=StatsResponse, tags=["Platform"])
    async def get_stats() -> StatsResponse:
        """Get engine statistics."""
        return StatsResponse(
            engine    = EngineID.IDENTITY.value,
            stats     = db.get_stats(),
            timestamp = datetime.now(timezone.utc),
        )

    # -------------------------------------------------------------------------
    # Account lockdown - called by the Response engine during containment
    # -------------------------------------------------------------------------

    # Plain functions, not async: LDAP blocks, and FastAPI runs these on a worker
    # thread, so a slow domain controller never stalls the rest of the engine.

    def _locked_down(action) -> None:
        try:
            action()
        except AccountNotFound as e:
            raise HTTPException(status_code=404, detail=f"Account {e} not found.") from e
        except LockdownFailed as e:
            logger.error("Lockdown failed - %s", str(e))
            raise HTTPException(status_code=502, detail=str(e)) from e

    @app.post("/lockdown/disable", tags=["Lockdown"], dependencies=[Depends(require_internal)])
    def disable_account(request: LockdownRequest) -> dict:
        """Disable an Active Directory account: an approved containment action."""
        _locked_down(lambda: set_enabled(_load_dc_targets(), request.username, False))
        return {"disabled": True, "username": request.username}

    @app.post("/lockdown/enable", tags=["Lockdown"], dependencies=[Depends(require_internal)])
    def enable_account(request: LockdownRequest) -> dict:
        """Enable an account again: the rollback of a containment."""
        _locked_down(lambda: set_enabled(_load_dc_targets(), request.username, True))
        return {"enabled": True, "username": request.username}

    @app.post("/lockdown/revoke-tickets", tags=["Lockdown"], dependencies=[Depends(require_internal)])
    def revoke_tickets(request: LockdownRequest) -> dict:
        """
        End an account's Kerberos tickets by resetting its password. Needs
        LDAPS (port 636) on the domain controller whatever ldap_use_ssl says.
        """
        _locked_down(lambda: reset_password(_load_dc_targets(), request.username))
        return {"revoked": True, "username": request.username}

    # -------------------------------------------------------------------------
    # Platform info
    # -------------------------------------------------------------------------

    @app.get("/info", tags=["Platform"])
    async def get_info() -> dict:
        """Return platform and engine identity information."""
        return {
            "platform": METADATA["name"],
            "engine":   EngineID.IDENTITY.value,
            "version":  VERSION,
            "port":     settings.api_port,
        }

    # -------------------------------------------------------------------------
    # WebSocket - live event stream
    # -------------------------------------------------------------------------

    @app.websocket("/ws/events")
    async def websocket_events(websocket: WebSocket) -> None:
        """WebSocket endpoint for live event and detection streaming."""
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