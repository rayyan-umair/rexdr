"""
rexdr - DNS Behavioral Intelligence Engine
api.py - FastAPI REST and WebSocket API for the DNS engine

Author  : Rayyan Umair
Date    : 2026-06-16
Updated : 2026-12-08 - REXDR v2: every route now needs a session or the
          internal service token (ServiceAuthMiddleware); only /health and
          /info stay public.
Purpose : Exposes all DNS engine data to the REXDR frontend and other
          engines via REST endpoints and a WebSocket stream.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Hunt the whisper."

--- Part of the REXDR platform. ---
"""

# -- Standard Library --------------------------------------------------------
import asyncio
import logging
from datetime import datetime, timezone
from typing import Any

# -- Third Party -------------------------------------------------------------
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, HTTPException, Query
from pydantic import BaseModel

# -- Internal ----------------------------------------------------------------
from rexdr_core.engine_api import MAX_ROWS
from rexdr_core.collector import CollectorState
from rexdr_core.identity import METADATA, VERSION, EngineID
from rexdr_core.schemas import AlertSeverity, DetectionStatus
from rexdr_core.security import ServiceAuthMiddleware
from dns.config import settings
from dns.database import DnsDatabase

# ============================================================================

logger = logging.getLogger(__name__)


class HealthResponse(BaseModel):
    status:     str
    engine:     str
    version:    str
    timestamp:  datetime
    db_healthy: bool
    collector:  dict[str, Any] | None = None
    stats:      dict[str, Any]


class QueriesResponse(BaseModel):
    engine:    str
    count:     int
    queries:   list[dict[str, Any]]
    timestamp: datetime


class DetectionsResponse(BaseModel):
    engine:     str
    count:      int
    detections: list[dict[str, Any]]
    timestamp:  datetime

class StatusUpdateRequest(BaseModel):
    status: DetectionStatus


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


def create_app(db: DnsDatabase, collector: CollectorState | None = None) -> FastAPI:
    app = FastAPI(
        title       = "REXDR - DNS Behavioral Intelligence",
        description = "DNS Behavioral Intelligence engine API",
        version     = VERSION,
        docs_url    = "/docs",
        redoc_url   = "/redoc",
    )
    app.add_middleware(ServiceAuthMiddleware, service="dns")

    # v2: no CORS - the browser reaches engines only through the same-origin nginx gateway.

    manager = ConnectionManager()
    app.state.ws_manager = manager
    app.state.db = db

    @app.get("/health", response_model=HealthResponse, tags=["Platform"])
    async def health() -> HealthResponse:
        db_healthy = db.is_healthy()
        stats = db.get_stats() if db_healthy else {}
        return HealthResponse(
            status     = "healthy" if db_healthy else "degraded",
            engine     = EngineID.DNS.value,
            version    = VERSION,
            timestamp  = datetime.now(timezone.utc),
            db_healthy = db_healthy,
            collector  = collector.as_dict() if collector else None,
            stats      = stats,
        )

    @app.get("/queries", response_model=QueriesResponse, tags=["Queries"])
    async def get_queries(limit: int = Query(100, ge=1, le=MAX_ROWS)) -> QueriesResponse:
        queries = db.get_recent_queries(limit=limit)
        return QueriesResponse(
            engine    = EngineID.DNS.value,
            count     = len(queries),
            queries   = queries,
            timestamp = datetime.now(timezone.utc),
        )

    @app.get("/detections", response_model=DetectionsResponse, tags=["Detections"])
    async def get_detections(limit: int = Query(50, ge=1, le=MAX_ROWS), severity: str | None = None) -> DetectionsResponse:

        severity_filter = None
        if severity:
            try:
                severity_filter = AlertSeverity(severity.lower())
            except ValueError:
                raise HTTPException(status_code=400, detail=f"Invalid severity: {severity}.")

        detections = db.get_recent_detections(limit=limit, severity=severity_filter)
        return DetectionsResponse(
            engine     = EngineID.DNS.value,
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

    @app.get("/stats", response_model=StatsResponse, tags=["Platform"])
    async def get_stats() -> StatsResponse:
        return StatsResponse(
            engine    = EngineID.DNS.value,
            stats     = db.get_stats(),
            timestamp = datetime.now(timezone.utc),
        )

    @app.get("/info", tags=["Platform"])
    async def get_info() -> dict:
        return {
            "platform": METADATA["name"],
            "engine":   EngineID.DNS.value,
            "version":  VERSION,
            "port":     settings.api_port,
        }

    @app.websocket("/ws/queries")
    async def websocket_queries(websocket: WebSocket) -> None:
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