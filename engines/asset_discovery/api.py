"""
rexdr - Network Discovery Engine
api.py - FastAPI REST and WebSocket API for the Asset Discovery engine

Author  : Rayyan Umair
Date    : 2026-06-19
Updated : 2026-12-08 - REXDR v2: every route now needs a session or the
          internal service token (ServiceAuthMiddleware); only /health and
          /info stay public.
Purpose : Exposes the asset inventory, scan history, and detections
          to the REXDR frontend. The WebSocket stream pushes newly
          discovered assets to the frontend in real time.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Map the terrain before the enemy does."

--- Part of the REXDR platform. ---
"""

# -- Standard Library --------------------------------------------------------
import asyncio
import logging
from datetime import datetime, timezone
from typing import Any

# -- Third Party -------------------------------------------------------------
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, HTTPException
from pydantic import BaseModel

# -- Internal ----------------------------------------------------------------
from rexdr_core.identity import METADATA, VERSION, EngineID
from rexdr_core.schemas import AlertSeverity, DetectionStatus
from rexdr_core.security import ServiceAuthMiddleware
from asset_discovery.config import settings
from asset_discovery.database import AssetDiscoveryDatabase

# ============================================================================

logger = logging.getLogger(__name__)


class HealthResponse(BaseModel):
    status:     str
    engine:     str
    version:    str
    timestamp:  datetime
    db_healthy: bool
    stats:      dict[str, Any]


class AssetsResponse(BaseModel):
    engine:    str
    count:     int
    assets:    list[dict[str, Any]]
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


def create_app(db: AssetDiscoveryDatabase) -> FastAPI:
    app = FastAPI(
        title       = "REXDR - Network Discovery",
        description = "Network Discovery engine API",
        version     = VERSION,
        docs_url    = "/docs",
        redoc_url   = "/redoc",
    )
    app.add_middleware(ServiceAuthMiddleware)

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
            engine     = EngineID.ASSET_DISCOVERY.value,
            version    = VERSION,
            timestamp  = datetime.now(timezone.utc),
            db_healthy = db_healthy,
            stats      = stats,
        )

    @app.get("/assets", response_model=AssetsResponse, tags=["Assets"])
    async def get_assets() -> AssetsResponse:
        """Get the full current network asset inventory."""
        assets = db.get_all_assets()
        return AssetsResponse(
            engine    = EngineID.ASSET_DISCOVERY.value,
            count     = len(assets),
            assets    = assets,
            timestamp = datetime.now(timezone.utc),
        )

    @app.get("/assets/{ip_address}", tags=["Assets"])
    async def get_asset(ip_address: str) -> dict:
        """Get a single asset by IP address."""
        asset = db.get_asset(ip_address)
        if not asset:
            raise HTTPException(status_code=404, detail=f"Asset {ip_address} not found.")
        return asset

    @app.get("/detections", response_model=DetectionsResponse, tags=["Detections"])
    async def get_detections(limit: int = 50, severity: str | None = None) -> DetectionsResponse:
        if limit > 500:
            raise HTTPException(status_code=400, detail="Limit cannot exceed 500.")

        severity_filter = None
        if severity:
            try:
                severity_filter = AlertSeverity(severity.lower())
            except ValueError:
                raise HTTPException(status_code=400, detail=f"Invalid severity: {severity}.")

        detections = db.get_recent_detections(limit=limit, severity=severity_filter)
        return DetectionsResponse(
            engine     = EngineID.ASSET_DISCOVERY.value,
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
            engine    = EngineID.ASSET_DISCOVERY.value,
            stats     = db.get_stats(),
            timestamp = datetime.now(timezone.utc),
        )

    @app.get("/info", tags=["Platform"])
    async def get_info() -> dict:
        return {
            "platform": METADATA["name"],
            "engine":   EngineID.ASSET_DISCOVERY.value,
            "version":  VERSION,
            "port":     settings.api_port,
        }

    @app.websocket("/ws/assets")
    async def websocket_assets(websocket: WebSocket) -> None:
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