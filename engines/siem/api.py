"""
rexdr - SIEM Correlation Engine
api.py - FastAPI REST and WebSocket API for the SIEM engine

Author  : Rayyan Umair
Date    : 2026-06-15
Updated : 2026-12-08 - REXDR v2: rule listing reports unsupported rules,
          /rules/validate compiles a candidate rule without loading it,
          /replay/events replays supplied events in memory, and /replay only
          reads files inside the replay directory.
          Every route now needs a session or the internal service token
          (ServiceAuthMiddleware); only /health and /info stay public.
Purpose : Exposes Sigma matches, attack chains, and replay functionality
          to the REXDR frontend and other engines. The WebSocket stream
          pushes live attack chains to the frontend the moment they are
          formed by the correlation engine - this is the highest-value
          real-time signal in the entire platform.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Context is the only defense."

--- Part of the REXDR platform. ---
"""

# -- Standard Library --------------------------------------------------------
import asyncio
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# -- Third Party -------------------------------------------------------------
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, HTTPException, Query
from pydantic import BaseModel

# -- Internal ----------------------------------------------------------------
from siem.ai_endpoint import router as ai_router
from rexdr_core.engine_api import MAX_ROWS
from rexdr_core.detection_store import DetectionStore, mount_detection_routes
from rexdr_core.identity import METADATA, VERSION, EngineID
from rexdr_core.security import ServiceAuthMiddleware
from siem.config import settings
from siem.database import SiemDatabase
from siem.replay import ReplayEngine
from siem.sigma_engine import SigmaEngine

# ============================================================================

logger = logging.getLogger(__name__)

# ============================================================================
# Response models
# ============================================================================

class HealthResponse(BaseModel):
    status:      str
    engine:      str
    version:     str
    timestamp:   datetime
    db_healthy:  bool
    rule_count:  int
    stats:       dict[str, Any]


class ChainsResponse(BaseModel):
    engine:    str
    count:     int
    chains:    list[dict[str, Any]]
    timestamp: datetime

class LinkCaseFileRequest(BaseModel):
    case_file_id: str

class ResolveChainRequest(BaseModel):
    case_file_id: str | None = None

class ReplayResponse(BaseModel):
    events_processed: int
    total_matches:    int
    matches_by_rule:  dict[str, int]


class StatsResponse(BaseModel):
    engine:    str
    stats:     dict[str, Any]
    timestamp: datetime


# ============================================================================
# WebSocket connection manager
# ============================================================================

class ConnectionManager:
    """Manages active WebSocket connections to the SIEM engine."""

    def __init__(self) -> None:
        self.active_connections: list[WebSocket] = []

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        self.active_connections.append(websocket)
        logger.info(
            "WebSocket client connected - total=%d",
            len(self.active_connections),
        )

    def disconnect(self, websocket: WebSocket) -> None:
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)
        logger.info(
            "WebSocket client disconnected - total=%d",
            len(self.active_connections),
        )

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
# App factory
# ============================================================================

def create_app(
    db: SiemDatabase,
    sigma_engine: SigmaEngine,
    replay_engine: ReplayEngine,
    detections: DetectionStore,
) -> FastAPI:
    """Create and configure the FastAPI application for the SIEM engine."""

    app = FastAPI(
        title       = "REXDR - SIEM Correlation Engine",
        description = "Cross-engine attack chain correlation and Sigma matching",
        version     = VERSION,
        docs_url    = "/docs",
        redoc_url   = "/redoc",
    )
    app.add_middleware(ServiceAuthMiddleware, service="siem")

    # v2: no CORS - the browser reaches engines only through the same-origin nginx gateway.

    app.include_router(ai_router)

    manager = ConnectionManager()
    app.state.ws_manager = manager
    app.state.db = db

    # -------------------------------------------------------------------------
    # Health
    # -------------------------------------------------------------------------

    @app.get("/health", response_model=HealthResponse, tags=["Platform"])
    async def health() -> HealthResponse:
        """Health check endpoint for Docker."""
        db_healthy = db.is_healthy()
        stats = db.get_stats() if db_healthy else {}

        return HealthResponse(
            status      = "healthy" if db_healthy else "degraded",
            engine      = EngineID.SIEM.value,
            version     = VERSION,
            timestamp   = datetime.now(timezone.utc),
            db_healthy  = db_healthy,
            rule_count  = sigma_engine.rule_count(),
            stats       = stats,
        )

    # -------------------------------------------------------------------------
    # Attack chains
    # -------------------------------------------------------------------------

    @app.get("/chains", response_model=ChainsResponse, tags=["Chains"])
    async def get_chains(limit: int = Query(50, ge=1, le=MAX_ROWS), active_only: bool = False) -> ChainsResponse:
        """
        Get recent cross-engine attack chains.
        Set active_only=true to get only currently active, uncontained chains.
        This is the primary REXDR output - what no single engine can produce.
        """

        chains = db.get_active_chains() if active_only else db.get_recent_chains(limit=limit)

        return ChainsResponse(
            engine    = EngineID.SIEM.value,
            count     = len(chains),
            chains    = chains,
            timestamp = datetime.now(timezone.utc),
        )

    @app.get("/chains/{chain_id}", tags=["Chains"])
    async def get_chain(chain_id: str) -> dict:
        """Get a single attack chain by ID, including its full narrative."""
        chains = db.get_recent_chains(limit=1000)
        for c in chains:
            if c.get("chain_id") == chain_id:
                return c
        raise HTTPException(status_code=404, detail=f"Chain {chain_id} not found.")

    @app.post("/chains/{chain_id}/case", tags=["Chains"])
    async def link_case_file(chain_id: str, body: LinkCaseFileRequest) -> dict:
        """Attach a case file reference to a chain. Called by the Response
        engine right after it creates a case, so the chain's case_file_id
        back-reference gets populated while the case is still open."""
        linked = db.link_case_file(chain_id, body.case_file_id)
        if not linked:
            raise HTTPException(status_code=404, detail=f"Chain {chain_id} not found.")
        return {"chain_id": chain_id, "case_file_id": body.case_file_id}

    # -------------------------------------------------------------------------
    # Detections: Sigma rule matches
    # -------------------------------------------------------------------------

    mount_detection_routes(app, detections, stats_route=False)

    # -------------------------------------------------------------------------
    # Sigma rules
    # -------------------------------------------------------------------------

    @app.get("/rules", tags=["Sigma"])
    async def get_rules() -> dict:
        """Get the count and list of currently loaded Sigma rules."""
        return {
            "rule_count": sigma_engine.rule_count(),
            "rules": [
                {"rule_id": r.rule_id, "title": r.title, "severity": r.severity.value,
                 "status": r.status, "techniques": r.techniques, "path": r.path,
                 "fingerprint": r.fingerprint}
                for r in sigma_engine.rules
            ],
            "unsupported": sigma_engine.unsupported,
        }

    @app.post("/rules/reload", tags=["Sigma"])
    async def reload_rules() -> dict:
        """Force an immediate reload of Sigma rules from disk."""
        sigma_engine.load_rules()
        return {"reloaded": True, "rule_count": sigma_engine.rule_count()}

    @app.post("/rules/validate", tags=["Sigma"])
    async def validate_rule(body: dict) -> dict:
        """Compile a candidate rule (for example an AI draft) without loading it."""
        import yaml as _yaml
        from siem.sigma_engine import SigmaCompileError, SigmaRule
        try:
            data = _yaml.safe_load(body.get("yaml", ""))
            if not isinstance(data, dict):
                return {"valid": False, "error": "Not a YAML mapping."}
            rule = SigmaRule.compile(data)
            return {"valid": True, "title": rule.title, "fields": rule.referenced_fields, "techniques": rule.techniques}
        except (SigmaCompileError, ValueError, _yaml.YAMLError) as e:
            return {"valid": False, "error": str(e)}

    # -------------------------------------------------------------------------
    # Replay
    # -------------------------------------------------------------------------

    @app.post("/replay", response_model=ReplayResponse, tags=["Replay"])
    async def run_replay(path: str | None = None) -> ReplayResponse:
        """
        Run the Sigma rules over an event log in config/replay/. Used for Sigma rule testing and demonstrations.
        Does not affect the live database.
        """
        replay_path = None
        if path:
            # v2: only files inside the replay directory may be read - v1
            # accepted any path on the container's filesystem.
            base = settings.replay_path.parent.resolve()
            replay_path = (base / Path(path).name).resolve()
            if replay_path.parent != base or len(replay_path.name) > 200:
                raise HTTPException(status_code=400, detail="Replay files must live in the replay directory.")
        if not (replay_path or settings.replay_path).is_file():
            raise HTTPException(status_code=404, detail="No such event log. Put a JSON array of events in config/replay/.")
        result = replay_engine.run_replay(path=replay_path)
        return ReplayResponse(**result)

    @app.post("/replay/events", tags=["Replay"])
    async def replay_events(events: list[dict]) -> dict:
        """Dry-run supplied events through the Sigma engine (validation runner and CI regression)."""
        if len(events) > 5000:
            raise HTTPException(status_code=413, detail="At most 5000 events per replay.")
        return replay_engine.run_events(events)

    # -------------------------------------------------------------------------
    # Stats
    # -------------------------------------------------------------------------

    @app.get("/stats", response_model=StatsResponse, tags=["Platform"])
    async def get_stats() -> StatsResponse:
        """Get engine statistics."""
        return StatsResponse(
            engine    = EngineID.SIEM.value,
            stats     = db.get_stats(),
            timestamp = datetime.now(timezone.utc),
        )

    # -------------------------------------------------------------------------
    # Platform info
    # -------------------------------------------------------------------------

    @app.get("/info", tags=["Platform"])
    async def get_info() -> dict:
        """Return platform and engine identity information."""
        return {
            "platform": METADATA["name"],
            "engine":   EngineID.SIEM.value,
            "version":  VERSION,
            "port":     settings.api_port,
        }

    # -------------------------------------------------------------------------
    # WebSocket - live chain stream
    # -------------------------------------------------------------------------

    @app.websocket("/ws/chains")
    async def websocket_chains(websocket: WebSocket) -> None:
        """
        WebSocket endpoint for live attack chain streaming.
        The moment the correlation engine forms a new chain, it is
        pushed here in real time. This is the highest-priority signal
        in the entire REXDR platform.
        """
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