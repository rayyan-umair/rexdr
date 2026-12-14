"""
rexdr - Shared Core
service_app.py - Standard FastAPI application factory for v2 services

Author  : Rayyan Umair
Date    : 2026-12-08
Purpose : Builds the FastAPI app every REXDR v2 control-plane service
          starts from: hardened response headers, a request id on every
          response, consistent JSON errors, and the /health and /info
          endpoints the gateway, Compose and Helm probe. Services add
          their own routers on top; none of them re-implement this.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Every service should feel like the same product."

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import logging
import time
import uuid
from typing import Callable

# -- Third Party -------------------------------------------------------------
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

# -- Internal ----------------------------------------------------------------
from rexdr_core.identity import ENGINE_DISPLAY_NAMES, METADATA, EngineID
from rexdr_core.security import utcnow

# ============================================================================

logger = logging.getLogger(__name__)

SECURITY_HEADERS = {
    "X-Content-Type-Options":  "nosniff",
    "X-Frame-Options":         "DENY",
    "Referrer-Policy":         "no-referrer",
    "Cache-Control":           "no-store",
    "Permissions-Policy":      "camera=(), microphone=(), geolocation=()",
}


def create_service_app(
    engine_id: EngineID,
    version: str,
    health_probe: Callable[[], dict] | None = None,
    description: str = "",
) -> FastAPI:
    """
    Create a FastAPI app with REXDR's standard middleware and probes.

    health_probe returns a dict merged into /health - for example
    {"db_healthy": True, "chain_intact": True}. A probe that raises marks
    the service degraded instead of crashing the health endpoint.
    """
    started = time.monotonic()
    app = FastAPI(
        title=f"REXDR {ENGINE_DISPLAY_NAMES[engine_id]}",
        version=version,
        description=description,
        docs_url="/docs",
        redoc_url=None,
    )

    @app.middleware("http")
    async def _standard_headers(request: Request, call_next):
        request_id = request.headers.get("X-Request-ID") or uuid.uuid4().hex
        request.state.request_id = request_id
        response = await call_next(request)
        response.headers["X-Request-ID"] = request_id
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        return response

    @app.exception_handler(Exception)
    async def _unhandled(request: Request, exc: Exception):
        request_id = getattr(request.state, "request_id", "-")
        logger.exception("Unhandled error - path=%s request_id=%s", request.url.path, request_id)
        return JSONResponse(
            status_code=500,
            content={"detail": "Internal error. Quote this request id to support.", "request_id": request_id},
        )

    @app.get("/health", tags=["Platform"])
    async def health() -> dict:
        body = {
            "status":    "healthy",
            "engine":    engine_id.value,
            "version":   version,
            "timestamp": utcnow().isoformat(),
            "uptime_s":  round(time.monotonic() - started, 1),
        }
        if health_probe:
            try:
                probe = health_probe()
                body.update(probe)
                if probe.get("db_healthy") is False or probe.get("degraded"):
                    body["status"] = "degraded"
            except Exception as e:  # pragma: no cover - defensive
                body["status"] = "degraded"
                body["probe_error"] = str(e)
        return body

    @app.get("/info", tags=["Platform"])
    async def info() -> dict:
        return {
            "engine":       engine_id.value,
            "display_name": ENGINE_DISPLAY_NAMES[engine_id],
            "version":      version,
            "platform":     METADATA["name"],
            "edition":      METADATA.get("edition"),
            "author":       METADATA["author"],
        }

    return app
