"""
rexdr - Shared Core
engine_api.py - Read-only client for detection engine APIs

Author  : Rayyan Umair
Date    : 2026-12-08
Purpose : Lets control-plane services read from the v1 detection engines
          over HTTP - the same service boundary the SIEM engine uses,
          because DuckDB offers no safe multi-process read path. Every call
          is best-effort: an engine that is down yields None, and the caller
          records that as "no evidence" rather than as a pass.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Absence of evidence is recorded as exactly that."

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import logging
from typing import Any

# -- Third Party -------------------------------------------------------------
import httpx

# ============================================================================

logger = logging.getLogger(__name__)

# The most rows any engine returns in one answer. Every engine's API uses this as
# its limit's upper bound, and every reader asks for at most this many: a reader
# asking for more is refused, and its control test then reports "no data".
MAX_ROWS = 5000

# Default in-network base URLs. Host-networked engines are reached through
# the Docker host gateway, exactly as nginx reaches them.
DEFAULT_ENGINE_URLS: dict[str, str] = {
    "windows_event":   "http://windows-event:8000",
    "network_flow":    "http://host.docker.internal:8001",
    "siem":            "http://siem:8002",
    "dns":             "http://host.docker.internal:8003",
    "identity":        "http://identity:8004",
    "response":        "http://response:8005",
    "asset_discovery": "http://host.docker.internal:8006",
    "vulnerability":   "http://vulnerability:8007",
    "entity_store":    "http://entity-store:8008",
    "cloud_sources":   "http://cloud-sources:8014",
    "intel":           "http://intel:8015",
}


class EngineAPI:
    """Thin async reader over the engine APIs."""

    def __init__(self, urls: dict[str, str] | None = None, timeout: float = 10.0,
                 headers: dict[str, str] | None = None) -> None:
        self.urls = {**DEFAULT_ENGINE_URLS, **(urls or {})}
        self.timeout = timeout
        self.headers = headers or {}

    async def get(self, engine: str, path: str, params: dict[str, Any] | None = None) -> dict | None:
        base = self.urls.get(engine)
        if not base:
            logger.warning("Unknown engine requested - engine=%s", engine)
            return None
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                response = await client.get(f"{base}{path}", params=params, headers=self.headers)
                response.raise_for_status()
                return response.json()
        except (httpx.HTTPError, httpx.InvalidURL, ValueError) as e:
            logger.info("Engine read failed - engine=%s path=%s error=%s", engine, path, str(e))
            return None

    async def post(self, engine: str, path: str, body: dict | None = None) -> dict | None:
        base = self.urls.get(engine)
        if not base:
            return None
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                response = await client.post(f"{base}{path}", json=body or {}, headers=self.headers)
                response.raise_for_status()
                return response.json()
        except (httpx.HTTPError, httpx.InvalidURL, ValueError) as e:
            logger.info("Engine write failed - engine=%s path=%s error=%s", engine, path, str(e))
            return None

    async def detections(self, engine: str, limit: int = 500) -> list[dict]:
        data = await self.get(engine, "/detections", {"limit": limit})
        return (data or {}).get("detections", [])
