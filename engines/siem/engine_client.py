"""
rexdr - SIEM Correlation Engine
engine_client.py - HTTP client for querying other engines' detections

Author  : Rayyan Umair
Date    : 2026-06-23
Updated : 2026-12-08 - REXDR v2: polls the engines with the internal service
          token, because engine APIs now refuse anonymous callers.
Purpose : Replaces direct DuckDB ATTACH access to other engines'
          database files. DuckDB enforces a single writer per file
          and does not support safe multi-process read access to a
          file another process holds open for writing - this is a
          hard platform constraint, not a configuration issue, and it
          is exactly the same constraint that required EntityStore to
          become its own service. SIEM now queries each engine's
          existing REST API instead of reaching into its private
          storage directly - the correct service boundary.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Context is the only defense."

--- Part of the REXDR platform. ---
"""

# -- Standard Library --------------------------------------------------------
import logging

# -- Third Party -------------------------------------------------------------
import httpx

# -- Internal ----------------------------------------------------------------
from rexdr_core.security import internal_headers

# ============================================================================

logger = logging.getLogger(__name__)

# Engine name -> base URL. These are Docker Compose service names on the
# shared rexdr_internal bridge network, resolved via Docker's embedded DNS.
ENGINE_BASE_URLS = {
    "windows_event":   "http://windows-event:8000",
    "network_flow":    "http://host.docker.internal:8001",
    "dns":             "http://host.docker.internal:8003",
    "identity":        "http://identity:8004",
    "asset_discovery": "http://host.docker.internal:8006",
    "vulnerability":   "http://vulnerability:8007",
}


class EngineClient:
    """
    Queries every other engine's /detections REST endpoint and merges
    the results. This is the replacement for the DuckDB ATTACH pattern -
    same purpose (give SIEM visibility into every engine's open
    detections), different transport (HTTP instead of direct file access).
    """

    def __init__(self, timeout: float = 8.0) -> None:
        self.timeout = timeout
        self._client = httpx.Client(timeout=timeout, headers=internal_headers("siem"))

    def close(self) -> None:
        self._client.close()

    # -------------------------------------------------------------------------
    # Cross-engine detection fetching
    # -------------------------------------------------------------------------

    def recent_detections(self, window_minutes: int, limit_per_engine: int = 500) -> dict[str, list[dict]]:
        """
        Every open detection from the window, grouped by entity and oldest
        first. Each engine is asked once per correlation pass, not once per
        entity. An engine that does not answer is skipped.
        """
        by_entity: dict[str, list[dict]] = {}

        for engine_name, base_url in ENGINE_BASE_URLS.items():
            try:
                resp = self._client.get(f"{base_url}/detections", params={"limit": limit_per_engine})
                resp.raise_for_status()
                detections = resp.json().get("detections", [])
            except Exception as e:
                logger.warning("Could not fetch detections - engine=%s error=%s", engine_name, str(e))
                continue

            for d in detections:
                if d.get("entity_id") and d.get("status") == "open" \
                        and self._within_window(d.get("timestamp"), window_minutes):
                    by_entity.setdefault(d["entity_id"], []).append(d)

        for detections in by_entity.values():
            detections.sort(key=lambda d: d["timestamp"])
        return by_entity

    # -------------------------------------------------------------------------
    # Internal
    # -------------------------------------------------------------------------

    def _within_window(self, timestamp_str: str | None, window_minutes: int) -> bool:
        """Check if a detection's timestamp falls within the correlation window."""
        if not timestamp_str:
            return False

        from datetime import datetime, timezone

        try:
            ts = datetime.fromisoformat(timestamp_str.replace("Z", "+00:00"))
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)
        except (ValueError, AttributeError):
            return False

        now = datetime.now(timezone.utc)
        elapsed_minutes = (now - ts).total_seconds() / 60.0
        return 0 <= elapsed_minutes <= window_minutes