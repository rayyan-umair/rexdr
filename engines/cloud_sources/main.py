"""
rexdr - Cloud and Identity Sources
main.py - Service entry point, collection loop and API

Author  : Rayyan Umair
Date    : 2026-12-08
Updated : 2026-12-14 - The audit webhook answers 400 to a body that is not JSON,
          and compares tokens as bytes (no 500 on unusual characters).
Purpose : Runs every configured collector on a schedule with persisted
          cursors, turns records into detections, keeps posture facts for
          the assurance service, and receives Kubernetes audit events by
          webhook. Exposes /detections in the same shape as the v1 engines,
          plus /posture and /sources.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"The perimeter moved. The evidence has to follow it."

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import asyncio
import hmac
import json
import logging
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

# -- Third Party -------------------------------------------------------------
import uvicorn
from fastapi import Depends, HTTPException, Request

# -- Internal ----------------------------------------------------------------
from cloud_sources import detections as rules
from cloud_sources.collectors import CloudTrailCollector, EntraCollector, FileTail
from cloud_sources.config import settings
from rexdr_core.database import BaseDatabase
from rexdr_core.detection_store import DetectionStore, mount_detection_routes
from rexdr_core.identity import EngineID
from rexdr_core.security import Principal, get_principal
from rexdr_core.service_app import create_service_app

# ============================================================================

logging.basicConfig(level=settings.log_level, format=settings.log_format)
logger = logging.getLogger(__name__)


class CloudDatabase(BaseDatabase):

    def __init__(self, data_dir: Path) -> None:
        super().__init__(engine_id=EngineID.CLOUD_SOURCES, data_dir=data_dir)

    def schema_init(self) -> None:
        self.conn.execute("CREATE TABLE IF NOT EXISTS cursors (source VARCHAR PRIMARY KEY, cursor VARCHAR, "
                          "last_success TIMESTAMPTZ, last_error VARCHAR, records BIGINT DEFAULT 0)")
        self.conn.execute("CREATE TABLE IF NOT EXISTS posture (key VARCHAR PRIMARY KEY, value VARCHAR, "
                          "updated_at TIMESTAMPTZ)")

    def cursor(self, source: str) -> str | None:
        row = self.query_one("SELECT cursor FROM cursors WHERE source = ?", [source])
        return row[0] if row else None

    def save(self, source: str, cursor: str | None, count: int, error: str | None = None) -> None:
        now = datetime.now(timezone.utc)
        self.execute("""INSERT INTO cursors VALUES (?, ?, ?, ?, ?) ON CONFLICT (source) DO UPDATE SET
                        cursor = COALESCE(EXCLUDED.cursor, cursors.cursor),
                        last_success = COALESCE(EXCLUDED.last_success, cursors.last_success),
                        last_error = EXCLUDED.last_error, records = cursors.records + EXCLUDED.records""",
                     [source, cursor, None if error else now, error, count])

    def set_posture(self, facts: dict) -> None:
        for key, value in facts.items():
            if value is not None:
                self.execute("INSERT INTO posture VALUES (?, ?, ?) ON CONFLICT (key) DO UPDATE SET "
                             "value = EXCLUDED.value, updated_at = EXCLUDED.updated_at",
                             [key, json.dumps(value), datetime.now(timezone.utc)])

    def posture(self) -> dict:
        return {r["key"]: json.loads(r["value"]) for r in self.query_dicts("SELECT key, value FROM posture")}

    def sources(self) -> list[dict]:
        return self.query_dicts("SELECT * FROM cursors ORDER BY source")


db = CloudDatabase(settings.data_dir)
store = DetectionStore(db, EngineID.CLOUD_SOURCES.value)
collectors = [EntraCollector(), CloudTrailCollector(),
              FileTail("suricata", settings.suricata_eve_path),
              FileTail("zeek_conn", settings.zeek_log_dir / "conn.log")]
last_k8s_event: dict[str, datetime | None] = {"at": None}


def analyse(source: str, records: list[dict]) -> list[dict]:
    if source == "entra_id":
        return rules.mfa_fatigue(records, settings.mfa_fatigue_threshold, settings.mfa_fatigue_window_minutes)
    if source == "aws_cloudtrail":
        return rules.cloudtrail(records)
    if source == "suricata":
        return rules.suricata(records)
    if source == "zeek_conn":
        return rules.zeek_long_connections(records, settings.zeek_long_connection_hours)
    if source == "kubernetes":
        return rules.kubernetes(records)
    return []


def store_candidates(candidates: list[dict]) -> int:
    created = 0
    for c in candidates:
        if store.record(c["code"], c["severity"], c["title"], c["description"], c["entity_id"], c["entity_type"],
                        c["technique"], c["tactic"], c.get("evidence"), c.get("when")):
            created += 1
    return created


async def collection_loop() -> None:
    while True:
        for collector in collectors:
            if not collector.configured():
                continue
            try:
                records, posture, cursor = await collector.collect(db.cursor(collector.name))
                created = store_candidates(analyse(collector.name, records))
                db.set_posture(posture)
                db.save(collector.name, cursor, len(records))
                if created:
                    logger.info("Detections created - source=%s count=%d", collector.name, created)
            except Exception as e:
                logger.warning("Collector failed - source=%s error=%s", collector.name, str(e))
                db.save(collector.name, None, 0, error=str(e)[:500])
        await asyncio.sleep(settings.poll_seconds)


@asynccontextmanager
async def lifespan(app):
    db.connect()
    store.schema_init()
    task = asyncio.create_task(collection_loop())
    yield
    task.cancel()
    db.close()


def create_app():
    app = create_service_app(EngineID.CLOUD_SOURCES, settings.rexdr_version,
                             health_probe=lambda: {"db_healthy": db.is_healthy(), "stats": store.stats()},
                             description="Entra ID, AWS CloudTrail, Kubernetes audit, Zeek and Suricata.")
    mount_detection_routes(app, store)

    @app.get("/posture", tags=["Posture"])
    async def posture(principal: Principal = Depends(get_principal)) -> dict:
        facts = db.posture()
        seen = last_k8s_event["at"]
        facts["k8s_audit_receiving"] = bool(seen and datetime.now(timezone.utc) - seen < timedelta(hours=1)) \
            if settings.k8s_webhook_token else None
        return facts

    @app.get("/sources", tags=["Sources"])
    async def sources(principal: Principal = Depends(get_principal)) -> dict:
        state = {s["source"]: s for s in db.sources()}
        return {"sources": [{"source": c.name, "configured": c.configured(), **state.get(c.name, {})}
                            for c in collectors]
                + [{"source": "kubernetes", "configured": bool(settings.k8s_webhook_token),
                    "last_success": last_k8s_event["at"]}]}

    @app.post("/ingest/k8s-audit", tags=["Ingest"])
    async def k8s_audit(request: Request) -> dict:
        """Kubernetes API server audit webhook (audit.k8s.io/v1 EventList)."""
        supplied = request.headers.get("Authorization", "").removeprefix("Bearer ").strip()
        if not settings.k8s_webhook_token or not hmac.compare_digest(
                supplied.encode(), settings.k8s_webhook_token.encode()):
            raise HTTPException(status_code=401, detail="Invalid webhook token.")
        try:
            body = await request.json()
        except ValueError:
            raise HTTPException(status_code=400, detail="Expected an audit.k8s.io/v1 EventList as JSON.")
        items = body.get("items", []) if isinstance(body, dict) else []
        last_k8s_event["at"] = datetime.now(timezone.utc)
        created = store_candidates(analyse("kubernetes", items))
        return {"received": len(items), "detections": created}

    return app


def main() -> None:
    app = create_app()
    app.router.lifespan_context = lifespan
    uvicorn.run(app, host=settings.api_host, port=settings.api_port, workers=1, log_level=settings.log_level.lower())


if __name__ == "__main__":
    main()
