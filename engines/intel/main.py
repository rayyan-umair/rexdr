"""
rexdr - Threat Intelligence
main.py - Indicator store, feed scheduler, retro-hunting and API

Author  : Rayyan Umair
Date    : 2026-12-08
Purpose : Keeps an expiring store of network indicators from MISP, OpenCTI
          and abuse.ch, and hunts for them in two places: recent telemetry
          through the DNS and network-flow engine APIs, and the engines'
          Parquet archives read directly with DuckDB. When new indicators
          arrive, history is re-hunted - a domain published today is found
          in last month's DNS logs. Matches become INTEL-001 detections on
          the internal host involved, with the historical record as evidence.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Yesterday's logs, today's knowledge."

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import asyncio
import logging
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

# -- Third Party -------------------------------------------------------------
import duckdb
import httpx
import uvicorn
from fastapi import Depends, HTTPException, Query
from pydantic import BaseModel, Field

# -- Internal ----------------------------------------------------------------
from intel import feeds
from rexdr_core.database import BaseDatabase
from rexdr_core.detection_store import DetectionStore, mount_detection_routes
from rexdr_core.engine_api import EngineAPI
from rexdr_core.identity import EngineID
from rexdr_core.security import Principal, Role, get_principal, internal_headers, require_roles
from rexdr_core.service_app import create_service_app
from rexdr_core.settings import BaseEngineSettings

# ============================================================================


class IntelSettings(BaseEngineSettings):
    engine_id: EngineID = EngineID.INTEL
    api_port: int = 8015
    feed_interval_minutes: int = Field(default=60)
    hunt_interval_minutes: int = Field(default=15)
    indicator_ttl_days: int = Field(default=30)
    abusech_enabled: bool = Field(default=True)
    abusech_auth_key: str = Field(default="", description="abuse.ch Auth-Key (required by some endpoints)")
    misp_url: str = Field(default="")
    misp_api_key: str = Field(default="")
    opencti_url: str = Field(default="")
    opencti_token: str = Field(default="")
    archive_glob_dir: Path = Field(default=Path("/data/archive"))


settings = IntelSettings()
logging.basicConfig(level=settings.log_level, format=settings.log_format)
logger = logging.getLogger(__name__)


class IntelDatabase(BaseDatabase):

    def __init__(self, data_dir: Path) -> None:
        super().__init__(engine_id=EngineID.INTEL, data_dir=data_dir)

    def schema_init(self) -> None:
        self.conn.execute("""CREATE TABLE IF NOT EXISTS indicators (
            value VARCHAR NOT NULL, type VARCHAR NOT NULL, source VARCHAR NOT NULL, confidence INTEGER,
            tags VARCHAR, first_seen TIMESTAMPTZ NOT NULL, last_seen TIMESTAMPTZ NOT NULL,
            expires_at TIMESTAMPTZ NOT NULL, hunted_at TIMESTAMPTZ, PRIMARY KEY (value, source))""")
        self.conn.execute("""CREATE TABLE IF NOT EXISTS feeds (name VARCHAR PRIMARY KEY, enabled BOOLEAN,
            last_success TIMESTAMPTZ, last_error VARCHAR, indicators INTEGER DEFAULT 0)""")

    def upsert(self, items: list[feeds.Indicator], ttl_days: int) -> int:
        now = datetime.now(timezone.utc)
        new = 0
        for i in items:
            exists = self.query_one("SELECT 1 FROM indicators WHERE value = ? AND source = ?", [i.value, i.source])
            if exists:
                self.execute("UPDATE indicators SET last_seen = ?, expires_at = ? WHERE value = ? AND source = ?",
                             [now, now + timedelta(days=ttl_days), i.value, i.source])
            else:
                new += 1
                self.execute("INSERT INTO indicators VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)",
                             [i.value, i.type, i.source, i.confidence, ",".join(i.tags), now, now,
                              now + timedelta(days=ttl_days)])
        return new

    def feed_status(self, name: str, enabled: bool, count: int, error: str | None) -> None:
        now = datetime.now(timezone.utc)
        self.execute("""INSERT INTO feeds VALUES (?, ?, ?, ?, ?) ON CONFLICT (name) DO UPDATE SET
            enabled = EXCLUDED.enabled, last_success = COALESCE(EXCLUDED.last_success, feeds.last_success),
            last_error = EXCLUDED.last_error, indicators = CASE WHEN EXCLUDED.last_error IS NULL
            THEN EXCLUDED.indicators ELSE feeds.indicators END""",
                     [name, enabled, None if error else now, error, count])

    def active(self, kinds: tuple[str, ...] = ("ip", "domain")) -> dict[str, dict]:
        rows = self.query_dicts(f"SELECT * FROM indicators WHERE expires_at > now() AND type IN "
                                f"({', '.join('?' for _ in kinds)})", list(kinds))
        return {r["value"].lower(): r for r in rows}

    def unhunted(self) -> int:
        return int(self.query_one("SELECT COUNT(*) FROM indicators WHERE hunted_at IS NULL")[0])

    def mark_hunted(self) -> None:
        self.execute("UPDATE indicators SET hunted_at = now() WHERE hunted_at IS NULL")


db = IntelDatabase(settings.data_dir)
store = DetectionStore(db, EngineID.INTEL.value, dedup_minutes=24 * 60)
engines = EngineAPI(headers=internal_headers("intel"))


def configured_feeds() -> list[tuple[str, object]]:
    out = []
    if settings.abusech_enabled:
        out += [("abuse.ch Feodo Tracker", lambda c: feeds.abusech_feodo(c, settings.abusech_auth_key or None)),
                ("abuse.ch URLhaus", lambda c: feeds.abusech_urlhaus(c, settings.abusech_auth_key or None))]
    if settings.misp_url and settings.misp_api_key:
        out.append(("MISP", lambda c: feeds.misp(c, settings.misp_url, settings.misp_api_key)))
    if settings.opencti_url and settings.opencti_token:
        out.append(("OpenCTI", lambda c: feeds.opencti(c, settings.opencti_url, settings.opencti_token)))
    return out


async def refresh_feeds() -> int:
    total_new = 0
    async with httpx.AsyncClient(timeout=60.0) as client:
        for name, fetch in configured_feeds():
            try:
                items = await fetch(client)
                total_new += db.upsert(items, settings.indicator_ttl_days)
                db.feed_status(name, True, len(items), None)
            except Exception as e:
                logger.warning("Feed refresh failed - feed=%s error=%s", name, str(e))
                db.feed_status(name, True, 0, str(e)[:300])
    return total_new


def _match(indicators: dict[str, dict], value: str | None) -> dict | None:
    if not value:
        return None
    value = value.lower().rstrip(".")
    if value in indicators:
        return indicators[value]
    parts = value.split(".")          # parent-domain match: a.b.evil.com hits evil.com
    for i in range(1, len(parts) - 1):
        hit = indicators.get(".".join(parts[i:]))
        if hit and hit["type"] == "domain":
            return hit
    return None


def _record(hit: dict, host: str, observed: str, seen_at, where: str) -> bool:
    return bool(store.record(
        "INTEL-001", "high" if (hit.get("confidence") or 0) >= 80 else "medium",
        f"Threat intel match: {hit['value']}",
        f"{host} contacted {observed}, listed by {hit['source']} ({hit.get('tags') or 'no tags'}). Found in {where}.",
        host, "ip_address", "T1071", "Command and Control",
        [{"indicator": hit["value"], "source": hit["source"], "observed": observed, "seen_at": str(seen_at), "where": where}]))


async def hunt(retro: bool) -> dict:
    """Hunt recent telemetry via engine APIs; when retro, also scan Parquet archives."""
    indicators = db.active()
    if not indicators:
        return {"matches": 0, "indicators": 0}
    matches = 0
    dns = await engines.get("dns", "/queries", {"limit": 5000}) or {}
    for q in dns.get("queries", []):
        hit = _match(indicators, q.get("query_name"))
        if hit and _record(hit, q.get("source_ip", "unknown"), q.get("query_name"), q.get("timestamp"), "recent DNS"):
            matches += 1
    flows = await engines.get("network_flow", "/flows", {"limit": 5000}) or {}
    for f in flows.get("flows", []):
        hit = _match(indicators, f.get("dst_ip"))
        if hit and _record(hit, f.get("src_ip", "unknown"), f.get("dst_ip"), f.get("start_time"), "recent flows"):
            matches += 1
    if retro:
        matches += await asyncio.to_thread(hunt_archives, indicators)
        db.mark_hunted()
    return {"matches": matches, "indicators": len(indicators)}


def hunt_archives(indicators: dict[str, dict]) -> int:
    """Join archived DNS and flow Parquet files against the indicator set in DuckDB."""
    base = settings.archive_glob_dir
    if not base.exists():
        return 0
    con = duckdb.connect()
    con.execute("CREATE TABLE ioc (value VARCHAR)")
    con.executemany("INSERT INTO ioc VALUES (?)", [[v] for v in indicators])
    matches = 0
    jobs = [("dns_queries_*.parquet", "SELECT host, observed, timestamp FROM (SELECT source_ip AS host, "
             "lower(rtrim(query_name, '.')) AS observed, timestamp FROM read_parquet(?)) q WHERE EXISTS "
             "(SELECT 1 FROM ioc WHERE q.observed = ioc.value OR q.observed LIKE '%.' || ioc.value)"),
            ("flow_records_*.parquet", "SELECT src_ip AS host, dst_ip AS observed, start_time AS timestamp FROM "
             "read_parquet(?) WHERE dst_ip IN (SELECT value FROM ioc)")]
    for pattern, sql in jobs:
        files = [str(p) for p in base.rglob(pattern)]
        if not files:
            continue
        try:
            file_list = "[" + ", ".join("'" + f.replace("'", "''") + "'" for f in files) + "]"
            for host, observed, ts in con.execute(sql.replace("read_parquet(?)", f"read_parquet({file_list})")).fetchall():
                hit = _match(indicators, observed)
                if hit and _record(hit, host, observed, ts, "archived telemetry"):
                    matches += 1
        except duckdb.Error as e:
            logger.warning("Archive hunt failed - pattern=%s error=%s", pattern, str(e))
    con.close()
    return matches


async def loop() -> None:
    last_feed = datetime.min.replace(tzinfo=timezone.utc)
    while True:
        try:
            if datetime.now(timezone.utc) - last_feed >= timedelta(minutes=settings.feed_interval_minutes):
                new = await refresh_feeds()
                last_feed = datetime.now(timezone.utc)
                logger.info("Feeds refreshed - new_indicators=%d", new)
            result = await hunt(retro=db.unhunted() > 0)
            if result["matches"]:
                logger.info("Hunt found matches - %s", result)
        except Exception:
            logger.exception("Intel loop failed")
        await asyncio.sleep(settings.hunt_interval_minutes * 60)


class IndicatorIn(BaseModel):
    value: str = Field(..., min_length=3, max_length=2048)
    tags: list[str] = Field(default_factory=list)
    confidence: int = Field(default=70, ge=0, le=100)


@asynccontextmanager
async def lifespan(app):
    db.connect()
    store.schema_init()
    task = asyncio.create_task(loop())
    yield
    task.cancel()
    db.close()


def create_app():
    app = create_service_app(EngineID.INTEL, settings.rexdr_version,
                             health_probe=lambda: {"db_healthy": db.is_healthy(), "stats": store.stats()},
                             description="MISP, OpenCTI and abuse.ch indicators with retro-hunting.")
    mount_detection_routes(app, store)

    @app.get("/feeds", tags=["Feeds"])
    async def list_feeds(principal: Principal = Depends(get_principal)) -> dict:
        state = {r["name"]: r for r in db.query_dicts("SELECT * FROM feeds")}
        return {"feeds": [{"name": n, "enabled": True, **state.get(n, {})} for n, _ in configured_feeds()]}

    @app.get("/indicators", tags=["Indicators"])
    async def list_indicators(limit: int = Query(200, ge=1, le=2000), q: str | None = None,
                              principal: Principal = Depends(get_principal)) -> dict:
        params, clause = [], ""
        if q:
            clause, params = "AND value ILIKE ?", [f"%{q}%"]
        rows = db.query_dicts(f"SELECT * FROM indicators WHERE expires_at > now() {clause} "
                              f"ORDER BY last_seen DESC LIMIT ?", [*params, limit])
        total = db.query_one("SELECT COUNT(*) FROM indicators WHERE expires_at > now()")[0]
        return {"total": total, "indicators": rows}

    @app.post("/indicators", tags=["Indicators"])
    async def add_indicator(body: IndicatorIn,
                            principal: Principal = Depends(require_roles(Role.ANALYST, Role.RESPONDER))) -> dict:
        kind = feeds.classify(body.value)
        if not kind:
            raise HTTPException(status_code=422, detail="Value is not an IP address, domain or URL.")
        new = db.upsert([feeds.Indicator(body.value, kind, f"analyst:{principal.username}", body.confidence,
                                         body.tags)], settings.indicator_ttl_days)
        return {"added": bool(new), "type": kind}

    @app.post("/hunt", tags=["Hunting"])
    async def hunt_now(retro: bool = True,
                       principal: Principal = Depends(require_roles(Role.ANALYST, Role.RESPONDER))) -> dict:
        return await hunt(retro)

    return app


def main() -> None:
    app = create_app()
    app.router.lifespan_context = lifespan
    uvicorn.run(app, host=settings.api_host, port=settings.api_port, workers=1, log_level=settings.log_level.lower())


if __name__ == "__main__":
    main()
