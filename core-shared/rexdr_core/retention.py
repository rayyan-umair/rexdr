"""
rexdr - Shared Core
retention.py - Hot DuckDB / cold Parquet retention tiers

Author  : Rayyan Umair
Date    : 2026-12-08
Updated : 2026-12-30 - Archive names carry the engine, so two engines archiving
          the same table name in the same second cannot overwrite each other.
Purpose : Keeps each engine's DuckDB file small and fast by moving rows
          older than DB_RETENTION_DAYS into date-stamped Parquet files in
          the shared archive volume, then deleting them from the hot table.
          It runs inside the engine that owns the database (DuckDB allows
          one writer per file), once a day. The archive is what the threat
          intelligence engine retro-hunts across, so history stays useful
          after it leaves the hot tier. Detections and entity state are
          never archived - only high-volume telemetry tables.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Fast today, searchable forever."

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import asyncio
import logging
from datetime import datetime, timedelta, timezone
from pathlib import Path

# -- Internal ----------------------------------------------------------------
from rexdr_core.database import BaseDatabase
from rexdr_core.identity import EngineID

# ============================================================================

logger = logging.getLogger(__name__)

TELEMETRY_TABLES: dict[EngineID, list[str]] = {
    EngineID.WINDOWS_EVENT:   ["raw_events", "normalized_events"],
    EngineID.NETWORK_FLOW:    ["flow_records", "normalized_flows"],
    EngineID.DNS:             ["dns_queries", "normalized_queries"],
    EngineID.IDENTITY:        ["raw_events", "normalized_events", "domain_snapshots"],
    EngineID.ASSET_DISCOVERY: ["scan_history"],
}
TIME_COLUMNS = ("timestamp", "start_time", "received_at", "scanned_at", "taken_at", "created_at")


def _time_column(db: BaseDatabase, table: str) -> str | None:
    columns = {r[0] for r in db.query_all(
        "SELECT column_name FROM information_schema.columns WHERE table_name = ?", [table])}
    return next((c for c in TIME_COLUMNS if c in columns), None)


def archive_old_rows(db: BaseDatabase, engine_id: EngineID, days: int, archive_dir: Path) -> dict[str, int]:
    """Copy rows older than `days` to Parquet, verify the copy, then delete them. Returns rows moved per table."""
    archive_dir.mkdir(parents=True, exist_ok=True)
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).replace(tzinfo=None)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    moved: dict[str, int] = {}
    for table in TELEMETRY_TABLES.get(engine_id, []):
        column = _time_column(db, table)
        if not column:
            continue
        count = db.query_one(f"SELECT COUNT(*) FROM {table} WHERE {column} < ?", [cutoff])[0]
        if not count:
            continue
        # engine in the name: windows_event and identity share this folder and both have a raw_events table
        target = archive_dir / f"{table}_{engine_id.value}_{stamp}.parquet"
        literal = cutoff.isoformat(sep=" ")
        db.execute(f"COPY (SELECT * FROM {table} WHERE {column} < TIMESTAMP '{literal}') "
                   f"TO '{target}' (FORMAT PARQUET, COMPRESSION ZSTD)")
        written = db.query_one(f"SELECT COUNT(*) FROM read_parquet('{target}')")[0]
        if written != count:
            logger.error("Archive verification failed - table=%s expected=%d written=%d; hot rows kept",
                         table, count, written)
            continue
        db.execute(f"DELETE FROM {table} WHERE {column} < TIMESTAMP '{literal}'")
        moved[table] = int(count)
        logger.info("Archived to cold tier - table=%s rows=%d file=%s", table, count, target.name)
    return moved


async def retention_loop(db: BaseDatabase, engine_id: EngineID, days: int, archive_dir: Path,
                         interval_hours: int = 24) -> None:
    """Background task: run retention shortly after start, then once per interval."""
    await asyncio.sleep(120)
    while True:
        try:
            await asyncio.to_thread(archive_old_rows, db, engine_id, days, archive_dir)
        except Exception:
            logger.exception("Retention pass failed - engine=%s", engine_id.value)
        await asyncio.sleep(interval_hours * 3600)
