"""
rexdr_core
database.py - Base DuckDB class for all REXDR engines

Author  : Rayyan Umair
Date    : 2026-06-12
Updated : 2026-12-08 - REXDR v2: adds query_dicts() for the control-plane
          services.
Updated : 2026-12-30 - Every statement goes through GuardedConnection, so
          an engine's threads can share the connection. Removed the unused
          ATTACH, archive and purge helpers (retention.py does the archiving).
Purpose : Provides the canonical base database class that every engine
          extends. Handles connection management, thread safety, schema
          initialization and the health check. No engine accesses DuckDB
          directly - they all go through this.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"The foundation everything else is built on."

--- Part of the REXDR platform. ---
"""

# -- Standard Library --------------------------------------------------------
import logging
import re
import time
from abc import ABC, abstractmethod
from datetime import datetime, timedelta, timezone
from pathlib import Path

# -- Third Party -------------------------------------------------------------
import duckdb

# -- Internal ----------------------------------------------------------------
from rexdr_core.connection import GuardedConnection
from rexdr_core.identity import EngineID, ENGINE_DB_FILES
from rexdr_core.schemas import Detection

# ============================================================================

logger = logging.getLogger(__name__)

# How many times to retry acquiring the DuckDB lock before raising
DB_LOCK_RETRIES = 3
DB_LOCK_RETRY_DELAY = 2.0  # seconds

# A standalone number ("12", "5.2", "60.1s"), but never part of an address, version or name
_COUNTERS = re.compile(r"(?<![\w.:/-])\d+(?:\.\d+)?s?(?![\w:/-]|\.\d)")


class BaseDatabase(ABC):
    """
    Base DuckDB class for all REXDR engines.

    Every engine extends this class and implements schema_init().
    This class handles everything else - connection lifecycle, lock
    retry logic and thread-safe statements.

    Usage:
        class MyEngineDatabase(BaseDatabase):
            def schema_init(self) -> None:
                self.conn.execute(
                    "CREATE TABLE IF NOT EXISTS events (...)"
                )
    """

    def __init__(self, engine_id: EngineID, data_dir: Path) -> None:
        self.engine_id = engine_id
        self.data_dir = data_dir
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.data_dir / ENGINE_DB_FILES[engine_id]
        self.conn: GuardedConnection | None = None

    # -------------------------------------------------------------------------
    # Connection management
    # -------------------------------------------------------------------------

    def connect(self) -> None:
        """
        Open the DuckDB connection with lock retry logic.
        Retries DB_LOCK_RETRIES times before raising.
        Calls schema_init() after a successful connection.
        """
        last_error = None

        for attempt in range(1, DB_LOCK_RETRIES + 1):
            try:
                self.conn = GuardedConnection(str(self.db_path))
                logger.info(
                    "Database connected - engine=%s path=%s",
                    self.engine_id.value,
                    self.db_path,
                )
                self.schema_init()
                return
            except duckdb.IOException as e:
                last_error = e
                logger.warning(
                    "Database lock attempt %d/%d failed - engine=%s error=%s",
                    attempt,
                    DB_LOCK_RETRIES,
                    self.engine_id.value,
                    str(e),
                )
                if attempt < DB_LOCK_RETRIES:
                    time.sleep(DB_LOCK_RETRY_DELAY)

        raise RuntimeError(
            f"Could not acquire DuckDB lock after {DB_LOCK_RETRIES} attempts "
            f"for engine {self.engine_id.value} at {self.db_path}. "
            f"Last error: {last_error}"
        )

    def close(self) -> None:
        """Close the DuckDB connection cleanly."""
        if self.conn:
            try:
                self.conn.close()
                logger.info(
                    "Database closed - engine=%s",
                    self.engine_id.value,
                )
            except Exception as e:
                logger.error(
                    "Error closing database - engine=%s error=%s",
                    self.engine_id.value,
                    str(e),
                )
            finally:
                self.conn = None

    def __enter__(self) -> "BaseDatabase":
        self.connect()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

    # -------------------------------------------------------------------------
    # Query execution (GuardedConnection makes every statement thread-safe)
    # -------------------------------------------------------------------------

    def _connected(self) -> GuardedConnection:
        if not self.conn:
            raise RuntimeError("Database not connected.")
        return self.conn

    def query_one(self, query: str, params: list | None = None):
        """Execute a query and return its first row, or None."""
        return self._connected().execute(query, params).fetchone()

    def query_all(self, query: str, params: list | None = None):
        """Execute a query and return all its rows."""
        return self._connected().execute(query, params).fetchall()

    def query_dicts(self, query: str, params: list | None = None) -> list[dict]:
        """
        Execute a query and return rows as dicts keyed by the column names
        DuckDB reports. Added in v2 so control-plane services never depend
        on positional column order - the failure mode the v1 README warns
        about after ALTER TABLE migrations.
        """
        result = self._connected().execute(query, params)
        columns = [d[0] for d in result.description or []]
        return [dict(zip(columns, row)) for row in result.fetchall()]

    def execute(self, query: str, params: list | None = None) -> None:
        """Execute a write query (INSERT/UPDATE/DELETE) with no fetch."""
        self._connected().execute(query, params)

    # -------------------------------------------------------------------------
    # Schema initialization - engines must implement this
    # -------------------------------------------------------------------------

    @abstractmethod
    def schema_init(self) -> None:
        """
        Create all tables for this engine if they do not exist.
        Called automatically after connect(). Every engine implements this.
        Use CREATE TABLE IF NOT EXISTS - never DROP and recreate.
        """
        ...

    # -------------------------------------------------------------------------
    # Detections
    # -------------------------------------------------------------------------

    def absorb_repeat(self, detection: Detection, window_minutes: int = 60) -> bool:
        """
        True when an open detection already says the same thing: same code,
        entity and severity, and the same text apart from its counters
        ("generated 12 failed logons" and "generated 13 failed logons").
        That detection takes the new counters and the current time, and the
        caller drops the new one - otherwise a burst of failed logons raises one alert per
        logon. Another host, service or destination, or a higher severity,
        reads differently and is a detection of its own.
        """
        now = datetime.now(timezone.utc)
        text = _COUNTERS.sub("#", detection.description)
        rows = self.query_all(
            "SELECT detection_id, description FROM detections WHERE detection_code = ? AND entity_id = ? "
            "AND severity = ? AND status = 'open' AND timestamp >= ?",
            [detection.detection_code, detection.entity_id, detection.severity.value,
             now - timedelta(minutes=window_minutes)])
        for detection_id, description in rows:
            if _COUNTERS.sub("#", description) == text:
                self.execute("UPDATE detections SET timestamp = ?, description = ? WHERE detection_id = ?",
                             [now, detection.description, detection_id])
                return True
        return False

    # -------------------------------------------------------------------------
    # Health check
    # -------------------------------------------------------------------------

    def is_healthy(self) -> bool:
        """
        Returns True if the database connection is open and responsive.
        Used by the Docker health check endpoint in each engine's API.
        """
        if not self.conn:
            return False
        try:
            self.conn.execute("SELECT 1")
            return True
        except Exception:
            return False