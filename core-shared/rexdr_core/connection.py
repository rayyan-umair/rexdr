"""
rexdr - Shared Core
connection.py - One DuckDB connection, safely shared between threads

Author  : Rayyan Umair
Date    : 2026-12-30
Purpose : An engine reads and writes its database from several threads at
          once: the capture or collector thread stores events, retention
          archives old rows, the pipeline and the API run on the event loop.
          They share one DuckDB connection, and a DuckDB connection holds one
          result at a time. Unguarded, DuckDB 2 refuses the second caller
          ("connection is busy with another call") and DuckDB 1 can hand one
          thread the other's rows.
          This wrapper runs each statement under a lock and copies its rows
          out before letting go, so a result can never be disturbed by the
          next statement. Existing code keeps calling
          `conn.execute(...).fetchall()` unchanged.
          Time is UTC throughout: the session runs in UTC whatever the host's
          clock says, and TIMESTAMP columns, which store no zone, come back
          marked UTC. Without the mark an API answer has no offset and a
          browser in Toronto shows an event five hours in the future.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"One pen, one page, one writer at a time."

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import threading
from datetime import datetime, timezone
from typing import Any

# -- Third Party -------------------------------------------------------------
import duckdb

# ============================================================================


def _utc(row: tuple) -> tuple:
    if not any(type(v) is datetime for v in row):
        return row
    return tuple(v.replace(tzinfo=timezone.utc) if type(v) is datetime and v.tzinfo is None else v for v in row)


class Result:
    """The rows of one finished statement. Reads like the cursor DuckDB returns."""

    __slots__ = ("description", "_rows", "_next")

    def __init__(self, description: list | None, rows: list[tuple]) -> None:
        self.description = description
        self._rows = rows
        self._next = 0

    def fetchone(self) -> tuple | None:
        if self._next >= len(self._rows):
            return None
        row = self._rows[self._next]
        self._next += 1
        return row

    def fetchall(self) -> list[tuple]:
        rows = self._rows[self._next:]
        self._next = len(self._rows)
        return rows


class GuardedConnection:
    """A DuckDB connection whose statements run one at a time, whichever thread asks."""

    def __init__(self, path: str) -> None:
        self._raw = duckdb.connect(path)
        self._raw.execute("SET TimeZone = 'UTC'")
        # Re-entrant, so a caller may hold it across a read and the write that depends on it.
        self.lock = threading.RLock()

    def execute(self, query: str, params: Any = None) -> Result:
        with self.lock:
            cursor = self._raw.execute(query, params) if params is not None else self._raw.execute(query)
            description = cursor.description
            return Result(description, [_utc(row) for row in cursor.fetchall()] if description else [])

    def close(self) -> None:
        with self.lock:
            self._raw.close()
