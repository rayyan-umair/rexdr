"""
rexdr - Test Suite
test_database.py - The shared database layer under several threads

Author  : Rayyan Umair
Date    : 2026-12-30
Purpose : An engine's capture thread, retention job and API share one DuckDB
          connection. These tests hammer it from several threads and check
          that nobody is refused and nobody receives another query's rows,
          and that two engines archiving at the same moment keep both files.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

# -- Internal ----------------------------------------------------------------
from rexdr_core import retention
from rexdr_core.database import BaseDatabase
from rexdr_core.identity import EngineID

# ============================================================================


class Events(BaseDatabase):
    def schema_init(self) -> None:
        self.conn.execute("CREATE TABLE IF NOT EXISTS raw_events (id INTEGER, timestamp TIMESTAMP)")


def test_threads_share_a_connection_without_refusals_or_mixed_results(data_dir):
    with Events(EngineID.WINDOWS_EVENT, data_dir) as db:
        def work(n: int) -> bool:
            for i in range(60):
                db.conn.execute("INSERT INTO raw_events VALUES (?, now()::TIMESTAMP)", [n * 1000 + i])
                # each thread asks for its own number back, in v1 style and through the helpers
                if db.conn.execute("SELECT ?::INTEGER FROM range(500)", [n]).fetchall() != [(n,)] * 500:
                    return False
                if db.query_one("SELECT ?::INTEGER", [n]) != (n,) or db.query_dicts("SELECT ?::INTEGER AS v", [n]) != [{"v": n}]:
                    return False
            return True

        with ThreadPoolExecutor(8) as pool:
            assert all(pool.map(work, range(8)))
        assert db.query_one("SELECT COUNT(*) FROM raw_events") == (480,)


def test_result_reads_like_a_cursor(data_dir):
    with Events(EngineID.WINDOWS_EVENT, data_dir) as db:
        result = db.conn.execute("SELECT * FROM range(3)")
        assert (result.fetchone(), result.fetchall(), result.fetchone()) == ((0,), [(1,), (2,)], None)


def test_two_engines_archiving_the_same_second_keep_both_files(data_dir, tmp_path, monkeypatch):
    moment = datetime.now(timezone.utc)

    class Frozen(datetime):
        @classmethod
        def now(cls, tz=None):
            return moment
    monkeypatch.setattr(retention, "datetime", Frozen)
    old = (moment - timedelta(days=90)).replace(tzinfo=None)
    archive = tmp_path / "archive"
    for engine, rows in ((EngineID.WINDOWS_EVENT, 3), (EngineID.IDENTITY, 5)):
        with Events(engine, data_dir) as db:
            for i in range(rows):
                db.execute("INSERT INTO raw_events VALUES (?, ?)", [i, old])
            assert retention.archive_old_rows(db, engine, 30, archive) == {"raw_events": rows}
            assert db.query_one("SELECT COUNT(*) FROM raw_events") == (0,)
    assert len(list(archive.glob("raw_events_*.parquet"))) == 2
