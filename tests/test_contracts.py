"""
rexdr - Test Suite
test_contracts.py - What one service asks for, another must answer

Author  : Rayyan Umair
Date    : 2026-12-30
Purpose : A control test that asks an engine for more rows than it allows is
          refused, and reports "no data" - on a real installation only,
          because the sample organisation answers anything. This reads every
          engine call in the source and holds it against the real routes of
          the engine it names.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import ast
import importlib
from pathlib import Path

# -- Third Party -------------------------------------------------------------
import pytest
from fastapi.testclient import TestClient

# -- Internal ----------------------------------------------------------------
from rexdr_core.engine_api import DEFAULT_ENGINE_URLS
from rexdr_core.security import internal_headers

# ============================================================================

ENGINES = Path(__file__).resolve().parent.parent / "engines"


def engine_calls() -> list[tuple[str, str, str, dict]]:
    """Every `something.get("engine", "/path", {...})` in the services' source."""
    calls = []
    for file in ENGINES.rglob("*.py"):
        for node in ast.walk(ast.parse(file.read_text(encoding="utf-8"))):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "get"
                    and len(node.args) >= 2 and all(isinstance(a, ast.Constant) for a in node.args[:2])):
                continue
            engine, path = node.args[0].value, node.args[1].value
            if engine in DEFAULT_ENGINE_URLS and str(path).startswith("/"):
                params = ast.literal_eval(node.args[2]) if len(node.args) > 2 and isinstance(node.args[2], ast.Dict) else {}
                calls.append((str(file.relative_to(ENGINES)), engine, path, params))
    return calls


@pytest.fixture(scope="module")
def clients(tmp_path_factory):
    """Each engine's own application on an empty database, without its background work."""
    opened = {}

    def client(engine: str) -> TestClient:
        if engine not in opened:
            main = importlib.import_module(f"{engine}.main")
            main.db.db_path = tmp_path_factory.mktemp(engine) / "engine.duckdb"
            main.db.connect()
            if engine == "siem":
                main.detections.schema_init()
                app = main.create_app(main.db, main.sigma_engine, main.replay_engine, main.detections)
            elif engine == "response":
                main.governance.schema_init()
                app = main.create_app(main.db, main.playbook_engine, main.orchestrator, main.governance)
            elif engine == "vulnerability":
                app = main.create_app(main.db, main.fetcher)
            else:
                app = main.create_app(main.db)
            opened[engine] = (TestClient(app, headers=internal_headers("test")), main.db)
        return opened[engine][0]

    yield client
    for _, db in opened.values():
        db.close()


DETECTION_ENGINES = {"windows_event", "network_flow", "dns", "identity", "siem", "response", "asset_discovery",
                     "vulnerability"}


def test_the_scan_finds_the_calls():
    assert len([c for c in engine_calls() if c[1] in DETECTION_ENGINES]) > 12


@pytest.mark.parametrize("source, engine, path, params",
                         [c for c in engine_calls() if c[1] in DETECTION_ENGINES],
                         ids=lambda v: str(v) if not isinstance(v, dict) else None)
def test_engine_accepts_what_is_asked_of_it(clients, source, engine, path, params):
    answer = clients(engine).get(path, params=params)
    assert answer.status_code == 200, f"{source}: GET {engine}{path} {params} -> {answer.status_code} {answer.text[:200]}"


@pytest.mark.parametrize("engine", sorted(DETECTION_ENGINES))
def test_silly_limits_are_refused_not_crashed_on(clients, engine):
    path = "/cases" if engine == "response" else "/detections"
    for limit in (-1, 0, 10 ** 9, "x"):
        assert clients(engine).get(path, params={"limit": limit}).status_code == 422
