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
import re
from pathlib import Path

# -- Third Party -------------------------------------------------------------
import pytest
import yaml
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


# ============================================================================
# Names and settings that only meet on a real installation
# ============================================================================

def test_siem_asks_for_no_name_docker_cannot_resolve():
    """A service on the host's network has no name on Docker's: SIEM looked up "dns" five times a second, for ever."""
    services = yaml.safe_load((ENGINES.parent / "docker-compose.yml").read_text(encoding="utf-8"))["services"]
    on_host = {name for name, s in services.items() if s.get("network_mode") == "host"}
    assert {"dns", "network-flow", "asset-discovery"} <= on_host
    source = (ENGINES / "siem" / "main.py").read_text(encoding="utf-8")
    hosts = set(re.findall(r'^\s+\d{4}: "([a-z-]+)",$', source, re.M))
    assert hosts and not hosts & on_host


@pytest.mark.parametrize("saved", ["T2", "T3", "T4", "-T4"])
def test_scan_speed_from_the_wizard_reaches_nmap_as_an_option(saved):
    from asset_discovery.config import AssetDiscoverySettings
    assert AssetDiscoverySettings(scan_timing_template=saved).scan_timing_template == f"-{saved.lstrip('-')}"


def test_reports_carry_each_organisations_own_name(tmp_path, monkeypatch):
    from assurance.config import settings
    from assurance.runner import AssuranceRunner
    (tmp_path / "tenants.yaml").write_text("tenants: {sample: {name: Northwind}}", encoding="utf-8")
    monkeypatch.setattr(settings, "tenants_config_path", tmp_path / "tenants.yaml")
    monkeypatch.setattr(settings, "organisation_name", "Provider Ltd")
    name = AssuranceRunner.organisation_name
    assert [name(None, t) for t in ("default", "sample", "unknown")] == ["Provider Ltd", "Northwind", "unknown"]
