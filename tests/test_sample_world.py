"""
rexdr - Test Suite
test_sample_world.py - The sample organisation tells the story it promises

Author  : Rayyan Umair
Date    : 2026-12-09
Purpose : Runs the real control checks against the sample-world service and
          pins the outcome the seed script and the runbook describe: most
          controls pass, and exactly the intended ones fail (two unknown
          hosts, three critical CVEs past SLA, one silent log source, one
          unreviewed group change, MFA at 96.4%, two detections that did
          not fire, two never validated). Also checks the service refuses
          callers without the internal token, and that provider admins -
          and only they - can create users in another organisation.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import asyncio
import shutil
import time
from pathlib import Path

# -- Third Party -------------------------------------------------------------
import pytest
from fastapi.testclient import TestClient

# -- Internal ----------------------------------------------------------------
from rexdr_core import engine_api
from rexdr_core.security import INTERNAL_HEADER, internal_headers

ROOT = Path(__file__).resolve().parent.parent
BASE = "http://sample-world:8018"


@pytest.fixture
def world(tmp_path, monkeypatch):
    config = tmp_path / "config"
    config.mkdir()
    shutil.copy(ROOT / "config" / "targets.yaml.example", config / "targets.yaml")
    shutil.copy(ROOT / "config" / "zones.yaml.example", config / "zones.yaml")
    monkeypatch.setenv("CONFIG_DIR", str(config))
    import importlib

    import sample_world.main as sw
    sw = importlib.reload(sw)
    client = TestClient(sw.app)

    async def get(self, engine, path, params=None):
        url = f"{self.urls[engine]}{path}"
        r = client.get(url.removeprefix(BASE), params=params, headers=self.headers)
        return r.json() if r.status_code == 200 else None

    monkeypatch.setattr(engine_api.EngineAPI, "get", get)
    return client, config


def run(check, config, **params):
    from assurance import checks
    urls = {e: f"{BASE}/e/{e}" for e in engine_api.DEFAULT_ENGINE_URLS}
    ctx = checks.CheckContext(tenant_id="sample",
                              engines=engine_api.EngineAPI(urls=urls, headers=internal_headers("assurance", "sample")),
                              services={"validation": f"{BASE}/v"}, excepted=set(), config_dir=config)
    return asyncio.run(getattr(checks, check)(ctx, **params))


def test_refuses_callers_without_the_internal_token(world):
    client, _ = world
    assert client.get("/health").status_code == 200
    assert client.get("/e/asset_discovery/assets").status_code == 401
    assert client.get("/e/asset_discovery/assets", headers={INTERNAL_HEADER: "guess"}).status_code == 401


@pytest.mark.parametrize("check,params,status,metric,value", [
    ("inventory_freshness", {}, "pass", None, None),
    ("unknown_hosts", {}, "fail", "unknown", 2),
    ("critical_cve_sla", {}, "fail", "sla_breaches", 3),
    ("critical_cve_sla", {"min_cvss": 7.0, "max_cvss": 8.9, "sla_days": 90}, "pass", None, None),
    ("log_source_liveness", {}, "fail", "silent", 1),
    ("flow_capture_zones", {}, "pass", None, None),
    ("engine_health", {}, "pass", None, None),
    ("privileged_group_changes", {}, "fail", "unreviewed", 1),
    ("critical_chain_response", {}, "pass", None, None),
    ("case_sla", {}, "pass", None, None),
    ("intel_feed_freshness", {}, "pass", None, None),
    ("cloud_posture", {"field": "entra_mfa_registered_pct", "op": ">=", "value": 98}, "fail", None, None),
    ("cloud_posture", {"field": "cloudtrail_multi_region_logging", "op": "==", "value": True}, "pass", None, None),
    ("detection_validation", {"detection_code": "LC-001"}, "pass", None, None),
    ("detection_validation", {"detection_code": "STRIKE-002"}, "fail", None, None),
    ("detection_validation", {"detection_code": "DNS-005"}, "no_data", None, None),
])
def test_checks_tell_the_intended_story(world, check, params, status, metric, value):
    _, config = world
    result = run(check, config, **params)
    assert result.status == status, result.summary
    if metric:
        assert result.metrics[metric] == value, result.metrics


def _admin(c, db, tenant, username):
    from gateway.credentials import hash_password, totp_now
    db.create_user(tenant_id=tenant, username=username, role="admin", password_hash=hash_password("Correct-Horse-42!"))
    body = {"username": username, "password": "Correct-Horse-42!", "tenant_id": tenant}
    token = c.post("/auth/login", json=body).json()["token"]
    secret = c.post("/auth/totp/setup", headers={"Authorization": f"Bearer {token}"}).json()["secret"]
    c.post("/auth/totp/enable", headers={"Authorization": f"Bearer {token}"}, json={"code": totp_now(secret)})
    full = c.post("/auth/login", json={**body, "totp": totp_now(secret, at=time.time() + 30)}).json()  # each code once
    return {"Authorization": f"Bearer {full['token']}"}


def test_provider_admin_creates_users_in_hosted_organisations(data_dir):
    from gateway import api as gateway_api
    from gateway.config import settings
    from gateway.database import GatewayDatabase
    settings.cookie_secure = False
    db = GatewayDatabase(data_dir)
    db.connect()
    gateway_api._session_cache.clear()
    c = TestClient(gateway_api.create_app(db, {"services": []}))
    provider = _admin(c, db, "default", "provider")
    assert c.post("/tenants", headers=provider, json={"tenant_id": "sample", "name": "Sample"}).status_code == 200
    assert c.post("/tenants", headers=provider, json={"tenant_id": "sample", "name": "Sample"}).status_code == 409

    new = {"username": "sample-grc", "role": "grc", "tenant_id": "sample"}
    r = c.post("/users", headers=provider, json=new)
    assert r.status_code == 200
    login = c.post("/auth/login", json={"username": "sample-grc", "password": r.json()["temporary_password"],
                                        "tenant_id": "sample"})
    assert login.status_code == 200 and login.json()["user"]["tenant_id"] == "sample"
    assert db.find_user("default", "sample-grc") is None
    listed = c.get("/users?tenant_id=sample", headers=provider).json()["users"]
    assert [u["username"] for u in listed] == ["sample-grc"]
    assert c.post("/users", headers=provider, json={**new, "tenant_id": "nowhere"}).status_code == 404

    # an organisation's own admin stays inside it
    client_admin = _admin(c, db, "sample", "sample-admin")
    assert c.post("/users", headers=client_admin, json={**new, "username": "intruder", "tenant_id": "default"}).status_code == 403
    assert c.get("/users?tenant_id=default", headers=client_admin).json()["users"][0]["tenant_id"] == "sample"
    db.close()
