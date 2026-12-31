"""
rexdr - Test Suite
test_gateway.py - Authentication and authorization tests

Author  : Rayyan Umair
Date    : 2026-12-08
Purpose : Proves the Phase 1 exit criterion "no unauthenticated endpoint
          remains": nginx's auth_request answer must refuse missing,
          forged and revoked sessions, apply role policy, require the web
          client header on cookie writes, lock accounts after repeated
          failures, and keep admins restricted until MFA is enrolled.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Untested is unfinished."

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import time

# -- Third Party -------------------------------------------------------------
import pytest
from fastapi.testclient import TestClient

# -- Internal ----------------------------------------------------------------
from gateway import api as gateway_api
from gateway.config import settings
from gateway.credentials import hash_password, totp_now, verify_password
from gateway.database import GatewayDatabase
from rexdr_core.policy import authorize
from rexdr_core.security import Role, issue_token

# ============================================================================

PASSWORD = "Correct-Horse-42!"


@pytest.fixture
def client(data_dir):
    settings.cookie_secure = False
    db = GatewayDatabase(data_dir)
    db.connect()
    db.create_user(username="analyst1", role="analyst", password_hash=hash_password(PASSWORD))
    db.create_user(username="admin1", role="admin", password_hash=hash_password(PASSWORD))
    gateway_api._session_cache.clear()
    gateway_api._last_totp.clear()
    yield TestClient(gateway_api.create_app(db, {"services": []})), db
    db.close()


def _verify(c, token, method="GET", uri="/api/siem/chains", extra=None):
    headers = {"Authorization": f"Bearer {token}", "X-Original-Method": method, "X-Original-URI": uri}
    headers.update(extra or {})
    return c.get("/auth/verify", headers=headers)


def test_password_hashing_roundtrip():
    stored = hash_password(PASSWORD)
    assert verify_password(PASSWORD, stored) and not verify_password("wrong", stored)


def test_verify_requires_session(client):
    c, _ = client
    assert c.get("/auth/verify", headers={"X-Original-URI": "/api/siem/chains"}).status_code == 401
    forged, _ = issue_token("nobody", "nobody", Role.ADMIN, session_id="not-a-real-session")
    assert _verify(c, forged).status_code == 401


def test_login_verify_and_policy(client):
    c, _ = client
    r = c.post("/auth/login", json={"username": "analyst1", "password": PASSWORD})
    assert r.status_code == 200
    token = r.json()["token"]
    ok = _verify(c, token)
    assert ok.status_code == 200 and ok.headers["X-REXDR-Role"] == "analyst"
    # Analysts may not approve containment or administer users.
    assert _verify(c, token, "POST", "/api/response/approvals/x/approve").status_code == 403
    assert _verify(c, token, "GET", "/api/gateway/users").status_code == 403


def test_logout_revokes_session(client):
    c, _ = client
    token = c.post("/auth/login", json={"username": "analyst1", "password": PASSWORD}).json()["token"]
    c.post("/auth/logout", headers={"Authorization": f"Bearer {token}"})
    gateway_api._session_cache.clear()
    assert _verify(c, token).status_code == 401


def test_cookie_write_requires_client_header(client):
    c, _ = client
    c.post("/auth/login", json={"username": "analyst1", "password": PASSWORD})
    headers = {"X-Original-Method": "PATCH", "X-Original-URI": "/api/dns/detections/abc"}
    assert c.get("/auth/verify", headers=headers).status_code == 403
    headers["X-REXDR-Client"] = "web"
    assert c.get("/auth/verify", headers=headers).status_code == 200


def test_lockout_after_failures(client):
    c, _ = client
    for _ in range(settings.lockout_threshold):
        c.post("/auth/login", json={"username": "analyst1", "password": "nope"})
    assert c.post("/auth/login", json={"username": "analyst1", "password": PASSWORD}).status_code == 423


def test_admin_restricted_until_mfa(client):
    c, db = client
    r = c.post("/auth/login", json={"username": "admin1", "password": PASSWORD}).json()
    assert r["mfa_enrolment_required"] and r["user"]["role"] == "viewer"
    auth = {"Authorization": f"Bearer {r['token']}"}
    secret = c.post("/auth/totp/setup", headers=auth).json()["secret"]
    assert c.post("/auth/totp/enable", headers=auth, json={"code": totp_now(secret)}).json()["enabled"]
    needs_code = c.post("/auth/login", json={"username": "admin1", "password": PASSWORD}).json()
    assert needs_code == {"mfa_required": True}
    reused = c.post("/auth/login", json={"username": "admin1", "password": PASSWORD, "totp": totp_now(secret)})
    assert reused.status_code == 401 and "just used" in reused.json()["detail"]      # each code works once
    nxt = totp_now(secret, at=time.time() + 30)
    full = c.post("/auth/login", json={"username": "admin1", "password": PASSWORD, "totp": nxt}).json()
    assert full["user"]["role"] == "admin" and not full["mfa_enrolment_required"]
    again = c.post("/auth/login", json={"username": "admin1", "password": PASSWORD, "totp": nxt})
    assert again.status_code == 401


def test_temporary_password_admits_only_the_change(client):
    c, db = client
    db.create_user(username="newbie", role="analyst", password_hash=hash_password("Temp-Pass-123!"),
                   must_change_password=True)
    r = c.post("/auth/login", json={"username": "newbie", "password": "Temp-Pass-123!"}).json()
    token = r["token"]
    assert r["must_change_password"]
    assert _verify(c, token).status_code == 403                                     # nothing else yet
    assert _verify(c, token, "GET", "/api/gateway/auth/me").status_code == 200
    changed = c.post("/auth/password", headers={"Authorization": f"Bearer {token}"},
                     json={"current_password": "Temp-Pass-123!", "new_password": "Brand-New-Pass-77!"})
    assert changed.status_code == 200
    gateway_api._session_cache.clear()
    assert _verify(c, token).status_code == 401                                     # old session ended
    fresh = changed.cookies.get("rexdr_session")
    assert fresh and _verify(c, fresh).status_code == 200                           # new one works everywhere


def test_self_assessment_is_not_for_everyone(client):
    c, _ = client
    token = c.post("/auth/login", json={"username": "analyst1", "password": PASSWORD}).json()["token"]
    assert c.get("/self-assessment", headers={"Authorization": f"Bearer {token}"}).status_code == 403


def test_policy_judges_the_path_nginx_routes(client):
    from rexdr_core.policy import normalise_path
    assert normalise_path("/api/gateway/auth/../../dns/detections/abc") == "/api/dns/detections/abc"
    assert normalise_path("/api//siem/./chains?x=1") == "/api/siem/chains"
    assert normalise_path("/api/gateway/auth/%2e%2e/%2e%2e/dns/x") == "/api/dns/x"
    assert normalise_path("/../etc") is None
    # a viewer cannot reach a write route by dressing it up as an open one
    sneaky = "/api/gateway/auth/../../dns/detections/abc"
    assert not authorize(Role.VIEWER, "PATCH", sneaky)
    assert not authorize(Role.ANALYST, "POST", "/api/response/cases/../approvals/x/approve")
    # nor can a temporary password reach anything but the password change
    c, db = client
    db.create_user(username="temp1", role="analyst", password_hash=hash_password("Temp-Pass-123!"),
                   must_change_password=True)
    token = c.post("/auth/login", json={"username": "temp1", "password": "Temp-Pass-123!"}).json()["token"]
    assert _verify(c, token, "GET", "/api/gateway/auth/../../siem/chains").status_code == 403


def test_hosted_organisations_reach_only_their_own_data():
    from rexdr_core.policy import tenant_may_reach
    assert tenant_may_reach("default", "/api/siem/chains")
    assert not tenant_may_reach("sample", "/api/siem/chains")
    assert not tenant_may_reach("sample", "/api/response/cases")
    assert not tenant_may_reach("sample", "/api/ai/ask")
    assert tenant_may_reach("sample", "/api/assurance/controls")
    assert tenant_may_reach("sample", "/api/ai/auditor-simulator")
    assert tenant_may_reach("sample", "/api/gateway/auth/me")


def test_policy_denies_unknown_paths():
    assert not authorize(Role.ADMIN, "GET", "/api/unknown/thing")
    assert not authorize(Role.ADMIN, "POST", "/api/identity/lockdown/disable")
    assert authorize(Role.AUDITOR, "GET", "/api/assurance/controls")
    assert not authorize(Role.AUDITOR, "POST", "/api/assurance/exceptions")
    assert not authorize(Role.AUDITOR, "GET", "/api/siem/chains")
