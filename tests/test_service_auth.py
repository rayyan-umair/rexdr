"""
rexdr - Tests
test_service_auth.py - Engine-wide authentication middleware

Author  : Rayyan Umair
Date    : 2026-12-08
Purpose : Proves a v1 engine port refuses callers that have neither a
          session nor the internal token, while health probes stay open.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Trust is verified, never assumed."

--- Part of the REXDR v2 platform. ---
"""

# -- Third Party -------------------------------------------------------------
from fastapi import FastAPI
from fastapi.testclient import TestClient

# -- Internal ----------------------------------------------------------------
from rexdr_core.security import (
    INTERNAL_HEADER, SESSION_COOKIE, Role, ServiceAuthMiddleware, internal_token, issue_token,
)

# ============================================================================


def _engine() -> TestClient:
    app = FastAPI()
    app.add_middleware(ServiceAuthMiddleware)

    @app.get("/health")
    def health():
        return {"ok": True}

    @app.get("/detections")
    def detections():
        return {"detections": []}

    return TestClient(app)


def test_health_is_public():
    assert _engine().get("/health").status_code == 200


def test_anonymous_request_is_refused():
    r = _engine().get("/detections")
    assert r.status_code == 401
    assert r.json()["detail"] == "Authentication required."


def test_wrong_internal_token_is_refused():
    assert _engine().get("/detections", headers={INTERNAL_HEADER: "guess"}).status_code == 401


def test_internal_token_is_accepted():
    assert _engine().get("/detections", headers={INTERNAL_HEADER: internal_token()}).status_code == 200


def test_session_bearer_and_cookie_are_accepted():
    token, _ = issue_token("u1", "analyst", Role.ANALYST)
    client = _engine()
    assert client.get("/detections", headers={"Authorization": f"Bearer {token}"}).status_code == 200
    client.cookies.set(SESSION_COOKIE, token)
    assert client.get("/detections").status_code == 200


def test_forged_session_is_refused():
    assert _engine().get("/detections", headers={"Authorization": "Bearer not.a.jwt"}).status_code == 401
