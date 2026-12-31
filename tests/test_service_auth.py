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

# -- Standard Library --------------------------------------------------------
import re
from pathlib import Path

# -- Third Party -------------------------------------------------------------
import pytest
from fastapi import FastAPI, WebSocket
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

# -- Internal ----------------------------------------------------------------
from rexdr_core.security import (
    INTERNAL_HEADER, SESSION_COOKIE, Role, ServiceAuthMiddleware, internal_token, issue_token,
)

# ============================================================================


def _engine() -> TestClient:
    app = FastAPI()
    app.add_middleware(ServiceAuthMiddleware, service="dns")

    @app.get("/health")
    def health():
        return {"ok": True}

    @app.get("/detections")
    def detections():
        return {"detections": []}

    @app.patch("/detections/{detection_id}")
    def update(detection_id: str):
        return {"ok": True}

    @app.websocket("/ws/queries")
    async def stream(ws: WebSocket):
        await ws.accept()
        await ws.close()

    return TestClient(app)


def _bearer(role: Role, **kw) -> dict:
    return {"Authorization": f"Bearer {issue_token('u1', 'someone', role, **kw)[0]}"}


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


def test_a_session_gets_no_more_from_an_engine_than_through_nginx():
    """The capture engines listen on the server's network, so a signed-in user can reach them past the gateway."""
    c = _engine()
    assert c.patch("/detections/1", headers=_bearer(Role.ANALYST)).status_code == 200
    assert c.patch("/detections/1", headers=_bearer(Role.VIEWER)).status_code == 403
    assert c.get("/detections", headers=_bearer(Role.VIEWER)).status_code == 200
    assert c.get("/detections", headers=_bearer(Role.AUDITOR)).status_code == 403
    assert c.get("/detections", headers=_bearer(Role.ADMIN, tenant_id="sample")).status_code == 403


def test_live_streams_follow_the_same_rule():
    c = _engine()
    with c.websocket_connect("/ws/queries", headers=_bearer(Role.VIEWER)):
        pass
    for headers in ({}, _bearer(Role.AUDITOR), _bearer(Role.VIEWER, tenant_id="sample")):
        with pytest.raises(WebSocketDisconnect), c.websocket_connect("/ws/queries", headers=headers):
            pass


def test_every_routed_engine_names_itself_as_nginx_does():
    root = Path(__file__).resolve().parent.parent
    routed = set(re.findall(r'\$wsvc = "([a-z-]+)"', (root / "nginx" / "nginx.conf").read_text(encoding="utf-8")))
    named = {m for f in (root / "engines").rglob("api.py")
             for m in re.findall(r'ServiceAuthMiddleware, service="([a-z-]+)"', f.read_text(encoding="utf-8"))}
    assert named == routed
