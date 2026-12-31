"""
rexdr - Identity and Access Gateway
api.py - Authentication, authorization and administration API

Author  : Rayyan Umair
Date    : 2026-12-08
Purpose : The front door. Signs people in (password + TOTP, or OIDC SSO),
          answers nginx's auth_request for every API call, administers
          users, tenants and time-limited auditor accounts, exposes the
          platform audit log, reports fleet health and version drift, and
          publishes a self-assessment that the assurance service tests as
          evidence for REXDR's own access controls.
Updated : 2026-12-14 - Review fixes: a temporary password admits only the
          password change, and changing it starts a fresh session; a TOTP
          code works once; the self-assessment (which names admins without
          MFA) is for administrators, GRC and auditors only; an SSO user
          whose name a local account already uses no longer fails; the
          session cache is pruned; requests are judged on the normalised
          path nginx routes on; hosted organisations cannot reach the
          provider's detection, response, intel or assistant services.
Updated : 2026-12-09 - Provider administrators can create and reset users
          in organisations they host (POST /users with tenant_id).
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Every door has one key, and every key is logged."

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import logging
import time
from datetime import timedelta
from typing import Any

# -- Third Party -------------------------------------------------------------
from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, Field

# -- Internal ----------------------------------------------------------------
from gateway import oidc
from gateway.config import settings
from gateway.credentials import (
    generate_password, hash_password, new_totp_secret, password_problems,
    totp_counter, totp_uri, verify_password,
)
from gateway.database import GatewayDatabase
from rexdr_core.policy import authorize, normalise_path, tenant_may_reach
from rexdr_core.identity import EngineID
from rexdr_core.security import (
    DEFAULT_TENANT, ROLE_LABELS, SESSION_COOKIE, Principal, Role, get_principal,
    issue_token, require_roles, token_from_request, utcnow, verify_token,
)
from rexdr_core.service_app import create_service_app

# ============================================================================

logger = logging.getLogger(__name__)

MUTATING = {"POST", "PUT", "PATCH", "DELETE"}
_session_cache: dict[str, tuple[bool, float]] = {}
SESSION_CACHE_SECONDS = 15
SESSION_CACHE_MAX = 5000
_last_totp: dict[str, int] = {}        # user id -> last accepted time step: a code works once


def accept_totp(user: dict, code: str | None) -> str | None:
    """None if the code is good; otherwise "wrong" or "reused" (a replayed code may be a stolen one)."""
    step = totp_counter(user.get("totp_secret") or "", code or "")
    if step is None:
        return "wrong"
    if step <= _last_totp.get(user["user_id"], -1):
        return "reused"
    _last_totp[user["user_id"]] = step
    return None


REUSED_CODE = "That code was just used. Wait for the next one in your authenticator app."


# -- Request models ----------------------------------------------------------

class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=128)
    password: str = Field(..., min_length=1, max_length=256)
    totp: str | None = Field(default=None, max_length=8)
    tenant_id: str = DEFAULT_TENANT


class PasswordChange(BaseModel):
    current_password: str
    new_password: str


class TotpEnable(BaseModel):
    code: str


class UserCreate(BaseModel):
    username: str = Field(..., min_length=2, max_length=64, pattern=r"^[A-Za-z0-9._@-]+$")
    display_name: str | None = None
    email: str | None = None
    role: Role
    # Provider administrators (default organisation) may create the first
    # users of another organisation; everyone else creates in their own.
    tenant_id: str | None = Field(default=None, min_length=2, max_length=48, pattern=r"^[a-z0-9-]+$")


class UserUpdate(BaseModel):
    role: Role | None = None
    is_active: bool | None = None
    display_name: str | None = None
    email: str | None = None


class AuditorInvite(BaseModel):
    username: str = Field(..., min_length=2, max_length=64, pattern=r"^[A-Za-z0-9._@-]+$")
    display_name: str | None = None
    email: str | None = None
    audit_scope: str = Field(..., description="Audit id the account is limited to")
    days: int = Field(default=30, ge=1, le=180)


class TenantCreate(BaseModel):
    tenant_id: str = Field(..., min_length=2, max_length=48, pattern=r"^[a-z0-9-]+$")
    name: str = Field(..., min_length=2, max_length=128)


# ============================================================================


def _client_ip(request: Request) -> str | None:
    return request.headers.get("X-Real-IP") or (request.client.host if request.client else None)


def _public_user(user: dict) -> dict:
    return {k: user.get(k) for k in (
        "user_id", "tenant_id", "username", "display_name", "email", "role", "is_active",
        "totp_enabled", "expires_at", "audit_scope", "must_change_password", "last_login",
    )} | {"role_label": ROLE_LABELS.get(Role(user["role"]))}


def create_app(db: GatewayDatabase, fleet_state: dict[str, Any]) -> FastAPI:
    app = create_service_app(
        EngineID.GATEWAY, settings.rexdr_version,
        health_probe=lambda: {"db_healthy": db.is_healthy()},
        description="Authentication, authorization, tenancy and platform audit.",
    )

    def session_ok(session_id: str | None) -> bool:
        if not session_id:
            return False
        cached = _session_cache.get(session_id)
        if cached and cached[1] > time.monotonic():
            return cached[0]
        ok = db.session_active(session_id)
        if len(_session_cache) > SESSION_CACHE_MAX:
            now = time.monotonic()
            for sid in [k for k, v in _session_cache.items() if v[1] <= now]:
                _session_cache.pop(sid, None)
        _session_cache[session_id] = (ok, time.monotonic() + SESSION_CACHE_SECONDS)
        return ok

    async def current(request: Request) -> Principal:
        principal = await get_principal(request)
        if principal.is_service:
            raise HTTPException(status_code=403, detail="This is for signed-in people.")
        if not session_ok(principal.session_id):
            raise HTTPException(status_code=401, detail="Session has been signed out.")
        return principal

    def start_session(response: Response, request: Request, user: dict, role: Role) -> dict:
        ttl = settings.session_ttl_hours * 3600
        if user.get("expires_at"):
            ttl = max(60, min(ttl, int((user["expires_at"] - utcnow()).total_seconds())))
        session_id = db.create_session(user["user_id"], utcnow() + timedelta(seconds=ttl),
                                       _client_ip(request), request.headers.get("User-Agent"))
        token, expires = issue_token(user["user_id"], user["username"], role, user["tenant_id"],
                                     ttl_seconds=ttl, audit_scope=user.get("audit_scope"),
                                     session_id=session_id,
                                     must_change_password=bool(user.get("must_change_password")))
        response.set_cookie(SESSION_COOKIE, token, max_age=ttl, httponly=True,
                            secure=settings.cookie_secure, samesite="strict", path="/")
        db.update_user(user["user_id"], last_login=utcnow(), failed_attempts=0, locked_until=None)
        return {"token": token, "expires_at": expires, "user": _public_user(user) | {"role": role.value}}

    # =========================================================================
    # Authentication
    # =========================================================================

    @app.post("/auth/login", tags=["Authentication"])
    async def login(body: LoginRequest, request: Request, response: Response) -> dict:
        ip = _client_ip(request)
        user = db.find_user(body.tenant_id, body.username)
        generic = HTTPException(status_code=401, detail="Username or password is incorrect.")

        if not user or not user.get("password_hash"):
            verify_password(body.password, hash_password("timing-equaliser"))
            db.audit(body.tenant_id, body.username, None, "auth.login", "denied", ip=ip, detail="unknown user")
            raise generic
        if user.get("locked_until") and user["locked_until"] > utcnow():
            db.audit(user["tenant_id"], user["username"], user["role"], "auth.login", "locked", ip=ip)
            raise HTTPException(status_code=423, detail="Account is temporarily locked. Try again later.")
        if not user["is_active"] or (user.get("expires_at") and user["expires_at"] < utcnow()):
            db.audit(user["tenant_id"], user["username"], user["role"], "auth.login", "denied", ip=ip,
                     detail="inactive or expired")
            raise HTTPException(status_code=403, detail="This account is disabled or has expired.")
        if not verify_password(body.password, user["password_hash"]):
            db.record_failed_login(user, settings.lockout_threshold, settings.lockout_minutes)
            db.audit(user["tenant_id"], user["username"], user["role"], "auth.login", "denied", ip=ip,
                     detail="bad password")
            raise generic
        if user["totp_enabled"]:
            if not body.totp:
                return {"mfa_required": True}
            problem = accept_totp(user, body.totp)
            if problem == "reused":
                db.audit(user["tenant_id"], user["username"], user["role"], "auth.login", "denied", ip=ip,
                         detail="mfa code reused")
                raise HTTPException(status_code=401, detail=REUSED_CODE)
            if problem:
                db.record_failed_login(user, settings.lockout_threshold, settings.lockout_minutes)
                db.audit(user["tenant_id"], user["username"], user["role"], "auth.login", "denied", ip=ip,
                         detail="bad mfa code")
                raise HTTPException(status_code=401, detail="Authentication code is incorrect.")

        role = Role(user["role"])
        restricted = role == Role.ADMIN and settings.require_mfa_for_admins and not user["totp_enabled"]
        effective = Role.VIEWER if restricted else role
        result = start_session(response, request, user, effective)
        result["mfa_enrolment_required"] = restricted
        result["must_change_password"] = bool(user.get("must_change_password"))
        db.audit(user["tenant_id"], user["username"], effective.value, "auth.login", "success", ip=ip,
                 detail="restricted until MFA enrolment" if restricted else None)
        return result

    @app.post("/auth/logout", tags=["Authentication"])
    async def logout(request: Request, response: Response) -> dict:
        token = token_from_request(request)
        if token:
            try:
                principal = verify_token(token)
                if principal.session_id:
                    db.revoke_session(principal.session_id)
                    _session_cache.pop(principal.session_id, None)
                db.audit(principal.tenant_id, principal.username, principal.role.value, "auth.logout", "success")
            except HTTPException:
                pass
        response.delete_cookie(SESSION_COOKIE, path="/")
        return {"signed_out": True}

    @app.get("/auth/me", tags=["Authentication"])
    async def me(principal: Principal = Depends(current)) -> dict:
        user = db.get_user(principal.subject)
        if not user:
            raise HTTPException(status_code=404, detail="Account not found.")
        return _public_user(user) | {"session_role": principal.role.value,
                                     "role_label": ROLE_LABELS.get(principal.role)}

    @app.post("/auth/password", tags=["Authentication"])
    async def change_password(body: PasswordChange, request: Request, response: Response,
                              principal: Principal = Depends(current)) -> dict:
        user = db.get_user(principal.subject)
        if not user or not verify_password(body.current_password, user["password_hash"] or ""):
            raise HTTPException(status_code=401, detail="Current password is incorrect.")
        problems = password_problems(body.new_password, settings.password_min_length)
        if problems:
            raise HTTPException(status_code=422, detail="Password needs " + "; ".join(problems) + ".")
        db.update_user(user["user_id"], password_hash=hash_password(body.new_password), must_change_password=False)
        db.audit(principal.tenant_id, principal.username, principal.role.value, "auth.password_change", "success")
        # a fresh session: the old one may carry the temporary-password restriction
        if principal.session_id:
            db.revoke_session(principal.session_id)
            _session_cache.pop(principal.session_id, None)
        start_session(response, request, db.get_user(user["user_id"]), principal.role)
        return {"changed": True}

    @app.post("/auth/totp/setup", tags=["Authentication"])
    async def totp_setup(principal: Principal = Depends(current)) -> dict:
        user = db.get_user(principal.subject)
        if user["totp_enabled"]:
            raise HTTPException(status_code=409, detail="Two-factor authentication is already enabled.")
        secret = new_totp_secret()
        db.update_user(user["user_id"], totp_secret=secret)
        return {"secret": secret, "otpauth_uri": totp_uri(secret, user["username"])}

    @app.post("/auth/totp/enable", tags=["Authentication"])
    async def totp_enable(body: TotpEnable, principal: Principal = Depends(current)) -> dict:
        user = db.get_user(principal.subject)
        problem = accept_totp(user, body.code) if user.get("totp_secret") else "wrong"
        if problem:
            raise HTTPException(status_code=401, detail=REUSED_CODE if problem == "reused"
                                else "Code did not match. Check your device clock.")
        db.update_user(user["user_id"], totp_enabled=True)
        db.revoke_user_sessions(user["user_id"])
        db.audit(principal.tenant_id, principal.username, principal.role.value, "auth.mfa_enrolled", "success")
        return {"enabled": True, "sign_in_again": True}

    # =========================================================================
    # nginx auth_request
    # =========================================================================

    @app.get("/auth/verify", tags=["Authorization"], include_in_schema=False)
    async def verify(request: Request, response: Response) -> dict:
        method = request.headers.get("X-Original-Method", "GET").upper()
        path = normalise_path(request.headers.get("X-Original-URI", "/")) or "/"   # as nginx routes it
        token = token_from_request(request)
        if not token:
            raise HTTPException(status_code=401, detail="Authentication required.")
        principal = verify_token(token)
        if not session_ok(principal.session_id):
            raise HTTPException(status_code=401, detail="Session has been signed out.")
        if principal.must_change_password and not path.startswith("/api/gateway/auth/"):
            raise HTTPException(status_code=403, detail="Change your temporary password before continuing.")

        # Cookie-authenticated writes must come from the REXDR web client.
        if method in MUTATING and not request.headers.get("Authorization") \
                and request.headers.get("X-REXDR-Client") != "web":
            raise HTTPException(status_code=403, detail="Missing client header.")

        allowed = authorize(principal.role, method, path) and tenant_may_reach(principal.tenant_id, path)
        if method in MUTATING or not allowed:
            db.audit(principal.tenant_id, principal.username, principal.role.value, "api.request",
                     "allowed" if allowed else "denied", method=method, path=path[:300],
                     ip=request.headers.get("X-Real-IP"))
        if not allowed:
            raise HTTPException(status_code=403, detail="Your role does not permit this action.")

        response.headers["X-REXDR-User"] = principal.username
        response.headers["X-REXDR-Role"] = principal.role.value
        response.headers["X-REXDR-Tenant"] = principal.tenant_id
        return {"ok": True}

    # =========================================================================
    # Single sign-on
    # =========================================================================

    @app.get("/sso/status", tags=["Single sign-on"])
    async def sso_status() -> dict:
        return {"enabled": settings.oidc_enabled, "issuer": settings.oidc_issuer if settings.oidc_enabled else None}

    @app.get("/sso/login", tags=["Single sign-on"])
    async def sso_login() -> RedirectResponse:
        if not settings.oidc_enabled:
            raise HTTPException(status_code=404, detail="Single sign-on is not configured.")
        url, state, nonce, verifier = oidc.new_login()
        db.save_sso_state(state, nonce, verifier)
        return RedirectResponse(url, status_code=302)

    @app.get("/sso/callback", tags=["Single sign-on"])
    async def sso_callback(code: str, state: str, request: Request) -> RedirectResponse:
        saved = db.pop_sso_state(state)
        if not saved:
            raise HTTPException(status_code=400, detail="Sign-in expired or was tampered with. Start again.")
        try:
            claims = oidc.exchange_code(code, saved["verifier"], saved["nonce"])
        except Exception as e:
            logger.warning("SSO exchange failed - error=%s", str(e))
            raise HTTPException(status_code=401, detail="The identity provider did not confirm this sign-in.")
        role = oidc.role_from_claims(claims)
        subject = f"{claims['iss']}|{claims['sub']}"
        user = db.find_by_sso(subject)
        if not user:
            username = claims.get("preferred_username") or claims.get("email") or claims["sub"]
            if db.find_user(DEFAULT_TENANT, username):          # a local account already has that name
                username = f"{username}-sso"
            user_id = db.create_user(username=username, role=role.value, sso_subject=subject,
                                     display_name=claims.get("name"), email=claims.get("email"))
            user = db.get_user(user_id)
        else:
            db.update_user(user["user_id"], role=role.value)
            user = db.get_user(user["user_id"])
        if not user["is_active"]:
            raise HTTPException(status_code=403, detail="This account is disabled.")
        redirect = RedirectResponse("/", status_code=302)
        start_session(redirect, request, user, role)
        db.audit(user["tenant_id"], user["username"], role.value, "auth.sso_login", "success",
                 ip=_client_ip(request))
        return redirect

    # =========================================================================
    # Administration
    # =========================================================================

    @app.get("/users", tags=["Administration"])
    async def list_users(tenant_id: str | None = None,
                         principal: Principal = Depends(require_roles(Role.ADMIN))) -> dict:
        scope = tenant_id if tenant_id and principal.tenant_id == DEFAULT_TENANT else principal.tenant_id
        return {"users": [u | {"role_label": ROLE_LABELS.get(Role(u["role"]))}
                          for u in db.list_users(scope)]}

    @app.post("/users", tags=["Administration"])
    async def create_user(body: UserCreate, principal: Principal = Depends(require_roles(Role.ADMIN))) -> dict:
        tenant_id = body.tenant_id or principal.tenant_id
        if tenant_id != principal.tenant_id:
            if principal.tenant_id != DEFAULT_TENANT:
                raise HTTPException(status_code=403, detail="Only provider administrators create users in another organisation.")
            if not any(t["tenant_id"] == tenant_id for t in db.list_tenants()):
                raise HTTPException(status_code=404, detail="No organisation with that ID. Create it first.")
        if db.find_user(tenant_id, body.username):
            raise HTTPException(status_code=409, detail="That username is taken.")
        temporary = generate_password()
        user_id = db.create_user(tenant_id=tenant_id, username=body.username, role=body.role.value,
                                 display_name=body.display_name, email=body.email,
                                 password_hash=hash_password(temporary), must_change_password=True)
        db.audit(principal.tenant_id, principal.username, principal.role.value, "admin.user_create", "success",
                 detail=f"{body.username} as {body.role.value}" + (f" in {tenant_id}" if tenant_id != principal.tenant_id else ""))
        return {"user_id": user_id, "temporary_password": temporary,
                "note": "Shown once. The user must change it at first sign-in."}

    @app.patch("/users/{user_id}", tags=["Administration"])
    async def update_user(user_id: str, body: UserUpdate,
                          principal: Principal = Depends(require_roles(Role.ADMIN))) -> dict:
        user = db.get_user(user_id)
        if not user or user["tenant_id"] != principal.tenant_id:
            raise HTTPException(status_code=404, detail="User not found.")
        if user_id == principal.subject and (body.role not in (None, Role.ADMIN) or body.is_active is False):
            raise HTTPException(status_code=409, detail="You cannot demote or disable your own account.")
        changes = {k: (v.value if isinstance(v, Role) else v) for k, v in body.model_dump().items() if v is not None}
        db.update_user(user_id, **changes)
        if "role" in changes or changes.get("is_active") is False:
            db.revoke_user_sessions(user_id)
        db.audit(principal.tenant_id, principal.username, principal.role.value, "admin.user_update", "success",
                 detail=f"{user['username']}: {changes}")
        return {"updated": True}

    @app.post("/users/{user_id}/reset-password", tags=["Administration"])
    async def reset_password(user_id: str, principal: Principal = Depends(require_roles(Role.ADMIN))) -> dict:
        user = db.get_user(user_id)
        # provider administrators may also reset users of the organisations they host
        if not user or (user["tenant_id"] != principal.tenant_id and principal.tenant_id != DEFAULT_TENANT):
            raise HTTPException(status_code=404, detail="User not found.")
        temporary = generate_password()
        db.update_user(user_id, password_hash=hash_password(temporary), must_change_password=True,
                       failed_attempts=0, locked_until=None)
        db.revoke_user_sessions(user_id)
        db.audit(principal.tenant_id, principal.username, principal.role.value, "admin.password_reset", "success",
                 detail=user["username"])
        return {"temporary_password": temporary}

    @app.post("/auditors", tags=["Administration"])
    async def invite_auditor(body: AuditorInvite, principal: Principal = Depends(require_roles(Role.ADMIN))) -> dict:
        if db.find_user(principal.tenant_id, body.username):
            raise HTTPException(status_code=409, detail="That username is taken.")
        temporary = generate_password()
        expires = utcnow() + timedelta(days=body.days)
        user_id = db.create_user(tenant_id=principal.tenant_id, username=body.username, role=Role.AUDITOR.value,
                                 display_name=body.display_name, email=body.email,
                                 password_hash=hash_password(temporary), audit_scope=body.audit_scope,
                                 expires_at=expires, must_change_password=True)
        db.audit(principal.tenant_id, principal.username, principal.role.value, "admin.auditor_invite", "success",
                 detail=f"{body.username} scope={body.audit_scope} until={expires.date()}")
        return {"user_id": user_id, "temporary_password": temporary, "expires_at": expires.isoformat()}

    @app.get("/tenants", tags=["Administration"])
    async def list_tenants(principal: Principal = Depends(require_roles(Role.ADMIN))) -> dict:
        return {"tenants": db.list_tenants()}

    @app.post("/tenants", tags=["Administration"])
    async def create_tenant(body: TenantCreate, principal: Principal = Depends(require_roles(Role.ADMIN))) -> dict:
        if principal.tenant_id != DEFAULT_TENANT:
            raise HTTPException(status_code=403, detail="Only provider administrators create tenants.")
        if any(t["tenant_id"] == body.tenant_id for t in db.list_tenants()):
            raise HTTPException(status_code=409, detail="An organisation with that ID already exists.")
        db.create_tenant(body.tenant_id, body.name)
        db.audit(principal.tenant_id, principal.username, principal.role.value, "admin.tenant_create", "success",
                 detail=body.tenant_id)
        return {"created": body.tenant_id}

    @app.get("/audit-log", tags=["Administration"])
    async def audit_log(limit: int = Query(200, ge=1, le=1000), action: str | None = None,
                        principal: Principal = Depends(require_roles(Role.ADMIN, Role.AUDITOR))) -> dict:
        return {"entries": db.audit_entries(principal.tenant_id, limit, action)}

    # =========================================================================
    # Fleet and self-assessment
    # =========================================================================

    @app.get("/fleet", tags=["Fleet"])
    async def fleet(principal: Principal = Depends(current)) -> dict:
        return fleet_state

    @app.get("/self-assessment", tags=["Assurance"])
    async def self_assessment(principal: Principal = Depends(require_roles(Role.GRC, Role.AUDITOR))) -> dict:
        """
        Facts about REXDR's own access control, consumed by the assurance
        service's platform control tests (dogfooding). Facts only - the
        pass/fail judgement belongs to the control test definitions.
        """
        users = db.list_users(principal.tenant_id)
        active = [u for u in users if u["is_active"]]
        admins = [u for u in active if u["role"] == Role.ADMIN.value]
        stale_cutoff = utcnow() - timedelta(days=90)
        return {
            "authentication_enforced": True,
            "session_ttl_hours": settings.session_ttl_hours,
            "lockout_threshold": settings.lockout_threshold,
            "password_min_length": settings.password_min_length,
            "active_users": len(active),
            "admin_count": len(admins),
            "admins_without_mfa": [u["username"] for u in admins if not u["totp_enabled"] and not u["sso_subject"]],
            "mfa_coverage_pct": round(100 * sum(1 for u in active if u["totp_enabled"] or u["sso_subject"])
                                      / max(len(active), 1), 1),
            "stale_accounts": [u["username"] for u in active
                               if (u["last_login"] or u["created_at"]) < stale_cutoff],
            "expired_auditors_still_active": [u["username"] for u in active if u["role"] == Role.AUDITOR.value
                                              and u["expires_at"] and u["expires_at"] < utcnow()],
            "sso_enabled": settings.oidc_enabled,
            "generated_at": utcnow().isoformat(),
        }

    return app
