"""
rexdr - Shared Core
security.py - Identity, roles, session tokens and integrity primitives

Author  : Rayyan Umair
Date    : 2026-12-08
Updated : 2026-12-14 - Sessions started with a temporary password carry a
          claim, so the gateway admits nothing but the password change
          until it is done.
Purpose : The single place every REXDR v2 service learns who is calling
          it and what they may do. Defines the role model, issues and
          verifies signed session tokens, authenticates service-to-service
          calls, and provides the canonical JSON and hashing helpers the
          evidence vault depends on. A service never parses a token or
          compares a secret on its own - it imports from here, so the
          rules cannot drift between services.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Trust is verified, never assumed."

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import hashlib
import hmac
import json
import os
import time
import uuid
from datetime import date, datetime, timezone
from enum import Enum
from typing import Any, Iterable

# -- Third Party -------------------------------------------------------------
import jwt
from fastapi import Depends, HTTPException, Request, status
from starlette.requests import HTTPConnection
from pydantic import BaseModel, Field

# ============================================================================

TOKEN_ISSUER    = "rexdr-gateway"
TOKEN_AUDIENCE  = "rexdr"
TOKEN_ALGORITHM = "HS256"
SESSION_COOKIE  = "rexdr_session"
INTERNAL_HEADER = "X-REXDR-Internal"
DEFAULT_TENANT  = "default"


class Role(str, Enum):
    """
    Platform roles, ordered from most to least privileged. A user holds
    exactly one role per tenant. Separation of duties is deliberate:
    a responder can approve containment but cannot change controls, and
    a GRC lead can accept risk but cannot approve containment.
    """

    ADMIN     = "admin"       # Everything, including users and settings
    RESPONDER = "responder"   # Approves and rolls back response actions
    ANALYST   = "analyst"     # Investigates; requests actions; cannot approve
    GRC       = "grc"         # Controls, attestations, exceptions, risk
    AUDITOR   = "auditor"     # Read-only, time-limited, scoped to one audit
    VIEWER    = "viewer"      # Read-only dashboards


ROLE_LABELS = {
    Role.ADMIN:     "Administrator",
    Role.RESPONDER: "Incident Responder",
    Role.ANALYST:   "Security Analyst",
    Role.GRC:       "GRC Lead",
    Role.AUDITOR:   "External Auditor",
    Role.VIEWER:    "Viewer",
}


class Principal(BaseModel):
    """The authenticated caller of a request - a person or a service."""

    subject:     str           = Field(..., description="User id, or service name for internal calls")
    username:    str           = Field(..., description="Display username")
    role:        Role          = Field(...)
    tenant_id:   str           = Field(default=DEFAULT_TENANT)
    is_service:  bool          = Field(default=False)
    audit_scope: str | None    = Field(default=None, description="Audit id an auditor is limited to")
    session_id:  str | None    = Field(default=None)
    must_change_password: bool = Field(default=False, description="Signed in with a temporary password")

    def has_any(self, roles: Iterable[Role]) -> bool:
        return self.role in set(roles)


# ============================================================================
# Secrets
# ============================================================================

def _secret(name: str) -> str:
    """
    Read a security secret from the environment. Refuses to run with an
    empty or placeholder value outside development, because a guessable
    signing secret would make every other control in the platform void.
    """
    value = os.environ.get(name, "")
    env = os.environ.get("ENVIRONMENT", "production").lower()
    if (not value or value.startswith("change-me")) and env not in ("development", "testing"):
        raise RuntimeError(
            f"{name} is not set. Generate one with `python scripts/generate_secrets.py` "
            f"and place it in .env before starting REXDR."
        )
    return value or f"insecure-dev-{name.lower()}"


def jwt_secret() -> str:
    return _secret("JWT_SECRET")


def internal_token() -> str:
    return _secret("INTERNAL_TOKEN")


# ============================================================================
# Session tokens
# ============================================================================

def issue_token(
    subject: str,
    username: str,
    role: Role,
    tenant_id: str = DEFAULT_TENANT,
    ttl_seconds: int = 12 * 3600,
    audit_scope: str | None = None,
    session_id: str | None = None,
    must_change_password: bool = False,
) -> tuple[str, int]:
    """Issue a signed session token. Returns (token, expires_at_epoch)."""
    now = int(time.time())
    expires = now + ttl_seconds
    claims = {
        "iss":   TOKEN_ISSUER,
        "aud":   TOKEN_AUDIENCE,
        "sub":   subject,
        "usr":   username,
        "rol":   role.value,
        "ten":   tenant_id,
        "iat":   now,
        "nbf":   now - 5,
        "exp":   expires,
        "jti":   session_id or str(uuid.uuid4()),
    }
    if audit_scope:
        claims["aud_scope"] = audit_scope
    if must_change_password:
        claims["chg"] = True            # nginx admits only the password change until it is done
    return jwt.encode(claims, jwt_secret(), algorithm=TOKEN_ALGORITHM), expires


def verify_token(token: str) -> Principal:
    """Verify a session token and return its principal. Raises 401 on any failure."""
    try:
        claims = jwt.decode(
            token,
            jwt_secret(),
            algorithms=[TOKEN_ALGORITHM],
            audience=TOKEN_AUDIENCE,
            issuer=TOKEN_ISSUER,
            options={"require": ["exp", "iat", "sub", "rol"]},
        )
        return Principal(
            subject     = claims["sub"],
            username    = claims.get("usr", claims["sub"]),
            role        = Role(claims["rol"]),
            tenant_id   = claims.get("ten", DEFAULT_TENANT),
            audit_scope = claims.get("aud_scope"),
            session_id  = claims.get("jti"),
            must_change_password = bool(claims.get("chg")),
        )
    except (jwt.PyJWTError, ValueError, KeyError) as e:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session is invalid or has expired.",
        ) from e


def token_from_request(request: Request) -> str | None:
    """Extract a session token from the Authorization header or session cookie."""
    header = request.headers.get("Authorization", "")
    if header.lower().startswith("bearer "):
        return header[7:].strip()
    return request.cookies.get(SESSION_COOKIE)


# ============================================================================
# FastAPI dependencies
# ============================================================================

def is_internal_call(request: Request) -> bool:
    """True when the request carries the valid service-to-service secret."""
    supplied = request.headers.get(INTERNAL_HEADER, "")
    return bool(supplied) and hmac.compare_digest(supplied, internal_token())


async def get_principal(request: Request) -> Principal:
    """
    Resolve the caller of a request. Service calls authenticate with the
    internal token and act as an admin-equivalent service principal in the
    tenant named by X-REXDR-Tenant. Everything else needs a valid session.
    """
    if is_internal_call(request):
        return Principal(
            subject    = request.headers.get("X-REXDR-Service", "service"),
            username   = request.headers.get("X-REXDR-Service", "service"),
            role       = Role.ADMIN,
            tenant_id  = request.headers.get("X-REXDR-Tenant", DEFAULT_TENANT),
            is_service = True,
        )

    token = token_from_request(request)
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
        )
    principal = verify_token(token)
    request.state.principal = principal
    return principal


async def require_internal(request: Request) -> None:
    """Dependency for endpoints only REXDR services may call (for example AD lockdown)."""
    if not is_internal_call(request):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Internal service endpoint.")


def require_roles(*roles: Role):
    """
    Dependency factory that admits only the listed roles. Admins are always
    admitted. Usage: `principal: Principal = Depends(require_roles(Role.GRC))`.
    """
    allowed = set(roles) | {Role.ADMIN}

    async def _dependency(principal: Principal = Depends(get_principal)) -> Principal:
        if principal.role not in allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{principal.role.value}' may not perform this action.",
            )
        return principal

    return _dependency


READ_ROLES  = tuple(Role)
WRITE_ROLES = (Role.ADMIN, Role.RESPONDER, Role.ANALYST, Role.GRC)


def internal_headers(service: str, tenant_id: str = DEFAULT_TENANT) -> dict[str, str]:
    """Headers a service attaches when it calls another REXDR service."""
    return {
        INTERNAL_HEADER:   internal_token(),
        "X-REXDR-Service": service,
        "X-REXDR-Tenant":  tenant_id,
    }


# ============================================================================
# Service-wide authentication (v1 engines)
# ============================================================================

class ServiceAuthMiddleware:
    """
    ASGI middleware that refuses any HTTP or WebSocket request without a
    valid session or the internal service token.

    The v1 engines were written for a trusted network and check nothing per
    route. nginx authenticates every browser request, but a request that
    reaches an engine port directly - a misconfigured firewall, a pod
    without a NetworkPolicy - must still be refused. Mounting this on an
    engine makes that true without touching each route.

    A valid session is not enough. The capture engines listen on the server's
    own network, so anyone who has signed in could copy their session and call
    them directly. `service` is the engine's name in nginx's /api/<service>/
    routes: the session is held to the same role and organisation rules there
    as at the gateway. Without it, only the internal token is accepted.

    Only the liveness probes stay public, because Docker and Kubernetes
    poll them without credentials.
    """

    PUBLIC_PATHS = frozenset({"/health", "/info"})

    def __init__(self, app, service: str | None = None,
                 public_paths: set[str] | frozenset[str] | None = None) -> None:
        self.app = app
        self.service = service
        self.public = frozenset(public_paths) if public_paths is not None else self.PUBLIC_PATHS

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] not in ("http", "websocket") or scope.get("path") in self.public:
            await self.app(scope, receive, send)
            return
        status_code = self._judge(HTTPConnection(scope), scope)
        if status_code == 200:
            await self.app(scope, receive, send)
            return
        if scope["type"] == "websocket":
            await send({"type": "websocket.close", "code": 4000 + status_code})
            return
        body = (b'{"detail":"Authentication required."}' if status_code == 401
                else b'{"detail":"Your role does not permit this action."}')
        await send({"type": "http.response.start", "status": status_code, "headers": [
            (b"content-type", b"application/json"), (b"content-length", str(len(body)).encode()),
            (b"www-authenticate", b"Bearer")]})
        await send({"type": "http.response.body", "body": body})

    def _judge(self, conn: HTTPConnection, scope) -> int:
        """200, 401 (not signed in) or 403 (signed in, not allowed)."""
        from rexdr_core.policy import authorize, tenant_may_reach   # policy imports Role from here

        supplied = conn.headers.get(INTERNAL_HEADER, "")
        if supplied and hmac.compare_digest(supplied, internal_token()):
            return 200
        header = conn.headers.get("Authorization", "")
        token = header[7:].strip() if header.lower().startswith("bearer ") else conn.cookies.get(SESSION_COOKIE)
        if not token:
            return 401
        try:
            principal = verify_token(token)
        except HTTPException:
            return 401
        prefix = "ws-api" if scope["type"] == "websocket" else "api"
        path = f"/{prefix}/{self.service}{scope.get('path', '/')}"
        allowed = (self.service is not None and not principal.must_change_password
                   and authorize(principal.role, scope.get("method", "GET"), path)
                   and tenant_may_reach(principal.tenant_id, path))
        return 200 if allowed else 403


# ============================================================================
# Integrity primitives
# ============================================================================

def _json_default(value: Any) -> Any:
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc).isoformat()
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, (uuid.UUID, Enum)):
        return str(value.value if isinstance(value, Enum) else value)
    if isinstance(value, (set, frozenset)):
        return sorted(value)
    if isinstance(value, BaseModel):
        return value.model_dump(mode="json")
    return str(value)


def canonical_json(value: Any) -> str:
    """
    Deterministic JSON - sorted keys, no whitespace, UTC timestamps.
    The same logical record always produces the same bytes, which is what
    makes a hash over it meaningful months later in front of an auditor.
    """
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=_json_default,
    )


def sha256_hex(data: str | bytes) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def utcnow() -> datetime:
    return datetime.now(timezone.utc)
