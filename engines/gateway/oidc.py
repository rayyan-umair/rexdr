"""
rexdr - Identity and Access Gateway
oidc.py - OpenID Connect single sign-on

Author  : Rayyan Umair
Date    : 2026-12-08
Purpose : Authorization-code flow with PKCE against any standards-compliant
          OpenID provider (Entra ID, Okta, Google Workspace, Keycloak, and
          SAML identity providers bridged through an OIDC broker such as
          Keycloak). Verifies the ID token signature against the provider's
          published keys, checks issuer, audience, expiry and nonce, and
          maps IdP groups to REXDR roles.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Every door has one key, and every key is logged."

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import base64
import hashlib
import secrets
from functools import lru_cache
from urllib.parse import urlencode

# -- Third Party -------------------------------------------------------------
import httpx
import jwt

# -- Internal ----------------------------------------------------------------
from gateway.config import settings
from rexdr_core.security import Role

# ============================================================================


@lru_cache(maxsize=1)
def discovery() -> dict:
    """Fetch and cache the provider's discovery document."""
    url = settings.oidc_issuer.rstrip("/") + "/.well-known/openid-configuration"
    response = httpx.get(url, timeout=10.0)
    response.raise_for_status()
    return response.json()


def new_login() -> tuple[str, str, str, str]:
    """Return (authorize_url, state, nonce, code_verifier) for a fresh login."""
    state, nonce = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    params = {
        "response_type": "code",
        "client_id": settings.oidc_client_id,
        "redirect_uri": settings.oidc_redirect_uri,
        "scope": "openid profile email",
        "state": state,
        "nonce": nonce,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    return f"{discovery()['authorization_endpoint']}?{urlencode(params)}", state, nonce, verifier


def exchange_code(code: str, verifier: str, nonce: str) -> dict:
    """Exchange the authorization code and return the verified ID token claims."""
    meta = discovery()
    response = httpx.post(meta["token_endpoint"], data={
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": settings.oidc_redirect_uri,
        "client_id": settings.oidc_client_id,
        "client_secret": settings.oidc_client_secret,
        "code_verifier": verifier,
    }, timeout=15.0)
    response.raise_for_status()
    id_token = response.json()["id_token"]

    signing_key = jwt.PyJWKClient(meta["jwks_uri"]).get_signing_key_from_jwt(id_token)
    claims = jwt.decode(
        id_token,
        signing_key.key,
        algorithms=["RS256", "RS384", "RS512", "ES256", "ES384", "PS256"],
        audience=settings.oidc_client_id,
        issuer=meta["issuer"],
        options={"require": ["exp", "iat", "sub", "iss", "aud"]},
    )
    if claims.get("nonce") != nonce:
        raise ValueError("OIDC nonce mismatch - possible replay.")
    return claims


def role_from_claims(claims: dict) -> Role:
    """Highest-privilege REXDR role granted by any of the user's IdP groups."""
    values = claims.get(settings.oidc_role_claim) or []
    if isinstance(values, str):
        values = [values]
    order = [Role.ADMIN, Role.RESPONDER, Role.GRC, Role.ANALYST, Role.AUDITOR, Role.VIEWER]
    granted = {Role(settings.oidc_role_map[v]) for v in values if v in settings.oidc_role_map}
    for role in order:
        if role in granted:
            return role
    return Role(settings.oidc_default_role)
