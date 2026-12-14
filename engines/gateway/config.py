"""
rexdr - Identity and Access Gateway
config.py - Gateway configuration

Author  : Rayyan Umair
Date    : 2026-12-08
Purpose : Settings for authentication, sessions, lockout, MFA, single
          sign-on and the platform audit log. Every value has a secure
          default; the only things an operator must supply are the
          secrets, which REXDR refuses to start without.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Every door has one key, and every key is logged."

--- Part of the REXDR v2 platform. ---
"""

# -- Third Party -------------------------------------------------------------
from pydantic import Field

# -- Internal ----------------------------------------------------------------
from rexdr_core.identity import EngineID
from rexdr_core.settings import BaseEngineSettings

# ============================================================================


class GatewaySettings(BaseEngineSettings):
    engine_id: EngineID = EngineID.GATEWAY
    api_port: int = 8010

    # -- Sessions --------------------------------------------------------------
    session_ttl_hours: int = Field(default=12, description="Lifetime of an interactive session.")
    cookie_secure: bool = Field(default=True, description="Send the session cookie over HTTPS only.")

    # -- Passwords and lockout -------------------------------------------------
    password_min_length: int = Field(default=12)
    lockout_threshold: int = Field(default=5, description="Failed logins before an account locks.")
    lockout_minutes: int = Field(default=15)
    require_mfa_for_admins: bool = Field(
        default=True, description="Admins must enrol TOTP before their session gains admin rights.",
    )

    # -- Bootstrap -------------------------------------------------------------
    bootstrap_admin_username: str = Field(default="admin")
    bootstrap_admin_password: str = Field(
        default="", description="Initial admin password. If empty, a random one is generated "
                                "and written once to /data/bootstrap-admin.txt (mode 0600).",
    )

    # -- Single sign-on (OIDC) -------------------------------------------------
    oidc_enabled: bool = Field(default=False)
    oidc_issuer: str = Field(default="", description="e.g. https://login.microsoftonline.com/<tenant>/v2.0")
    oidc_client_id: str = Field(default="")
    oidc_client_secret: str = Field(default="")
    oidc_redirect_uri: str = Field(default="https://rexdr.local/api/gateway/sso/callback")
    oidc_role_claim: str = Field(default="groups", description="Claim holding group or role values.")
    oidc_role_map: dict[str, str] = Field(
        default_factory=dict,
        description='Map of IdP group/role value to REXDR role, e.g. {"SOC-Leads": "responder"}.',
    )
    oidc_default_role: str = Field(default="viewer")

    # -- Fleet -----------------------------------------------------------------
    fleet_poll_seconds: int = Field(default=60)
    audit_forward_seconds: int = Field(default=60, description="How often audit entries are sealed into the vault.")


settings = GatewaySettings()
