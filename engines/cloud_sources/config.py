"""
rexdr - Cloud and Identity Sources
config.py - Source connection settings

Author  : Rayyan Umair
Date    : 2026-12-08
Purpose : Credentials and paths for Microsoft Entra ID / M365 (Graph API),
          AWS CloudTrail, Kubernetes audit webhooks, Zeek and Suricata.
          Every source is optional and independent: an unconfigured source
          reports "not configured", and the control tests that depend on
          it record no_data rather than a pass.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"The perimeter moved. The evidence has to follow it."

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
from pathlib import Path

# -- Third Party -------------------------------------------------------------
from pydantic import Field

# -- Internal ----------------------------------------------------------------
from rexdr_core.identity import EngineID
from rexdr_core.settings import BaseEngineSettings

# ============================================================================


class CloudSettings(BaseEngineSettings):
    engine_id: EngineID = EngineID.CLOUD_SOURCES
    api_port: int = 8014
    poll_seconds: int = Field(default=300)

    # -- Microsoft Entra ID / M365 (app registration, application permissions:
    #    AuditLog.Read.All, Directory.Read.All, UserAuthenticationMethod.Read.All)
    entra_tenant_id: str = Field(default="")
    entra_client_id: str = Field(default="")
    entra_client_secret: str = Field(default="")
    mfa_fatigue_threshold: int = Field(default=5, description="MFA denials for one user within the window.")
    mfa_fatigue_window_minutes: int = Field(default=15)

    # -- AWS CloudTrail (standard boto3 credential chain; read-only policy)
    aws_enabled: bool = Field(default=False)
    aws_regions: list[str] = Field(default_factory=lambda: ["us-east-1"])

    # -- Kubernetes audit webhook (point the API server's audit webhook here)
    k8s_webhook_token: str = Field(default="", description="Bearer token the API server must present.")

    # -- Network security monitoring files (mounted read-only)
    zeek_log_dir: Path = Field(default=Path("/nsm/zeek"))
    suricata_eve_path: Path = Field(default=Path("/nsm/suricata/eve.json"))
    zeek_long_connection_hours: float = Field(default=8.0)


settings = CloudSettings()
