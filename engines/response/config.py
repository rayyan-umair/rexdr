"""
rexdr - Incident Response Orchestration Engine
config.py - Engine configuration and settings

Author  : Rayyan Umair
Date    : 2026-06-18
Updated : 2026-12-08 - REXDR v2. Replaced auto_contain_critical and
          auto_contain_high with approval settings: containment is never
          executed unattended. Added per-severity case SLAs and the vault
          URL used to record cases, approvals and actions as evidence.
Purpose : Defines all configuration for the Incident Response
          Orchestration engine. Extends BaseEngineSettings with
          playbook loading, forensic case file, and containment
          integration settings.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Verify the threat. Execute the isolation. Preserve the evidence."

--- Part of the REXDR platform. ---
"""

# -- Standard Library --------------------------------------------------------
from pathlib import Path

# -- Third Party -------------------------------------------------------------
from pydantic import Field

# -- Internal ----------------------------------------------------------------
from rexdr_core.identity import EngineID
from rexdr_core.settings import BaseEngineSettings

# ============================================================================


class ResponseSettings(BaseEngineSettings):
    """
    Configuration for the Incident Response Orchestration engine.
    Extends BaseEngineSettings with playbook and case file settings.
    """

    # Engine identity - fixed, not configurable
    engine_id: EngineID = EngineID.RESPONSE
    api_port:  int      = Field(default=8005)

    # -------------------------------------------------------------------------
    # ZeroMQ subscriptions - response listens to SIEM and identity
    # -------------------------------------------------------------------------

    zmq_subscriber_ports: list[int] = Field(
        default=[5555, 5557, 5558],
        description="ZeroMQ ports response subscribes to.",
    )

    # -------------------------------------------------------------------------
    # Playbooks
    # -------------------------------------------------------------------------

    playbooks_path: Path = Field(
        default=Path("/config/playbooks"),
        description="Directory containing YAML playbook files.",
    )

    playbook_hot_reload_seconds: int = Field(
        default=60,
        description="How often in seconds to check for playbook file changes.",
    )

    # -------------------------------------------------------------------------
    # Forensic case files
    # -------------------------------------------------------------------------

    cases_dir: Path = Field(
        default=Path("/cases"),
        description="Directory where immutable forensic case files are written.",
    )

    # -------------------------------------------------------------------------
    # Containment integrations
    # -------------------------------------------------------------------------

    identity_engine_url: str = Field(
        default="http://identity:8004",
        description="Base URL for the Identity engine API - used for AD account lockdown.",
    )

    approval_min_severity: str = Field(
        default="high",
        description="Lowest chain severity for which matched containment actions are put up for approval. "
                    "Below it, playbooks only document the case.",
    )

    approval_ttl_hours: int = Field(
        default=4,
        description="A containment request no one decides on within this window expires and is recorded as such.",
    )

    safe_actions: list[str] = Field(
        default_factory=lambda: ["alert_administrator", "log_only"],
        description="Non-destructive actions that run without approval. Containment is never on this list.",
    )

    case_sla_hours: dict[str, int] = Field(
        default_factory=lambda: {"critical": 4, "high": 24, "medium": 72, "low": 168, "info": 336},
        description="Time to containment or closure per case severity.",
    )

    # -------------------------------------------------------------------------
    # Orchestrator
    # -------------------------------------------------------------------------

    orchestrator_poll_interval_seconds: int = Field(
        default=10,
        description="How often in seconds the orchestrator checks for new chains to respond to.",
    )

    siem_engine_url: str = Field(
        default="http://siem:8002",
        description="Base URL for the SIEM engine API - used to fetch active chains.",
    )


# Singleton settings instance
settings = ResponseSettings()