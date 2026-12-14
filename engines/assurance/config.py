"""
rexdr - Control Assurance
config.py - Assurance service configuration

Author  : Rayyan Umair
Date    : 2026-12-08
Updated : 2026-12-13 - tenants_config_path.
Purpose : Settings for the control engine: which frameworks are enabled,
          where the catalog lives, how often the scheduler wakes, where
          engines and peer services are reached, and the defaults the risk
          engine uses before a customer enters their own loss figures.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Is it working, and what is the proof?"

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


class AssuranceSettings(BaseEngineSettings):
    engine_id: EngineID = EngineID.ASSURANCE
    api_port: int = 8012

    catalog_dir: Path = Field(default=Path(__file__).parent / "catalog")
    enabled_frameworks: list[str] = Field(
        default_factory=lambda: ["CSF", "ISO27001"],
        description="Frameworks shown and scored. Others stay loaded for mapping and crosswalks.",
    )
    cis_licensed: bool = Field(default=False, description="Set true only with a CIS Product Vendor licence.")
    licensed_dir: Path = Field(default=Path("/config/licensed"))

    scheduler_tick_seconds: int = Field(default=60)
    targets_config_path: Path = Field(default=Path("/config/targets.yaml"))
    tenants_config_path: Path = Field(default=Path("/config/tenants.yaml"),
                                      description="Organisations hosted here (stays in /config; the wizard does not move it).")
    stale_result_factor: float = Field(
        default=3.0,
        description="A test result older than (interval x factor) no longer counts as current evidence.",
    )
    validation_max_age_days: int = Field(default=30, description="A detection validation counts for this long.")

    validation_url: str = Field(default="http://validation:8013")
    gateway_url: str = Field(default="http://gateway:8010")
    cloud_sources_url: str = Field(default="http://cloud-sources:8014")
    intel_url: str = Field(default="http://intel:8015")

    organisation_name: str = Field(default="Your Organisation", description="Shown on reports.")
    risk_simulations: int = Field(default=20000, ge=1000, le=200000)
    currency: str = Field(default="USD")


settings = AssuranceSettings()
