"""
rexdr - Detection Validation Runner
config.py - Validation runner configuration

Author  : Rayyan Umair
Date    : 2026-12-08
Purpose : Settings for safe adversary emulation. Emulation is OFF by
          default, may only touch hosts listed in the lab allowlist, only
          runs signed test content, and every run needs an explicit lab
          confirmation from a responder. Replay-based Sigma regression
          tests touch no host and can run in CI.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Coverage is proven, not declared."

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


class ValidationSettings(BaseEngineSettings):
    engine_id: EngineID = EngineID.VALIDATION
    api_port: int = 8013

    emulation_enabled: bool = Field(default=False, description="Master switch for live emulation against the lab.")
    lab_config_path: Path = Field(default=Path("/config/validation/lab.yaml"))
    tests_dir: Path = Field(default=Path("/config/validation/tests"))
    signing_public_key: Path = Field(default=Path("/config/validation/signing_public.pem"))
    require_signed_tests: bool = Field(default=True, description="Refuse test files without a valid signature.")

    winrm_username: str = Field(default="", description="Lab-only account used for emulation steps.")
    winrm_password: str = Field(default="")
    winrm_transport: str = Field(default="ntlm")

    siem_url: str = Field(default="http://siem:8002")
    rule_watch_seconds: int = Field(default=300, description="How often the runner checks for Sigma rule changes.")
    poll_seconds: int = Field(default=10, description="How often a running test polls for its detection.")
    max_parallel_runs: int = Field(default=1, ge=1, le=4)


settings = ValidationSettings()
