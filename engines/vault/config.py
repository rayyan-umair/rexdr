"""
rexdr - Evidence Vault
config.py - Vault service configuration

Author  : Rayyan Umair
Date    : 2026-12-08
Purpose : Settings for the evidence vault. The signing key lives on its
          own mount, separate from the evidence database, so a copy of the
          data volume alone is not enough to forge a valid checkpoint.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Write once. Prove forever."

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


class VaultSettings(BaseEngineSettings):
    engine_id: EngineID = EngineID.VAULT
    api_port: int = 8011

    signing_key_path: Path = Field(
        default=Path("/keys/vault_ed25519.pem"),
        description="Ed25519 private key for checkpoint signatures. Generated on first start.",
    )
    checkpoint_interval_minutes: int = Field(
        default=60,
        description="How often the vault signs a checkpoint over the chain head.",
    )
    anchor_dir: Path = Field(
        default=Path("/anchors"),
        description="Directory where every signed checkpoint is also written as a JSON file, "
                    "for copying to storage the vault cannot rewrite.",
    )
    anchor_webhook: bool = Field(
        default=True,
        description="Also send each checkpoint to the integrations hub for external anchoring.",
    )


settings = VaultSettings()
