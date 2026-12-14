"""
rexdr - Evidence Vault
main.py - Vault service entry point

Author  : Rayyan Umair
Date    : 2026-12-08
Purpose : Starts the evidence vault: opens the database, loads or creates
          the signing key, verifies the chain once at boot (a broken chain
          is logged loudly but the vault still serves, so the break can be
          investigated), and signs a checkpoint on a fixed interval.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Write once. Prove forever."

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import asyncio
import logging
from contextlib import asynccontextmanager

# -- Third Party -------------------------------------------------------------
import uvicorn

# -- Internal ----------------------------------------------------------------
from vault.api import create_app, create_checkpoint, full_verification
from vault.config import settings
from vault.database import VaultDatabase
from vault.signer import CheckpointSigner

# ============================================================================

logging.basicConfig(level=settings.log_level, format=settings.log_format)
logger = logging.getLogger(__name__)

db = VaultDatabase(data_dir=settings.data_dir)
signer = CheckpointSigner(settings.signing_key_path)


async def checkpoint_loop() -> None:
    """Sign the chain head on a fixed interval, skipping when nothing changed."""
    last_signed = 0
    while True:
        await asyncio.sleep(settings.checkpoint_interval_minutes * 60)
        try:
            seq, _ = db.head()
            if seq and seq != last_signed:
                cp = create_checkpoint(db, signer, reason="scheduled")
                last_signed = seq
                logger.info("Checkpoint signed - seq=%s", cp and cp["seq"])
        except Exception as e:
            logger.error("Checkpoint loop error - error=%s", str(e))


@asynccontextmanager
async def lifespan(app):
    logger.info("=== REXDR Evidence Vault starting - key_id=%s ===", signer.key_id)
    db.connect()
    result = full_verification(db, signer)
    if result["intact"]:
        logger.info("Chain verified at boot - records=%d", result["checked"])
    else:
        logger.critical("EVIDENCE CHAIN BROKEN AT BOOT - %s", result)
    task = asyncio.create_task(checkpoint_loop())
    yield
    task.cancel()
    db.close()
    logger.info("=== Evidence Vault stopped ===")


def main() -> None:
    app = create_app(db, signer)
    app.router.lifespan_context = lifespan
    uvicorn.run(app, host=settings.api_host, port=settings.api_port,
                workers=1, log_level=settings.log_level.lower())


if __name__ == "__main__":
    main()
