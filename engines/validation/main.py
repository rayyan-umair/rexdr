"""
rexdr - Detection Validation Runner
main.py - Validation runner entry point

Author  : Rayyan Umair
Date    : 2026-12-08
Purpose : Starts the validation service with a run worker pool and the
          Sigma rule-change watcher.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Coverage is proven, not declared."

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import asyncio
import logging
from contextlib import asynccontextmanager

# -- Third Party -------------------------------------------------------------
import uvicorn

# -- Internal ----------------------------------------------------------------
from rexdr_core.vault_client import VaultClient
from validation.api import create_app
from validation.config import settings
from validation.runner import ValidationDatabase, ValidationRunner

# ============================================================================

logging.basicConfig(level=settings.log_level, format=settings.log_format)
logger = logging.getLogger(__name__)

db = ValidationDatabase(data_dir=settings.data_dir)
vault = VaultClient("validation", settings.vault_url, settings.data_dir / "spool" / "validation")
runner = ValidationRunner(db, vault)


@asynccontextmanager
async def lifespan(app):
    logger.info("=== REXDR Validation Runner starting - emulation=%s ===", settings.emulation_enabled)
    db.connect()
    tasks = [asyncio.create_task(runner.worker()) for _ in range(settings.max_parallel_runs)]
    tasks.append(asyncio.create_task(runner.watch_rules()))
    yield
    for t in tasks:
        t.cancel()
    db.close()


def main() -> None:
    app = create_app(db, runner)
    app.router.lifespan_context = lifespan
    uvicorn.run(app, host=settings.api_host, port=settings.api_port, workers=1,
                log_level=settings.log_level.lower())


if __name__ == "__main__":
    main()
