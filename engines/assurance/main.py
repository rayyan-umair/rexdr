"""
rexdr - Control Assurance
main.py - Assurance service entry point

Author  : Rayyan Umair
Date    : 2026-12-08
Purpose : Loads and validates the control catalog (refusing to start on
          an inconsistent one), opens the working database, and starts
          the continuous testing scheduler alongside the API.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Is it working, and what is the proof?"

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import asyncio
import logging
from contextlib import asynccontextmanager

# -- Third Party -------------------------------------------------------------
import uvicorn

# -- Internal ----------------------------------------------------------------
from assurance.api import create_app
from assurance.catalog import Catalog
from assurance.config import settings
from assurance.database import AssuranceDatabase
from assurance.runner import AssuranceRunner
from rexdr_core.vault_client import VaultClient

# ============================================================================

logging.basicConfig(level=settings.log_level, format=settings.log_format)
logger = logging.getLogger(__name__)

catalog = Catalog(settings.catalog_dir, settings.cis_licensed, settings.licensed_dir)
db = AssuranceDatabase(data_dir=settings.data_dir)
vault = VaultClient("assurance", settings.vault_url, settings.data_dir / "spool" / "assurance")
runner = AssuranceRunner(db, catalog, vault)


@asynccontextmanager
async def lifespan(app):
    logger.info("=== REXDR Control Assurance starting - frameworks=%s ===", ", ".join(settings.enabled_frameworks))
    db.connect()
    task = asyncio.create_task(runner.loop())
    yield
    task.cancel()
    db.close()


def main() -> None:
    app = create_app(db, catalog, runner, vault)
    app.router.lifespan_context = lifespan
    uvicorn.run(app, host=settings.api_host, port=settings.api_port, workers=1,
                log_level=settings.log_level.lower())


if __name__ == "__main__":
    main()
