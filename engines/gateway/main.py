"""
rexdr - Identity and Access Gateway
main.py - Gateway entry point and background jobs

Author  : Rayyan Umair
Date    : 2026-12-08
Updated : 2026-12-14 - The fleet poll checks every service at once.
Purpose : Starts the gateway. On first boot it creates the bootstrap
          administrator (with a generated password written once to a
          0600 file if none was configured). Two background jobs run:
          sealing the platform audit log into the evidence vault, and
          polling every service's /health and /info for the fleet view
          and version-drift detection.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Every door has one key, and every key is logged."

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import asyncio
import logging
import os
from contextlib import asynccontextmanager

# -- Third Party -------------------------------------------------------------
import httpx
import uvicorn

# -- Internal ----------------------------------------------------------------
from gateway.api import create_app
from gateway.config import settings
from gateway.credentials import generate_password, hash_password
from gateway.database import GatewayDatabase
from rexdr_core.engine_api import DEFAULT_ENGINE_URLS
from rexdr_core.security import DEFAULT_TENANT, Role, utcnow
from rexdr_core.vault_client import EvidenceKind, VaultClient

# ============================================================================

logging.basicConfig(level=settings.log_level, format=settings.log_format)
logger = logging.getLogger(__name__)

db = GatewayDatabase(data_dir=settings.data_dir)
vault = VaultClient("gateway", settings.vault_url, settings.data_dir / "spool" / "gateway")
fleet_state: dict = {"services": [], "checked_at": None, "version_drift": []}

FLEET_TARGETS = {
    **DEFAULT_ENGINE_URLS,
    "gateway":      f"http://127.0.0.1:{settings.api_port}",
    "vault":        settings.vault_url,
    "assurance":    "http://assurance:8012",
    "validation":   "http://validation:8013",
    "ai_gateway":   "http://ai-gateway:8016",
    "integrations": settings.integrations_url,
    "setup":        "http://setup:8019",
}


def bootstrap_admin() -> None:
    if db.count_users():
        return
    password = settings.bootstrap_admin_password or generate_password()
    db.create_user(tenant_id=DEFAULT_TENANT, username=settings.bootstrap_admin_username, role=Role.ADMIN.value,
                   display_name="Platform Administrator", password_hash=hash_password(password),
                   must_change_password=True)
    if not settings.bootstrap_admin_password:
        path = settings.data_dir / "bootstrap-admin.txt"
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(f"username: {settings.bootstrap_admin_username}\npassword: {password}\n"
                    f"Change this password at first sign-in, then delete this file.\n")
        logger.warning("Bootstrap admin created - credentials written to %s", path)
    db.audit(DEFAULT_TENANT, "system", None, "admin.bootstrap", "success",
             detail=f"created {settings.bootstrap_admin_username}")


async def seal_audit_loop() -> None:
    """Move audit entries into the vault in batches, then mark them sealed."""
    while True:
        await asyncio.sleep(settings.audit_forward_seconds)
        try:
            entries = db.unsealed_audit()
            by_tenant: dict[str, list[dict]] = {}
            for e in entries:
                by_tenant.setdefault(e["tenant_id"], []).append(e)
            for tenant_id, batch in by_tenant.items():
                await vault.record(
                    EvidenceKind.PLATFORM_AUDIT,
                    subject="platform-audit-log",
                    payload={"entries": batch, "count": len(batch)},
                    control_ids=["ISO27001:A.8.15", "CSF:PR.AA-05", "NIST80053:AU-2"],
                    tenant_id=tenant_id,
                )
                db.mark_sealed([e["entry_id"] for e in batch])
            await vault.flush()
        except Exception as e:
            logger.error("Audit sealing failed - error=%s", str(e))


async def fleet_loop() -> None:
    """Poll every service; report health, version and drift from the platform version."""
    while True:
        async with httpx.AsyncClient(timeout=5.0) as client:
            async def probe(name: str, base: str) -> dict:
                entry = {"service": name, "url": base, "status": "unreachable", "version": None}
                try:
                    health = (await client.get(f"{base}/health")).json()
                    entry["status"] = health.get("status", "unknown")
                    entry["version"] = health.get("version")
                    entry["stats"] = health.get("stats")
                except Exception:
                    pass
                return entry
            # all at once: one slow service no longer delays the whole picture
            services = list(await asyncio.gather(*(probe(n, b) for n, b in FLEET_TARGETS.items())))
        expected = settings.rexdr_version
        fleet_state.update({
            "services": services,
            "checked_at": utcnow().isoformat(),
            "expected_version": expected,
            "version_drift": [s["service"] for s in services
                              if s["version"] and s["version"].split(".")[0] != expected.split(".")[0]],
        })
        await asyncio.sleep(settings.fleet_poll_seconds)


@asynccontextmanager
async def lifespan(app):
    logger.info("=== REXDR Identity and Access Gateway starting ===")
    db.connect()
    bootstrap_admin()
    tasks = [asyncio.create_task(seal_audit_loop()), asyncio.create_task(fleet_loop())]
    yield
    for t in tasks:
        t.cancel()
    db.close()


def main() -> None:
    app = create_app(db, fleet_state)
    app.router.lifespan_context = lifespan
    uvicorn.run(app, host=settings.api_host, port=settings.api_port, workers=1,
                log_level=settings.log_level.lower())


if __name__ == "__main__":
    main()
