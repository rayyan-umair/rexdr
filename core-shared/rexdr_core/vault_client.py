"""
rexdr - Shared Core
vault_client.py - Write-ahead client for the evidence vault

Author  : Rayyan Umair
Date    : 2026-12-08
Purpose : The only way a REXDR service records evidence. Every record is
          first written to a local spool directory, then delivered to the
          vault; a record that cannot be delivered stays spooled and is
          retried on the next flush. A vault outage therefore delays
          evidence but never loses it - which is the property an auditor
          actually cares about.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Evidence delayed is acceptable. Evidence lost is not."

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import asyncio
import json
import logging
import os
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any

# -- Third Party -------------------------------------------------------------
import httpx

# -- Internal ----------------------------------------------------------------
from rexdr_core.security import DEFAULT_TENANT, canonical_json, internal_headers, utcnow

# ============================================================================

logger = logging.getLogger(__name__)


class EvidenceKind:
    """Canonical evidence kinds. The vault accepts any string; these are the ones REXDR writes."""

    DETECTION         = "detection"
    CONTROL_TEST      = "control_test"
    VALIDATION_RUN    = "validation_run"
    ATTESTATION       = "attestation"
    EXCEPTION         = "exception"
    RESPONSE_ACTION   = "response_action"
    APPROVAL          = "approval"
    CASE_FILE         = "case_file"
    RISK_CHANGE       = "risk_change"
    PLATFORM_AUDIT    = "platform_audit"
    AI_INTERACTION    = "ai_interaction"
    POLICY            = "policy"
    REPORT            = "report"


class VaultClient:
    """
    Spool-first evidence writer. Usage:

        vault = VaultClient(service="assurance", base_url=settings.vault_url,
                            spool_dir=settings.data_dir / "spool")
        await vault.record(EvidenceKind.CONTROL_TEST, subject="TST-VM-001",
                           payload={...}, control_ids=["ISO27001:A.8.8"])
    """

    def __init__(self, service: str, base_url: str, spool_dir: Path, timeout: float = 10.0) -> None:
        self.service = service
        self.base_url = base_url.rstrip("/")
        self.spool_dir = Path(spool_dir)
        self.spool_dir.mkdir(parents=True, exist_ok=True)
        self.timeout = timeout
        self._flush_lock = asyncio.Lock()

    # -------------------------------------------------------------------------
    # Public API
    # -------------------------------------------------------------------------

    async def record(
        self,
        kind: str,
        subject: str,
        payload: dict[str, Any],
        control_ids: list[str] | None = None,
        tenant_id: str = DEFAULT_TENANT,
        observed_at: datetime | None = None,
        valid_from: datetime | None = None,
        actor: str | None = None,
    ) -> str:
        """
        Spool one evidence record and attempt delivery. Returns the
        evidence id, which is stable whether delivery happens now or later.
        """
        evidence_id = str(uuid.uuid4())
        record = {
            "evidence_id": evidence_id,
            "tenant_id":   tenant_id,
            "kind":        kind,
            "source":      self.service,
            "subject":     subject,
            "control_ids": sorted(set(control_ids or [])),
            "payload":     payload,
            "actor":       actor or self.service,
            "observed_at": (observed_at or utcnow()).isoformat(),
            "valid_from":  (valid_from or observed_at or utcnow()).isoformat(),
        }
        self._spool(record)
        await self.flush()
        return evidence_id

    async def flush(self) -> int:
        """Deliver every spooled record, oldest first. Returns how many were delivered."""
        async with self._flush_lock:
            delivered = 0
            files = sorted(self.spool_dir.glob("*.json"))
            if not files:
                return 0
            try:
                async with httpx.AsyncClient(timeout=self.timeout) as client:
                    for path in files:
                        record = json.loads(path.read_text(encoding="utf-8"))
                        response = await client.post(
                            f"{self.base_url}/evidence",
                            content=canonical_json(record),
                            headers={
                                **internal_headers(self.service, record.get("tenant_id", DEFAULT_TENANT)),
                                "Content-Type": "application/json",
                            },
                        )
                        # 409 = already recorded under this evidence id: delivery is idempotent.
                        if response.status_code in (200, 201, 409):
                            path.unlink(missing_ok=True)
                            delivered += 1
                        else:
                            logger.warning(
                                "Vault refused evidence - status=%s body=%s",
                                response.status_code, response.text[:200],
                            )
                            break
            except httpx.HTTPError as e:
                logger.info("Vault unreachable, evidence stays spooled - pending=%d error=%s",
                            len(files) - delivered, str(e))
            return delivered

    def pending(self) -> int:
        return len(list(self.spool_dir.glob("*.json")))

    # -------------------------------------------------------------------------
    # Internal
    # -------------------------------------------------------------------------

    def _spool(self, record: dict) -> None:
        # Timestamp-prefixed names keep delivery in observation order.
        name = f"{utcnow().strftime('%Y%m%dT%H%M%S%f')}-{record['evidence_id']}.json"
        tmp = self.spool_dir / f".{name}.tmp"
        tmp.write_text(canonical_json(record), encoding="utf-8")
        os.replace(tmp, self.spool_dir / name)
