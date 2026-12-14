"""
rexdr - Evidence Vault
api.py - Evidence vault REST API

Author  : Rayyan Umair
Date    : 2026-12-08
Updated : 2026-12-14 - An export names at most 1,000 records.
Purpose : Exposes the vault. Only REXDR services (internal token) may
          append evidence; people may read, verify and export it according
          to their role. Every response that returns evidence includes the
          hashes needed to check it independently, and /verify recomputes
          the whole chain plus every signed checkpoint on demand.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Write once. Prove forever."

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import logging
import uuid
from datetime import datetime
from typing import Any

# -- Third Party -------------------------------------------------------------
import httpx
from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

# -- Internal ----------------------------------------------------------------
from rexdr_core.identity import EngineID
from rexdr_core.security import (
    Principal, Role, canonical_json, get_principal, internal_headers,
    is_internal_call, require_roles, utcnow,
)
from rexdr_core.service_app import create_service_app
from vault.config import settings
from vault.database import VaultDatabase, iso
from vault.signer import CheckpointSigner

# ============================================================================

logger = logging.getLogger(__name__)


class EvidenceIn(BaseModel):
    evidence_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    tenant_id:   str = "default"
    kind:        str = Field(..., min_length=2, max_length=64)
    source:      str = Field(..., min_length=2, max_length=64)
    subject:     str = Field(..., min_length=1, max_length=256)
    control_ids: list[str] = Field(default_factory=list)
    payload:     dict[str, Any] = Field(default_factory=dict)
    actor:       str | None = None
    observed_at: datetime | None = None
    valid_from:  datetime | None = None


def create_checkpoint(db: VaultDatabase, signer: CheckpointSigner, reason: str) -> dict | None:
    """Sign the current chain head. Returns None for an empty vault."""
    seq, record_hash = db.head()
    if seq == 0:
        return None
    created_at = iso(utcnow())
    cp = {
        "checkpoint_id": str(uuid.uuid4()),
        "seq":           seq,
        "record_hash":   record_hash,
        "created_at":    created_at,
        "key_id":        signer.key_id,
        "signature":     signer.sign(seq, record_hash, created_at),
        "reason":        reason,
    }
    db.insert_checkpoint(cp)
    _anchor(cp)
    return cp


def _anchor(cp: dict) -> None:
    """Copy a checkpoint outside the vault database - a file now, a webhook if enabled."""
    try:
        settings.anchor_dir.mkdir(parents=True, exist_ok=True)
        (settings.anchor_dir / f"checkpoint-{cp['seq']:012d}-{cp['checkpoint_id'][:8]}.json").write_text(
            canonical_json(cp), encoding="utf-8"
        )
    except OSError as e:
        logger.warning("Checkpoint anchor file not written - error=%s", str(e))
    if settings.anchor_webhook:
        try:
            httpx.post(
                f"{settings.integrations_url}/dispatch",
                json={"event": "vault.checkpoint", "severity": "info", "data": cp},
                headers=internal_headers("vault"),
                timeout=5.0,
            )
        except httpx.HTTPError:
            logger.debug("Integrations hub unreachable for checkpoint anchor")


def full_verification(db: VaultDatabase, signer: CheckpointSigner) -> dict:
    """Chain verification plus a check of every checkpoint against the chain."""
    result = db.verify_chain()
    hashes = result.pop("_hashes", {})
    checkpoint_results = []
    for cp in db.checkpoints(limit=10000):
        signature_ok = cp["key_id"] == signer.key_id and signer.verify(
            cp["seq"], cp["record_hash"], cp["created_at"], cp["signature"]
        )
        matches_chain = hashes.get(cp["seq"]) == cp["record_hash"] if result["intact"] else None
        checkpoint_results.append({
            "checkpoint_id": cp["checkpoint_id"], "seq": cp["seq"],
            "signature_valid": signature_ok, "matches_chain": matches_chain,
        })
    bad = [c for c in checkpoint_results if not c["signature_valid"] or c["matches_chain"] is False]
    result.update({
        "checkpoints_checked": len(checkpoint_results),
        "checkpoints_failed":  bad,
        "verified_at":         iso(utcnow()),
        "key_id":              signer.key_id,
    })
    result["intact"] = bool(result["intact"] and not bad)
    return result


def create_app(db: VaultDatabase, signer: CheckpointSigner) -> FastAPI:
    app = create_service_app(
        EngineID.VAULT,
        settings.rexdr_version,
        health_probe=lambda: {"db_healthy": db.is_healthy(), "key_id": signer.key_id},
        description="Append-only, hash-chained, signed evidence store.",
    )

    # -- Write (services only) -------------------------------------------------

    @app.post("/evidence", status_code=201, tags=["Evidence"])
    async def append_evidence(body: EvidenceIn, request: Request) -> dict:
        if not is_internal_call(request):
            raise HTTPException(status_code=403, detail="Only REXDR services may record evidence.")
        try:
            row = db.append(body.model_dump())
        except KeyError:
            return JSONResponse(status_code=409, content={"detail": "Evidence already recorded.",
                                                          "evidence_id": body.evidence_id})
        return {"evidence_id": row["evidence_id"], "seq": row["seq"], "record_hash": row["record_hash"]}

    # -- Read ------------------------------------------------------------------

    @app.get("/evidence", tags=["Evidence"])
    async def list_evidence(
        kind: str | None = None,
        subject: str | None = None,
        control_id: str | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
        limit: int = Query(100, ge=1, le=1000),
        offset: int = Query(0, ge=0),
        principal: Principal = Depends(get_principal),
    ) -> dict:
        items = db.search(principal.tenant_id, kind, subject, control_id, since, until, limit, offset)
        return {"count": len(items), "evidence": items}

    @app.get("/evidence/{evidence_id}", tags=["Evidence"])
    async def get_evidence(evidence_id: str, principal: Principal = Depends(get_principal)) -> dict:
        item = db.get(principal.tenant_id, evidence_id)
        if not item:
            raise HTTPException(status_code=404, detail="Evidence not found.")
        return item

    @app.get("/as-of", tags=["Time Machine"])
    async def as_of(
        at: datetime,
        kind: str | None = None,
        include_late: bool = False,
        principal: Principal = Depends(get_principal),
    ) -> dict:
        items = db.as_of(principal.tenant_id, at, kind, include_late)
        return {"as_of": iso(at), "count": len(items), "evidence": items}

    @app.get("/stats", tags=["Platform"])
    async def stats(principal: Principal = Depends(get_principal)) -> dict:
        return db.stats(principal.tenant_id)

    # -- Integrity -------------------------------------------------------------

    @app.get("/verify", tags=["Integrity"])
    async def verify(principal: Principal = Depends(get_principal)) -> dict:
        return full_verification(db, signer)

    @app.get("/checkpoints", tags=["Integrity"])
    async def list_checkpoints(limit: int = Query(100, ge=1, le=1000),
                               principal: Principal = Depends(get_principal)) -> dict:
        return {"key_id": signer.key_id, "checkpoints": db.checkpoints(limit)}

    @app.post("/checkpoints", tags=["Integrity"])
    async def checkpoint_now(
        reason: str = "manual",
        principal: Principal = Depends(require_roles(Role.GRC, Role.RESPONDER)),
    ) -> dict:
        cp = create_checkpoint(db, signer, reason=f"{reason} by {principal.username}")
        if not cp:
            raise HTTPException(status_code=409, detail="The vault is empty; nothing to checkpoint.")
        return cp

    @app.get("/public-key", tags=["Integrity"])
    async def public_key() -> dict:
        # Deliberately unauthenticated: anyone verifying a checkpoint needs it.
        return {"key_id": signer.key_id, "algorithm": "Ed25519", "public_key_pem": signer.public_pem(),
                "message_format": "rexdr-vault-checkpoint|v1|{seq}|{record_hash}|{created_at}"}

    # -- Export ----------------------------------------------------------------

    @app.post("/export", tags=["Export"])
    async def export_bundle(body: dict, principal: Principal = Depends(get_principal)) -> dict:
        """
        Export a self-verifying bundle: the requested records, their hashes,
        the latest checkpoint that covers them, and the public key. Used by
        the assurance service when it builds an evidence pack.
        """
        ids: list[str] = (body.get("evidence_ids") or [])[:1000]
        control_id = body.get("control_id")
        records = [db.get(principal.tenant_id, i) for i in ids] if ids else \
            db.search(principal.tenant_id, control_id=control_id, limit=1000)
        records = [r for r in records if r]
        max_seq = max((r["seq"] for r in records), default=0)
        covering = next((c for c in reversed(db.checkpoints(10000)) if c["seq"] >= max_seq), None)
        if records and covering is None:
            # Nothing signed covers these records yet (the hourly checkpoint
            # has not run since they arrived). Sign the head now, so the
            # bundle always carries a signature an auditor can verify.
            covering = create_checkpoint(db, signer, f"export by {principal.username}")
        return {
            "generated_at": iso(utcnow()),
            "records": records,
            "checkpoint": covering,
            "public_key": signer.public_pem(),
            "key_id": signer.key_id,
            "verification": "Recompute sha256(payload) and sha256(prev_hash + '\\n' + canonical(core)) "
                            "per docs/evidence-integrity.md, then verify the checkpoint signature.",
        }

    return app
