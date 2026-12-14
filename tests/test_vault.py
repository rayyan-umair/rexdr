"""
rexdr - Test Suite
test_vault.py - Evidence vault integrity tests

Author  : Rayyan Umair
Date    : 2026-12-08
Purpose : Proves the Phase 1 exit criterion "a tamper test on the vault is
          caught": edits to a payload, to record fields, deletion of a
          record, and a forged checkpoint must each be detected. Also
          checks the Time Machine returns the record current at a date.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Untested is unfinished."

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import uuid
from datetime import datetime, timedelta, timezone

# -- Third Party -------------------------------------------------------------
import pytest
from fastapi.testclient import TestClient

# -- Internal ----------------------------------------------------------------
from rexdr_core.security import INTERNAL_HEADER, Role, internal_token, issue_token
from vault.api import create_app, create_checkpoint, full_verification
from vault.database import VaultDatabase
from vault.signer import CheckpointSigner

# ============================================================================


def _record(subject: str, status: str, valid_from: datetime) -> dict:
    return {
        "evidence_id": str(uuid.uuid4()), "tenant_id": "default", "kind": "control_test",
        "source": "assurance", "subject": subject, "control_ids": ["ISO27001:A.8.8"],
        "payload": {"status": status, "detail": "test"}, "observed_at": valid_from, "valid_from": valid_from,
    }


@pytest.fixture
def vault(data_dir, tmp_path):
    db = VaultDatabase(data_dir)
    db.connect()
    signer = CheckpointSigner(tmp_path / "keys" / "k.pem")
    yield db, signer
    db.close()


def test_clean_chain_verifies(vault):
    db, signer = vault
    for i in range(5):
        db.append(_record(f"T-{i}", "pass", datetime.now(timezone.utc)))
    create_checkpoint(db, signer, "test")
    result = full_verification(db, signer)
    assert result["intact"] and result["checked"] == 5 and result["checkpoints_checked"] == 1


def test_payload_tamper_detected(vault):
    db, signer = vault
    for i in range(3):
        db.append(_record(f"T-{i}", "fail", datetime.now(timezone.utc)))
    db.execute("UPDATE evidence SET payload = ? WHERE seq = 2", ['{"detail":"test","status":"pass"}'])
    result = full_verification(db, signer)
    assert not result["intact"] and result["broken_seq"] == 2
    assert "payload" in result["problem"]


def test_field_tamper_and_rehash_detected(vault):
    db, signer = vault
    for i in range(3):
        db.append(_record(f"T-{i}", "fail", datetime.now(timezone.utc)))
    db.execute("UPDATE evidence SET subject = 'forged' WHERE seq = 1")
    assert not full_verification(db, signer)["intact"]


def test_deletion_detected(vault):
    db, signer = vault
    for i in range(4):
        db.append(_record(f"T-{i}", "pass", datetime.now(timezone.utc)))
    db.execute("DELETE FROM evidence WHERE seq = 2")
    result = full_verification(db, signer)
    assert not result["intact"] and "gap" in result["problem"]


def test_forged_checkpoint_detected(vault):
    db, signer = vault
    db.append(_record("T-1", "pass", datetime.now(timezone.utc)))
    cp = create_checkpoint(db, signer, "test")
    db.execute("UPDATE checkpoints SET record_hash = ? WHERE checkpoint_id = ?", ["f" * 64, cp["checkpoint_id"]])
    result = full_verification(db, signer)
    assert not result["intact"] and result["checkpoints_failed"]


def test_time_machine_returns_record_current_at_date(vault):
    db, _ = vault
    now = datetime.now(timezone.utc)
    db.append(_record("TST-VM-001", "pass", now - timedelta(days=30)))
    db.append(_record("TST-VM-001", "fail", now - timedelta(days=5)))
    # Strict view: backfilled records were not known 20 days ago.
    assert db.as_of("default", now - timedelta(days=20)) == []
    month_ago = db.as_of("default", now - timedelta(days=20), include_late=True)
    today = db.as_of("default", datetime.now(timezone.utc))
    assert month_ago[0]["payload"]["status"] == "pass" and month_ago[0]["late"] is True
    assert today[0]["payload"]["status"] == "fail" and today[0]["late"] is False


def test_api_requires_internal_token_to_write(vault):
    db, signer = vault
    client = TestClient(create_app(db, signer))
    body = {"kind": "control_test", "source": "assurance", "subject": "s", "payload": {}}
    assert client.post("/evidence", json=body).status_code == 403
    ok = client.post("/evidence", json=body, headers={INTERNAL_HEADER: internal_token()})
    assert ok.status_code == 201
    token, _ = issue_token("u1", "auditor1", Role.AUDITOR)
    listed = client.get("/evidence", headers={"Authorization": f"Bearer {token}"})
    assert listed.status_code == 200 and listed.json()["count"] == 1
    assert client.get("/evidence").status_code == 401


def test_export_always_carries_a_covering_signed_checkpoint(vault, monkeypatch, tmp_path):
    """An evidence pack built before the hourly checkpoint must still be verifiable."""
    import base64
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    from rexdr_core.security import canonical_json, sha256_hex
    from vault.config import settings
    monkeypatch.setattr(settings, "anchor_dir", tmp_path / "anchors")
    db, signer = vault
    for i in range(3):
        db.append(_record(f"s{i}", "pass", datetime.now(timezone.utc)))
    client = TestClient(create_app(db, signer))
    bundle = client.post("/export", json={}, headers={INTERNAL_HEADER: internal_token()}).json()
    cp = bundle["checkpoint"]
    assert cp and cp["seq"] >= max(r["seq"] for r in bundle["records"])
    message = f"rexdr-vault-checkpoint|v1|{cp['seq']}|{cp['record_hash']}|{cp['created_at']}".encode()
    load_pem_public_key(bundle["public_key"].encode()).verify(base64.b64decode(cp["signature"]), message)
    # The documented independent recomputation matches the vault's own hashes.
    core_fields = ["seq", "evidence_id", "tenant_id", "kind", "source", "subject", "control_ids",
                   "actor", "observed_at", "valid_from", "recorded_at", "payload_hash"]
    for r in bundle["records"]:
        core = {k: r[k] for k in core_fields} | {"control_ids": canonical_json(sorted(r["control_ids"]))}
        assert sha256_hex(r["prev_hash"] + "\n" + canonical_json(core)) == r["record_hash"]
    assert (tmp_path / "anchors").exists()
