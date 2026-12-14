"""
rexdr - Test Suite
test_validation.py - Validation runner safety and replay tests

Author  : Rayyan Umair
Date    : 2026-12-08
Purpose : Proves the emulation safety rules: unsigned or tampered content
          is refused, live emulation is blocked unless enabled AND
          confirmed, hosts outside the lab ranges are refused, and a replay
          test passes or fails on whether its Sigma rule actually fired.
          Also checks the shipped catalog covers every engine detection.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Untested is unfinished."

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import asyncio
import base64
import ipaddress
import shutil
from pathlib import Path

# -- Third Party -------------------------------------------------------------
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

# -- Internal ----------------------------------------------------------------
from assurance.catalog import Catalog
from assurance.config import settings as assurance_settings
from rexdr_core.vault_client import VaultClient
from siem.replay import ReplayEngine
from siem.sigma_engine import SigmaEngine
from validation import steps
from validation.catalog import load_catalog
from validation.config import settings
from validation.runner import ValidationDatabase, ValidationRunner

# ============================================================================

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def signed_dir(tmp_path):
    tests = tmp_path / "tests"
    shutil.copytree(ROOT / "config" / "validation" / "tests", tests)
    key = Ed25519PrivateKey.generate()
    pub = tmp_path / "pub.pem"
    pub.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,
                                                  serialization.PublicFormat.SubjectPublicKeyInfo))
    for f in tests.glob("*.yaml"):
        (f.parent / (f.name + ".sig")).write_text(base64.b64encode(key.sign(f.read_bytes())).decode())
    return tests, pub


def test_catalog_covers_every_engine_detection(signed_dir):
    tests, pub = signed_dir
    catalog = load_catalog(tests, pub)
    covered = {t.detection_code for t in catalog.values()}
    mapped = set(Catalog(assurance_settings.catalog_dir).detections)
    engine_codes = {c for c in mapped if not c.startswith(("CLD-", "K8S-", "NSM-", "INTEL-"))}
    assert engine_codes <= covered, engine_codes - covered
    assert all(t.signed for t in catalog.values())


def test_tampered_file_is_untrusted(signed_dir):
    tests, pub = signed_dir
    target = tests / "emulation.yaml"
    target.write_text(target.read_text().replace("count: 20", "count: 50"))
    catalog = load_catalog(tests, pub)
    assert not catalog["VT-LC-001"].signed and "does not match" in catalog["VT-LC-001"].signature_error


def test_emulation_gates(signed_dir, data_dir, tmp_path, monkeypatch):
    tests, pub = signed_dir
    monkeypatch.setattr(settings, "tests_dir", tests)
    monkeypatch.setattr(settings, "signing_public_key", pub)
    db = ValidationDatabase(data_dir); db.connect()
    runner = ValidationRunner(db, VaultClient("validation", "http://127.0.0.1:9", tmp_path / "spool"))
    monkeypatch.setattr(settings, "emulation_enabled", False)
    assert "disabled" in runner.gate(runner.tests["VT-STRIKE-001"], confirm_lab=True)
    monkeypatch.setattr(settings, "emulation_enabled", True)
    assert "confirmation" in runner.gate(runner.tests["VT-STRIKE-001"], confirm_lab=False)
    assert runner.gate(runner.tests["VT-STRIKE-001"], confirm_lab=True) is None
    assert runner.gate(runner.tests["VR-SIG-RC4"], confirm_lab=False) is None   # replay touches no host
    db.close()


def test_lab_allowlist_refuses_outside_hosts():
    lab = steps.Lab(hosts={"server": {"address": "192.168.1.10"}}, allowed=[ipaddress.ip_network("10.99.0.0/24")])
    with pytest.raises(steps.LabViolation):
        lab.address("server")
    with pytest.raises(steps.LabViolation):
        lab.address("unknown_role")


def test_replay_run_passes_only_when_rule_fires(signed_dir, data_dir, tmp_path, monkeypatch):
    tests, pub = signed_dir
    monkeypatch.setattr(settings, "tests_dir", tests)
    monkeypatch.setattr(settings, "signing_public_key", pub)
    replay = ReplayEngine(sigma_engine=SigmaEngine(ROOT / "config" / "sigma_rules", 3600))

    async def fake_replay(lab, step):
        step["_result"] = replay.run_events(step["events"])
        return "replayed"
    monkeypatch.setitem(steps.EXECUTORS, "sigma_replay", fake_replay)
    from validation import runner as runner_module
    monkeypatch.setitem(runner_module.EXECUTORS, "sigma_replay", fake_replay)

    db = ValidationDatabase(data_dir); db.connect()
    runner = ValidationRunner(db, VaultClient("validation", "http://127.0.0.1:9", tmp_path / "spool"))
    queued = runner.enqueue(["VR-SIG-RC4"], "ci", confirm_lab=False)
    result = asyncio.run(runner.execute(queued[0]["run_id"]))
    assert result["run_status"] == "passed"
    assert db.latest_for("SIG-RC4")["status"] == "passed"

    runner.tests["VR-SIG-RC4"].expect["sigma_rule_id"] = "not-a-rule"
    queued = runner.enqueue(["VR-SIG-RC4"], "ci", confirm_lab=False)
    assert asyncio.run(runner.execute(queued[0]["run_id"]))["run_status"] == "failed"
    db.close()
