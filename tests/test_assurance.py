"""
rexdr - Test Suite
test_assurance.py - Control engine, posture, risk and reporting tests

Author  : Rayyan Umair
Date    : 2026-12-08
Purpose : Proves the control spine end to end without live engines: every
          detection maps to a control, failing tests turn controls red and
          open a quantified risk, recovery closes it, exceptions change a
          failure into an accepted state, and the evidence pack, executive
          report, SoA and OSCAL outputs are produced and well-formed.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Untested is unfinished."

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import asyncio
import io
import zipfile
from datetime import date, timedelta

# -- Third Party -------------------------------------------------------------
import pytest
from fastapi.testclient import TestClient

# -- Internal ----------------------------------------------------------------
from assurance import checks, posture, reports, risk
from assurance.api import create_app
from assurance.catalog import Catalog
from assurance.config import settings
from assurance.database import AssuranceDatabase
from assurance.runner import AssuranceRunner
from rexdr_core.security import Role, issue_token
from rexdr_core.vault_client import VaultClient

# ============================================================================


@pytest.fixture
def env(data_dir, tmp_path, monkeypatch):
    catalog = Catalog(settings.catalog_dir)
    db = AssuranceDatabase(data_dir)
    db.connect()
    vault = VaultClient("assurance", "http://127.0.0.1:9", tmp_path / "spool")   # unreachable: evidence spools
    runner = AssuranceRunner(db, catalog, vault)
    monkeypatch.setattr(runner, "notify", lambda *a, **k: asyncio.sleep(0))
    yield catalog, db, vault, runner
    db.close()


def _auth(role=Role.GRC):
    token, _ = issue_token("u-1", "grc.lead", role)
    return {"Authorization": f"Bearer {token}"}


def test_every_detection_maps_and_has_validation(env):
    catalog, *_ = env
    assert len(catalog.detections) >= 21
    for code, d in catalog.detections.items():
        assert d.controls, code
        assert f"VAL-{code}" in catalog.tests


def test_failure_opens_risk_and_recovery_closes_it(env, monkeypatch):
    catalog, db, vault, runner = env
    test = catalog.tests["TST-VM-001"]
    outcome = {"status": checks.FAIL}

    async def fake_check(ctx, **params):
        if outcome["status"] == checks.FAIL:
            return checks.CheckResult(checks.FAIL, "1 critical CVE past SLA",
                                      [{"asset": "10.0.0.5", "cve": "CVE-2026-0001", "days_open": 45}])
        return checks.CheckResult(checks.PASS, "No breaches")

    monkeypatch.setitem(checks.REGISTRY, "critical_cve_sla", fake_check)
    asyncio.run(runner.run_test("default", test))
    state = posture.control_state("ISO27001:A.8.8", catalog, runner.current_inputs("default"))
    assert state["state"] == "failing"
    open_risk = db.risk_by_source("default", "TST-VM-001")
    assert open_risk and open_risk["fair_results"]["p90"] >= open_risk["fair_results"]["p50"] >= 0
    assert vault.pending() >= 2          # result + risk change spooled, not lost

    outcome["status"] = checks.PASS
    asyncio.run(runner.run_test("default", test))
    assert db.risk_by_source("default", "TST-VM-001") is None


def test_exception_turns_failure_into_excepted(env, monkeypatch):
    catalog, db, _, runner = env

    async def failing(ctx, **params):
        return checks.CheckResult(checks.FAIL, "bad")

    monkeypatch.setitem(checks.REGISTRY, "unknown_hosts", failing)
    asyncio.run(runner.run_test("default", catalog.tests["TST-AM-002"]))
    client = TestClient(create_app(db, catalog, runner, runner.vault))
    r = client.post("/exceptions", headers=_auth(), json={
        "scope_type": "test", "scope_id": "TST-AM-002", "title": "Lab VLAN printers",
        "reason": "Printers in the lab VLAN are tracked in the facilities register.",
        "risk_owner": "IT Manager", "expires_at": str(date.today() + timedelta(days=30))})
    assert r.status_code == 200
    state = posture.control_state("ISO27001:A.5.9", catalog, runner.current_inputs("default"))
    assert state["state"] in ("excepted", "at_risk")


def test_auditor_cannot_write(env):
    catalog, db, _, runner = env
    client = TestClient(create_app(db, catalog, runner, runner.vault))
    r = client.post("/risks", headers=_auth(Role.AUDITOR), json={"title": "x" * 5})
    assert r.status_code == 403


def test_api_surfaces(env):
    catalog, db, _, runner = env
    client = TestClient(create_app(db, catalog, runner, runner.vault))
    h = _auth()
    controls = client.get("/controls?framework=CSF", headers=h).json()
    assert controls["count"] == 106
    assert client.get("/coverage", headers=h).json()["detections"] >= 21
    ar = client.get("/oscal/assessment-results?framework=ISO27001", headers=h).json()
    assert ar["assessment-results"]["metadata"]["oscal-version"] == "1.1.2"
    created = client.post("/risks", headers=h, json={"title": "Ransomware via VPN", "lm": [1e5, 5e5, 5e6]})
    assert created.status_code == 200 and created.json()["fair_results"]["p50"] >= 0
    assert client.post("/reports/executive", headers=h).content[:4] == b"%PDF"
    assert client.get("/reports/soa.pdf", headers=h).content[:4] == b"%PDF"
    assert client.get("/reports/soa.csv", headers=h).text.startswith("control,")
    assert client.get("/posture", headers=h).json()["readiness"] >= 0


def test_risk_simulation_is_reproducible():
    inputs = {"tef": [1, 3, 10], "vuln": [0.1, 0.3, 0.6], "lm": [5e4, 3e5, 3e6]}
    a, b = risk.simulate("r-1", inputs, 5000), risk.simulate("r-1", inputs, 5000)
    assert a["p50"] == b["p50"] and a["p10"] <= a["p50"] <= a["p90"] <= a["p95"]
    with pytest.raises(ValueError):
        risk.simulate("r-2", {"tef": [3, 1, 2], "vuln": [0, 0, 2], "lm": [1, 1, 1]})


def test_evidence_pack_zip_is_self_describing(env):
    catalog, db, _, runner = env
    fp = posture.framework_posture("ISO27001", catalog, runner.current_inputs("default"))
    pdf = reports.evidence_pack_pdf(fp, catalog, "Acme", {"intact": True, "checked": 3, "checkpoints_checked": 1},
                                    "Q4 2026", "grc.lead")
    archive = reports.evidence_zip({"evidence-pack.pdf": pdf}, reports.VERIFY_NOTE)
    with zipfile.ZipFile(io.BytesIO(archive)) as z:
        assert {"evidence-pack.pdf", "manifest.json", "VERIFY.txt"} <= set(z.namelist())


def test_a_hosted_organisation_never_sees_the_providers_servers(env, monkeypatch, tmp_path):
    monkeypatch.setattr(settings, "tenants_config_path", tmp_path / "config" / "tenants.yaml")
    monkeypatch.setattr(settings, "targets_config_path", tmp_path / "settings" / "targets.yaml")
    runner = env[3]
    assert runner.context("default", {}).config_dir == tmp_path / "settings"
    assert runner.context("client-a", {}).config_dir == tmp_path / "config" / "tenants" / "client-a"
