"""
rexdr - Test Suite
test_response.py - Approval-gated containment and case workflow tests

Author  : Rayyan Umair
Date    : 2026-12-08
Purpose : Proves containment never runs unattended: a critical chain with
          a containment playbook produces a case and a pending approval,
          nothing is executed until a responder other than the requester
          approves, the approval and execution land in the evidence spool,
          and an executed reversible action can be rolled back.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Untested is unfinished."

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import asyncio
from types import SimpleNamespace

# -- Third Party -------------------------------------------------------------
import pytest
from fastapi.testclient import TestClient

# -- Internal ----------------------------------------------------------------
from response.api import create_app
from response.config import settings
from response.database import ResponseDatabase
from response.forensic_triage import ForensicTriage
from response.governance import GovernanceStore
from response.orchestrator import ResponseOrchestrator
from rexdr_core.security import Role, issue_token
from rexdr_core.vault_client import VaultClient

# ============================================================================


class FakeLockdown:
    def __init__(self):
        self.calls = []

    async def disable_account(self, u):
        self.calls.append(("disable", u)); return True

    async def enable_account(self, u):
        self.calls.append(("enable", u)); return True

    async def revoke_tickets(self, u):
        self.calls.append(("revoke", u)); return True


class FakePlaybooks:
    def maybe_reload(self): ...
    def playbook_count(self): return 1
    def find_matching_playbook(self, chain):
        return SimpleNamespace(playbook_id="identity-compromise", name="Identity Compromise", actions=[
            {"type": "alert_administrator", "message": "x"}, {"type": "disable_ad_account"}])


@pytest.fixture
def stack(data_dir, tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "cases_dir", tmp_path / "cases")
    (tmp_path / "cases").mkdir()
    db = ResponseDatabase(data_dir); db.connect()
    gov = GovernanceStore(db); gov.schema_init()
    vault = VaultClient("response", "http://127.0.0.1:9", tmp_path / "spool")
    lock = FakeLockdown()
    orch = ResponseOrchestrator(db, FakePlaybooks(), ForensicTriage(), lock, gov, vault)
    monkeypatch.setattr(orch, "_link_case_to_chain", lambda *a: asyncio.sleep(0))
    monkeypatch.setattr(orch, "_notify", lambda *a: asyncio.sleep(0))
    yield db, gov, orch, lock, vault
    db.close()


def _h(user, role):
    token, _ = issue_token(user, user, role)
    return {"Authorization": f"Bearer {token}"}


def test_containment_waits_for_a_second_person(stack):
    db, gov, orch, lock, vault = stack
    chain = {"chain_id": "11111111-1111-4111-8111-111111111111", "entity_id": "jdoe", "severity": "critical", "title": "t", "narrative": "n",
             "detection_ids": "[]", "detection_codes": '["AD-001"]', "mitre_techniques": "[]"}
    summary = asyncio.run(orch._process_chain(chain))
    assert summary["pending_approvals"] == 1 and lock.calls == []          # nothing executed yet
    pending = gov.list_approvals("pending")[0]
    assert pending["requested_by"] == "playbook:identity-compromise"

    client = TestClient(create_app(db, FakePlaybooks(), orch, gov))
    assert client.post(f"/approvals/{pending['approval_id']}/approve", json={},
                       headers=_h("ana", Role.ANALYST)).status_code == 403    # analysts cannot approve
    done = client.post(f"/approvals/{pending['approval_id']}/approve", json={"note": "confirmed"},
                       headers=_h("rita", Role.RESPONDER))
    assert done.status_code == 200 and done.json()["status"] == "executed"
    assert lock.calls == [("disable", "jdoe")]
    assert vault.pending() >= 3                                               # case, request, approval, action

    rolled = client.post(f"/actions/{pending['approval_id']}/rollback", headers=_h("rita", Role.RESPONDER))
    assert rolled.json()["rolled_back"] and lock.calls[-1] == ("enable", "jdoe")


def test_requester_cannot_approve_own_request(stack):
    db, gov, orch, *_ = stack
    client = TestClient(create_app(db, FakePlaybooks(), orch, gov))
    req = client.post("/approvals", headers=_h("rita", Role.RESPONDER),
                      json={"entity_id": "svc_sql", "action_type": "disable_ad_account", "reason": "Kerberoasted"})
    assert req.status_code == 200
    own = client.post(f"/approvals/{req.json()['approval_id']}/approve", json={}, headers=_h("rita", Role.RESPONDER))
    assert own.status_code == 403


def test_case_workflow_and_sla(stack):
    db, gov, orch, *_ = stack
    chain = {"chain_id": "22222222-2222-4222-8222-222222222222", "entity_id": "10.0.0.9", "severity": "high", "title": "t", "narrative": "n",
             "detection_ids": "[]", "detection_codes": "[]", "mitre_techniques": "[]"}
    case_id = asyncio.run(orch._process_chain(chain))["case_id"]
    client = TestClient(create_app(db, FakePlaybooks(), orch, gov))
    assert client.get("/cases").status_code == 401          # engines refuse anonymous callers
    h = _h("ana", Role.ANALYST)
    listed = client.get("/cases", headers=h).json()["cases"][0]
    assert listed["status"] == "open" and listed["sla_remaining_minutes"] > 0
    assert client.patch(f"/cases/{case_id}", json={"status": "investigating", "owner": "ana"}, headers=h).status_code == 200
    assert client.post(f"/cases/{case_id}/notes", json={"body": "Beacon to rare TLD confirmed"}, headers=h).status_code == 200
    detail = client.get(f"/cases/{case_id}", headers=h).json()
    assert detail["status"] == "investigating" and len(detail["notes"]) == 1
    assert [e["kind"] for e in detail["timeline"]][:1] == ["case_opened"]
