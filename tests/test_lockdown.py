"""
rexdr - Test Suite
test_lockdown.py - Containment says "done" only when the directory did it

Author  : Rayyan Umair
Date    : 2026-12-30
Purpose : Runs the account changes against ldap3's in-memory directory: the
          change is made and undone, a refusal is an error, a crafted
          username cannot select another account, and the next domain
          controller is tried when the first is down.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

--- Part of the REXDR v2 platform. ---
"""

# -- Third Party -------------------------------------------------------------
import pytest
from ldap3 import MOCK_SYNC, OFFLINE_AD_2012_R2, Connection, Server
from ldap3.core.exceptions import LDAPSocketOpenError

# -- Internal ----------------------------------------------------------------
from identity import lockdown

# ============================================================================

BASE = "DC=lab,DC=local"


@pytest.fixture
def directory(monkeypatch):
    server = Server("dc", get_info=OFFLINE_AD_2012_R2)
    conn = Connection(server, user=f"cn=svc,{BASE}", password="x", client_strategy=MOCK_SYNC)
    for name in ("alice", "bob"):
        conn.strategy.add_entry(f"cn={name},{BASE}", {
            "objectClass": ["top", "person", "user"], "objectCategory": "person", "sAMAccountName": name,
            "userAccountControl": 512})
    conn.strategy.add_entry(f"cn=svc,{BASE}", {"userPassword": "x", "sAMAccountName": "svc"})
    conn.bind()
    monkeypatch.setattr(conn, "unbind", lambda: None)
    monkeypatch.setattr(lockdown.settings, "ldap_base_dn", BASE)
    tried = []

    def connect(address, ldaps):
        tried.append(address)
        if address == "down":
            raise LDAPSocketOpenError("no route to host")
        return conn
    monkeypatch.setattr(lockdown, "connect", connect)

    def flags(name):
        conn.search(BASE, f"(sAMAccountName={name})", attributes=["userAccountControl"])
        return int(conn.entries[0].userAccountControl.value)
    return conn, flags, tried


def test_disable_and_enable(directory):
    _, flags, tried = directory
    lockdown.set_enabled(["down", "up"], "alice", False)
    assert (flags("alice"), flags("bob"), tried) == (514, 512, ["down", "up"])
    lockdown.set_enabled(["up"], "alice", True)
    assert flags("alice") == 512


def test_a_refused_change_is_an_error_not_a_success(directory, monkeypatch):
    conn, flags, _ = directory
    monkeypatch.setattr(conn, "modify", lambda *a: False)
    with pytest.raises(lockdown.LockdownFailed, match="refused"):
        lockdown.set_enabled(["up"], "alice", False)
    assert flags("alice") == 512


@pytest.mark.parametrize("name", ["*", "a*", "nobody", "x)(sAMAccountName=alice", "*)(objectClass=*"])
def test_a_crafted_name_selects_nobody(directory, name):
    _, flags, _ = directory
    with pytest.raises(lockdown.AccountNotFound):
        lockdown.set_enabled(["up"], name, False)
    assert flags("alice") == flags("bob") == 512


def test_no_controller_answers(directory):
    with pytest.raises(lockdown.LockdownFailed, match="no route"):
        lockdown.set_enabled(["down"], "alice", False)
    with pytest.raises(lockdown.LockdownFailed, match="configured"):
        lockdown.set_enabled([], "alice", False)
