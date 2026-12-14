"""
rexdr - Test Suite
test_setup.py - The setup wizard: registry, scoping, storage and the API

Author  : Rayyan Umair
Date    : 2026-12-13
Purpose : Pins what the setup wizard must never get wrong:
            - every field is well-formed, and validation explains itself
            - a setting reaches only the services it is meant for (the
              validation lab's account never reaches the Windows collectors,
              and the other way round)
            - saved settings override .env inside a service, and the zone and
              target files move readers to the wizard's copies
            - a service restarts only when its own settings change
            - the API admits only provider administrators, never returns a
              secret, keeps a cleared secret cleared, and Apply writes private
              files and names exactly the services that will restart
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import importlib
import json
import os
import stat
import time

# -- Third Party -------------------------------------------------------------
import pytest
from fastapi.testclient import TestClient

# -- Internal ----------------------------------------------------------------
from rexdr_core import site_settings as ss
from rexdr_core.security import Role, issue_token

# ============================================================================
# Registry and validation
# ============================================================================


def test_registry_is_well_formed():
    ids = [f.id for s in ss.SECTIONS for f in s.fields]
    assert len(ids) == len(set(ids)), "field ids must be unique"
    assert [s.id for s in ss.SECTIONS][-1] == "review"
    for f in ss.FIELDS.values():
        assert f.env or f.to_env, f"{f.id} must become an environment variable"
        assert f.label and f.label == f.label.strip(), f"{f.id} needs a label"
        if f.type in ("choice", "multichoice") and f.id != "capture_interface":
            assert f.choices, f"{f.id} needs choices"
    public = ss.registry()
    assert {s["id"] for s in public["sections"]} >= {"organisation", "zones", "capture", "windows", "ai", "sso"}
    assert not any("secret" in json.dumps(f.get("default", "")) for s in public["sections"] for f in s["fields"])


@pytest.mark.parametrize("fid,value,ok", [
    ("public_url", "https://rexdr.example.com", True),
    ("public_url", "http://rexdr.example.com", False),       # https only
    ("ai_base_url", "http://ollama.internal:11434", True),   # self-hosted may be http
    ("scan_interval_minutes", 5, False),
    ("scan_interval_minutes", 60, True),
    ("currency", "XYZ", False),
    ("frameworks", ["ISO27001"], True),
    ("frameworks", ["SOX"], False),
    ("capture_interface", "ens192", True),
    ("capture_interface", "ens192; rm -rf /", False),
    ("oidc_role_map", {"SOC-Leads": "responder"}, True),
    ("oidc_role_map", {"SOC-Leads": "god"}, False),
    ("winrm_password", "line\nbreak", False),
])
def test_field_validation(fid, value, ok):
    assert (ss.validate_value(ss.FIELDS[fid], value) is None) is ok


def test_zone_and_target_validation_explains_problems():
    problems = ss.validate_zones([
        {"zone_id": "servers", "cidr": "10.0.1.0/24", "kind": "servers"},
        {"zone_id": "servers", "cidr": "10.0.1.128/25", "kind": "staff"},
        {"zone_id": "Bad Id", "cidr": "10.0.300.0/24"},
    ])
    text = " ".join(problems)
    assert "used twice" in text and "overlaps" in text and "not an address range" in text
    assert ss.validate_zones([{"zone_id": "dmz", "cidr": "172.16.0.0/24", "kind": "dmz"}]) == []
    assert "not an IP address" in " ".join(ss.validate_targets([{"name": "DC01", "ip": "dc01"}]))
    assert ss.validate_targets([{"name": "DC01", "ip": "10.0.1.10", "role": "domain_controller"}]) == []


# ============================================================================
# Scoping: each setting reaches only its services
# ============================================================================

VALUES = {
    "winrm_username": "svc-rexdr", "winrm_password": "domain-secret", "winrm_https": True, "ad_domain": "corp.example",
    "lab_username": "lab-runner", "lab_password": "lab-secret", "emulation_enabled": True,
    "ai_provider": "anthropic", "ai_api_key": "sk-test", "organisation_name": "Maple",
    "public_url": "https://rexdr.example", "oidc_enabled": True, "ldaps": True,
}


def test_hidden_fields_are_not_exported():
    left_behind = {"aws_enabled": False, "aws_access_key_id": "AKIA-old", "ai_provider": "ollama", "ai_api_key": "sk-old",
                   "ai_base_url": "http://ollama.internal:11434"}
    cloud = ss.env_for(left_behind, "cloud_sources")
    assert "AWS_ACCESS_KEY_ID" not in cloud and cloud["AWS_ENABLED"] == "false"
    assert "AI_API_KEY" not in cloud and cloud["AI_BASE_URL"] == "http://ollama.internal:11434"


def test_a_removed_value_does_not_fall_back_to_env(setup_app, monkeypatch):
    client, settings_dir = setup_app
    h = _auth()
    monkeypatch.setenv("AI_API_KEY", "sk-from-dot-env")
    client.put("/sections/ai", headers=h, json={"values": {"ai_provider": "anthropic"}, "clear": ["ai_api_key"]})
    client.put("/sections/capture", headers=h, json={"values": {"capture_interface": "ens192"}})
    client.put("/sections/organisation", headers=h, json={"values": {"organisation_name": ""}})   # removed too
    client.put("/sections/organisation", headers=h, json={"values": {"organisation_name": "Maple", "public_url": "https://rexdr.example"}})
    client.put("/sections/windows", headers=h, json={
        "values": {"ad_domain": "corp.example", "winrm_username": "svc", "winrm_password": "pw"},
        "targets": [{"name": "DC01", "ip": "10.0.0.10", "role": "domain_controller"}]})
    applied = client.post("/apply", headers=h).json()
    assert applied.get("applied"), applied
    site = json.loads((settings_dir / ss.SITE_FILE).read_text())
    assert site["values"]["ai_api_key"] == ""                            # kept as removed
    assert ss.env_for(site["values"], "ai_gateway")["AI_API_KEY"] == ""  # blanks the .env value
    state = client.get("/state", headers=h).json()
    assert state["values"]["ai_api_key"] == {"set": False} and state["sources"]["ai_api_key"] == "applied"


def test_settings_reach_only_their_services():
    windows = ss.env_for(VALUES, "windows_event")
    assert windows["WINRM_USERNAME"] == "svc-rexdr" and windows["WINRM_PORT"] == "5986"
    assert windows["AI_PROVIDER"] == "anthropic"                       # AI reaches every service
    assert "ORGANISATION_NAME" not in windows

    validation = ss.env_for(VALUES, "validation")
    assert validation["WINRM_USERNAME"] == "lab-runner"                 # the lab account, not the domain one
    assert validation["WINRM_PASSWORD"] == "lab-secret"
    assert validation["EMULATION_ENABLED"] == "true"

    identity = ss.env_for(VALUES, "identity")
    assert identity["LDAP_BASE_DN"] == "DC=corp,DC=example"            # derived from the domain
    assert identity["LDAP_PORT"] == "636" and identity["LDAP_USE_SSL"] == "true"

    gateway = ss.env_for(VALUES, "gateway")
    assert gateway["OIDC_REDIRECT_URI"] == "https://rexdr.example/api/gateway/sso/callback"
    assert "WINRM_PASSWORD" not in gateway and "AI_API_KEY" in gateway


def test_saved_settings_override_env_and_move_file_readers(tmp_path, monkeypatch):
    monkeypatch.setenv("WINRM_USERNAME", "from-dot-env")
    (tmp_path / ss.SITE_FILE).write_text(json.dumps({"values": VALUES}))
    (tmp_path / ss.ZONES_FILE).write_text("zones: []\n")
    (tmp_path / ss.TARGETS_FILE).write_text("targets: []\n")
    for key in ("ZONES_CONFIG_PATH", "WINRM_TARGETS_PATH", "SCAN_TARGETS_PATH", "TARGETS_CONFIG_PATH",
                "WINRM_PORT", "WINRM_USE_SSL", "WINRM_PASSWORD", "AI_PROVIDER", "AI_API_KEY"):
        monkeypatch.setenv(key, "")      # recorded, so whatever apply sets is removed after the test
        monkeypatch.delenv(key)
    applied = ss.apply_site_settings("windows_event", tmp_path)
    assert os.environ["WINRM_USERNAME"] == "svc-rexdr"
    assert os.environ["WINRM_TARGETS_PATH"] == str(tmp_path / ss.TARGETS_FILE)
    assert os.environ["ZONES_CONFIG_PATH"] == str(tmp_path / ss.ZONES_FILE)
    assert "LDAP_BASE_DN" not in applied                                # identity-only


def test_a_service_restarts_only_when_its_own_settings_change(tmp_path, monkeypatch):
    monkeypatch.setenv(ss.SETTINGS_DIR_ENV, str(tmp_path))
    (tmp_path / ss.SITE_FILE).write_text(json.dumps({"values": VALUES}))
    before = {e: ss.fingerprint(e, tmp_path) for e in ("gateway", "validation", "windows_event", "assurance")}
    (tmp_path / ss.SITE_FILE).write_text(json.dumps({"values": {**VALUES, "lab_password": "rotated"}}))
    after = {e: ss.fingerprint(e, tmp_path) for e in before}
    assert after["validation"] != before["validation"]
    assert after["gateway"] == before["gateway"] and after["windows_event"] == before["windows_event"]
    (tmp_path / ss.ZONES_FILE).write_text("zones: [{zone_id: a, cidr: 10.0.0.0/24}]\n")
    assert ss.fingerprint("assurance", tmp_path) != after["assurance"]   # reads zones
    assert ss.fingerprint("gateway", tmp_path) == after["gateway"]       # does not

    fired = []
    monkeypatch.setenv("ENGINE_ID", "validation")
    ss.watch_site_settings(interval=0.05, on_change=lambda: fired.append(True))
    (tmp_path / ss.SITE_FILE).write_text(json.dumps({"values": {**VALUES, "lab_password": "rotated-again"}}))
    deadline = time.time() + 3
    while not fired and time.time() < deadline:
        time.sleep(0.05)
    assert fired, "the watcher must notice its own settings changing"


# ============================================================================
# The setup service
# ============================================================================


@pytest.fixture
def setup_app(tmp_path, monkeypatch):
    settings_dir, config_dir = tmp_path / "settings", tmp_path / "config"
    settings_dir.mkdir()
    config_dir.mkdir()
    (config_dir / "zones.yaml").write_text(
        "zones:\n  - {zone_id: server_subnet, display_name: Servers, cidr: 10.10.1.0/24, is_trusted: true,"
        " is_critical: true}\n")
    monkeypatch.setenv(ss.SETTINGS_DIR_ENV, str(settings_dir))
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("VAULT_URL", "http://127.0.0.1:9")            # unreachable: records are spooled
    monkeypatch.setenv("ORGANISATION_NAME", "From Dot Env Ltd")
    monkeypatch.setenv("WINRM_PASSWORD", "env-secret")
    monkeypatch.setenv("VALIDATION_WINRM_USERNAME", "lab-runner")
    monkeypatch.setenv("AI_API_KEY", "your_api_key_here")          # placeholders from an old .env.example
    monkeypatch.setenv("LDAP_DOMAIN", "Your Organisation")
    import setup.main as setup_main
    setup_main = importlib.reload(setup_main)
    setup_main.settings.config_dir = config_dir
    return TestClient(setup_main.app), settings_dir


def _auth(role=Role.ADMIN, tenant="default"):
    token, _ = issue_token("u1", f"{role.value}-user", role, tenant_id=tenant)
    return {"Authorization": f"Bearer {token}"}


def test_only_provider_administrators_get_in(setup_app):
    client, _ = setup_app
    assert client.get("/state").status_code == 401
    assert client.get("/state", headers=_auth(Role.GRC)).status_code == 403
    assert client.get("/state", headers=_auth(Role.ADMIN, tenant="sample")).status_code == 403
    assert client.get("/state", headers=_auth()).status_code == 200


def test_wizard_starts_filled_in_and_never_returns_secrets(setup_app):
    client, _ = setup_app
    state = client.get("/state", headers=_auth()).json()
    assert state["values"]["organisation_name"] == "From Dot Env Ltd" and state["sources"]["organisation_name"] == "env"
    assert state["values"]["winrm_password"] == {"set": True}
    assert "env-secret" not in json.dumps(state)
    assert state["values"]["lab_username"] == "lab-runner"              # .env names the lab account VALIDATION_*
    assert state["values"]["lab_password"] == {"set": False}           # never the domain account's password
    assert state["values"]["ai_api_key"] == {"set": False} and "ad_domain" not in state["values"]   # placeholders
    assert state["zones"][0]["zone_id"] == "server_subnet" and state["zones"][0]["kind"] == "servers"
    assert state["status"]["zones"] == "complete" and state["status"]["capture"] == "missing"
    assert state["status"]["ai"] == "optional" and state["status"]["sso"] == "optional"   # untouched extras


def test_save_validates_and_keeps_cleared_secrets_cleared(setup_app):
    client, _ = setup_app
    bad = client.put("/sections/organisation", headers=_auth(), json={"values": {"public_url": "http://x"}})
    assert bad.status_code == 422 and "public_url" in bad.json()["detail"]["fields"]
    stray = client.put("/sections/organisation", headers=_auth(), json={"values": {"winrm_password": "x"}})
    assert stray.status_code == 422
    client.put("/sections/windows", headers=_auth(), json={"values": {"winrm_password": ""}, "clear": ["winrm_password"]})
    state = client.get("/state", headers=_auth()).json()
    assert state["values"]["winrm_password"] == {"set": False} and state["pending"]
    assert client.put("/sections/capture", headers=_auth(), json={"skipped": True}).status_code == 422  # required


def test_zones_test_and_apply_write_private_files(setup_app):
    client, settings_dir = setup_app
    h = _auth()
    zones = [{"zone_id": "servers", "display_name": "Servers", "cidr": "10.20.1.0/24", "kind": "servers"},
             {"zone_id": "staff", "display_name": "Staff", "cidr": "10.20.3.0/24", "kind": "staff"}]
    tested = client.post("/sections/zones/test", headers=h, json={"zones": zones}).json()
    assert tested["ok"] and tested["summary"] == "2 zones, no overlaps."
    assert not client.get("/state", headers=h).json()["pending"]      # a test alone changes nothing
    client.put("/sections/zones", headers=h, json={"zones": zones})
    assert client.get("/state", headers=h).json()["status"]["zones"] == "tested"
    client.put("/sections/zones", headers=h, json={"zones": zones[:1]})
    assert client.get("/state", headers=h).json()["status"]["zones"] == "complete"   # changed since the test
    client.put("/sections/zones", headers=h, json={"zones": zones})
    client.put("/sections/organisation", headers=h, json={"values": {"public_url": "https://rexdr.example"}})
    client.put("/sections/capture", headers=h, json={"values": {"capture_interface": "ens192"}})
    client.put("/sections/windows", headers=h, json={
        "values": {"ad_domain": "corp.example", "winrm_username": "svc-rexdr", "winrm_password": "new-secret"},
        "targets": [{"name": "DC01", "ip": "10.20.1.10", "role": "domain_controller"}]})
    blocked = client.post("/apply", headers=_auth(Role.GRC))
    assert blocked.status_code == 403

    applied = client.post("/apply", headers=h).json()
    assert applied["applied"] and applied["version"] == 1
    assert {"network_flow", "dns", "windows_event", "identity"} <= set(applied["restarting"])
    assert "ai_gateway" not in applied["restarting"]                    # nothing it reads changed
    for name in (ss.SITE_FILE, ss.ZONES_FILE, ss.TARGETS_FILE):
        mode = stat.S_IMODE((settings_dir / name).stat().st_mode)
        assert mode == 0o600, f"{name} must be private, was {oct(mode)}"
    assert not (settings_dir / ss.DRAFT_FILE).exists()
    assert "role: domain_controller" in (settings_dir / ss.TARGETS_FILE).read_text()
    site = json.loads((settings_dir / ss.SITE_FILE).read_text())
    assert site["values"]["winrm_password"] == "new-secret" and site["applied_by"] == "admin-user"

    state = client.get("/state", headers=h).json()
    assert not state["pending"] and state["applied_at"]
    again = client.post("/apply", headers=h).json()
    assert again["restarting"] == [] and again["version"] == 2            # nothing changed, nothing restarts


def test_account_formats_for_winrm_and_the_directory():
    from rexdr_core import accounts as probes
    assert probes.directory_user("CORP\\svc-rexdr", "corp.example") == "svc-rexdr@corp.example"
    assert probes.directory_user("svc@corp.example", "corp.example") == "svc@corp.example"
    assert probes.winrm_user("svc-rexdr", "corp.example") == "corp.example\\svc-rexdr"
    assert probes.winrm_user("CORP\\svc-rexdr", "corp.example") == "CORP\\svc-rexdr"


def test_domain_controllers_are_chosen_by_role_then_name():
    from rexdr_core.accounts import is_domain_controller
    assert is_domain_controller({"name": "NWCU-AD01", "role": "domain_controller"})   # the wizard's way
    assert not is_domain_controller({"name": "DC-FILES", "role": "server"})           # role wins over name
    assert is_domain_controller({"name": "DC01"})                                     # older files: by name
    assert not is_domain_controller({"name": "SQL01"})
