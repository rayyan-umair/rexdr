"""
rexdr - Tests
test_v1_regressions.py - Defects inherited from v1, fixed in v2

Author  : Rayyan Umair
Date    : 2026-12-08
Purpose : Pins three v1 defects found by static analysis during the v2
          inspection, so none can return: a new-device detection that
          never fired, an event-code map whose duplicate key hid
          explicit-credential logons from lateral-movement detection, and
          a DNS engine that crashed on its first published detection.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"A bug fixed twice was never fixed."

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import ast
from pathlib import Path

# -- Internal ----------------------------------------------------------------
from rexdr_core.schemas import AlertSeverity, EntityType

# ============================================================================

ENGINES = Path(__file__).resolve().parents[1] / "engines"


def test_new_device_detection_is_returned(monkeypatch):
    from asset_discovery.config import settings
    from asset_discovery.detections import AssetDiscoveryDetections
    monkeypatch.setattr(settings, "alert_on_new_device", True)
    monkeypatch.setattr(settings, "alert_on_new_device_staff_zone", True)
    found = AssetDiscoveryDetections().run(
        {"ip_address": "10.20.0.77", "hostname": "unknown-laptop", "network_zone": "staff",
         "open_ports": [22, 445], "os_fingerprint": "Linux"}, is_new=True)
    assert len(found) == 1
    d = found[0]
    assert d.detection_code == "DISC-001" and d.entity_id == "10.20.0.77"
    assert d.entity_type == EntityType.IP_ADDRESS and d.severity == AlertSeverity.HIGH
    assert isinstance(d.description, str) and "staff" in d.description
    assert AssetDiscoveryDetections().run({"ip_address": "10.20.0.78"}, is_new=False) == []


def test_event_4648_normalises_to_explicit_credential_logon():
    source = (ENGINES / "windows_event" / "normalizer.py").read_text()
    keys = [k.value for node in ast.walk(ast.parse(source)) if isinstance(node, ast.Dict)
            for k in node.keys if isinstance(k, ast.Constant) and isinstance(k.value, int)]
    assert keys.count(4648) == 1
    assert '4648: ("explicit_credential_logon"' in source


def test_dns_engine_imports_the_zmq_topic_map():
    tree = ast.parse((ENGINES / "dns" / "brain" / "main.py").read_text())
    imported = {alias.name for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)
                for alias in node.names}
    assert "ENGINE_ZMQ_TOPICS" in imported
