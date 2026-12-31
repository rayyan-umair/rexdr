"""
rexdr - Test Suite
test_pipelines.py - From a collector's output to a detection, per engine

Author  : Rayyan Umair
Date    : 2026-12-30
Purpose : Runs each detection engine's real pipeline - its own main.py and
          its own database - on records shaped exactly as its collector
          prints them, and checks what it detects. The parts had tests
          before; the path between them did not, so a field dropped on the
          way to a detection went unnoticed.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Test the wire, not only the bulbs."

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import asyncio
import importlib
import json
from datetime import datetime, timedelta, timezone

# -- Third Party -------------------------------------------------------------
import pytest

# ============================================================================


@pytest.fixture
def engine(tmp_path, monkeypatch):
    """Load an engine's main module on a database of its own, with nothing leaving the process."""
    opened = []

    def load(name: str):
        main = importlib.import_module(f"{name}.main")
        main.db.db_path = tmp_path / f"{name}.duckdb"
        main.db.connect()
        opened.append(main.db)

        async def nowhere(*args, **kwargs):
            return None
        monkeypatch.setattr(main.entity_store, "update_observation", nowhere)
        monkeypatch.setattr(main.entity_store, "add_timeline_event", nowhere)
        return main

    yield load
    for db in opened:
        db.close()


_serial = iter(range(10 ** 6))


def windows_event(event_id: int, data: dict, *, host="WS1", log="Security", ago_s=0.0, message="") -> dict:
    """One record as harvester/winrm.go prints it."""
    when = datetime.now(timezone.utc) - timedelta(seconds=ago_s)
    return {"id": f"{host}_{log}_{next(_serial)}", "event_id": event_id, "log_name": log, "level": "Information",
            "time_created": when.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z", "provider_name": "test",
            "computer": host, "user_id": None, "message": message, "event_data": data,
            "target_host": host, "target_ip": "10.0.0.5"}


def run_windows(main, *events) -> dict[str, list[dict]]:
    for event in events:
        main.db.insert_raw_event(json.loads(json.dumps(event)))
    asyncio.run(main._pipeline_cycle())
    return by_code(main)


def by_code(main) -> dict[str, list[dict]]:
    found: dict[str, list[dict]] = {}
    for d in main.db.get_recent_detections(500):
        found.setdefault(d["detection_code"], []).append(d)
    return found


# ============================================================================
# Windows events
# ============================================================================


def test_password_guessing_is_one_alert_on_the_attacker(engine):
    main = engine("windows_event")
    # the reporting computer is the Subject; polled four minutes after it happened
    burst = [windows_event(4625, {"SubjectUserName": "WS1$", "TargetUserName": "bob", "IpAddress": "10.0.0.99",
                                  "LogonType": "3"}, ago_s=240 - i) for i in range(12)]
    found = run_windows(main, *burst)
    assert [d["entity_id"] for d in found["LC-001"]] == ["10.0.0.99"]
    assert "12 failed logon attempts" in found["LC-001"][0]["description"]


def test_user_based_detections_name_the_person(engine):
    found = run_windows(
        engine("windows_event"),
        windows_event(4624, {"SubjectUserName": "-", "TargetUserName": "Alice", "IpAddress": "10.0.0.99",
                             "LogonType": "3", "AuthenticationPackageName": "NTLM"}),
        windows_event(4728, {"SubjectUserName": "mallory", "TargetUserName": "Domain Admins"}, host="DC01"),
        windows_event(7045, {"ServiceName": "evil", "ImagePath": r"C:\Windows\Temp\x.exe"}, log="System"))
    assert found["LC-002"][0]["entity_id"] == "alice"            # as the identity engine writes it
    assert (found["LC-004"][0]["entity_id"], found["LC-004"][0]["severity"]) == ("mallory", "critical")
    assert (found["LC-005"][0]["entity_id"], found["LC-005"][0]["severity"]) == ("WS1", "critical")


def test_lateral_movement_across_hosts(engine):
    logons = [windows_event(4624, {"TargetUserName": "alice", "LogonType": "10"}, host=f"SRV{i}", ago_s=60 - i)
              for i in range(8)]
    assert run_windows(engine("windows_event"), *logons)["LC-003"][0]["entity_id"] == "alice"


def test_everyday_windows_activity_raises_nothing(engine, monkeypatch):
    main = engine("windows_event")
    monkeypatch.setattr(main.detector, "own_account", "svc-rexdr")
    own = [windows_event(4624, {"TargetUserName": "svc-rexdr", "IpAddress": "10.0.0.1", "LogonType": "3",
                                "AuthenticationPackageName": "NTLM"}, host=f"SRV{i}") for i in range(12)]
    system = [windows_event(4672, {"SubjectUserName": name}) for name in ("SYSTEM", "DWM-1", "WS1$", "svc-rexdr") * 3]
    assert run_windows(main, *own, *system) == {}


def test_admin_rights_alert_only_the_first_time(engine):
    main = engine("windows_event")
    found = run_windows(main, *[windows_event(4672, {"SubjectUserName": "carol"}, ago_s=9 - i) for i in range(5)])
    assert [(d["entity_id"], d["severity"]) for d in found["LC-004"]] == [("carol", "medium")]


def test_a_reviewed_or_different_detection_is_not_absorbed(engine):
    main = engine("windows_event")
    service = {"ServiceName": "one", "ImagePath": r"C:\one.exe"}
    first = run_windows(main, windows_event(7045, service, log="System"))["LC-005"][0]
    assert len(run_windows(main, windows_event(7045, service, log="System"))["LC-005"]) == 1
    assert len(run_windows(main, windows_event(7045, {**service, "ServiceName": "two"}, log="System"))["LC-005"]) == 2
    main.db.update_detection_status(first["detection_id"], "resolved")
    assert len(run_windows(main, windows_event(7045, service, log="System"))["LC-005"]) == 3


# ============================================================================
# Sigma rules on live events
# ============================================================================


def test_sigma_rules_match_the_events_windows_publishes(engine, monkeypatch, tmp_path):
    windows, siem = engine("windows_event"), engine("siem")
    siem.detections.schema_init()
    from pathlib import Path

    from siem.sigma_engine import SigmaEngine
    monkeypatch.setattr(siem, "sigma_engine", SigmaEngine(Path(__file__).parent.parent / "config" / "sigma_rules", 60))
    published = []

    async def capture(event):
        published.append(json.loads(json.dumps(event, default=str)))
    monkeypatch.setattr(windows, "publish_event", capture)
    run_windows(windows,
                windows_event(1102, {"SubjectUserName": "mallory"}, message="The audit log was cleared."),
                windows_event(7045, {"ServiceName": "x", "ImagePath": r"C:\Users\Public\x.exe"}, log="System",
                              message=r"A service was installed. Service File Name: C:\Users\Public\x.exe"))
    for event in published:
        asyncio.run(siem._evaluate_rules(event))
    assert {(d["title"], d["entity_id"]) for d in siem.detections.list()} == {
        ("Windows Security Event Log Cleared", "mallory"), ("Service Installed From Suspicious Location", "WS1")}


# ============================================================================
# Active Directory
# ============================================================================


def ad_event(event_id: int, data: dict) -> dict:
    """One record as collector/winrm.go prints it."""
    return {**windows_event(event_id, data, host="DC01"), "username": data.get("TargetUserName"),
            "target_username": data.get("TargetUserName"), "service_name": data.get("ServiceName"),
            "encryption_type": data.get("TicketEncryptionType")}


def run_identity(main, *events) -> dict[str, list[dict]]:
    for event in events:
        main.db.insert_raw_event(event)
    asyncio.run(main._event_pipeline_cycle())
    return by_code(main)


def test_kerberoasting_counts_service_accounts_not_computers(engine):
    def tickets(user, services):
        return [ad_event(4769, {"TargetUserName": f"{user}@CORP.EXAMPLE", "ServiceName": s,
                                "TicketEncryptionType": "0x17"}) for s in services]
    found = run_identity(engine("identity"),
                         *tickets("Alice", ["sql", "web", "backup", "crm", "files"]),
                         *tickets("bob", ["PC1$", "PC2$", "DC01$", "FS1$", "FS2$", "krbtgt"]))
    assert [(d["entity_id"], d["severity"]) for d in found["AD-001"]] == [("alice", "critical")]


def test_as_rep_exposure_and_acl_abuse(engine):
    found = run_identity(engine("identity"),
                         ad_event(4768, {"TargetUserName": "legacy", "PreAuthType": "0"}),
                         ad_event(4768, {"TargetUserName": "normal", "PreAuthType": "2"}),
                         ad_event(4771, {"TargetUserName": "typo"}),
                         ad_event(4670, {"SubjectUserName": "mallory", "ObjectName": "CN=AdminSDHolder,CN=System"}))
    assert [d["entity_id"] for d in found["AD-001"]] == ["legacy"]
    assert (found["AD-004"][0]["entity_id"], found["AD-004"][0]["severity"]) == ("mallory", "critical")


# ============================================================================
# Network flows
# ============================================================================


def run_flows(main, packets) -> dict[str, list[dict]]:
    """Feed packets through the real capture layer, then let every flow expire."""
    from network_flow.capture import PacketCapture
    capture = PacketCapture()
    for packet in packets:
        capture._process_packet(packet)
    for flow in capture.active_flows.values():
        # as in production: a flow is only seen after it has been idle for the timeout
        flow.last_seen -= main.settings.flow_timeout_seconds + 1
        flow.start_time -= timedelta(seconds=main.settings.flow_timeout_seconds + 1)
    for flow in capture._drain_expired_flows():
        main.flow_queue.put(flow)
    asyncio.run(main._pipeline_cycle())
    return by_code(main)


def tcp(src, dst, sport, dport, flags="S"):
    from scapy.all import IP, TCP
    return IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags)


def test_port_scan_is_detected_and_blamed_on_the_scanner(engine):
    main = engine("network_flow")
    scan = [p for port in range(1000, 1030) for p in (tcp("10.0.0.66", "10.0.0.5", 40000, port),
                                                      tcp("10.0.0.5", "10.0.0.66", port, 40000, "RA"))]
    assert [d["entity_id"] for d in run_flows(main, scan)["STRIKE-001"]] == ["10.0.0.66"]


def test_a_busy_server_is_not_a_port_scanner(engine):
    # joined mid-conversation: the first packet seen is the server's answer
    answers = [tcp("10.0.0.5", f"10.0.0.{i + 100}", 443, 50000 + i, "A") for i in range(40)]
    assert run_flows(engine("network_flow"), answers) == {}


def test_rexdrs_own_discovery_scan_is_not_an_attack(engine, monkeypatch):
    main = engine("network_flow")
    monkeypatch.setattr(main.detector, "own_addresses", {"10.0.0.1"})
    sweep = [tcp("10.0.0.1", f"10.0.0.{h}", 40000, port) for h in range(2, 12) for port in range(20, 40)]
    assert run_flows(main, sweep) == {}


def test_internal_pivot(engine):
    hops = [tcp("10.0.0.66", f"10.0.0.{h}", 40000 + h, 445) for h in range(2, 10)]
    assert run_flows(engine("network_flow"), hops)["STRIKE-004"][0]["entity_id"] == "10.0.0.66"


def test_replies_belong_to_the_flow_and_announcements_are_not_external():
    from network_flow.capture import PacketCapture, is_external_ip
    capture = PacketCapture()
    capture._process_packet(tcp("10.0.0.5", "93.184.215.14", 50000, 443))
    capture._process_packet(tcp("93.184.215.14", "10.0.0.5", 443, 50000, "SA"))
    (flow,) = (f.to_dict() for f in capture.active_flows.values())
    assert flow["src_ip"] == "10.0.0.5" and flow["bytes_sent"] and flow["bytes_received"] and flow["is_external"]
    assert not any(map(is_external_ip, ("239.255.255.250", "255.255.255.255", "169.254.1.1", "192.168.1.5", "bad")))


# ============================================================================
# DNS
# ============================================================================


def test_nxdomain_storm_is_blamed_on_the_client(engine):
    main = engine("dns")
    now = datetime.now(timezone.utc)
    for i in range(15):                     # as sniffer/main.go prints them
        main.db.insert_raw_query({"id": f"q{i}", "source_ip": "10.0.0.5", "query_name": f"a{i}.example",
                                  "query_type": "A", "response_code": "NXDOMAIN", "resolved_ips": [],
                                  "timestamp": now.strftime("%Y-%m-%dT%H:%M:%S.000Z")})
    asyncio.run(main._pipeline_cycle())
    assert [d["entity_id"] for d in by_code(main)["DNS-004"]] == ["10.0.0.5"]


def lookups(main, rows):
    """rows: (name, type, answer, seconds ago)"""
    now = datetime.now(timezone.utc)
    for i, (name, kind, answer, ago) in enumerate(rows):
        main.db.insert_raw_query({"id": f"q{i}", "source_ip": "10.0.0.5", "query_name": name, "query_type": kind,
                                  "response_code": answer, "resolved_ips": [],
                                  "timestamp": (now - timedelta(seconds=ago)).strftime("%Y-%m-%dT%H:%M:%S.000Z")})
    asyncio.run(main._pipeline_cycle())
    return by_code(main)


KEY_ID = "vmw-keyid-4761780175c13346880079196001ba449e09f6de-v2"


def test_everyday_lookups_raise_nothing(engine):
    """All four raised alerts on the first real installation."""
    assert lookups(engine("dns"), [
        *[("dns.localdomain", "A", "NXDOMAIN", i % 50) for i in range(300)],              # one missing name, repeated
        *[(f"site{i}.example.com", "AAAA", "NOERROR", i) for i in range(60)],             # IPv6 beside every A lookup
        *[("connectivity-check.ubuntu.com", "A", "NOERROR", i * 100) for i in range(9)],  # on a timer
        (f"{KEY_ID}.microsoftaik.azure.net", "A", "NOERROR", 1),                          # a key as a host name
    ]) == {}


def test_the_same_patterns_elsewhere_still_raise_alerts(engine):
    found = lookups(engine("dns"), [
        *[(f"x{i}.example.com", "TXT", "NOERROR", i) for i in range(30)],
        *[("c2.example.net", "A", "NOERROR", i * 100) for i in range(9)],
        (f"{KEY_ID}.evil-microsoftaik.azure.net.example", "A", "NOERROR", 1),
    ])
    assert {"DNS-001", "DNS-002", "DNS-003"} <= set(found)


# ============================================================================
# Assets, vulnerabilities and correlation
# ============================================================================


def test_a_vulnerability_keeps_its_first_seen_date(engine):
    db = engine("vulnerability").db
    match = {"match_id": "m1", "cve_id": "CVE-2026-1", "matched_port": 22, "matched_service": "ssh OpenSSH 9.0",
             "cvss_score": 9.8, "cvss_severity": "CRITICAL", "match_confidence": "confirmed"}
    db.sync_asset_vulnerabilities("10.0.0.5", [match])
    db.execute("UPDATE asset_vulnerabilities SET matched_at = matched_at - INTERVAL 40 DAY")
    db.sync_asset_vulnerabilities("10.0.0.5", [{**match, "match_id": "m2"}])     # the next hourly pass
    (found,) = db.get_asset_vulnerabilities("10.0.0.5")
    assert (datetime.now(timezone.utc) - found["matched_at"]).days == 40         # so a 30-day SLA can be breached
    db.sync_asset_vulnerabilities("10.0.0.5", [])
    assert db.get_asset_vulnerabilities("10.0.0.5") == []


def test_a_new_device_is_unknown_until_reviewed(engine):
    main = engine("asset_discovery")
    asset = {"ip_address": "10.0.0.77", "hostname": None, "mac_address": None, "os_fingerprint": None,
             "open_ports": [22], "services": {}, "network_zone": "staff"}
    new = main.db.upsert_asset(**asset)
    (detection,) = main.detector.run(asset, new)
    main.db.insert_detection(detection)
    assert main.db.get_all_assets()[0]["is_known"] is False
    main.db.update_detection_status(str(detection.detection_id), "resolved")
    assert main.db.get_all_assets()[0]["is_known"] is True


def test_closing_a_chain_does_not_reopen_it(engine, monkeypatch):
    main = engine("siem")
    now = datetime.now(timezone.utc)

    def detection(engine_id, when):
        return {"detection_id": f"00000000-0000-4000-8000-{abs(hash((engine_id, when))) % 10 ** 12:012d}",
                "detection_code": "X-1", "engine_id": engine_id, "timestamp": when.isoformat(), "severity": "high",
                "title": "t", "description": "d", "entity_id": "alice", "entity_type": "user_account", "status": "open"}
    seen = {"alice": [detection("windows_event", now), detection("identity", now)]}
    monkeypatch.setattr(main.chain_builder.engine_client, "recent_detections", lambda window: seen)
    (chain,) = main.chain_builder.run_correlation_pass()
    assert {str(d.detection_id) for d in chain.detections} == {d["detection_id"] for d in seen["alice"]}
    main.db.resolve_chain(str(chain.chain_id), "case-1")
    assert main.chain_builder.run_correlation_pass() == []
    later = now + timedelta(minutes=5)
    seen["alice"] += [detection("windows_event", later), detection("dns", later)]
    assert len(main.chain_builder.run_correlation_pass()) == 1


# ============================================================================
# Times
# ============================================================================


def test_times_leave_the_database_marked_utc(engine):
    main = engine("windows_event")
    run_windows(main, windows_event(4625, {"TargetUserName": "bob", "IpAddress": "10.0.0.9"}))
    (event,) = main.db.get_recent_events(1)
    assert event["timestamp"].utcoffset() == timedelta(0)        # or a browser shows it hours off
    assert abs(datetime.now(timezone.utc) - event["timestamp"]) < timedelta(minutes=1)
