"""
rexdr - Test Suite
test_phase4_6.py - Cloud detections, threat intel, AI guardrails, integrations

Author  : Rayyan Umair
Date    : 2026-12-08
Purpose : Exercises the Phase 4-6 services against recorded-style samples:
          cloud and Kubernetes detection rules, retro-hunting across Parquet
          archives, the read-only SQL guard and citation filter that keep AI
          output honest, and the integrations hub's secret handling.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Untested is unfinished."

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
from datetime import datetime, timedelta, timezone

# -- Third Party -------------------------------------------------------------
import duckdb
import pytest
from fastapi.testclient import TestClient

# -- Internal ----------------------------------------------------------------
from ai_gateway.guard import UnsafeQuery, check_sql, validate_citations
from cloud_sources import detections as cloud
from rexdr_core.security import INTERNAL_HEADER, Role, internal_token, issue_token

# ============================================================================

T0 = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)


def _iso(dt):
    return dt.isoformat().replace("+00:00", "Z")


def test_mfa_fatigue_threshold():
    signins = [{"userPrincipalName": "cfo@corp.com", "createdDateTime": _iso(T0 + timedelta(minutes=i)),
                "status": {"errorCode": 500121}} for i in range(6)]
    assert cloud.mfa_fatigue(signins, 5, 15)[0]["code"] == "CLD-001"
    assert cloud.mfa_fatigue(signins[:4], 5, 15) == []


def test_cloudtrail_root_and_logging_tamper():
    events = [
        {"eventTime": _iso(T0), "eventName": "ConsoleLogin", "userIdentity": {"type": "Root"},
         "recipientAccountId": "111122223333", "sourceIPAddress": "198.51.100.7"},
        {"eventTime": _iso(T0), "eventName": "StopLogging", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::1:user/x"},
         "requestParameters": {"name": "org-trail"}},
    ]
    codes = {c["code"] for c in cloud.cloudtrail(events)}
    assert codes == {"CLD-002", "CLD-003"}


def test_kubernetes_exec_and_privileged_pod():
    base = {"stage": "ResponseComplete", "requestReceivedTimestamp": _iso(T0), "user": {"username": "dev@corp"}}
    exec_event = base | {"verb": "create", "objectRef": {"resource": "pods", "subresource": "exec", "namespace": "prod", "name": "api"}}
    pod_event = base | {"verb": "create", "objectRef": {"resource": "pods", "namespace": "prod", "name": "x"},
                        "requestObject": {"spec": {"containers": [{"name": "c", "securityContext": {"privileged": True}}]}}}
    assert [c["code"] for c in cloud.kubernetes([exec_event, pod_event])] == ["K8S-001", "K8S-002"]


def test_zeek_long_outbound_only():
    conns = [{"ts": T0.timestamp(), "id.orig_h": "10.0.0.4", "id.resp_h": "93.184.216.34", "id.resp_p": 443, "duration": 9 * 3600},
             {"ts": T0.timestamp(), "id.orig_h": "10.0.0.4", "id.resp_h": "10.0.0.9", "id.resp_p": 445, "duration": 20 * 3600}]
    assert [c["entity_id"] for c in cloud.zeek_long_connections(conns, 8)] == ["10.0.0.4"]


@pytest.mark.parametrize("sql", [
    "DROP TABLE detections",
    "SELECT * FROM read_csv('/etc/passwd')",
    "SELECT * FROM detections; DELETE FROM detections",
    "COPY detections TO '/tmp/x.csv'",
    "SELECT * FROM secrets",
    "SELECT getenv('JWT_SECRET')",
])
def test_sql_guard_blocks_unsafe(sql):
    with pytest.raises(UnsafeQuery):
        check_sql(sql, {"detections", "assets"})


def test_sql_guard_allows_analysis_and_adds_limit():
    out = check_sql("WITH x AS (SELECT severity FROM detections) SELECT severity, COUNT(*) AS n FROM x GROUP BY severity",
                    {"detections"})
    assert "LIMIT" in out.upper()
    con = duckdb.connect()
    con.execute("CREATE TABLE detections (severity VARCHAR)")
    con.execute("SET enable_external_access = false")
    with pytest.raises(duckdb.Error):
        con.execute("SELECT * FROM read_csv('/etc/hostname')")


def test_citations_must_exist():
    kept, rejected = validate_citations([
        {"finding": "A.8.8 failing", "citations": ["ISO27001:A.8.8"]},
        {"finding": "made up", "citations": ["ISO27001:A.9.9"]},
        {"finding": "no proof", "citations": []},
    ], {"ISO27001:A.8.8"})
    assert len(kept) == 1 and len(rejected) == 2


def test_integrations_masks_secrets_and_guards_dispatch(data_dir, monkeypatch):
    from integrations import main as hub
    monkeypatch.setattr(hub.db, "data_dir", data_dir)
    monkeypatch.setattr(hub.db, "db_path", data_dir / "integrations.duckdb")
    hub.db.connect()
    client = TestClient(hub.create_app())
    token, _ = issue_token("a", "admin1", Role.ADMIN)
    h = {"Authorization": f"Bearer {token}"}
    r = client.post("/channels", headers=h, json={"name": "SOC webhook", "type": "webhook",
                                                  "config": {"url": "https://hooks.example/abc123", "secret": "s3cr3t-value"}})
    assert r.status_code == 200
    listed = client.get("/channels", headers=h).json()["channels"][0]
    assert "s3cr3t" not in str(listed) and listed["config"]["secret"].endswith("alue")
    assert client.post("/dispatch", json={"event": "control.failed"}).status_code == 403
    assert client.post("/dispatch", json={"event": "vault.checkpoint", "severity": "info"},
                       headers={INTERNAL_HEADER: internal_token()}).json()["queued"] == 0
    hub.db.close()


def test_retro_hunt_finds_history_in_parquet_archives(data_dir, tmp_path, monkeypatch):
    from intel import main as intel
    from intel.feeds import Indicator
    archive = tmp_path / "archive"
    archive.mkdir()
    duckdb.sql(f"COPY (SELECT '10.0.0.5' AS source_ip, 'cdn.evil-domain.com.' AS query_name, now() AS timestamp) "
               f"TO '{archive}/dns_queries_1.parquet' (FORMAT PARQUET)")
    duckdb.sql(f"COPY (SELECT '10.0.0.7' AS src_ip, '198.51.100.9' AS dst_ip, now() AS start_time) "
               f"TO '{archive}/flow_records_1.parquet' (FORMAT PARQUET)")
    monkeypatch.setattr(intel.settings, "archive_glob_dir", archive)
    monkeypatch.setattr(intel.db, "db_path", data_dir / "intel.duckdb")
    intel.db.connect()
    intel.store.schema_init()
    intel.db.upsert([Indicator("evil-domain.com", "domain", "test", 90, []),
                     Indicator("198.51.100.9", "ip", "test", 90, [])], 30)
    assert intel.hunt_archives(intel.db.active()) == 2
    assert {d["entity_id"] for d in intel.store.list()} == {"10.0.0.5", "10.0.0.7"}
    intel.db.close()
