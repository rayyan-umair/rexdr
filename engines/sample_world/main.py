"""
rexdr - Sample World
main.py - A fictional organisation's engines, for test environments

Author  : Rayyan Umair
Date    : 2026-12-09
Purpose : Answers the engine endpoints REXDR's control tests read - asset
          inventory, vulnerabilities, Windows events, flows, AD detections,
          attack chains, approvals, cases, intel feeds, cloud posture and
          detection-validation results - for a fictional credit union, so a
          fresh installation has something real to assess before its own
          sensors and integrations are connected.

          It is used ONLY by the separate "sample" tenant, which
          scripts/seed_sample_data.py creates and points here through
          /config/tenants.yaml. The real control tests, risk model, vault and
          reports then run on this data exactly as they would on production
          data, so every page has believable content - and the default
          tenant's evidence chain is never touched.

          Hosts are generated inside the CIDRs of /config/zones.yaml and log
          sources follow /config/targets.yaml, so findings name your own
          ranges. Data is deterministic (seeded), and timestamps are relative
          to now. The mix is deliberate: most controls pass, and a handful
          fail for believable reasons (two unknown hosts, three critical CVEs
          past their SLA, one silent log source, one unreviewed privileged
          group change, MFA registration at 96.4%, two detections that did not
          fire in validation, two never validated).

          Routes:  /e/<engine>/<path>   engine endpoints, as EngineAPI calls them
                   /v/results/latest    detection-validation results
                   /health              liveness
          Every route except /health needs the internal service token.

Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Rehearse on a world that looks like yours."

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import hashlib
import ipaddress
import os
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

# -- Third Party -------------------------------------------------------------
import uvicorn
import yaml
from fastapi import FastAPI, HTTPException

# -- Internal ----------------------------------------------------------------
from rexdr_core.security import ServiceAuthMiddleware

# ============================================================================
# Configuration
# ============================================================================

CONFIG_DIR = Path(os.environ.get("CONFIG_DIR", "/config/tenants/sample"))   # written by seed_sample_data.py
PORT = int(os.environ.get("API_PORT", "8018"))
SEED = int(os.environ.get("SAMPLE_SEED", "2026"))

DEFAULT_ZONES = [
    {"zone_id": "server_subnet", "cidr": "10.10.1.0/24"}, {"zone_id": "staff_vlan", "cidr": "10.10.3.0/24"},
    {"zone_id": "dmz", "cidr": "172.16.0.0/24"}, {"zone_id": "guest_wifi", "cidr": "192.168.100.0/24"},
]
ROLES = {  # zone -> (count, hostname pattern, services)
    "server": (9, "nw-srv-{:02d}", ["ssh", "https", "smb", "rdp"]),
    "staff": (10, "nw-wks-{:03d}", ["smb", "rdp"]),
    "dmz": (4, "nw-dmz-{:02d}", ["https", "smtp"]),
    "other": (3, "nw-dev-{:02d}", ["http"]),
}
CVES = [  # (cve, cvss, service)
    ("CVE-2024-3400", 10.0, "PAN-OS GlobalProtect"), ("CVE-2023-4966", 9.4, "Citrix NetScaler"),
    ("CVE-2024-21762", 9.8, "FortiOS SSL VPN"), ("CVE-2023-34362", 9.8, "MOVEit Transfer"),
    ("CVE-2024-6387", 8.1, "OpenSSH"), ("CVE-2023-44487", 7.5, "HTTP/2 server"),
    ("CVE-2024-38063", 9.8, "Windows TCP/IP"), ("CVE-2023-23397", 9.8, "Outlook"),
]


def now() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime) -> str:
    return dt.isoformat()


def rng(*key) -> random.Random:
    return random.Random(int(hashlib.sha256(f"{SEED}|{'|'.join(map(str, key))}".encode()).hexdigest()[:12], 16))


def read_yaml(name: str) -> dict:
    try:
        return yaml.safe_load((CONFIG_DIR / name).read_text()) or {}
    except (OSError, yaml.YAMLError):
        return {}


# ============================================================================
# The organisation
# ============================================================================


def zones() -> list[dict]:
    return read_yaml("zones.yaml").get("zones") or DEFAULT_ZONES


def assets() -> list[dict]:
    out, t = [], now()
    for z in zones():
        zid = z["zone_id"]
        kind = "server" if "server" in zid else "staff" if ("staff" in zid or "corp" in zid) else \
            "dmz" if "dmz" in zid else "other"
        count, pattern, services = ROLES[kind]
        hosts = list(ipaddress.ip_network(z["cidr"], strict=False).hosts())
        r = rng("assets", zid)
        for i in range(min(count, len(hosts) - 1)):
            ip = str(hosts[10 + i * 3 if len(hosts) > 10 + i * 3 else i])
            out.append({
                "ip_address": ip, "hostname": pattern.format(i + 1), "network_zone": zid, "is_known": True,
                "os_fingerprint": "Windows Server 2022" if kind == "server" and i % 3 else
                                  "Windows 11" if kind == "staff" else "Ubuntu 22.04",
                "open_ports": sorted(r.sample([22, 80, 135, 443, 445, 3389, 5985, 25], 3)),
                "services": services,
                "first_seen": iso(t - timedelta(days=r.randint(40, 400))),
                "last_seen": iso(t - timedelta(minutes=r.randint(5, 600))),
            })
    # two devices nobody approved: a contractor laptop and a stray Raspberry Pi
    staff = next((z for z in zones() if "staff" in z["zone_id"]), zones()[0])
    net = list(ipaddress.ip_network(staff["cidr"], strict=False).hosts())
    for ip, name, os_fp, days in ((str(net[-20]), "LAPTOP-7QK2M", "Windows 11", 2),
                                  (str(net[-12]), "raspberrypi", "Raspbian", 5)):
        out.append({"ip_address": ip, "hostname": name, "network_zone": staff["zone_id"], "is_known": False,
                    "os_fingerprint": os_fp, "open_ports": [22, 80], "services": ["ssh", "http"],
                    "first_seen": iso(now() - timedelta(days=days)), "last_seen": iso(now() - timedelta(hours=1))})
    return out


def vulnerabilities() -> list[dict]:
    known = [a for a in assets() if a["is_known"]]
    endpoints = [a for a in known if a["hostname"].startswith("nw-wks")]
    servers = [a for a in known if a["hostname"].startswith(("nw-srv", "nw-dmz"))] or known
    out, r = [], rng("vulns")
    for i, (cve, cvss, svc) in enumerate(CVES):
        pool = endpoints if svc in ("Outlook", "Windows TCP/IP") and endpoints else servers
        for j, a in enumerate(r.sample(pool, min(len(pool), 2 if cvss >= 9 else 1))):
            # three criticals (one host each) are well past the 30-day SLA; the rest are recent
            age = {1: 41, 3: 58, 6: 73}[i] if j == 0 and i in (1, 3, 6) else r.randint(1, 20)
            out.append({"ip_address": a["ip_address"], "hostname": a["hostname"], "cve_id": cve,
                        "cvss_score": cvss, "matched_service": svc, "is_active": True,
                        "matched_at": iso(now() - timedelta(days=age, hours=r.randint(0, 20)))})
    return out


def events() -> list[dict]:
    targets = [t for t in read_yaml("targets.yaml").get("targets", []) if t.get("enabled", True)]
    out = []
    for i, t in enumerate(targets):
        # the last configured source has been silent for a day: a broken forwarder
        last = now() - (timedelta(hours=26) if i == len(targets) - 1 and len(targets) > 1 else timedelta(minutes=7 + i))
        for k in range(3):
            out.append({"event_id": f"ev-{i}-{k}", "event_code": 4624, "source_host": t.get("name"),
                        "source_ip": t.get("ip"), "timestamp": iso(last - timedelta(minutes=k * 9))})
    return out


def flows() -> list[dict]:
    zs = [z["zone_id"] for z in zones()]
    return [{"flow_id": f"fl-{i}", "zone_source": zs[i % len(zs)], "zone_destination": zs[(i + 1) % len(zs)],
             "start_time": iso(now() - timedelta(minutes=3 + i)), "bytes_total": 4096 * (i + 1)}
            for i in range(len(zs) * 3)]


def identity_detections() -> list[dict]:
    t = now()
    return [
        {"detection_id": "det-ad-0192", "detection_code": "AD-002", "title": "Added to Domain Admins",
         "entity_id": "j.okafor", "status": "open", "severity": "high", "timestamp": iso(t - timedelta(days=2))},
        {"detection_id": "det-ad-0187", "detection_code": "AD-002", "title": "Added to Backup Operators",
         "entity_id": "svc_backup", "status": "resolved", "severity": "medium", "timestamp": iso(t - timedelta(days=4))},
        {"detection_id": "det-ad-0171", "detection_code": "AD-001", "title": "RC4 service ticket requested",
         "entity_id": "svc_sql", "status": "resolved", "severity": "high", "timestamp": iso(t - timedelta(days=6))},
    ]


def chains() -> list[dict]:
    t = now()
    return [
        {"chain_id": "c0a8a1e2-0000-4000-8000-000000000001", "entity_id": "nw-wks-014", "severity": "critical",
         "created_at": iso(t - timedelta(days=3)), "case_file_id": "case-2026-0412", "status": "resolved"},
        {"chain_id": "c0a8a1e2-0000-4000-8000-000000000002", "entity_id": "svc_sql", "severity": "high",
         "created_at": iso(t - timedelta(days=6)), "case_file_id": "case-2026-0398", "status": "resolved"},
    ]


def approvals() -> list[dict]:
    t = now()
    return [{"approval_id": "ap-0412", "chain_id": "c0a8a1e2-0000-4000-8000-000000000001",
             "action_type": "disable_ad_account", "entity_id": "m.reyes", "status": "approved",
             "requested_by": "a.lindqvist", "decided_by": "d.chen", "requested_at": iso(t - timedelta(days=3)),
             "decided_at": iso(t - timedelta(days=3, minutes=-11))}]


def cases() -> list[dict]:
    t = now()
    return [
        {"case_id": "case-2026-0412", "severity": "critical", "status": "closed", "owner": "d.chen",
         "sla_due_at": iso(t - timedelta(days=2))},
        {"case_id": "case-2026-0421", "severity": "medium", "status": "open", "owner": "a.lindqvist",
         "sla_due_at": iso(t + timedelta(hours=30))},
    ]


def feeds() -> list[dict]:
    t = now()
    return [{"name": n, "enabled": True, "last_success": iso(t - timedelta(hours=h)), "indicators": c}
            for n, h, c in (("abuse.ch URLhaus", 1, 18234), ("abuse.ch ThreatFox", 1, 9120), ("MISP community", 3, 4410))]


def cloud_posture() -> dict:
    return {"entra_mfa_registered_pct": 96.4, "cloudtrail_multi_region_logging": True, "k8s_audit_receiving": True,
            "entra_users": 412, "aws_regions_logging": 4}


def validation_result(code: str) -> dict | None:
    """Most detections fired recently; two did not fire, two were never validated."""
    if code in ("DNS-005", "INTEL-001"):
        return None
    r = rng("val", code)
    failed = code in ("STRIKE-002", "AD-003")
    finished = now() - timedelta(days=r.randint(1, 18), hours=r.randint(0, 20))
    return {"run_id": f"run-{hashlib.sha1(code.encode()).hexdigest()[:8]}", "detection_code": code,
            "status": "timed_out" if failed else "passed", "method": "replay" if code.startswith("SIG") else "emulation",
            "detection_latency_s": None if failed else round(r.uniform(4, 95), 1),
            "started_at": iso(finished - timedelta(minutes=4)), "finished_at": iso(finished)}


# ============================================================================
# API
# ============================================================================

ENGINE_ROUTES = {
    ("asset_discovery", "assets"): lambda: {"assets": assets()},
    ("vulnerability", "vulnerabilities"): lambda: {"vulnerabilities": vulnerabilities()},
    ("windows_event", "events"): lambda: {"events": events()},
    ("network_flow", "flows"): lambda: {"flows": flows()},
    ("identity", "detections"): lambda: {"detections": identity_detections()},
    ("siem", "chains"): lambda: {"chains": chains()},
    ("response", "approvals"): lambda: {"approvals": approvals()},
    ("response", "cases"): lambda: {"cases": cases()},
    ("intel", "feeds"): lambda: {"feeds": feeds()},
    ("cloud_sources", "posture"): cloud_posture,
}

app = FastAPI(title="REXDR Sample World", version="2.0.0", docs_url=None, redoc_url=None)
app.add_middleware(ServiceAuthMiddleware)


@app.get("/health")
def health() -> dict:
    return {"status": "healthy", "engine": "sample_world", "db_healthy": True}


@app.get("/e/{engine}/health")
def engine_health(engine: str) -> dict:
    return {"status": "healthy", "engine": engine, "db_healthy": True, "sample": True}


@app.get("/e/{engine}/{resource}")
def engine_resource(engine: str, resource: str) -> dict:
    route = ENGINE_ROUTES.get((engine, resource))
    if not route:
        raise HTTPException(status_code=404, detail="Not part of the sample world.")
    return {**route(), "sample": True}


@app.get("/v/results/latest")
def latest_validation(detection_code: str) -> dict:
    return {"result": validation_result(detection_code), "sample": True}


if __name__ == "__main__":
    uvicorn.run(app, host=os.environ.get("API_HOST", "0.0.0.0"), port=PORT, log_level="warning")
