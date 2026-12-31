"""
rexdr - Control Assurance
checks.py - Automated control test implementations

Author  : Rayyan Umair
Date    : 2026-12-08
Purpose : Each function here turns live engine data into a verdict for one
          kind of control test. Checks are pure readers: they never change
          anything they inspect. Four verdicts are possible - pass, fail,
          no_data (the source could not be read or is not configured, which
          is never treated as a pass) and error (the check itself broke).
          Every finding names the specific asset, account or record behind
          it so a failing control is immediately actionable.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Is it working, and what is the proof?"

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import logging
import operator
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Awaitable, Callable

# -- Third Party -------------------------------------------------------------
import yaml

# -- Internal ----------------------------------------------------------------
from rexdr_core.engine_api import EngineAPI

# ============================================================================

logger = logging.getLogger(__name__)

PASS, FAIL, NO_DATA, ERROR = "pass", "fail", "no_data", "error"
DETECTION_ENGINES = ("windows_event", "network_flow", "dns", "identity", "asset_discovery", "vulnerability", "siem")


@dataclass
class CheckResult:
    status: str
    summary: str
    findings: list[dict] = field(default_factory=list)
    metrics: dict[str, Any] = field(default_factory=dict)


@dataclass
class CheckContext:
    tenant_id: str
    engines: EngineAPI
    services: dict[str, str]            # peer service base URLs (vault, gateway, validation, ...)
    excepted: set[str]                  # scope ids covered by an active exception
    config_dir: Path
    validation_max_age_days: int = 30


def _ts(value: Any) -> datetime | None:
    if not value:
        return None
    if isinstance(value, datetime):
        dt = value
    else:
        try:
            dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        except ValueError:
            return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _cap(findings: list[dict], limit: int = 100) -> list[dict]:
    return findings[:limit]


# ============================================================================
# Asset management
# ============================================================================

async def inventory_freshness(ctx: CheckContext, max_age_hours: int = 48) -> CheckResult:
    data = await ctx.engines.get("asset_discovery", "/assets", {"limit": 5000})
    assets = (data or {}).get("assets") or []
    if not assets:
        return CheckResult(NO_DATA, "Asset discovery returned no inventory.")
    cutoff = _now() - timedelta(hours=max_age_hours)
    newest = max((_ts(a.get("last_seen")) for a in assets if _ts(a.get("last_seen"))), default=None)
    stale = [{"asset": a.get("ip_address"), "hostname": a.get("hostname"), "last_seen": a.get("last_seen")}
             for a in assets if (_ts(a.get("last_seen")) or cutoff) < cutoff]
    metrics = {"assets": len(assets), "stale_assets": len(stale),
               "newest_scan": newest.isoformat() if newest else None}
    if not newest or newest < cutoff:
        return CheckResult(FAIL, f"No asset has been scanned in the last {max_age_hours} hours; discovery "
                                 f"appears stopped.", _cap(stale), metrics)
    return CheckResult(PASS, f"{len(assets)} assets inventoried; latest scan within {max_age_hours} hours "
                             f"({len(stale)} not seen recently).", _cap(stale), metrics)


async def unknown_hosts(ctx: CheckContext) -> CheckResult:
    data = await ctx.engines.get("asset_discovery", "/assets", {"limit": 5000})
    assets = (data or {}).get("assets")
    if assets is None:
        return CheckResult(NO_DATA, "Asset discovery is unreachable.")
    if not assets:
        return CheckResult(NO_DATA, "Asset discovery has not found any host yet.")
    unknown = [{"asset": a.get("ip_address"), "hostname": a.get("hostname"), "first_seen": a.get("first_seen"),
                "zone": a.get("network_zone")}
               for a in assets if a.get("is_known") is False and a.get("ip_address") not in ctx.excepted]
    metrics = {"assets": len(assets), "unknown": len(unknown)}
    if unknown:
        return CheckResult(FAIL, f"{len(unknown)} host(s) on the network are not in the approved inventory.",
                           _cap(unknown), metrics)
    return CheckResult(PASS, f"All {len(assets)} discovered hosts are known.", [], metrics)


# ============================================================================
# Vulnerability management
# ============================================================================

async def critical_cve_sla(ctx: CheckContext, min_cvss: float = 9.0, max_cvss: float = 10.0,
                           sla_days: int = 30) -> CheckResult:
    data = await ctx.engines.get("vulnerability", "/vulnerabilities", {"limit": 5000})
    vulns = (data or {}).get("vulnerabilities")
    if vulns is None:
        return CheckResult(NO_DATA, "Vulnerability engine is unreachable.")
    # No findings proves nothing until there is something to look at and a list to compare it with
    if (await ctx.engines.get("vulnerability", "/health") or {}).get("cve_count") == 0:
        return CheckResult(NO_DATA, "The CVE list has not been downloaded yet, so nothing has been checked.")
    if not (await ctx.engines.get("asset_discovery", "/assets", {"limit": 5000}) or {}).get("assets"):
        return CheckResult(NO_DATA, "Asset discovery has not found any host yet, so nothing has been checked.")
    cutoff = _now() - timedelta(days=sla_days)
    in_scope = [v for v in vulns if v.get("is_active", True)
                and min_cvss <= float(v.get("cvss_score") or 0) <= max_cvss]
    breaches = []
    for v in in_scope:
        found = _ts(v.get("matched_at"))
        key_ip, key_cve = v.get("ip_address"), v.get("cve_id")
        if found and found < cutoff and key_ip not in ctx.excepted and key_cve not in ctx.excepted \
                and f"{key_ip}|{key_cve}" not in ctx.excepted:
            breaches.append({"asset": key_ip, "cve": key_cve, "cvss": v.get("cvss_score"),
                             "service": v.get("matched_service"), "open_since": v.get("matched_at"),
                             "days_open": (_now() - found).days})
    breaches.sort(key=lambda b: -b["days_open"])
    metrics = {"in_scope": len(in_scope), "sla_breaches": len(breaches), "sla_days": sla_days}
    if breaches:
        return CheckResult(FAIL, f"{len(breaches)} vulnerabilit{'y' if len(breaches) == 1 else 'ies'} with CVSS "
                                 f">= {min_cvss} open longer than {sla_days} days.", _cap(breaches), metrics)
    return CheckResult(PASS, f"{len(in_scope)} open finding(s) in range; none past the {sla_days}-day SLA.",
                       [], metrics)


# ============================================================================
# Logging and monitoring
# ============================================================================

async def log_source_liveness(ctx: CheckContext, max_silence_hours: int = 6) -> CheckResult:
    targets_file = ctx.config_dir / "targets.yaml"
    if not targets_file.exists():
        return CheckResult(NO_DATA, "No targets.yaml configured; there are no log sources to check.")
    targets = [t for t in (yaml.safe_load(targets_file.read_text()) or {}).get("targets", []) if t.get("enabled", True)]
    if not targets:
        return CheckResult(NO_DATA, "No Windows server is configured as a log source.")
    data = await ctx.engines.get("windows_event", "/events", {"limit": 5000})
    if data is None:
        return CheckResult(NO_DATA, "Windows event engine is unreachable.")
    last_seen: dict[str, datetime] = {}
    for e in data.get("events", []):
        ts = _ts(e.get("timestamp"))
        for key in (e.get("source_host"), e.get("source_ip"), e.get("destination_host")):
            key = str(key).lower() if key else None
            if key and ts and (key not in last_seen or ts > last_seen[key]):
                last_seen[key] = ts
    cutoff = _now() - timedelta(hours=max_silence_hours)
    silent = []
    for t in targets:
        seen = max((last_seen.get(str(k).lower()) for k in (t.get("name"), t.get("ip")) if last_seen.get(str(k).lower())),
                   default=None)
        if not seen or seen < cutoff:
            silent.append({"target": t.get("name"), "ip": t.get("ip"), "last_event": seen.isoformat() if seen else None})
    metrics = {"targets": len(targets), "silent": len(silent)}
    if silent:
        return CheckResult(FAIL, f"{len(silent)} of {len(targets)} log source(s) silent for over "
                                 f"{max_silence_hours} hours.", silent, metrics)
    return CheckResult(PASS, f"All {len(targets)} Windows log sources reported within {max_silence_hours} hours.",
                       [], metrics)


async def flow_capture_zones(ctx: CheckContext, max_silence_hours: int = 2) -> CheckResult:
    zones_file = ctx.config_dir / "zones.yaml"
    if not zones_file.exists():
        return CheckResult(NO_DATA, "No zones.yaml configured.")
    zones = [z["zone_id"] for z in (yaml.safe_load(zones_file.read_text()) or {}).get("zones", [])]
    if not zones:
        return CheckResult(NO_DATA, "No network zone is configured.")
    data = await ctx.engines.get("network_flow", "/flows", {"limit": 5000})
    if data is None:
        return CheckResult(NO_DATA, "Network flow engine is unreachable.")
    cutoff = _now() - timedelta(hours=max_silence_hours)
    active = set()
    for f in data.get("flows", []):
        ts = _ts(f.get("start_time") or f.get("created_at"))
        if ts and ts >= cutoff:
            active.update(z for z in (f.get("zone_source"), f.get("zone_destination")) if z)
    silent = [{"zone": z} for z in zones if z not in active and z not in ctx.excepted]
    metrics = {"zones": len(zones), "silent_zones": len(silent)}
    if silent:
        return CheckResult(FAIL, f"No flows captured in {len(silent)} zone(s) for {max_silence_hours} hours.",
                           silent, metrics)
    return CheckResult(PASS, f"Flow capture active in all {len(zones)} zones.", [], metrics)


async def engine_health(ctx: CheckContext) -> CheckResult:
    findings = []
    for engine in DETECTION_ENGINES:
        data = await ctx.engines.get(engine, "/health")
        status = (data or {}).get("status", "unreachable")
        if status != "healthy" or (data or {}).get("db_healthy") is False:
            findings.append({"engine": engine, "status": status})
    metrics = {"engines": len(DETECTION_ENGINES), "unhealthy": len(findings)}
    if findings:
        return CheckResult(FAIL, f"{len(findings)} detection engine(s) not healthy.", findings, metrics)
    return CheckResult(PASS, f"All {len(DETECTION_ENGINES)} detection engines healthy.", [], metrics)


# ============================================================================
# Identity and access
# ============================================================================

async def privileged_group_changes(ctx: CheckContext, window_days: int = 7) -> CheckResult:
    data = await ctx.engines.get("identity", "/detections", {"limit": 2000})
    if data is None:
        return CheckResult(NO_DATA, "Identity engine is unreachable.")
    stats = (await ctx.engines.get("identity", "/health") or {}).get("stats") or {}
    if stats.get("total_snapshots") == 0:
        return CheckResult(NO_DATA, "No domain group membership has been read yet, so no change could be seen.")
    detections = data.get("detections", [])
    cutoff = _now() - timedelta(days=window_days)
    changes = [d for d in detections if d.get("detection_code") == "AD-002" and (_ts(d.get("timestamp")) or cutoff) >= cutoff]
    unreviewed = [{"detection_id": d.get("detection_id"), "entity": d.get("entity_id"), "title": d.get("title"),
                   "when": d.get("timestamp")}
                  for d in changes if d.get("status", "open") == "open" and d.get("detection_id") not in ctx.excepted]
    metrics = {"changes": len(changes), "unreviewed": len(unreviewed)}
    if unreviewed:
        return CheckResult(FAIL, f"{len(unreviewed)} privileged group change(s) in the last {window_days} days "
                                 f"have not been reviewed.", _cap(unreviewed), metrics)
    return CheckResult(PASS, f"{len(changes)} privileged group change(s) in {window_days} days, all reviewed.",
                       [], metrics)


# ============================================================================
# Incident response
# ============================================================================

async def critical_chain_response(ctx: CheckContext, grace_minutes: int = 30) -> CheckResult:
    chains = await ctx.engines.get("siem", "/chains", {"limit": 1000})
    approvals = await ctx.engines.get("response", "/approvals", {"limit": 2000})
    if chains is None:
        return CheckResult(NO_DATA, "SIEM engine is unreachable.")
    decided = {a.get("chain_id") for a in (approvals or {}).get("approvals", []) if a.get("decided_by")}
    pending = {a.get("chain_id") for a in (approvals or {}).get("approvals", []) if a.get("status") == "pending"}
    cutoff = _now() - timedelta(minutes=grace_minutes)
    critical = [c for c in chains.get("chains", []) if c.get("severity") == "critical"
                and (_ts(c.get("created_at")) or _now()) < cutoff]
    findings = []
    for c in critical:
        problem = None
        if not c.get("case_file_id"):
            problem = "no case file"
        elif c.get("chain_id") in pending and c.get("chain_id") not in decided:
            problem = "containment awaiting an approver beyond the grace period"
        if problem and c.get("chain_id") not in ctx.excepted:
            findings.append({"chain_id": c.get("chain_id"), "entity": c.get("entity_id"), "problem": problem,
                             "created_at": c.get("created_at")})
    metrics = {"critical_chains": len(critical), "unhandled": len(findings)}
    if findings:
        return CheckResult(FAIL, f"{len(findings)} critical chain(s) lack a case or an approval decision.",
                           findings, metrics)
    return CheckResult(PASS, f"All {len(critical)} critical chain(s) have a case and a recorded decision.",
                       [], metrics)


async def case_sla(ctx: CheckContext) -> CheckResult:
    data = await ctx.engines.get("response", "/cases", {"limit": 1000})
    if data is None:
        return CheckResult(NO_DATA, "Response engine is unreachable.")
    open_cases = [c for c in data.get("cases", []) if c.get("status", "open") not in ("closed", "resolved")]
    breached = [{"case_id": c.get("case_id"), "severity": c.get("severity"), "sla_due_at": c.get("sla_due_at"),
                 "owner": c.get("owner")}
                for c in open_cases if _ts(c.get("sla_due_at")) and _ts(c.get("sla_due_at")) < _now()]
    metrics = {"open_cases": len(open_cases), "breached": len(breached)}
    if breached:
        return CheckResult(FAIL, f"{len(breached)} open case(s) are past their response SLA.", breached, metrics)
    return CheckResult(PASS, f"{len(open_cases)} open case(s), all within SLA.", [], metrics)


# ============================================================================
# Threat intelligence and cloud
# ============================================================================

async def intel_feed_freshness(ctx: CheckContext, max_age_hours: int = 48) -> CheckResult:
    data = await ctx.engines.get("intel", "/feeds")
    feeds = [f for f in (data or {}).get("feeds", []) if f.get("enabled")]
    if not feeds:
        return CheckResult(NO_DATA, "No threat intelligence feeds are enabled.")
    cutoff = _now() - timedelta(hours=max_age_hours)
    stale = [{"feed": f.get("name"), "last_success": f.get("last_success")}
             for f in feeds if (_ts(f.get("last_success")) or cutoff - timedelta(seconds=1)) < cutoff]
    metrics = {"feeds": len(feeds), "stale": len(stale)}
    if stale:
        return CheckResult(FAIL, f"{len(stale)} feed(s) have not updated in {max_age_hours} hours.", stale, metrics)
    return CheckResult(PASS, f"All {len(feeds)} feeds updated within {max_age_hours} hours.", [], metrics)


_OPS: dict[str, Callable[[Any, Any], bool]] = {
    ">=": operator.ge, "<=": operator.le, ">": operator.gt, "<": operator.lt, "==": operator.eq, "!=": operator.ne,
}


async def cloud_posture(ctx: CheckContext, field: str, op: str, value: Any) -> CheckResult:
    data = await ctx.engines.get("cloud_sources", "/posture")
    actual = (data or {}).get(field)
    if actual is None:
        return CheckResult(NO_DATA, f"Cloud source for '{field}' is not configured or has not reported.")
    ok = _OPS[op](actual, value)
    metrics = {field: actual, "threshold": value}
    finding = [] if ok else [{"field": field, "actual": actual, "expected": f"{op} {value}"}]
    return CheckResult(PASS if ok else FAIL, f"{field} is {actual} (required {op} {value}).", finding, metrics)


# ============================================================================
# REXDR self-assessment (dogfooding)
# ============================================================================

async def _service_get(ctx: CheckContext, service: str, path: str, params: dict | None = None) -> dict | None:
    api = EngineAPI(urls={service: ctx.services[service]}, headers=ctx.engines.headers)
    return await api.get(service, path, params)


async def vault_integrity(ctx: CheckContext) -> CheckResult:
    data = await _service_get(ctx, "vault", "/verify")
    if data is None:
        return CheckResult(NO_DATA, "Evidence vault is unreachable.")
    metrics = {"records": data.get("checked"), "checkpoints": data.get("checkpoints_checked")}
    if data.get("intact"):
        return CheckResult(PASS, f"{data.get('checked')} records and {data.get('checkpoints_checked')} signed "
                                 f"checkpoints verified.", [], metrics)
    finding = {k: data.get(k) for k in ("broken_seq", "evidence_id", "problem", "checkpoints_failed")}
    return CheckResult(FAIL, "The evidence chain failed verification.", [finding], metrics)


async def platform_access(ctx: CheckContext, stale_days: int = 90) -> CheckResult:
    data = await _service_get(ctx, "gateway", "/self-assessment")
    if data is None:
        return CheckResult(NO_DATA, "Gateway is unreachable.")
    findings = ([{"issue": "admin without MFA", "user": u} for u in data.get("admins_without_mfa", [])]
                + [{"issue": f"no sign-in for {stale_days}+ days", "user": u} for u in data.get("stale_accounts", [])]
                + [{"issue": "expired auditor still active", "user": u}
                   for u in data.get("expired_auditors_still_active", [])])
    metrics = {k: data.get(k) for k in ("active_users", "admin_count", "mfa_coverage_pct")}
    if findings:
        return CheckResult(FAIL, f"{len(findings)} REXDR access issue(s) found.", findings, metrics)
    return CheckResult(PASS, f"All admins use MFA; MFA coverage {data.get('mfa_coverage_pct')}%; no stale accounts.",
                       [], metrics)


async def platform_audit_sealed(ctx: CheckContext, max_age_hours: int = 2) -> CheckResult:
    data = await _service_get(ctx, "gateway", "/audit-log", {"limit": 1000})
    if data is None:
        return CheckResult(NO_DATA, "Gateway audit log is unreachable.")
    cutoff = _now() - timedelta(hours=max_age_hours)
    late = [e for e in data.get("entries", []) if not e.get("sealed") and (_ts(e.get("ts")) or _now()) < cutoff]
    metrics = {"entries_checked": len(data.get("entries", [])), "unsealed_overdue": len(late)}
    if late:
        return CheckResult(FAIL, f"{len(late)} audit entries older than {max_age_hours}h are not sealed in the vault.",
                           [{"entry_id": e["entry_id"], "ts": str(e["ts"])} for e in late[:50]], metrics)
    return CheckResult(PASS, "Platform audit log is being sealed into the vault on schedule.", [], metrics)


# ============================================================================
# Detection validation
# ============================================================================

async def detection_validation(ctx: CheckContext, detection_code: str) -> CheckResult:
    data = await _service_get(ctx, "validation", "/results/latest", {"detection_code": detection_code})
    if data is None:
        return CheckResult(NO_DATA, "Validation runner is unreachable.")
    run = data.get("result")
    if not run:
        return CheckResult(NO_DATA, f"{detection_code} has never been validated by emulation.")
    finished = _ts(run.get("finished_at"))
    age_days = (_now() - finished).days if finished else None
    metrics = {"last_run": run.get("run_id"), "age_days": age_days, "method": run.get("method"),
               "latency_s": run.get("detection_latency_s")}
    if run.get("status") != "passed":
        return CheckResult(FAIL, f"{detection_code} did not fire during its last emulation "
                                 f"({run.get('status')}).", [run], metrics)
    if age_days is None or age_days > ctx.validation_max_age_days:
        return CheckResult(FAIL, f"{detection_code} last passed {age_days} days ago; validation has expired.",
                           [run], metrics)
    return CheckResult(PASS, f"{detection_code} fired during emulation {age_days} day(s) ago "
                             f"in {run.get('detection_latency_s')}s.", [], metrics)


# ============================================================================

REGISTRY: dict[str, Callable[..., Awaitable[CheckResult]]] = {
    fn.__name__: fn for fn in (
        inventory_freshness, unknown_hosts, critical_cve_sla, log_source_liveness, flow_capture_zones,
        engine_health, privileged_group_changes, critical_chain_response, case_sla, intel_feed_freshness,
        cloud_posture, vault_integrity, platform_access, platform_audit_sealed, detection_validation,
    )
}
