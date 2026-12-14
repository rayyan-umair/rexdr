"""
rexdr - Cloud and Identity Sources
detections.py - Cloud, identity, Kubernetes and NSM detections

Author  : Rayyan Umair
Date    : 2026-12-08
Purpose : Pure functions that inspect normalised source records and return
          detection candidates. Kept free of I/O so each rule is unit-tested
          against recorded samples.

          CLD-001  MFA fatigue against an Entra ID account        T1621
          CLD-002  AWS root account used                          T1078.004
          CLD-003  CloudTrail logging stopped or deleted          T1562.008
          K8S-001  Interactive exec into a running pod            T1609
          K8S-002  Privileged pod created                         T1610
          NSM-001  High-severity Suricata alert                   T1190
          NSM-002  Long-lived outbound connection (Zeek)          T1071
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"The perimeter moved. The evidence has to follow it."

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import ipaddress
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Any

# ============================================================================

Candidate = dict[str, Any]
MFA_DENIED_CODES = {500121, 50074, 50076}   # strong-auth failed / required and not satisfied


def _parse(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def mfa_fatigue(signins: list[dict], threshold: int, window_minutes: int) -> list[Candidate]:
    """CLD-001: many MFA denials for one user inside a short window."""
    by_user: dict[str, list[datetime]] = defaultdict(list)
    for s in signins:
        code = (s.get("status") or {}).get("errorCode")
        if code in MFA_DENIED_CODES:
            by_user[s.get("userPrincipalName", "unknown")].append(_parse(s["createdDateTime"]))
    out = []
    for user, times in by_user.items():
        times.sort()
        for i in range(len(times)):
            window = [t for t in times[i:] if t - times[i] <= timedelta(minutes=window_minutes)]
            if len(window) >= threshold:
                out.append({"code": "CLD-001", "severity": "high", "entity_id": user, "entity_type": "user_account",
                            "technique": "T1621", "tactic": "Credential Access",
                            "title": "MFA fatigue against Entra ID account",
                            "description": f"{len(window)} MFA denials for {user} within {window_minutes} minutes.",
                            "evidence": [{"first": window[0].isoformat(), "last": window[-1].isoformat()}],
                            "when": window[-1]})
                break
    return out


def cloudtrail(events: list[dict]) -> list[Candidate]:
    """CLD-002 root use and CLD-003 logging tampering from CloudTrail records."""
    out = []
    for e in events:
        identity = e.get("userIdentity") or {}
        name = e.get("eventName", "")
        when = _parse(e["eventTime"])
        if identity.get("type") == "Root" and not e.get("eventType") == "AwsServiceEvent":
            out.append({"code": "CLD-002", "severity": "critical", "entity_id": f"aws-root:{e.get('recipientAccountId', '?')}",
                        "entity_type": "user_account", "technique": "T1078.004", "tactic": "Privilege Escalation",
                        "title": "AWS root account used", "when": when,
                        "description": f"Root performed {name} from {e.get('sourceIPAddress')}.",
                        "evidence": [{k: e.get(k) for k in ("eventName", "eventSource", "sourceIPAddress", "awsRegion")}]})
        if name in ("StopLogging", "DeleteTrail") or (name == "UpdateTrail" and
                                                       (e.get("requestParameters") or {}).get("isMultiRegionTrail") is False):
            out.append({"code": "CLD-003", "severity": "critical", "entity_id": identity.get("arn", "unknown"),
                        "entity_type": "user_account", "technique": "T1562.008", "tactic": "Defense Evasion",
                        "title": "CloudTrail logging stopped or reduced", "when": when,
                        "description": f"{identity.get('arn')} called {name} on "
                                       f"{(e.get('requestParameters') or {}).get('name')}.",
                        "evidence": [{k: e.get(k) for k in ("eventName", "sourceIPAddress", "awsRegion", "requestParameters")}]})
    return out


def kubernetes(audit_events: list[dict]) -> list[Candidate]:
    """K8S-001 exec into pods and K8S-002 privileged pod creation from API server audit events."""
    out = []
    for e in audit_events:
        ref = e.get("objectRef") or {}
        user = (e.get("user") or {}).get("username", "unknown")
        when = _parse(e.get("requestReceivedTimestamp") or e.get("stageTimestamp"))
        if e.get("stage") not in (None, "ResponseComplete"):
            continue
        if ref.get("resource") == "pods" and ref.get("subresource") == "exec" and e.get("verb") in ("create", "get"):
            out.append({"code": "K8S-001", "severity": "medium", "entity_id": user, "entity_type": "user_account",
                        "technique": "T1609", "tactic": "Execution", "when": when,
                        "title": "Interactive exec into a running pod",
                        "description": f"{user} exec'd into {ref.get('namespace')}/{ref.get('name')}.",
                        "evidence": [{"namespace": ref.get("namespace"), "pod": ref.get("name")}]})
        if ref.get("resource") == "pods" and e.get("verb") == "create" and not ref.get("subresource"):
            spec = ((e.get("requestObject") or {}).get("spec") or {})
            containers = spec.get("containers", []) + spec.get("initContainers", [])
            privileged = [c.get("name") for c in containers if (c.get("securityContext") or {}).get("privileged")]
            if privileged or spec.get("hostPID") or spec.get("hostNetwork"):
                out.append({"code": "K8S-002", "severity": "high", "entity_id": user, "entity_type": "user_account",
                            "technique": "T1610", "tactic": "Defense Evasion", "when": when,
                            "title": "Privileged pod created",
                            "description": f"{user} created {ref.get('namespace')}/{ref.get('name')} with "
                                           f"{'privileged containers ' + ', '.join(privileged) if privileged else 'host namespaces'}.",
                            "evidence": [{"namespace": ref.get("namespace"), "pod": ref.get("name"),
                                          "privileged": privileged}]})
    return out


def suricata(alerts: list[dict]) -> list[Candidate]:
    """NSM-001: Suricata alerts at severity 1 (highest)."""
    out = []
    for a in alerts:
        alert = a.get("alert") or {}
        if a.get("event_type") == "alert" and alert.get("severity") == 1:
            out.append({"code": "NSM-001", "severity": "high", "entity_id": a.get("src_ip", "unknown"),
                        "entity_type": "ip_address", "technique": "T1190", "tactic": "Initial Access",
                        "when": _parse(a["timestamp"]), "title": f"Suricata: {alert.get('signature', 'alert')}",
                        "description": f"{a.get('src_ip')} -> {a.get('dest_ip')}:{a.get('dest_port')} "
                                       f"({alert.get('category')}).",
                        "evidence": [{k: a.get(k) for k in ("src_ip", "dest_ip", "dest_port", "proto")}
                                     | {"signature_id": alert.get("signature_id")}]})
    return out


def zeek_long_connections(conns: list[dict], min_hours: float) -> list[Candidate]:
    """NSM-002: outbound connections from internal hosts lasting longer than min_hours."""
    out = []
    for c in conns:
        try:
            src_private = ipaddress.ip_address(c.get("id.orig_h", "")).is_private
            dst_private = ipaddress.ip_address(c.get("id.resp_h", "")).is_private
        except ValueError:
            continue
        duration = float(c.get("duration") or 0)
        if src_private and not dst_private and duration >= min_hours * 3600:
            out.append({"code": "NSM-002", "severity": "medium", "entity_id": c["id.orig_h"], "entity_type": "ip_address",
                        "technique": "T1071", "tactic": "Command and Control",
                        "when": datetime.fromtimestamp(float(c.get("ts", 0)) + duration).astimezone(),
                        "title": "Long-lived outbound connection",
                        "description": f"{c['id.orig_h']} held a {duration / 3600:.1f}h connection to "
                                       f"{c['id.resp_h']}:{c.get('id.resp_p')}.",
                        "evidence": [{k: c.get(k) for k in ("uid", "id.resp_h", "id.resp_p", "proto", "orig_bytes", "resp_bytes")}]})
    return out
