"""
rexdr - Control Assurance
posture.py - Control health, framework scores and the Audit Time Machine

Author  : Rayyan Umair
Date    : 2026-12-08
Purpose : Turns test results, attestations, exceptions and applicability
          into one health state per control and a readiness score per
          framework. The same pure function computes posture for "now"
          from the working database and for any past date from evidence
          the vault held at that date - so the Time Machine and the live
          dashboard can never disagree about the rules.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Is it working, and what is the proof?"

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

# -- Internal ----------------------------------------------------------------
from assurance.catalog import Catalog, TestDef

# ============================================================================

# Control health states, from best to worst.
PASSING, EXCEPTED, AT_RISK, FAILING, NOT_ASSESSED, NOT_APPLICABLE = (
    "passing", "excepted", "at_risk", "failing", "not_assessed", "not_applicable",
)
STATE_WEIGHT = {PASSING: 1.0, EXCEPTED: 0.75, AT_RISK: 0.5, FAILING: 0.0, NOT_ASSESSED: 0.0}
STATE_ORDER = [FAILING, AT_RISK, NOT_ASSESSED, EXCEPTED, PASSING, NOT_APPLICABLE]


@dataclass
class PostureInputs:
    """Everything posture depends on, as of one instant."""

    at: datetime
    results: dict[str, dict]                 # test_id -> {status, finished_at, summary, evidence_id}
    submissions: dict[str, dict]             # attestation test_id -> {valid_until, status, evidence_id}
    exceptions: list[dict]                   # active exceptions at `at`
    applicability: dict[str, dict] = field(default_factory=dict)
    stale_factor: float = 3.0


def _ts(value: Any) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def test_state(test: TestDef, inputs: PostureInputs) -> dict[str, Any]:
    """The state of one test at inputs.at: pass, fail, no_data, error, stale, not_run, current, due, overdue."""
    if test.kind == "attestation":
        sub = inputs.submissions.get(test.id)
        if not sub:
            return {"state": "due", "detail": "No submission yet."}
        valid_until = _ts(sub.get("valid_until"))
        if valid_until and valid_until > inputs.at:
            return {"state": "current", "detail": f"Valid until {valid_until.date()}.",
                    "evidence_id": sub.get("evidence_id"), "valid_until": valid_until.isoformat()}
        return {"state": "overdue", "detail": f"Lapsed {valid_until.date() if valid_until else ''}.",
                "evidence_id": sub.get("evidence_id")}

    result = inputs.results.get(test.id)
    if not result:
        return {"state": "not_run", "detail": "This test has not run yet."}
    finished = _ts(result.get("finished_at"))
    max_age = timedelta(minutes=test.every_minutes * inputs.stale_factor)
    if test.kind == "validation":
        max_age = max(max_age, timedelta(days=1))
    base = {"evidence_id": result.get("evidence_id"), "summary": result.get("summary"),
            "finished_at": finished.isoformat() if finished else None}
    if finished and inputs.at - finished > max_age and result.get("status") in ("pass", "fail"):
        return {"state": "stale", "detail": "Last result is too old to count as current.", **base}
    return {"state": result.get("status", "error"), "detail": result.get("summary"), **base}


def _excepted(uid: str, test_ids: list[str], exceptions: list[dict], at: datetime) -> dict | None:
    for ex in exceptions:
        expires = _ts(ex.get("expires_at"))
        if ex.get("status") != "active" or (expires and expires <= at):
            continue
        if (ex.get("scope_type") == "control" and ex.get("scope_id") == uid) or \
                (ex.get("scope_type") == "test" and ex.get("scope_id") in test_ids):
            return ex
    return None


def control_state(uid: str, catalog: Catalog, inputs: PostureInputs) -> dict[str, Any]:
    """Health of one control, with the test states that produced it."""
    app = inputs.applicability.get(uid)
    tests = catalog.tests_for(uid)
    states = {t.id: test_state(t, inputs) | {"name": t.name, "kind": t.kind} for t in tests}
    if app and app.get("applicable") is False:
        return {"uid": uid, "state": NOT_APPLICABLE, "tests": states, "reason": app.get("justification")}
    if not tests:
        return {"uid": uid, "state": NOT_ASSESSED, "tests": {}, "reason": "No test or attestation is mapped."}

    values = [s["state"] for s in states.values()]
    good = {"pass", "current"}
    if "fail" in values:
        exception = _excepted(uid, [t for t, s in states.items() if s["state"] == "fail"], inputs.exceptions, inputs.at)
        if exception:
            return {"uid": uid, "state": EXCEPTED, "tests": states, "exception_id": exception.get("exception_id"),
                    "reason": f"Failure accepted until {str(exception.get('expires_at'))[:10]}: {exception.get('title')}"}
        failing = [s["name"] for s in states.values() if s["state"] == "fail"]
        return {"uid": uid, "state": FAILING, "tests": states, "reason": "Failing: " + "; ".join(failing)}
    if all(v in good for v in values):
        return {"uid": uid, "state": PASSING, "tests": states, "reason": "All mapped tests pass."}
    if any(v in good for v in values) or "overdue" in values or "stale" in values:
        gaps = [s["name"] for s in states.values() if s["state"] not in good]
        return {"uid": uid, "state": AT_RISK, "tests": states, "reason": "Incomplete evidence: " + "; ".join(gaps)}
    return {"uid": uid, "state": NOT_ASSESSED, "tests": states, "reason": "No current evidence yet."}


def framework_posture(framework_id: str, catalog: Catalog, inputs: PostureInputs) -> dict[str, Any]:
    controls = catalog.controls_for(framework_id)
    states = {c.uid: control_state(c.uid, catalog, inputs) for c in controls}
    counts = Counter(s["state"] for s in states.values())
    applicable = [s for s in states.values() if s["state"] != NOT_APPLICABLE]
    score = round(100 * sum(STATE_WEIGHT[s["state"]] for s in applicable) / max(len(applicable), 1), 1)
    automated = sum(1 for c in controls if any(t.kind != "attestation" for t in catalog.tests_for(c.uid)))
    manual_only = sum(1 for c in controls if catalog.tests_for(c.uid)
                      and all(t.kind == "attestation" for t in catalog.tests_for(c.uid)))
    return {
        "framework": framework_id,
        "score": score,
        "counts": {k: counts.get(k, 0) for k in STATE_ORDER},
        "controls_total": len(controls),
        "controls_applicable": len(applicable),
        "automated_controls": automated,
        "manual_only_controls": manual_only,
        "unmapped_controls": sum(1 for c in controls if not catalog.tests_for(c.uid)),
        "automated_share_pct": round(100 * automated / max(len(controls), 1), 1),
        "states": states,
        "as_of": inputs.at.isoformat(),
    }


def readiness(frameworks: list[dict]) -> float:
    return round(sum(f["score"] for f in frameworks) / max(len(frameworks), 1), 1)


def inputs_from_vault(at: datetime, evidence: list[dict], stale_factor: float = 3.0) -> PostureInputs:
    """
    Rebuild posture inputs from the vault's as-of view. Each control-test
    record carries the result; each attestation record its validity; each
    exception record its state at the time it was written.
    """
    results, submissions, exceptions = {}, {}, []
    for e in evidence:
        p = e.get("payload") or {}
        if e["kind"] in ("control_test", "validation_run") and p.get("test_id"):
            results[p["test_id"]] = {"status": p.get("status"), "finished_at": p.get("finished_at") or e["observed_at"],
                                     "summary": p.get("summary"), "evidence_id": e["evidence_id"]}
        elif e["kind"] == "attestation" and p.get("test_id") and p.get("status") != "rejected":
            submissions[p["test_id"]] = {"valid_until": p.get("valid_until"), "status": p.get("status"),
                                         "evidence_id": e["evidence_id"]}
        elif e["kind"] == "exception":
            exceptions.append(p)
    return PostureInputs(at=at, results=results, submissions=submissions, exceptions=exceptions,
                         stale_factor=stale_factor)
