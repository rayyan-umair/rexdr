"""
rexdr - Control Assurance
oscal.py - OSCAL Assessment Results, POA&M and catalog export

Author  : Rayyan Umair
Date    : 2026-12-08
Purpose : Writes REXDR posture in NIST's Open Security Controls Assessment
          Language (OSCAL 1.1.2 JSON). Assessment Results carries one
          observation per test result with a link back to its vault
          evidence, and one finding per control. The Plan of Action and
          Milestones carries every open risk. A catalog export lets other
          OSCAL tools load REXDR's control summaries.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Speak the auditor's language, not ours."

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import uuid
from datetime import datetime, timezone
from typing import Any

# -- Internal ----------------------------------------------------------------
from assurance.catalog import Catalog
from assurance.posture import EXCEPTED, NOT_APPLICABLE, PASSING

# ============================================================================

OSCAL_VERSION = "1.1.2"
NAMESPACE = uuid.UUID("6f2b1c1e-8a4e-4d7a-9a59-2f0d5f7a8e11")   # stable UUIDs per REXDR object


def _uuid(*parts: str) -> str:
    return str(uuid.uuid5(NAMESPACE, "|".join(parts)))


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _control_id(uid: str) -> str:
    """OSCAL control ids are lower-case tokens: 'ISO27001:A.8.8' -> 'iso27001-a.8.8'."""
    framework, ref = uid.split(":", 1)
    return f"{framework.lower()}-{ref.lower()}"


def _metadata(title: str, organisation: str, version: str) -> dict[str, Any]:
    return {
        "title": title,
        "last-modified": _now(),
        "version": version,
        "oscal-version": OSCAL_VERSION,
        "parties": [{"uuid": _uuid("party", organisation), "type": "organization", "name": organisation}],
        "props": [{"name": "generator", "ns": "https://github.com/rexdr-security/rexdr", "value": "REXDR v2"}],
    }


def assessment_results(framework_id: str, posture: dict, catalog: Catalog, organisation: str,
                       version: str, vault_base: str = "rexdr://vault/evidence/") -> dict[str, Any]:
    fw = catalog.frameworks[framework_id]
    observations, findings = [], []
    for uid, state in posture["states"].items():
        related = []
        for test_id, t in state.get("tests", {}).items():
            obs_uuid = _uuid("obs", uid, test_id, str(t.get("finished_at") or t.get("valid_until") or ""))
            related.append({"observation-uuid": obs_uuid})
            observation = {
                "uuid": obs_uuid,
                "title": f"{test_id}: {t.get('name')}",
                "description": t.get("detail") or t.get("summary") or "",
                "methods": ["EXAMINE"] if t.get("kind") == "attestation" else ["TEST"],
                "types": ["control-objective"],
                "collected": t.get("finished_at") or t.get("valid_until") or posture["as_of"],
                "props": [{"name": "result", "ns": "https://github.com/rexdr-security/rexdr", "value": t["state"]}],
            }
            if t.get("evidence_id"):
                observation["relevant-evidence"] = [{"href": f"{vault_base}{t['evidence_id']}",
                                                     "description": "Hash-chained record in the REXDR evidence vault"}]
            observations.append(observation)
        if state["state"] == NOT_APPLICABLE:
            continue
        satisfied = state["state"] in (PASSING, EXCEPTED)
        finding = {
            "uuid": _uuid("finding", uid, posture["as_of"]),
            "title": f"{catalog.controls[uid].ref} - {catalog.controls[uid].title}",
            "description": state.get("reason") or "",
            "target": {
                "type": "objective-id",
                "target-id": _control_id(uid),
                "status": {"state": "satisfied" if satisfied else "not-satisfied",
                           "reason": state["state"]},
            },
        }
        if related:
            finding["related-observations"] = related
        findings.append(finding)

    return {"assessment-results": {
        "uuid": _uuid("ar", framework_id, posture["as_of"]),
        "metadata": _metadata(f"REXDR continuous assessment - {fw.name} {fw.version}", organisation, version),
        "import-ap": {"href": f"rexdr://assessment-plans/{framework_id.lower()}-continuous"},
        "results": [{
            "uuid": _uuid("result", framework_id, posture["as_of"]),
            "title": f"{fw.name} posture as of {posture['as_of'][:19]}Z",
            "description": f"Continuous control assessment. Readiness score {posture['score']}%.",
            "start": posture["as_of"],
            "reviewed-controls": {"control-selections": [{
                "include-controls": [{"control-id": _control_id(uid)} for uid in posture["states"]],
            }]},
            "observations": observations,
            "findings": findings,
        }],
    }}


def poam(risks: list[dict], organisation: str, version: str) -> dict[str, Any]:
    items = []
    for r in risks:
        if r.get("status") == "closed":
            continue
        results = r.get("fair_results") or {}
        props = [{"name": "treatment", "ns": "https://github.com/rexdr-security/rexdr", "value": r["treatment"]}]
        if results:
            props += [{"name": f"ale-{k}", "ns": "https://github.com/rexdr-security/rexdr", "value": str(results.get(k))}
                      for k in ("p10", "p50", "p90")]
        items.append({
            "uuid": _uuid("poam", r["risk_id"]),
            "title": r["title"],
            "description": (r.get("description") or "") + (f"\n\nPlan: {r['treatment_plan']}" if r.get("treatment_plan") else ""),
            "props": props,
            "related-risks": [{"risk-uuid": _uuid("risk", r["risk_id"])}],
        })
    risk_objects = [{
        "uuid": _uuid("risk", r["risk_id"]),
        "title": r["title"],
        "description": r.get("description") or r["title"],
        "statement": r.get("treatment_plan") or "Treatment plan pending.",
        "status": "open" if r.get("status") != "closed" else "closed",
        **({"deadline": f"{r['due_date']}T00:00:00Z"} if r.get("due_date") else {}),
    } for r in risks if r.get("status") != "closed"]
    return {"plan-of-action-and-milestones": {
        "uuid": _uuid("poam-doc", organisation, _now()[:10]),
        "metadata": _metadata("REXDR Plan of Action and Milestones", organisation, version),
        "risks": risk_objects,
        "poam-items": items,
    }}


def catalog_export(framework_id: str, catalog: Catalog, version: str) -> dict[str, Any]:
    fw = catalog.frameworks[framework_id]
    groups: dict[str, dict] = {}
    for c in fw.controls:
        group = groups.setdefault(c.group or "ungrouped", {
            "id": (c.group or "ungrouped").lower().replace(".", "-"), "title": c.group_title or "Controls", "controls": [],
        })
        group["controls"].append({"id": _control_id(c.uid), "title": c.title,
                                  "props": [{"name": "label", "value": c.ref}]})
    return {"catalog": {
        "uuid": _uuid("catalog", framework_id, fw.version),
        "metadata": _metadata(f"{fw.name} {fw.version} (REXDR summaries)", "REXDR", version)
                    | {"remarks": f"Identifiers from {fw.publisher}. Summaries are original REXDR wording. {fw.licence}."},
        "groups": list(groups.values()),
    }}
