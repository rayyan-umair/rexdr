"""
rexdr - Control Assurance
api.py - Control assurance REST API

Author  : Rayyan Umair
Date    : 2026-12-08
Purpose : Everything the GRC side of REXDR exposes: frameworks and
          controls with live health, posture and trends, the Audit Time
          Machine, tests and on-demand runs, attestations with file
          evidence, exceptions, policies, asset context, the quantified
          risk register, applicability for the Statement of Applicability,
          audits and auditor scoping, ATT&CK coverage, OSCAL exports and
          the evidence pack and executive report downloads. Every change
          that matters to an auditor is written to the evidence vault.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Is it working, and what is the proof?"

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import hashlib
import logging
import uuid
from datetime import date, datetime, time, timedelta, timezone

# -- Third Party -------------------------------------------------------------
import httpx
from fastapi import Depends, FastAPI, File, Form, HTTPException, Query, UploadFile
from fastapi.responses import Response
from pydantic import BaseModel, Field

# -- Internal ----------------------------------------------------------------
from assurance import oscal, posture, reports, risk
from assurance.catalog import Catalog
from assurance.config import settings
from assurance.database import AssuranceDatabase
from assurance.runner import AssuranceRunner
from rexdr_core.engine_api import EngineAPI
from rexdr_core.identity import EngineID
from rexdr_core.security import (
    Principal, Role, get_principal, internal_headers, require_roles, utcnow,
)
from rexdr_core.service_app import create_service_app
from rexdr_core.vault_client import EvidenceKind, VaultClient

# ============================================================================

logger = logging.getLogger(__name__)
MAX_UPLOAD_BYTES = 25 * 1024 * 1024


# -- Request models ----------------------------------------------------------

class ExceptionIn(BaseModel):
    scope_type: str = Field(..., pattern="^(control|test|asset|finding|detection|zone)$")
    scope_id: str = Field(..., min_length=1, max_length=256)
    title: str = Field(..., min_length=3, max_length=200)
    reason: str = Field(..., min_length=10, max_length=4000)
    compensating_control: str | None = Field(default=None, max_length=4000)
    risk_owner: str = Field(..., min_length=2, max_length=128)
    expires_at: date


class PolicyIn(BaseModel):
    title: str = Field(..., min_length=3, max_length=200)
    version: str = Field(..., max_length=32)
    owner: str = Field(..., max_length=128)
    approved_by: str | None = None
    approved_at: date | None = None
    review_due: date
    location: str | None = Field(default=None, max_length=500)
    controls: list[str] = Field(default_factory=list)


class AssetContextIn(BaseModel):
    owner: str | None = None
    criticality: int | None = Field(default=None, ge=1, le=5)
    classification: str | None = Field(default=None, pattern="^(public|internal|confidential|restricted)$")
    business_service: str | None = None
    value_usd: float | None = Field(default=None, ge=0)


class RiskIn(BaseModel):
    title: str = Field(..., min_length=3, max_length=200)
    description: str | None = None
    controls: list[str] = Field(default_factory=list)
    asset_ids: list[str] = Field(default_factory=list)
    owner: str | None = None
    treatment: str = Field(default="mitigate", pattern="^(mitigate|accept|transfer|avoid)$")
    treatment_plan: str | None = None
    due_date: date | None = None
    tef: list[float] = Field(default_factory=lambda: [1, 2, 6])
    vuln: list[float] = Field(default_factory=lambda: [0.1, 0.25, 0.5])
    lm: list[float] = Field(default_factory=lambda: [25_000, 150_000, 1_000_000])


class RiskUpdate(BaseModel):
    title: str | None = None
    description: str | None = None
    owner: str | None = None
    status: str | None = Field(default=None, pattern="^(open|mitigating|accepted|transferred|closed)$")
    treatment: str | None = Field(default=None, pattern="^(mitigate|accept|transfer|avoid)$")
    treatment_plan: str | None = None
    due_date: date | None = None
    tef: list[float] | None = None
    vuln: list[float] | None = None
    lm: list[float] | None = None


class ApplicabilityIn(BaseModel):
    applicable: bool
    justification: str = Field(..., min_length=5, max_length=2000)
    implementation: str | None = Field(default=None, max_length=2000)


class AuditIn(BaseModel):
    name: str = Field(..., min_length=3, max_length=200)
    framework_id: str
    period_start: date
    period_end: date
    auditor_firm: str | None = None


class ReportRequest(BaseModel):
    framework_id: str = "ISO27001"
    audit_id: str | None = None


# ============================================================================


def create_app(db: AssuranceDatabase, catalog: Catalog, runner: AssuranceRunner, vault: VaultClient) -> FastAPI:
    app = create_service_app(
        EngineID.ASSURANCE, settings.rexdr_version,
        health_probe=lambda: {"db_healthy": db.is_healthy(), "controls": len(catalog.controls),
                              "tests": len(catalog.tests), "evidence_spooled": vault.pending()},
        description="Continuous control assurance: controls, tests, evidence, risk and audit.",
    )
    reader = Depends(get_principal)
    grc = Depends(require_roles(Role.GRC))

    # -------------------------------------------------------------------------
    # Helpers
    # -------------------------------------------------------------------------

    def audit_scope(principal: Principal) -> dict | None:
        """Auditors see one audit: its framework, and posture no later than its period end."""
        if principal.role != Role.AUDITOR:
            return None
        audit = next((a for a in db.audits(principal.tenant_id) if a["audit_id"] == principal.audit_scope), None)
        if not audit:
            raise HTTPException(status_code=403, detail="This auditor account is not linked to an open audit.")
        return audit

    def check_framework(framework_id: str, principal: Principal) -> None:
        if framework_id not in catalog.frameworks:
            raise HTTPException(status_code=404, detail=f"Unknown framework {framework_id}.")
        scope = audit_scope(principal)
        if scope and scope["framework_id"] != framework_id:
            raise HTTPException(status_code=403, detail="Outside the scope of your audit.")

    def visible_frameworks(principal: Principal) -> list[str]:
        scope = audit_scope(principal)
        if scope:
            return [scope["framework_id"]]
        return [f for f in settings.enabled_frameworks if f in catalog.frameworks]

    async def vault_get(principal: Principal, path: str, params: dict | None = None) -> dict | None:
        api = EngineAPI(urls={"vault": settings.vault_url}, headers=internal_headers("assurance", principal.tenant_id))
        return await api.get("vault", path, params)

    async def posture_as_of(principal: Principal, at: datetime, include_late: bool = False) -> posture.PostureInputs:
        data = await vault_get(principal, "/as-of", {"at": at.isoformat(), "include_late": include_late})
        if data is None:
            raise HTTPException(status_code=503, detail="The evidence vault is unreachable.")
        inputs = posture.inputs_from_vault(at, data["evidence"], settings.stale_result_factor)
        inputs.applicability = db.applicability(principal.tenant_id)
        return inputs

    def control_dict(uid: str) -> dict:
        c = catalog.controls[uid]
        return {"uid": uid, "framework": c.framework, "ref": c.ref, "title": c.title,
                "group": c.group, "group_title": c.group_title}

    # -------------------------------------------------------------------------
    # Frameworks and controls
    # -------------------------------------------------------------------------

    @app.get("/organisation", tags=["Posture"])
    async def organisation(principal: Principal = reader) -> dict:
        return {"tenant_id": principal.tenant_id, "name": runner.organisation_name(principal.tenant_id)}

    @app.get("/frameworks", tags=["Controls"])
    async def frameworks(principal: Principal = reader) -> dict:
        visible = set(visible_frameworks(principal))
        return {"frameworks": [{
            "id": f.id, "name": f.name, "version": f.version, "publisher": f.publisher, "licence": f.licence,
            "controls": len(f.controls), "enabled": f.id in visible, "soa": f.soa,
        } for f in catalog.frameworks.values() if principal.role != Role.AUDITOR or f.id in visible]}

    @app.get("/controls", tags=["Controls"])
    async def controls(framework: str = "ISO27001", state: str | None = None, q: str | None = None,
                       principal: Principal = reader) -> dict:
        check_framework(framework, principal)
        fp = posture.framework_posture(framework, catalog, runner.current_inputs(principal.tenant_id))
        items = []
        for c in catalog.controls_for(framework):
            s = fp["states"][c.uid]
            if state and s["state"] != state:
                continue
            if q and q.lower() not in f"{c.ref} {c.title} {c.group_title}".lower():
                continue
            items.append(control_dict(c.uid) | {"state": s["state"], "reason": s.get("reason"),
                                                "tests": len(s.get("tests", {})),
                                                "detections": len(catalog.detections_for(c.uid))})
        return {"framework": framework, "count": len(items), "controls": items, "score": fp["score"],
                "counts": fp["counts"]}

    @app.get("/controls/{uid}", tags=["Controls"])
    async def control_detail(uid: str, principal: Principal = reader) -> dict:
        if uid not in catalog.controls:
            raise HTTPException(status_code=404, detail="Unknown control.")
        check_framework(catalog.controls[uid].framework, principal)
        inputs = runner.current_inputs(principal.tenant_id)
        state = posture.control_state(uid, catalog, inputs)
        evidence = await vault_get(principal, "/evidence", {"control_id": uid, "limit": 50})
        crosswalk = sorted({other for t in catalog.tests_for(uid) for other in t.controls if other != uid
                            and other.split(":")[0] in catalog.frameworks})
        return control_dict(uid) | {
            "state": state["state"], "reason": state.get("reason"), "tests": [
                {"id": t.id, "name": t.name, "kind": t.kind, "every_minutes": t.every_minutes,
                 "every_days": t.every_days, "proof": t.proof, "owner_role": t.owner_role,
                 **state["tests"].get(t.id, {})} for t in catalog.tests_for(uid)],
            "detections": [d.__dict__ for d in catalog.detections_for(uid)],
            "exceptions": [e for e in db.exceptions(principal.tenant_id)
                           if (e["scope_type"] == "control" and e["scope_id"] == uid)
                           or (e["scope_type"] == "test" and e["scope_id"] in catalog.tests_by_control.get(uid, []))],
            "policies": [p for p in db.policies(principal.tenant_id) if uid in (p.get("controls") or [])],
            "applicability": db.applicability(principal.tenant_id).get(uid),
            "evidence": (evidence or {}).get("evidence", []),
            "crosswalk": [control_dict(x) for x in crosswalk],
        }

    # -------------------------------------------------------------------------
    # Posture, trends and the Time Machine
    # -------------------------------------------------------------------------

    @app.get("/posture", tags=["Posture"])
    async def current_posture(principal: Principal = reader) -> dict:
        scope = audit_scope(principal)
        at = datetime.combine(scope["period_end"], time.max, tzinfo=timezone.utc) if scope else None
        if at and at < utcnow():
            inputs = await posture_as_of(principal, at)
        else:
            inputs = runner.current_inputs(principal.tenant_id)
        fws = [posture.framework_posture(f, catalog, inputs) for f in visible_frameworks(principal)]
        failing = [(f["framework"], uid, s) for f in fws for uid, s in f["states"].items() if s["state"] == "failing"]
        risks = [r for r in db.risks(principal.tenant_id) if r["status"] != "closed"]
        risks.sort(key=lambda r: -((r.get("fair_results") or {}).get("p50") or 0))
        return {
            "as_of": inputs.at.isoformat(),
            "readiness": posture.readiness(fws),
            "frameworks": [{k: v for k, v in f.items() if k != "states"} for f in fws],
            "failing_controls": [control_dict(uid) | {"reason": s.get("reason")} for _, uid, s in failing][:25],
            "top_risks": risks[:8],
            "exposure": risk.portfolio(risks),
            "currency": settings.currency,
        }

    @app.get("/posture/trend", tags=["Posture"])
    async def trend(framework: str = "ISO27001", days: int = Query(90, ge=7, le=730),
                    principal: Principal = reader) -> dict:
        check_framework(framework, principal)
        return {"framework": framework, "points": db.snapshots(principal.tenant_id, framework, days)}

    @app.get("/posture/as-of", tags=["Time Machine"])
    async def time_machine(at: datetime, framework: str = "ISO27001", include_late: bool = False,
                           principal: Principal = reader) -> dict:
        check_framework(framework, principal)
        if at.tzinfo is None:
            at = at.replace(tzinfo=timezone.utc)
        scope = audit_scope(principal)
        if scope and at.date() > scope["period_end"]:
            raise HTTPException(status_code=403, detail="Outside the period of your audit.")
        inputs = await posture_as_of(principal, at, include_late)
        fp = posture.framework_posture(framework, catalog, inputs)
        current = posture.framework_posture(framework, catalog, runner.current_inputs(principal.tenant_id))
        changed = [control_dict(uid) | {"then": s["state"], "now": current["states"][uid]["state"]}
                   for uid, s in fp["states"].items() if s["state"] != current["states"][uid]["state"]]
        return {"as_of": at.isoformat(), "framework": framework, "score": fp["score"], "counts": fp["counts"],
                "score_now": current["score"], "changed_since": changed,
                "controls": [control_dict(uid) | {"state": s["state"], "reason": s.get("reason")}
                             for uid, s in fp["states"].items()]}

    # -------------------------------------------------------------------------
    # Tests
    # -------------------------------------------------------------------------

    @app.get("/tests", tags=["Tests"])
    async def tests(kind: str | None = None, principal: Principal = reader) -> dict:
        inputs = runner.current_inputs(principal.tenant_id)
        items = [{"id": t.id, "name": t.name, "kind": t.kind, "controls": t.controls, "check": t.check,
                  "every_minutes": t.every_minutes, "every_days": t.every_days, "owner_role": t.owner_role,
                  "self_assessment": t.self_assessment, **posture.test_state(t, inputs)}
                 for t in catalog.tests.values() if not kind or t.kind == kind]
        return {"count": len(items), "tests": items}

    @app.get("/tests/{test_id}", tags=["Tests"])
    async def test_detail(test_id: str, principal: Principal = reader) -> dict:
        t = catalog.tests.get(test_id)
        if not t:
            raise HTTPException(status_code=404, detail="Unknown test.")
        return {"id": t.id, "name": t.name, "kind": t.kind, "controls": [control_dict(c) for c in t.controls
                                                                           if c in catalog.controls],
                "params": t.params, "history": db.result_history(principal.tenant_id, test_id)}

    @app.post("/tests/{test_id}/run", tags=["Tests"])
    async def run_now(test_id: str, principal: Principal = grc) -> dict:
        t = catalog.tests.get(test_id)
        if not t or t.kind == "attestation":
            raise HTTPException(status_code=404, detail="No runnable test with that id.")
        urls = runner.tenant_engines().get(principal.tenant_id, {})
        return await runner.run_test(principal.tenant_id, t, urls, actor=principal.username)

    # -------------------------------------------------------------------------
    # Attestations
    # -------------------------------------------------------------------------

    @app.get("/attestations", tags=["Attestations"])
    async def attestations(principal: Principal = reader) -> dict:
        inputs = runner.current_inputs(principal.tenant_id)
        history = db.submissions(principal.tenant_id)
        items = []
        for t in catalog.tests.values():
            if t.kind != "attestation":
                continue
            items.append({"id": t.id, "name": t.name, "owner_role": t.owner_role, "every_days": t.every_days,
                          "proof": t.proof, "controls": t.controls, **posture.test_state(t, inputs),
                          "submissions": [s for s in history if s["test_id"] == t.id][:5]})
        order = {"overdue": 0, "due": 1, "current": 2}
        items.sort(key=lambda i: order.get(i["state"], 3))
        return {"attestations": items}

    @app.post("/attestations/{test_id}/submit", tags=["Attestations"])
    async def submit_attestation(test_id: str, notes: str = Form(..., min_length=5, max_length=4000),
                                 files: list[UploadFile] = File(default=[]),
                                 principal: Principal = Depends(get_principal)) -> dict:
        t = catalog.tests.get(test_id)
        if not t or t.kind != "attestation":
            raise HTTPException(status_code=404, detail="Unknown attestation.")
        if principal.role in (Role.AUDITOR, Role.VIEWER):
            raise HTTPException(status_code=403, detail="Your role cannot submit evidence.")
        stored = []
        store = settings.data_dir / "attestations" / principal.tenant_id
        store.mkdir(parents=True, exist_ok=True)
        for f in files:
            data = await f.read(MAX_UPLOAD_BYTES + 1)
            if len(data) > MAX_UPLOAD_BYTES:
                raise HTTPException(status_code=413, detail=f"{f.filename} exceeds 25 MB.")
            digest = hashlib.sha256(data).hexdigest()
            (store / digest).write_bytes(data)
            stored.append({"name": f.filename, "sha256": digest, "bytes": len(data), "content_type": f.content_type})
        valid_until = utcnow() + timedelta(days=t.every_days or 365)
        submission_id = str(uuid.uuid4())
        evidence_id = await vault.record(EvidenceKind.ATTESTATION, subject=test_id, tenant_id=principal.tenant_id,
                                         control_ids=t.controls, actor=principal.username, payload={
                                             "test_id": test_id, "submission_id": submission_id, "notes": notes,
                                             "files": stored, "valid_until": valid_until.isoformat(),
                                             "status": "submitted", "submitted_by": principal.username})
        db.add_submission({"submission_id": submission_id, "tenant_id": principal.tenant_id, "test_id": test_id,
                           "submitted_by": principal.username, "submitted_at": utcnow(), "notes": notes,
                           "files": stored, "valid_until": valid_until, "status": "submitted",
                           "evidence_id": evidence_id})
        return {"submission_id": submission_id, "evidence_id": evidence_id, "valid_until": valid_until.isoformat()}

    @app.get("/attestations/files/{sha256}", tags=["Attestations"])
    async def attestation_file(sha256: str, principal: Principal = reader) -> Response:
        if len(sha256) != 64 or not all(c in "0123456789abcdef" for c in sha256):
            raise HTTPException(status_code=400, detail="Invalid file reference.")
        path = settings.data_dir / "attestations" / principal.tenant_id / sha256
        if not path.exists():
            raise HTTPException(status_code=404, detail="File not found.")
        return Response(path.read_bytes(), media_type="application/octet-stream",
                        headers={"Content-Disposition": f'attachment; filename="{sha256[:12]}"'})

    @app.post("/attestations/submissions/{submission_id}/review", tags=["Attestations"])
    async def review_submission(submission_id: str, approve: bool = True, principal: Principal = grc) -> dict:
        sub = next((s for s in db.submissions(principal.tenant_id) if s["submission_id"] == submission_id), None)
        if not sub:
            raise HTTPException(status_code=404, detail="Submission not found.")
        if sub["submitted_by"] == principal.username:
            raise HTTPException(status_code=409, detail="Evidence must be reviewed by someone other than its submitter.")
        status = "approved" if approve else "rejected"
        db.review_submission(principal.tenant_id, submission_id, status, principal.username)
        await vault.record(EvidenceKind.ATTESTATION, subject=sub["test_id"], tenant_id=principal.tenant_id,
                           control_ids=catalog.tests[sub["test_id"]].controls, actor=principal.username,
                           payload={"test_id": sub["test_id"], "submission_id": submission_id, "status": status,
                                    "valid_until": sub["valid_until"].isoformat(), "reviewed_by": principal.username})
        return {"submission_id": submission_id, "status": status}

    # -------------------------------------------------------------------------
    # Exceptions and policies
    # -------------------------------------------------------------------------

    @app.get("/exceptions", tags=["Exceptions"])
    async def list_exceptions(principal: Principal = reader) -> dict:
        return {"exceptions": db.exceptions(principal.tenant_id)}

    @app.post("/exceptions", tags=["Exceptions"])
    async def create_exception(body: ExceptionIn, principal: Principal = grc) -> dict:
        expires = datetime.combine(body.expires_at, time(23, 59, 59), tzinfo=timezone.utc)
        if expires <= utcnow() or expires > utcnow() + timedelta(days=366):
            raise HTTPException(status_code=422, detail="Exceptions must expire within the next 12 months.")
        row = {"exception_id": str(uuid.uuid4()), "tenant_id": principal.tenant_id, **body.model_dump(),
               "expires_at": expires, "requested_by": principal.username, "approved_by": principal.username,
               "created_at": utcnow(), "status": "active"}
        controls = [body.scope_id] if body.scope_type == "control" else \
            (catalog.tests[body.scope_id].controls if body.scope_type == "test" and body.scope_id in catalog.tests else [])
        row["evidence_id"] = await vault.record(EvidenceKind.EXCEPTION, subject=row["exception_id"],
                                                tenant_id=principal.tenant_id, control_ids=controls,
                                                actor=principal.username, payload=row)
        db.add_exception(row)
        return row

    @app.post("/exceptions/{exception_id}/revoke", tags=["Exceptions"])
    async def revoke_exception(exception_id: str, principal: Principal = grc) -> dict:
        ex = next((e for e in db.exceptions(principal.tenant_id) if e["exception_id"] == exception_id), None)
        if not ex:
            raise HTTPException(status_code=404, detail="Exception not found.")
        db.update_exception(principal.tenant_id, exception_id, status="revoked")
        await vault.record(EvidenceKind.EXCEPTION, subject=exception_id, tenant_id=principal.tenant_id,
                           actor=principal.username, payload={**ex, "status": "revoked",
                                                              "revoked_by": principal.username})
        return {"exception_id": exception_id, "status": "revoked"}

    @app.get("/policies", tags=["Policies"])
    async def list_policies(principal: Principal = reader) -> dict:
        return {"policies": db.policies(principal.tenant_id)}

    @app.post("/policies", tags=["Policies"])
    async def create_policy(body: PolicyIn, principal: Principal = grc) -> dict:
        unknown = [c for c in body.controls if c not in catalog.controls]
        if unknown:
            raise HTTPException(status_code=422, detail=f"Unknown controls: {', '.join(unknown)}")
        row = {"policy_id": str(uuid.uuid4()), "tenant_id": principal.tenant_id, **body.model_dump(),
               "approved_at": datetime.combine(body.approved_at, time.min, tzinfo=timezone.utc) if body.approved_at else None,
               "created_at": utcnow()}
        row["evidence_id"] = await vault.record(EvidenceKind.POLICY, subject=row["policy_id"],
                                                tenant_id=principal.tenant_id, control_ids=body.controls,
                                                actor=principal.username, payload=row)
        db.add_policy(row)
        return row

    # -------------------------------------------------------------------------
    # Assets
    # -------------------------------------------------------------------------

    @app.get("/assets", tags=["Assets"])
    async def assets(principal: Principal = reader) -> dict:
        urls = runner.tenant_engines().get(principal.tenant_id, {})
        engines = EngineAPI(urls=urls, headers=internal_headers("assurance", principal.tenant_id))
        inventory = (await engines.get("asset_discovery", "/assets", {"limit": 5000}) or {}).get("assets", [])
        vulns = (await engines.get("vulnerability", "/vulnerabilities", {"limit": 5000}) or {}).get("vulnerabilities", [])
        context = db.assets(principal.tenant_id)
        open_vulns: dict[str, int] = {}
        for v in vulns:
            if v.get("is_active", True):
                open_vulns[v.get("ip_address")] = open_vulns.get(v.get("ip_address"), 0) + 1
        merged = []
        for a in inventory:
            aid = a.get("ip_address")
            merged.append({**a, "context": context.get(aid), "open_vulnerabilities": open_vulns.get(aid, 0)})
        known = {a.get("ip_address") for a in inventory}
        merged += [{"ip_address": aid, "context": ctx, "inventory_missing": True}
                   for aid, ctx in context.items() if aid not in known]
        return {"count": len(merged), "assets": merged}

    @app.put("/assets/{asset_id}", tags=["Assets"])
    async def set_asset_context(asset_id: str, body: AssetContextIn, principal: Principal = grc) -> dict:
        db.upsert_asset(principal.tenant_id, asset_id, body.model_dump(), principal.username)
        return {"asset_id": asset_id, "context": body.model_dump()}

    # -------------------------------------------------------------------------
    # Risk register
    # -------------------------------------------------------------------------

    @app.get("/risks", tags=["Risk"])
    async def risks(principal: Principal = reader) -> dict:
        items = db.risks(principal.tenant_id)
        return {"risks": items, "currency": settings.currency}

    @app.get("/risks/{risk_id}", tags=["Risk"])
    async def risk_detail(risk_id: str, principal: Principal = reader) -> dict:
        r = db.risk(principal.tenant_id, risk_id)
        if not r:
            raise HTTPException(status_code=404, detail="Risk not found.")
        return r | {"controls_detail": [control_dict(c) for c in r.get("controls", []) if c in catalog.controls]}

    @app.post("/risks", tags=["Risk"])
    async def create_risk(body: RiskIn, principal: Principal = grc) -> dict:
        risk_id = str(uuid.uuid4())
        inputs = {"tef": body.tef, "vuln": body.vuln, "lm": body.lm}
        try:
            results = risk.simulate(risk_id, inputs, settings.risk_simulations)
        except ValueError as e:
            raise HTTPException(status_code=422, detail=str(e))
        likelihood, impact = risk.qualitative(results["p50"], results["prob_any_loss"])
        now = utcnow()
        row = {"risk_id": risk_id, "tenant_id": principal.tenant_id, "title": body.title,
               "description": body.description, "source": "manual", "source_ref": None, "controls": body.controls,
               "asset_ids": body.asset_ids, "owner": body.owner, "status": "open", "treatment": body.treatment,
               "treatment_plan": body.treatment_plan, "due_date": body.due_date, "likelihood": likelihood,
               "impact": impact, "fair_inputs": inputs | {"customised": True}, "fair_results": results,
               "created_at": now, "updated_at": now}
        db.add_risk(row)
        await vault.record(EvidenceKind.RISK_CHANGE, subject=risk_id, tenant_id=principal.tenant_id,
                           control_ids=body.controls, actor=principal.username,
                           payload={"event": "created", **{k: v for k, v in row.items() if k != "fair_results"},
                                    "ale": {k: results[k] for k in ("p10", "p50", "p90", "mean")}})
        return row

    @app.patch("/risks/{risk_id}", tags=["Risk"])
    async def update_risk(risk_id: str, body: RiskUpdate, principal: Principal = grc) -> dict:
        r = db.risk(principal.tenant_id, risk_id)
        if not r:
            raise HTTPException(status_code=404, detail="Risk not found.")
        changes = {k: v for k, v in body.model_dump(exclude={"tef", "vuln", "lm"}).items() if v is not None}
        if body.treatment == "accept" and not (body.owner or r.get("owner")):
            raise HTTPException(status_code=422, detail="An accepted risk needs a named owner.")
        if any(v is not None for v in (body.tef, body.vuln, body.lm)):
            inputs = {**(r.get("fair_inputs") or {}), **{k: v for k, v in
                      {"tef": body.tef, "vuln": body.vuln, "lm": body.lm}.items() if v is not None}, "customised": True}
            try:
                results = risk.simulate(risk_id, {k: inputs[k] for k in ("tef", "vuln", "lm")}, settings.risk_simulations)
            except ValueError as e:
                raise HTTPException(status_code=422, detail=str(e))
            likelihood, impact = risk.qualitative(results["p50"], results["prob_any_loss"])
            changes |= {"fair_inputs": inputs, "fair_results": results, "likelihood": likelihood, "impact": impact}
        db.update_risk(principal.tenant_id, risk_id, **changes)
        await vault.record(EvidenceKind.RISK_CHANGE, subject=risk_id, tenant_id=principal.tenant_id,
                           control_ids=r.get("controls") or [], actor=principal.username,
                           payload={"event": "updated", "risk_id": risk_id,
                                    "changes": {k: v for k, v in changes.items() if k != "fair_results"}})
        return db.risk(principal.tenant_id, risk_id)

    # -------------------------------------------------------------------------
    # Applicability and audits
    # -------------------------------------------------------------------------

    @app.put("/applicability/{uid}", tags=["Statement of Applicability"])
    async def set_applicability(uid: str, body: ApplicabilityIn, principal: Principal = grc) -> dict:
        if uid not in catalog.controls:
            raise HTTPException(status_code=404, detail="Unknown control.")
        db.set_applicability(principal.tenant_id, uid, body.applicable, body.justification, body.implementation,
                             principal.username)
        await vault.record(EvidenceKind.POLICY, subject=f"applicability:{uid}", tenant_id=principal.tenant_id,
                           control_ids=[uid], actor=principal.username, payload=body.model_dump() | {"control": uid})
        return {"uid": uid, **body.model_dump()}

    @app.get("/soa", tags=["Statement of Applicability"])
    async def soa(principal: Principal = reader) -> dict:
        check_framework("ISO27001", principal)
        fp = posture.framework_posture("ISO27001", catalog, runner.current_inputs(principal.tenant_id))
        return {"rows": reports.soa_rows(catalog, fp, db.applicability(principal.tenant_id))}

    @app.get("/audits", tags=["Audits"])
    async def audits(principal: Principal = reader) -> dict:
        items = db.audits(principal.tenant_id)
        if principal.role == Role.AUDITOR:
            items = [a for a in items if a["audit_id"] == principal.audit_scope]
        return {"audits": items}

    @app.post("/audits", tags=["Audits"])
    async def create_audit(body: AuditIn, principal: Principal = grc) -> dict:
        if body.framework_id not in catalog.frameworks or body.period_end < body.period_start:
            raise HTTPException(status_code=422, detail="Check the framework and the audit period.")
        row = {"audit_id": str(uuid.uuid4()), "tenant_id": principal.tenant_id, **body.model_dump(),
               "status": "open", "created_by": principal.username, "created_at": utcnow()}
        db.add_audit(row)
        return row

    # -------------------------------------------------------------------------
    # ATT&CK coverage
    # -------------------------------------------------------------------------

    @app.get("/coverage", tags=["Coverage"])
    async def coverage(principal: Principal = reader) -> dict:
        """Coverage is measured: a technique is covered only by a detection whose validation passes."""
        inputs = runner.current_inputs(principal.tenant_id)
        techniques: dict[str, dict] = {}
        for d in catalog.detections.values():
            state = posture.test_state(catalog.tests[f"VAL-{d.code}"], inputs)
            entry = techniques.setdefault(d.technique, {"technique": d.technique, "tactic": d.tactic,
                                                        "detections": [], "state": "untested"})
            entry["detections"].append({"code": d.code, "title": d.title, "engine": d.engine,
                                        "validation": state["state"], "detail": state.get("detail")})
        rank = {"pass": 3, "fail": 1, "stale": 2}
        for entry in techniques.values():
            best = max((rank.get(x["validation"], 0) for x in entry["detections"]), default=0)
            entry["state"] = {3: "validated", 2: "stale", 1: "failed", 0: "untested"}[best]
        items = sorted(techniques.values(), key=lambda e: (e["tactic"], e["technique"]))
        summary = {s: sum(1 for e in items if e["state"] == s) for s in ("validated", "stale", "failed", "untested")}
        return {"techniques": items, "summary": summary, "detections": len(catalog.detections)}

    # -------------------------------------------------------------------------
    # OSCAL and reports
    # -------------------------------------------------------------------------

    @app.get("/oscal/assessment-results", tags=["OSCAL"])
    async def oscal_ar(framework: str = "ISO27001", principal: Principal = reader) -> dict:
        check_framework(framework, principal)
        fp = posture.framework_posture(framework, catalog, runner.current_inputs(principal.tenant_id))
        return oscal.assessment_results(framework, fp, catalog, runner.organisation_name(principal.tenant_id), settings.rexdr_version)

    @app.get("/oscal/poam", tags=["OSCAL"])
    async def oscal_poam(principal: Principal = reader) -> dict:
        return oscal.poam(db.risks(principal.tenant_id), runner.organisation_name(principal.tenant_id), settings.rexdr_version)

    @app.get("/oscal/catalog/{framework}", tags=["OSCAL"])
    async def oscal_catalog(framework: str, principal: Principal = reader) -> dict:
        check_framework(framework, principal)
        return oscal.catalog_export(framework, catalog, settings.rexdr_version)

    @app.post("/reports/evidence-pack", tags=["Reports"])
    async def evidence_pack(body: ReportRequest, principal: Principal = reader) -> Response:
        check_framework(body.framework_id, principal)
        audit = None
        if body.audit_id or principal.role == Role.AUDITOR:
            audit = next((a for a in db.audits(principal.tenant_id)
                          if a["audit_id"] == (principal.audit_scope or body.audit_id)), None)
        if audit and datetime.combine(audit["period_end"], time.max, tzinfo=timezone.utc) < utcnow():
            inputs = await posture_as_of(principal, datetime.combine(audit["period_end"], time.max, tzinfo=timezone.utc))
            inputs.applicability = db.applicability(principal.tenant_id)
        else:
            inputs = runner.current_inputs(principal.tenant_id)
        fp = posture.framework_posture(body.framework_id, catalog, inputs)
        verification = await vault_get(principal, "/verify") or {"intact": False, "checked": 0}
        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                bundle = (await client.post(f"{settings.vault_url}/export", json={"evidence_ids": sorted({
                    t["evidence_id"] for s in fp["states"].values() for t in s.get("tests", {}).values()
                    if t.get("evidence_id")})}, headers=internal_headers("assurance", principal.tenant_id))).json()
        except httpx.HTTPError:
            raise HTTPException(status_code=503, detail="The evidence vault is unreachable; packs need it.")
        period = f"{audit['period_start']} to {audit['period_end']}" if audit else f"As of {fp['as_of'][:10]}"
        files = {
            "evidence-pack.pdf": reports.evidence_pack_pdf(fp, catalog, runner.organisation_name(principal.tenant_id), verification,
                                                           period, principal.username),
            "oscal-assessment-results.json": reports.as_json_bytes(oscal.assessment_results(
                body.framework_id, fp, catalog, runner.organisation_name(principal.tenant_id), settings.rexdr_version)),
            "evidence-bundle.json": reports.as_json_bytes(bundle),
        }
        if catalog.frameworks[body.framework_id].soa:
            rows = reports.soa_rows(catalog, fp, db.applicability(principal.tenant_id))
            files["statement-of-applicability.csv"] = reports.soa_csv(rows)
            files["statement-of-applicability.pdf"] = reports.soa_pdf(rows, runner.organisation_name(principal.tenant_id))
        archive = reports.evidence_zip(files, reports.VERIFY_NOTE)
        await vault.record(EvidenceKind.REPORT, subject=f"evidence-pack:{body.framework_id}",
                           tenant_id=principal.tenant_id, actor=principal.username,
                           payload={"framework": body.framework_id, "audit_id": audit and audit["audit_id"],
                                    "score": fp["score"], "sha256": hashlib.sha256(archive).hexdigest()})
        name = f"rexdr-evidence-{body.framework_id.lower()}-{utcnow():%Y%m%d}.zip"
        return Response(archive, media_type="application/zip",
                        headers={"Content-Disposition": f'attachment; filename="{name}"'})

    @app.post("/reports/executive", tags=["Reports"])
    async def executive(principal: Principal = Depends(require_roles(Role.GRC, Role.VIEWER, Role.RESPONDER))) -> Response:
        inputs = runner.current_inputs(principal.tenant_id)
        fws = [posture.framework_posture(f, catalog, inputs) for f in visible_frameworks(principal)]
        open_risks = [r for r in db.risks(principal.tenant_id) if r["status"] != "closed"]
        open_risks.sort(key=lambda r: -((r.get("fair_results") or {}).get("p50") or 0))
        trend_points = db.snapshots(principal.tenant_id, fws[0]["framework"], 90) if fws else []
        pdf = reports.executive_pdf(runner.organisation_name(principal.tenant_id), posture.readiness(fws), fws, open_risks,
                                    [{"snapshot_date": str(p["snapshot_date"]), "score": p["score"]} for p in trend_points],
                                    settings.currency)
        return Response(pdf, media_type="application/pdf",
                        headers={"Content-Disposition": f'attachment; filename="rexdr-executive-{utcnow():%Y%m%d}.pdf"'})

    @app.get("/reports/soa.{fmt}", tags=["Reports"])
    async def soa_download(fmt: str, principal: Principal = reader) -> Response:
        check_framework("ISO27001", principal)
        fp = posture.framework_posture("ISO27001", catalog, runner.current_inputs(principal.tenant_id))
        rows = reports.soa_rows(catalog, fp, db.applicability(principal.tenant_id))
        if fmt == "csv":
            return Response(reports.soa_csv(rows), media_type="text/csv",
                            headers={"Content-Disposition": 'attachment; filename="statement-of-applicability.csv"'})
        if fmt == "pdf":
            return Response(reports.soa_pdf(rows, runner.organisation_name(principal.tenant_id)), media_type="application/pdf",
                            headers={"Content-Disposition": 'attachment; filename="statement-of-applicability.pdf"'})
        raise HTTPException(status_code=404, detail="Use soa.csv or soa.pdf.")

    return app
