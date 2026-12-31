"""
rexdr - Detection Validation Runner
api.py - Validation runner REST API

Author  : Rayyan Umair
Date    : 2026-12-08
Purpose : Lists validation tests with their trust status, queues runs
          (live emulation needs a responder and an explicit lab
          confirmation), shows run history and logs, and answers the
          assurance service's "latest result for this detection" query.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Coverage is proven, not declared."

--- Part of the REXDR v2 platform. ---
"""

# -- Third Party -------------------------------------------------------------
from fastapi import Depends, FastAPI, HTTPException, Query
from pydantic import BaseModel, Field

# -- Internal ----------------------------------------------------------------
from rexdr_core.identity import EngineID
from rexdr_core.security import Principal, Role, get_principal, require_roles
from rexdr_core.service_app import create_service_app
from validation.config import settings
from validation.runner import ValidationDatabase, ValidationRunner, load_lab

# ============================================================================


class RunRequest(BaseModel):
    test_ids: list[str] = Field(default_factory=list, description="Empty means every test")
    confirm_lab: bool = Field(default=False, description="I confirm every target is in the isolated lab")


def create_app(db: ValidationDatabase, runner: ValidationRunner) -> FastAPI:
    app = create_service_app(
        EngineID.VALIDATION, settings.rexdr_version,
        health_probe=lambda: {"db_healthy": db.is_healthy(), "tests": len(runner.tests),
                              "emulation_enabled": settings.emulation_enabled, "queued": runner.queue.qsize()},
        description="Safe adversary emulation and Sigma regression that prove detections fire.",
    )

    @app.get("/tests", tags=["Tests"])
    async def tests(principal: Principal = Depends(get_principal)) -> dict:
        return {"emulation_enabled": settings.emulation_enabled, "require_signed": settings.require_signed_tests,
                "lab_hosts": sorted(load_lab().hosts),
                "tests": [{"id": t.id, "detection_code": t.detection_code, "technique": t.technique,
                           "method": t.method, "description": t.description, "signed": t.signed,
                           "signature_error": t.signature_error, "touches_hosts": t.touches_hosts,
                           "steps": [s["type"] for s in t.steps], "last": db.latest_for(t.detection_code)}
                          for t in runner.tests.values()]}

    @app.post("/runs", tags=["Runs"])
    async def queue_runs(body: RunRequest, principal: Principal = Depends(require_roles(Role.RESPONDER))) -> dict:
        ids = body.test_ids or list(runner.tests)
        unknown = [i for i in ids if i not in runner.tests]
        if unknown:
            raise HTTPException(status_code=404, detail=f"Unknown tests: {', '.join(unknown)}")
        rows = runner.enqueue(ids, principal.username, body.confirm_lab)
        return {"queued": [r for r in rows if r["status"] == "queued"],
                "blocked": [{"test_id": r["test_id"], "reason": r["reason"]} for r in rows if r["status"] == "blocked"]}

    @app.get("/runs", tags=["Runs"])
    async def runs(limit: int = Query(200, ge=1, le=1000), test_id: str | None = None, principal: Principal = Depends(get_principal)) -> dict:
        return {"runs": db.runs(limit, test_id)}

    @app.post("/catalog/reload", tags=["Tests"])
    async def reload(principal: Principal = Depends(require_roles(Role.RESPONDER))) -> dict:
        runner.reload()
        return {"tests": len(runner.tests), "signed": sum(t.signed for t in runner.tests.values())}

    @app.get("/results/latest", tags=["Results"])
    async def latest(detection_code: str, principal: Principal = Depends(get_principal)) -> dict:
        return {"detection_code": detection_code, "result": db.latest_for(detection_code)}

    return app
