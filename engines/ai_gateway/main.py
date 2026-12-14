"""
rexdr - AI Gateway
main.py - Guarded AI assistance: investigation, drafting and the auditor simulator

Author  : Rayyan Umair
Date    : 2026-12-08
Purpose : The single door between REXDR and any language model (Groq,
          OpenAI, Anthropic, Gemini, or a self-hosted Ollama for regulated
          environments). Every capability is read-only or produces a draft:
          natural-language questions become guarded SQL over an in-memory
          snapshot; incident reports and Sigma rules are drafts a person
          must review; the auditor simulator returns only findings that cite
          real evidence, and falls back to a deterministic rules-based view
          when no model is configured. Every prompt and output is logged
          locally and its hash sealed in the evidence vault.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"AI proposes. People decide. Evidence settles it."

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import asyncio
import json
import logging
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# -- Third Party -------------------------------------------------------------
import duckdb
import uvicorn
from fastapi import Depends, HTTPException
from pydantic import BaseModel, Field

# -- Internal ----------------------------------------------------------------
from ai_gateway.guard import UnsafeQuery, check_sql, extract_json, validate_citations
from rexdr_core.ai_client import AIClient
from rexdr_core.database import BaseDatabase
from rexdr_core.engine_api import EngineAPI
from rexdr_core.identity import EngineID
from rexdr_core.security import Principal, Role, get_principal, internal_headers, require_roles, sha256_hex
from rexdr_core.service_app import create_service_app
from rexdr_core.settings import BaseEngineSettings
from rexdr_core.vault_client import EvidenceKind, VaultClient

# ============================================================================


class AISettings(BaseEngineSettings):
    engine_id: EngineID = EngineID.AI_GATEWAY
    api_port: int = 8016
    assurance_url: str = Field(default="http://assurance:8012")
    max_rows: int = Field(default=500)


settings = AISettings()
logging.basicConfig(level=settings.log_level, format=settings.log_format)
logger = logging.getLogger(__name__)

DETECTION_ENGINES = ("windows_event", "network_flow", "dns", "identity", "asset_discovery", "vulnerability",
                     "cloud_sources", "intel")
GUARDRAIL = ("You are the REXDR assistant inside a security platform. You never take actions and never claim a "
             "control is effective unless the supplied evidence shows it. Be precise and brief. If the data does "
             "not answer the question, say so.")


class AIDatabase(BaseDatabase):

    def __init__(self, data_dir: Path) -> None:
        super().__init__(engine_id=EngineID.AI_GATEWAY, data_dir=data_dir)

    def schema_init(self) -> None:
        self.conn.execute("""CREATE TABLE IF NOT EXISTS interactions (
            interaction_id VARCHAR PRIMARY KEY, ts TIMESTAMPTZ NOT NULL, tenant_id VARCHAR, actor VARCHAR,
            capability VARCHAR, provider VARCHAR, model VARCHAR, prompt VARCHAR, output VARCHAR, outcome VARCHAR,
            evidence_id VARCHAR)""")
        self.conn.execute("""CREATE TABLE IF NOT EXISTS drafts (
            draft_id VARCHAR PRIMARY KEY, ts TIMESTAMPTZ NOT NULL, actor VARCHAR, kind VARCHAR, subject VARCHAR,
            content VARCHAR, status VARCHAR, reviewed_by VARCHAR, interaction_id VARCHAR)""")


db = AIDatabase(settings.data_dir)
ai = AIClient(settings.ai_provider, settings.ai_api_key, settings.ai_model, settings.ai_base_url, timeout=60.0)
vault = VaultClient("ai_gateway", settings.vault_url, settings.data_dir / "spool" / "ai_gateway")


async def logged_ask(principal: Principal, capability: str, system: str, prompt: str) -> tuple[str | None, str]:
    """Ask the model and record the exchange locally and (as hashes) in the vault."""
    output = await ai.ask(system, prompt)
    interaction_id = str(uuid.uuid4())
    evidence_id = await vault.record(EvidenceKind.AI_INTERACTION, subject=capability, tenant_id=principal.tenant_id,
                                     actor=principal.username, control_ids=["ISO27001:A.8.15"], payload={
                                         "interaction_id": interaction_id, "capability": capability,
                                         "provider": ai.provider, "model": ai.model,
                                         "prompt_sha256": sha256_hex(prompt), "output_sha256": sha256_hex(output or ""),
                                         "outcome": "answered" if output else "unavailable"})
    db.execute("INSERT INTO interactions VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
               [interaction_id, datetime.now(timezone.utc), principal.tenant_id, principal.username, capability,
                ai.provider, ai.model, prompt[:100_000], (output or "")[:100_000],
                "answered" if output else "unavailable", evidence_id])
    return output, interaction_id


# ============================================================================
# Snapshot for natural-language questions
# ============================================================================

async def build_snapshot(principal: Principal) -> tuple[duckdb.DuckDBPyConnection, dict[str, list[str]]]:
    """Load current platform data into an isolated in-memory DuckDB with external access disabled."""
    engines = EngineAPI(headers=internal_headers("ai_gateway", principal.tenant_id),
                        urls={"assurance": settings.assurance_url})
    detections: list[dict] = []
    for e in DETECTION_ENGINES:
        for d in await engines.detections(e, 1000):
            detections.append({k: d.get(k) for k in ("detection_id", "detection_code", "engine_id", "timestamp",
                                                     "severity", "title", "entity_id", "mitre_technique", "status")})
    tables: dict[str, list[dict]] = {
        "detections": detections,
        "chains": [{k: c.get(k) for k in ("chain_id", "created_at", "severity", "title", "entity_id", "is_active",
                                          "is_contained", "case_file_id")}
                   for c in ((await engines.get("siem", "/chains", {"limit": 1000})) or {}).get("chains", [])],
        "cases": [{k: c.get(k) for k in ("case_id", "created_at", "severity", "title", "entity_id", "status", "owner",
                                         "sla_due_at", "sla_breached")}
                  for c in ((await engines.get("response", "/cases", {"limit": 500})) or {}).get("cases", [])],
        "assets": [{k: a.get(k) for k in ("ip_address", "hostname", "os_fingerprint", "network_zone", "first_seen",
                                          "last_seen", "is_known")}
                   for a in ((await engines.get("asset_discovery", "/assets", {"limit": 5000})) or {}).get("assets", [])],
        "vulnerabilities": [{k: v.get(k) for k in ("ip_address", "cve_id", "cvss_score", "cvss_severity",
                                                   "matched_service", "matched_at", "is_active")}
                            for v in ((await engines.get("vulnerability", "/vulnerabilities", {"limit": 5000})) or {})
                            .get("vulnerabilities", [])],
        "controls": [{k: c.get(k) for k in ("uid", "framework", "ref", "title", "state", "reason")}
                     for fw in ("ISO27001", "CSF")
                     for c in ((await engines.get("assurance", "/controls", {"framework": fw})) or {}).get("controls", [])],
    }
    con = duckdb.connect(":memory:")
    columns: dict[str, list[str]] = {}
    for name, rows in tables.items():
        cols = list(rows[0].keys()) if rows else ["empty"]
        columns[name] = cols
        con.execute(f"CREATE TABLE {name} ({', '.join(f'{c} VARCHAR' for c in cols)})")
        if rows:
            con.executemany(f"INSERT INTO {name} VALUES ({', '.join('?' for _ in cols)})",
                            [[None if r.get(c) is None else str(r.get(c)) for c in cols] for r in rows])
    con.execute("SET enable_external_access = false")
    con.execute("SET lock_configuration = true")
    return con, columns


# ============================================================================
# Request models
# ============================================================================

class QuestionIn(BaseModel):
    question: str = Field(..., min_length=3, max_length=1000)


class ExplainIn(BaseModel):
    kind: str = Field(..., pattern="^(detection|chain|case)$")
    record: dict[str, Any]


class SigmaDraftIn(BaseModel):
    threat_report: str = Field(..., min_length=40, max_length=20_000)


class SimulatorIn(BaseModel):
    framework: str = "ISO27001"


@asynccontextmanager
async def lifespan(app):
    db.connect()
    yield
    db.close()


def create_app():
    app = create_service_app(EngineID.AI_GATEWAY, settings.rexdr_version,
                             health_probe=lambda: {"db_healthy": db.is_healthy(), "provider": ai.provider or None,
                                                   "configured": ai.is_configured()},
                             description="Guarded, logged AI assistance.")
    staff = Depends(require_roles(Role.ANALYST, Role.RESPONDER, Role.GRC))

    @app.get("/status", tags=["AI"])
    async def status(principal: Principal = Depends(get_principal)) -> dict:
        return {"configured": ai.is_configured(), "provider": ai.provider or None, "model": ai.model,
                "self_hosted": ai.provider in ("ollama", "openai_compatible")}

    @app.post("/ask", tags=["Investigation"])
    async def ask(body: QuestionIn, principal: Principal = staff) -> dict:
        if not ai.is_configured():
            raise HTTPException(status_code=503, detail="No AI provider is configured. An administrator can add one in Setup.")
        con, columns = await build_snapshot(principal)
        schema = "\n".join(f"{t}({', '.join(c)})" for t, c in columns.items())
        system = (GUARDRAIL + " Translate the question into ONE DuckDB SELECT over these tables (all columns are "
                  "VARCHAR; cast timestamps with CAST(x AS TIMESTAMP) and numbers with CAST(x AS DOUBLE)):\n"
                  f"{schema}\nReturn only the SQL.")
        sql_text, interaction_id = await logged_ask(principal, "nl_query", system, body.question)
        try:
            safe_sql = check_sql(sql_text or "", set(columns), settings.max_rows)
            cursor = await asyncio.to_thread(con.execute, safe_sql)
            cols = [d[0] for d in cursor.description]
            rows = [dict(zip(cols, r)) for r in cursor.fetchall()]
        except (UnsafeQuery, duckdb.Error) as e:
            return {"question": body.question, "sql": sql_text, "error": str(e), "rows": [], "interaction_id": interaction_id}
        finally:
            con.close()
        return {"question": body.question, "sql": safe_sql, "columns": cols, "rows": rows,
                "row_count": len(rows), "interaction_id": interaction_id,
                "note": "Read-only query over a point-in-time snapshot."}

    @app.post("/explain", tags=["Investigation"])
    async def explain(body: ExplainIn, principal: Principal = staff) -> dict:
        if not ai.is_configured():
            raise HTTPException(status_code=503, detail="No AI provider is configured. An administrator can add one in Setup.")
        system = (GUARDRAIL + " Explain this security record for a busy analyst: what happened, why it matters, "
                  "the MITRE ATT&CK technique(s) it maps to, and the next three investigative steps. Use only the "
                  "record. Markdown, under 250 words.")
        text, interaction_id = await logged_ask(principal, f"explain_{body.kind}", system,
                                                json.dumps(body.record, default=str)[:30_000])
        return {"explanation": text, "interaction_id": interaction_id}

    @app.post("/draft/incident-report/{case_id}", tags=["Drafting"])
    async def draft_report(case_id: str, principal: Principal = staff) -> dict:
        engines = EngineAPI(headers=internal_headers("ai_gateway", principal.tenant_id))
        case = await engines.get("response", f"/cases/{case_id}")
        if not case:
            raise HTTPException(status_code=404, detail="Case not found.")
        system = (GUARDRAIL + " Draft an incident report with sections: Summary, Timeline, Impact, Actions taken "
                  "(with who approved each), Root cause (state if unknown), Lessons learned. Use only the case data. "
                  "Mark every inference as an inference.")
        text, interaction_id = await logged_ask(principal, "draft_incident_report", system,
                                                json.dumps(case, default=str)[:60_000])
        if not text:
            raise HTTPException(status_code=503, detail=ai.last_error or "No AI provider is configured. An administrator can add one in Setup.")
        draft_id = str(uuid.uuid4())
        db.execute("INSERT INTO drafts VALUES (?, ?, ?, 'incident_report', ?, ?, 'draft', NULL, ?)",
                   [draft_id, datetime.now(timezone.utc), principal.username, case_id, text, interaction_id])
        return {"draft_id": draft_id, "status": "draft - requires human review", "content": text}

    @app.post("/draft/sigma", tags=["Drafting"])
    async def draft_sigma(body: SigmaDraftIn, principal: Principal = Depends(require_roles(Role.ANALYST))) -> dict:
        system = (GUARDRAIL + " From the threat report, propose ONE Sigma rule in YAML (title, id, status: "
                  "experimental, description, author: REXDR AI draft, tags with attack.tXXXX, logsource, detection "
                  "with condition, falsepositives, level). Fields available on Windows events: event_code, message, "
                  "username, source_ip, destination_ip. Return only YAML.")
        text, interaction_id = await logged_ask(principal, "draft_sigma", system, body.threat_report)
        if not text:
            raise HTTPException(status_code=503, detail=ai.last_error or "No AI provider is configured. An administrator can add one in Setup.")
        yaml_text = text.strip().removeprefix("```yaml").removeprefix("```").removesuffix("```").strip()
        engines = EngineAPI(headers=internal_headers("ai_gateway", principal.tenant_id))
        validation = await engines.post("siem", "/rules/validate", {"yaml": yaml_text}) or \
            {"valid": None, "error": "SIEM unreachable for validation"}
        draft_id = str(uuid.uuid4())
        db.execute("INSERT INTO drafts VALUES (?, ?, ?, 'sigma_rule', ?, ?, 'draft', NULL, ?)",
                   [draft_id, datetime.now(timezone.utc), principal.username, "threat-report", yaml_text, interaction_id])
        return {"draft_id": draft_id, "rule_yaml": yaml_text, "compiles": validation,
                "status": "draft - a person must review, add fixtures and commit it; drafts are never loaded automatically"}

    @app.get("/drafts", tags=["Drafting"])
    async def drafts(principal: Principal = staff) -> dict:
        return {"drafts": db.query_dicts("SELECT * FROM drafts ORDER BY ts DESC LIMIT 100")}

    @app.post("/auditor-simulator", tags=["Assurance"])
    async def auditor_simulator(body: SimulatorIn, principal: Principal = Depends(get_principal)) -> dict:
        """What would an auditor flag today? Every finding cites controls and evidence that exist."""
        engines = EngineAPI(headers=internal_headers("ai_gateway", principal.tenant_id),
                            urls={"assurance": settings.assurance_url})
        controls = ((await engines.get("assurance", "/controls", {"framework": body.framework})) or {}).get("controls", [])
        attest = ((await engines.get("assurance", "/attestations")) or {}).get("attestations", [])
        exceptions = ((await engines.get("assurance", "/exceptions")) or {}).get("exceptions", [])
        if not controls:
            raise HTTPException(status_code=503, detail="Assurance service is unreachable.")
        weak = [c for c in controls if c["state"] in ("failing", "at_risk", "not_assessed")]
        lapsed = [a for a in attest if a["state"] in ("overdue", "due")]
        expiring = [e for e in exceptions if e["status"] == "active"]
        known = {c["uid"] for c in controls} | {a["id"] for a in attest} | {e["exception_id"] for e in expiring}

        deterministic = (
            [{"severity": "major" if c["state"] == "failing" else "minor", "control": c["uid"],
              "finding": f"{c['ref']} {c['title']}: {c.get('reason') or c['state']}", "citations": [c["uid"]]}
             for c in weak if c["state"] != "not_assessed"]
            + [{"severity": "minor", "control": ", ".join(a["controls"][:3]), "citations": [a["id"]],
                "finding": f"Attestation '{a['name']}' is {a['state']}; the auditor will request this evidence."}
               for a in lapsed]
        )
        result = {"framework": body.framework, "mode": "rules", "findings": deterministic, "rejected": [],
                  "not_assessed": sum(1 for c in controls if c["state"] == "not_assessed")}
        if ai.is_configured():
            context = {"controls": weak[:150], "attestations": lapsed, "exceptions": expiring[:50]}
            system = (GUARDRAIL + " Act as an ISO 27001 / SOC 2 lead auditor reviewing the evidence summary. Return "
                      "JSON: {\"findings\": [{\"severity\": \"major|minor|observation\", \"control\": \"uid\", "
                      "\"finding\": \"...\", \"auditor_would_ask_for\": \"...\", \"citations\": [ids from the data]}]}. "
                      "Cite only ids present in the data (control uid, attestation id or exception id).")
            text, interaction_id = await logged_ask(principal, "auditor_simulator", system,
                                                    json.dumps(context, default=str)[:80_000])
            try:
                findings = extract_json(text or "").get("findings", [])
                kept, rejected = validate_citations(findings, known)
                result.update({"mode": "ai+rules", "ai_findings": kept, "rejected": rejected,
                               "interaction_id": interaction_id})
            except (ValueError, AttributeError) as e:
                result["ai_error"] = f"Model output was not usable: {e}"
        return result

    return app


def main() -> None:
    app = create_app()
    app.router.lifespan_context = lifespan
    uvicorn.run(app, host=settings.api_host, port=settings.api_port, workers=1, log_level=settings.log_level.lower())


if __name__ == "__main__":
    main()
