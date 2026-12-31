"""
rexdr - Integrations Hub
main.py - Outbound notifications and ticketing

Author  : Rayyan Umair
Date    : 2026-12-08
Updated : 2026-12-14 - The delivery log shows only the caller's organisation;
          delivery tasks are kept referenced until they finish; no wait after
          the last attempt.
Purpose : One place every REXDR service sends events (control failed or
          recovered, approval requested, attestation due, exception
          expired, vault checkpoint signed). Channels - signed webhooks,
          Slack, Microsoft Teams, email, Jira and ServiceNow - subscribe to
          events by name and minimum severity. Channel secrets are encrypted
          at rest, never returned by the API, and every delivery attempt is
          logged with its outcome and retried with backoff.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Findings nobody hears about are findings nobody fixes."

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import asyncio
import hashlib
import hmac
import json
import logging
import smtplib
import ssl
import time
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from email.message import EmailMessage
from pathlib import Path
from typing import Any

# -- Third Party -------------------------------------------------------------
import httpx
import uvicorn
from cryptography.fernet import Fernet
from fastapi import Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field

# -- Internal ----------------------------------------------------------------
from rexdr_core.database import BaseDatabase
from rexdr_core.identity import EngineID
from rexdr_core.security import Principal, Role, canonical_json, is_internal_call, require_roles
from rexdr_core.service_app import create_service_app
from rexdr_core.settings import BaseEngineSettings

# ============================================================================


class IntegrationSettings(BaseEngineSettings):
    engine_id: EngineID = EngineID.INTEGRATIONS
    api_port: int = 8017
    integrations_key: str = Field(default="", description="Fernet key for channel secrets (generate_secrets.py).")
    public_url: str = Field(default="https://rexdr.local", description="Base URL used in links inside messages.")


settings = IntegrationSettings()
logging.basicConfig(level=settings.log_level, format=settings.log_format)
logger = logging.getLogger(__name__)

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
CHANNEL_TYPES = ("webhook", "slack", "teams", "email", "jira", "servicenow")
SECRET_FIELDS = {"secret", "password", "api_token", "url"}     # webhook URLs embed credentials (Slack/Teams)
EVENT_TITLES = {
    "control.failed": "Control test failing", "control.recovered": "Control test recovered",
    "approval.requested": "Containment awaiting approval", "attestation.due": "Attestation due",
    "exception.expired": "Risk exception expired", "vault.checkpoint": "Evidence checkpoint signed",
}


def _fernet() -> Fernet:
    key = settings.integrations_key
    if not key:
        if settings.environment not in ("development", "testing"):
            raise RuntimeError("INTEGRATIONS_KEY is not set. Run scripts/generate_secrets.py.")
        key = Fernet.generate_key().decode()
        settings.integrations_key = key
    return Fernet(key.encode() if isinstance(key, str) else key)


class IntegrationsDatabase(BaseDatabase):

    def __init__(self, data_dir: Path) -> None:
        super().__init__(engine_id=EngineID.INTEGRATIONS, data_dir=data_dir)

    def schema_init(self) -> None:
        self.conn.execute("""CREATE TABLE IF NOT EXISTS channels (
            channel_id VARCHAR PRIMARY KEY, tenant_id VARCHAR NOT NULL, name VARCHAR NOT NULL, type VARCHAR NOT NULL,
            config VARCHAR NOT NULL, events VARCHAR NOT NULL, min_severity VARCHAR NOT NULL, enabled BOOLEAN NOT NULL,
            created_by VARCHAR, created_at TIMESTAMPTZ NOT NULL)""")
        self.conn.execute("""CREATE TABLE IF NOT EXISTS deliveries (
            delivery_id VARCHAR PRIMARY KEY, channel_id VARCHAR, event VARCHAR, severity VARCHAR, ts TIMESTAMPTZ,
            attempts INTEGER, status VARCHAR, detail VARCHAR)""")
        # deliveries are listed per organisation through their channel; older databases lack tenant_id
        self.conn.execute("ALTER TABLE deliveries ADD COLUMN IF NOT EXISTS tenant_id VARCHAR")

    def channels(self, tenant_id: str | None = None) -> list[dict]:
        clause, params = ("WHERE tenant_id = ?", [tenant_id]) if tenant_id else ("", [])
        rows = self.query_dicts(f"SELECT * FROM channels {clause} ORDER BY created_at", params)
        for r in rows:
            r["config"] = json.loads(_fernet().decrypt(r["config"].encode()).decode())
            r["events"] = json.loads(r["events"])
        return rows


db = IntegrationsDatabase(settings.data_dir)
_in_flight: set[asyncio.Task] = set()


def _masked(channel: dict) -> dict:
    return channel | {"config": {k: ("••••" + str(v)[-4:] if k in SECRET_FIELDS and v else v)
                                 for k, v in channel["config"].items()}}


def _text(event: str, severity: str, data: dict) -> tuple[str, str]:
    title = f"[{severity.upper()}] {EVENT_TITLES.get(event, event)}"
    lines = [f"{k.replace('_', ' ').title()}: {v}" for k, v in data.items()
             if k not in ("findings",) and not isinstance(v, (dict, list))][:12]
    return title, "\n".join(lines) + f"\n\nOpen REXDR: {settings.public_url}"


# ============================================================================
# Senders
# ============================================================================

async def send(channel: dict, event: str, severity: str, data: dict) -> str:
    cfg, kind = channel["config"], channel["type"]
    title, body = _text(event, severity, data)
    async with httpx.AsyncClient(timeout=15.0) as client:
        if kind == "webhook":
            payload = canonical_json({"event": event, "severity": severity, "data": data,
                                      "sent_at": datetime.now(timezone.utc).isoformat(), "source": "rexdr"})
            ts = str(int(time.time()))
            sig = hmac.new(cfg["secret"].encode(), f"{ts}.{payload}".encode(), hashlib.sha256).hexdigest()
            r = await client.post(cfg["url"], content=payload, headers={
                "Content-Type": "application/json", "X-REXDR-Timestamp": ts, "X-REXDR-Signature": f"sha256={sig}"})
        elif kind == "slack":
            r = await client.post(cfg["url"], json={"text": title, "blocks": [
                {"type": "header", "text": {"type": "plain_text", "text": title[:150]}},
                {"type": "section", "text": {"type": "mrkdwn", "text": body[:2900]}}]})
        elif kind == "teams":
            r = await client.post(cfg["url"], json={"type": "message", "attachments": [{
                "contentType": "application/vnd.microsoft.card.adaptive", "content": {
                    "type": "AdaptiveCard", "version": "1.4", "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                    "body": [{"type": "TextBlock", "size": "Medium", "weight": "Bolder", "text": title, "wrap": True},
                             {"type": "TextBlock", "text": body, "wrap": True}]}}]})
        elif kind == "jira":
            r = await client.post(f"{cfg['base_url'].rstrip('/')}/rest/api/2/issue", auth=(cfg["email"], cfg["api_token"]),
                                  json={"fields": {"project": {"key": cfg["project_key"]}, "summary": title[:250],
                                                   "description": body, "issuetype": {"name": cfg.get("issue_type", "Task")},
                                                   "labels": ["rexdr", event.replace(".", "-")]}})
        elif kind == "servicenow":
            r = await client.post(f"{cfg['instance_url'].rstrip('/')}/api/now/table/incident",
                                  auth=(cfg["username"], cfg["password"]), headers={"Accept": "application/json"},
                                  json={"short_description": title[:160], "description": body,
                                        "urgency": "1" if severity == "critical" else "2" if severity == "high" else "3",
                                        "category": "security", "caller_id": cfg.get("caller_id", "")})
        elif kind == "email":
            await asyncio.to_thread(_send_email, cfg, title, body)
            return "sent"
        else:
            raise ValueError(f"Unknown channel type {kind}")
    r.raise_for_status()
    return f"HTTP {r.status_code}"


def _send_email(cfg: dict, subject: str, body: str) -> None:
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = cfg["from_address"], ", ".join(cfg["to_addresses"]), subject
    msg.set_content(body)
    with smtplib.SMTP(cfg["smtp_host"], int(cfg.get("smtp_port", 587)), timeout=15) as smtp:
        if cfg.get("starttls", True):
            smtp.starttls(context=ssl.create_default_context())
        if cfg.get("username"):
            smtp.login(cfg["username"], cfg["password"])
        smtp.send_message(msg)


async def deliver(channel: dict, event: str, severity: str, data: dict) -> None:
    delivery_id, detail, status = str(uuid.uuid4()), "", "failed"
    attempts = 0
    for attempts in range(1, 4):
        try:
            detail, status = await send(channel, event, severity, data), "delivered"
            break
        except Exception as e:
            detail = f"{type(e).__name__}: {e}"[:500]
            if attempts < 3:
                await asyncio.sleep(2 ** attempts)
    db.execute("INSERT INTO deliveries (delivery_id, channel_id, event, severity, ts, attempts, status, detail, "
               "tenant_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
               [delivery_id, channel["channel_id"], event, severity, datetime.now(timezone.utc), attempts, status,
                detail, channel["tenant_id"]])
    if status != "delivered":
        logger.warning("Delivery failed - channel=%s event=%s detail=%s", channel["name"], event, detail)


# ============================================================================
# API
# ============================================================================

class ChannelIn(BaseModel):
    name: str = Field(..., min_length=2, max_length=100)
    type: str = Field(..., pattern=f"^({'|'.join(CHANNEL_TYPES)})$")
    config: dict[str, Any]
    events: list[str] = Field(default_factory=lambda: list(EVENT_TITLES))
    min_severity: str = Field(default="medium", pattern="^(info|low|medium|high|critical)$")
    enabled: bool = True


class DispatchIn(BaseModel):
    event: str
    severity: str = "info"
    tenant_id: str = "default"
    data: dict[str, Any] = Field(default_factory=dict)


REQUIRED = {"webhook": ["url", "secret"], "slack": ["url"], "teams": ["url"],
            "email": ["smtp_host", "from_address", "to_addresses"],
            "jira": ["base_url", "email", "api_token", "project_key"],
            "servicenow": ["instance_url", "username", "password"]}


@asynccontextmanager
async def lifespan(app):
    db.connect()
    yield
    db.close()


def create_app():
    app = create_service_app(EngineID.INTEGRATIONS, settings.rexdr_version,
                             health_probe=lambda: {"db_healthy": db.is_healthy()},
                             description="Webhooks, Slack, Teams, email, Jira and ServiceNow.")
    admin = Depends(require_roles(Role.ADMIN))

    @app.post("/dispatch", tags=["Events"])
    async def dispatch(body: DispatchIn, request: Request) -> dict:
        if not is_internal_call(request):
            raise HTTPException(status_code=403, detail="Only REXDR services dispatch events.")
        matched = [c for c in db.channels(body.tenant_id) if c["enabled"] and body.event in c["events"]
                   and SEVERITY_RANK.get(body.severity, 0) >= SEVERITY_RANK.get(c["min_severity"], 2)]
        for channel in matched:
            task = asyncio.create_task(deliver(channel, body.event, body.severity, body.data))
            _in_flight.add(task)                       # keep a reference until it finishes
            task.add_done_callback(_in_flight.discard)
        return {"queued": len(matched)}

    @app.get("/channels", tags=["Channels"])
    async def list_channels(principal: Principal = Depends(require_roles(Role.GRC))) -> dict:
        return {"channels": [_masked(c) for c in db.channels(principal.tenant_id)], "events": EVENT_TITLES,
                "types": REQUIRED}

    @app.post("/channels", tags=["Channels"])
    async def create_channel(body: ChannelIn, principal: Principal = admin) -> dict:
        missing = [k for k in REQUIRED[body.type] if not body.config.get(k)]
        if missing:
            raise HTTPException(status_code=422, detail=f"Missing settings: {', '.join(missing)}")
        channel_id = str(uuid.uuid4())
        db.execute("INSERT INTO channels VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                   [channel_id, principal.tenant_id, body.name, body.type,
                    _fernet().encrypt(json.dumps(body.config).encode()).decode(), json.dumps(body.events),
                    body.min_severity, body.enabled, principal.username, datetime.now(timezone.utc)])
        return {"channel_id": channel_id}

    @app.patch("/channels/{channel_id}", tags=["Channels"])
    async def toggle_channel(channel_id: str, enabled: bool, principal: Principal = admin) -> dict:
        db.execute("UPDATE channels SET enabled = ? WHERE channel_id = ? AND tenant_id = ?",
                   [enabled, channel_id, principal.tenant_id])
        return {"channel_id": channel_id, "enabled": enabled}

    @app.delete("/channels/{channel_id}", tags=["Channels"])
    async def delete_channel(channel_id: str, principal: Principal = admin) -> dict:
        db.execute("DELETE FROM channels WHERE channel_id = ? AND tenant_id = ?", [channel_id, principal.tenant_id])
        return {"deleted": channel_id}

    @app.post("/channels/{channel_id}/test", tags=["Channels"])
    async def test_channel(channel_id: str, principal: Principal = admin) -> dict:
        channel = next((c for c in db.channels(principal.tenant_id) if c["channel_id"] == channel_id), None)
        if not channel:
            raise HTTPException(status_code=404, detail="Channel not found.")
        try:
            return {"ok": True, "detail": await send(channel, "control.recovered", "info",
                                                     {"message": "REXDR test notification", "requested_by": principal.username})}
        except Exception as e:
            return {"ok": False, "detail": f"{type(e).__name__}: {e}"[:500]}

    @app.get("/deliveries", tags=["Channels"])
    async def deliveries(limit: int = Query(100, ge=1, le=1000), principal: Principal = Depends(require_roles(Role.GRC))) -> dict:
        return {"deliveries": db.query_dicts(
            "SELECT d.* EXCLUDE (tenant_id) FROM deliveries d JOIN channels c USING (channel_id) "
            "WHERE c.tenant_id = ? ORDER BY d.ts DESC LIMIT ?", [principal.tenant_id, limit])}

    return app


def main() -> None:
    app = create_app()
    app.router.lifespan_context = lifespan
    uvicorn.run(app, host=settings.api_host, port=settings.api_port, workers=1, log_level=settings.log_level.lower())


if __name__ == "__main__":
    main()
