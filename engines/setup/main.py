"""
rexdr - Setup
main.py - The setup wizard's service

Author  : Rayyan Umair
Date    : 2026-12-13
Updated : 2026-12-14 - A value removed in the wizard stays removed (it no
          longer falls back to .env).
Purpose : Backs the console's setup wizard. An administrator of the
          provider organisation fills in one section at a time - zones,
          capture card, Windows servers, cloud keys, AI provider, single
          sign-on - and tests each against the real systems before saving.
          Saved sections wait in a draft; Apply writes them to the settings
          volume, where each service picks up only its own values and
          restarts itself if they changed (rexdr_core.site_settings).

          Current values come, in order, from the draft, from what was last
          applied, and from the installer's .env (passed to this service
          only), so a wizard opened on an existing installation starts
          filled in. Secrets are write-only: the console learns whether one
          is set and where it came from, never its value.

          Every Apply is sealed in the evidence vault as a configuration
          change (ISO 27001 A.8.9), naming the fields that changed - never
          their secret values - and who applied them.

          Routes (all administrator-only, provider organisation):
            GET  /state                 registry, current values, status
            PUT  /sections/{id}         validate and save a section to the draft
            POST /sections/{id}/test    test a section, saved or not
            POST /apply                 apply the draft
            POST /discard               drop the draft
            GET  /interfaces            the server's network cards
            GET  /services              health of every service, for Apply
            POST /token                 a random token (webhook secrets)
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Ask once, test everything, apply only what changed."

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import asyncio
import hashlib
import json
import logging
import os
import re
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# -- Third Party -------------------------------------------------------------
import httpx
import uvicorn
from fastapi import Depends, HTTPException
from pydantic import BaseModel, Field

# -- Internal ----------------------------------------------------------------
from rexdr_core import site_settings as ss
from rexdr_core.engine_api import DEFAULT_ENGINE_URLS
from rexdr_core.identity import EngineID
from rexdr_core.security import DEFAULT_TENANT, Principal, Role, require_roles
from rexdr_core.service_app import create_service_app
from rexdr_core.settings import BaseEngineSettings
from rexdr_core.vault_client import VaultClient
from setup import probes

# ============================================================================
# Configuration
# ============================================================================


class SetupSettings(BaseEngineSettings):
    engine_id: EngineID = EngineID.SETUP
    api_port: int = 8019
    settings_dir: Path = Field(default=Path(os.environ.get(ss.SETTINGS_DIR_ENV, ss.DEFAULT_SETTINGS_DIR)))
    config_dir: Path = Field(default=Path("/config"), description="Read for the zones and targets of an existing install.")


settings = SetupSettings()
logging.basicConfig(level=settings.log_level, format=settings.log_format)
logger = logging.getLogger(__name__)
vault = VaultClient("setup", settings.vault_url, settings.data_dir / "spool" / "setup")

SERVICE_URLS = {
    **{k: v for k, v in DEFAULT_ENGINE_URLS.items()},
    "gateway": "http://gateway:8010", "vault": settings.vault_url, "assurance": "http://assurance:8012",
    "validation": "http://validation:8013", "ai_gateway": "http://ai-gateway:8016",
    "integrations": "http://integrations:8017",
}
RESTARTABLE = sorted(e.value for e in EngineID if e is not EngineID.SETUP)

# ============================================================================
# Storage
# ============================================================================


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _load(name: str) -> dict:
    return ss.read_json(settings.settings_dir / name)


def _save(name: str, data: dict) -> None:
    settings.settings_dir.mkdir(parents=True, exist_ok=True)
    ss.write_private(settings.settings_dir / name, json.dumps(data, indent=2, sort_keys=True))


def _yaml_list(path: Path, key: str) -> list[dict]:
    import yaml
    try:
        return (yaml.safe_load(path.read_text()) or {}).get(key) or []
    except (OSError, yaml.YAMLError):
        return []


PLACEHOLDER = re.compile(r"^(your[_ ].*|your organisation|changeme)$", re.IGNORECASE)


def _env_value(f: ss.SettingField) -> Any:
    """What the installer's .env says for a field, converted to the field's type."""
    if f.to_env and f.env is None:
        if f.id == "winrm_https":
            return os.environ.get("WINRM_USE_SSL", "").lower() == "true" or None
        if f.id == "ldaps":
            return os.environ.get("LDAP_USE_SSL", "").lower() == "true" if "LDAP_USE_SSL" in os.environ else None
        if f.id == "ad_base_dn":
            return os.environ.get("LDAP_BASE_DN") or None
        if f.id == "oidc_redirect_uri":
            return os.environ.get("OIDC_REDIRECT_URI") or None
        return None
    raw = os.environ.get(f.env_source or f.env or "", "")
    if raw == "" or PLACEHOLDER.match(raw):     # left over from an older .env.example
        return None
    try:
        if f.type == "bool":
            return raw.lower() == "true"
        if f.type == "number":
            return int(raw)
        if f.type in ("multichoice", "list"):
            return json.loads(raw) if raw.startswith("[") else [s.strip() for s in raw.split(",") if s.strip()]
        if f.type == "keyvalue":
            return json.loads(raw)
    except ValueError:
        return None
    return raw


def current() -> dict:
    """Merged view: draft over applied over .env over defaults, with the source of each value."""
    site, draft = _load(ss.SITE_FILE), _load(ss.DRAFT_FILE)
    values, sources = {}, {}
    for fid, f in ss.FIELDS.items():
        drafted, applied = draft.get("values") or {}, site.get("values") or {}
        if fid in drafted:                              # "" in the draft means cleared on purpose
            values[fid], sources[fid] = drafted[fid], "draft"
        elif fid in applied and applied[fid] is not None:   # "" applied: stays cleared, .env ignored
            values[fid], sources[fid] = applied[fid], "applied"
        elif (env := _env_value(f)) not in (None, "", []):
            values[fid], sources[fid] = env, "env"
        elif f.default is not None:
            values[fid], sources[fid] = f.default, "default"
    zones = draft.get("zones") if "zones" in draft else site.get("zones")
    if zones is None:
        zones = [{"zone_id": z.get("zone_id"), "display_name": z.get("display_name"), "cidr": z.get("cidr"),
                  "kind": z.get("kind") or ("servers" if z.get("is_critical") and z.get("is_trusted") else
                                            "staff" if z.get("is_trusted") else "guest")}
                 for z in _yaml_list(settings.config_dir / ss.ZONES_FILE, "zones")]
    targets = draft.get("targets") if "targets" in draft else site.get("targets")
    if targets is None:
        targets = [{"name": t.get("name"), "ip": t.get("ip"), "enabled": t.get("enabled", True),
                    "role": t.get("role") or ("domain_controller" if "DC" in str(t.get("name", "")).upper()
                                              else "server")}
                   for t in _yaml_list(settings.config_dir / ss.TARGETS_FILE, "targets")]
    return {"values": values, "sources": sources, "zones": zones, "targets": targets,
            "tests": draft.get("tests") or site.get("tests") or {},
            "skipped": draft.get("skipped", site.get("skipped", [])), "site": site, "draft": draft}


def _has_edits(draft: dict) -> bool:
    """A draft holding only test results changes nothing; saved edits do."""
    return bool(draft.get("values")) or any(k in draft for k in ("zones", "targets", "skipped"))


def masked(view: dict) -> dict:
    """Values as the console sees them: every secret only as {"set": bool}."""
    out = {fid: v for fid, v in view["values"].items() if ss.FIELDS[fid].type != "secret"}
    out.update({fid: {"set": view["values"].get(fid) not in (None, "")}
                for fid, f in ss.FIELDS.items() if f.type == "secret"})
    return out


def section_hash(s: ss.Section, values: dict, zones: list, targets: list) -> str:
    """What a test was run against: when this changes, the test result is out of date."""
    mine = {f.id: values.get(f.id) for f in s.fields}
    if s.kind == "zones":
        mine["zones"] = zones
    if s.kind == "targets":
        mine["targets"] = targets
    return hashlib.sha256(json.dumps(mine, sort_keys=True, default=str).encode()).hexdigest()[:16]


def _in_use(s: ss.Section, values: dict) -> bool:
    """An optional section counts as in use once any field differs from its default."""
    return any(values.get(f.id) not in (None, "", [], False, f.default) for f in s.fields)


def section_status(view: dict) -> dict[str, str]:
    """complete | tested | failed | skipped | missing | optional, per section."""
    out = {}
    for s in ss.SECTIONS:
        if s.kind == "review":
            continue
        test = view["tests"].get(s.id)
        if test and test.get("hash") and test["hash"] != section_hash(s, view["values"], view["zones"], view["targets"]):
            test = None                                   # values changed since: untested again
        visible = [f for f in s.fields if ss.is_shown(f, view["values"])]
        missing = [f.id for f in visible if f.required and view["values"].get(f.id) in (None, "", [])]
        if s.kind == "zones" and not view["zones"]:
            missing.append("zones")
        if s.kind == "targets" and not view["targets"]:
            missing.append("targets")
        if s.id in view["skipped"]:
            out[s.id] = "skipped"
        elif s.optional and not _in_use(s, view["values"]):
            out[s.id] = "optional"
        elif missing:
            out[s.id] = "missing"
        elif test and test.get("ok"):
            out[s.id] = "tested"
        elif test:
            out[s.id] = "failed"
        else:
            out[s.id] = "complete"
    return out


# ============================================================================
# API
# ============================================================================

app = create_service_app(EngineID.SETUP, settings.rexdr_version,
                         health_probe=lambda: {"settings_writable": os.access(settings.settings_dir, os.W_OK)},
                         description="The setup wizard: site settings, connection tests and apply.")


async def provider_admin(principal: Principal = Depends(require_roles(Role.ADMIN))) -> Principal:
    if principal.role is not Role.ADMIN or principal.tenant_id != DEFAULT_TENANT:
        raise HTTPException(status_code=403, detail="Only administrators of the provider organisation can set up REXDR.")
    return principal


class SectionIn(BaseModel):
    values: dict[str, Any] = Field(default_factory=dict)
    clear: list[str] = Field(default_factory=list, description="Secret fields to remove.")
    zones: list[dict] | None = None
    targets: list[dict] | None = None
    skipped: bool = False


def section_fields(s: ss.Section) -> set[str]:
    return {f.id for f in s.fields}


def _section(sid: str) -> ss.Section:
    s = next((s for s in ss.SECTIONS if s.id == sid), None)
    if s is None or s.kind == "review":
        raise HTTPException(status_code=404, detail="No such setup section.")
    return s


def _validated(s: ss.Section, body: SectionIn) -> dict[str, Any]:
    allowed = {f.id for f in s.fields}
    unknown = set(body.values) - allowed
    if unknown:
        raise HTTPException(status_code=422, detail=f"Not part of {s.title}: {', '.join(sorted(unknown))}.")
    problems = {fid: why for fid, v in body.values.items() if (why := ss.validate_value(ss.FIELDS[fid], v))}
    if s.kind == "zones" and body.zones is not None:
        problems.update({f"zone-{i}": p for i, p in enumerate(ss.validate_zones(body.zones))})
    if s.kind == "targets" and body.targets is not None:
        problems.update({f"target-{i}": p for i, p in enumerate(ss.validate_targets(body.targets))})
    if problems:
        raise HTTPException(status_code=422, detail={"message": "Some entries need fixing.", "fields": problems})
    return body.values


@app.get("/state")
async def state(principal: Principal = Depends(provider_admin)) -> dict:
    view = current()
    site = view["site"]
    status = section_status(view)
    # a failed test warns but does not block: the firewall may simply not be open yet
    required_done = all(v in ("tested", "complete", "failed") for k, v in status.items()
                        if not next(s for s in ss.SECTIONS if s.id == k).optional)
    return {**ss.registry(), "values": masked(view), "sources": view["sources"], "zones": view["zones"],
            "targets": view["targets"], "tests": view["tests"], "status": status,
            "pending": _has_edits(view["draft"]), "applied_at": site.get("applied_at"),
            "applied_by": site.get("applied_by"), "completed": bool(site.get("applied_at")) and required_done,
            "ready_to_apply": required_done}


@app.put("/sections/{sid}")
async def save_section(sid: str, body: SectionIn, principal: Principal = Depends(provider_admin)) -> dict:
    s = _section(sid)
    draft = _load(ss.DRAFT_FILE)
    draft.setdefault("values", {})
    skipped = set(draft.get("skipped", _load(ss.SITE_FILE).get("skipped", [])))
    if body.skipped:
        if not s.optional:
            raise HTTPException(status_code=422, detail=f"{s.title} is required and cannot be skipped.")
        skipped.add(sid)
    else:
        values = _validated(s, body)
        for fid, v in values.items():
            if ss.FIELDS[fid].type == "secret" and v in (None, ""):
                continue                          # blank secret: keep what is stored
            draft["values"][fid] = v
        for fid in body.clear:
            if fid in section_fields(s) and ss.FIELDS[fid].type == "secret":
                draft["values"][fid] = ""
        if s.kind == "zones" and body.zones is not None:
            draft["zones"] = body.zones
        if s.kind == "targets" and body.targets is not None:
            draft["targets"] = body.targets
        skipped.discard(sid)
    draft["skipped"] = sorted(skipped)
    draft["updated_at"], draft["updated_by"] = _now(), principal.username
    _save(ss.DRAFT_FILE, draft)
    return await state(principal)


@app.post("/sections/{sid}/test")
async def test_section(sid: str, body: SectionIn, principal: Principal = Depends(provider_admin)) -> dict:
    s = _section(sid)
    probe = probes.PROBES.get(sid)
    if probe is None:
        raise HTTPException(status_code=400, detail=f"{s.title} has no live test; it is checked when you save.")
    view = current()
    values = dict(view["values"])           # saved secrets are used server-side, never sent to the console
    for fid, v in body.values.items():
        if fid in section_fields(s) and not (ss.FIELDS[fid].type == "secret" and v in (None, "")):
            values[fid] = v
    zones = body.zones if body.zones is not None else view["zones"]
    targets = body.targets if body.targets is not None else view["targets"]
    try:
        outcome = await asyncio.wait_for(probe(values, zone_list=zones, target_list=targets), timeout=90)
    except asyncio.TimeoutError:
        outcome = probes.result([probes.check(s.title, False, "The test took longer than 90 seconds.")], "")
    draft = _load(ss.DRAFT_FILE)
    draft.setdefault("tests", {})[sid] = {"ok": outcome["ok"], "summary": outcome["summary"], "at": _now(),
                                          "by": principal.username,
                                          "hash": section_hash(s, values, zones, targets)}
    _save(ss.DRAFT_FILE, draft)
    return outcome


@app.post("/apply")
async def apply(principal: Principal = Depends(provider_admin)) -> dict:
    view = current()
    status = section_status(view)
    blocking = [s.title for s in ss.SECTIONS if s.kind != "review" and not s.optional
                and status.get(s.id) == "missing"]
    if blocking:
        raise HTTPException(status_code=422, detail=f"Finish these first: {', '.join(blocking)}.")
    old_site = view["site"]
    before = {e: ss.fingerprint(e, settings.settings_dir) for e in RESTARTABLE}
    # what the wizard shows is what applies: .env and default values become explicit, and a value
    # removed in the wizard is kept as "" so the services blank it rather than fall back to .env
    values = {k: v for k, v in view["values"].items()
              if v not in (None, "", []) or (v == "" and view["sources"].get(k) in ("draft", "applied"))}
    changed = sorted(k for k in set(values) | set(old_site.get("values") or {})
                     if values.get(k) != (old_site.get("values") or {}).get(k))
    site = {"values": values, "zones": view["zones"], "targets": view["targets"], "tests": view["tests"],
            "skipped": view["skipped"], "applied_at": _now(), "applied_by": principal.username,
            "version": int(old_site.get("version") or 0) + 1}
    if view["zones"]:
        ss.write_private(settings.settings_dir / ss.ZONES_FILE, ss.zones_yaml(view["zones"]))
    if view["targets"]:
        ss.write_private(settings.settings_dir / ss.TARGETS_FILE, ss.targets_yaml(view["targets"]))
    _save(ss.SITE_FILE, site)
    (settings.settings_dir / ss.DRAFT_FILE).unlink(missing_ok=True)
    restarting = [e for e in RESTARTABLE if ss.fingerprint(e, settings.settings_dir) != before[e]]
    try:
        await vault.record("configuration_change", "site-settings", {
            "version": site["version"], "changed": [{"field": k, "section": ss.SECTION_OF.get(k),
                                                    "secret": ss.FIELDS.get(k) and ss.FIELDS[k].type == "secret"}
                                                   for k in changed],
            "zones": len(view["zones"]), "targets": len(view["targets"]), "restarting": restarting},
            control_ids=["ISO27001:A.8.9"], actor=principal.username)
    except Exception:
        logger.exception("Could not record the configuration change in the vault (it is spooled for retry).")
    logger.info("Setup applied by %s: %d fields changed; restarting %s", principal.username, len(changed),
                ", ".join(restarting) or "nothing")
    return {"applied": True, "version": site["version"], "changed": changed, "restarting": restarting}


@app.post("/discard")
async def discard(principal: Principal = Depends(provider_admin)) -> dict:
    (settings.settings_dir / ss.DRAFT_FILE).unlink(missing_ok=True)
    return await state(principal)


@app.get("/interfaces")
async def list_interfaces(principal: Principal = Depends(provider_admin)) -> dict:
    try:
        return await probes.interfaces()
    except httpx.HTTPError as e:
        raise HTTPException(status_code=502, detail=f"The network flow engine did not answer ({type(e).__name__}).")


@app.get("/services")
async def services(principal: Principal = Depends(provider_admin)) -> dict:
    async def one(name: str, base: str) -> dict:
        try:
            async with httpx.AsyncClient(timeout=4.0) as client:
                r = await client.get(f"{base}/health")
            body = r.json() if r.status_code == 200 else {}
            return {"service": name, "healthy": r.status_code == 200 and body.get("status") in ("healthy", "ok", None)}
        except (httpx.HTTPError, ValueError):
            return {"service": name, "healthy": False}
    results = await asyncio.gather(*(one(n, u) for n, u in sorted(SERVICE_URLS.items())))
    return {"services": list(results), "checked_at": _now()}


@app.post("/token")
async def token(principal: Principal = Depends(provider_admin)) -> dict:
    return {"token": secrets.token_urlsafe(36)}


if __name__ == "__main__":
    uvicorn.run(app, host=settings.api_host, port=settings.api_port, log_level=settings.log_level.lower())
