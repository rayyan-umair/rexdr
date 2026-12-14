"""
rexdr_core
site_settings.py - Site settings made in the setup wizard, and how they apply

Author  : Rayyan Umair
Date    : 2026-12-13
Updated : 2026-12-14 - A value removed in the wizard is exported as blank, so
          it no longer falls back to the .env value; unused Draft removed.
Purpose : One definition of every setting an installer can enter in the
          console's setup wizard: its label and help text, how it is
          validated, which environment variable it becomes, and which
          services receive it. The setup service, the console and every
          engine read this same registry, so a field cannot be shown in
          one place and missed in another.

          How settings reach services
          ---------------------------
          The setup service writes /settings/site.json (and zones.yaml and
          targets.yaml next to it) on a volume every service mounts read-only.
          When rexdr_core is imported - before any engine builds its settings
          object - apply_site_settings() copies the values meant for this
          service (ENGINE_ID) into os.environ, overriding .env. Settings for
          one service never leak into another: the validation lab's
          account, for instance, reaches only the validation service.

          How changes take effect
          -----------------------
          watch_site_settings() compares a fingerprint of "what this service
          would receive" every few seconds. When an applied change alters
          it, the process exits cleanly and the container's restart policy
          starts it again with the new values. Services a change does not
          concern keep running.

          Secrets are stored in site.json in plain text, readable only by
          the service account (mode 600) on a volume no person mounts:
          the same protection the installer's .env file has. They are never
          returned to the console once saved.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Every setting has one home, and every service knows its own."

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import os
import re
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

logger = logging.getLogger(__name__)

SETTINGS_DIR_ENV = "REXDR_SETTINGS_DIR"
DEFAULT_SETTINGS_DIR = "/settings"
SITE_FILE = "site.json"
DRAFT_FILE = "draft.json"
ZONES_FILE = "zones.yaml"
TARGETS_FILE = "targets.yaml"

# Services that read the zone and Windows-target files.
ZONE_READERS = {"network_flow", "dns", "siem", "asset_discovery", "vulnerability", "assurance", "windows_event",
                "identity", "response"}
TARGET_READERS = {"windows_event", "identity", "asset_discovery", "assurance"}


def settings_dir() -> Path:
    return Path(os.environ.get(SETTINGS_DIR_ENV, DEFAULT_SETTINGS_DIR))


# ============================================================================
# The registry
# ============================================================================

FieldType = str   # text | secret | number | bool | choice | multichoice | url | list | keyvalue


@dataclass(frozen=True)
class SettingField:
    id: str
    label: str
    type: FieldType
    env: str | None = None                       # the variable it becomes (None: derived, see to_env)
    services: frozenset[str] | None = None       # None: every service
    help: str = ""
    placeholder: str = ""
    choices: tuple[tuple[str, str], ...] = ()    # (value, label)
    required: bool = False
    default: Any = None
    min: int | None = None
    max: int | None = None
    http_ok: bool = False                        # url fields: allow http:// (self-hosted, internal)
    derived: bool = False                        # to_env also runs when blank (derives from other fields)
    env_source: str | None = None                # name in the installer's .env, when it differs from env
    show_if: tuple[str, tuple[Any, ...] | None] | None = None   # (field, values): shown when that field is
                                                 # one of values; values None means "is set / switched on"
    to_env: Callable[[Any, dict], dict[str, str]] | None = None   # value, all values -> env pairs

    def public(self) -> dict:
        return {k: v for k, v in {
            "id": self.id, "label": self.label, "type": self.type, "help": self.help,
            "placeholder": self.placeholder, "required": self.required, "default": self.default,
            "choices": [{"value": v, "label": lbl} for v, lbl in self.choices] or None,
            "min": self.min, "max": self.max, "env": self.env,
            "show_if": {"field": self.show_if[0], "in": list(self.show_if[1]) if self.show_if[1] else None}
            if self.show_if else None,
        }.items() if v not in (None, "", ())}


@dataclass(frozen=True)
class Section:
    id: str
    title: str
    summary: str
    fields: tuple[SettingField, ...] = ()
    optional: bool = False
    testable: bool = True
    kind: str = "fields"          # fields | zones | targets | review

    def public(self) -> dict:
        return {"id": self.id, "title": self.title, "summary": self.summary, "optional": self.optional,
                "testable": self.testable, "kind": self.kind, "fields": [f.public() for f in self.fields]}


def _svc(*names: str) -> frozenset[str]:
    return frozenset(names)


def _bool(v: Any) -> str:
    return "true" if v in (True, "true", "1", 1, "yes", "on") else "false"


def _json_list(v: Any) -> str:
    items = v if isinstance(v, list) else [s.strip() for s in str(v).split(",")]
    return json.dumps([s for s in items if s])


def _winrm_transport(v: Any, _all: dict) -> dict[str, str]:
    https = _bool(v) == "true"
    return {"WINRM_USE_SSL": _bool(https), "WINRM_PORT": "5986" if https else "5985"}


def _ldap_transport(v: Any, _all: dict) -> dict[str, str]:
    ldaps = _bool(v) == "true"
    return {"LDAP_USE_SSL": _bool(ldaps), "LDAP_PORT": "636" if ldaps else "389"}


def _base_dn(v: Any, values: dict) -> dict[str, str]:
    if v:
        return {"LDAP_BASE_DN": str(v)}
    domain = str(values.get("ad_domain") or "").strip(".")
    return {"LDAP_BASE_DN": ",".join(f"DC={p}" for p in domain.split(".") if p)} if domain else {}


def _redirect(v: Any, values: dict) -> dict[str, str]:
    if v:
        return {"OIDC_REDIRECT_URI": str(v)}
    base = str(values.get("public_url") or "").rstrip("/")
    return {"OIDC_REDIRECT_URI": f"{base}/api/gateway/sso/callback"} if base else {}


ROLES = (("admin", "Administrator"), ("grc", "GRC lead"), ("responder", "Responder"),
         ("analyst", "Analyst"), ("auditor", "Auditor"), ("viewer", "Viewer"))

WINDOWS = _svc("windows_event", "identity")
F = SettingField

SECTIONS: tuple[Section, ...] = (
    Section("organisation", "Organisation", "Who this installation belongs to and what it reports against.", (
        F("organisation_name", "Organisation name", "text", "ORGANISATION_NAME", _svc("assurance"), required=True,
          help="Printed on reports and evidence packs.", placeholder="Maple Credit Union"),
        F("currency", "Currency for risk figures", "choice", "CURRENCY", _svc("assurance"), default="USD",
          choices=(("USD", "US dollar"), ("CAD", "Canadian dollar"), ("EUR", "Euro"), ("GBP", "Pound sterling"),
                   ("AUD", "Australian dollar"), ("INR", "Indian rupee"), ("PKR", "Pakistani rupee"),
                   ("AED", "UAE dirham"))),
        F("frameworks", "Frameworks", "multichoice", "ENABLED_FRAMEWORKS", _svc("assurance"),
          default=["ISO27001", "CSF"], to_env=lambda v, _a: {"ENABLED_FRAMEWORKS": _json_list(v)},
          choices=(("ISO27001", "ISO/IEC 27001:2022"), ("CSF", "NIST Cybersecurity Framework 2.0")),
          help="Controls are tested and reported for the frameworks chosen here."),
        F("public_url", "Console address", "url", "PUBLIC_URL", _svc("integrations", "gateway"), required=True,
          placeholder="https://rexdr.company.com",
          help="The address people use to reach REXDR. Used in alert links and single sign-on."),
    ), testable=False),

    Section("zones", "Network zones", "The segments of the network and their address ranges. Every flow, device and "
            "alert is placed in one of these.", kind="zones"),

    Section("capture", "Traffic capture", "The network card that receives the mirror copy of traffic from the core "
            "switch (SPAN port or TAP).", (
        F("capture_interface", "Capture network card", "choice", "CAPTURE_INTERFACE", _svc("network_flow", "dns"),
          required=True, help="Pick the card connected to the switch's mirror port. Test shows live packet counts, "
          "so you can see which card is receiving traffic."),
    )),

    Section("windows", "Windows and Active Directory", "The service account REXDR uses to read Windows event logs "
            "and, during an approved incident, to disable an account.", (
        F("ad_domain", "Active Directory domain", "text", "LDAP_DOMAIN", _svc("identity"), required=True,
          placeholder="corp.example.com"),
        F("ad_base_dn", "Search base", "text", None, _svc("identity"), to_env=_base_dn, derived=True,
          placeholder="DC=corp,DC=example,DC=com", help="Leave blank to derive it from the domain."),
        F("winrm_username", "Service account", "text", "WINRM_USERNAME", WINDOWS, required=True,
          placeholder="svc-rexdr", help="A dedicated account in Event Log Readers and Remote Management Users. "
          "Never a Domain Admin."),
        F("winrm_password", "Password", "secret", "WINRM_PASSWORD", WINDOWS, required=True),
        F("winrm_https", "Use HTTPS for WinRM (port 5986)", "bool", None, WINDOWS, default=False,
          to_env=_winrm_transport, help="Recommended where the servers have WinRM HTTPS listeners."),
        F("ldaps", "Use LDAPS (port 636)", "bool", None, _svc("identity"), default=True, to_env=_ldap_transport,
          help="Encrypts the directory connection. The account's password travels over it."),
    ), kind="targets"),

    Section("discovery", "Device discovery", "How often REXDR scans the zones to list every device and its services.", (
        F("scan_interval_minutes", "Scan every (minutes)", "number", "SCAN_INTERVAL_MINUTES", _svc("asset_discovery"),
          default=60, min=15, max=1440),
        F("scan_speed", "Scan speed", "choice", "SCAN_TIMING_TEMPLATE", _svc("asset_discovery"), default="T3",
          choices=(("T2", "Polite: slowest, least noticeable"), ("T3", "Normal"), ("T4", "Aggressive: fastest")),
          help="Tell the network team before the first scan, so firewalls do not block or report it."),
    ), testable=False),

    Section("cloud", "Cloud services", "Read-only access to Microsoft Entra ID, AWS and Kubernetes audit logs.", (
        F("entra_tenant_id", "Entra tenant ID", "text", "ENTRA_TENANT_ID", _svc("cloud_sources"),
          placeholder="00000000-0000-0000-0000-000000000000"),
        F("entra_client_id", "Entra application (client) ID", "text", "ENTRA_CLIENT_ID", _svc("cloud_sources"),
          help="An app registration with AuditLog.Read.All, Directory.Read.All and UserAuthenticationMethod.Read.All "
               "application permissions, admin-consented."),
        F("entra_client_secret", "Entra client secret", "secret", "ENTRA_CLIENT_SECRET", _svc("cloud_sources")),
        F("aws_enabled", "Read AWS CloudTrail", "bool", "AWS_ENABLED", _svc("cloud_sources"), default=False,
          to_env=lambda v, _a: {"AWS_ENABLED": _bool(v)}),
        F("aws_regions", "AWS regions", "list", "AWS_REGIONS", _svc("cloud_sources"), default=["us-east-1"],
          to_env=lambda v, _a: {"AWS_REGIONS": _json_list(v)}, placeholder="us-east-1, ca-central-1", show_if=("aws_enabled", None)),
        F("aws_access_key_id", "AWS access key ID", "text", "AWS_ACCESS_KEY_ID", _svc("cloud_sources"),
          help="A read-only IAM user allowed cloudtrail:LookupEvents, DescribeTrails and GetTrailStatus.", show_if=("aws_enabled", None)),
        F("aws_secret_access_key", "AWS secret access key", "secret", "AWS_SECRET_ACCESS_KEY", _svc("cloud_sources"), show_if=("aws_enabled", None)),
        F("k8s_webhook_token", "Kubernetes audit webhook token", "secret", "K8S_WEBHOOK_TOKEN", _svc("cloud_sources"),
          help="The bearer token your API server sends to <console address>/ingest/k8s-audit. Use Generate."),
    ), optional=True),

    Section("intel", "Threat intelligence and vulnerabilities", "Feeds of known-bad addresses and the vulnerability "
            "database REXDR checks software against.", (
        F("nvd_api_key", "NVD API key", "secret", "NVD_API_KEY", _svc("vulnerability"),
          help="Free from nvd.nist.gov. Without it, vulnerability updates are rate-limited and slow."),
        F("abusech_auth_key", "abuse.ch Auth-Key", "secret", "ABUSECH_AUTH_KEY", _svc("intel"),
          help="Free from auth.abuse.ch. Some feeds require it."),
        F("misp_url", "MISP address", "url", "MISP_URL", _svc("intel"), http_ok=True,
          placeholder="https://misp.company.com"),
        F("misp_api_key", "MISP API key", "secret", "MISP_API_KEY", _svc("intel")),
        F("opencti_url", "OpenCTI address", "url", "OPENCTI_URL", _svc("intel"), http_ok=True),
        F("opencti_token", "OpenCTI token", "secret", "OPENCTI_TOKEN", _svc("intel")),
    ), optional=True),

    Section("ai", "AI assistant", "The language model behind the assistant, detection explanations and the auditor "
            "simulator. Everything it produces is a draft for a person to review. With a cloud provider, the text of "
            "each question and the records it is about leave the site; Ollama or your own endpoint keeps them in.", (
        F("ai_provider", "Provider", "choice", "AI_PROVIDER", None, default="",
          choices=(("", "None: AI features off"), ("anthropic", "Anthropic (Claude)"), ("openai", "OpenAI"),
                   ("gemini", "Google Gemini"), ("groq", "Groq"), ("ollama", "Ollama, self-hosted"),
                   ("openai_compatible", "Your own endpoint (OpenAI-compatible)"))),
        F("ai_base_url", "Address", "url", "AI_BASE_URL", None, http_ok=True,
          placeholder="https://ai-gateway.example.com/v1",
          help="Required for Ollama and your own endpoint (Azure OpenAI, LiteLLM, vLLM and similar). For a cloud "
               "provider, fill it in only to go through a company proxy.",
          show_if=("ai_provider", None)),
        F("ai_api_key", "API key", "secret", "AI_API_KEY", None,
          help="Kept on the REXDR server and never shown again. Your own endpoint may not need one.",
          show_if=("ai_provider", ("anthropic", "openai", "gemini", "groq", "openai_compatible"))),
        F("ai_model", "Model", "text", "AI_MODEL", None,
          help="Leave blank for the provider's default. Test lists the models your key can use.",
          show_if=("ai_provider", None)),
    ), optional=True),

    Section("sso", "Single sign-on", "Let people sign in with the company directory (Entra ID, Okta or any OpenID "
            "Connect provider) instead of REXDR passwords.", (
        F("oidc_enabled", "Turn on single sign-on", "bool", "OIDC_ENABLED", _svc("gateway"), default=False,
          to_env=lambda v, _a: {"OIDC_ENABLED": _bool(v)}),
        F("oidc_issuer", "Issuer address", "url", "OIDC_ISSUER", _svc("gateway"),
          placeholder="https://login.microsoftonline.com/<tenant-id>/v2.0", show_if=("oidc_enabled", None)),
        F("oidc_client_id", "Client ID", "text", "OIDC_CLIENT_ID", _svc("gateway"), show_if=("oidc_enabled", None)),
        F("oidc_client_secret", "Client secret", "secret", "OIDC_CLIENT_SECRET", _svc("gateway"), show_if=("oidc_enabled", None)),
        F("oidc_redirect_uri", "Redirect address", "url", None, _svc("gateway"), to_env=_redirect, derived=True,
          help="Register this with your provider. Leave blank to use <console address>/api/gateway/sso/callback.", show_if=("oidc_enabled", None)),
        F("oidc_role_claim", "Claim holding groups", "text", "OIDC_ROLE_CLAIM", _svc("gateway"), default="groups", show_if=("oidc_enabled", None)),
        F("oidc_role_map", "Group to role", "keyvalue", "OIDC_ROLE_MAP", _svc("gateway"),
          to_env=lambda v, _a: {"OIDC_ROLE_MAP": json.dumps(v or {})}, choices=ROLES,
          help="Directory group names (or IDs) and the REXDR role each one gets.", show_if=("oidc_enabled", None)),
        F("oidc_default_role", "Role for everyone else", "choice", "OIDC_DEFAULT_ROLE", _svc("gateway"),
          default="viewer", choices=ROLES, show_if=("oidc_enabled", None)),
    ), optional=True),

    Section("validation", "Detection validation", "Harmless emulated attacks that prove each detection still fires. "
            "Run only against a lab, never production machines.", (
        F("emulation_enabled", "Run emulations", "bool", "EMULATION_ENABLED", _svc("validation"), default=False,
          env_source="VALIDATION_EMULATION_ENABLED",
          to_env=lambda v, _a: {"EMULATION_ENABLED": _bool(v)}),
        F("lab_username", "Lab account", "text", "WINRM_USERNAME", _svc("validation"),
          env_source="VALIDATION_WINRM_USERNAME",
          help="An account that exists only in the lab hosts listed in config/validation/lab.yaml.", show_if=("emulation_enabled", None)),
        F("lab_password", "Lab account password", "secret", "WINRM_PASSWORD", _svc("validation"),
          env_source="VALIDATION_WINRM_PASSWORD", show_if=("emulation_enabled", None)),
    ), optional=True, testable=False),

    Section("review", "Review and apply", "Check every section, then apply. Only the services whose settings "
            "changed restart, for a few seconds each.", kind="review", testable=False),
)

FIELDS: dict[str, SettingField] = {f.id: f for s in SECTIONS for f in s.fields}
SECTION_OF: dict[str, str] = {f.id: s.id for s in SECTIONS for f in s.fields}

ZONE_KINDS = (("servers", "Servers"), ("staff", "Staff devices"), ("dmz", "Public-facing (DMZ)"),
              ("guest", "Guest or untrusted"), ("ot", "Operational technology"), ("other", "Other"))
TARGET_ROLES = (("domain_controller", "Domain controller"), ("server", "Server"), ("workstation", "Workstation"))


def is_shown(f: SettingField, values: dict) -> bool:
    """Whether a field applies, given the others (a hidden field is neither required nor exported)."""
    if not f.show_if:
        return True
    current = values.get(f.show_if[0])
    return bool(current) if f.show_if[1] is None else current in f.show_if[1]


def registry() -> dict:
    """The registry as the console renders it."""
    return {"sections": [s.public() for s in SECTIONS],
            "zone_kinds": [{"value": v, "label": lbl} for v, lbl in ZONE_KINDS],
            "target_roles": [{"value": v, "label": lbl} for v, lbl in TARGET_ROLES]}


# ============================================================================
# Validation
# ============================================================================

_SLUG = re.compile(r"^[a-z0-9_]{2,40}$")


def validate_value(f: SettingField, value: Any) -> str | None:
    """Return a reason the value is unacceptable, or None."""
    if value in (None, "", []):
        return None
    if f.type in ("text", "secret") and (not isinstance(value, str) or len(value) > 4096 or "\n" in value):
        return "Enter a single line of text."
    if f.type == "number":
        try:
            n = int(value)
        except (TypeError, ValueError):
            return "Enter a whole number."
        if (f.min is not None and n < f.min) or (f.max is not None and n > f.max):
            return f"Enter a number from {f.min} to {f.max}."
    if f.type == "bool" and value not in (True, False):
        return "Choose on or off."
    if f.type == "choice" and f.choices and f.id != "capture_interface" and value not in {c[0] for c in f.choices}:
        return "Choose one of the options."
    if f.type == "multichoice" and (not isinstance(value, list) or not set(value) <= {c[0] for c in f.choices}):
        return "Choose from the options."
    if f.type == "url":
        if not isinstance(value, str) or not re.match(r"^https?://[^\s/]+", value):
            return "Enter a full address starting with https://."
        if value.startswith("http://") and not f.http_ok:
            return "Use https:// for this address."
    if f.type == "list" and not isinstance(value, (list, str)):
        return "Enter values separated by commas."
    if f.type == "keyvalue":
        if not isinstance(value, dict) or not all(isinstance(k, str) and k for k in value):
            return "Each row needs a group name."
        if f.choices and not set(value.values()) <= {c[0] for c in f.choices}:
            return "Choose a role for every group."
    if f.id == "capture_interface" and not re.match(r"^[A-Za-z0-9_.:@-]{1,32}$", str(value)):
        return "That is not a network card name."
    return None


def validate_zones(zones: list[dict]) -> list[str]:
    problems, seen, nets = [], set(), []
    for i, z in enumerate(zones, 1):
        zid = str(z.get("zone_id", "")).strip()
        if not _SLUG.match(zid):
            problems.append(f"Zone {i}: the ID must be 2-40 lower-case letters, digits or underscores.")
        elif zid in seen:
            problems.append(f"Zone {i}: the ID '{zid}' is used twice.")
        seen.add(zid)
        try:
            net = ipaddress.ip_network(str(z.get("cidr", "")).strip(), strict=False)
        except ValueError:
            problems.append(f"Zone {i}: '{z.get('cidr')}' is not an address range like 10.10.1.0/24.")
            continue
        for other_id, other in nets:
            if net.overlaps(other):
                problems.append(f"Zone {i}: {net} overlaps zone '{other_id}' ({other}).")
        nets.append((zid, net))
        if z.get("kind") and z["kind"] not in {k for k, _ in ZONE_KINDS}:
            problems.append(f"Zone {i}: choose a zone type.")
    return problems


def validate_targets(targets: list[dict]) -> list[str]:
    problems, names = [], set()
    for i, t in enumerate(targets, 1):
        name = str(t.get("name", "")).strip()
        if not re.match(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$", name):
            problems.append(f"Server {i}: enter its host name, for example DC01.")
        elif name.upper() in names:
            problems.append(f"Server {i}: '{name}' is listed twice.")
        names.add(name.upper())
        try:
            ipaddress.ip_address(str(t.get("ip", "")).strip())
        except ValueError:
            problems.append(f"Server {i}: '{t.get('ip')}' is not an IP address.")
        if t.get("role") and t["role"] not in {r for r, _ in TARGET_ROLES}:
            problems.append(f"Server {i}: choose its role.")
    return problems


# ============================================================================
# Turning saved values into environment and files
# ============================================================================


def env_for(values: dict, engine_id: str | None) -> dict[str, str]:
    """The environment variables a service receives from these values."""
    out: dict[str, str] = {}
    for fid, f in FIELDS.items():
        value = values.get(fid)
        if value == "" and fid in values and f.env and not f.to_env:
            if f.services is None or engine_id in f.services:
                out[f.env] = ""                   # removed in the wizard: blank out any .env value too
            continue
        if value in (None, "", []) and not (f.derived and f.to_env):
            continue
        if f.services is not None and engine_id not in f.services:
            continue
        if not is_shown(f, values):               # e.g. AWS keys left behind after AWS was switched off
            continue
        if f.to_env:
            out.update(f.to_env(value, values))
        elif f.env:
            out[f.env] = (_bool(value) if f.type == "bool" else _json_list(value) if f.type in ("list", "multichoice")
                          else json.dumps(value) if f.type == "keyvalue" else str(value))
    return out


def zones_yaml(zones: list[dict]) -> str:
    import yaml
    body = [{"zone_id": z["zone_id"].strip(), "display_name": (z.get("display_name") or z["zone_id"]).strip(),
             "cidr": str(ipaddress.ip_network(z["cidr"].strip(), strict=False)),
             "is_trusted": z.get("kind") not in ("guest", "dmz", "other"),
             "is_critical": z.get("kind") in ("servers", "dmz", "ot"), "kind": z.get("kind") or "other"}
            for z in zones]
    return "# Written by the REXDR setup wizard. Edit it there, not here.\n" + yaml.safe_dump(
        {"zones": body}, sort_keys=False)


def targets_yaml(targets: list[dict]) -> str:
    import yaml
    body = [{"name": t["name"].strip(), "ip": t["ip"].strip(), "role": t.get("role") or "server", "method": "winrm",
             "credentials": "service_account", "logs": ["Security", "System", "Application"],
             "priority": "critical" if t.get("role") == "domain_controller" else "high",
             "enabled": bool(t.get("enabled", True))} for t in targets]
    return "# Written by the REXDR setup wizard. Edit it there, not here.\n" + yaml.safe_dump(
        {"targets": body}, sort_keys=False)


def read_json(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def write_private(path: Path, text: str) -> None:
    """Write a file only the service account can read, atomically."""
    tmp = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(tmp, path)


def _file_env(directory: Path, engine_id: str | None) -> dict[str, str]:
    """Point readers at the wizard's zone and target files once they exist."""
    out: dict[str, str] = {}
    if (directory / ZONES_FILE).exists() and (engine_id is None or engine_id in ZONE_READERS):
        out["ZONES_CONFIG_PATH"] = str(directory / ZONES_FILE)
    if (directory / TARGETS_FILE).exists() and (engine_id is None or engine_id in TARGET_READERS):
        path = str(directory / TARGETS_FILE)
        out.update({"WINRM_TARGETS_PATH": path, "SCAN_TARGETS_PATH": path, "TARGETS_CONFIG_PATH": path})
    return out


def fingerprint(engine_id: str | None, directory: Path | None = None) -> str:
    """What this service would receive now - its env and the files it reads."""
    directory = directory or settings_dir()
    site = read_json(directory / SITE_FILE)
    parts = [json.dumps(env_for(site.get("values") or {}, engine_id), sort_keys=True),
             json.dumps(_file_env(directory, engine_id), sort_keys=True)]
    for name, readers in ((ZONES_FILE, ZONE_READERS), (TARGETS_FILE, TARGET_READERS)):
        if engine_id is None or engine_id in readers:
            try:
                parts.append((directory / name).read_text(encoding="utf-8"))
            except OSError:
                parts.append("")
    return hashlib.sha256("\n".join(parts).encode()).hexdigest()


def apply_site_settings(engine_id: str | None = None, directory: Path | None = None) -> dict[str, str]:
    """Copy this service's saved settings into os.environ. Returns what was set (names only matter)."""
    directory = directory or settings_dir()
    engine_id = engine_id or os.environ.get("ENGINE_ID")
    has_files = (directory / SITE_FILE).exists() or (directory / ZONES_FILE).exists()
    if not engine_id or not has_files:
        return {}
    site = read_json(directory / SITE_FILE)
    env = {**env_for(site.get("values") or {}, engine_id), **_file_env(directory, engine_id)}
    os.environ.update(env)
    if env:
        logger.info("Site settings applied for %s: %s", engine_id, ", ".join(sorted(env)))
    return env


def watch_site_settings(engine_id: str | None = None, interval: float = 5.0,
                        on_change: Callable[[], None] | None = None) -> threading.Thread | None:
    """Restart this service (exit; the container restarts it) when its settings change."""
    engine_id = engine_id or os.environ.get("ENGINE_ID")
    directory = settings_dir()
    if not engine_id or not directory.is_dir():
        return None
    start = fingerprint(engine_id, directory)

    def _loop() -> None:
        while True:
            time.sleep(interval)
            try:
                if fingerprint(engine_id, directory) != start:
                    logger.warning("Site settings for %s changed; restarting to apply them.", engine_id)
                    (on_change or (lambda: os._exit(0)))()
                    return
            except Exception:   # a half-written file is retried next round
                logger.debug("Settings check failed", exc_info=True)

    thread = threading.Thread(target=_loop, name="site-settings-watch", daemon=True)
    thread.start()
    return thread


def bootstrap() -> None:
    """Called once when rexdr_core is imported inside a service."""
    if os.environ.get("REXDR_SETTINGS_DISABLED") == "1" or not os.environ.get("ENGINE_ID"):
        return
    try:
        apply_site_settings()
        if os.environ.get("ENGINE_ID") != "setup":
            watch_site_settings()
    except Exception:   # never stop a service from starting over its settings file
        logger.exception("Could not apply site settings; starting with .env values only.")
