"""
rexdr - Setup
probes.py - The setup wizard's "Test connection" checks

Author  : Rayyan Umair
Date    : 2026-12-13
Updated : 2026-12-14 - An account typed as DOMAIN\\name now signs in to the
          directory as name@domain; an unexpected Entra answer is explained.
Purpose : One check per wizard section. Each one does the smallest real
          thing the installation will later depend on - signs in to a
          Windows server and reads one Security event, binds to the
          directory, fetches one sign-in record from Entra ID, asks the AI
          provider for one word - and explains a failure in terms of what
          to change: "Access denied reading the Security log: add the
          account to Event Log Readers", not a stack trace.

          Every check is read-only and bounded in time. Results look like:
              {"ok": bool, "summary": str,
               "checks": [{"name": str, "ok": bool, "detail": str}]}
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import asyncio
import os
import socket
from typing import Any

# -- Third Party -------------------------------------------------------------
import httpx

# -- Internal ----------------------------------------------------------------
from rexdr_core.accounts import directory_user, winrm_user
from rexdr_core.ai_client import NEEDS_ADDRESS, NEEDS_KEY, AIClient
from rexdr_core.security import internal_headers
from rexdr_core.site_settings import validate_targets, validate_zones

TIMEOUT = httpx.Timeout(12.0, connect=6.0)
NETWORK_FLOW_URL = os.environ.get("NETWORK_FLOW_URL", "http://host.docker.internal:8001")


def check(name: str, ok: bool, detail: str) -> dict:
    return {"name": name, "ok": ok, "detail": detail}


def result(checks: list[dict], when_ok: str, when_failed: str | None = None) -> dict:
    ok = bool(checks) and all(c["ok"] for c in checks)
    failed = sum(not c["ok"] for c in checks)
    return {"ok": ok, "checks": checks,
            "summary": when_ok if ok else (when_failed or f"{failed} of {len(checks)} checks failed.")}


def _missing(values: dict, *ids: str) -> list[str]:
    return [i for i in ids if not values.get(i)]


# ============================================================================
# Network zones and capture
# ============================================================================


async def zones(values: dict, zone_list: list[dict], **_: Any) -> dict:
    if not zone_list:
        return result([check("Zones", False, "Add at least one zone.")], "")
    problems = validate_zones(zone_list)
    checks = [check(f"{z.get('display_name') or z.get('zone_id')}", True, str(z.get("cidr"))) for z in zone_list]
    checks += [check("Problem", False, p) for p in problems]
    return result(checks, f"{len(zone_list)} zones, no overlaps.")


async def interfaces() -> dict:
    async with httpx.AsyncClient(timeout=TIMEOUT) as client:
        r = await client.get(f"{NETWORK_FLOW_URL}/interfaces", headers=internal_headers("setup"))
        r.raise_for_status()
        return r.json()


async def capture(values: dict, **_: Any) -> dict:
    card = values.get("capture_interface")
    if not card:
        return result([check("Capture card", False, "Choose the card connected to the mirror port.")], "")
    try:
        first = {i["name"]: i for i in (await interfaces())["interfaces"]}
        await asyncio.sleep(3)
        second = {i["name"]: i for i in (await interfaces())["interfaces"]}
    except (httpx.HTTPError, KeyError, ValueError) as e:
        return result([check("Network flow engine", False, f"Could not ask it for the server's cards ({e}).")], "")
    checks = []
    for name in sorted(second):
        delta = second[name]["rx_packets"] - first.get(name, second[name])["rx_packets"]
        rate = round(delta / 3)
        chosen = name == card
        detail = f"{rate} packets a second, link {second[name]['state'] or 'unknown'}"
        if chosen:
            checks.insert(0, check(f"{name} (chosen)", rate > 0,
                                   detail if rate > 0 else f"{detail}. No traffic: check the SPAN port or TAP "
                                   "is connected to this card and the switch session is active."))
        else:
            checks.append(check(name, True, detail))
    if card not in second:
        checks.insert(0, check(card, False, "This server has no card by that name."))
    return {**result(checks[:1], f"{card} is receiving traffic."), "checks": checks}


# ============================================================================
# Windows and Active Directory
# ============================================================================


def _tcp(ip: str, port: int) -> str | None:
    try:
        with socket.create_connection((ip, port), timeout=4):
            return None
    except OSError as e:
        return str(e)


def _winrm(ip: str, port: int, https: bool, user: str, password: str) -> tuple[bool, str]:
    import winrm   # pywinrm, imported here so the service starts without it in tests
    from winrm.exceptions import InvalidCredentialsError, WinRMTransportError
    url = f"{'https' if https else 'http'}://{ip}:{port}/wsman"
    try:
        session = winrm.Session(url, auth=(user, password), transport="ntlm",
                                server_cert_validation="ignore", operation_timeout_sec=10, read_timeout_sec=15)
        r = session.run_ps("Get-WinEvent -LogName Security -MaxEvents 1 | Select-Object -ExpandProperty TimeCreated")
    except InvalidCredentialsError:
        return False, "Sign-in refused: check the account name and password."
    except WinRMTransportError as e:
        return False, f"WinRM answered with an error ({e}). Is WinRM enabled for remote management?"
    except Exception as e:   # pywinrm raises requests' errors for network problems
        return False, f"No WinRM answer ({type(e).__name__}). Check WinRM is on and the firewall allows REXDR."
    err = r.std_err.decode(errors="replace")
    if r.status_code != 0:
        if "unauthorized" in err.lower() or "access" in err.lower():
            return False, "Signed in, but the Security log is denied: add the account to Event Log Readers."
        return False, "Signed in, but reading the Security log failed."
    newest = r.std_out.decode(errors="replace").strip().splitlines()[-1:] or ["no events"]
    return True, f"Signed in and read the Security log (newest event {newest[0]})."


def _ldap(host: str, port: int, ssl: bool, user: str, password: str, base_dn: str) -> tuple[bool, str]:
    from ldap3 import BASE, NONE, Connection, Server
    from ldap3.core.exceptions import LDAPBindError, LDAPException
    try:
        server = Server(host, port=port, use_ssl=ssl, get_info=NONE, connect_timeout=6)
        conn = Connection(server, user=user, password=password, auto_bind=True, receive_timeout=10)
        found = conn.search(base_dn, "(objectClass=*)", search_scope=BASE, attributes=["distinguishedName"])
        conn.unbind()
    except LDAPBindError:
        return False, "Directory refused the account: check the name, password and domain."
    except LDAPException as e:
        return False, f"Could not reach the directory on port {port} ({type(e).__name__})."
    if not found:
        return False, f"Signed in, but the search base {base_dn} was not found."
    return True, f"Signed in to the directory and found {base_dn}."


async def windows(values: dict, target_list: list[dict], **_: Any) -> dict:
    missing = _missing(values, "ad_domain", "winrm_username", "winrm_password")
    if missing:
        return result([check("Account", False, "Fill in the domain, service account and password first.")], "")
    problems = validate_targets(target_list)
    if problems:
        return result([check("Server list", False, p) for p in problems], "")
    if not target_list:
        return result([check("Servers", False, "Add at least one server or domain controller.")], "")
    https = bool(values.get("winrm_https"))
    port = 5986 if https else 5985
    user, password = values["winrm_username"], values["winrm_password"]
    domain = values["ad_domain"].strip(".")
    sem = asyncio.Semaphore(5)

    async def one(t: dict) -> dict:
        async with sem:
            name, ip = t["name"], t["ip"]
            refused = await asyncio.to_thread(_tcp, ip, port)
            if refused:
                return check(name, False, f"Port {port} is not reachable ({refused}). Open it from REXDR's address.")
            ok, detail = await asyncio.to_thread(_winrm, ip, port, https, winrm_user(user, domain), password)
            return check(name, ok, detail)

    checks = list(await asyncio.gather(*(one(t) for t in target_list[:25])))
    dc = next((t for t in target_list if t.get("role") == "domain_controller"), None)
    if dc:
        ldaps = values.get("ldaps", True)
        base_dn = values.get("ad_base_dn") or ",".join(f"DC={p}" for p in domain.split("."))
        ok, detail = await asyncio.to_thread(_ldap, dc["ip"], 636 if ldaps else 389, bool(ldaps),
                                             directory_user(user, domain), password, base_dn)
        checks.append(check(f"Directory on {dc['name']}", ok, detail))
    else:
        checks.append(check("Directory", False, "Mark one server as a domain controller so REXDR can read AD."))
    return result(checks, f"All {len(checks)} checks passed.")


# ============================================================================
# Cloud, intelligence, AI and single sign-on
# ============================================================================


async def cloud(values: dict, **_: Any) -> dict:
    checks: list[dict] = []
    async with httpx.AsyncClient(timeout=TIMEOUT) as client:
        if values.get("entra_tenant_id"):
            missing = _missing(values, "entra_client_id", "entra_client_secret")
            if missing:
                checks.append(check("Entra ID", False, "Fill in the client ID and secret."))
            else:
                try:
                    tok = await client.post(
                        f"https://login.microsoftonline.com/{values['entra_tenant_id']}/oauth2/v2.0/token",
                        data={"grant_type": "client_credentials", "client_id": values["entra_client_id"],
                              "client_secret": values["entra_client_secret"],
                              "scope": "https://graph.microsoft.com/.default"})
                    if tok.status_code != 200:
                        checks.append(check("Entra ID sign-in", False, "Microsoft refused the app ID or secret: "
                                            + tok.json().get("error_description", "")[:160]))
                    else:
                        h = {"Authorization": f"Bearer {tok.json()['access_token']}"}
                        checks.append(check("Entra ID sign-in", True, "The app signed in."))
                        for label, path, perm in (
                                ("Directory", "/users?$top=1&$select=id", "Directory.Read.All"),
                                ("Sign-in logs", "/auditLogs/signIns?$top=1", "AuditLog.Read.All"),
                                ("MFA registration", "/reports/authenticationMethods/userRegistrationDetails?$top=1",
                                 "UserAuthenticationMethod.Read.All")):
                            r = await client.get(f"https://graph.microsoft.com/v1.0{path}", headers=h)
                            checks.append(check(label, r.status_code == 200, "Readable." if r.status_code == 200 else
                                                f"Denied ({r.status_code}): grant {perm} and give admin consent."))
                except httpx.HTTPError as e:
                    checks.append(check("Entra ID", False, f"Could not reach Microsoft ({type(e).__name__})."))
                except (ValueError, KeyError):
                    checks.append(check("Entra ID", False, "Microsoft answered in an unexpected shape. Check the "
                                        "tenant ID, and any proxy in between."))
    if values.get("aws_enabled"):
        checks.append(await asyncio.to_thread(_aws, values))
    if values.get("k8s_webhook_token"):
        good = len(str(values["k8s_webhook_token"])) >= 32
        checks.append(check("Kubernetes webhook token", good, "Set. Configure the API server's audit webhook to send "
                            "to <console address>/ingest/k8s-audit with this token." if good
                            else "Use at least 32 characters; Generate makes one."))
    if not checks:
        return {"ok": True, "summary": "Nothing to test: no cloud service is filled in.", "checks": []}
    return result(checks, "Every cloud source answered.")


def _aws(values: dict) -> dict:
    try:
        import boto3
        from botocore.exceptions import BotoCoreError, ClientError
    except ImportError:
        return check("AWS", False, "The AWS library is missing from this image.")
    regions = values.get("aws_regions") or ["us-east-1"]
    regions = regions if isinstance(regions, list) else [r.strip() for r in str(regions).split(",") if r.strip()]
    kw = {"aws_access_key_id": values.get("aws_access_key_id") or None,
          "aws_secret_access_key": values.get("aws_secret_access_key") or None}
    try:
        who = boto3.client("sts", region_name=regions[0], **kw).get_caller_identity()
        trails = boto3.client("cloudtrail", region_name=regions[0], **kw).describe_trails().get("trailList", [])
        boto3.client("cloudtrail", region_name=regions[0], **kw).lookup_events(MaxResults=1)
    except ClientError as e:
        return check("AWS", False, f"AWS refused: {e.response.get('Error', {}).get('Code', 'error')}. "
                     "The key needs cloudtrail:LookupEvents and DescribeTrails.")
    except BotoCoreError as e:
        return check("AWS", False, f"Could not reach AWS ({type(e).__name__}).")
    return check("AWS CloudTrail", True, f"Signed in as {who.get('Arn', 'unknown')}; {len(trails)} trails visible.")


async def intel(values: dict, **_: Any) -> dict:
    checks: list[dict] = []
    async with httpx.AsyncClient(timeout=TIMEOUT, follow_redirects=True) as client:
        async def probe(name: str, method: str, url: str, ok_text: str, **kw: Any) -> None:
            try:
                r = await client.request(method, url, **kw)
                good = r.status_code == 200
                checks.append(check(name, good, ok_text if good else f"Answered {r.status_code}: check the key."))
            except httpx.HTTPError as e:
                checks.append(check(name, False, f"Not reachable ({type(e).__name__}): check the proxy or firewall."))

        if values.get("nvd_api_key"):
            await probe("NVD", "GET", "https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=1",
                        "Key accepted.", headers={"apiKey": values["nvd_api_key"]})
        if values.get("abusech_auth_key"):
            await probe("abuse.ch", "POST", "https://threatfox-api.abuse.ch/api/v1/", "Key accepted.",
                        headers={"Auth-Key": values["abusech_auth_key"]}, json={"query": "get_iocs", "days": 1})
        if values.get("misp_url"):
            await probe("MISP", "GET", values["misp_url"].rstrip("/") + "/servers/getVersion", "Connected.",
                        headers={"Authorization": values.get("misp_api_key", ""), "Accept": "application/json"})
        if values.get("opencti_url"):
            await probe("OpenCTI", "POST", values["opencti_url"].rstrip("/") + "/graphql", "Connected.",
                        headers={"Authorization": f"Bearer {values.get('opencti_token', '')}"},
                        json={"query": "{ about { version } }"})
    if not checks:
        return {"ok": True, "summary": "Nothing to test: the free public feeds need no keys.", "checks": []}
    return result(checks, "Every feed answered.")


async def ai(values: dict, **_: Any) -> dict:
    provider = values.get("ai_provider")
    if not provider:
        return {"ok": True, "summary": "AI features are off.", "checks": []}
    if provider in NEEDS_KEY and not values.get("ai_api_key"):
        return result([check("API key", False, "Enter the API key.")], "")
    if provider in NEEDS_ADDRESS and not values.get("ai_base_url"):
        return result([check("Address", False, "Enter the address of the model endpoint.")], "")
    client = AIClient(provider, values.get("ai_api_key"), values.get("ai_model") or None,
                      values.get("ai_base_url") or None, timeout=30.0)
    checks, models = [], await client.list_models()
    if not client.model:
        checks.append(check("Model", False, "Enter the model name your endpoint serves."
                            + (f" It offers: {', '.join(models[:8])}." if models else "")))
        return {**result(checks, ""), "models": models or []}
    if models is not None:
        known = client.model in models or any(m.startswith(client.model + ":") for m in models)
        checks.append(check("Model", known, f"{client.model} is available to this key." if known else
                            f"{client.model} is not in the {len(models)} models this key can use. Pick one from "
                            "the list, or type the exact name."))
    answer = await client.ask("You are a connection test. Reply with the single word OK.", "Connection test")
    checks.append(check("Answer", bool(answer), f"{client.model} answered." if answer else
                        (client.last_error or "No answer.")))
    out = result(checks, f"{client.model} answered.")
    return {**out, "models": models or []}


async def sso(values: dict, **_: Any) -> dict:
    if not values.get("oidc_enabled"):
        return {"ok": True, "summary": "Single sign-on is off; people use REXDR passwords with MFA.", "checks": []}
    missing = _missing(values, "oidc_issuer", "oidc_client_id", "oidc_client_secret")
    if missing:
        return result([check("Single sign-on", False, "Fill in the issuer, client ID and secret.")], "")
    issuer = values["oidc_issuer"].rstrip("/")
    try:
        async with httpx.AsyncClient(timeout=TIMEOUT) as client:
            r = await client.get(f"{issuer}/.well-known/openid-configuration")
        doc = r.json() if r.status_code == 200 else {}
    except (httpx.HTTPError, ValueError) as e:
        return result([check("Discovery document", False, f"Not reachable ({type(e).__name__}).")], "")
    checks = [check("Discovery document", bool(doc), "Found." if doc else f"Answered {r.status_code}.")]
    if doc:
        checks.append(check("Issuer matches", doc.get("issuer", "").rstrip("/") == issuer,
                            f"The provider calls itself {doc.get('issuer')}." ))
        checks.append(check("Sign-in endpoints", bool(doc.get("authorization_endpoint") and doc.get("token_endpoint")),
                            "Authorisation and token endpoints present."))
    return result(checks, "The provider is ready. Sign in once after applying to confirm the client secret.")


PROBES = {"zones": zones, "capture": capture, "windows": windows, "cloud": cloud, "intel": intel, "ai": ai, "sso": sso}
