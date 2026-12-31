#!/usr/bin/env python3
"""
rexdr - Tooling
smoke_test.py - One-command acceptance test for a running REXDR stack

Author  : Rayyan Umair
Date    : 2026-12-09
Updated : 2026-12-30 - Checks that the control tests can read every engine, and
          notes any engine whose collector receives no data yet.
Updated : 2026-12-14 - Waits for a fresh authenticator code (the gateway now
          accepts each code once); checks a '..' path cannot slip past the
          role policy.
Updated : 2026-12-13 - Checks the setup service answers, and is admin-only.
Purpose : Runs the API checks of the testing runbook's Stages 2 and 3
          against a live installation, through nginx exactly as a browser
          would, and prints PASS or FAIL per check. On a fresh install it
          completes first sign-in itself (new admin password, MFA
          enrolment), creates its own test users, and saves their
          credentials to a state file so it can be run again and again.

          Covers: health; unauthenticated, forged and cross-site requests;
          lockout; role boundaries (including the setup wizard); separation of duties on containment;
          every service reachable through nginx; control tests, exceptions
          and reports; the vault chain; and an evidence pack verified with
          no help from REXDR, including a tamper check.

          For TEST ENVIRONMENTS ONLY. It creates users prefixed "smoke-",
          a short-lived exception (revoked at once), a rejected containment
          request and a locked account - all recorded, as everything is, in
          the evidence vault.

Usage   : python3 scripts/smoke_test.py --url https://rexdr.local --insecure --compose
          python3 scripts/smoke_test.py --url https://rexdr.local --admin-password '...'
          python3 scripts/smoke_test.py ... --json report.json      (for CI)
Needs   : Python 3.10+. Standard library only; the checkpoint signature is
          also verified when the `cryptography` package is installed.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"A test you can't rerun in one command will not be rerun."

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import argparse
import base64
import hashlib
import hmac
import http.cookiejar
import io
import json
import os
import secrets
import ssl
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request
import zipfile
from datetime import date, timedelta
from pathlib import Path

# ============================================================================
# HTTP
# ============================================================================


class Response:
    def __init__(self, status: int, body: bytes, headers: dict):
        self.status, self.body, self.headers = status, body, headers

    def json(self):
        try:
            return json.loads(self.body or b"{}")
        except ValueError:
            return {}


class Client:
    """A tiny HTTPS client: optional bearer token, optional cookie jar."""

    def __init__(self, base: str, insecure: bool, token: str | None = None, cookies: bool = False):
        self.base, self.token = base.rstrip("/"), token
        ctx = ssl.create_default_context()
        if insecure:
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        handlers = [urllib.request.HTTPSHandler(context=ctx)]
        if cookies:
            self.jar = http.cookiejar.CookieJar()
            handlers.append(urllib.request.HTTPCookieProcessor(self.jar))
        self.opener = urllib.request.build_opener(*handlers)

    def call(self, method: str, path: str, body=None, headers: dict | None = None, web: bool = True,
             form: dict | None = None, files: dict | None = None) -> Response:
        h = dict(headers or {})
        if web:
            h.setdefault("X-REXDR-Client", "web")
        if self.token:
            h.setdefault("Authorization", f"Bearer {self.token}")
        data = None
        if files is not None or form is not None:
            boundary = secrets.token_hex(12)
            parts = []
            for k, v in (form or {}).items():
                parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode())
            for k, (name, content, ctype) in (files or {}).items():
                parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"; filename="{name}"\r\n'
                             f"Content-Type: {ctype}\r\n\r\n".encode() + content + b"\r\n")
            data = b"".join(parts) + f"--{boundary}--\r\n".encode()
            h["Content-Type"] = f"multipart/form-data; boundary={boundary}"
        elif body is not None:
            data, h["Content-Type"] = json.dumps(body).encode(), "application/json"
        req = urllib.request.Request(self.base + path, data=data, method=method, headers=h)
        try:
            with self.opener.open(req, timeout=120) as r:
                return Response(r.status, r.read(), dict(r.headers))
        except urllib.error.HTTPError as e:
            return Response(e.code, e.read(), dict(e.headers or {}))
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
            return Response(0, str(e).encode(), {})


# ============================================================================
# TOTP (RFC 6238, as the gateway implements it)
# ============================================================================


_used_steps: dict[str, int] = {}


def fresh_totp(secret_b32: str) -> str:
    """A code the gateway has not seen yet: it accepts each code once, so wait for the next step if needed."""
    step = int(time.time() // 30)
    if step <= _used_steps.get(secret_b32, -1):
        time.sleep((_used_steps[secret_b32] + 1) * 30 - time.time() + 0.5)
        step = int(time.time() // 30)
    _used_steps[secret_b32] = step
    return totp(secret_b32)


def totp(secret_b32: str, at: float | None = None) -> str:
    key = base64.b32decode(secret_b32.upper() + "=" * (-len(secret_b32) % 8))
    counter = int((at or time.time()) // 30)
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    return str((struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF) % 1_000_000).zfill(6)


def strong_password() -> str:
    return "Smk-" + secrets.token_urlsafe(18)


# ============================================================================
# Reporting
# ============================================================================


class Report:
    def __init__(self, verbose: bool):
        self.rows, self.verbose = [], verbose

    def check(self, section: str, name: str, ok: bool, detail: str = "") -> bool:
        self.rows.append({"section": section, "check": name, "ok": bool(ok), "detail": detail})
        mark = "\033[32mPASS\033[0m" if ok else "\033[31mFAIL\033[0m"
        print(f"  {mark}  {name}" + (f"  - {detail}" if detail and (not ok or self.verbose) else ""))
        return bool(ok)

    def expect(self, section: str, name: str, resp: Response, want) -> bool:
        wants = want if isinstance(want, (tuple, list, set)) else (want,)
        detail = f"got {resp.status}" + ("" if resp.status in wants else f", wanted {'/'.join(map(str, wants))}: "
                                          f"{resp.body[:160].decode(errors='replace')}")
        return self.check(section, name, resp.status in wants, detail)

    def section(self, title: str) -> str:
        print(f"\n{title}")
        return title

    @property
    def failed(self) -> list:
        return [r for r in self.rows if not r["ok"]]


# ============================================================================
# Credentials: first sign-in, test users, state file
# ============================================================================


def load_state(path: Path) -> dict:
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return {}


def save_state(path: Path, state: dict) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(state, f, indent=2)


def bootstrap_password_from_compose() -> str | None:
    try:
        out = subprocess.run(["docker", "compose", "exec", "-T", "gateway", "cat", "/data/bootstrap-admin.txt"],
                             capture_output=True, text=True, timeout=60, check=True).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    for line in out.splitlines():
        if line.startswith("password:"):
            return line.split(":", 1)[1].strip()
    return None


_paced = {"noted": False}


def sign_in(base, insecure, username, password, totp_secret=None, tenant=None) -> tuple[Response, str | None]:
    """Sign in, waiting out nginx's sign-in rate limit (10 a minute) when it bites."""
    c = Client(base, insecure)
    for _ in range(15):
        body = {"username": username, "password": password}
        if tenant:
            body["tenant_id"] = tenant
        if totp_secret:
            body["totp"] = fresh_totp(totp_secret)
        r = c.call("POST", "/api/gateway/auth/login", body)
        if r.status == 401 and totp_secret and "just used" in str(r.json().get("detail")):
            continue        # by another run, or on the phone: fresh_totp() waits for the next code
        if r.status != 429:
            break
        if not _paced["noted"]:
            print("  (pacing sign-ins to stay inside the sign-in rate limit - this adds a minute or two)")
            _paced["noted"] = True
        time.sleep(6.5)
    return r, r.json().get("token") if r.status == 200 else None


def ensure_admin(args, state: dict, rep: Report, sec: str) -> str | None:
    """Return an admin token, completing first sign-in on a fresh install."""
    admin = state.setdefault("admin", {})
    if args.admin_password:
        admin["password"] = args.admin_password
    if args.admin_totp_secret:
        admin["totp_secret"] = args.admin_totp_secret
    if not admin.get("password") and args.compose:
        admin["password"] = bootstrap_password_from_compose()
    if not admin.get("password"):
        rep.check(sec, "admin credentials available", False,
                  "pass --admin-password (and --admin-totp-secret), or --compose on a fresh install")
        return None

    r, token = sign_in(args.url, args.insecure, args.admin_user, admin["password"], admin.get("totp_secret"))
    if r.status != 200:
        rep.check(sec, "admin signs in", False, f"got {r.status}: {r.body[:160].decode(errors='replace')}")
        return None
    me = Client(args.url, args.insecure, token).call("GET", "/api/gateway/auth/me").json()

    if me.get("must_change_password"):
        new = strong_password()
        r = Client(args.url, args.insecure, token).call(
            "POST", "/api/gateway/auth/password", {"current_password": admin["password"], "new_password": new})
        rep.expect(sec, "first sign-in: admin password changed", r, 200)
        admin["password"] = new
        save_state(args.state, state)
        r, token = sign_in(args.url, args.insecure, args.admin_user, new)
        me = Client(args.url, args.insecure, token).call("GET", "/api/gateway/auth/me").json()

    if not me.get("totp_enabled"):
        c = Client(args.url, args.insecure, token)
        rep.expect(sec, "restricted admin cannot manage people before MFA", c.call("GET", "/api/gateway/users"), 403)
        secret = c.call("POST", "/api/gateway/auth/totp/setup").json().get("secret")
        r = c.call("POST", "/api/gateway/auth/totp/enable", {"code": fresh_totp(secret)}) if secret else Response(0, b"", {})
        rep.expect(sec, "first sign-in: admin MFA enrolled", r, 200)
        admin["totp_secret"] = secret
        save_state(args.state, state)
        print(f"\n  First sign-in completed. Admin credentials saved to {args.state} (mode 600).\n"
              f"  Add the TOTP secret to an authenticator app to sign in yourself.\n")

    r, token = sign_in(args.url, args.insecure, args.admin_user, admin["password"], admin.get("totp_secret"))
    rep.expect(sec, "admin signs in with password and TOTP", r, 200)
    return token


TEST_USERS = {"smoke-grc": "grc", "smoke-viewer": "viewer", "smoke-analyst": "analyst",
              "smoke-responder-a": "responder", "smoke-responder-b": "responder"}


def ensure_user(args, state, admin_token, username, role) -> str | None:
    """Create a test user if needed, complete its first sign-in, return a token."""
    users = state.setdefault("users", {})
    if username in users:
        _, token = sign_in(args.url, args.insecure, username, users[username])
        if token:
            return token
    admin = Client(args.url, args.insecure, admin_token)
    existing = {u["username"]: u for u in admin.call("GET", "/api/gateway/users").json().get("users", [])}
    if username in existing:
        r = admin.call("POST", f"/api/gateway/users/{existing[username]['user_id']}/reset-password")
    else:
        r = admin.call("POST", "/api/gateway/users",
                       {"username": username, "display_name": f"Smoke test {role}", "role": role})
    temp = r.json().get("temporary_password")
    if not temp:
        return None
    _, token = sign_in(args.url, args.insecure, username, temp)
    final = strong_password()
    Client(args.url, args.insecure, token).call(
        "POST", "/api/gateway/auth/password", {"current_password": temp, "new_password": final})
    users[username] = final
    save_state(args.state, state)
    _, token = sign_in(args.url, args.insecure, username, final)
    return token


# ============================================================================
# Evidence pack verification (the procedure in docs/evidence-integrity.md)
# ============================================================================

CORE_FIELDS = ["seq", "evidence_id", "tenant_id", "kind", "source", "subject", "control_ids",
               "actor", "observed_at", "valid_from", "recorded_at", "payload_hash"]


def canonical(v) -> str:
    return json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def verify_bundle(bundle: dict) -> tuple[bool, str]:
    records = bundle.get("records", [])
    for r in records:
        if sha(canonical(r["payload"])) != r["payload_hash"]:
            return False, f"payload hash mismatch at seq {r['seq']}"
        core = {k: r[k] for k in CORE_FIELDS} | {"control_ids": canonical(sorted(r["control_ids"]))}
        if sha(r["prev_hash"] + "\n" + canonical(core)) != r["record_hash"]:
            return False, f"record hash mismatch at seq {r['seq']}"
    cp = bundle.get("checkpoint")
    if records and not cp:
        return False, "no signed checkpoint in the bundle"
    if cp and records and cp["seq"] < max(r["seq"] for r in records):
        return False, "checkpoint does not cover every record"
    if cp:
        try:
            from cryptography.hazmat.primitives.serialization import load_pem_public_key
        except ImportError:
            return True, f"{len(records)} records verified; signature skipped (install cryptography)"
        message = f"rexdr-vault-checkpoint|v1|{cp['seq']}|{cp['record_hash']}|{cp['created_at']}".encode()
        try:
            load_pem_public_key(bundle["public_key"].encode()).verify(base64.b64decode(cp["signature"]), message)
        except Exception:  # noqa: BLE001 - any failure means the signature is not valid
            return False, "checkpoint signature does not verify"
    return True, f"{len(records)} records and the checkpoint signature verified"


# ============================================================================
# The checks
# ============================================================================

# One cheap read per service, as admin, through nginx.
SERVICE_PROBES = [
    ("gateway", "/api/gateway/auth/me"), ("vault", "/api/vault/stats"),
    ("assurance", "/api/assurance/frameworks"), ("validation", "/api/validation/tests"),
    ("cloud-sources", "/api/cloud-sources/sources"), ("intel", "/api/intel/feeds"),
    ("ai", "/api/ai/status"), ("integrations", "/api/integrations/channels"),
    ("response", "/api/response/cases"), ("siem", "/api/siem/rules"),
    ("windows-event", "/api/windows-event/detections"), ("identity", "/api/identity/detections"),
    ("vulnerability", "/api/vulnerability/detections"), ("network-flow", "/api/network-flow/detections"),
    ("dns", "/api/dns/detections"), ("asset-discovery", "/api/asset-discovery/assets"),
    ("setup", "/api/setup/state"),
]


# Control tests that between them read the asset, vulnerability, Windows, flow, identity, SIEM and response engines.
ENGINE_READING_TESTS = ("TST-AM-002", "TST-VM-001", "TST-LG-001", "TST-NM-001", "TST-IAM-001", "TST-IR-001", "TST-IR-002")


def run(args) -> int:
    rep = Report(args.verbose)
    state = load_state(args.state)
    anon = Client(args.url, args.insecure)
    print(f"REXDR smoke test against {args.url}")

    s = rep.section("1. Reachability")
    rep.expect(s, "nginx health", anon.call("GET", "/health"), 200)
    console = anon.call("GET", "/")
    rep.check(s, "console is served", console.status == 200 and b"<div id=\"root\"" in console.body,
              f"got {console.status}")
    rep.expect(s, "vault public key is public", anon.call("GET", "/api/vault/public-key"), 200)

    s = rep.section("2. Requests without a valid session")
    rep.expect(s, "no session -> 401", anon.call("GET", "/api/assurance/posture"), 401)
    rep.expect(s, "forged service header -> 401",
               anon.call("GET", "/api/assurance/posture", headers={"X-REXDR-Internal": "guess"}), 401)
    rep.expect(s, "forged bearer token -> 401",
               anon.call("GET", "/api/assurance/posture", headers={"Authorization": "Bearer abc.def.ghi"}), 401)
    rep.expect(s, "unknown service -> 401/404", anon.call("GET", "/api/nosuch/thing"), (401, 404))

    s = rep.section("3. Administrator")
    admin_token = ensure_admin(args, state, rep, s)
    if not admin_token:
        return finish(rep, args)
    admin = Client(args.url, args.insecure, admin_token)
    rep.expect(s, "admin lists people", admin.call("GET", "/api/gateway/users"), 200)

    s = rep.section("4. Test users")
    tokens = {}
    for username, role in TEST_USERS.items():
        tokens[username] = ensure_user(args, state, admin_token, username, role)
        rep.check(s, f"{username} ({role}) signs in", bool(tokens[username]))
    if not all(tokens.values()):
        return finish(rep, args)
    grc, viewer = Client(args.url, args.insecure, tokens["smoke-grc"]), Client(args.url, args.insecure, tokens["smoke-viewer"])
    analyst = Client(args.url, args.insecure, tokens["smoke-analyst"])
    resp_a = Client(args.url, args.insecure, tokens["smoke-responder-a"])
    resp_b = Client(args.url, args.insecure, tokens["smoke-responder-b"])

    s = rep.section("5. Every service answers through nginx")
    for name, path in SERVICE_PROBES:
        rep.expect(s, f"{name}", admin.call("GET", path), 200)

    idle = [(name, collector.get("last_error")) for name in ("windows-event", "network-flow", "dns", "identity")
            if (collector := admin.call("GET", f"/api/{name}/health").json().get("collector")) and not collector["running"]]
    for name, reason in idle:
        print(f"        note  {name} receives no data yet: {reason}")

    s = rep.section("6. Role boundaries")
    rep.expect(s, "GRC cannot manage people -> 403", grc.call("GET", "/api/gateway/users"), 403)
    rep.expect(s, "viewer reads posture", viewer.call("GET", "/api/assurance/posture"), 200)
    rep.expect(s, "GRC cannot open the setup wizard -> 403", grc.call("GET", "/api/setup/state"), 403)
    # a write route dressed up as the always-open sign-in prefix is judged where it lands
    rep.expect(s, "viewer cannot reach a write route through '..' -> 403",
               viewer.call("PATCH", "/api/gateway/auth/../../dns/detections/smoke-test", {"status": "closed"}), 403)
    exception_body = {"scope_type": "control", "scope_id": "ISO27001:A.5.1", "title": "Smoke test exception",
                      "reason": "Created by smoke_test.py and revoked immediately.", "risk_owner": "smoke-grc",
                      "expires_at": (date.today() + timedelta(days=7)).isoformat()}
    rep.expect(s, "viewer cannot create an exception -> 403", viewer.call("POST", "/api/assurance/exceptions", exception_body), 403)
    rep.expect(s, "analyst cannot start lab validation -> 403", analyst.call("POST", "/api/validation/runs", {"test_ids": []}), 403)
    rep.expect(s, "people cannot write evidence -> 403",
               admin.call("POST", "/api/vault/evidence", {"kind": "policy", "source": "smoke", "subject": "x", "payload": {}}), 403)
    too_long = dict(exception_body, expires_at=(date.today() + timedelta(days=500)).isoformat())
    rep.expect(s, "exception beyond 12 months refused", grc.call("POST", "/api/assurance/exceptions", too_long), 422)
    created = grc.call("POST", "/api/assurance/exceptions", exception_body)
    if rep.expect(s, "GRC creates an exception", created, 200):
        ex_id = created.json().get("exception_id")
        rep.expect(s, "GRC revokes it", grc.call("POST", f"/api/assurance/exceptions/{ex_id}/revoke"), 200)

    s = rep.section("7. Cross-site request protection")
    cookie = Client(args.url, args.insecure, cookies=True)
    for _ in range(15):   # paced like sign_in(): nginx allows 10 sign-ins a minute
        if cookie.call("POST", "/api/gateway/auth/login",
                       {"username": "smoke-grc", "password": state["users"]["smoke-grc"]}).status != 429:
            break
        time.sleep(6.5)
    rep.expect(s, "cookie session reads", cookie.call("GET", "/api/assurance/posture"), 200)
    rep.expect(s, "cookie write without X-REXDR-Client -> 403",
               cookie.call("POST", "/api/assurance/exceptions", exception_body, web=False), 403)

    s = rep.section("8. Separation of duties")
    req = resp_a.call("POST", "/api/response/approvals",
                      {"entity_id": "smoke-test-entity", "action_type": "disable_ad_account",
                       "reason": "Smoke test: requester must not approve their own request."})
    if rep.expect(s, "responder A requests containment", req, 200):
        approval_id = req.json().get("approval_id")
        rep.expect(s, "responder A cannot approve own request -> 403",
                   resp_a.call("POST", f"/api/response/approvals/{approval_id}/approve", {}), 403)
        rep.expect(s, "analyst cannot decide -> 403",
                   analyst.call("POST", f"/api/response/approvals/{approval_id}/reject", {}), 403)
        rep.expect(s, "responder B rejects it", resp_b.call(
            "POST", f"/api/response/approvals/{approval_id}/reject", {"note": "Smoke test"}), 200)

    s = rep.section("9. Assurance and reports")
    rep.expect(s, "GRC runs a control test", grc.call("POST", "/api/assurance/tests/TST-PLT-001/run"), 200)
    # Each of these reads another engine. "No data" is a fair answer on a new install; "unreachable" is not.
    summaries = {t: grc.call("POST", f"/api/assurance/tests/{t}/run") for t in ENGINE_READING_TESTS}
    blind = [f"{t}: {r.json().get('summary', f'got {r.status}')}" for t, r in summaries.items()
             if r.status != 200 or "unreachable" in r.json().get("summary", "")]
    rep.check(s, "control tests can read every engine", not blind, "; ".join(blind))
    rep.expect(s, "posture", grc.call("GET", "/api/assurance/posture?framework=ISO27001"), 200)
    rep.expect(s, "OSCAL assessment results", grc.call("GET", "/api/assurance/oscal/assessment-results?framework=ISO27001"), 200)
    soa = grc.call("GET", "/api/assurance/reports/soa.csv?framework=ISO27001")
    rep.check(s, "Statement of Applicability (CSV)", soa.status == 200 and soa.body.count(b"\n") > 10, f"got {soa.status}")
    pdf = grc.call("POST", "/api/assurance/reports/executive", {"framework_id": "ISO27001"})
    rep.check(s, "executive report (PDF)", pdf.status == 200 and pdf.body.startswith(b"%PDF"), f"got {pdf.status}")

    s = rep.section("10. Evidence integrity")
    verify = grc.call("GET", "/api/vault/verify")
    rep.check(s, "vault chain intact", verify.status == 200 and verify.json().get("intact") is True,
              f"got {verify.status}: {verify.body[:200].decode(errors='replace')}")
    pack = grc.call("POST", "/api/assurance/reports/evidence-pack", {"framework_id": "ISO27001"})
    if rep.check(s, "evidence pack downloads", pack.status == 200 and pack.body[:2] == b"PK", f"got {pack.status}"):
        z = zipfile.ZipFile(io.BytesIO(pack.body))
        names = set(z.namelist())
        need = {"manifest.json", "VERIFY.txt", "evidence-bundle.json"}
        rep.check(s, "pack holds manifest, VERIFY.txt and the bundle", need <= names, f"missing {need - names}")
        manifest = json.loads(z.read("manifest.json"))
        files = manifest.get("files", manifest)
        bad = [n for n, h in files.items()
               if hashlib.sha256(z.read(n)).hexdigest() != (h if isinstance(h, str) else h.get("sha256"))]
        rep.check(s, "every file matches the manifest", not bad, f"mismatched: {bad}")
        bundle = json.loads(z.read("evidence-bundle.json"))
        ok, detail = verify_bundle(bundle)
        rep.check(s, "bundle verifies without REXDR", ok, detail)
        if bundle.get("records"):
            tampered = json.loads(json.dumps(bundle))
            tampered["records"][0]["payload"]["smoke_tamper"] = True
            ok2, detail2 = verify_bundle(tampered)
            rep.check(s, "an edited record is detected", not ok2, detail2)

    s = rep.section("11. Lockout")
    victim = f"smoke-lock-{secrets.token_hex(3)}"
    r = admin.call("POST", "/api/gateway/users", {"username": victim, "display_name": "Smoke lockout", "role": "viewer"})
    temp = r.json().get("temporary_password", "")
    for _ in range(6):
        sign_in(args.url, args.insecure, victim, "wrong-password-xx")
    r, _ = sign_in(args.url, args.insecure, victim, temp)
    rep.expect(s, "correct password refused after 6 failures -> 423", r, 423)

    return finish(rep, args)


def finish(rep: Report, args) -> int:
    total, failed = len(rep.rows), rep.failed
    print(f"\n{total - len(failed)} of {total} checks passed.")
    for f in failed:
        print(f"  FAILED: [{f['section']}] {f['check']} - {f['detail']}")
    if failed and args.compose:
        print("\nCollect everything needed to look into this:  python3 scripts/diagnostics.py")
    if args.json:
        Path(args.json).write_text(json.dumps({"url": args.url, "passed": total - len(failed), "total": total,
                                               "checks": rep.rows}, indent=2))
    return 1 if failed else 0


def main() -> int:
    p = argparse.ArgumentParser(description="REXDR acceptance smoke test (test environments only).")
    p.add_argument("--url", default="https://localhost", help="Base URL of the REXDR site")
    p.add_argument("--insecure", action="store_true", help="Accept a self-signed TLS certificate")
    p.add_argument("--compose", action="store_true", help="Read the bootstrap admin password with docker compose")
    p.add_argument("--admin-user", default="admin")
    p.add_argument("--admin-password", help="Current admin password (skips the state file's)")
    p.add_argument("--admin-totp-secret", help="Admin TOTP secret, if MFA is already enrolled")
    p.add_argument("--state", type=Path, default=Path(".rexdr-smoke.json"),
                   help="Where generated test credentials are kept (mode 600; delete when done)")
    p.add_argument("--json", help="Also write the results as JSON to this file")
    p.add_argument("--verbose", action="store_true", help="Show detail for passing checks too")
    return run(p.parse_args())


if __name__ == "__main__":
    sys.exit(main())
