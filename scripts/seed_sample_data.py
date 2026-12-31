#!/usr/bin/env python3
"""
rexdr - Tooling
seed_sample_data.py - Creates the "sample" organisation, ready to explore

Author  : Rayyan Umair
Date    : 2026-12-09
Purpose : A fresh installation has no sensors connected, so every page is
          empty and every control is "no data". This script creates a
          separate organisation, "sample" (Northwind Credit Union, a
          fictional firm), whose engines are the sample-world service, and
          then works it like a GRC lead would on day one:

            - values the important servers (so the risk model has money in it)
            - runs every automated and validation control test now
            - submits most periodic attestations, leaving two genuinely due
            - records two risk exceptions, four policies, an audit and two
              not-applicable controls with their justification

          Every step goes through nginx and the public API, exactly as the
          console does, so everything it creates is sealed in the evidence
          vault under the "sample" tenant. The default organisation's data
          and evidence chain are never touched. Run it again at any time:
          it skips what exists and re-runs the tests.

          Requirements: the sample-world service is running
            docker compose --profile sample up -d sample-world
          and you have the provider admin's credentials, either in the
          smoke test's state file (run scripts/smoke_test.py first) or as
          --admin-password / --admin-totp-secret.

Usage   : python3 scripts/seed_sample_data.py --url https://rexdr.local --insecure
          python3 scripts/seed_sample_data.py --url ... --config-dir /opt/rexdr/config
Then    : sign in with Organisation ID "sample" and the credentials printed
          at the end (also kept in the state file, mode 600).
Remove  : delete the "sample" entry from config/tenants.yaml and stop
          sample-world; its records stay in the vault, as all evidence does.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Show the room something real before asking it to connect anything."

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import argparse
import sys
import time
from datetime import date, timedelta
from pathlib import Path

# -- Third Party -------------------------------------------------------------
import yaml

# -- Internal ----------------------------------------------------------------
sys.path.insert(0, str(Path(__file__).resolve().parent))
from smoke_test import (  # noqa: E402  - shared HTTP, TOTP and sign-in helpers
    Client, Report, Response, ensure_admin, load_state, save_state, sign_in, strong_password,
)

# ============================================================================
# The organisation
# ============================================================================

TENANT, TENANT_NAME = "sample", "Northwind Credit Union (sample)"
GRC_USER = "sample-grc"
EXAMPLES = Path(__file__).resolve().parent.parent / "config"
ENGINES = ("windows_event", "network_flow", "siem", "dns", "identity", "response", "asset_discovery",
           "vulnerability", "entity_store", "cloud_sources", "intel")

# hostname prefix -> (owner, criticality, classification, business service, value USD)
ASSET_VALUES = {
    "nw-srv-0": ("Infrastructure", 5, "restricted", "Core banking", 2_400_000),
    "nw-dmz-0": ("Digital channels", 4, "confidential", "Online banking", 850_000),
    "nw-wks-0": ("Service desk", 2, "internal", "Branch operations", 6_500),
}
SKIP_ATTESTATIONS = {"ATT-SC-001", "ATT-BC-001"}   # left due: a believable to-do list
ATTESTATION_NOTES = {
    "ATT-HR-001": "Annual awareness module: 214 of 219 staff complete; 5 on leave, scheduled on return.",
    "ATT-HR-002": "Screening log for the 11 joiners this period, all checks returned before start date.",
    "ATT-HR-003": "Agreement register reconciled with HR; contractors included.",
    "ATT-GV-001": "Information security policy v4.2 approved by the board risk committee.",
    "ATT-GV-002": "Risk register reviewed at the quarterly risk committee; minutes attached.",
    "ATT-SC-002": "Sample of 8 supplier contracts; all carry the security schedule.",
    "ATT-IAM-001": "Q4 access review for core banking, AD and Entra ID signed by system owners.",
    "ATT-BC-002": "Ransomware tabletop with the executive team; 6 improvement actions raised.",
    "ATT-PH-001": "Badge access review for the head office and two branches; 3 leavers removed.",
    "ATT-SD-001": "External penetration test of online banking; 2 medium findings tracked to closure.",
    "ATT-IR-001": "Post-incident review for the phishing-led account takeover, case 2026-0412.",
}
NOT_APPLICABLE = {
    "ISO27001:A.8.28": ("No software is developed in-house; all systems are vendor-supplied.",
                        "Vendor secure-development evidence is reviewed under supplier management."),
    "ISO27001:A.8.30": ("No development is outsourced; vendors supply finished products only.", None),
}


def org_policies(today: date) -> list[dict]:
    return [
        {"title": "Information Security Policy", "version": "4.2", "owner": "CISO",
         "approved_by": "Board Risk Committee", "approved_at": str(today - timedelta(days=120)),
         "review_due": str(today + timedelta(days=245)), "location": "Policy portal / ISP-001",
         "controls": ["ISO27001:A.5.1"]},
        {"title": "Access Control Standard", "version": "2.1", "owner": "Head of IT",
         "approved_by": "CISO", "approved_at": str(today - timedelta(days=300)),
         "review_due": str(today + timedelta(days=65)), "location": "Policy portal / STD-004",
         "controls": ["ISO27001:A.5.15", "ISO27001:A.5.18"]},
        {"title": "Vulnerability Management Standard", "version": "1.3", "owner": "Head of IT",
         "approved_by": "CISO", "approved_at": str(today - timedelta(days=380)),
         "review_due": str(today - timedelta(days=15)), "location": "Policy portal / STD-009",
         "controls": ["ISO27001:A.8.8"]},
        {"title": "Incident Response Plan", "version": "3.0", "owner": "SOC Lead",
         "approved_by": "COO", "approved_at": str(today - timedelta(days=60)),
         "review_due": str(today + timedelta(days=305)), "location": "Policy portal / PLN-002",
         "controls": ["ISO27001:A.5.24", "ISO27001:A.5.26"]},
    ]


# ============================================================================
# Steps
# ============================================================================


def call(c: Client, method: str, path: str, body=None, **kw) -> Response:
    """One API call, waiting out the general API rate limit if it bites."""
    for _ in range(10):
        r = c.call(method, path, body, **kw)
        if r.status != 429:
            return r
        time.sleep(1.5)
    return r


def write_tenants_yaml(config_dir: Path, sample_url: str) -> Path:
    path = config_dir / "tenants.yaml"
    doc = (yaml.safe_load(path.read_text()) or {}) if path.exists() else {}
    tenants = doc.get("tenants") or {}
    base = sample_url.rstrip("/")
    tenants[TENANT] = {"name": TENANT_NAME, "sample": True,
                       "engines": {**{e: f"{base}/e/{e}" for e in ENGINES}, "validation": f"{base}/v"}}
    doc["tenants"] = tenants
    header = ("# REXDR - organisations hosted by this installation and their data-plane engines.\n"
              "# The 'sample' entry is written by scripts/seed_sample_data.py; delete it to remove the\n"
              "# sample organisation.\n")
    path.write_text(header + yaml.safe_dump(doc, sort_keys=False))
    # Its own zones and servers, apart from the provider's: the sample service and the control tests read both
    own = config_dir / "tenants" / TENANT
    own.mkdir(parents=True, exist_ok=True)
    for name in ("zones.yaml", "targets.yaml"):
        (own / name).write_text((EXAMPLES / f"{name}.example").read_text(encoding="utf-8"), encoding="utf-8")
    return path


def ensure_grc_user(args, state: dict, admin_token: str) -> str | None:
    sample = state.setdefault("sample", {})
    if sample.get("password"):
        _, token = sign_in(args.url, args.insecure, GRC_USER, sample["password"], tenant=TENANT)
        if token:
            return token
    admin = Client(args.url, args.insecure, admin_token)
    existing = {u["username"]: u for u in
                call(admin, "GET", f"/api/gateway/users?tenant_id={TENANT}").json().get("users", [])}
    if GRC_USER in existing:
        r = call(admin, "POST", f"/api/gateway/users/{existing[GRC_USER]['user_id']}/reset-password")
    else:
        r = call(admin, "POST", "/api/gateway/users", {"username": GRC_USER, "display_name": "Priya Raman (sample)",
                                                       "email": "grc@northwind.example", "role": "grc",
                                                       "tenant_id": TENANT})
    temp = r.json().get("temporary_password")
    if not temp:
        print(f"  could not create {GRC_USER}: {r.status} {r.body[:200].decode(errors='replace')}")
        return None
    _, token = sign_in(args.url, args.insecure, GRC_USER, temp, tenant=TENANT)
    final = strong_password()
    r = Client(args.url, args.insecure, token).call(
        "POST", "/api/gateway/auth/password", {"current_password": temp, "new_password": final})
    if r.status != 200:
        print(f"  could not set {GRC_USER}'s password: {r.status}")
        return None
    sample.update(username=GRC_USER, password=final, organisation=TENANT)
    save_state(args.state, state)
    _, token = sign_in(args.url, args.insecure, GRC_USER, final, tenant=TENANT)
    return token


def seed(args) -> int:
    rep, state = Report(args.verbose), load_state(args.state)
    today = date.today()

    s = rep.section("1. Organisation")
    admin_token = ensure_admin(args, state, rep, s)
    if not admin_token:
        return finish(rep)
    admin = Client(args.url, args.insecure, admin_token)
    r = call(admin, "POST", "/api/gateway/tenants", {"tenant_id": TENANT, "name": TENANT_NAME})
    rep.check(s, f"organisation '{TENANT}' exists", r.status in (200, 409), f"got {r.status}")
    path = write_tenants_yaml(args.config_dir, args.sample_url)
    rep.check(s, f"engines routed to sample-world in {path}", True)
    token = ensure_grc_user(args, state, admin_token)
    if not rep.check(s, f"GRC user '{GRC_USER}' signs in to '{TENANT}'", bool(token)):
        return finish(rep)
    grc = Client(args.url, args.insecure, token)
    me = call(grc, "GET", "/api/gateway/auth/me").json()
    rep.check(s, "session is scoped to the sample organisation", me.get("tenant_id") == TENANT,
              f"tenant_id={me.get('tenant_id')}")

    s = rep.section("2. Assets")
    assets = call(grc, "GET", "/api/assurance/assets").json().get("assets", [])
    if not rep.check(s, "sample-world inventory visible", len(assets) > 5,
                     f"{len(assets)} assets - is sample-world running and reachable at {args.sample_url}?"):
        return finish(rep)
    valued = 0
    for a in assets:
        for prefix, (owner, crit, cls, service, value) in ASSET_VALUES.items():
            if str(a.get("hostname", "")).startswith(prefix):
                r = call(grc, "PUT", f"/api/assurance/assets/{a['ip_address']}",
                         {"owner": owner, "criticality": crit, "classification": cls,
                          "business_service": service, "value_usd": value})
                valued += r.status == 200
    rep.check(s, f"{valued} assets given an owner and a value", valued > 0)

    s = rep.section("3. Control tests")
    tests = [t for t in call(grc, "GET", "/api/assurance/tests").json().get("tests", [])
             if t.get("kind") in ("automated", "validation")]
    outcomes: dict[str, int] = {}
    for t in tests:
        r = call(grc, "POST", f"/api/assurance/tests/{t['id']}/run")
        status = r.json().get("status", f"http {r.status}") if r.status == 200 else f"http {r.status}"
        outcomes[status] = outcomes.get(status, 0) + 1
    summary = ", ".join(f"{n} {k}" for k, n in sorted(outcomes.items()))
    rep.check(s, f"{len(tests)} tests run ({summary})", len(tests) > 0 and outcomes.get("pass", 0) > 0, summary)

    s = rep.section("4. Attestations")
    items = call(grc, "GET", "/api/assurance/attestations").json().get("attestations", [])
    submitted = 0
    for a in items:
        if a["id"] in SKIP_ATTESTATIONS or a.get("state") == "current":
            continue
        note = ATTESTATION_NOTES.get(a["id"], f"Evidence for {a['name']} reviewed and filed.")
        proof = (f"Northwind Credit Union (sample)\n{a['name']}\n{today}\n\n{note}\n").encode()
        r = call(grc, "POST", f"/api/assurance/attestations/{a['id']}/submit",
                 form={"notes": note}, files={"files": (f"{a['id'].lower()}-evidence.txt", proof, "text/plain")})
        submitted += r.status == 200
    rep.check(s, f"{submitted} attestations submitted; {len(SKIP_ATTESTATIONS)} left due on purpose", True)

    s = rep.section("5. Governance records")
    exceptions = call(grc, "GET", "/api/assurance/exceptions").json().get("exceptions", [])
    titles = {e["title"] for e in exceptions if e.get("status") == "active"}
    # the file-transfer server past its patch SLA (MOVEit, from the latest TST-VM-001 result)
    history = call(grc, "GET", "/api/assurance/tests/TST-VM-001").json().get("history", [])
    findings = (history[0].get("details") if history else None) or []
    vulns_host = next((f.get("asset") for f in findings if isinstance(f, dict) and f.get("cve") == "CVE-2023-34362"),
                      None)
    wanted = [
        {"scope_type": "zone", "scope_id": "guest_wifi", "title": "Guest Wi-Fi outside flow capture",
         "reason": "Guest Wi-Fi is internet-only and isolated by the firewall; flow capture is not deployed there.",
         "compensating_control": "Firewall denies guest-to-internal traffic; denies are logged to the SIEM.",
         "risk_owner": "Head of IT", "expires_at": str(today + timedelta(days=180))},
    ]
    if vulns_host:
        wanted.append({"scope_type": "asset", "scope_id": vulns_host, "title": "Legacy file transfer server",
                       "reason": "Vendor patch breaks the clearing-house integration; replacement goes live next quarter.",
                       "compensating_control": "Inbound access restricted to the clearing house's two addresses; EDR in block mode.",
                       "risk_owner": "COO", "expires_at": str(today + timedelta(days=90))})
    made = 0
    for ex in wanted:
        if ex["title"] not in titles:
            made += call(grc, "POST", "/api/assurance/exceptions", ex).status == 200
    rep.check(s, f"{made} exceptions recorded ({len(titles)} already present)", True)

    existing = {p["title"] for p in call(grc, "GET", "/api/assurance/policies").json().get("policies", [])}
    made = sum(call(grc, "POST", "/api/assurance/policies", p).status == 200
               for p in org_policies(today) if p["title"] not in existing)
    rep.check(s, f"{made} policies recorded ({len(existing)} already present)", True)

    for uid, (why, how) in NOT_APPLICABLE.items():
        r = call(grc, "PUT", f"/api/assurance/applicability/{uid}",
                 {"applicable": False, "justification": why, "implementation": how})
        rep.expect(s, f"{uid} marked not applicable", r, 200)

    audits = call(grc, "GET", "/api/assurance/audits").json().get("audits", [])
    if not audits:
        r = call(grc, "POST", "/api/assurance/audits",
                 {"name": f"ISO 27001 surveillance audit {today.year + (today.month > 6)}", "framework_id": "ISO27001",
                  "period_start": str(today - timedelta(days=180)), "period_end": str(today + timedelta(days=30)),
                  "auditor_firm": "Example Assurance LLP"})
        rep.expect(s, "audit engagement opened", r, 200)

    risks = call(grc, "GET", "/api/assurance/risks").json().get("risks", [])
    owned = 0
    for risk in risks:
        if risk.get("status") == "open" and not risk.get("owner"):
            owned += call(grc, "PATCH", f"/api/assurance/risks/{risk['risk_id']}",
                          {"owner": "CISO", "status": "mitigating",
                           "treatment_plan": "Tracked in the security improvement plan; reviewed monthly.",
                           "due_date": str(today + timedelta(days=45))}).status == 200
    rep.check(s, f"{owned} automatic risks given an owner and a plan", True)

    s = rep.section("6. Result")
    posture = call(grc, "GET", "/api/assurance/posture").json()
    rep.check(s, "posture computed", bool(posture), str(posture)[:160])
    code = finish(rep)
    sample = state.get("sample", {})
    print("\nThe sample organisation is ready. Sign in on the console with:\n"
          f"  Organisation ID : {TENANT}   (choose 'Signing in to another organisation?')\n"
          f"  Username        : {sample.get('username')}\n"
          f"  Password        : {sample.get('password')}\n"
          f"  (kept in {args.state}, mode 600 - delete it when you are done)\n"
          "The provider's own pages (Detections, Response, Assistant, Setup) are not part of a\n"
          "hosted organisation, so this user does not see them.")
    return code


def finish(rep: Report) -> int:
    total, failed = len(rep.rows), rep.failed
    print(f"\n{total - len(failed)} of {total} steps succeeded.")
    for f in failed:
        print(f"  FAILED: [{f['section']}] {f['check']} - {f['detail']}")
    return 1 if failed else 0


def main() -> int:
    p = argparse.ArgumentParser(description="Create the REXDR sample organisation (test and demo environments).")
    p.add_argument("--url", default="https://localhost", help="Base URL of the REXDR site")
    p.add_argument("--insecure", action="store_true", help="Accept a self-signed TLS certificate")
    p.add_argument("--compose", action="store_true", help="Read the bootstrap admin password with docker compose")
    p.add_argument("--admin-user", default="admin")
    p.add_argument("--admin-password", help="Provider admin's current password")
    p.add_argument("--admin-totp-secret", help="Provider admin's TOTP secret")
    p.add_argument("--state", type=Path, default=Path(".rexdr-smoke.json"),
                   help="Credentials file shared with smoke_test.py (mode 600)")
    p.add_argument("--config-dir", type=Path, default=Path(__file__).resolve().parent.parent / "config",
                   help="The config directory mounted at /config (tenants.yaml is written here)")
    p.add_argument("--sample-url", default="http://sample-world:8018",
                   help="How the assurance service reaches sample-world")
    p.add_argument("--verbose", action="store_true", help="Show detail for every step")
    return seed(p.parse_args())


if __name__ == "__main__":
    sys.exit(main())
