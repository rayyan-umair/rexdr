<!--
  rexdr - Documentation
  known-limits.md - What has been verified, and what has not

  Author  : Rayyan Umair
  Date    : 2026-12-08
  Updated : 2026-12-09 - The whole platform now runs locally behind the real
            nginx configuration, with the smoke test, the sample
            organisation and the console end-to-end suite all green.
            CI builds the images and checks the Helm chart.
  Updated : 2026-12-31 - First installation on a real machine and network.
  Updated : 2026-12-30 - Second review: detection pipelines tested end to end.
  Updated : 2026-12-13 - Release workflow row.
  Updated : 2026-12-14 - Code review: hosted organisations are kept out of the
            single-tenant services; WinRM certificate checking.
  Updated : 2026-12-13 - The setup wizard and the AI client: tests, live
            runs and what remains to verify on real systems.
  Purpose : An honest account of REXDR v2's test coverage at its
            release, so nothing below is mistaken for proven.
  Contact : rayyanxumair@gmail.com
  GitHub  : github.com/rayyan-umair/rexdr

  --- Part of the REXDR v2 platform. ---
-->

# Known limits

v2 has run on a real Linux machine and network. It has not yet run against a Windows domain, a Kubernetes cluster in use, or cloud accounts. This page separates what was run from what was only written.

## Verified

**A real installation (2026-12-31).** Ubuntu 24.04 in VMware, 4 cores and 8 GB of memory, installed from this repository with `scripts/up.sh`:

- All 20 containers built and became healthy, and the acceptance smoke test passed 63 of 63 on the fresh install. After an in-place update it passed 60 of 60.
- The setup wizard was applied, and the services restarted with the new settings.
- Device discovery, DNS and network flow recorded the real traffic of the network, including another machine's.
- The sample organisation filled in, and its pages and reports were checked by hand.
- It found six defects no isolated test had, all fixed. See [review-log.md](review-log.md).

**CI on every push** builds every image, starts the stack in containers and runs the smoke test, the sample organisation and the browser tests. It also lints the Helm chart and dry-runs an install on a kind cluster.

**Static analysis.** `ruff` was run across every Python file. It found three defects inherited from v1, now fixed and pinned by tests in `test_v1_regressions.py`:

- **New-device detection (DISC-001)** never returned its detection.
- **A duplicate Windows event-ID key** hid explicit-credential logons from lateral-movement detection.
- **The DNS engine** crashed on its first published detection.

It also fixed v1 API timestamps that carried no time zone, and moved a blocking file read off the event loop.

**Automated tests (190, `pytest tests`)**, run on Python 3.11 with the exact library versions the images install (`core-shared/constraints.txt`)

| Area | Covered |
|---|---|
| Vault | Clean chain verifies. Payload edits, field edits with re-hashing, deletion and forged checkpoints are all detected. Time Machine returns the right record. Only services can write. Exports always carry a covering signed checkpoint that an outside script can verify. |
| Gateway | Password hashing, sign-in and verify, sign-out revokes the session, lockout, restricted admin before MFA, deny-by-default route policy, CSRF header on cookie writes. Since the 2026-12-14 review: each authenticator code works once, a temporary password admits only the password change, `..` paths are judged where they land, hosted organisations are kept out of single-tenant services, and the self-assessment is not for every role |
| Assurance | Every detection mapped with a validation test, a failure opening a risk and a recovery closing it, exceptions turning failures into *excepted*, auditors unable to write, API surfaces, reproducible risk simulation, a self-describing evidence pack |
| Sigma | Every condition form and modifier, the escaping rules, unsupported-rule reporting, content fingerprints |
| Response | Approval separation of duties, rollback, case workflow and SLA, anonymous callers refused |
| Validation | Every engine detection has a test, tampered files are untrusted, emulation gates, lab allowlist, replay passing only when the rule fires |
| Phase 4–6 | MFA fatigue, CloudTrail root use and logging tamper, Kubernetes exec and privileged pods, Zeek long outbound connections, the AI SQL guard, citation validation, masked channel secrets and guarded dispatch, retro-hunting through Parquet archives |
| Middleware | Engines refuse anonymous, forged and malformed callers. Sessions and the internal token pass. Health stays public. |
| Sample world | The real control checks run against it and produce exactly the intended passes and failures. Provider admins, and only they, create users in hosted organisations. |
| Detection pipelines | Each engine's real pipeline, from a record as its collector prints it to the detection: brute force, pass-the-hash, lateral movement, privilege changes, services, Kerberoasting, AS-REP exposure, ACL abuse, port scan, pivoting, NXDOMAIN storms. Everyday activity raises nothing, repeats stay one alert, and Sigma rules match live events. |
| Service contracts | Every call one service makes to a detection engine is accepted by that engine's real routes |
| Shared database | Eight threads on one connection are never refused and never receive each other's rows |
| Containment | Against an in-memory directory: disable and enable, a refusal reported as a failure, crafted usernames, a domain controller that is down |
| Setup wizard | Every field is well formed and validation explains itself. Each setting reaches only its services (the lab account never reaches the Windows collectors). Saved settings override `.env`, and the zone and target files move readers to the wizard's copies. Hidden fields are not exported. A service restarts only when its own settings change, and the watcher notices. Only the provider's administrators get in. Secrets are never returned, and a cleared secret stays cleared. A test goes stale when its values change. Apply writes mode-600 files and names exactly the services that restart. |
| AI client | Each provider gets its own request shape, address and credentials. A custom address routes through a company proxy. The Gemini key never appears in an address. Failures come back as a readable reason, and each provider's model list is read. |

**The whole platform, live, behind nginx**

All 18 services ran as real processes, with the shipped nginx configuration in front of them (host names pointed at localhost), a self-signed certificate and the production console build.

- **Acceptance smoke test (`scripts/smoke_test.py`): 63 of 63 checks pass on a fresh install, 60 of 60 on a re-run** (first sign-in steps run once). It covers first sign-in, refusal of no-session, forged and cross-site requests, lockout, role boundaries (a GRC lead cannot open the setup wizard, and a `..` path cannot slip a write past the policy), separation of duties on containment, all 17 service routes through nginx, control tests, exceptions, reports, the vault chain, and an evidence pack verified with no help from REXDR, including a tamper check.
- **Sample organisation (`scripts/seed_sample_data.py`): every step succeeds, and re-runs cleanly.** 51 control tests ran: 42 pass, 7 fail by design and 2 have no data by design. It also records 11 attestations, 2 exceptions, 4 policies, an audit and 2 not-applicable controls, and gives the automatic risks owners.
- **Console end to end (`npm run e2e`, Playwright, Chromium): 37 of 37 pass**, with live detections, chains and cases on the pages. The setup wizard's suite opens every step, has a bad address range refused with a reason, tests zones, lists the server's network cards with live rates and checks that each AI provider shows only its fields. It never applies, and discards its draft. It runs through nginx against the live services. It opens every page and checks for no console errors, no failed API calls and no "could not load" panels. It also covers a control drawer, vault verification, theme and glass switches, sign-out ending the session, the phone drawer and layout, and signing in to the sample organisation.
- **Live traffic.** Real packets on the loopback interface went through the DNS sniffer (Go) and the flow engine, became a DNS-004 and a STRIKE-001 detection against the client, and were correlated into one chain with a case file. Realistic Windows and Active Directory records, printed by a stand-in for the Go collectors, did the same.
- **Every API route** of 18 services answered 1,581 requests with missing, wrong and hostile values. The server errors it found are fixed.
- **The setup wizard, applied for real.** Organisation, zones and capture were filled in and tested, the Windows test failed with a readable reason per server (no domain here), and Apply wrote mode-600 files, recorded the change and listed the services to restart. Building it found two defects, both fixed: derived values (the directory search base and the SSO redirect) were skipped when left blank, and switching AI provider kept the previous provider's address.
- **The suite found and fixed real defects.** The new organisation field's input pattern was invalid in current browsers. nginx answered rate limits with an HTML 503, which the console couldn't read; it now sends a JSON 429 with Retry-After.

**Configuration**

- `docker compose config` resolves the whole stack, and refuses to start if any of the three secrets is missing.
- `docker compose --profile sample config` resolves every service, including `sample-world`.
- `nginx -t` passes on the shipped configuration. It ran on nginx 1.24, with the 1.25-only `http2 on;` line commented out for that run. Compose pins `nginx:1.30-alpine`.

**Console**

- **Build:** the production build passes.
- **Layout:** every page renders in the demo workspace in both themes, at 1440 px and at 390 px, with no console errors and no horizontal page scroll. On phones, navigation becomes a drawer.
- **Interactions:** an automated pass clicked 129 buttons and dialogs across 14 pages with no errors.
- **Keyboard:** a skip link leads past navigation. Dialogs move focus inside, keep Tab inside, close on Escape, and return focus to whatever opened them.
- **Hosted preview:** the single-file preview build runs in a strictly sandboxed frame, where storage is blocked and the page's own files cannot be fetched.

## Not yet verified

| Item | Why | How to verify |
|---|---|---|
| **Helm chart in use** | CI only lints it and dry-runs an install. The other services cannot reach the capture engines on Kubernetes yet, and the ingress does not route live updates | Needs a Service and addresses for the capture engines, then an install on a test cluster and the smoke test |
| **Release workflow** | Needs GitHub. Updated on 2026-12-13 to publish the console image, scan before pushing, and create the release page from `CHANGELOG.md`. `scripts/bump_version.py` was run on a copy (28 places changed, tests still pass) | Tag `v2.0.0-rc.1` first, then `bash scripts/verify_release.sh 2.0.0-rc.1 <org>` |
| **Windows collection, LDAP, AD lockdown and enable** | No domain | The lab in [validation.md](validation.md). Run lockdown, then rollback, against the lab test user. |
| **Packet capture on a mirror port** | Only loopback traffic was captured here | Run on a host with a SPAN port |
| **Entra ID, CloudTrail, Kubernetes webhook** | No tenants or accounts | Configure each one, then check *Detection sources* |
| **MISP, OpenCTI, abuse.ch** | Outside network blocked | Feeds refresh on start. Check *Threat intelligence → Feeds* |
| **Slack, Teams, email, Jira, ServiceNow** | Outside network blocked | *Administration → Alert channels → Send test* |
| **OIDC single sign-on** | No identity provider | Register the app with your provider and sign in |
| **AI providers** | No API key or outside network. Request shapes are pinned by tests; the defaults (`claude-sonnet-5-5`, `gpt-6.2-sol`, `gemini-flash-latest`, `llama-3.3-70b-versatile`) were current on 2026-12-13 | **Setup → AI assistant → Test connection** lists the models the key can use and asks one question |
| **Live emulation tests** | No lab | Build the lab, sign the tests, run one |
| **Release signing** | The workflow needs GitHub Actions | Push a `v2.0.0` tag, then run `scripts/verify_release.sh 2.0.0` |
| **PowerShell lab scripts** | No Windows host | Run on the lab domain controller |
| **Scale** | Not load-tested | DuckDB has a single writer per service. Expect limits in the low thousands of endpoints per installation. |

## Accepted security exceptions

| Item | Why it is accepted | Ends |
|---|---|---|
| CVE-2026-137940, Pillow 13.0.0 (a crafted TIFF can crash ImageMath) | No fixed version on 2026-12-31. Pillow is installed only because reportlab needs it, and REXDR neither opens images nor uses ImageMath. Accepted by Rayyan Umair on 2026-12-31 | 2027-03-01: CI's dependency audit fails again from that date. Sooner if a fixed Pillow is released |

## Design limits

- **One writer per DuckDB file.** Stateful services can't run more than one replica. High availability means restoring from backup onto a new host, not running a cluster.
- **Portfolio risk assumes independence.** Correlated failures would widen the bad-year tail. See [assurance.md](assurance.md#risk).
- **The vault key is on the same host as the vault.** Anchors that leave the host close this gap. Turn them on. See [evidence-integrity.md](evidence-integrity.md#3-anchors).
- **Multi-tenant (MSSP) support** is partial. Sessions, vault evidence and assurance data carry a tenant ID, the assurance runner can point each tenant at its own engines, and admins can create tenants. The detection, response, intel and assistant services are single-tenant, so the gateway keeps hosted organisations out of them (they see assurance, evidence, risk and their own administration), and a hosted organisation needs its own sensor set. The console has no tenant switcher, so each tenant signs in with its own users.
- **REXDR ignores its own activity.** Its service account signs in to every server over NTLM, and its discovery scan is a port scan, so LC-002, LC-003, LC-004 (admin sign-in), AD-003, STRIKE-001 and STRIKE-004 skip that account and the REXDR host's own addresses. Someone using the stolen service account would not raise those six. Watch its interactive sign-ins, and limit where it may sign in.
- **LC-002 flags any NTLM network sign-in by a person.** Kerberos is the norm in a healthy domain, but servers reached by IP address and older applications still use NTLM. Mark those benign as you meet them.
- **The computer list stops at Active Directory's page size**, 1,000 computers by default.
- **CVE matching starts from the last 8 days of changes in NVD** (`CVE_SYNC_LOOKBACK_DAYS`, 120 at most) and grows from there. An older CVE that NVD has not touched since is not matched.
- **WinRM over HTTPS does not check the server's certificate**, because domain servers usually present self-signed or internal-CA certificates. NTLM still authenticates both ways and the channel is encrypted, but a machine-in-the-middle on the management network is not ruled out. Pinning the organisation's CA is planned.
- **CIS Controls** can't ship without a licence. The framework is wired up but empty until licensed content is supplied.
