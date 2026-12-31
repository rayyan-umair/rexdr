<!--
  rexdr - Documentation
  README.md - Project overview

  Author  : Rayyan Umair
  Date    : 2026-12-08
  Purpose : What REXDR v2 is, how it is built, and how to run it.
  Updated : 2026-12-31 - Status section; new screenshots; case study.
  Updated : 2026-12-30 - One command installs, starts and updates (scripts/up.sh).
  Updated : 2026-12-14 - The REXDR mark at the top (docs/brand).
  Updated : 2026-12-13 - The setup wizard; AI providers; 19 release images.
  Contact : rayyanxumair@gmail.com
  GitHub  : github.com/rayyan-umair/rexdr

  --- Part of the REXDR v2 platform. ---
-->

<img src="docs/brand/rexdr-mark.svg" width="72" alt="REXDR logo: an R whose leg becomes a check mark">

# REXDR

**Continuous control assurance, built on a detection platform.**

REXDR v1 was an extended detection and response platform: eight engines watching Windows logs, network flows, DNS, Active Directory, assets and vulnerabilities, correlated into attack chains and answered by playbooks.

REXDR v2 keeps all of that and turns it toward a different question. The question is no longer only *"are we under attack?"*. It is also *"are our controls actually working, and can we prove it to an auditor today?"*

Every control in ISO 27001, NIST CSF 2.0 and the other enabled frameworks is tested on a schedule, by machine where possible and by signed attestation where not. Every result is sealed into a hash-chained evidence vault. The detections themselves count as evidence too, but only once a validation test has shown that each one fires.

The audit stops being a spreadsheet exercise. A readiness percentage, an estimated annual loss for every open gap, and an evidence pack that an auditor can verify without REXDR are all one click away.

### Status

Version 2.0.0 has been installed and tested on Ubuntu 24.04 with real network traffic, and CI builds and tests the whole stack on every push. **Windows event collection, Active Directory reads and account containment have not yet been tested against a real domain**, only with recorded-style data. Try them in a lab before relying on them. [known-limits.md](docs/known-limits.md) lists everything that has and has not been verified.

---

## What it does

| Area | What you get |
|---|---|
| **Control assurance** | Six frameworks in one catalog: CSF 2.0 (106), ISO 27001:2022 Annex A (93), an NIST 800-53 core subset, SOC 2 TSC, PCI DSS 4.0 and CIS v8 (licence-gated). Controls are cross-mapped, so one piece of evidence satisfies every control it supports. |
| **Evidence vault** | Append-only and hash-chained, with Ed25519-signed checkpoints written out as anchor files. *Time Machine* shows the posture as it stood on any past date, with backfilled evidence flagged. |
| **Automated tests** | 17 built-in checks (patch SLA, MFA coverage, log sources, unknown hosts, privileged changes…). Each detection also gets an auto-generated `VAL-` test. |
| **Attestations** | Evidence a machine can't collect: policy reviews, access reviews, training. Each one lapses on its cadence, and a lapsed attestation puts its controls *at risk*. It never leaves them green. |
| **Exceptions** | An accepted failure shows as *excepted*, with an owner and an expiry no more than twelve months out. It is never quietly counted as passing. |
| **Risk** | FAIR-style Monte Carlo per risk (PERT magnitudes, Poisson frequency, seeded), plus a joint portfolio simulation so the totals stay honest. |
| **Reports** | Auditor evidence pack (zip with PDF, OSCAL, vault bundle, signed checkpoint and SHA-256 manifest), executive report, Statement of Applicability (PDF or CSV), OSCAL 1.1.2 Assessment Results and POA&M. |
| **Detection validation** | Signed test content that runs only inside an allowlisted lab, plus replay tests and a regression watcher that re-tests a rule whenever it changes. |
| **Detection** | All v1 engines, a full Sigma evaluator, and new cloud sources: Entra ID, AWS CloudTrail, Kubernetes audit, Zeek and Suricata. |
| **Threat intelligence** | MISP, OpenCTI and abuse.ch feeds. A newly published indicator is retro-hunted through archived DNS and flow history. |
| **Governed response** | Containment needs an approval, and the requester can't approve their own. Every action can be rolled back. Cases carry SLAs, notes and a timeline. |
| **Assistant** | Answers questions over your own data through a SQL guard that allows read-only queries only. Every claim must cite evidence, and every interaction is recorded in the vault. |
| **Setup wizard** | Connect an organisation from the console instead of a config file: network zones, the capture card (with live packet rates, so the mirror port shows itself), Windows servers and the directory, discovery, Entra ID, AWS and Kubernetes, threat feeds, the AI provider, single sign-on, alert channels and the validation lab. Each step is tested live before anything changes, and Apply restarts only the services that read what changed. |
| **AI** | Anthropic, OpenAI, Google Gemini, Groq, a self-hosted Ollama, or the organisation's own OpenAI-compatible endpoint (Azure OpenAI, LiteLLM, vLLM), optionally through a company proxy. Off by default; everything it writes is a draft for a person. |
| **Platform** | Single sign-on (OIDC with PKCE), TOTP MFA, six roles, time-boxed external auditor accounts, encrypted alert channels (Slack, Teams, email, Jira, ServiceNow, signed webhooks), an experimental Helm chart, and signed releases. |

---

## The console

The design language is *thin glass, one light*.

- **Glass and light.** At night the panes are smoked black glass with white light behind them. By day they are frosted white glass with a dark hue behind them.
- **Thin glass.** The glass is very clear and very blurred, with crisp edges: a dark line outside, a bright line inside, and the strongest catch along the top. One lamp's reflection crosses every pane together and slides as the pointer moves.
- **No decorative colour.** Light is monochrome, controls are monochrome, and the **assurance seal**'s foil is polished chrome. Colour appears only where it carries meaning: control states.
- **The seal.** It carries the security-print heritage: guilloché line-work, a microtext rim, and a glass dome over engraved numerals.
- **Reduced effects.** The square switch in the top bar makes every pane solid, with no blur or moving reflection, for anyone who finds translucency hard to read or runs a slower machine. It also turns on by itself when the operating system asks for reduced transparency.
- **Type.** One clean typeface, Onest, sets everything from headlines to tables. Geist Mono sets hashes and record numbers. Both are self-hosted, so the console works air-gapped.

![The assurance seal in both themes](docs/screenshots/assurance-seal.png)

![Overview in the Obsidian theme](docs/screenshots/overview-obsidian.png)

| | |
|---|---|
| ![Risk register in the Platinum theme](docs/screenshots/risk-platinum.png) | ![Sign-in](docs/screenshots/sign-in.png) |

![The setup wizard testing the capture card: live packet rates show which card is on the mirror port](docs/screenshots/setup-obsidian.png)

Try it with no backend at all:

```bash
cd frontend
npm install
VITE_DEMO=1 npm run dev        # or choose "Explore the demo workspace" on the sign-in page
```

The demo workspace (Northwind Credit Union) is sample data generated in the browser. Nothing in it is a real record.

`npm run build:preview` builds the same demo as one self-contained HTML file (`frontend/dist-preview/index.html`), with scripts, styles and fonts inlined, for showing the console anywhere without a server.

---

## Architecture at a glance

```
                       ┌──────────────── nginx (TLS, auth_request) ────────────────┐
  browser ── HTTPS ──▶ │  /api/<service>/…  → session checked at gateway /auth/verify│
                       └──────────────┬──────────────────────────────────────────────┘
                                      │ internal network only
   ┌──────────── control plane ───────┴───────────────────────────────────────┐
   │ gateway 8010 · vault 8011 · assurance 8012 · validation 8013              │
   │ cloud-sources 8014 · intel 8015 · ai-gateway 8016 · integrations 8017     │
   │ setup 8019                                                                │
   └──────────────┬───────────────────────────────────────────▲───────────────┘
                  │ reads engine APIs                          │ evidence
   ┌──────────── data plane (v1 engines) ─────────────────────┴───────────────┐
   │ windows-event 8000 · network-flow 8001 · siem 8002 · dns 8003             │
   │ identity 8004 · response 8005 · asset-discovery 8006 · vulnerability 8007 │
   └──────────────────────────────────────────────────────────────────────────┘
```

Each service is a FastAPI app that owns a single DuckDB file. Services talk over HTTP on an internal network, using the `X-REXDR-Internal` token. See [docs/architecture.md](docs/architecture.md).

---

## Running it

**Requirements:** a Linux host with Docker 25 or newer and Compose 2.24 or newer, 8 GB of RAM and 20 GB of free disk. The Windows engines need WinRM and LDAP access to the domain.

```bash
# Checks this machine, creates the secrets and a TLS certificate, builds, starts, waits until healthy
bash scripts/up.sh --hostname rexdr.example.com

# The first admin password (unless BOOTSTRAP_ADMIN_PASSWORD was set)
docker compose exec gateway cat /data/bootstrap-admin.txt
```

Run `bash scripts/up.sh` again to update after a `git pull`: it never replaces a secret, a setting or data. If something goes wrong, `python3 scripts/diagnostics.py` collects states and logs into one file with the secrets removed.

Open `https://<host>/` and sign in as `admin`. You will be asked to change the password and to enrol an authenticator app before admin rights unlock. Then open **Setup** and work down the steps: fill in each one, press **Test connection**, and **Apply** at the end. Settings already in `.env` show up in the wizard marked *from .env*, so an existing install carries over. Editing `.env` by hand still works; the wizard's saved values win where both are set.

For Kubernetes there is an experimental Helm chart in `deploy/helm/rexdr`. See [docs/deployment.md](docs/deployment.md).

### Tests

Unit and service tests, no running stack needed:

```bash
export PIP_CONSTRAINT=core-shared/constraints.txt       # the versions the images install
pip install -e core-shared pytest
for f in engines/*/requirements.txt engines/dns/brain/requirements.txt; do pip install -r "$f"; done
sudo apt install nmap                                   # the discovery engine loads it
pytest -q tests                                         # every service, and each detection engine from collector output to detection
cd frontend && npm run build
```

Against a running stack (test environments only; each step is safe to re-run):

```bash
bash scripts/wait_for_stack.sh                       # every health check green
python3 scripts/smoke_test.py --url https://<host> --insecure --compose
docker compose --profile sample up -d sample-world   # optional: a sample organisation
python3 scripts/seed_sample_data.py --url https://<host> --insecure
cd frontend && npx playwright install chromium && REXDR_URL=https://<host> npm run e2e
```

- **`smoke_test.py`** completes first sign-in itself (new admin password, MFA), creates `smoke-` users and checks sign-in, refusals, lockout, roles, separation of duties, every service through nginx, reports and an independently verified evidence pack. Credentials go to `.rexdr-smoke.json` (mode 600).
- **`seed_sample_data.py`** creates the organisation **`sample`** - Northwind Credit Union, a fictional firm - fed by the `sample-world` service, then runs its control tests and records attestations, exceptions, policies, an audit and applicability decisions. Sign in with Organisation ID `sample`. Your own organisation's data is untouched.
- **`npm run e2e`** drives the console in Chromium through nginx: every page, a control drawer, vault verification, theme and glass switches, sign-out, the phone layout and the sample organisation.

CI (`.github/workflows/ci.yml`) runs all of this on every push, plus Helm lint, schema checks and a dry-run install.

### Releases

A tag `vX.Y.Z` publishes 19 signed, scanned images to `ghcr.io/<owner>/rexdr-*` and a release page with notes from `CHANGELOG.md`. Prepare one with `python3 scripts/bump_version.py <version>`, and install one with `docker-compose.release.yml` after `scripts/verify_release.sh` passes. Each script explains its use in its header.

---

## Documentation

| Document | Covers |
|---|---|
| [architecture.md](docs/architecture.md) | Services, data flow, storage, retention |
| [evidence-integrity.md](docs/evidence-integrity.md) | Hash chain, checkpoints, anchors, how an auditor verifies a pack |
| [assurance.md](docs/assurance.md) | Frameworks, control states, tests, attestations, exceptions, risk model |
| [validation.md](docs/validation.md) | Lab setup, signed test content, safety rails |
| [security.md](docs/security.md) | Roles, sessions, SSO, MFA, secrets, hardening |
| [deployment.md](docs/deployment.md) | Compose, the setup wizard, Helm, upgrade from v1, backups |
| [api.md](docs/api.md) | Every v2 endpoint by service |
| [case-study.pdf](docs/case-study.pdf) | Why and how REXDR v2 was built, and what testing found |
| [known-limits.md](docs/known-limits.md) | What has and has not been exercised end to end |
| [review-log.md](docs/review-log.md) | What the reviews before 2.0.0 found and fixed |

---

## Licence

Proprietary. © 2026 Rayyan Umair. All rights reserved. See [LICENSE.md](LICENSE.md).

Framework content keeps its own licence. NIST material is public domain. ISO 27001 Annex A titles are paraphrased; buy the standard for the normative text. CIS Controls ship disabled until you supply licensed content. See [docs/assurance.md](docs/assurance.md#licensing).

*Rayyan Umair · rayyanxumair@gmail.com · github.com/rayyan-umair/rexdr*
