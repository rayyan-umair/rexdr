<!--
  rexdr - Documentation
  architecture.md - Services, data flow and storage

  Author  : Rayyan Umair
  Date    : 2026-12-08
  Purpose : How the REXDR v2 services fit together and why they are split
            the way they are.
  Contact : rayyanxumair@gmail.com
  GitHub  : github.com/rayyan-umair/rexdr

  --- Part of the REXDR v2 platform. ---
-->

# Architecture

## Two planes

**The data plane** is the v1 detection platform, unchanged in shape. It collects telemetry, detects threats, correlates them into attack chains, and responds.

**The control plane** is new in v2. It reads what the data plane knows, decides whether each control is working, seals the proof, and reports on it.

| Plane | Service | Port | Owns |
|---|---|---|---|
| Data | windows-event | 8000 | WinRM collection, Windows detections (LC-*) |
| Data | network-flow | 8001 | Packet capture, flows, beaconing and exfiltration detections (host network) |
| Data | siem | 8002 | Sigma evaluation, cross-engine correlation, attack chains, replay |
| Data | dns | 8003 | Passive DNS, DGA and tunnelling detections (host network) |
| Data | identity | 8004 | LDAP and AD events, privileged-group changes, lockdown and enable |
| Data | response | 8005 | Playbooks, approvals, actions and rollback, cases and SLAs |
| Data | asset-discovery | 8006 | Scheduled scans, inventory (host network) |
| Data | vulnerability | 8007 | CVE cache matched against discovered services |
| Data | entity-store | 8008 | The shared entity model and risk scores |
| Control | gateway | 8010 | People, sessions, SSO, MFA, route policy, platform audit log |
| Control | vault | 8011 | Evidence chain, signed checkpoints, Time Machine |
| Control | assurance | 8012 | Catalog, tests, attestations, exceptions, risk, reports, OSCAL |
| Control | validation | 8013 | Replay, emulation and operator tests for detections |
| Data + control | cloud-sources | 8014 | Entra ID, CloudTrail, Kubernetes audit, Zeek and Suricata (CLD-*, K8S-*, NSM-*) |
| Data + control | intel | 8015 | MISP, OpenCTI and abuse.ch feeds; retro-hunting over the archive |
| Control | ai-gateway | 8016 | Guarded questions, explanations, drafts, auditor simulator |
| Control | integrations | 8017 | Alert channels and delivery log |

## How a control becomes green

```
 asset-discovery ─┐
 vulnerability ───┤   engine APIs      ┌──────────────┐  result + findings   ┌───────┐
 identity ────────┼──────────────────▶ │  assurance   │ ───────────────────▶ │ vault │
 response ────────┤   (internal token) │  check runs  │   control_test       └───┬───┘
 cloud-sources ───┘                    └──────┬───────┘                          │
                                              │ posture = f(evidence as of t) ◀──┘
                                              ▼
                                    control state · readiness · risk
```

1. The assurance runner starts every automated test on its own schedule.
2. Each check calls engine APIs with the internal token and returns pass, fail or no data, plus its findings.
3. The result is sealed in the vault. If the test failed, a risk is opened or updated. If it passed, the linked risk is closed.
4. Control states are computed from evidence, not stored as the source of truth. The current posture uses the service's own copy of the latest results. Time Machine and closed-audit reports recompute the posture from the vault as of the moment asked, using the same function. A daily readiness snapshot is kept only to draw the trend line.

## How a detection becomes evidence

```
 validation ──run──▶ lab / replay ──▶ engine detects ──▶ validation sees it ──▶ vault (validation_run)
                                                                                    │
                       assurance VAL-<code> test reads the latest run ◀─────────────┘
```

A detection mapped in `catalog/mappings/detections.yaml` supports its controls only through its `VAL-` test. A detection that has never fired in validation therefore leaves its controls *not assessed* or *at risk*. It never counts as passing.

## How a response is governed

```
 siem chain ─▶ response: playbook match ─▶ safe actions run now
                                        └▶ containment → approval request ─▶ responder approves
                                                                         └▶ action runs ─▶ vault
                                                                              └▶ rollback available
```

Every request, decision, action and rollback is evidence. So is every case file, along with its chain hash.

## Storage

- **One DuckDB file per service, one writer each.** No service opens another service's file. Everything crosses between services over HTTP. This keeps v1's simplicity and avoids DuckDB's cross-process locking problems.
- **Telemetry** ages into Parquet (`rexdr_core.retention`). DuckDB queries the Parquet files directly when the intelligence service retro-hunts or the assistant searches older data.
- **Evidence** stays in the vault indefinitely and is never archived.

## Shared core (`core-shared/rexdr_core`)

| Module | Provides |
|---|---|
| `identity` | Engine IDs, ports, DB file names, version |
| `settings` | Base settings every service extends (`.env` aware) |
| `security` | Roles, principals, JWT, `get_principal`, `require_roles`, `require_internal`, canonical JSON |
| `service_app` | `create_service_app()`, which adds `/health` and `/info` |
| `vault_client` | Spool-first evidence writer: if the vault is down, evidence waits on disk and is replayed in order |
| `engine_api` | A small client for calling other services |
| `detection_store` | The shared detections table and its routes, for new detection producers |
| `retention` | Hot-to-cold archiving |

Every engine image builds `FROM rexdr-base:2.0.0`, so the core library can never differ between services.

## Frontend

React 18 with Vite. Routes load lazily, one bundle per page.

- **Design tokens** are CSS variables (`src/design/tokens.js`, `global.css`), switched by `data-theme="obsidian" | "platinum"`.
- **Type:** Instrument Serif for display, Instrument Sans for interface text, JetBrains Mono for hashes and identifiers.
- **Shared components** are in `src/v2/ui.jsx`. The pages are in `src/v2/pages/`.
- **The demo workspace** (`src/lib/demo.js`) answers every API call in the browser, so the console can be explored with no backend.
