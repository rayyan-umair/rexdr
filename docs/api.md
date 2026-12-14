<!--
  rexdr - Documentation
  api.md - HTTP API reference for the v2 services

  Author  : Rayyan Umair
  Date    : 2026-12-08
  Purpose : Every v2 endpoint, grouped by service, with the role it needs.
  Contact : rayyanxumair@gmail.com
  GitHub  : github.com/rayyan-umair/rexdr

  --- Part of the REXDR v2 platform. ---
-->

# API reference

All endpoints are served at `https://<host>/api/<service>/<path>` and need a session:

- **Browsers** use the `rexdr_session` cookie, and add `X-REXDR-Client: web` on any request that changes state.
- **Scripts** send `Authorization: Bearer <token>`. `POST /api/gateway/auth/login` returns the token alongside the cookie.

Every service also serves interactive OpenAPI docs at `/docs` on its own port. These are reachable only from the host.

**Roles** in the tables: *any* means any signed-in user. Every named role also includes admin. *internal* means service-to-service only. A service calling with the internal token acts with admin rights in the tenant it names.

## gateway: `/api/gateway`

| Method | Path | Role | Does |
|---|---|---|---|
| POST | `/auth/login` | public | Sign in with username, password and TOTP code if enrolled. `tenant_id` selects the organisation (default `default`). nginx allows 10 a minute per address and answers JSON 429 with `Retry-After` beyond that |
| POST | `/auth/logout` | any | End the session |
| GET | `/auth/me` | any | Current user, role, MFA state, restrictions |
| POST | `/auth/password` | any | Change your password |
| POST | `/auth/totp/setup` · `/auth/totp/enable` | any | Enrol an authenticator app |
| GET | `/auth/verify` | nginx | Session and route check used by `auth_request` |
| GET | `/sso/status` · `/sso/login` · `/sso/callback` | public | OIDC sign-in with PKCE |
| GET / POST | `/users` | admin | List or create people. Administrators of the default organisation may pass `tenant_id` (a query parameter on GET, a body field on POST) to act in an organisation they host |
| PATCH | `/users/{id}` | admin | Change role, name or active state (revokes their sessions) |
| POST | `/users/{id}/reset-password` | admin | Issue a one-time password (default-organisation administrators: any hosted organisation) |
| POST | `/auditors` | admin | Create a time-boxed auditor account scoped to one audit |
| GET / POST | `/tenants` | admin | Tenants (MSSP mode). Creating an existing ID answers 409 |
| GET | `/audit-log` | admin, auditor | Platform audit log |
| GET | `/fleet` | any | Service versions and health |
| GET | `/self-assessment` | any | Facts about REXDR's own access control, used by the assurance checks |

## vault: `/api/vault`

| Method | Path | Role | Does |
|---|---|---|---|
| POST | `/evidence` | internal | Append a record |
| GET | `/evidence` | any | Search records by kind, control, subject or time |
| GET | `/evidence/{id}` | any | One record with its hashes |
| GET | `/as-of` | any | Evidence in effect at `at`; `include_late` flags backfilled records |
| GET | `/stats` | any | Count, head, last checkpoint |
| GET | `/verify` | any | Walk the full chain and check every checkpoint |
| GET / POST | `/checkpoints` | any / grc, responder | List checkpoints, or sign one now |
| GET | `/public-key` | public | Ed25519 public key (PEM) |
| POST | `/export` | any | Self-verifying bundle of selected records |

## assurance: `/api/assurance`

| Method | Path | Role | Does |
|---|---|---|---|
| GET | `/frameworks` | any | Enabled frameworks with readiness |
| GET | `/controls` · `/controls/{uid}` | any | Controls with state, tests, evidence and cross-mappings |
| GET | `/posture` | any | Current posture for a framework |
| GET | `/posture/trend` | any | Daily readiness snapshots |
| GET | `/posture/as-of` | any | Time Machine posture |
| GET | `/tests` · `/tests/{id}` | any | Test definitions and latest results |
| POST | `/tests/{id}/run` | grc | Run an automated test now |
| GET | `/attestations` | any | Attestations with owner, cadence and status |
| POST | `/attestations/{id}/submit` | any except auditor, viewer | Upload evidence (multipart), usually by the attestation's owner |
| GET | `/attestations/files/{sha256}` | any | Download a submitted file |
| POST | `/attestations/submissions/{id}/review` | grc | Accept or reject a submission |
| GET / POST | `/exceptions` | any / grc | List or create exceptions |
| POST | `/exceptions/{id}/revoke` | grc | End an exception early |
| GET / POST | `/policies` | any / grc | Policy register |
| GET | `/assets` · PUT `/assets/{id}` | any / grc | Asset value and criticality for risk |
| GET / POST | `/risks` | any / grc | Risk register |
| GET / PATCH | `/risks/{id}` | any / grc | Risk detail with simulation; change treatment or inputs |
| PUT | `/applicability/{uid}` | grc | Mark a control applicable or not, with justification |
| GET | `/soa` | any | Statement of Applicability data |
| GET / POST | `/audits` | any / grc | Audit engagements and periods |
| GET | `/coverage` | any | ATT&CK coverage, measured by validated detections |
| GET | `/oscal/assessment-results` · `/oscal/poam` · `/oscal/catalog/{fw}` | any | OSCAL 1.1.2 JSON |
| POST | `/reports/evidence-pack` | any (auditors limited to their audit) | Auditor evidence pack (zip) |
| POST | `/reports/executive` | grc, responder, viewer | Executive report (PDF) |
| GET | `/reports/soa.{pdf\|csv}` | any | Statement of Applicability |

## validation: `/api/validation`

| Method | Path | Role | Does |
|---|---|---|---|
| GET | `/tests` | any | Test catalog with signature state |
| POST | `/runs` | responder | Start a run. Emulation needs `confirm_lab: true`. |
| GET | `/runs` | any | Run history with step logs and latency |
| GET | `/results/latest` | any, internal | Latest result per detection, used by `VAL-` tests |
| POST | `/catalog/reload` | responder | Reload and re-verify test files |

## cloud-sources: `/api/cloud-sources`

| Method | Path | Role | Does |
|---|---|---|---|
| GET | `/sources` | any | Connector status per source |
| GET | `/posture` | any | MFA coverage, CloudTrail regions, Kubernetes audit state |
| GET | `/detections` | any | CLD-, K8S- and NSM- detections (shared detection routes) |
| POST | `/ingest/k8s-audit` | webhook token | Kubernetes audit webhook, served at `/ingest/k8s-audit` |

## intel: `/api/intel`

| Method | Path | Role | Does |
|---|---|---|---|
| GET | `/feeds` | any | Feed status and last pull |
| GET / POST | `/indicators` | any / analyst, responder | Search indicators, or add one by hand |
| POST | `/hunt` | analyst, responder | Retro-hunt an indicator over the archive |

## ai: `/api/ai`

| Method | Path | Role | Does |
|---|---|---|---|
| GET | `/status` | any | Provider and model, or not configured |
| POST | `/ask` | analyst, responder, grc | Question → guarded SQL → rows |
| POST | `/explain` | analyst, responder, grc | Plain-language explanation of a record |
| POST | `/draft/incident-report/{case_id}` · `/draft/sigma` | analyst, responder, grc · analyst | Drafts; a Sigma draft is compiled before it is returned |
| GET | `/drafts` | analyst, responder, grc | Previous drafts |
| POST | `/auditor-simulator` | any | Findings an auditor would raise, each with citations |

## integrations: `/api/integrations`

| Method | Path | Role | Does |
|---|---|---|---|
| POST | `/dispatch` | internal | Send an event to every matching channel |
| GET / POST | `/channels` | grc / admin | List or add channels (secrets encrypted) |
| PATCH / DELETE | `/channels/{id}` | admin | Change or remove a channel |
| POST | `/channels/{id}/test` | admin | Send a test message |
| GET | `/deliveries` | grc | Delivery log |

## response: `/api/response` (v2 additions)

| Method | Path | Role | Does |
|---|---|---|---|
| GET / POST | `/approvals` | any / analyst | Pending and past containment requests; request one |
| POST | `/approvals/{id}/approve` · `/reject` | responder | Decide. The requester can't decide their own request. |
| POST | `/actions/{id}/rollback` | responder | Undo an executed action |
| GET | `/actions` | any | Action history |
| PATCH | `/cases/{id}` | analyst | Status, assignee, severity |
| POST | `/cases/{id}/notes` | analyst | Add a note to the timeline |

## siem: `/api/siem` (v2 additions)

| Method | Path | Role | Does |
|---|---|---|---|
| POST | `/rules/validate` | analyst | Compile a candidate rule without loading it |
| POST | `/replay/events` | analyst, internal | Dry-run events through the Sigma engine |
| GET | `/rules` | any | Loaded rules, with a content `fingerprint` per rule |

The other v1 endpoints keep their paths. Every engine now mounts `ServiceAuthMiddleware`, so each one needs a session or the internal token; only `/health` and `/info` stay open. Their docstrings in each engine's `api.py` describe them.
