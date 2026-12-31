<!--
  rexdr - Documentation
  security.md - Identity, access, secrets and hardening

  Author  : Rayyan Umair
  Date    : 2026-12-08
  Purpose : How REXDR authenticates people and services, what each role
            may do, where secrets live, and how to harden a deployment.
  Contact : rayyanxumair@gmail.com
  GitHub  : github.com/rayyan-umair/rexdr

  --- Part of the REXDR v2 platform. ---
-->

# Security model

REXDR holds the evidence an organisation shows its auditors, and it can disable accounts in Active Directory. So it is a target in its own right. v1 trusted its network: every engine API was open to anything that could reach it. v2 trusts nothing that hasn't authenticated.

## Request path

```
browser ──HTTPS──▶ nginx ──auth_request──▶ gateway /auth/verify ──▶ 200 / 401 / 403
                     │                                (session + route policy)
                     └──▶ service (only if 200)
```

1. **nginx** terminates TLS, applies rate limits (a stricter one on sign-in), and sends every `/api/*` and `/ws-api/*` request through `auth_request`.
2. **The gateway** checks the session (`rexdr_session` cookie or `Authorization: Bearer`), then checks the route policy (`core-shared/rexdr_core/policy.py`). It returns the user, role and tenant to nginx.
3. **Each service** checks the session again. v2 services enforce role checks route by route. The v1 engines mount `ServiceAuthMiddleware`, which accepts the internal token, or a session that the same route policy allows: role, method and organisation. Only `/health` and `/info` stay open, for liveness probes. If nginx were bypassed, every service would still refuse a caller the gateway would have refused.

Engine ports bind to `127.0.0.1` in Compose. Packet-capture engines use host networking. `scripts/harden_host.sh` firewalls their ports so only Docker's bridge networks can reach them. Run it on any shared network: a session that was signed out is refused by the gateway at once, but by an engine called directly only when it expires.

## Sessions

- HS256 JWTs signed with `JWT_SECRET`, lasting `SESSION_TTL_HOURS` (12 by default).
- The cookie is `HttpOnly`, `Secure` and `SameSite=Strict`.
- Any request that changes state must also carry `X-REXDR-Client: web`. A cross-site form can't set that header, so this blocks CSRF even in a browser that ignores SameSite.
- Signing out clears the cookie. Disabling a user takes effect at their next request, because the gateway checks that the user is still active on every verify.

## Passwords, MFA and lockout

- Passwords are hashed with scrypt and must be at least 12 characters (`PASSWORD_MIN_LENGTH`).
- After 5 failed sign-ins the account locks for 15 minutes (`LOCKOUT_THRESHOLD`, `LOCKOUT_MINUTES`).
- TOTP MFA works with any authenticator app.
- **Admins are held to viewer rights until they enrol MFA** (`REQUIRE_MFA_FOR_ADMINS=true`). The console walks them through enrolment.
- The first admin password is random, unless `BOOTSTRAP_ADMIN_PASSWORD` is set. It is written once to `/data/bootstrap-admin.txt` with mode 0600, and must be changed at first sign-in.

## Single sign-on

OIDC with PKCE works with Entra ID, Okta, Google, Keycloak and any other compliant provider. Set `OIDC_ENABLED=true`, along with the issuer, client ID and secret, and register `https://<host>/api/gateway/sso/callback` as the redirect URI.

Roles come from a claim (`OIDC_ROLE_CLAIM`, `groups` by default) through `OIDC_ROLE_MAP`:

```
OIDC_ROLE_MAP={"SOC-Leads":"responder","SOC-Analysts":"analyst","GRC":"grc"}
```

A user who belongs to several mapped groups gets the highest of their roles. A user whose groups don't map to any role gets `OIDC_DEFAULT_ROLE`, which is `viewer` by default, and can't be granted more than that without a mapping. If your identity provider enforces MFA, REXDR doesn't ask a second time.

## Roles

| Role | Can |
|---|---|
| **Administrator** | Everything, including people, alert channels and tenants |
| **Incident responder** | Approve or reject containment, roll back actions, start lab validation runs, work cases |
| **Security analyst** | Triage detections, request containment, work cases, replay Sigma rules |
| **GRC lead** | Manage controls, attestations, exceptions, policies, risks, audits and reports |
| **External auditor** | Read assurance and evidence for one audit only; download reports; use the auditor simulator. Accounts expire automatically. |
| **Viewer** | Read everything except administration |

The policy is first-match and deny-by-default. A route no rule names is refused.

**Separation of duties:** the person who requests a containment action can never approve it. An approval made through the API is rejected even for an admin.

## Service-to-service calls

Services call each other with `X-REXDR-Internal: <INTERNAL_TOKEN>`. The value is compared in constant time. nginx blanks this header on every proxied request, so a browser can never present it.

Some endpoints accept only internal calls: recording evidence in the vault, and the identity engine's lockdown and enable actions.

## Secrets

`scripts/generate_secrets.py` writes these to `.env`:

| Secret | Used for |
|---|---|
| `JWT_SECRET` | Signing sessions |
| `INTERNAL_TOKEN` | Service-to-service calls |
| `INTEGRATIONS_KEY` | Fernet key that encrypts alert-channel credentials at rest |

It also creates a self-signed TLS certificate in `nginx/certs/`. Replace that certificate with one from your CA. Run the script with `--rotate` to replace all three secrets. Rotating `JWT_SECRET` signs everyone out. Rotating `INTEGRATIONS_KEY` means re-entering channel credentials.

Two keys are created by services on first start:

- **The vault signing key** (`/keys/vault_ed25519.pem`). Back it up offline. See [evidence-integrity.md](evidence-integrity.md).
- **The validation signing key.** This one is created by *you* with `scripts/sign_validation_tests.py --init` and kept off the host. Only its public half is deployed.

Never commit `.env`, `nginx/certs/` or any `*.pem`. `.gitignore` excludes them.

## Containers

Every v2 service runs as a non-root user, with a read-only root filesystem, `no-new-privileges`, and a tmpfs for `/tmp`. Data, keys and anchors live in separate volumes, so you can back them up, and lock them down, independently.

## Release integrity

The release workflow builds images, generates an SBOM, and signs both with cosign keyless signing. Before deploying, check a release with `scripts/verify_release.sh <version>`.

## AI assistant

- The assistant can only run `SELECT` statements. A `sqlglot` parser rejects anything else, along with file and network functions.
- Queries run against DuckDB with external access disabled.
- A question is answered with the SQL that was run and the rows it returned, so every answer can be checked against its source.
- Every finding the auditor simulator produces must cite control or attestation IDs present in the data it was given. A finding with a missing or unknown citation is dropped and listed as rejected. It is never shown as a finding.
- Every question and answer is sealed into the vault as `ai_interaction` evidence.
- In regulated environments, point `AI_PROVIDER=ollama` at a self-hosted model so no data leaves the network.

## Reporting a vulnerability

Email rayyanxumair@gmail.com. Please don't open a public issue.
