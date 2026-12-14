<!--
  REXDR v2 - Change log
  CHANGELOG.md

  Author  : Rayyan Umair
  Date    : 2026-12-13
  Purpose : What changed in each release, newest first. The release
            workflow copies the section for a tag into its GitHub Release
            page, so a tag without a section here fails on purpose. Format:
            https://keepachangelog.com - versions follow https://semver.org.
-->

# Changelog

## [Unreleased]

## [2.0.0] - 2026-12-13

REXDR becomes a continuous control assurance platform: detections, response and evidence now prove ISO 27001 controls continuously, with every result sealed in a tamper-evident vault.

### Added
- Control assurance: ISO 27001:2022 catalogue, automated control tests, attestations, exceptions, policies, applicability and audits.
- Evidence vault: hash-chained, Ed25519-signed records and evidence packs that verify without REXDR.
- Risk register with annual loss estimates from asset value, and a Time Machine of past posture.
- Detection validation: emulated attacks prove each detection still fires.
- Gateway: sign-in with MFA, six roles, lockout, separation of duties on containment, multi-organisation hosting.
- Console: new design with dark and light themes, a reduced-effects switch and a phone layout.
- Sample organisation (`scripts/seed_sample_data.py`) for test and demo environments.
- Acceptance smoke test, browser end-to-end tests and CI that builds and starts the full stack.
- Helm chart with `/config` from a ConfigMap; signed, scanned images with SBOMs on every release.
- Setup wizard (`setup` service and the console's **Setup** page): connects an organisation step by step, tests each connection live, and applies with a vault record, restarting only the services affected.
- AI: Anthropic, OpenAI, Gemini, Groq, Ollama or the organisation's own OpenAI-compatible endpoint, optionally through a company proxy.

### Changed
- Every v1 engine now requires the internal service token.
- nginx answers rate limits with JSON 429 and `Retry-After`.
- AI default models updated, OpenAI through its Responses API, and the Gemini key sent in a header.
- Administrator-only pages are hidden from other roles' navigation.

### Security (code review, 2026-12-14)
- The gateway judges the normalised path nginx routes on. It used to judge the raw request line, so a path such as `/api/gateway/auth/../../dns/...` was authorised as a sign-in route and delivered to another service.
- Hosted organisations can no longer reach the provider's detection, response, intel or assistant services, which do not separate organisations' data.
- A session started with a temporary password admits only the password change; changing it starts a fresh session.
- Each authenticator code is accepted once.
- The integrations delivery log shows only the caller's organisation.
- The gateway self-assessment (which names administrators without MFA) is limited to administrators, GRC leads and auditors.

### Changed (repository home, 2026-12-14)
- The repository lives at `github.com/rayyan-umair/rexdr`; release images publish to `ghcr.io/rayyan-umair/`.

### Changed (first CI run on GitHub, 2026-12-14)
- The identity engine's directory snapshot runs off its event loop, and every LDAP connection times out (10 s to connect, 30 s for an answer). An unreachable domain controller used to freeze the whole engine and fail its health check, which is what stopped the first CI stack run.
- Domain controllers are chosen by the role the setup wizard records, not only by "DC" in the server name.
- React Router 7.18.7, for advisories published against React Router 6 (open redirect, ReDoS).
- CI scans for secrets with the gitleaks CLI and `.gitleaks.toml`, since the gitleaks action needs a paid licence for organisation repositories; the Python job installs `uvicorn`, which the setup and sample-world tests need.

### Fixed (code review, 2026-12-14)
- Windows collectors sign in with NTLM (encrypted over HTTP) instead of Basic authentication, which Windows refuses for domain accounts.
- A domain account typed as `DOMAIN\name` now works for directory reads, the "disable account" response action and the setup wizard's test.
- A value removed in the setup wizard stays removed instead of falling back to `.env`.
- The Kubernetes audit webhook is rate-limited, and answers 400 to a body that is not JSON.

### Fixed
- Defects inherited from v1, each pinned by a test in `tests/test_v1_regressions.py`.

[Unreleased]: https://github.com/rayyan-umair/rexdr/compare/v2.0.0...HEAD
[2.0.0]: https://github.com/rayyan-umair/rexdr/releases/tag/v2.0.0
