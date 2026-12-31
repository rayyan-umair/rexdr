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

## [2.0.0] - 2026-12-31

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
- Experimental Helm chart with `/config` from a ConfigMap; signed, scanned images with SBOMs on every release.
- Setup wizard (`setup` service and the console's **Setup** page): connects an organisation step by step, tests each connection live, and applies with a vault record, restarting only the services affected.
- `scripts/up.sh` checks the machine, installs, starts and updates with one command; `scripts/diagnostics.py` collects states and logs into one file with the secrets removed.
- Sigma rule matches are detections of their own, and a new device counts as known once its alert is marked reviewed.
- An engine whose collector stopped says so on its page and in `/health`, and keeps retrying.
- AI: Anthropic, OpenAI, Gemini, Groq, Ollama or the organisation's own OpenAI-compatible endpoint, optionally through a company proxy.

### Changed
- The v1 desktop launcher is gone. `scripts/up.sh` and the setup wizard replace it.
- Every v1 engine now requires the internal service token.
- nginx answers rate limits with JSON 429 and `Retry-After`.
- AI default models updated, OpenAI through its Responses API, and the Gemini key sent in a header.
- Administrator-only pages are hidden from other roles' navigation.
- Repeated detections update one alert instead of adding more.
- Every image installs exact library versions. Go 1.27, Node 24, nginx 1.30 and DuckDB 2. Docker 25 or newer is required.
- The repository lives at `github.com/rayyan-umair/rexdr`; images publish to `ghcr.io/rayyan-umair/`.

### Fixed
- Windows detections: the user, source address and logon type now reach the detections, and event times are correct.
- Sigma rules are compared with live events, so they can match.
- Port scan, internal pivot, Kerberoasting and AS-REP detections fire on the patterns they describe.
- DNS lookups count for the client that asked, and everyday traffic (IPv6 lookups, connectivity checks, one missing name asked for repeatedly) raises no alert.
- Windows collectors sign in with NTLM instead of Basic authentication, which Windows refuses for domain accounts.
- Other defects inherited from v1 (`tests/test_v1_regressions.py`), and those listed in `docs/review-log.md`.

### Security
- Containment reports success only when Active Directory confirms the change, and account names are escaped before a directory lookup.
- The detection engines hold a session to the same role and organisation rules as the gateway. The three capture engines listen on the server's own network, where any signed-in user could call them directly.
- Each authenticator code is accepted once, and a temporary password admits only the password change.
- Hosted organisations cannot reach the provider's detection, response, intelligence or assistant services.

### Not yet verified
- Windows event collection, Active Directory reads and account containment have been tested with recorded-style data and an in-memory directory, not against a real domain. See `docs/known-limits.md`.

The full history of the reviews before this release is in `docs/review-log.md`.

[Unreleased]: https://github.com/rayyan-umair/rexdr/compare/v2.0.0...HEAD
[2.0.0]: https://github.com/rayyan-umair/rexdr/releases/tag/v2.0.0
