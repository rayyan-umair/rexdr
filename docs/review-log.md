<!--
  rexdr - Documentation
  review-log.md - What the reviews before v2.0.0 found

  Author  : Rayyan Umair
  Date    : 2026-12-31
  Purpose : The defects found and fixed between the first v2 build and its
            release, review by review. CHANGELOG.md has the summary.
  Contact : rayyanxumair@gmail.com
  GitHub  : github.com/rayyan-umair/rexdr

  --- Part of the REXDR v2 platform. ---
-->

# Review log

What each review before v2.0.0 found, newest first. Every defect here was fixed before the release.

## Final review (2026-12-31)

### Security

- The network flow, DNS and device discovery engines listen on the server's own network and accepted any valid session. A read-only user, or a hosted organisation's, could copy their session and call them directly, past the gateway's role and organisation checks. Every detection engine now applies the gateway's policy itself.

### Fixed

- The release workflow named an image scanner tag that no longer exists. Every GitHub action is now pinned to a commit.
- The base image shipped old `pip`, `setuptools` and `wheel` with known vulnerabilities, which the release scan would have refused. They and the system packages are updated when the image is built, and the finished service images carry none of these build tools.
- `POST /siem/replay` read a folder that nothing could write to and reported an empty result. It reads `config/replay/` and answers 404 when the file is missing.
- The lab script did not create the account REXDR collects with, or audit several events the detections read.

### Removed

- The v1 desktop launcher, which could not install v2.

## First installation on a real network (2026-12-31)

### Fixed

- SIEM looked up a name Docker cannot resolve about five times a second, for ever, and REXDR raised an alert about it. It no longer subscribes to the DNS engine, whose detections it reads over HTTP.
- The DNS engine no longer publishes on port 5557. Nothing read it, and it was open to the whole network without a sign-in.
- The scan speed chosen in the setup wizard was ignored: nmap received `T3` as a host name instead of `-T3` as an option.
- DNS-004 counts different missing names, not one name asked for repeatedly. DNS-002 no longer counts AAAA (IPv6) lookups. DNS-001 and DNS-003 skip the connectivity checks and key-named hosts in `engines/dns/intel/trusted_domains.txt`.
- The header shows the organisation's name from the setup wizard, and a hosted organisation's reports carry its own name instead of the provider's.
- The DNS-003 validation test used a rhythm the detection ignores, so it could never pass.

## Second review (2026-12-30)

### Added

- `scripts/up.sh`: checks the machine, installs, starts and updates with one command.
- `scripts/diagnostics.py`: container states and logs in one file, with every secret removed.
- Sigma rule matches are detections, shown on the SIEM page.
- **Mark reviewed** beside **Mark benign**. A new device counts as known once its alert has been reviewed.
- An engine whose collector stopped says so on its page and in `/health`, and keeps retrying.
- Tests that run every detection engine from its collector's output to the detection, and check what services ask of each other.

### Fixed

- **Windows detections.** The event's own fields (user, source address, logon type) were dropped before the detections ran, so no user- or address-based detection could fire. Event times were the server's local time marked as UTC. Two events in the same millisecond were stored as one.
- **Sigma rules** were compared with finished detections instead of events, so none could match live traffic.
- **Port scan and internal pivot** looked at a time window that had always passed by the time a flow was recorded.
- **DNS answers** were counted as lookups by the DNS server. Each lookup is now one event, for the client that asked.
- **Kerberoasting** counted tickets for computers and never matched accounts written as `name@REALM`. A mistyped password was reported as AS-REP roasting.
- **Control tests** asked the engines for more rows than they allow and recorded "no data" on real installations. Tests with nothing to look at yet now say so instead of passing.
- **Patch deadlines** restarted every hour, so an overdue vulnerability never breached its SLA.
- **Closing a case** reopened the same attack chain within seconds.
- **DuckDB 2:** an engine's threads shared one connection, which DuckDB 2 refuses and DuckDB 1 could answer with another query's rows.
- The packet capture could stop for good on a busy network.
- Times from the detection engines carried no zone, so a browser showed them hours off.
- A page that fails shows the reason in its place instead of blanking the console.
- Hosted organisations' control tests read the provider's zones and servers.

### Changed

- Every image installs exact library versions (`core-shared/constraints.txt`).
- Go 1.27, Node 24 and nginx 1.30, with current `golang.org/x` libraries.
- Services are checked every 3 seconds while starting instead of every 30, so the stack comes up sooner. Container logs are capped at 30 MB per service. Docker 25 or newer is required.
- Repeated detections update one alert instead of adding more.

### Security

- Containment reports success only when Active Directory confirms the change. A refused change used to be recorded as done.
- The username in an account lookup is escaped, so a crafted name in an event log cannot select another account.

## Repository home (2026-12-14)

### Changed

- The repository lives at `github.com/rayyan-umair/rexdr`; release images publish to `ghcr.io/rayyan-umair/`.

## First CI run on GitHub (2026-12-14)

### Changed

- The identity engine's directory snapshot runs off its event loop, and every LDAP connection times out (10 s to connect, 30 s for an answer). An unreachable domain controller used to freeze the whole engine and fail its health check, which is what stopped the first CI stack run.
- Domain controllers are chosen by the role the setup wizard records, not only by "DC" in the server name.
- React Router 7.18.7, for advisories published against React Router 6 (open redirect, ReDoS).
- CI scans for secrets with the gitleaks CLI and `.gitleaks.toml`, since the gitleaks action needs a paid licence for organisation repositories; the Python job installs `uvicorn`, which the setup and sample-world tests need.

## Code review (2026-12-14)

### Security

- The gateway judges the normalised path nginx routes on. It used to judge the raw request line, so a path such as `/api/gateway/auth/../../dns/...` was authorised as a sign-in route and delivered to another service.
- Hosted organisations can no longer reach the provider's detection, response, intel or assistant services, which do not separate organisations' data.
- A session started with a temporary password admits only the password change; changing it starts a fresh session.
- Each authenticator code is accepted once.
- The integrations delivery log shows only the caller's organisation.
- The gateway self-assessment (which names administrators without MFA) is limited to administrators, GRC leads and auditors.

### Fixed

- Windows collectors sign in with NTLM (encrypted over HTTP) instead of Basic authentication, which Windows refuses for domain accounts.
- A domain account typed as `DOMAIN\name` now works for directory reads, the "disable account" response action and the setup wizard's test.
- A value removed in the setup wizard stays removed instead of falling back to `.env`.
- The Kubernetes audit webhook is rate-limited, and answers 400 to a body that is not JSON.
