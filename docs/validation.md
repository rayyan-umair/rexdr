<!--
  rexdr - Documentation
  validation.md - Detection validation: proving each detection fires

  Author  : Rayyan Umair
  Date    : 2026-12-08
  Purpose : How the validation service tests detections, how test content
            is signed, and the safety rails around live emulation.
  Contact : rayyanxumair@gmail.com
  GitHub  : github.com/rayyan-umair/rexdr

  --- Part of the REXDR v2 platform. ---
-->

# Detection validation

A detection rule that has never fired is a hope, not a control. REXDR counts a detection toward control coverage **only after a validation test has shown that it fires**. Each detection code `XX-000` gets an automated assurance test `VAL-XX-000`. That test passes when the latest validation run for the detection passed, and fails or reports no data otherwise. The Detection coverage page shows the result for every technique.

## Three methods

| Method | What happens | Touches hosts? |
|---|---|---|
| `replay` | Recorded or synthetic events are run through the SIEM's Sigma engine (`/replay/events`). The test passes if the expected rule matches at least `min_matches` times. | No |
| `emulation` | The runner performs a bounded, benign action against a lab host: a port sweep, an HTTP beacon to the lab sink, failed WinRM logons, DNS queries, or a fixed PowerShell command. It then waits for the detection to appear. | Yes, lab only |
| `operator` | For techniques REXDR will not automate (credential-material tools, for example), the runner shows an instruction. A person runs it in the lab, often an Atomic Red Team test, while the runner waits for the detection. | Yes, by a person |

Each run records the detection latency and a step log. The result goes to the vault as `validation_run` evidence.

## The regression watcher

Every `RULE_WATCH_SECONDS` (300 by default), the runner reads a content fingerprint for every loaded Sigma rule: a hash of its detection logic, logsource and level. When any rule is added, removed or edited, the replay suite is queued again. An edit that breaks a rule shows up as a failing `VAL-` test, and as at-risk controls, within minutes. You don't find out at the next audit.

## Test content

Tests live in `config/validation/tests/*.yaml`:

```yaml
tests:
  - id: VT-LC-001
    detection_code: LC-001
    technique: T1110
    method: emulation
    description: Burst of failed WinRM authentications for a non-existent account on the lab client.
    steps:
      - {type: winrm_failed_logons, target: client, count: 20, interval_s: 0.5}
    cleanup: []
    expect: {engine: windows_event, timeout_s: 600}
```

The available step types are `tcp_sweep`, `http_beacon`, `data_transfer`, `dns_queries`, `winrm_command`, `winrm_failed_logons`, `wait`, `operator_action` and `sigma_replay`. Cleanup steps always run, even after a failure.

REXDR ships 20 emulation and operator tests (`emulation.yaml`) and 6 Sigma regression tests (`sigma_regression.yaml`).

## Signing

Test files can make the runner act on real machines, so each file must be signed. By default the runner refuses any file that has no valid signature (`REQUIRE_SIGNED_TESTS=true`).

```bash
# once: create a key pair; the public half goes to config/validation/signing_public.pem
python3 scripts/sign_validation_tests.py --init --key ~/rexdr-signing.pem

# after every change to a test file
python3 scripts/sign_validation_tests.py --key ~/rexdr-signing.pem
```

Each `file.yaml` gets a `file.yaml.sig`, a base64 Ed25519 signature over its exact bytes. Keep the private key off the REXDR host. Anyone who can sign test content can decide which actions the runner takes in your lab.

## Safety rails for live emulation

Live emulation is **off by default**. A test that touches hosts runs only when all of the following hold:

1. `VALIDATION_EMULATION_ENABLED=true` is set in `.env`.
2. The test file's signature verifies.
3. The person starting the run confirms in the console (or with `confirm_lab: true` in the API) that the targets are the lab.
4. Every target resolves to a host named in `config/validation/lab.yaml`, and that host's address falls inside `allowed_cidrs`. Anything else raises a `LabViolation`, and the run is recorded as **blocked**.

On top of these, each step has a hard ceiling that test content cannot raise:

| Step | Ceiling |
|---|---|
| Ports per sweep | 2,048 |
| HTTP beacons | 120 |
| Data transfer | 512 MB, sent only to the lab sink |
| DNS queries | 2,000 |
| Failed logons | 50 |
| Wait | 3,600 s |

Only one run executes at a time by default (`MAX_PARALLEL_RUNS`, 4 at most).

## Building the lab

1. Build an isolated network, for example `10.99.0.0/24`, with no route to production and no trust relationship to the production domain.
2. On the lab domain controller, run `scripts/lab/Setup-RexdrLab.ps1`. It creates an OU, a test user, an SPN service account (for Kerberoasting), the runner's WinRM account, REXDR's own collection account (`svc-rexdr`), and the auditing REXDR reads. The script has not yet been run on a real domain. `Remove-RexdrLab.ps1` removes all of these.
3. Start `scripts/lab/sink.py` on the sink host. This is where beacons and transfer tests send their traffic.
4. Copy `config/validation/lab.yaml.example` to `lab.yaml` and set the addresses.
5. Put the lab account in `VALIDATION_WINRM_USERNAME` and `VALIDATION_WINRM_PASSWORD`.
6. Point REXDR's sensors at the lab as well. A detection can only fire if REXDR can see the lab.

Replay tests need none of this. They run anywhere, and they are what CI runs.
