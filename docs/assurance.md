<!--
  rexdr - Documentation
  assurance.md - Frameworks, control states, tests, exceptions and risk

  Author  : Rayyan Umair
  Date    : 2026-12-08
  Purpose : How the assurance service decides whether each control is
            working, and how it turns failures into money.
  Contact : rayyanxumair@gmail.com
  GitHub  : github.com/rayyan-umair/rexdr

  --- Part of the REXDR v2 platform. ---
-->

# Control assurance

## Frameworks

| Framework | ID | Controls | Enabled by default |
|---|---|---|---|
| NIST Cybersecurity Framework 2.0 | `CSF` | 106 subcategories | Yes |
| ISO/IEC 27001:2022 Annex A | `ISO27001` | 93 | Yes |
| NIST SP 800-53 Rev. 5 (core subset) | `NIST80053` | 38 | No |
| AICPA SOC 2 Trust Services Criteria | `SOC2` | 38 | No |
| PCI DSS 4.0 (selected requirements) | `PCI4` | 26 | No |
| CIS Critical Security Controls v8 | `CIS8` | Licensed content only | No |

Choose the frameworks to load with `ENABLED_FRAMEWORKS` in `.env`. The catalog lives in `engines/assurance/catalog/`:

- `frameworks/*.yaml` holds the controls.
- `mappings/detections.yaml` maps each detection code to the controls and ATT&CK techniques it evidences.
- `tests/automated.yaml` holds the scheduled checks and the controls each one supports.
- `tests/attestations.yaml` holds evidence that people provide.

The cross-mapping matters most here. One passing test counts toward every control it supports, in every framework. The control drawer lists these under *The same evidence also satisfies*.

To add a full OSCAL catalog (the complete 800-53, for example), run:

```bash
python3 scripts/import_oscal_catalog.py NIST_SP-800-53_rev5_catalog.json --id NIST80053 --name "NIST SP 800-53" --version "Rev. 5"
```

### Licensing

- **NIST** publications are public domain and ship in full.
- **ISO/IEC 27001** text is copyrighted. REXDR ships the Annex A identifiers and summaries written for REXDR, not the standard's wording.
- **SOC 2** and **PCI DSS** ship as identifiers with original summaries.
- **CIS Controls v8** requires a CIS SecureSuite membership for commercial use. The framework stays disabled until `CIS_LICENSED=true` is set and the licensed safeguard list is placed at `config/licensed/cis_v8_safeguards.yaml`.

## Control states

Each control has exactly one state, worked out from the tests mapped to it. Every test state comes from vault evidence, so the same logic answers both "now" and "as of last March".

| State | When | Counts toward readiness |
|---|---|---|
| **Passing** | Every mapped test passes, and every mapped attestation is current | 100% |
| **Excepted** | A test fails, but an active exception covers it | 75% |
| **At risk** | Some evidence is good, but something is missing, stale or overdue | 50% |
| **Failing** | A mapped test fails, with no exception | 0% |
| **Not assessed** | Nothing is mapped, or no evidence exists yet | 0% |
| **Not applicable** | Excluded in the Statement of Applicability, with a justification | Not counted |

A test result stops counting once it is older than the test's interval × `STALE_RESULT_FACTOR` (3 by default). Validation results always count for at least a day. A check that can't reach its data source returns **no data**, never a pass. Absence of evidence is never treated as evidence of compliance.

**Readiness** for a framework is the weighted mean over its applicable controls. The overview figure is the mean across enabled frameworks.

## Tests

**Automated checks** run on their own schedules and read the engines' APIs:

| Check | Looks at |
|---|---|
| `inventory_freshness`, `unknown_hosts` | Asset discovery |
| `critical_cve_sla` | Vulnerability intelligence against the patch SLA |
| `log_source_liveness` | Windows targets that have recently sent security logs |
| `flow_capture_zones` | Network zones with flow capture |
| `engine_health` | Every detection engine |
| `privileged_group_changes` | Identity engine: changes to privileged groups, and whether they were reviewed |
| `critical_chain_response`, `case_sla` | Response: time to decision, and case SLAs |
| `intel_feed_freshness` | Threat-intelligence feeds |
| `cloud_posture` | Entra ID MFA coverage, CloudTrail in every region, Kubernetes audit |
| `vault_integrity`, `platform_access`, `platform_audit_sealed` | REXDR itself: chain intact, MFA on admins, the platform audit log sealed |
| `detection_validation` | Used by every auto-generated `VAL-` test |

Each run records its result as `control_test` evidence. The detail drawer shows the findings, such as which hosts are unknown or which CVEs are past their SLA.

**Attestations** cover what no machine can see: policy review, access reviews, training, supplier reviews, backup restore tests, BCP exercises and more. Each one has an owner and a cadence. A submission (file and note) is hashed and sealed. It stays **current** until its cadence runs out, then becomes **overdue**, and its controls become *at risk*.

## Exceptions

An exception accepts a failure deliberately. It has to name a scope (a control, test, asset, finding, detection or zone), a reason, a risk owner and an expiry date at most twelve months out. A compensating control is optional but recommended. While it is active, the control shows **excepted**, not *passing*. Revoking it, or letting it expire, returns the control to its real state. Every change is sealed into the vault.

## Risk

When an automated test fails, the assurance service opens a risk linked to it. The risk is closed automatically when the test passes again, unless someone has set its treatment to *accept*.

Each risk is quantified with a FAIR-style Monte Carlo simulation of 20,000 iterations by default:

- **Threat event frequency** and **vulnerability** (the probability that an event becomes a loss) are drawn from PERT distributions. Their product is the loss event frequency.
- **The number of loss events** in a simulated year is drawn from a Poisson distribution with that frequency.
- **The magnitude of each event** is drawn from a PERT distribution. Its starting point is the template for the test family. If assets are affected and you have recorded their value, the most likely magnitude rises to that value.
- **The seed** comes from the risk ID and its inputs, so a report re-run on the same inputs gives the same numbers.

The output gives the 10th, 50th, 90th and 95th percentiles, the mean, the probability of any loss, an exceedance curve and a histogram. A 5 × 5 likelihood/impact cell is derived from these for anyone who wants a heat map.

You can override any risk's inputs in the Risk register. Overridden inputs are marked *customised*, and automatic updates no longer touch them.

**The total exposure** is a separate joint simulation that adds every open risk's loss within the same simulated year. Percentiles don't add: summing every risk's 90th percentile would overstate the bad-year total. The model treats risks as independent. Correlated failures, such as one outage taking out several controls, would widen the upper tail.

The numbers are estimates for ranking and for budget conversations. They are not actuarial figures. The templates are deliberately conservative starting points, and you should calibrate them with your own loss history.

## Outputs

| Output | Format |
|---|---|
| Auditor evidence pack | Zip: PDF, OSCAL Assessment Results, evidence bundle, SoA, manifest, `VERIFY.txt` |
| Executive report | PDF: readiness, trend, top gaps by estimated loss |
| Statement of Applicability | PDF or CSV, generated from applicability decisions and live states |
| OSCAL | Assessment Results and POA&M (1.1.2 JSON), plus the catalog for each framework |

When a report covers an audit whose period has ended, it is built from the posture **as of the period end** (Time Machine), not from today's posture. Every report generation is itself recorded in the vault.
