<!--
  rexdr - Documentation
  evidence-integrity.md - How evidence is sealed and how anyone can verify it

  Author  : Rayyan Umair
  Date    : 2026-12-08
  Purpose : The vault's hash chain, signed checkpoints and anchors, and the
            exact steps an auditor follows to verify an evidence pack.
  Contact : rayyanxumair@gmail.com
  GitHub  : github.com/rayyan-umair/rexdr

  --- Part of the REXDR v2 platform. ---
-->

# Evidence integrity

Compliance evidence only means something if no one, including a REXDR administrator, can change it after the fact without being caught. The vault (`engines/vault`) gives that guarantee with three layers:

1. **A hash chain.** Every record commits to the one before it.
2. **Signed checkpoints.** An Ed25519 signature over the chain head, made every hour by default.
3. **Anchors.** Each checkpoint is also written outside the database, so rewriting the database can't erase it.

## 1. Records

The vault only appends. Nothing in its API, or in the code behind it, updates or deletes a record. Each record holds:

| Field | Meaning |
|---|---|
| `seq` | Position in the chain, starting at 1 |
| `evidence_id` | UUID |
| `tenant_id` | Owning tenant |
| `kind` | `detection`, `control_test`, `validation_run`, `attestation`, `exception`, `response_action`, `approval`, `case_file`, `risk_change`, `platform_audit`, `ai_interaction`, `policy`, `report` |
| `source`, `subject` | Which service produced it, and what it is about |
| `control_ids` | Controls this evidence supports, e.g. `ISO27001:A.8.8` |
| `actor` | Person or service that caused it |
| `observed_at` | When the fact was true in the world |
| `valid_from` | When it starts counting toward posture |
| `recorded_at` | When the vault received it. The vault sets this; callers can't. |
| `payload` | The evidence itself (JSON) |
| `payload_hash` | `SHA-256(canonical(payload))` |
| `prev_hash` | `record_hash` of `seq - 1`. For record 1 it is 64 zeros. |
| `record_hash` | `SHA-256(prev_hash + "\n" + canonical(core))` |

`core` is every field above except `payload`, `prev_hash` and `record_hash`. In the core, `control_ids` is the canonical JSON *string* of the sorted list (`"[\"ISO27001:A.8.8\"]"`), exactly as the vault stores it. Exports show it as a list for readability, so a verifier re-serialises it. The payload enters the chain through its own hash. That means a record can be checked without its payload: useful when the payload holds personal data that was redacted from an export.

**Canonical JSON** means keys sorted, separators `,` and `:` with no whitespace, UTF-8 (non-ASCII left as is), and every timestamp in UTC ISO-8601 with microseconds (`2026-12-08T09:14:03.120000+00:00`).

Changing any field of any record changes its `record_hash`. That breaks the `prev_hash` of the next record, and every link after it. Reordering or deleting records breaks the chain the same way.

## 2. Signed checkpoints

Every `CHECKPOINT_INTERVAL_MINUTES` (vault service) (60 by default), and whenever someone calls `POST /checkpoints`, the vault signs:

```
rexdr-vault-checkpoint|v1|{seq}|{record_hash}|{created_at}
```

with its Ed25519 key (`/keys/vault_ed25519.pem`, created on first start, and kept in its own volume). The public key is served without a session at `/api/vault/public-key`.

A checkpoint covers every record up to and including its `seq`. On its own, the chain proves only internal consistency: someone with database access could rebuild a consistent chain from scratch. The signature closes that gap. A rebuilt chain won't reach a head hash that matches a checkpoint signed earlier, unless the attacker also holds the private key.

## 3. Anchors

The signing key sits on the same host as the database. Each checkpoint therefore also goes to two places beyond the vault's own control:

- **An anchor file** in `/anchors`, a separate volume. Point it at write-once storage: S3 Object Lock, an immutable Azure blob, or a WORM share.
- **The integrations hub**, when `ANCHOR_WEBHOOK=true` (the default). It forwards the checkpoint to your chosen channel: Slack, email, or a ticket. Once a copy of the head hash sits in a system REXDR's administrators don't control, a later rewrite becomes evident.

## Time Machine

`GET /as-of?at=<timestamp>` returns the evidence that was current at that moment. For each subject it takes the latest record whose `valid_from` falls at or before the timestamp. A record stops counting when the next record for the same subject takes effect, via `LEAD(valid_from)`.

By default, records with `recorded_at` after the chosen moment are excluded, so a backfilled pass can't make the past look better. With `include_late=true` they are included but flagged `late: true`, and the console marks them. Hindsight is never presented as foresight.

## Verifying in REXDR

`GET /api/vault/verify` walks the whole chain, recomputes every hash, and checks every checkpoint signature against the chain. It returns `intact`, the count of records checked, the count of checkpoints checked, and the first broken `seq` if there is one. The Evidence page runs this check when you choose **Verify the whole chain**.

## Verifying an evidence pack without REXDR

The auditor evidence pack (Reports → Auditor evidence pack) is a zip containing:

| File | Content |
|---|---|
| `evidence-pack.pdf` | Readable summary, including the verification result at export time |
| `oscal-assessment-results.json` | OSCAL 1.1.2 Assessment Results |
| `statement-of-applicability.csv` / `.pdf` | Statement of Applicability (frameworks that have one, such as ISO 27001) |
| `evidence-bundle.json` | The records, a signed checkpoint covering them (signed at export time if the hourly one hasn't run yet), and the public key |
| `manifest.json` | SHA-256 of every file in the pack |
| `VERIFY.txt` | These steps in short form |

The steps:

1. **File integrity.** Hash each file and compare it with `manifest.json`.
2. **Record hashes.** For each record, recompute `payload_hash` and `record_hash` as described above.
3. **Links.** Where records have consecutive `seq` values, confirm that each `prev_hash` equals the previous record's `record_hash`. A pack holds the records for its controls, not the whole chain, so gaps in `seq` are expected. Each record is still bound to the chain through its own `record_hash`.
4. **Signature.** Verify the checkpoint's signature with the bundled public key. Then check that its `seq` is at or above every record in the pack. To prove that a pack record sits inside the signed chain, ask for the full chain export, or run step 2 against a vault replica.
5. **Key.** Compare the public key with the one REXDR published when the audit began (`/api/vault/public-key`). Also compare it with the anchor copies you hold.

A minimal verifier in Python:

```python
import base64, hashlib, json
from cryptography.hazmat.primitives.serialization import load_pem_public_key

def canonical(v): return json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
def sha(s): return hashlib.sha256(s.encode()).hexdigest()
CORE = ["seq","evidence_id","tenant_id","kind","source","subject","control_ids",
        "actor","observed_at","valid_from","recorded_at","payload_hash"]

bundle = json.load(open("evidence-bundle.json"))
for r in bundle["records"]:
    assert sha(canonical(r["payload"])) == r["payload_hash"], r["seq"]
    core = {k: r[k] for k in CORE} | {"control_ids": canonical(sorted(r["control_ids"]))}
    assert sha(r["prev_hash"] + "\n" + canonical(core)) == r["record_hash"], r["seq"]

cp = bundle["checkpoint"]
msg = f"rexdr-vault-checkpoint|v1|{cp['seq']}|{cp['record_hash']}|{cp['created_at']}".encode()
load_pem_public_key(bundle["public_key"].encode()).verify(base64.b64decode(cp["signature"]), msg)
print("records and checkpoint verify")
```

## Limits worth knowing

- The integrity guarantee is only as strong as the private key. Keep `/keys` on a volume nobody else mounts, and back it up offline. If the key is lost, later checkpoints are signed with a new key. Old checkpoints still verify against the old public key, so keep every key you have published.
- Integrity proves that evidence has not been altered since it was recorded. It cannot prove the evidence was true when it was recorded. That is what validation tests and attestation review are for.
- Retention never touches the vault. Telemetry ages from DuckDB into Parquet; evidence stays.
