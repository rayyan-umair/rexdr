"""
rexdr - Evidence Vault
database.py - Append-only, hash-chained evidence store

Author  : Rayyan Umair
Date    : 2026-12-08
Updated : 2026-12-14 - A control id searched for is matched literally (% and _
          no longer act as wildcards).
Purpose : Owns vault.duckdb. Every evidence record is appended with a
          SHA-256 link to the record before it, so editing, deleting or
          reordering any record breaks every later link. Nothing in this
          module issues UPDATE or DELETE against the evidence table - the
          Time Machine derives "valid until" from the next record for the
          same subject at query time, so supersession never needs a write.
          Payloads are stored as their canonical JSON text, not as parsed
          JSON, so the bytes that were hashed are the bytes that are kept.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Write once. Prove forever."

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import json
import logging
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# -- Internal ----------------------------------------------------------------
from rexdr_core.database import BaseDatabase
from rexdr_core.identity import EngineID
from rexdr_core.security import canonical_json, sha256_hex, utcnow

# ============================================================================

logger = logging.getLogger(__name__)

GENESIS_HASH = "0" * 64

EVIDENCE_COLUMNS = [
    "seq", "evidence_id", "tenant_id", "kind", "source", "subject",
    "control_ids", "payload", "actor", "observed_at", "valid_from",
    "recorded_at", "payload_hash", "prev_hash", "record_hash",
]


def iso(value: datetime | str) -> str:
    """Normalise any timestamp to the one ISO form the chain hashes over."""
    if isinstance(value, str):
        value = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds")


def record_core(row: dict[str, Any]) -> dict[str, Any]:
    """The fields a record hash commits to. The payload enters via its own hash."""
    return {
        "seq":          int(row["seq"]),
        "evidence_id":  row["evidence_id"],
        "tenant_id":    row["tenant_id"],
        "kind":         row["kind"],
        "source":       row["source"],
        "subject":      row["subject"],
        "control_ids":  row["control_ids"],
        "actor":        row["actor"],
        "observed_at":  iso(row["observed_at"]),
        "valid_from":   iso(row["valid_from"]),
        "recorded_at":  iso(row["recorded_at"]),
        "payload_hash": row["payload_hash"],
    }


def compute_record_hash(prev_hash: str, core: dict[str, Any]) -> str:
    return sha256_hex(f"{prev_hash}\n{canonical_json(core)}")


class VaultDatabase(BaseDatabase):
    """Append-only evidence store with hash chain and signed checkpoints."""

    def __init__(self, data_dir: Path) -> None:
        super().__init__(engine_id=EngineID.VAULT, data_dir=data_dir)
        # Appends are serialised so seq and prev_hash can never race.
        self._append_lock = threading.Lock()

    def schema_init(self) -> None:
        self.conn.execute("""
            CREATE TABLE IF NOT EXISTS evidence (
                seq           BIGINT PRIMARY KEY,
                evidence_id   VARCHAR NOT NULL UNIQUE,
                tenant_id     VARCHAR NOT NULL,
                kind          VARCHAR NOT NULL,
                source        VARCHAR NOT NULL,
                subject       VARCHAR NOT NULL,
                control_ids   VARCHAR NOT NULL,
                payload       VARCHAR NOT NULL,
                actor         VARCHAR NOT NULL,
                observed_at   TIMESTAMPTZ NOT NULL,
                valid_from    TIMESTAMPTZ NOT NULL,
                recorded_at   TIMESTAMPTZ NOT NULL,
                payload_hash  VARCHAR NOT NULL,
                prev_hash     VARCHAR NOT NULL,
                record_hash   VARCHAR NOT NULL
            )
        """)
        self.conn.execute("""
            CREATE TABLE IF NOT EXISTS checkpoints (
                checkpoint_id VARCHAR PRIMARY KEY,
                seq           BIGINT NOT NULL,
                record_hash   VARCHAR NOT NULL,
                created_at    VARCHAR NOT NULL,
                key_id        VARCHAR NOT NULL,
                signature     VARCHAR NOT NULL,
                reason        VARCHAR NOT NULL
            )
        """)
        self.conn.execute("CREATE INDEX IF NOT EXISTS idx_ev_subject ON evidence (tenant_id, kind, subject)")
        self.conn.execute("CREATE INDEX IF NOT EXISTS idx_ev_valid ON evidence (tenant_id, valid_from)")

    # -------------------------------------------------------------------------
    # Append
    # -------------------------------------------------------------------------

    def append(self, record: dict[str, Any]) -> dict[str, Any]:
        """
        Append one record to the chain. Raises KeyError('duplicate') when
        the evidence id already exists, so client retries stay idempotent.
        """
        with self._append_lock:
            existing = self.query_one("SELECT seq FROM evidence WHERE evidence_id = ?", [record["evidence_id"]])
            if existing:
                raise KeyError("duplicate")

            head = self.query_one("SELECT seq, record_hash FROM evidence ORDER BY seq DESC LIMIT 1")
            seq = (head[0] + 1) if head else 1
            prev_hash = head[1] if head else GENESIS_HASH

            payload_text = canonical_json(record.get("payload") or {})
            control_ids = canonical_json(sorted(set(record.get("control_ids") or [])))
            row = {
                "seq":          seq,
                "evidence_id":  record["evidence_id"],
                "tenant_id":    record["tenant_id"],
                "kind":         record["kind"],
                "source":       record["source"],
                "subject":      record["subject"],
                "control_ids":  control_ids,
                "payload":      payload_text,
                "actor":        record.get("actor") or record["source"],
                "observed_at":  iso(record.get("observed_at") or utcnow()),
                "valid_from":   iso(record.get("valid_from") or record.get("observed_at") or utcnow()),
                "recorded_at":  iso(utcnow()),
                "payload_hash": sha256_hex(payload_text),
                "prev_hash":    prev_hash,
            }
            row["record_hash"] = compute_record_hash(prev_hash, record_core(row))

            placeholders = ", ".join("?" for _ in EVIDENCE_COLUMNS)
            self.execute(
                f"INSERT INTO evidence ({', '.join(EVIDENCE_COLUMNS)}) VALUES ({placeholders})",
                [row[c] for c in EVIDENCE_COLUMNS],
            )
            return row

    # -------------------------------------------------------------------------
    # Read
    # -------------------------------------------------------------------------

    @staticmethod
    def _shape(row: dict[str, Any]) -> dict[str, Any]:
        out = dict(row)
        out["payload"] = json.loads(row["payload"])
        out["control_ids"] = json.loads(row["control_ids"])
        for key in ("observed_at", "valid_from", "recorded_at", "valid_to"):
            if out.get(key) is not None and not isinstance(out[key], str):
                out[key] = iso(out[key])
        return out

    def search(
        self,
        tenant_id: str,
        kind: str | None = None,
        subject: str | None = None,
        control_id: str | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        clauses, params = ["tenant_id = ?"], [tenant_id]
        if kind:
            clauses.append("kind = ?"); params.append(kind)
        if subject:
            clauses.append("subject = ?"); params.append(subject)
        if control_id:
            # control_ids holds canonical JSON text; match the quoted id exactly.
            escaped = control_id.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            clauses.append("control_ids LIKE ? ESCAPE '\\'"); params.append(f'%"{escaped}"%')
        if since:
            clauses.append("valid_from >= ?"); params.append(since)
        if until:
            clauses.append("valid_from <= ?"); params.append(until)
        params += [min(limit, 1000), offset]
        rows = self.query_dicts(
            f"SELECT {', '.join(EVIDENCE_COLUMNS)} FROM evidence WHERE {' AND '.join(clauses)} "
            f"ORDER BY seq DESC LIMIT ? OFFSET ?",
            params,
        )
        return [self._shape(r) for r in rows]

    def get(self, tenant_id: str, evidence_id: str) -> dict[str, Any] | None:
        rows = self.query_dicts(
            f"SELECT {', '.join(EVIDENCE_COLUMNS)} FROM evidence WHERE tenant_id = ? AND evidence_id = ?",
            [tenant_id, evidence_id],
        )
        return self._shape(rows[0]) if rows else None

    def as_of(self, tenant_id: str, as_of: datetime, kind: str | None = None,
              include_late: bool = False) -> list[dict[str, Any]]:
        """
        The Time Machine query: the record that was current for each subject
        at `as_of`. A record is current from its valid_from until the next
        record for the same (kind, subject) - derived here with LEAD(), never
        stored, which is what keeps the table append-only. Only evidence the
        vault had already recorded by `as_of` is considered by default, so
        late-arriving evidence cannot rewrite history. With include_late=True
        (backfills, imports) it is included and every such record carries
        late=True, so a report can never present hindsight as foresight.
        """
        params: list[Any] = [tenant_id]
        kind_clause = ""
        if kind:
            kind_clause = "AND kind = ?"
            params.append(kind)
        recorded_clause = ""
        if not include_late:
            recorded_clause = "AND recorded_at <= ?"
            params.append(as_of)
        params += [as_of, as_of]
        rows = self.query_dicts(f"""
            WITH timeline AS (
                SELECT {', '.join(EVIDENCE_COLUMNS)},
                       LEAD(valid_from) OVER (PARTITION BY kind, subject ORDER BY valid_from, seq) AS valid_to
                FROM evidence
                WHERE tenant_id = ? {kind_clause} {recorded_clause}
            )
            SELECT * FROM timeline
            WHERE valid_from <= ?
              AND (valid_to IS NULL OR valid_to > ?)
            ORDER BY kind, subject
        """, params)
        shaped = [self._shape(r) for r in rows]
        cutoff = iso(as_of)
        for item in shaped:
            item["late"] = item["recorded_at"] > cutoff
        return shaped

    def stats(self, tenant_id: str) -> dict[str, Any]:
        total = self.query_one("SELECT COUNT(*) FROM evidence WHERE tenant_id = ?", [tenant_id])[0]
        by_kind = self.query_dicts(
            "SELECT kind, COUNT(*) AS count FROM evidence WHERE tenant_id = ? GROUP BY kind ORDER BY count DESC",
            [tenant_id],
        )
        head = self.query_one("SELECT seq, record_hash, recorded_at FROM evidence ORDER BY seq DESC LIMIT 1")
        last_cp = self.query_dicts("SELECT * FROM checkpoints ORDER BY seq DESC, created_at DESC LIMIT 1")
        return {
            "tenant_records": int(total),
            "by_kind":        by_kind,
            "chain_length":   int(head[0]) if head else 0,
            "head_hash":      head[1] if head else GENESIS_HASH,
            "head_recorded":  iso(head[2]) if head else None,
            "last_checkpoint": last_cp[0] if last_cp else None,
        }

    # -------------------------------------------------------------------------
    # Verification
    # -------------------------------------------------------------------------

    def iter_chain(self, batch: int = 5000):
        """Yield every record in seq order, in batches, for verification."""
        last = 0
        while True:
            rows = self.query_dicts(
                f"SELECT {', '.join(EVIDENCE_COLUMNS)} FROM evidence WHERE seq > ? ORDER BY seq LIMIT ?",
                [last, batch],
            )
            if not rows:
                return
            for row in rows:
                yield row
            last = rows[-1]["seq"]

    def verify_chain(self) -> dict[str, Any]:
        """
        Recompute every payload hash and every link. Reports the first broken
        record, the number checked, and whether seq numbers are contiguous -
        a deleted record shows up as a gap even if someone re-linked the rest.
        """
        prev_hash, expected_seq, checked = GENESIS_HASH, 1, 0
        hashes_by_seq: dict[int, str] = {}
        for row in self.iter_chain():
            checked += 1
            problem = None
            if row["seq"] != expected_seq:
                problem = f"sequence gap: expected {expected_seq}, found {row['seq']}"
            elif row["prev_hash"] != prev_hash:
                problem = "previous-hash link does not match the record before it"
            elif sha256_hex(row["payload"]) != row["payload_hash"]:
                problem = "payload was modified after it was recorded"
            elif compute_record_hash(row["prev_hash"], record_core(row)) != row["record_hash"]:
                problem = "record fields were modified after they were recorded"
            if problem:
                return {"intact": False, "checked": checked, "broken_seq": row["seq"],
                        "evidence_id": row["evidence_id"], "problem": problem}
            hashes_by_seq[row["seq"]] = row["record_hash"]
            prev_hash, expected_seq = row["record_hash"], expected_seq + 1
        return {"intact": True, "checked": checked, "head_hash": prev_hash,
                "chain_length": expected_seq - 1, "_hashes": hashes_by_seq}

    # -------------------------------------------------------------------------
    # Checkpoints
    # -------------------------------------------------------------------------

    def insert_checkpoint(self, cp: dict[str, Any]) -> None:
        self.execute(
            "INSERT INTO checkpoints (checkpoint_id, seq, record_hash, created_at, key_id, signature, reason) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            [cp["checkpoint_id"], cp["seq"], cp["record_hash"], cp["created_at"],
             cp["key_id"], cp["signature"], cp["reason"]],
        )

    def checkpoints(self, limit: int = 100) -> list[dict[str, Any]]:
        return self.query_dicts(
            "SELECT * FROM checkpoints ORDER BY seq DESC, created_at DESC LIMIT ?", [limit]
        )

    def head(self) -> tuple[int, str]:
        row = self.query_one("SELECT seq, record_hash FROM evidence ORDER BY seq DESC LIMIT 1")
        return (int(row[0]), row[1]) if row else (0, GENESIS_HASH)
