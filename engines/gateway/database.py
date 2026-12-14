"""
rexdr - Identity and Access Gateway
database.py - Users, tenants, sessions and the platform audit log

Author  : Rayyan Umair
Date    : 2026-12-08
Purpose : Owns gateway.duckdb. Stores accounts (never plaintext secrets),
          tenants, revocable sessions, SSO login state and the platform's
          own audit log. Audit entries are sealed into the evidence vault
          in batches, so the record of who did what on REXDR is itself
          tamper-evident evidence for the access-control controls.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Every door has one key, and every key is logged."

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import uuid
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

# -- Internal ----------------------------------------------------------------
from rexdr_core.database import BaseDatabase
from rexdr_core.identity import EngineID
from rexdr_core.security import DEFAULT_TENANT, utcnow

# ============================================================================

USER_PUBLIC_COLUMNS = [
    "user_id", "tenant_id", "username", "display_name", "email", "role", "is_active",
    "totp_enabled", "expires_at", "audit_scope", "sso_subject", "created_at", "last_login",
    "locked_until", "must_change_password",
]


class GatewayDatabase(BaseDatabase):

    def __init__(self, data_dir: Path) -> None:
        super().__init__(engine_id=EngineID.GATEWAY, data_dir=data_dir)

    def schema_init(self) -> None:
        self.conn.execute("""
            CREATE TABLE IF NOT EXISTS tenants (
                tenant_id   VARCHAR PRIMARY KEY,
                name        VARCHAR NOT NULL,
                created_at  TIMESTAMPTZ NOT NULL
            )
        """)
        self.conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                user_id              VARCHAR PRIMARY KEY,
                tenant_id            VARCHAR NOT NULL,
                username             VARCHAR NOT NULL,
                display_name         VARCHAR,
                email                VARCHAR,
                role                 VARCHAR NOT NULL,
                password_hash        VARCHAR,
                totp_secret          VARCHAR,
                totp_enabled         BOOLEAN DEFAULT FALSE,
                is_active            BOOLEAN DEFAULT TRUE,
                expires_at           TIMESTAMPTZ,
                audit_scope          VARCHAR,
                sso_subject          VARCHAR,
                failed_attempts      INTEGER DEFAULT 0,
                locked_until         TIMESTAMPTZ,
                must_change_password BOOLEAN DEFAULT FALSE,
                created_at           TIMESTAMPTZ NOT NULL,
                last_login           TIMESTAMPTZ,
                UNIQUE (tenant_id, username)
            )
        """)
        self.conn.execute("""
            CREATE TABLE IF NOT EXISTS sessions (
                session_id  VARCHAR PRIMARY KEY,
                user_id     VARCHAR NOT NULL,
                created_at  TIMESTAMPTZ NOT NULL,
                expires_at  TIMESTAMPTZ NOT NULL,
                revoked     BOOLEAN DEFAULT FALSE,
                ip          VARCHAR,
                user_agent  VARCHAR
            )
        """)
        self.conn.execute("""
            CREATE TABLE IF NOT EXISTS audit_log (
                entry_id    VARCHAR PRIMARY KEY,
                ts          TIMESTAMPTZ NOT NULL,
                tenant_id   VARCHAR NOT NULL,
                actor       VARCHAR NOT NULL,
                role        VARCHAR,
                action      VARCHAR NOT NULL,
                method      VARCHAR,
                path        VARCHAR,
                outcome     VARCHAR NOT NULL,
                ip          VARCHAR,
                detail      VARCHAR,
                sealed      BOOLEAN DEFAULT FALSE
            )
        """)
        self.conn.execute("""
            CREATE TABLE IF NOT EXISTS sso_states (
                state       VARCHAR PRIMARY KEY,
                nonce       VARCHAR NOT NULL,
                verifier    VARCHAR NOT NULL,
                created_at  TIMESTAMPTZ NOT NULL
            )
        """)
        if not self.query_one("SELECT 1 FROM tenants WHERE tenant_id = ?", [DEFAULT_TENANT]):
            self.conn.execute("INSERT INTO tenants VALUES (?, ?, ?)", [DEFAULT_TENANT, "Default", utcnow()])

    # -------------------------------------------------------------------------
    # Tenants
    # -------------------------------------------------------------------------

    def list_tenants(self) -> list[dict]:
        return self.query_dicts("""
            SELECT t.tenant_id, t.name, t.created_at, COUNT(u.user_id) AS users
            FROM tenants t LEFT JOIN users u ON u.tenant_id = t.tenant_id
            GROUP BY t.tenant_id, t.name, t.created_at ORDER BY t.created_at
        """)

    def create_tenant(self, tenant_id: str, name: str) -> None:
        self.execute("INSERT INTO tenants VALUES (?, ?, ?)", [tenant_id, name, utcnow()])

    # -------------------------------------------------------------------------
    # Users
    # -------------------------------------------------------------------------

    def count_users(self) -> int:
        return int(self.query_one("SELECT COUNT(*) FROM users")[0])

    def create_user(self, **fields: Any) -> str:
        user_id = str(uuid.uuid4())
        row = {
            "user_id": user_id, "tenant_id": fields.get("tenant_id", DEFAULT_TENANT),
            "username": fields["username"], "display_name": fields.get("display_name"),
            "email": fields.get("email"), "role": fields["role"],
            "password_hash": fields.get("password_hash"), "is_active": True,
            "expires_at": fields.get("expires_at"), "audit_scope": fields.get("audit_scope"),
            "sso_subject": fields.get("sso_subject"),
            "must_change_password": fields.get("must_change_password", False),
            "created_at": utcnow(),
        }
        cols = list(row)
        self.execute(f"INSERT INTO users ({', '.join(cols)}) VALUES ({', '.join('?' for _ in cols)})",
                     [row[c] for c in cols])
        return user_id

    def get_user(self, user_id: str) -> dict | None:
        rows = self.query_dicts("SELECT * FROM users WHERE user_id = ?", [user_id])
        return rows[0] if rows else None

    def find_user(self, tenant_id: str, username: str) -> dict | None:
        rows = self.query_dicts("SELECT * FROM users WHERE tenant_id = ? AND lower(username) = lower(?)",
                                [tenant_id, username])
        return rows[0] if rows else None

    def find_by_sso(self, sso_subject: str) -> dict | None:
        rows = self.query_dicts("SELECT * FROM users WHERE sso_subject = ?", [sso_subject])
        return rows[0] if rows else None

    def list_users(self, tenant_id: str) -> list[dict]:
        return self.query_dicts(
            f"SELECT {', '.join(USER_PUBLIC_COLUMNS)} FROM users WHERE tenant_id = ? ORDER BY username",
            [tenant_id],
        )

    def update_user(self, user_id: str, **fields: Any) -> None:
        if not fields:
            return
        assignments = ", ".join(f"{k} = ?" for k in fields)
        self.execute(f"UPDATE users SET {assignments} WHERE user_id = ?", [*fields.values(), user_id])

    def record_failed_login(self, user: dict, threshold: int, lock_minutes: int) -> None:
        attempts = int(user.get("failed_attempts") or 0) + 1
        locked_until = utcnow() + timedelta(minutes=lock_minutes) if attempts >= threshold else None
        self.update_user(user["user_id"], failed_attempts=attempts if not locked_until else 0,
                         locked_until=locked_until)

    # -------------------------------------------------------------------------
    # Sessions
    # -------------------------------------------------------------------------

    def create_session(self, user_id: str, expires_at: datetime, ip: str | None, ua: str | None) -> str:
        session_id = str(uuid.uuid4())
        self.execute("INSERT INTO sessions VALUES (?, ?, ?, ?, FALSE, ?, ?)",
                     [session_id, user_id, utcnow(), expires_at, ip, (ua or "")[:256]])
        return session_id

    def session_active(self, session_id: str) -> bool:
        row = self.query_one("SELECT revoked, expires_at FROM sessions WHERE session_id = ?", [session_id])
        return bool(row) and not row[0] and row[1] > utcnow()

    def revoke_session(self, session_id: str) -> None:
        self.execute("UPDATE sessions SET revoked = TRUE WHERE session_id = ?", [session_id])

    def revoke_user_sessions(self, user_id: str) -> None:
        self.execute("UPDATE sessions SET revoked = TRUE WHERE user_id = ?", [user_id])

    # -------------------------------------------------------------------------
    # Audit log
    # -------------------------------------------------------------------------

    def audit(self, tenant_id: str, actor: str, role: str | None, action: str, outcome: str,
              method: str | None = None, path: str | None = None, ip: str | None = None,
              detail: str | None = None) -> None:
        self.execute(
            "INSERT INTO audit_log (entry_id, ts, tenant_id, actor, role, action, method, path, outcome, ip, detail) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [str(uuid.uuid4()), utcnow(), tenant_id, actor, role, action, method, path, outcome, ip,
             (detail or "")[:1000]],
        )

    def audit_entries(self, tenant_id: str, limit: int = 200, action: str | None = None) -> list[dict]:
        params: list[Any] = [tenant_id]
        clause = ""
        if action:
            clause = "AND action = ?"
            params.append(action)
        params.append(limit)
        return self.query_dicts(
            f"SELECT * FROM audit_log WHERE tenant_id = ? {clause} ORDER BY ts DESC LIMIT ?", params
        )

    def unsealed_audit(self, limit: int = 1000) -> list[dict]:
        return self.query_dicts("SELECT * FROM audit_log WHERE NOT sealed ORDER BY ts LIMIT ?", [limit])

    def mark_sealed(self, entry_ids: list[str]) -> None:
        if entry_ids:
            self.execute(f"UPDATE audit_log SET sealed = TRUE WHERE entry_id IN ({', '.join('?' for _ in entry_ids)})",
                         entry_ids)

    # -------------------------------------------------------------------------
    # SSO state
    # -------------------------------------------------------------------------

    def save_sso_state(self, state: str, nonce: str, verifier: str) -> None:
        self.execute("DELETE FROM sso_states WHERE created_at < ?", [utcnow() - timedelta(minutes=10)])
        self.execute("INSERT INTO sso_states VALUES (?, ?, ?, ?)", [state, nonce, verifier, utcnow()])

    def pop_sso_state(self, state: str) -> dict | None:
        rows = self.query_dicts("SELECT * FROM sso_states WHERE state = ?", [state])
        if rows:
            self.execute("DELETE FROM sso_states WHERE state = ?", [state])
            if rows[0]["created_at"] > utcnow() - timedelta(minutes=10):
                return rows[0]
        return None
