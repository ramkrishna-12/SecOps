"""Persistence. Two interchangeable backends behind one interface:

* MemoryStore    - local development and fast unit tests.
* PostgresStore  - staging/production (private RDS, TLS enforced). Parameterised SQL only.

Session revocation lives in the store so a logout on one instance is honoured by all of them.
"""
from __future__ import annotations

import threading
import time
import uuid
from dataclasses import dataclass, replace
from typing import Protocol

from .config import DatabaseConfig


@dataclass(frozen=True)
class UserRecord:
    username: str
    password_hash: str
    role: str
    totp_secret_enc: str | None = None
    totp_enabled: bool = False
    totp_last_step: int = 0


class Store(Protocol):
    def init(self) -> None: ...
    def ping(self) -> bool: ...
    def get_user(self, username: str) -> UserRecord | None: ...
    def upsert_user(self, username: str, password_hash: str, role: str) -> None: ...
    def list_users(self) -> list[tuple[str, str]]: ...
    def set_pending_totp(self, username: str, secret_enc: str) -> None: ...
    def replace_totp_secret(self, username: str, secret_enc: str) -> None: ...
    def enable_totp(self, username: str, step: int) -> None: ...
    def consume_totp_step(self, username: str, step: int) -> bool: ...
    def create_document(self, owner: str, title: str, body: str) -> str: ...
    def list_documents(self, owner: str) -> list[dict]: ...
    def get_document(self, doc_id: str) -> dict | None: ...
    def revoke_token(self, jti: str, exp: float) -> None: ...
    def is_token_revoked(self, jti: str) -> bool: ...


class MemoryStore:
    def __init__(self) -> None:
        self._users: dict[str, UserRecord] = {}
        self._docs: dict[str, dict] = {}
        self._revoked: dict[str, float] = {}
        self._lock = threading.Lock()

    def init(self) -> None:
        return None

    def ping(self) -> bool:
        return True

    def get_user(self, username: str) -> UserRecord | None:
        with self._lock:
            return self._users.get(username)

    def upsert_user(self, username: str, password_hash: str, role: str) -> None:
        with self._lock:
            cur = self._users.get(username)
            if cur is None:
                self._users[username] = UserRecord(username, password_hash, role)
            else:  # keep MFA state
                self._users[username] = replace(cur, password_hash=password_hash, role=role)

    def list_users(self) -> list[tuple[str, str]]:
        with self._lock:
            return sorted((u.username, u.role) for u in self._users.values())

    def set_pending_totp(self, username: str, secret_enc: str) -> None:
        with self._lock:
            self._users[username] = replace(self._users[username], totp_secret_enc=secret_enc, totp_enabled=False)

    def replace_totp_secret(self, username: str, secret_enc: str) -> None:
        with self._lock:  # re-encryption only: enabled/last_step are untouched
            self._users[username] = replace(self._users[username], totp_secret_enc=secret_enc)

    def enable_totp(self, username: str, step: int) -> None:
        with self._lock:
            self._users[username] = replace(self._users[username], totp_enabled=True, totp_last_step=step)

    def consume_totp_step(self, username: str, step: int) -> bool:
        with self._lock:  # atomic compare-and-set: a code can be used once
            cur = self._users[username]
            if step <= cur.totp_last_step:
                return False
            self._users[username] = replace(cur, totp_last_step=step)
            return True

    def create_document(self, owner: str, title: str, body: str) -> str:
        doc_id = uuid.uuid4().hex
        with self._lock:
            self._docs[doc_id] = {"id": doc_id, "owner": owner, "title": title, "body": body}
        return doc_id

    def list_documents(self, owner: str) -> list[dict]:
        with self._lock:
            return [dict(d) for d in self._docs.values() if d["owner"] == owner]

    def get_document(self, doc_id: str) -> dict | None:
        with self._lock:
            d = self._docs.get(doc_id)
            return dict(d) if d else None

    def revoke_token(self, jti: str, exp: float) -> None:
        with self._lock:
            now = time.time()
            self._revoked = {j: e for j, e in self._revoked.items() if e > now}
            self._revoked[jti] = float(exp)

    def is_token_revoked(self, jti: str) -> bool:
        with self._lock:
            return jti in self._revoked


SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    username        text PRIMARY KEY,
    password_hash   text NOT NULL,
    role            text NOT NULL CHECK (role IN ('user', 'admin')),
    totp_secret_enc text,
    totp_enabled    boolean NOT NULL DEFAULT false,
    totp_last_step  bigint NOT NULL DEFAULT 0,
    created_at      timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS documents (
    id         text PRIMARY KEY,
    owner      text NOT NULL REFERENCES users(username) ON DELETE CASCADE,
    title      text NOT NULL,
    body       text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS documents_owner_idx ON documents (owner);
CREATE TABLE IF NOT EXISTS revoked_tokens (
    jti        text PRIMARY KEY,
    expires_at timestamptz NOT NULL
);
"""


def conninfo(cfg: DatabaseConfig) -> str:
    from psycopg.conninfo import make_conninfo

    return make_conninfo(
        host=cfg.host, port=cfg.port, dbname=cfg.name, user=cfg.user,
        password=cfg.password, sslmode=cfg.sslmode, connect_timeout=5,
    )


class PostgresStore:
    def __init__(self, conninfo_or_uri: str, max_size: int = 5) -> None:
        from psycopg.rows import dict_row
        from psycopg_pool import ConnectionPool

        self._pool = ConnectionPool(
            conninfo_or_uri, min_size=1, max_size=max_size,
            kwargs={"row_factory": dict_row}, open=True, name="app", timeout=10,
        )

    def close(self) -> None:
        self._pool.close()

    def init(self) -> None:
        with self._pool.connection() as conn:
            conn.execute("SELECT pg_advisory_xact_lock(724001)")  # serialise concurrent starts
            conn.execute(SCHEMA)

    def ping(self) -> bool:
        try:
            with self._pool.connection(timeout=2) as conn:
                conn.execute("SELECT 1")
            return True
        except Exception:  # noqa: BLE001 - readiness probe must never raise
            return False

    def get_user(self, username: str) -> UserRecord | None:
        with self._pool.connection() as conn:
            r = conn.execute(
                "SELECT username, password_hash, role, totp_secret_enc, totp_enabled, totp_last_step "
                "FROM users WHERE username = %s", (username,),
            ).fetchone()
        return UserRecord(**r) if r else None

    def upsert_user(self, username: str, password_hash: str, role: str) -> None:
        with self._pool.connection() as conn:
            conn.execute(
                "INSERT INTO users (username, password_hash, role) VALUES (%s, %s, %s) "
                "ON CONFLICT (username) DO UPDATE SET password_hash = EXCLUDED.password_hash, role = EXCLUDED.role",
                (username, password_hash, role),
            )

    def list_users(self) -> list[tuple[str, str]]:
        with self._pool.connection() as conn:
            rows = conn.execute("SELECT username, role FROM users ORDER BY username").fetchall()
        return [(r["username"], r["role"]) for r in rows]

    def set_pending_totp(self, username: str, secret_enc: str) -> None:
        with self._pool.connection() as conn:
            conn.execute(
                "UPDATE users SET totp_secret_enc = %s, totp_enabled = false WHERE username = %s",
                (secret_enc, username),
            )

    def replace_totp_secret(self, username: str, secret_enc: str) -> None:
        with self._pool.connection() as conn:
            conn.execute("UPDATE users SET totp_secret_enc = %s WHERE username = %s", (secret_enc, username))

    def enable_totp(self, username: str, step: int) -> None:
        with self._pool.connection() as conn:
            conn.execute(
                "UPDATE users SET totp_enabled = true, totp_last_step = %s WHERE username = %s", (step, username)
            )

    def consume_totp_step(self, username: str, step: int) -> bool:
        with self._pool.connection() as conn:  # atomic compare-and-set
            cur = conn.execute(
                "UPDATE users SET totp_last_step = %s WHERE username = %s AND totp_last_step < %s",
                (step, username, step),
            )
            return cur.rowcount == 1

    def create_document(self, owner: str, title: str, body: str) -> str:
        doc_id = uuid.uuid4().hex
        with self._pool.connection() as conn:
            conn.execute(
                "INSERT INTO documents (id, owner, title, body) VALUES (%s, %s, %s, %s)",
                (doc_id, owner, title, body),
            )
        return doc_id

    def list_documents(self, owner: str) -> list[dict]:
        with self._pool.connection() as conn:
            return conn.execute(
                "SELECT id, owner, title, body FROM documents WHERE owner = %s ORDER BY created_at", (owner,)
            ).fetchall()

    def get_document(self, doc_id: str) -> dict | None:
        with self._pool.connection() as conn:
            return conn.execute(
                "SELECT id, owner, title, body FROM documents WHERE id = %s", (doc_id,)
            ).fetchone()

    def revoke_token(self, jti: str, exp: float) -> None:
        with self._pool.connection() as conn:
            conn.execute("DELETE FROM revoked_tokens WHERE expires_at < now()")
            conn.execute(
                "INSERT INTO revoked_tokens (jti, expires_at) VALUES (%s, to_timestamp(%s)) ON CONFLICT DO NOTHING",
                (jti, float(exp)),
            )

    def is_token_revoked(self, jti: str) -> bool:
        with self._pool.connection() as conn:
            return conn.execute("SELECT 1 AS x FROM revoked_tokens WHERE jti = %s", (jti,)).fetchone() is not None


def build_store(cfg: DatabaseConfig | None) -> Store:
    if cfg is None:
        return MemoryStore()
    return PostgresStore(conninfo(cfg))
