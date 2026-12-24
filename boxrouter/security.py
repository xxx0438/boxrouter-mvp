from __future__ import annotations

import hashlib
import re
import secrets
import threading
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional

from boxrouter.models import CompatBaseModel

# Patterns for redacting secrets from logs, audit events, errors, and command outputs
_SECRET_PATTERNS = [
    (re.compile(r"(Bearer\s+)[A-Za-z0-9._\-]{6,}", re.IGNORECASE), r"\1[REDACTED]"),
    (re.compile(r"\b(sk-[A-Za-z0-9_\-]{8,})\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\b(ghp_[A-Za-z0-9]{10,})\b"), "[REDACTED_GH_TOKEN]"),
    (re.compile(r"\b(e2b_[A-Za-z0-9_\-]{8,})\b", re.IGNORECASE), "[REDACTED_E2B_KEY]"),
    (
        re.compile(
            r"([A-Z0-9_]*(?:API_KEY|SECRET|TOKEN|PASSWORD|PASSWD)[A-Z0-9_]*\s*=\s*)([^\s'\"&;]+)",
            re.IGNORECASE,
        ),
        r"\1[REDACTED]",
    ),
]


def redact_text(
    text: str,
    max_len: Optional[int] = None,
    extra_secrets: Optional[Iterable[str]] = None,
) -> str:
    """Mask sensitive credentials/tokens and any exact injected secret values."""
    if not text:
        return text
    cleaned = text
    if extra_secrets:
        # Replace longest exact secret values first to avoid partial matches
        exact_vals = sorted({s for s in extra_secrets if s}, key=len, reverse=True)
        for val in exact_vals:
            if val in cleaned:
                cleaned = cleaned.replace(val, "[REDACTED_SECRET]")
    for pattern, repl in _SECRET_PATTERNS:
        cleaned = pattern.sub(repl, cleaned)
    if max_len is not None and len(cleaned) > max_len:
        cleaned = cleaned[:max_len] + "...[TRUNCATED]"
    return cleaned


def redact_dict(
    data: Dict[str, Any],
    extra_secrets: Optional[Iterable[str]] = None,
) -> Dict[str, Any]:
    """Recursively redact secret keys, token patterns, and exact injected secrets in dictionaries."""
    out: Dict[str, Any] = {}
    sensitive_keys = ("key", "secret", "token", "password", "passwd", "authorization", "credential")
    secret_list = list(extra_secrets) if extra_secrets else None
    for k, v in data.items():
        k_lower = str(k).lower()
        if any(s in k_lower for s in sensitive_keys):
            out[k] = "[REDACTED]"
        elif isinstance(v, str):
            out[k] = redact_text(v, max_len=2000, extra_secrets=secret_list)
        elif isinstance(v, dict):
            out[k] = redact_dict(v, extra_secrets=secret_list)
        elif isinstance(v, list):
            out[k] = [
                redact_text(x, max_len=1000, extra_secrets=secret_list) if isinstance(x, str) else x
                for x in v
            ]
        else:
            out[k] = v
    return out


class AuthPrincipal(CompatBaseModel):
    key_id: str
    tenant_id: str
    role: str = "tenant"  # "tenant" | "admin"
    scopes: List[str] = ["read", "write"]


class APIKeyRecord(CompatBaseModel):
    key_id: str
    key_hash: str
    tenant_id: str
    role: str = "tenant"
    scopes: List[str] = ["read", "write"]
    enabled: bool = True
    created_at: datetime
    expires_at: Optional[datetime] = None
    last_used_at: Optional[datetime] = None


class APIKeyManager:
    """
    In-memory + pluggable API Key Lifecycle Manager (v0.5).

    Supports key creation, rotation (controlled dual-key overlap), immediate
    revocation/disabling, expiration, RBAC roles (`tenant` vs `admin`), and
    last-used tracking. Stores SHA-256 key hashes rather than plaintext keys.
    """

    def __init__(self, initial_keys: Optional[Dict[str, str]] = None) -> None:
        self._lock = threading.RLock()
        self._by_hash: Dict[str, APIKeyRecord] = {}
        self._by_id: Dict[str, APIKeyRecord] = {}
        self._store: Optional["SQLiteAPIKeyStore"] = None
        self._persisted_ids: set = set()
        if initial_keys:
            self.add_env_keys(initial_keys)

    def add_env_keys(self, keys: Dict[str, str]) -> None:
        for raw_key, spec in keys.items():
            # Supports "tenantA" or "tenantA:admin"
            if ":" in spec:
                tenant_id, role = spec.split(":", 1)
            else:
                tenant_id, role = spec, ("admin" if spec == "admin" else "tenant")
            # A persisted record for the same key (e.g. disabled or rotated via the
            # admin API) wins over the environment definition.
            if self._hash(raw_key) in self._by_hash:
                continue
            self.register_raw_key(raw_key, tenant_id=tenant_id.strip(), role=role.strip())

    def attach_store(self, store: "SQLiteAPIKeyStore") -> None:
        """Load persisted key records and persist future admin-API changes."""
        with self._lock:
            self._store = store
            self._refresh_locked()

    def refresh_from_store(self) -> None:
        """Re-read persisted keys so changes made by another process take effect.

        Called before authentication and key administration. Without a store this is a
        no-op. Records are matched by key hash, because each process assigns its own
        key_id to environment-defined keys.
        """
        with self._lock:
            self._refresh_locked()

    def _refresh_locked(self) -> None:
        if self._store is None:
            return
        for rec in self._store.load_all():
            local = self._by_hash.get(rec.key_hash)
            if local is None:
                if rec.key_id in self._by_id:
                    # Same id, different hash: should not happen; keep the local record.
                    continue
                self._by_hash[rec.key_hash] = rec
                self._by_id[rec.key_id] = rec
            else:
                # The persisted record is authoritative for lifecycle state.
                local.enabled = rec.enabled
                local.expires_at = rec.expires_at
                local.tenant_id = rec.tenant_id
                local.role = rec.role
                local.scopes = list(rec.scopes)
                # Keep the local key_id (sessions may hold it) and also index the
                # persisted key_id so admin calls using either id find the record.
                self._by_id[rec.key_id] = local
            self._persisted_ids.add(rec.key_id)

    def has_usable_keys(self) -> bool:
        now = datetime.now(timezone.utc)
        with self._lock:
            self._refresh_locked()
            return any(
                r.enabled and (r.expires_at is None or now < r.expires_at) for r in self._by_id.values()
            )

    def _persist(self, rec: Optional[APIKeyRecord]) -> None:
        if self._store is not None and rec is not None:
            self._store.save(rec)
            self._persisted_ids.add(rec.key_id)

    @staticmethod
    def _hash(raw_key: str) -> str:
        return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()

    def register_raw_key(
        self,
        raw_key: str,
        tenant_id: str,
        role: str = "tenant",
        scopes: Optional[List[str]] = None,
        ttl_sec: Optional[int] = None,
        persist: bool = False,
    ) -> APIKeyRecord:
        now = datetime.now(timezone.utc)
        rec = APIKeyRecord(
            key_id=f"key_{secrets.token_hex(6)}",
            key_hash=self._hash(raw_key),
            tenant_id=tenant_id,
            role=role,
            scopes=scopes or (["read", "write", "admin"] if role == "admin" else ["read", "write"]),
            enabled=True,
            created_at=now,
            expires_at=(now + timedelta(seconds=ttl_sec)) if ttl_sec else None,
        )
        with self._lock:
            self._by_hash[rec.key_hash] = rec
            self._by_id[rec.key_id] = rec
            if persist:
                self._persist(rec)
        return rec

    def create_key(
        self,
        tenant_id: str,
        role: str = "tenant",
        ttl_sec: Optional[int] = None,
    ) -> tuple[str, APIKeyRecord]:
        raw_key = f"bxr_{secrets.token_urlsafe(24)}"
        rec = self.register_raw_key(raw_key, tenant_id=tenant_id, role=role, ttl_sec=ttl_sec, persist=True)
        return raw_key, rec

    def rotate_key(
        self,
        old_key_id: str,
        grace_period_sec: int = 300,
    ) -> tuple[str, APIKeyRecord]:
        """Issue a new key for the same tenant/role and set an expiration window on the old key."""
        with self._lock:
            self._refresh_locked()
            old = self._by_id.get(old_key_id)
            if not old:
                raise KeyError(f"API key '{old_key_id}' not found")
            old.expires_at = datetime.now(timezone.utc) + timedelta(seconds=grace_period_sec)
            # Persist the old record too, so an environment-defined key keeps its
            # rotation grace window after a restart.
            self._persist(old)
        return self.create_key(tenant_id=old.tenant_id, role=old.role)

    def disable_key(self, key_id: str) -> bool:
        with self._lock:
            self._refresh_locked()
            rec = self._by_id.get(key_id)
            if not rec:
                return False
            rec.enabled = False
            self._persist(rec)
            return True

    def authenticate(self, raw_key: str) -> Optional[AuthPrincipal]:
        h = self._hash(raw_key)
        now = datetime.now(timezone.utc)
        with self._lock:
            self._refresh_locked()
            rec = self._by_hash.get(h)
            if not rec or not rec.enabled:
                return None
            if rec.expires_at is not None and now >= rec.expires_at:
                return None
            rec.last_used_at = now
            return AuthPrincipal(
                key_id=rec.key_id,
                tenant_id=rec.tenant_id,
                role=rec.role,
                scopes=list(rec.scopes),
            )

    def is_key_active(self, key_id: str) -> bool:
        """Whether a previously authenticated key is still enabled and unexpired."""
        now = datetime.now(timezone.utc)
        with self._lock:
            self._refresh_locked()
            rec = self._by_id.get(key_id)
            if rec is None or not rec.enabled:
                return False
            return rec.expires_at is None or now < rec.expires_at

    def list_keys(self, tenant_id: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._lock:
            self._refresh_locked()
            out = []
            seen = set()
            for rec in self._by_id.values():
                if id(rec) in seen:
                    continue
                seen.add(id(rec))
                if tenant_id is not None and rec.tenant_id != tenant_id:
                    continue
                out.append({
                    "key_id": rec.key_id,
                    "tenant_id": rec.tenant_id,
                    "role": rec.role,
                    "scopes": rec.scopes,
                    "enabled": rec.enabled,
                    "created_at": rec.created_at.isoformat(),
                    "expires_at": rec.expires_at.isoformat() if rec.expires_at else None,
                    "last_used_at": rec.last_used_at.isoformat() if rec.last_used_at else None,
                })
            return out


class SQLiteAPIKeyStore:
    """
    Durable storage for API key records in the control-plane SQLite database.

    Only SHA-256 key hashes are stored, never raw keys. Uses its own connection so
    it works alongside GovernanceStore on the same file (WAL mode).
    """

    def __init__(self, db_path: str) -> None:
        import sqlite3
        from pathlib import Path

        self.db_path = db_path
        self._lock = threading.RLock()
        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(db_path, check_same_thread=False, timeout=15.0, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            if db_path != ":memory:":
                self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA busy_timeout=10000;")
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS api_keys (
                    key_id TEXT PRIMARY KEY,
                    key_hash TEXT NOT NULL UNIQUE,
                    tenant_id TEXT NOT NULL,
                    role TEXT NOT NULL,
                    scopes TEXT NOT NULL,
                    enabled INTEGER NOT NULL,
                    created_at TEXT NOT NULL,
                    expires_at TEXT,
                    last_used_at TEXT
                )
                """
            )

    @staticmethod
    def _dt(value: Optional[str]) -> Optional[datetime]:
        if not value:
            return None
        dt = datetime.fromisoformat(value)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)

    def load_all(self) -> List[APIKeyRecord]:
        import json

        with self._lock:
            rows = self._conn.execute("SELECT * FROM api_keys").fetchall()
        out = []
        for r in rows:
            out.append(
                APIKeyRecord(
                    key_id=r["key_id"],
                    key_hash=r["key_hash"],
                    tenant_id=r["tenant_id"],
                    role=r["role"],
                    scopes=json.loads(r["scopes"]),
                    enabled=bool(r["enabled"]),
                    created_at=self._dt(r["created_at"]),
                    expires_at=self._dt(r["expires_at"]),
                    last_used_at=self._dt(r["last_used_at"]),
                )
            )
        return out

    def save(self, rec: APIKeyRecord) -> None:
        import json

        with self._lock:
            # Another process may have persisted the same key (for example an
            # environment-defined key) under a different key_id. key_hash is UNIQUE,
            # so update that row instead of failing the insert.
            existing = self._conn.execute(
                "SELECT key_id FROM api_keys WHERE key_hash = ?", (rec.key_hash,)
            ).fetchone()
            if existing is not None and existing["key_id"] != rec.key_id:
                self._conn.execute(
                    """
                    UPDATE api_keys SET tenant_id = ?, role = ?, scopes = ?, enabled = ?,
                        expires_at = ?, last_used_at = ?
                    WHERE key_hash = ?
                    """,
                    (
                        rec.tenant_id,
                        rec.role,
                        json.dumps(list(rec.scopes)),
                        1 if rec.enabled else 0,
                        rec.expires_at.isoformat() if rec.expires_at else None,
                        rec.last_used_at.isoformat() if rec.last_used_at else None,
                        rec.key_hash,
                    ),
                )
                return
            self._conn.execute(
                """
                INSERT INTO api_keys (key_id, key_hash, tenant_id, role, scopes, enabled, created_at, expires_at, last_used_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(key_id) DO UPDATE SET
                    key_hash=excluded.key_hash, tenant_id=excluded.tenant_id, role=excluded.role,
                    scopes=excluded.scopes, enabled=excluded.enabled, expires_at=excluded.expires_at,
                    last_used_at=excluded.last_used_at
                """,
                (
                    rec.key_id,
                    rec.key_hash,
                    rec.tenant_id,
                    rec.role,
                    json.dumps(list(rec.scopes)),
                    1 if rec.enabled else 0,
                    rec.created_at.isoformat(),
                    rec.expires_at.isoformat() if rec.expires_at else None,
                    rec.last_used_at.isoformat() if rec.last_used_at else None,
                ),
            )

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> "SQLiteAPIKeyStore":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()


class PostgresAPIKeyStore:
    """PostgreSQL persistence for APIKeyManager matching SQLiteAPIKeyStore schema."""

    def __init__(self, dsn: str, conn: Optional[Any] = None) -> None:
        from boxrouter.storage.db import PostgresDatabase

        self.dsn = dsn
        self._lock = threading.RLock()
        self._conn = PostgresDatabase(dsn, conn=conn)
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock, self._conn.schema_guard():
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS api_keys (
                    key_id TEXT PRIMARY KEY,
                    key_hash TEXT NOT NULL UNIQUE,
                    tenant_id TEXT NOT NULL,
                    role TEXT NOT NULL,
                    scopes TEXT NOT NULL,
                    enabled INTEGER NOT NULL,
                    created_at TEXT NOT NULL,
                    expires_at TEXT,
                    last_used_at TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_api_keys_tenant ON api_keys(tenant_id);
                """
            )

    @staticmethod
    def _dt(value: Optional[str]) -> Optional[datetime]:
        if not value:
            return None
        dt = datetime.fromisoformat(value)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)

    def load_all(self) -> List[APIKeyRecord]:
        import json

        with self._lock:
            rows = self._conn.execute("SELECT * FROM api_keys").fetchall()
        out: List[APIKeyRecord] = []
        for r in rows:
            out.append(
                APIKeyRecord(
                    key_id=r["key_id"],
                    key_hash=r["key_hash"],
                    tenant_id=r["tenant_id"],
                    role=r["role"],
                    scopes=json.loads(r["scopes"]),
                    enabled=bool(r["enabled"]),
                    created_at=self._dt(r["created_at"]),
                    expires_at=self._dt(r["expires_at"]),
                    last_used_at=self._dt(r["last_used_at"]),
                )
            )
        return out

    def save(self, rec: APIKeyRecord) -> None:
        import json

        with self._lock:
            existing = self._conn.execute(
                "SELECT key_id FROM api_keys WHERE key_hash = ?", (rec.key_hash,)
            ).fetchone()
            if existing is not None and existing["key_id"] != rec.key_id:
                self._conn.execute(
                    """
                    UPDATE api_keys SET tenant_id = ?, role = ?, scopes = ?, enabled = ?,
                        expires_at = ?, last_used_at = ?
                    WHERE key_hash = ?
                    """,
                    (
                        rec.tenant_id,
                        rec.role,
                        json.dumps(list(rec.scopes)),
                        1 if rec.enabled else 0,
                        rec.expires_at.isoformat() if rec.expires_at else None,
                        rec.last_used_at.isoformat() if rec.last_used_at else None,
                        rec.key_hash,
                    ),
                )
                return
            self._conn.execute(
                """
                INSERT INTO api_keys (key_id, key_hash, tenant_id, role, scopes, enabled, created_at, expires_at, last_used_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(key_id) DO UPDATE SET
                    key_hash=excluded.key_hash, tenant_id=excluded.tenant_id, role=excluded.role,
                    scopes=excluded.scopes, enabled=excluded.enabled, expires_at=excluded.expires_at,
                    last_used_at=excluded.last_used_at
                """,
                (
                    rec.key_id,
                    rec.key_hash,
                    rec.tenant_id,
                    rec.role,
                    json.dumps(list(rec.scopes)),
                    1 if rec.enabled else 0,
                    rec.created_at.isoformat(),
                    rec.expires_at.isoformat() if rec.expires_at else None,
                    rec.last_used_at.isoformat() if rec.last_used_at else None,
                ),
            )

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> "PostgresAPIKeyStore":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()


def open_api_key_store(
    db_path: Optional[str] = None,
    database_url: Optional[str] = None,
) -> Optional[Any]:
    """Open PostgresAPIKeyStore when PostgreSQL is configured, else SQLiteAPIKeyStore for file DBs."""
    from boxrouter.storage.db import resolve_database_url

    pg_url = resolve_database_url(database_url)
    if pg_url is not None:
        return PostgresAPIKeyStore(pg_url)
    if db_path and db_path != ":memory:":
        return SQLiteAPIKeyStore(db_path)
    return None
