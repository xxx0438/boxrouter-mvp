from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Tuple

from boxrouter.models import CompatBaseModel

if TYPE_CHECKING:
    from boxrouter.client import BoxRouter



DEV_VAULT_MASTER_KEY = "boxrouter-dev-vault-key-change-me"
_PRODUCTION_ENV_VALUES = {"production", "prod"}


class VaultConfigurationError(RuntimeError):
    """Raised when the secret vault is not safely configured for the selected environment."""


def is_production_env() -> bool:
    """True when BOXROUTER_ENV (or BOXROUTER_ENVIRONMENT) is 'production' or 'prod'."""
    value = os.environ.get("BOXROUTER_ENV") or os.environ.get("BOXROUTER_ENVIRONMENT") or ""
    return value.strip().lower() in _PRODUCTION_ENV_VALUES


class SecretMetadata(CompatBaseModel):
    secret_id: str
    tenant_id: str
    project_id: str = "default"
    workspace_id: Optional[str] = None
    name: str
    version: int = 1
    revoked: bool = False
    created_at: datetime
    expires_at: Optional[datetime] = None


class SecretVault:
    """
    Authenticated Secret Vault & Runtime Injector (v0.8).

    - Encrypts secret values at rest using HMAC-SHA256-authenticated keystream
      derived from `BOXROUTER_VAULT_MASTER_KEY` + per-secret random nonce.
    - Jobs/Tasks/Sandboxes store ONLY `secret_refs` (never plaintext secret values).
    - Supports tenant/project/workspace scoping, version rotation, immediate revocation,
      expiration, and full access auditing without leaking secret values.
    """

    def __init__(self, router: "BoxRouter", master_key: Optional[str] = None) -> None:
        self._router = router
        raw_key = master_key or os.environ.get("BOXROUTER_VAULT_MASTER_KEY") or ""
        raw_key = raw_key.strip()
        if is_production_env():
            if not raw_key or raw_key == DEV_VAULT_MASTER_KEY:
                raise VaultConfigurationError(
                    "BOXROUTER_VAULT_MASTER_KEY must be set to a non-default secret when "
                    "BOXROUTER_ENV=production; refusing to start the secret vault with the development key."
                )
        if not raw_key:
            raw_key = DEV_VAULT_MASTER_KEY
        self._enc_key = hashlib.sha256(f"enc:{raw_key}".encode("utf-8")).digest()
        self._mac_key = hashlib.sha256(f"mac:{raw_key}".encode("utf-8")).digest()
        self._init_table()

    def _init_table(self) -> None:
        with self._router.store._lock, self._router.store._conn.schema_guard():
            self._router.store._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS secrets (
                    secret_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    project_id TEXT NOT NULL DEFAULT 'default',
                    workspace_id TEXT,
                    name TEXT NOT NULL,
                    version INTEGER NOT NULL DEFAULT 1,
                    ciphertext_b64 TEXT NOT NULL,
                    revoked INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    expires_at TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_secrets_lookup
                    ON secrets(tenant_id, name, revoked, version DESC);

                CREATE TABLE IF NOT EXISTS sandbox_secret_redactions (
                    sandbox_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    ciphertext_b64 TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )

    def _encrypt(self, plaintext: str) -> str:
        nonce = secrets.token_bytes(16)
        pt = plaintext.encode("utf-8")
        ks = bytearray()
        counter = 0
        while len(ks) < len(pt):
            ks.extend(hmac.new(self._enc_key, nonce + counter.to_bytes(4, "big"), hashlib.sha256).digest())
            counter += 1
        ct = bytes(a ^ b for a, b in zip(pt, ks[: len(pt)]))
        tag = hmac.new(self._mac_key, nonce + ct, hashlib.sha256).digest()
        return base64.b64encode(nonce + tag + ct).decode("ascii")

    def _decrypt(self, token_b64: str) -> str:
        raw = base64.b64decode(token_b64)
        nonce, tag, ct = raw[:16], raw[16:48], raw[48:]
        expected = hmac.new(self._mac_key, nonce + ct, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expected):
            raise ValueError("Secret integrity verification failed")
        ks = bytearray()
        counter = 0
        while len(ks) < len(ct):
            ks.extend(hmac.new(self._enc_key, nonce + counter.to_bytes(4, "big"), hashlib.sha256).digest())
            counter += 1
        pt = bytes(a ^ b for a, b in zip(ct, ks[: len(ct)]))
        return pt.decode("utf-8")

    def put_secret(
        self,
        tenant_id: str,
        name: str,
        value: str,
        project_id: str = "default",
        workspace_id: Optional[str] = None,
        ttl_sec: Optional[int] = None,
    ) -> SecretMetadata:
        now = datetime.now(timezone.utc)
        expires_at = (now + timedelta(seconds=ttl_sec)) if ttl_sec else None
        ct_b64 = self._encrypt(value)

        with self._router.store._lock:
            row = self._router.store._conn.execute(
                "SELECT COALESCE(MAX(version), 0) FROM secrets WHERE tenant_id = ? AND name = ?",
                (tenant_id, name),
            ).fetchone()
            next_ver = int(row[0]) + 1
            sid = f"sec_{uuid.uuid4().hex[:12]}"
            self._router.store._conn.execute(
                """
                INSERT INTO secrets (
                    secret_id, tenant_id, project_id, workspace_id, name,
                    version, ciphertext_b64, revoked, created_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
                """,
                (
                    sid,
                    tenant_id,
                    project_id,
                    workspace_id,
                    name,
                    next_ver,
                    ct_b64,
                    now.isoformat(),
                    expires_at.isoformat() if expires_at else None,
                ),
            )
        self._router.store.log_event(
            action="secret_created",
            tenant_id=tenant_id,
            details={"secret_id": sid, "name": name, "version": next_ver, "workspace_id": workspace_id},
        )
        return SecretMetadata(
            secret_id=sid,
            tenant_id=tenant_id,
            project_id=project_id,
            workspace_id=workspace_id,
            name=name,
            version=next_ver,
            revoked=False,
            created_at=now,
            expires_at=expires_at,
        )

    def revoke_secret(self, tenant_id: str, secret_id: str) -> bool:
        with self._router.store._lock:
            cur = self._router.store._conn.execute(
                "UPDATE secrets SET revoked = 1 WHERE secret_id = ? AND tenant_id = ?",
                (secret_id, tenant_id),
            )
            ok = cur.rowcount > 0
        if ok:
            self._router.store.log_event(
                action="secret_revoked", tenant_id=tenant_id, details={"secret_id": secret_id}
            )
        return ok

    def list_secrets(self, tenant_id: str) -> List[SecretMetadata]:
        with self._router.store._lock:
            rows = self._router.store._conn.execute(
                "SELECT secret_id, tenant_id, project_id, workspace_id, name, version, revoked, created_at, expires_at "
                "FROM secrets WHERE tenant_id = ? ORDER BY created_at DESC",
                (tenant_id,),
            ).fetchall()
            return [
                SecretMetadata(
                    secret_id=r["secret_id"],
                    tenant_id=r["tenant_id"],
                    project_id=r["project_id"],
                    workspace_id=r["workspace_id"],
                    name=r["name"],
                    version=int(r["version"]),
                    revoked=bool(r["revoked"]),
                    created_at=datetime.fromisoformat(r["created_at"]),
                    expires_at=datetime.fromisoformat(r["expires_at"]) if r["expires_at"] else None,
                )
                for r in rows
            ]

    def resolve_for_execution(
        self,
        tenant_id: str,
        secret_refs: List[str],
        workspace_id: str = "default",
    ) -> Tuple[Dict[str, str], List[str]]:
        """
        Resolve secret references (by secret_id OR secret name) into an env dict
        for runtime injection. Enforces tenant/workspace ownership, revocation, and expiry.
        Returns `(env_vars_dict, raw_secret_values_for_redaction)`.
        """
        now = datetime.now(timezone.utc)
        resolved_env: Dict[str, str] = {}
        raw_values: List[str] = []

        with self._router.store._lock:
            for ref in secret_refs:
                row = self._router.store._conn.execute(
                    """
                    SELECT * FROM secrets
                    WHERE tenant_id = ? AND (secret_id = ? OR name = ?) AND revoked = 0
                    ORDER BY version DESC LIMIT 1
                    """,
                    (tenant_id, ref, ref),
                ).fetchone()
                if not row:
                    raise PermissionError(f"Secret reference '{ref}' not found, revoked, or belongs to another tenant")
                if row["workspace_id"] and row["workspace_id"] != workspace_id:
                    raise PermissionError(f"Secret '{ref}' is scoped to workspace '{row['workspace_id']}', not '{workspace_id}'")
                if row["expires_at"] and now >= datetime.fromisoformat(row["expires_at"]):
                    raise PermissionError(f"Secret '{ref}' has expired")
                val = self._decrypt(row["ciphertext_b64"])
                resolved_env[row["name"]] = val
                raw_values.append(val)
                self._router.store.log_event(
                    action="secret_resolved",
                    tenant_id=tenant_id,
                    details={"secret_id": row["secret_id"], "name": row["name"], "version": int(row["version"])},
                )
        return resolved_env, raw_values

    def store_sandbox_redaction_secrets(
        self, sandbox_id: str, tenant_id: str, raw_secrets: List[str]
    ) -> None:
        """Persist encrypted redaction material for a sandbox across processes/restarts.

        Raw secret values are never written to SQLite in plaintext; they are encrypted
        with the vault master key (HMAC-SHA256 authenticated stream cipher). Exact
        post-restart redaction requires the same BOXROUTER_VAULT_MASTER_KEY.
        """
        cleaned = [s for s in raw_secrets if s]
        if not cleaned:
            return
        ct_b64 = self._encrypt(json.dumps(cleaned))
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._router.store._lock:
            self._router.store._conn.execute(
                """
                INSERT INTO sandbox_secret_redactions (sandbox_id, tenant_id, ciphertext_b64, created_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(sandbox_id) DO UPDATE SET
                    tenant_id = excluded.tenant_id,
                    ciphertext_b64 = excluded.ciphertext_b64,
                    created_at = excluded.created_at
                """,
                (sandbox_id, tenant_id, ct_b64, now_iso),
            )

    def load_sandbox_redaction_state(self, sandbox_id: str) -> Tuple[List[str], bool]:
        """Load decrypted redaction secrets and whether decryption failed (e.g. key rotation).

        Returns (secrets, undecryptable):
        - ([], False) when no redaction record exists for the sandbox.
        - (secrets, False) when decrypted cleanly.
        - ([], True) when a redaction record exists but cannot be decrypted under the
          current BOXROUTER_VAULT_MASTER_KEY so callers can fail closed on output redaction.
        """
        with self._router.store._lock:
            row = self._router.store._conn.execute(
                "SELECT ciphertext_b64 FROM sandbox_secret_redactions WHERE sandbox_id = ?",
                (sandbox_id,),
            ).fetchone()
        if not row:
            return [], False
        try:
            data = json.loads(self._decrypt(row["ciphertext_b64"]))
            if isinstance(data, list):
                return [str(x) for x in data if x], False
        except (ValueError, json.JSONDecodeError):
            # Master key rotated/changed or corrupt ciphertext; signal caller to fail closed.
            return [], True
        return [], True

    def load_sandbox_redaction_secrets(self, sandbox_id: str) -> List[str]:
        """Load decrypted redaction secrets for a sandbox, or [] if absent or undecryptable."""
        secrets, _ = self.load_sandbox_redaction_state(sandbox_id)
        return secrets

    def delete_sandbox_redaction_secrets(self, sandbox_id: str) -> None:
        with self._router.store._lock:
            self._router.store._conn.execute(
                "DELETE FROM sandbox_secret_redactions WHERE sandbox_id = ?",
                (sandbox_id,),
            )
