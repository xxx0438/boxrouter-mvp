from __future__ import annotations

import hashlib
import re
import secrets
import threading
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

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


def redact_text(text: str, max_len: Optional[int] = None) -> str:
    """Mask sensitive credentials/tokens and optionally bound text size."""
    if not text:
        return text
    cleaned = text
    for pattern, repl in _SECRET_PATTERNS:
        cleaned = pattern.sub(repl, cleaned)
    if max_len is not None and len(cleaned) > max_len:
        cleaned = cleaned[:max_len] + "...[TRUNCATED]"
    return cleaned


def redact_dict(data: Dict[str, Any]) -> Dict[str, Any]:
    """Recursively redact secret keys and token patterns in dictionaries."""
    out: Dict[str, Any] = {}
    sensitive_keys = ("key", "secret", "token", "password", "passwd", "authorization", "credential")
    for k, v in data.items():
        k_lower = str(k).lower()
        if any(s in k_lower for s in sensitive_keys):
            out[k] = "[REDACTED]"
        elif isinstance(v, str):
            out[k] = redact_text(v, max_len=2000)
        elif isinstance(v, dict):
            out[k] = redact_dict(v)
        elif isinstance(v, list):
            out[k] = [redact_text(x, max_len=1000) if isinstance(x, str) else x for x in v]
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
        if initial_keys:
            for raw_key, spec in initial_keys.items():
                # Supports "tenantA" or "tenantA:admin"
                if ":" in spec:
                    tenant_id, role = spec.split(":", 1)
                else:
                    tenant_id, role = spec, ("admin" if spec == "admin" else "tenant")
                self.register_raw_key(raw_key, tenant_id=tenant_id.strip(), role=role.strip())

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
        return rec

    def create_key(
        self,
        tenant_id: str,
        role: str = "tenant",
        ttl_sec: Optional[int] = None,
    ) -> tuple[str, APIKeyRecord]:
        raw_key = f"bxr_{secrets.token_urlsafe(24)}"
        rec = self.register_raw_key(raw_key, tenant_id=tenant_id, role=role, ttl_sec=ttl_sec)
        return raw_key, rec

    def rotate_key(
        self,
        old_key_id: str,
        grace_period_sec: int = 300,
    ) -> tuple[str, APIKeyRecord]:
        """Issue a new key for the same tenant/role and set an expiration window on the old key."""
        with self._lock:
            old = self._by_id.get(old_key_id)
            if not old:
                raise KeyError(f"API key '{old_key_id}' not found")
            old.expires_at = datetime.now(timezone.utc) + timedelta(seconds=grace_period_sec)
        return self.create_key(tenant_id=old.tenant_id, role=old.role)

    def disable_key(self, key_id: str) -> bool:
        with self._lock:
            rec = self._by_id.get(key_id)
            if not rec:
                return False
            rec.enabled = False
            return True

    def authenticate(self, raw_key: str) -> Optional[AuthPrincipal]:
        h = self._hash(raw_key)
        now = datetime.now(timezone.utc)
        with self._lock:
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

    def list_keys(self, tenant_id: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._lock:
            out = []
            for rec in self._by_id.values():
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
