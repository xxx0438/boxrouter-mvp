"""Durable record of which BoxRouter instance owns a sandbox, and whether that
instance's process is still alive.

``BoxRouter.close()`` only terminates sandboxes the closing instance created or
leased. Sandboxes left behind by a process that crashed are therefore not removed
by the next process's ``close()``. To clean those up without touching sandboxes
that another live process still uses, every instance registers itself in
``runtime_instances`` and records its ``owner_id`` for each sandbox it creates in
``sandbox_owners``.

Liveness rules (conservative: anything that cannot be proven dead is treated as
alive):
- same host and same PID namespace: the recorded pid plus kernel start time decides;
- otherwise, on PostgreSQL: the instance holds a session advisory lock on a
  dedicated connection for its whole life; if that lock can be taken, the
  instance is gone;
- otherwise (SQLite across hosts or PID namespaces, unknown owner): alive.
"""
from __future__ import annotations

import os
import socket
from typing import Any, Optional

from boxrouter.sessions import _process_alive, _process_identity


def host_identity() -> str:
    try:
        return socket.gethostname() or "?"
    except Exception:
        return "?"


def pid_namespace() -> str:
    try:
        return os.readlink("/proc/self/ns/pid")
    except Exception:
        return "?"


def current_process_identity() -> str:
    return _process_identity()


def _lock_keys_sql() -> str:
    return "hashtext('boxrouter:instance'), hashtext(%s)"


class InstanceRegistration:
    """Registers one BoxRouter instance and answers liveness questions about others."""

    def __init__(self, store: Any, owner_id: str) -> None:
        self.store = store
        self.owner_id = owner_id
        self.host = host_identity()
        self.pid_ns = pid_namespace()
        self.process_identity = current_process_identity()
        self._lock_conn: Optional[Any] = None
        self.lock_held = False
        self.registered = False

    # -- lifecycle -------------------------------------------------------
    def register(self) -> None:
        conn = self.store._conn
        if getattr(conn, "dialect", "sqlite") == "postgresql":
            try:
                import psycopg

                self._lock_conn = psycopg.connect(conn.dsn, autocommit=True, connect_timeout=5)
                row = self._lock_conn.execute(
                    f"SELECT pg_advisory_lock({_lock_keys_sql()})",
                    (self._lock_key(),),
                ).fetchone()
                self.lock_held = row is not None
            except Exception:
                self.lock_held = False
                if self._lock_conn is not None:
                    try:
                        self._lock_conn.close()
                    except Exception:
                        pass
                    self._lock_conn = None
        with self.store._lock:
            self.store._conn.execute(
                """
                INSERT INTO runtime_instances (owner_id, process_identity, hostname, pid_ns, lock_held, registered_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(owner_id) DO UPDATE SET
                    process_identity = excluded.process_identity,
                    hostname = excluded.hostname,
                    pid_ns = excluded.pid_ns,
                    lock_held = excluded.lock_held,
                    registered_at = excluded.registered_at
                """,
                (self.owner_id, self.process_identity, self.host, self.pid_ns, int(self.lock_held), _now()),
            )
        self.registered = True

    def unregister(self) -> None:
        """Release this instance's liveness lock. The registration row is kept so a
        sandbox still attributed to this instance can be recognised as abandoned once
        the process is gone."""
        if self._lock_conn is not None:
            try:
                self._lock_conn.close()
            except Exception:
                pass
            self._lock_conn = None
        self.lock_held = False

    def _lock_key(self) -> str:
        schema = ""
        try:
            with self.store._lock:
                row = self.store._conn.execute("SELECT current_schema()").fetchone()
            schema = str(row[0]) if row is not None else ""
        except Exception:
            schema = ""
        return f"{schema}:{self.owner_id}"

    # -- ownership -------------------------------------------------------
    def record_sandbox_owner(self, sandbox_id: str) -> None:
        with self.store._lock:
            self.store._conn.execute(
                "INSERT INTO sandbox_owners (sandbox_id, owner_id) VALUES (?, ?) "
                "ON CONFLICT(sandbox_id) DO NOTHING",
                (sandbox_id, self.owner_id),
            )

    # -- liveness --------------------------------------------------------
    def owner_is_dead(self, owner_id: Optional[str]) -> bool:
        """True only if ``owner_id`` is a registered instance that can be proven gone."""
        if not owner_id or owner_id == self.owner_id:
            return False
        with self.store._lock:
            row = self.store._conn.execute(
                "SELECT process_identity, hostname, pid_ns, lock_held FROM runtime_instances WHERE owner_id = ?",
                (owner_id,),
            ).fetchone()
        if row is None:
            # Closed cleanly (registration removed) or never registered (older version).
            return False
        same_host = (row["hostname"] or "?") == self.host and self.host != "?"
        same_ns = (row["pid_ns"] or "?") == self.pid_ns and self.pid_ns != "?"
        if same_host and same_ns:
            return not _process_alive(row["process_identity"])
        if getattr(self.store._conn, "dialect", "sqlite") == "postgresql" and int(row["lock_held"] or 0) == 1:
            return self._remote_lock_is_free(owner_id)
        return False

    def _remote_lock_is_free(self, owner_id: str) -> bool:
        conn = self._lock_conn
        if conn is None:
            return False
        key = self._lock_key_for(owner_id)
        try:
            got = conn.execute(f"SELECT pg_try_advisory_lock({_lock_keys_sql()})", (key,)).fetchone()[0]
            if got:
                conn.execute(f"SELECT pg_advisory_unlock({_lock_keys_sql()})", (key,))
                return True
            return False
        except Exception:
            return False

    def _lock_key_for(self, owner_id: str) -> str:
        base = self._lock_key()
        return base[: len(base) - len(self.owner_id)] + owner_id


def _now() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).isoformat()
