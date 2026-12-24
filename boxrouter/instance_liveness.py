'''Durable record of which BoxRouter instance owns a sandbox, and whether that
instance's process is still alive.

``close`` only terminates sandboxes the closing instance created or
leased. Sandboxes left behind by a process that crashed are therefore not removed
by the next process's ``close``. To clean those up without touching sandboxes
that another live process still uses, every instance registers itself in
``runtime_instances`` and records its ``owner_id`` for each sandbox it creates in
``sandbox_owners``.

Liveness rules (conservative: anything that cannot be proven dead is treated as
alive):
- same host and same PID namespace: the recorded pid plus kernel start time decides;
- otherwise, on PostgreSQL: the instance holds a session advisory lock on a
  dedicated connection for its whole life, and writes a heartbeat to
  ``runtime_instances.heartbeat_at`` every few seconds from a background thread.
  If that lock connection drops while the process keeps running, the instance
  reconnects and takes the lock again, and keeps writing heartbeats meanwhile.
  Another host treats the instance as dead only if its lock can be taken AND its
  heartbeat is older than REMOTE_HEARTBEAT_STALE_SEC. A free lock alone is never
  proof of death. An instance registered by an older version has no heartbeat;
  across hosts it is treated as alive;
- otherwise (SQLite across hosts or PID namespaces, unknown owner): alive.

Scheduler worker threads lease warm-pool sandboxes as ``<owner_id>_wN`` (and
job-local worker threads as ``<owner_id>_jN``). worker_instance_id() maps such a
lessee back to the instance that runs the worker.
'''
from __future__ import annotations

import os
import re
import socket
import threading
import time
from typing import Any, Optional

from boxrouter.sessions import _process_alive, _process_identity

HEARTBEAT_INTERVAL_SEC = 2.0
# Generous on purpose: a stalled heartbeat thread or clock skew between hosts must
# not make a live instance look dead. Cross-host crash leftovers are therefore
# cleaned only after this delay.
REMOTE_HEARTBEAT_STALE_SEC = 60.0

_WORKER_SUFFIX = re.compile(r'^(?P<instance>.+)_[wj]\d+$')


def host_identity() -> str:
    try:
        return socket.gethostname() or '?'
    except Exception:
        return '?'


def pid_namespace() -> str:
    try:
        return os.readlink('/proc/self/ns/pid')
    except Exception:
        return '?'


def current_process_identity() -> str:
    return _process_identity()


def worker_instance_id(lessee: Optional[str]) -> Optional[str]:
    '''Instance id behind a scheduler worker lessee <owner_id>_wN / _jN.

    Returns None when lessee is not in worker form.
    '''
    if not lessee:
        return None
    m = _WORKER_SUFFIX.match(lessee)
    return m.group('instance') if m else None


def _lock_keys_sql() -> str:
    return "hashtext('boxrouter:instance'), hashtext(%s)"


class InstanceRegistration:
    '''Registers one BoxRouter instance and answers liveness questions about others.'''

    def __init__(self, store: Any, owner_id: str) -> None:
        self.store = store
        self.owner_id = owner_id
        self.host = host_identity()
        self.pid_ns = pid_namespace()
        self.process_identity = current_process_identity()
        self._lock_conn: Optional[Any] = None
        self._lock_guard = threading.Lock()
        self.lock_held = False
        self.registered = False
        self._hb_stop = threading.Event()
        self._hb_thread: Optional[threading.Thread] = None
        self._closed = False

    @property
    def _is_pg(self) -> bool:
        return getattr(self.store._conn, 'dialect', 'sqlite') == 'postgresql'

    # -- lifecycle -------------------------------------------------------
    def register(self) -> None:
        if self._is_pg:
            with self._lock_guard:
                self._open_lock_locked()
        with self.store._lock:
            self.store._conn.execute(
                '''
                INSERT INTO runtime_instances (owner_id, process_identity, hostname, pid_ns, lock_held, registered_at, heartbeat_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(owner_id) DO UPDATE SET
                    process_identity = excluded.process_identity,
                    hostname = excluded.hostname,
                    pid_ns = excluded.pid_ns,
                    lock_held = excluded.lock_held,
                    registered_at = excluded.registered_at,
                    heartbeat_at = excluded.heartbeat_at
                ''',
                (self.owner_id, self.process_identity, self.host, self.pid_ns, int(self.lock_held), _now(), time.time()),
            )
        self.registered = True
        if self._is_pg:
            self._hb_thread = threading.Thread(
                target=self._heartbeat_loop, name=f'boxrouter-heartbeat-{self.owner_id}', daemon=True
            )
            self._hb_thread.start()

    def _open_lock_locked(self) -> None:
        '''Open the dedicated lock connection and take this instance's lock. Caller holds _lock_guard.'''
        conn = None
        try:
            import psycopg

            conn = psycopg.connect(self.store._conn.dsn, autocommit=True, connect_timeout=5)
            row = conn.execute(
                f'SELECT pg_advisory_lock({_lock_keys_sql()})',
                (self._lock_key(),),
            ).fetchone()
            self._lock_conn = conn
            self.lock_held = row is not None
        except Exception:
            self.lock_held = False
            self._lock_conn = None
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    def _lock_connection_ok_locked(self) -> bool:
        conn = self._lock_conn
        if conn is None or not self.lock_held:
            return False
        try:
            if getattr(conn, 'closed', False) or getattr(conn, 'broken', False):
                return False
            conn.execute('SELECT 1').fetchone()
            return True
        except Exception:
            return False

    def _heartbeat_loop(self) -> None:
        while not self._hb_stop.wait(HEARTBEAT_INTERVAL_SEC):
            if self._closed:
                return
            try:
                self._maintain_lock()
                with self.store._lock:
                    self.store._conn.execute(
                        'UPDATE runtime_instances SET heartbeat_at = ?, lock_held = ? WHERE owner_id = ?',
                        (time.time(), int(self.lock_held), self.owner_id),
                    )
            except Exception:
                # Store closed or temporarily unavailable; try again next round.
                continue

    def _maintain_lock(self) -> None:
        with self._lock_guard:
            if self._closed:
                return
            if self._lock_connection_ok_locked():
                return
            if self._lock_conn is not None:
                try:
                    self._lock_conn.close()
                except Exception:
                    pass
                self._lock_conn = None
            self.lock_held = False
            self._open_lock_locked()

    def unregister(self) -> None:
        '''Release this instance's liveness lock. The registration row is kept so a
        sandbox still attributed to this instance can be recognised as abandoned once
        the process is gone.'''
        self._closed = True
        self._hb_stop.set()
        t = self._hb_thread
        if t is not None and t is not threading.current_thread():
            t.join(timeout=5.0)
        with self._lock_guard:
            if self._lock_conn is not None:
                try:
                    self._lock_conn.close()
                except Exception:
                    pass
                self._lock_conn = None
            self.lock_held = False

    def _lock_key(self) -> str:
        schema = ''
        try:
            with self.store._lock:
                row = self.store._conn.execute('SELECT current_schema()').fetchone()
            schema = str(row[0]) if row is not None else ''
        except Exception:
            schema = ''
        return f'{schema}:{self.owner_id}'

    # -- ownership -------------------------------------------------------
    def record_sandbox_owner(self, sandbox_id: str) -> None:
        with self.store._lock:
            self.store._conn.execute(
                'INSERT INTO sandbox_owners (sandbox_id, owner_id) VALUES (?, ?) '
                'ON CONFLICT(sandbox_id) DO NOTHING',
                (sandbox_id, self.owner_id),
            )

    def registered_ids(self) -> set:
        with self.store._lock:
            rows = self.store._conn.execute('SELECT owner_id FROM runtime_instances').fetchall()
        return {str(r['owner_id']) for r in rows}

    def resolve_lessee(self, lessee: Optional[str], registered: Optional[set] = None) -> Optional[str]:
        '''Map a pool lessee to the instance responsible for it.

        A lessee that is itself a registered instance is used as is. Otherwise a
        scheduler worker lessee <owner_id>_wN / _jN maps to owner_id when that
        instance is registered. Anything else is returned unchanged (and, being
        unregistered, is treated as alive).
        '''
        if not lessee:
            return lessee
        ids = registered if registered is not None else self.registered_ids()
        if lessee in ids:
            return lessee
        inst = worker_instance_id(lessee)
        if inst and inst in ids:
            return inst
        return lessee

    # -- liveness --------------------------------------------------------
    def owner_is_dead(self, owner_id: Optional[str]) -> bool:
        '''True only if owner_id is a registered instance that can be proven gone.'''
        if not owner_id or owner_id == self.owner_id:
            return False
        with self.store._lock:
            row = self.store._conn.execute(
                'SELECT process_identity, hostname, pid_ns, lock_held, heartbeat_at FROM runtime_instances WHERE owner_id = ?',
                (owner_id,),
            ).fetchone()
        if row is None:
            # Closed cleanly (registration removed) or never registered (older version).
            return False
        same_host = (row['hostname'] or '?') == self.host and self.host != '?'
        same_ns = (row['pid_ns'] or '?') == self.pid_ns and self.pid_ns != '?'
        if same_host and same_ns:
            return not _process_alive(row['process_identity'])
        if self._is_pg and int(row['lock_held'] or 0) == 1:
            hb = row['heartbeat_at']
            if hb is None:
                # Registered by a version without heartbeats: a free lock could just
                # mean its lock connection dropped. Unknown, so alive.
                return False
            try:
                age = time.time() - float(hb)
            except Exception:
                return False
            if age <= REMOTE_HEARTBEAT_STALE_SEC:
                return False
            return self._remote_lock_is_free(owner_id)
        return False

    def _remote_lock_is_free(self, owner_id: str) -> bool:
        key = self._lock_key_for(owner_id)
        with self._lock_guard:
            conn = self._lock_conn
            if conn is None or not self._lock_connection_ok_locked():
                return False
            try:
                got = conn.execute(f'SELECT pg_try_advisory_lock({_lock_keys_sql()})', (key,)).fetchone()[0]
                if got:
                    conn.execute(f'SELECT pg_advisory_unlock({_lock_keys_sql()})', (key,))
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
