from __future__ import annotations

import importlib
import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from boxrouter.models import InvocationMode, PoolState, TaskRecord, TaskStatus
from boxrouter.storage.base import CoordinationRepository


POSTGRES_MIGRATIONS: List[tuple[int, str, str]] = [
    (
        1,
        "001_initial_v07_control_plane",
        """
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );

        CREATE TABLE IF NOT EXISTS provider_leases (
            lease_id TEXT PRIMARY KEY,
            provider_id TEXT NOT NULL,
            owner_id TEXT NOT NULL,
            sandbox_id TEXT,
            reserved_credit_usd DOUBLE PRECISION NOT NULL DEFAULT 0.0,
            uses_free_tier BOOLEAN NOT NULL DEFAULT FALSE,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            expires_at TIMESTAMPTZ NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_pg_leases_provider ON provider_leases(provider_id, expires_at);

        CREATE TABLE IF NOT EXISTS provider_health (
            provider_id TEXT PRIMARY KEY,
            healthy BOOLEAN NOT NULL DEFAULT TRUE,
            consecutive_failures INTEGER NOT NULL DEFAULT 0,
            circuit_open_until TIMESTAMPTZ,
            last_error TEXT,
            updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );

        CREATE TABLE IF NOT EXISTS pool_entries (
            sandbox_id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            workspace_id TEXT NOT NULL DEFAULT 'default',
            template_version TEXT NOT NULL DEFAULT 'v1',
            provider_id TEXT NOT NULL,
            provider_sandbox_id TEXT NOT NULL,
            pool_key TEXT NOT NULL,
            state TEXT NOT NULL,
            owner_worker_id TEXT,
            owner_epoch INTEGER NOT NULL DEFAULT 1,
            lease_owner TEXT,
            lease_expires_at TIMESTAMPTZ,
            uses INTEGER NOT NULL DEFAULT 0,
            max_uses INTEGER NOT NULL DEFAULT 20,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            idle_since TIMESTAMPTZ,
            expires_at TIMESTAMPTZ NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_pg_pool_lookup
            ON pool_entries(tenant_id, workspace_id, pool_key, state, expires_at);

        CREATE TABLE IF NOT EXISTS worker_heartbeats (
            worker_id TEXT PRIMARY KEY,
            role TEXT NOT NULL DEFAULT 'worker',
            status TEXT NOT NULL DEFAULT 'running',
            active_tasks INTEGER NOT NULL DEFAULT 0,
            provider_tags_json TEXT NOT NULL DEFAULT '[]',
            last_heartbeat_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );

        CREATE TABLE IF NOT EXISTS jobs (
            job_id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            trace_id TEXT NOT NULL,
            idempotency_key TEXT,
            status TEXT NOT NULL,
            total_tasks INTEGER NOT NULL,
            estimated_cost_usd DOUBLE PRECISION NOT NULL DEFAULT 0.0,
            measured_cost_usd DOUBLE PRECISION NOT NULL DEFAULT 0.0,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            deadline_at TIMESTAMPTZ,
            completed_at TIMESTAMPTZ,
            plan_json JSONB
        );
        CREATE UNIQUE INDEX IF NOT EXISTS idx_pg_jobs_idem
            ON jobs(tenant_id, idempotency_key) WHERE idempotency_key IS NOT NULL;

        CREATE TABLE IF NOT EXISTS tasks (
            task_id TEXT PRIMARY KEY,
            job_id TEXT NOT NULL,
            tenant_id TEXT NOT NULL,
            workspace_id TEXT NOT NULL DEFAULT 'default',
            template_version TEXT NOT NULL DEFAULT 'v1',
            network_policy_version TEXT NOT NULL DEFAULT 'default',
            shard_id TEXT NOT NULL,
            provider_id TEXT NOT NULL,
            invocation_mode TEXT NOT NULL,
            command TEXT NOT NULL,
            vcpu INTEGER NOT NULL,
            ram_gb DOUBLE PRECISION NOT NULL,
            gpu TEXT,
            image TEXT NOT NULL DEFAULT 'python:3.12-slim',
            avg_idle_sec INTEGER NOT NULL DEFAULT 0,
            status TEXT NOT NULL,
            attempt INTEGER NOT NULL DEFAULT 0,
            max_retries INTEGER NOT NULL DEFAULT 2,
            next_retry_at TIMESTAMPTZ,
            lease_owner TEXT,
            lease_expires_at TIMESTAMPTZ,
            sandbox_id TEXT,
            estimated_cost_usd DOUBLE PRECISION NOT NULL DEFAULT 0.0,
            measured_cost_usd DOUBLE PRECISION,
            cost_source TEXT NOT NULL DEFAULT 'estimated_only',
            exit_code INTEGER,
            failure_category TEXT,
            final_error TEXT,
            stdout TEXT DEFAULT '',
            stderr TEXT DEFAULT '',
            queue_wait_ms DOUBLE PRECISION,
            startup_latency_ms DOUBLE PRECISION,
            exec_latency_ms DOUBLE PRECISION,
            task_type TEXT,
            untrusted_code INTEGER,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE INDEX IF NOT EXISTS idx_pg_tasks_claim ON tasks(status, next_retry_at, created_at);
        """,
    ),
]


class PostgresCoordinationStore(CoordinationRepository):
    """
    Production PostgreSQL Coordination Backend (v0.7).

    Uses `SELECT ... FOR UPDATE SKIP LOCKED` for lock-free multi-node task claiming
    and Warm Pool atomic checkout, plus `pg_advisory_xact_lock` for strict per-provider
    concurrency quota enforcement across API & Worker replicas.
    """

    def __init__(self, dsn: str, conn: Optional[Any] = None) -> None:
        self.dsn = dsn
        if conn is not None:
            self._conn = conn
        else:
            try:
                psycopg = importlib.import_module("psycopg")
            except ImportError as exc:
                raise RuntimeError(
                    "PostgreSQL backend requires psycopg (`pip install 'boxrouter[postgres]'`)"
                ) from exc
            self._conn = psycopg.connect(dsn, autocommit=False)
        self.run_migrations()

    def run_migrations(self) -> List[int]:
        applied: List[int] = []
        with self._conn.cursor() as cur:
            cur.execute(
                "CREATE TABLE IF NOT EXISTS schema_migrations ("
                "version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW())"
            )
            cur.execute("SELECT version FROM schema_migrations")
            existing = {r[0] for r in cur.fetchall()}
            for ver, name, ddl in POSTGRES_MIGRATIONS:
                if ver not in existing:
                    cur.execute(ddl)
                    cur.execute("INSERT INTO schema_migrations (version, name) VALUES (%s, %s)", (ver, name))
                    applied.append(ver)
        self._conn.commit()
        return applied

    @staticmethod
    def _provider_lock_key(provider_id: str) -> int:
        return abs(hash(f"boxrouter_lease_{provider_id}")) % (2**31 - 1)

    def acquire_provider_lease(
        self,
        provider_id: str,
        owner_id: str,
        max_concurrent: int,
        estimated_cost_usd: float,
        use_free_tier: bool,
        free_credit_total_usd: float,
        max_free_concurrent: int,
        ttl_sec: int = 300,
    ) -> Optional[str]:
        now = datetime.now(timezone.utc)
        exp = now + timedelta(seconds=ttl_sec)
        lease_id = f"lease_{uuid.uuid4().hex[:12]}"
        with self._conn.cursor() as cur:
            cur.execute("SELECT pg_advisory_xact_lock(%s)", (self._provider_lock_key(provider_id),))
            cur.execute("DELETE FROM provider_leases WHERE provider_id = %s AND expires_at <= %s", (provider_id, now))
            cur.execute("SELECT COUNT(*) FROM provider_leases WHERE provider_id = %s", (provider_id,))
            active = int(cur.fetchone()[0])
            if active >= max_concurrent:
                self._conn.rollback()
                return None
            cur.execute(
                """
                INSERT INTO provider_leases (
                    lease_id, provider_id, owner_id, reserved_credit_usd, uses_free_tier, created_at, expires_at
                ) VALUES (%s, %s, %s, %s, %s, %s, %s)
                """,
                (lease_id, provider_id, owner_id, estimated_cost_usd if use_free_tier else 0.0, use_free_tier, now, exp),
            )
        self._conn.commit()
        return lease_id

    def release_provider_lease(
        self,
        lease_id: Optional[str] = None,
        sandbox_id: Optional[str] = None,
        provider_id: Optional[str] = None,
        actual_cost_usd: float = 0.0,
        used_free_tier: bool = False,
    ) -> None:
        with self._conn.cursor() as cur:
            if lease_id:
                cur.execute("DELETE FROM provider_leases WHERE lease_id = %s", (lease_id,))
            elif sandbox_id:
                cur.execute("DELETE FROM provider_leases WHERE sandbox_id = %s", (sandbox_id,))
        self._conn.commit()

    def count_active_leases(self, provider_id: str) -> int:
        with self._conn.cursor() as cur:
            cur.execute(
                "SELECT COUNT(*) FROM provider_leases WHERE provider_id = %s AND expires_at > %s",
                (provider_id, datetime.now(timezone.utc)),
            )
            return int(cur.fetchone()[0])

    def pool_atomic_checkout(
        self,
        pool_key: str,
        lease_owner: str,
        tenant_id: str = "default",
        workspace_id: str = "default",
        lease_ttl_sec: int = 120,
    ) -> Optional[Dict[str, Any]]:
        now = datetime.now(timezone.utc)
        lease_exp = now + timedelta(seconds=lease_ttl_sec)
        with self._conn.cursor() as cur:
            cur.execute(
                """
                SELECT sandbox_id, provider_id, provider_sandbox_id, owner_epoch, uses
                FROM pool_entries
                WHERE tenant_id = %s AND workspace_id = %s AND pool_key = %s
                  AND state = %s AND expires_at > %s AND uses < max_uses
                ORDER BY idle_since ASC
                FOR UPDATE SKIP LOCKED
                LIMIT 1
                """,
                (tenant_id, workspace_id, pool_key, PoolState.IDLE.value, now),
            )
            row = cur.fetchone()
            if not row:
                self._conn.rollback()
                return None
            sid, pid, psid, epoch, uses = row[0], row[1], row[2], int(row[3]), int(row[4])
            new_epoch = epoch + 1
            cur.execute(
                """
                UPDATE pool_entries
                SET state = %s, owner_worker_id = %s, owner_epoch = %s,
                    lease_owner = %s, lease_expires_at = %s, uses = uses + 1
                WHERE sandbox_id = %s
                """,
                (PoolState.LEASED.value, lease_owner, new_epoch, lease_owner, lease_exp, sid),
            )
        self._conn.commit()
        return {
            "sandbox_id": sid,
            "provider_id": pid,
            "provider_sandbox_id": psid,
            "owner_worker_id": lease_owner,
            "owner_epoch": new_epoch,
            "uses": uses + 1,
            "state": PoolState.LEASED.value,
        }

    def claim_next_task(
        self,
        worker_id: str,
        lease_ttl_sec: int = 120,
        job_id: Optional[str] = None,
        allowed_providers: Optional[List[str]] = None,
        fair_tenant: bool = True,
    ) -> Optional[TaskRecord]:
        now = datetime.now(timezone.utc)
        lease_exp = now + timedelta(seconds=lease_ttl_sec)
        with self._conn.cursor() as cur:
            cur.execute(
                """
                SELECT task_id, job_id, tenant_id, shard_id, provider_id, invocation_mode,
                       command, vcpu, ram_gb, gpu
                FROM tasks
                WHERE (status = 'queued' OR (status = 'retry_wait' AND (next_retry_at IS NULL OR next_retry_at <= %s)))
                ORDER BY created_at ASC
                FOR UPDATE SKIP LOCKED
                LIMIT 1
                """,
                (now,),
            )
            row = cur.fetchone()
            if not row:
                self._conn.rollback()
                return None
            tid = row[0]
            cur.execute(
                """
                UPDATE tasks
                SET status = %s, lease_owner = %s, lease_expires_at = %s,
                    attempt = attempt + 1, updated_at = %s
                WHERE task_id = %s
                """,
                (TaskStatus.CLAIMED.value, worker_id, lease_exp, now, tid),
            )
        self._conn.commit()
        return TaskRecord(
            task_id=row[0],
            job_id=row[1],
            tenant_id=row[2],
            shard_id=row[3],
            provider_id=row[4],
            invocation_mode=InvocationMode(row[5]),
            command=row[6],
            vcpu=int(row[7]),
            ram_gb=float(row[8]),
            gpu=row[9],
            status=TaskStatus.CLAIMED,
        )

    def upsert_worker_heartbeat(
        self,
        worker_id: str,
        active_tasks: int = 0,
        status: str = "running",
        provider_tags: Optional[List[str]] = None,
    ) -> None:
        with self._conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO worker_heartbeats (worker_id, role, status, active_tasks, provider_tags_json, last_heartbeat_at)
                VALUES (%s, 'worker', %s, %s, %s, %s)
                ON CONFLICT (worker_id) DO UPDATE
                SET status = EXCLUDED.status, active_tasks = EXCLUDED.active_tasks,
                    provider_tags_json = EXCLUDED.provider_tags_json, last_heartbeat_at = EXCLUDED.last_heartbeat_at
                """,
                (worker_id, status, active_tasks, json.dumps(provider_tags or []), datetime.now(timezone.utc)),
            )
        self._conn.commit()

    def readiness_snapshot(self, worker_max_age_sec: int = 30) -> Dict[str, Any]:
        cutoff = datetime.now(timezone.utc) - timedelta(seconds=worker_max_age_sec)
        with self._conn.cursor() as cur:
            cur.execute(
                "SELECT COUNT(*) FROM worker_heartbeats WHERE status = 'running' AND last_heartbeat_at >= %s",
                (cutoff,),
            )
            active_workers = int(cur.fetchone()[0])
            cur.execute("SELECT COUNT(*) FROM tasks WHERE status IN ('queued', 'retry_wait')")
            q_depth = int(cur.fetchone()[0])
        return {
            "ready": active_workers > 0,
            "backend": "postgresql",
            "db_ok": True,
            "active_workers": active_workers,
            "queue_depth": q_depth,
        }

    def close(self) -> None:
        self._conn.close()
