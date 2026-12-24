from __future__ import annotations

import json
from boxrouter.storage.db import Database, PostgresDatabase, open_database, resolve_database_url
import threading
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from boxrouter.models import (
    AuditEvent,
    BatchPlan,
    CostSource,
    InvocationMode,
    JobRecord,
    JobStatus,
    PoolState,
    SandboxRecord,
    SandboxState,
    TaskRecord,
    TaskType,
    TaskStatus,
)
from boxrouter.security import redact_dict, redact_text


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _percentile(values: List[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round((pct / 100.0) * (len(ordered) - 1)))))
    return round(ordered[idx], 2)


class GovernanceStore:
    """
    Shared Transactional Coordination, Tenant-Scoped Pool, Job Queue & Audit Store (v0.5).

    v0.5 P0 upgrades:
    - `pool_entries` enforces `tenant_id`, `workspace_id`, and `template_version` at the SQL level.
    - `worker_heartbeats` table tracks live workers so `/ready` truthfully reflects queue consumption.
    - Every tenant-facing query filters by `tenant_id` inside SQL `WHERE` clauses.
    - Automatic secret redaction on audit logs, task stdout/stderr, and error records.
    """

    REQUIRED_AUDIT_TRIGGERS = (
        "trg_audit_events_no_update",
        "trg_audit_events_no_delete",
        "trg_audit_events_no_replace",
    )

    def __init__(self, db_path: str = ":memory:", database_url: Optional[str] = None) -> None:
        self._lock = threading.RLock()
        self._audit_triggers_missing_on_open: List[str] = []
        self.database_url: Optional[str] = resolve_database_url(database_url)
        self._conn: Database = open_database(db_path=db_path, database_url=self.database_url)
        self.backend: str = self._conn.dialect
        self.db_path: str = db_path if self.backend == "sqlite" else ""
        self._init_schema()

    @property
    def db(self) -> Database:
        return self._conn

    def _init_schema(self) -> None:
        with self._lock, self._conn.schema_guard():
            # The schema guard holds one session-level PostgreSQL advisory lock across
            # table creation, column migrations, indexes, triggers and the migration record,
            # so concurrent first startups on a fresh schema are serialized end to end.
            # If audit_events already exists, record whether any append-only
            # triggers were dropped offline before ensuring triggers exist.
            if self._conn.table_exists("audit_events"):
                existing_trigs = self._conn.list_audit_triggers("audit_events")
                self._audit_triggers_missing_on_open = [
                    t for t in self.REQUIRED_AUDIT_TRIGGERS if t not in existing_trigs
                ]
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS sandboxes (
                    sandbox_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL DEFAULT 'default',
                    workspace_id TEXT NOT NULL DEFAULT 'default',
                    provider_id TEXT NOT NULL,
                    provider_sandbox_id TEXT NOT NULL,
                    state TEXT NOT NULL,
                    workload TEXT NOT NULL,
                    vcpu INTEGER NOT NULL,
                    ram_gb REAL NOT NULL,
                    gpu TEXT,
                    image TEXT NOT NULL,
                    isolation TEXT NOT NULL,
                    privacy_zone TEXT NOT NULL,
                    timeout_sec INTEGER NOT NULL,
                    enforces_timeout INTEGER NOT NULL,
                    reserved_cost_usd REAL NOT NULL,
                    actual_cost_usd REAL NOT NULL,
                    cost_source TEXT NOT NULL DEFAULT 'estimated_only',
                    uses_free_tier INTEGER NOT NULL,
                    created_at TEXT NOT NULL,
                    expires_at TEXT,
                    terminated_at TEXT,
                    route_decision_json TEXT,
                    metadata_json TEXT
                );

                CREATE TABLE IF NOT EXISTS provider_leases (
                    lease_id TEXT PRIMARY KEY,
                    provider_id TEXT NOT NULL,
                    owner_id TEXT NOT NULL,
                    sandbox_id TEXT,
                    reserved_credit_usd REAL NOT NULL DEFAULT 0.0,
                    uses_free_tier INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_leases_provider ON provider_leases(provider_id, expires_at);

                CREATE TABLE IF NOT EXISTS provider_spend (
                    provider_id TEXT PRIMARY KEY,
                    spent_free_credit_usd REAL NOT NULL DEFAULT 0.0
                );

                CREATE TABLE IF NOT EXISTS pool_entries (
                    sandbox_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL DEFAULT '',
                    workspace_id TEXT NOT NULL DEFAULT 'default',
                    template_version TEXT NOT NULL DEFAULT 'v1',
                    provider_id TEXT NOT NULL,
                    provider_sandbox_id TEXT NOT NULL,
                    pool_key TEXT NOT NULL,
                    state TEXT NOT NULL,
                    lease_owner TEXT,
                    lease_expires_at TEXT,
                    uses INTEGER NOT NULL DEFAULT 0,
                    max_uses INTEGER NOT NULL DEFAULT 20,
                    created_at TEXT NOT NULL,
                    idle_since TEXT,
                    expires_at TEXT NOT NULL
                );


                CREATE TABLE IF NOT EXISTS worker_heartbeats (
                    worker_id TEXT PRIMARY KEY,
                    role TEXT NOT NULL DEFAULT 'worker',
                    status TEXT NOT NULL DEFAULT 'running',
                    active_tasks INTEGER NOT NULL DEFAULT 0,
                    last_heartbeat_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS jobs (
                    job_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    project_id TEXT NOT NULL DEFAULT 'default',
                    agent_id TEXT NOT NULL DEFAULT 'default',
                    trace_id TEXT NOT NULL,
                    idempotency_key TEXT,
                    status TEXT NOT NULL,
                    total_tasks INTEGER NOT NULL,
                    estimated_cost_usd REAL NOT NULL DEFAULT 0.0,
                    measured_cost_usd REAL NOT NULL DEFAULT 0.0,
                    created_at TEXT NOT NULL,
                    deadline_at TEXT,
                    completed_at TEXT,
                    plan_json TEXT
                );
                CREATE UNIQUE INDEX IF NOT EXISTS idx_jobs_idem
                    ON jobs(tenant_id, idempotency_key) WHERE idempotency_key IS NOT NULL;

                CREATE TABLE IF NOT EXISTS tasks (
                    task_id TEXT PRIMARY KEY,
                    job_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    project_id TEXT NOT NULL DEFAULT 'default',
                    agent_id TEXT NOT NULL DEFAULT 'default',
                    workspace_id TEXT NOT NULL DEFAULT 'default',
                    template_version TEXT NOT NULL DEFAULT 'v1',
                    network_policy_version TEXT NOT NULL DEFAULT 'default',
                    shard_id TEXT NOT NULL,
                    provider_id TEXT NOT NULL,
                    invocation_mode TEXT NOT NULL,
                    command TEXT NOT NULL,
                    vcpu INTEGER NOT NULL,
                    ram_gb REAL NOT NULL,
                    gpu TEXT,
                    image TEXT NOT NULL DEFAULT 'python:3.12-slim',
                    avg_idle_sec INTEGER NOT NULL DEFAULT 0,
                    status TEXT NOT NULL,
                    attempt INTEGER NOT NULL DEFAULT 0,
                    max_retries INTEGER NOT NULL DEFAULT 2,
                    next_retry_at TEXT,
                    lease_owner TEXT,
                    lease_expires_at TEXT,
                    sandbox_id TEXT,
                    estimated_cost_usd REAL NOT NULL DEFAULT 0.0,
                    measured_cost_usd REAL,
                    cost_source TEXT NOT NULL DEFAULT 'estimated_only',
                    exit_code INTEGER,
                    failure_category TEXT,
                    final_error TEXT,
                    stdout TEXT DEFAULT '',
                    stderr TEXT DEFAULT '',
                    queue_wait_ms REAL,
                    startup_latency_ms REAL,
                    exec_latency_ms REAL,
                    task_type TEXT,
                    untrusted_code INTEGER,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_tasks_claim ON tasks(status, next_retry_at, created_at);

                CREATE TABLE IF NOT EXISTS cost_ledger (
                    entry_id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    job_id TEXT,
                    task_id TEXT,
                    sandbox_id TEXT,
                    provider_id TEXT NOT NULL,
                    invocation_mode TEXT,
                    estimated_cost_usd REAL NOT NULL,
                    measured_cost_usd REAL NOT NULL,
                    cost_source TEXT NOT NULL,
                    cold_start_ms REAL DEFAULT 0.0,
                    runtime_sec REAL DEFAULT 0.0,
                    warm_idle_sec REAL DEFAULT 0.0
                );
                CREATE INDEX IF NOT EXISTS idx_cost_tenant ON cost_ledger(tenant_id, timestamp);

                CREATE TABLE IF NOT EXISTS audit_events (
                    event_id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    trace_id TEXT,
                    tenant_id TEXT,
                    sandbox_id TEXT,
                    job_id TEXT,
                    provider_id TEXT,
                    action TEXT NOT NULL,
                    status TEXT NOT NULL,
                    latency_ms REAL,
                    cost_usd REAL,
                    details_json TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_events(timestamp DESC);
                CREATE INDEX IF NOT EXISTS idx_audit_sbx ON audit_events(sandbox_id);



                CREATE TABLE IF NOT EXISTS tenant_policies (
                    tenant_id TEXT PRIMARY KEY,
                    policy_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_integrity_incidents (
                    incident_id TEXT PRIMARY KEY,
                    detected_at TEXT NOT NULL,
                    missing_triggers_json TEXT NOT NULL,
                    acknowledged INTEGER NOT NULL DEFAULT 0,
                    acknowledged_at TEXT,
                    acknowledged_by TEXT
                );
                """
            )
            if self._audit_triggers_missing_on_open:
                self._conn.execute(
                    """
                    INSERT INTO audit_integrity_incidents (
                        incident_id, detected_at, missing_triggers_json, acknowledged
                    ) VALUES (?, ?, ?, 0)
                    """,
                    (
                        f"ainc_{uuid.uuid4().hex[:12]}",
                        _utc_now().isoformat(),
                        json.dumps(list(self._audit_triggers_missing_on_open)),
                    ),
                )
            self._migrate_schema()

    def _migrate_schema(self) -> None:
        """Idempotent v0.4 -> v0.5 column migration for existing SQLite databases."""
        migrations = [
            ("sandboxes", "tenant_id", "TEXT NOT NULL DEFAULT 'default'"),
            ("sandboxes", "workspace_id", "TEXT NOT NULL DEFAULT 'default'"),
            ("sandboxes", "cost_source", "TEXT NOT NULL DEFAULT 'estimated_only'"),
            ("pool_entries", "tenant_id", "TEXT NOT NULL DEFAULT ''"),
            ("pool_entries", "workspace_id", "TEXT NOT NULL DEFAULT 'default'"),
            ("pool_entries", "template_version", "TEXT NOT NULL DEFAULT 'v1'"),
            ("tasks", "workspace_id", "TEXT NOT NULL DEFAULT 'default'"),
            ("tasks", "template_version", "TEXT NOT NULL DEFAULT 'v1'"),
            ("tasks", "network_policy_version", "TEXT NOT NULL DEFAULT 'default'"),
            ("tasks", "image", "TEXT NOT NULL DEFAULT 'python:3.12-slim'"),
            ("tasks", "failure_category", "TEXT"),
            ("tasks", "final_error", "TEXT"),
            ("audit_events", "trace_id", "TEXT"),
            ("audit_events", "tenant_id", "TEXT"),
            ("audit_events", "job_id", "TEXT"),
            ("pool_entries", "owner_worker_id", "TEXT"),
            ("pool_entries", "owner_epoch", "INTEGER NOT NULL DEFAULT 1"),
            ("worker_heartbeats", "provider_tags_json", "TEXT NOT NULL DEFAULT '[]'"),
            ("jobs", "project_id", "TEXT NOT NULL DEFAULT 'default'"),
            ("jobs", "agent_id", "TEXT NOT NULL DEFAULT 'default'"),
            ("tasks", "project_id", "TEXT NOT NULL DEFAULT 'default'"),
            ("tasks", "agent_id", "TEXT NOT NULL DEFAULT 'default'"),
            ("tasks", "task_type", "TEXT"),
            ("tasks", "untrusted_code", "INTEGER"),
        ]
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS provider_health (
                provider_id TEXT PRIMARY KEY,
                healthy INTEGER NOT NULL DEFAULT 1,
                consecutive_failures INTEGER NOT NULL DEFAULT 0,
                circuit_open_until TEXT,
                last_error TEXT,
                updated_at TEXT NOT NULL
            )
            """
        )
        self._conn.ensure_audit_append_only_triggers()
        if isinstance(self._conn, PostgresDatabase):
            self._conn.record_runtime_migration(100, "100_runtime_control_plane_v1")
        for table, col, ddl in migrations:
            cols = self._conn.columns(table)
            if col not in cols:
                self._conn.add_column_if_missing(table, col, ddl)
        # Route these through executescript: on an initialized PostgreSQL schema it
        # checks pg_indexes first and skips indexes that already exist, so a restart
        # does not run CREATE INDEX IF NOT EXISTS (which takes a ShareLock on the table).
        self._conn.executescript(
            """
            CREATE INDEX IF NOT EXISTS idx_pool_lookup
            ON pool_entries(tenant_id, workspace_id, pool_key, state, expires_at);
            CREATE INDEX IF NOT EXISTS idx_sandboxes_tenant ON sandboxes(tenant_id, state);
            CREATE INDEX IF NOT EXISTS idx_audit_tenant ON audit_events(tenant_id, timestamp DESC);
            CREATE INDEX IF NOT EXISTS idx_tasks_job ON tasks(job_id, tenant_id, status);
            """
        )
        # Which instance created each sandbox, and which instances are registered.
        # Used to clean up sandboxes left by a crashed process without touching
        # sandboxes that another live process still owns.
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS runtime_instances (
                owner_id TEXT PRIMARY KEY,
                process_identity TEXT NOT NULL,
                hostname TEXT NOT NULL,
                pid_ns TEXT NOT NULL,
                lock_held INTEGER NOT NULL DEFAULT 0,
                registered_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sandbox_owners (
                sandbox_id TEXT PRIMARY KEY,
                owner_id TEXT NOT NULL
            );
            """
        )
        # Heartbeat written by each live instance. Across hosts, a free advisory
        # lock alone does not prove the instance died (its lock connection may
        # have dropped while the process kept running), so the heartbeat decides.
        if "heartbeat_at" not in self._conn.columns("runtime_instances"):
            self._conn.add_column_if_missing("runtime_instances", "heartbeat_at", "DOUBLE PRECISION")

    def _begin_immediate(self, lock_key: str = "boxrouter:governance") -> None:
        self._conn.begin_write(lock_key)

    def _commit(self) -> None:
        self._conn.commit()

    def _rollback(self) -> None:
        self._conn.rollback()

    # --- Worker Heartbeats & Readiness ---

    def upsert_worker_heartbeat(
        self,
        worker_id: str,
        active_tasks: int = 0,
        status: str = "running",
        provider_tags: Optional[List[str]] = None,
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO worker_heartbeats (worker_id, role, status, active_tasks, provider_tags_json, last_heartbeat_at)
                VALUES (?, 'worker', ?, ?, ?, ?)
                ON CONFLICT(worker_id) DO UPDATE
                SET status = excluded.status,
                    active_tasks = excluded.active_tasks,
                    provider_tags_json = excluded.provider_tags_json,
                    last_heartbeat_at = excluded.last_heartbeat_at
                """,
                (worker_id, status, active_tasks, json.dumps(provider_tags or []), _utc_now().isoformat()),
            )

    # --- Shared Cross-Worker Circuit Breaker (provider_health) ---

    def get_provider_health(self, provider_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM provider_health WHERE provider_id = ?", (provider_id,)
            ).fetchone()
            return dict(row) if row else None

    def set_provider_health(
        self,
        provider_id: str,
        healthy: bool,
        consecutive_failures: int,
        circuit_open_until: Optional[datetime],
        last_error: Optional[str],
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO provider_health (
                    provider_id, healthy, consecutive_failures, circuit_open_until, last_error, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(provider_id) DO UPDATE
                SET healthy = excluded.healthy,
                    consecutive_failures = excluded.consecutive_failures,
                    circuit_open_until = excluded.circuit_open_until,
                    last_error = excluded.last_error,
                    updated_at = excluded.updated_at
                """,
                (
                    provider_id,
                    int(healthy),
                    consecutive_failures,
                    circuit_open_until.isoformat() if circuit_open_until else None,
                    redact_text(last_error, max_len=500) if last_error else None,
                    _utc_now().isoformat(),
                ),
            )

    def remove_worker_heartbeat(self, worker_id: str) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM worker_heartbeats WHERE worker_id = ?", (worker_id,))

    def count_active_workers(self, max_age_sec: int = 30) -> int:
        cutoff = (_utc_now() - timedelta(seconds=max_age_sec)).isoformat()
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) AS cnt FROM worker_heartbeats WHERE status = 'running' AND last_heartbeat_at >= ?",
                (cutoff,),
            ).fetchone()
            return int(row["cnt"]) if row else 0

    def readiness_snapshot(self, worker_max_age_sec: int = 30) -> Dict[str, Any]:
        now = _utc_now()
        with self._lock:
            db_ok = True
            try:
                self._conn.execute("SELECT 1").fetchone()
            except Exception:
                db_ok = False
            active_workers = self.count_active_workers(max_age_sec=worker_max_age_sec) if db_ok else 0
            q_row = self._conn.execute(
                "SELECT COUNT(*) AS depth, MIN(created_at) AS oldest FROM tasks WHERE status IN ('queued', 'retry_wait')"
            ).fetchone()
            queue_depth = int(q_row["depth"]) if q_row else 0
            oldest_age_sec = 0.0
            if q_row and q_row["oldest"]:
                oldest_age_sec = round(max(0.0, (now - datetime.fromisoformat(q_row["oldest"])).total_seconds()), 2)
            active_leases = int(
                self._conn.execute(
                    "SELECT COUNT(*) FROM provider_leases WHERE expires_at > ?", (now.isoformat(),)
                ).fetchone()[0]
            )
            return {
                "ready": bool(db_ok and active_workers > 0),
                "db_ok": db_ok,
                "active_workers": active_workers,
                "queue_depth": queue_depth,
                "oldest_queued_age_sec": oldest_age_sec,
                "active_leases": active_leases,
            }

    # --- Shared Cross-Process Provider Capacity Leases ---

    def count_active_leases(self, provider_id: str) -> int:
        now_iso = _utc_now().isoformat()
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) AS cnt FROM provider_leases WHERE provider_id = ? AND expires_at > ?",
                (provider_id, now_iso),
            ).fetchone()
            return int(row["cnt"]) if row else 0

    def get_reserved_and_spent_credit(self, provider_id: str) -> Tuple[float, float]:
        now_iso = _utc_now().isoformat()
        with self._lock:
            res_row = self._conn.execute(
                "SELECT COALESCE(SUM(reserved_credit_usd), 0.0) AS s FROM provider_leases "
                "WHERE provider_id = ? AND uses_free_tier = 1 AND expires_at > ?",
                (provider_id, now_iso),
            ).fetchone()
            sp_row = self._conn.execute(
                "SELECT COALESCE(spent_free_credit_usd, 0.0) AS s FROM provider_spend WHERE provider_id = ?",
                (provider_id,),
            ).fetchone()
            reserved = float(res_row["s"]) if res_row else 0.0
            spent = float(sp_row["s"]) if sp_row else 0.0
            return round(reserved, 6), round(spent, 6)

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
        now = _utc_now()
        now_iso = now.isoformat()
        exp_iso = (now + timedelta(seconds=ttl_sec)).isoformat()
        lease_id = f"lease_{uuid.uuid4().hex[:12]}"

        with self._lock:
            try:
                self._begin_immediate()
                self._conn.execute(
                    "DELETE FROM provider_leases WHERE provider_id = ? AND expires_at <= ?",
                    (provider_id, now_iso),
                )
                active_cnt = int(
                    self._conn.execute(
                        "SELECT COUNT(*) FROM provider_leases WHERE provider_id = ?", (provider_id,)
                    ).fetchone()[0]
                )
                if active_cnt >= max_concurrent:
                    self._rollback()
                    return None

                if use_free_tier and free_credit_total_usd < float("inf"):
                    free_cnt = int(
                        self._conn.execute(
                            "SELECT COUNT(*) FROM provider_leases WHERE provider_id = ? AND uses_free_tier = 1",
                            (provider_id,),
                        ).fetchone()[0]
                    )
                    if free_cnt >= max_free_concurrent:
                        self._rollback()
                        return None
                    reserved = float(
                        self._conn.execute(
                            "SELECT COALESCE(SUM(reserved_credit_usd), 0.0) FROM provider_leases "
                            "WHERE provider_id = ? AND uses_free_tier = 1",
                            (provider_id,),
                        ).fetchone()[0]
                    )
                    sp_row = self._conn.execute(
                        "SELECT COALESCE(spent_free_credit_usd, 0.0) FROM provider_spend WHERE provider_id = ?",
                        (provider_id,),
                    ).fetchone()
                    spent = float(sp_row[0]) if sp_row else 0.0
                    if (free_credit_total_usd - reserved - spent) < estimated_cost_usd:
                        self._rollback()
                        return None

                self._conn.execute(
                    """
                    INSERT INTO provider_leases (
                        lease_id, provider_id, owner_id, sandbox_id,
                        reserved_credit_usd, uses_free_tier, created_at, expires_at
                    ) VALUES (?, ?, ?, NULL, ?, ?, ?, ?)
                    """,
                    (
                        lease_id,
                        provider_id,
                        owner_id,
                        estimated_cost_usd if use_free_tier else 0.0,
                        int(use_free_tier),
                        now_iso,
                        exp_iso,
                    ),
                )
                self._commit()
                return lease_id
            except Exception:
                self._rollback()
                raise

    def bind_lease_sandbox(self, lease_id: str, sandbox_id: str) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE provider_leases SET sandbox_id = ? WHERE lease_id = ?",
                (sandbox_id, lease_id),
            )

    def release_provider_lease(
        self,
        lease_id: Optional[str] = None,
        sandbox_id: Optional[str] = None,
        provider_id: Optional[str] = None,
        actual_cost_usd: float = 0.0,
        used_free_tier: bool = False,
    ) -> None:
        with self._lock:
            try:
                self._begin_immediate()
                if lease_id:
                    row = self._conn.execute(
                        "SELECT provider_id, uses_free_tier FROM provider_leases WHERE lease_id = ?",
                        (lease_id,),
                    ).fetchone()
                    if row:
                        provider_id = row["provider_id"]
                        used_free_tier = bool(row["uses_free_tier"])
                        self._conn.execute("DELETE FROM provider_leases WHERE lease_id = ?", (lease_id,))
                elif sandbox_id:
                    row = self._conn.execute(
                        "SELECT lease_id, provider_id, uses_free_tier FROM provider_leases WHERE sandbox_id = ?",
                        (sandbox_id,),
                    ).fetchone()
                    if row:
                        provider_id = row["provider_id"]
                        used_free_tier = bool(row["uses_free_tier"])
                        self._conn.execute("DELETE FROM provider_leases WHERE lease_id = ?", (row["lease_id"],))

                if used_free_tier and provider_id and actual_cost_usd > 0:
                    self._conn.execute(
                        """
                        INSERT INTO provider_spend (provider_id, spent_free_credit_usd)
                        VALUES (?, ?)
                        ON CONFLICT(provider_id) DO UPDATE
                        SET spent_free_credit_usd = provider_spend.spent_free_credit_usd + excluded.spent_free_credit_usd
                        """,
                        (provider_id, actual_cost_usd),
                    )
                self._commit()
            except Exception:
                self._rollback()
                raise

    def cleanup_expired_leases(self) -> int:
        now_iso = _utc_now().isoformat()
        with self._lock:
            cur = self._conn.execute("DELETE FROM provider_leases WHERE expires_at <= ?", (now_iso,))
            return cur.rowcount

    # --- Tenant-Isolated Durable Warm Pool State Machine ---

    def pool_insert(
        self,
        sandbox_id: str,
        tenant_id: str,
        workspace_id: str,
        template_version: str,
        provider_id: str,
        provider_sandbox_id: str,
        pool_key: str,
        state: PoolState,
        max_uses: int,
        expires_at: datetime,
        lease_owner: Optional[str] = None,
        lease_expires_at: Optional[datetime] = None,
    ) -> None:
        now_iso = _utc_now().isoformat()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO pool_entries (
                    sandbox_id, tenant_id, workspace_id, template_version,
                    provider_id, provider_sandbox_id, pool_key, state,
                    lease_owner, lease_expires_at, uses, max_uses, created_at, idle_since, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?)
                ON CONFLICT(sandbox_id) DO UPDATE SET
                    tenant_id = excluded.tenant_id,
                    workspace_id = excluded.workspace_id,
                    template_version = excluded.template_version,
                    provider_id = excluded.provider_id,
                    provider_sandbox_id = excluded.provider_sandbox_id,
                    pool_key = excluded.pool_key,
                    state = excluded.state,
                    lease_owner = excluded.lease_owner,
                    lease_expires_at = excluded.lease_expires_at,
                    uses = excluded.uses,
                    max_uses = excluded.max_uses,
                    created_at = excluded.created_at,
                    idle_since = excluded.idle_since,
                    expires_at = excluded.expires_at
                """,
                (
                    sandbox_id,
                    tenant_id,
                    workspace_id,
                    template_version,
                    provider_id,
                    provider_sandbox_id,
                    pool_key,
                    state.value,
                    lease_owner,
                    lease_expires_at.isoformat() if lease_expires_at else None,
                    max_uses,
                    now_iso,
                    now_iso if state == PoolState.IDLE else None,
                    expires_at.isoformat(),
                ),
            )

    def pool_atomic_checkout(
        self,
        pool_key: str,
        lease_owner: str,
        tenant_id: str = "default",
        workspace_id: str = "default",
        lease_ttl_sec: int = 120,
    ) -> Optional[Dict[str, Any]]:
        """Atomically transition ONE non-expired IDLE sandbox belonging to (tenant_id, workspace_id, pool_key) to LEASED."""
        if not tenant_id:
            return None
        now = _utc_now()
        now_iso = now.isoformat()
        lease_exp = (now + timedelta(seconds=lease_ttl_sec)).isoformat()
        with self._lock:
            try:
                self._begin_immediate()
                self._conn.execute(
                    "UPDATE pool_entries SET state = ? WHERE state = ? AND expires_at <= ?",
                    (PoolState.EXPIRED.value, PoolState.IDLE.value, now_iso),
                )
                row = self._conn.execute(
                    """
                    SELECT * FROM pool_entries
                    WHERE tenant_id = ? AND workspace_id = ? AND pool_key = ?
                      AND state = ? AND expires_at > ? AND uses < max_uses
                    ORDER BY idle_since ASC
                    LIMIT 1
                    """,
                    (tenant_id, workspace_id, pool_key, PoolState.IDLE.value, now_iso),
                ).fetchone()
                if not row:
                    self._rollback()
                    return None
                new_epoch = int(row["owner_epoch"] or 0) + 1
                self._conn.execute(
                    """
                    UPDATE pool_entries
                    SET state = ?, owner_worker_id = ?, owner_epoch = ?,
                        lease_owner = ?, lease_expires_at = ?, uses = uses + 1
                    WHERE sandbox_id = ? AND tenant_id = ? AND state = ?
                    """,
                    (
                        PoolState.LEASED.value, lease_owner, new_epoch,
                        lease_owner, lease_exp, row["sandbox_id"], tenant_id, PoolState.IDLE.value,
                    ),
                )
                self._commit()
                result = dict(row)
                result["uses"] = int(row["uses"]) + 1
                result["owner_worker_id"] = lease_owner
                result["owner_epoch"] = new_epoch
                result["state"] = PoolState.LEASED.value
                return result
            except Exception:
                self._rollback()
                raise

    def pool_transition(
        self,
        sandbox_id: str,
        new_state: PoolState,
        clear_lease: bool = False,
    ) -> None:
        now_iso = _utc_now().isoformat()
        with self._lock:
            if clear_lease:
                self._conn.execute(
                    """
                    UPDATE pool_entries
                    SET state = ?, lease_owner = NULL, lease_expires_at = NULL,
                        idle_since = CASE WHEN ? = 'idle' THEN ? ELSE idle_since END
                    WHERE sandbox_id = ?
                    """,
                    (new_state.value, new_state.value, now_iso, sandbox_id),
                )
            else:
                self._conn.execute(
                    "UPDATE pool_entries SET state = ? WHERE sandbox_id = ?",
                    (new_state.value, sandbox_id),
                )

    def pool_heartbeat(
        self,
        sandbox_id: str,
        lease_owner: str,
        lease_ttl_sec: int = 120,
        expected_epoch: Optional[int] = None,
    ) -> bool:
        lease_exp = (_utc_now() + timedelta(seconds=lease_ttl_sec)).isoformat()
        with self._lock:
            if expected_epoch is not None:
                cur = self._conn.execute(
                    "UPDATE pool_entries SET lease_expires_at = ? "
                    "WHERE sandbox_id = ? AND lease_owner = ? AND owner_epoch = ? AND state = ?",
                    (lease_exp, sandbox_id, lease_owner, expected_epoch, PoolState.LEASED.value),
                )
            else:
                cur = self._conn.execute(
                    "UPDATE pool_entries SET lease_expires_at = ? WHERE sandbox_id = ? AND lease_owner = ? AND state = ?",
                    (lease_exp, sandbox_id, lease_owner, PoolState.LEASED.value),
                )
            return cur.rowcount > 0

    def pool_transition_fenced(
        self,
        sandbox_id: str,
        new_state: PoolState,
        expected_epoch: int,
        clear_lease: bool = False,
    ) -> bool:
        """Fenced state transition: fails (returns False) if another worker incremented owner_epoch."""
        now_iso = _utc_now().isoformat()
        with self._lock:
            if clear_lease:
                cur = self._conn.execute(
                    """
                    UPDATE pool_entries
                    SET state = ?, lease_owner = NULL, lease_expires_at = NULL,
                        idle_since = CASE WHEN ? = 'idle' THEN ? ELSE idle_since END
                    WHERE sandbox_id = ? AND owner_epoch = ?
                    """,
                    (new_state.value, new_state.value, now_iso, sandbox_id, expected_epoch),
                )
            else:
                cur = self._conn.execute(
                    "UPDATE pool_entries SET state = ? WHERE sandbox_id = ? AND owner_epoch = ?",
                    (new_state.value, sandbox_id, expected_epoch),
                )
            return cur.rowcount > 0

    def pool_list(
        self,
        states: Optional[List[PoolState]] = None,
        tenant_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        with self._lock:
            clauses: List[str] = []
            params: List[Any] = []
            if tenant_id is not None:
                clauses.append("tenant_id = ?")
                params.append(tenant_id)
            if states:
                placeholders = ",".join("?" for _ in states)
                clauses.append(f"state IN ({placeholders})")
                params.extend(s.value for s in states)
            where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
            rows = self._conn.execute(f"SELECT * FROM pool_entries{where}", params).fetchall()
            return [dict(r) for r in rows]

    def pool_find_legacy_unowned(self) -> List[Dict[str, Any]]:
        """Find legacy v0.4 pool entries lacking a valid tenant_id so they are terminated on upgrade."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM pool_entries WHERE (tenant_id IS NULL OR tenant_id = '') AND state != 'terminated'"
            ).fetchall()
            return [dict(r) for r in rows]

    def pool_find_stale_or_expired(self) -> List[Dict[str, Any]]:
        now_iso = _utc_now().isoformat()
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM pool_entries
                WHERE (state IN ('idle', 'leased', 'unhealthy') AND expires_at <= ?)
                   OR (state = 'leased' AND lease_expires_at IS NOT NULL AND lease_expires_at <= ?)
                   OR state IN ('expired', 'unhealthy')
                """,
                (now_iso, now_iso),
            ).fetchall()
            return [dict(r) for r in rows]

    # --- Durable Jobs & Tasks ---

    def find_job_by_idempotency(self, tenant_id: str, idempotency_key: str) -> Optional[JobRecord]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM jobs WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            ).fetchone()
            return self._row_to_job(row) if row else None

    def create_job_with_tasks(self, job: JobRecord, task_rows: List[Tuple[Any, ...]]) -> None:
        with self._lock:
            try:
                self._begin_immediate()
                self._conn.execute(
                    """
                    INSERT INTO jobs (
                        job_id, tenant_id, project_id, agent_id, trace_id, idempotency_key, status,
                        total_tasks, estimated_cost_usd, measured_cost_usd,
                        created_at, deadline_at, completed_at, plan_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        job.job_id,
                        job.tenant_id,
                        job.project_id,
                        job.agent_id,
                        job.trace_id,
                        job.idempotency_key,
                        job.status.value,
                        job.total_tasks,
                        job.estimated_cost_usd,
                        job.measured_cost_usd,
                        job.created_at.isoformat(),
                        job.deadline_at.isoformat() if job.deadline_at else None,
                        job.completed_at.isoformat() if job.completed_at else None,
                        job.plan.model_dump_json() if job.plan else None,
                    ),
                )
                self._conn.executemany(
                    """
                    INSERT INTO tasks (
                        task_id, job_id, tenant_id, project_id, agent_id, workspace_id, template_version,
                        network_policy_version, shard_id, provider_id, invocation_mode,
                        command, vcpu, ram_gb, gpu, image, avg_idle_sec,
                        status, attempt, max_retries, estimated_cost_usd,
                        cost_source, created_at, updated_at, task_type, untrusted_code
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, 'estimated_only', ?, ?, ?, ?)
                    """,
                    task_rows,
                )
                self._commit()
            except Exception:
                self._rollback()
                raise

    def get_job(self, job_id: str, tenant_id: Optional[str] = None) -> Optional[JobRecord]:
        with self._lock:
            if tenant_id is not None:
                row = self._conn.execute(
                    "SELECT * FROM jobs WHERE job_id = ? AND tenant_id = ?", (job_id, tenant_id)
                ).fetchone()
            else:
                row = self._conn.execute("SELECT * FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
            return self._row_to_job(row) if row else None

    def _row_to_job(self, row: Any) -> JobRecord:
        counts = self._conn.execute(
            """
            SELECT status, COUNT(*) AS cnt, COALESCE(SUM(measured_cost_usd), 0.0) AS mcost
            FROM tasks WHERE job_id = ? GROUP BY status
            """,
            (row["job_id"],),
        ).fetchall()
        cmap = {r["status"]: int(r["cnt"]) for r in counts}
        measured_total = round(sum(float(r["mcost"]) for r in counts), 6)

        queued = cmap.get(TaskStatus.QUEUED.value, 0) + cmap.get(TaskStatus.RETRY_WAIT.value, 0)
        running = cmap.get(TaskStatus.CLAIMED.value, 0) + cmap.get(TaskStatus.RUNNING.value, 0)
        succeeded = cmap.get(TaskStatus.SUCCEEDED.value, 0)
        failed = (
            cmap.get(TaskStatus.FAILED.value, 0)
            + cmap.get(TaskStatus.TIMED_OUT.value, 0)
            + cmap.get(TaskStatus.RETRY_EXHAUSTED.value, 0)
        )
        cancelled = cmap.get(TaskStatus.CANCELLED.value, 0)

        plan = BatchPlan.model_validate_json(row["plan_json"]) if row["plan_json"] else None
        unallocated = int(plan.unallocated_calls) if plan is not None else 0

        status = JobStatus(row["status"])
        if status != JobStatus.CANCELLED:
            if queued == 0 and running == 0 and (row["total_tasks"] > 0 or unallocated > 0):
                if failed == 0 and cancelled == 0 and unallocated == 0 and succeeded > 0:
                    status = JobStatus.SUCCEEDED
                elif succeeded == 0 and failed > 0 and unallocated == 0:
                    status = JobStatus.FAILED
                elif succeeded == 0 and failed == 0 and cancelled == 0 and unallocated > 0:
                    status = JobStatus.FAILED
                else:
                    # Mixed outcomes, or some calls left unallocated while others ran.
                    status = JobStatus.PARTIAL
            elif running > 0:
                status = JobStatus.RUNNING
        return JobRecord(
            job_id=row["job_id"],
            tenant_id=row["tenant_id"],
            project_id=row["project_id"] if "project_id" in row.keys() and row["project_id"] else "default",
            agent_id=row["agent_id"] if "agent_id" in row.keys() and row["agent_id"] else "default",
            trace_id=row["trace_id"],
            idempotency_key=row["idempotency_key"],
            status=status,
            total_tasks=int(row["total_tasks"]),
            queued_tasks=queued,
            running_tasks=running,
            succeeded_tasks=succeeded,
            failed_tasks=failed,
            cancelled_tasks=cancelled,
            estimated_cost_usd=float(row["estimated_cost_usd"]),
            measured_cost_usd=measured_total,
            created_at=datetime.fromisoformat(row["created_at"]),
            deadline_at=datetime.fromisoformat(row["deadline_at"]) if row["deadline_at"] else None,
            completed_at=datetime.fromisoformat(row["completed_at"]) if row["completed_at"] else None,
            plan=plan,
        )

    def cancel_job(self, job_id: str, tenant_id: Optional[str] = None) -> Optional[JobRecord]:
        now_iso = _utc_now().isoformat()
        with self._lock:
            try:
                self._begin_immediate()
                if tenant_id is not None:
                    row = self._conn.execute(
                        "SELECT job_id FROM jobs WHERE job_id = ? AND tenant_id = ?", (job_id, tenant_id)
                    ).fetchone()
                else:
                    row = self._conn.execute("SELECT job_id FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
                if not row:
                    self._rollback()
                    return None
                self._conn.execute(
                    "UPDATE jobs SET status = ?, completed_at = ? WHERE job_id = ?",
                    (JobStatus.CANCELLED.value, now_iso, job_id),
                )
                self._conn.execute(
                    """
                    UPDATE tasks SET status = ?, updated_at = ?
                    WHERE job_id = ? AND status IN ('queued', 'retry_wait', 'claimed')
                    """,
                    (TaskStatus.CANCELLED.value, now_iso, job_id),
                )
                self._commit()
            except Exception:
                self._rollback()
                raise
            return self.get_job(job_id, tenant_id=tenant_id)

    def claim_next_task(
        self,
        worker_id: str,
        lease_ttl_sec: int = 120,
        job_id: Optional[str] = None,
        allowed_providers: Optional[List[str]] = None,
        fair_tenant: bool = True,
    ) -> Optional[TaskRecord]:
        now = _utc_now()
        now_iso = now.isoformat()
        lease_exp = (now + timedelta(seconds=lease_ttl_sec)).isoformat()
        with self._lock:
            try:
                self._begin_immediate()
                self._conn.execute(
                    """
                    UPDATE tasks SET status = 'cancelled', updated_at = ?
                    WHERE status IN ('queued', 'retry_wait')
                      AND job_id IN (SELECT job_id FROM jobs WHERE deadline_at IS NOT NULL AND deadline_at <= ?)
                    """,
                    (now_iso, now_iso),
                )
                clauses = ["(t.status = 'queued' OR (t.status = 'retry_wait' AND (t.next_retry_at IS NULL OR t.next_retry_at <= ?)))"]
                params: List[Any] = [now_iso]
                if job_id:
                    clauses.append("t.job_id = ?")
                    params.append(job_id)
                if allowed_providers:
                    ph = ",".join("?" for _ in allowed_providers)
                    clauses.append(f"t.provider_id IN ({ph})")
                    params.extend(allowed_providers)

                where_sql = " AND ".join(clauses)
                if fair_tenant:
                    # Least-active-tenant-first fair scheduling prevents one noisy tenant starving others
                    sql = f"""
                        SELECT t.* FROM tasks t
                        LEFT JOIN (
                            SELECT tenant_id, COUNT(*) AS active_cnt
                            FROM tasks
                            WHERE status IN ('claimed', 'running')
                            GROUP BY tenant_id
                        ) act ON t.tenant_id = act.tenant_id
                        WHERE {where_sql}
                        ORDER BY COALESCE(act.active_cnt, 0) ASC, t.created_at ASC
                        LIMIT 1
                    """
                else:
                    sql = f"SELECT t.* FROM tasks t WHERE {where_sql} ORDER BY t.created_at ASC LIMIT 1"

                row = self._conn.execute(sql, params).fetchone()

                if not row:
                    self._rollback()
                    return None

                self._conn.execute(
                    """
                    UPDATE tasks
                    SET status = ?, lease_owner = ?, lease_expires_at = ?,
                        attempt = attempt + 1, updated_at = ?
                    WHERE task_id = ?
                    """,
                    (TaskStatus.CLAIMED.value, worker_id, lease_exp, now_iso, row["task_id"]),
                )
                self._conn.execute(
                    "UPDATE jobs SET status = ? WHERE job_id = ? AND status = ?",
                    (JobStatus.RUNNING.value, row["job_id"], JobStatus.QUEUED.value),
                )
                self._commit()
                updated = self._conn.execute("SELECT * FROM tasks WHERE task_id = ?", (row["task_id"],)).fetchone()
                return self._row_to_task(updated)
            except Exception:
                self._rollback()
                raise


    def claim_batch_shard_tasks(
        self,
        worker_id: str,
        max_batch_size: int = 16,
        lease_ttl_sec: int = 120,
        job_id: Optional[str] = None,
    ) -> List[TaskRecord]:
        """
        v0.6 True Batch Aggregation: atomically claim up to `max_batch_size` compatible
        BATCH_JOB tasks sharing the exact same (job_id, shard_id, tenant_id, workspace_id,
        provider_id, vcpu, ram_gb, gpu, image, network_policy_version).
        Never merges tasks across different tenants, workspaces, or network policies.
        """
        now = _utc_now()
        now_iso = now.isoformat()
        lease_exp = (now + timedelta(seconds=lease_ttl_sec)).isoformat()
        with self._lock:
            try:
                self._begin_immediate()
                if job_id:
                    seed = self._conn.execute(
                        """
                        SELECT * FROM tasks
                        WHERE job_id = ? AND invocation_mode = 'batch_job'
                          AND (status = 'queued' OR (status = 'retry_wait' AND (next_retry_at IS NULL OR next_retry_at <= ?)))
                        ORDER BY created_at ASC LIMIT 1
                        """,
                        (job_id, now_iso),
                    ).fetchone()
                else:
                    seed = self._conn.execute(
                        """
                        SELECT * FROM tasks
                        WHERE invocation_mode = 'batch_job'
                          AND (status = 'queued' OR (status = 'retry_wait' AND (next_retry_at IS NULL OR next_retry_at <= ?)))
                        ORDER BY created_at ASC LIMIT 1
                        """,
                        (now_iso,),
                    ).fetchone()
                if not seed:
                    self._rollback()
                    return []

                rows = self._conn.execute(
                    """
                    SELECT * FROM tasks
                    WHERE job_id = ? AND shard_id = ? AND tenant_id = ? AND workspace_id = ?
                      AND provider_id = ? AND invocation_mode = 'batch_job'
                      AND vcpu = ? AND ram_gb = ? AND COALESCE(gpu, '') = COALESCE(?, '')
                      AND image = ? AND network_policy_version = ?
                      AND (status = 'queued' OR (status = 'retry_wait' AND (next_retry_at IS NULL OR next_retry_at <= ?)))
                    ORDER BY created_at ASC LIMIT ?
                    """,
                    (
                        seed["job_id"], seed["shard_id"], seed["tenant_id"], seed["workspace_id"],
                        seed["provider_id"], seed["vcpu"], seed["ram_gb"], seed["gpu"],
                        seed["image"], seed["network_policy_version"], now_iso, max_batch_size,
                    ),
                ).fetchall()

                task_ids = [r["task_id"] for r in rows]
                for tid in task_ids:
                    self._conn.execute(
                        """
                        UPDATE tasks
                        SET status = ?, lease_owner = ?, lease_expires_at = ?,
                            attempt = attempt + 1, updated_at = ?
                        WHERE task_id = ?
                        """,
                        (TaskStatus.CLAIMED.value, worker_id, lease_exp, now_iso, tid),
                    )
                self._conn.execute(
                    "UPDATE jobs SET status = ? WHERE job_id = ? AND status = ?",
                    (JobStatus.RUNNING.value, seed["job_id"], JobStatus.QUEUED.value),
                )
                self._commit()
                placeholders = ",".join("?" for _ in task_ids)
                updated = self._conn.execute(
                    f"SELECT * FROM tasks WHERE task_id IN ({placeholders}) ORDER BY created_at ASC",
                    task_ids,
                ).fetchall()
                return [self._row_to_task(r) for r in updated]
            except Exception:
                self._rollback()
                raise

    def renew_task_lease(self, task_id: str, worker_id: str, lease_ttl_sec: int = 120) -> bool:
        lease_exp = (_utc_now() + timedelta(seconds=lease_ttl_sec)).isoformat()
        with self._lock:
            cur = self._conn.execute(
                "UPDATE tasks SET lease_expires_at = ?, updated_at = ? WHERE task_id = ? AND lease_owner = ?",
                (lease_exp, _utc_now().isoformat(), task_id, worker_id),
            )
            return cur.rowcount > 0

    def mark_task_running(self, task_id: str, sandbox_id: str, queue_wait_ms: float, startup_ms: float) -> None:
        now_iso = _utc_now().isoformat()
        with self._lock:
            self._conn.execute(
                """
                UPDATE tasks
                SET status = ?, sandbox_id = ?, queue_wait_ms = ?, startup_latency_ms = ?, updated_at = ?
                WHERE task_id = ?
                """,
                (TaskStatus.RUNNING.value, sandbox_id, queue_wait_ms, startup_ms, now_iso, task_id),
            )

    def complete_task(
        self,
        task_id: str,
        status: TaskStatus,
        exit_code: Optional[int],
        stdout: str,
        stderr: str,
        exec_latency_ms: float,
        measured_cost_usd: float,
        cost_source: CostSource,
        next_retry_at: Optional[datetime] = None,
        failure_category: Optional[str] = None,
        final_error: Optional[str] = None,
    ) -> None:
        now_iso = _utc_now().isoformat()
        clean_out = redact_text(stdout, max_len=8000)
        clean_err = redact_text(stderr, max_len=4000)
        clean_final = redact_text(final_error, max_len=1000) if final_error else None
        with self._lock:
            self._conn.execute(
                """
                UPDATE tasks
                SET status = ?, exit_code = ?, stdout = ?, stderr = ?,
                    exec_latency_ms = ?, measured_cost_usd = ?, cost_source = ?,
                    next_retry_at = ?, failure_category = ?, final_error = ?,
                    lease_owner = NULL, lease_expires_at = NULL, updated_at = ?
                WHERE task_id = ?
                """,
                (
                    status.value,
                    exit_code,
                    clean_out,
                    clean_err,
                    exec_latency_ms,
                    measured_cost_usd,
                    cost_source.value,
                    next_retry_at.isoformat() if next_retry_at else None,
                    failure_category,
                    clean_final,
                    now_iso,
                    task_id,
                ),
            )

    def list_tasks(
        self,
        job_id: str,
        tenant_id: Optional[str] = None,
        status: Optional[TaskStatus] = None,
        offset: int = 0,
        limit: int = 500,
    ) -> List[TaskRecord]:
        with self._lock:
            clauses = ["job_id = ?"]
            params: List[Any] = [job_id]
            if tenant_id is not None:
                clauses.append("tenant_id = ?")
                params.append(tenant_id)
            if status is not None:
                clauses.append("status = ?")
                params.append(status.value)
            params.extend([limit, offset])
            rows = self._conn.execute(
                f"SELECT * FROM tasks WHERE {' AND '.join(clauses)} ORDER BY created_at ASC LIMIT ? OFFSET ?",
                params,
            ).fetchall()
            return [self._row_to_task(r) for r in rows]

    def recover_stale_tasks(self) -> int:
        now_iso = _utc_now().isoformat()
        with self._lock:
            cur = self._conn.execute(
                """
                UPDATE tasks
                SET status = CASE WHEN attempt <= max_retries THEN 'queued' ELSE 'retry_exhausted' END,
                    lease_owner = NULL, lease_expires_at = NULL, updated_at = ?
                WHERE status IN ('claimed', 'running')
                  AND lease_expires_at IS NOT NULL AND lease_expires_at <= ?
                """,
                (now_iso, now_iso),
            )
            return cur.rowcount

    def _row_to_task(self, r: Any) -> TaskRecord:
        return TaskRecord(
            task_id=r["task_id"],
            job_id=r["job_id"],
            tenant_id=r["tenant_id"],
            project_id=r["project_id"] if "project_id" in r.keys() and r["project_id"] else "default",
            agent_id=r["agent_id"] if "agent_id" in r.keys() and r["agent_id"] else "default",
            workspace_id=r["workspace_id"],
            template_version=r["template_version"],
            network_policy_version=r["network_policy_version"],
            shard_id=r["shard_id"],
            provider_id=r["provider_id"],
            invocation_mode=InvocationMode(r["invocation_mode"]),
            command=r["command"],
            vcpu=int(r["vcpu"]),
            ram_gb=float(r["ram_gb"]),
            gpu=r["gpu"],
            image=r["image"],
            avg_idle_sec=int(r["avg_idle_sec"]),
            status=TaskStatus(r["status"]),
            attempt=int(r["attempt"]),
            max_retries=int(r["max_retries"]),
            next_retry_at=datetime.fromisoformat(r["next_retry_at"]) if r["next_retry_at"] else None,
            lease_owner=r["lease_owner"],
            lease_expires_at=datetime.fromisoformat(r["lease_expires_at"]) if r["lease_expires_at"] else None,
            sandbox_id=r["sandbox_id"],
            estimated_cost_usd=float(r["estimated_cost_usd"]),
            measured_cost_usd=float(r["measured_cost_usd"]) if r["measured_cost_usd"] is not None else None,
            cost_source=CostSource(r["cost_source"]),
            exit_code=r["exit_code"],
            failure_category=r["failure_category"],
            final_error=r["final_error"],
            stdout=r["stdout"] or "",
            stderr=r["stderr"] or "",
            queue_wait_ms=r["queue_wait_ms"],
            startup_latency_ms=r["startup_latency_ms"],
            exec_latency_ms=r["exec_latency_ms"],
            task_type=(
                TaskType(r["task_type"])
                if "task_type" in r.keys() and r["task_type"]
                else None
            ),
            untrusted_code=(
                bool(r["untrusted_code"])
                if "untrusted_code" in r.keys() and r["untrusted_code"] is not None
                else None
            ),
            created_at=datetime.fromisoformat(r["created_at"]),
            updated_at=datetime.fromisoformat(r["updated_at"]),
        )

    # --- Cost Ledger & Tenant-Scoped Metrics ---

    def record_cost_entry(
        self,
        tenant_id: str,
        provider_id: str,
        estimated_cost_usd: float,
        measured_cost_usd: float,
        cost_source: CostSource,
        job_id: Optional[str] = None,
        task_id: Optional[str] = None,
        sandbox_id: Optional[str] = None,
        invocation_mode: Optional[str] = None,
        cold_start_ms: float = 0.0,
        runtime_sec: float = 0.0,
        warm_idle_sec: float = 0.0,
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO cost_ledger (
                    entry_id, timestamp, tenant_id, job_id, task_id, sandbox_id,
                    provider_id, invocation_mode, estimated_cost_usd, measured_cost_usd,
                    cost_source, cold_start_ms, runtime_sec, warm_idle_sec
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    f"cost_{uuid.uuid4().hex[:12]}",
                    _utc_now().isoformat(),
                    tenant_id,
                    job_id,
                    task_id,
                    sandbox_id,
                    provider_id,
                    invocation_mode,
                    round(estimated_cost_usd, 6),
                    round(measured_cost_usd, 6),
                    cost_source.value,
                    round(cold_start_ms, 2),
                    round(runtime_sec, 4),
                    round(warm_idle_sec, 4),
                ),
            )

    def metrics_snapshot(self, tenant_id: Optional[str] = None) -> Dict[str, Any]:
        with self._lock:
            if tenant_id is not None:
                task_rows = self._conn.execute(
                    "SELECT status, queue_wait_ms, startup_latency_ms, exec_latency_ms, "
                    "measured_cost_usd, estimated_cost_usd, failure_category FROM tasks WHERE tenant_id = ?",
                    (tenant_id,),
                ).fetchall()
                failovers = int(
                    self._conn.execute(
                        "SELECT COUNT(*) FROM audit_events WHERE tenant_id = ? AND action IN ('spawn_failover', 'task_retry')",
                        (tenant_id,),
                    ).fetchone()[0]
                )
            else:
                task_rows = self._conn.execute(
                    "SELECT status, queue_wait_ms, startup_latency_ms, exec_latency_ms, "
                    "measured_cost_usd, estimated_cost_usd, failure_category FROM tasks"
                ).fetchall()
                failovers = int(
                    self._conn.execute(
                        "SELECT COUNT(*) FROM audit_events WHERE action IN ('spawn_failover', 'task_retry')"
                    ).fetchone()[0]
                )

            q_waits = [float(r["queue_wait_ms"]) for r in task_rows if r["queue_wait_ms"] is not None]
            startups = [float(r["startup_latency_ms"]) for r in task_rows if r["startup_latency_ms"] is not None]
            execs = [float(r["exec_latency_ms"]) for r in task_rows if r["exec_latency_ms"] is not None]
            succ = sum(1 for r in task_rows if r["status"] == TaskStatus.SUCCEEDED.value)
            queued = sum(1 for r in task_rows if r["status"] in (TaskStatus.QUEUED.value, TaskStatus.RETRY_WAIT.value))
            total_done = sum(
                1 for r in task_rows if r["status"] in ("succeeded", "failed", "cancelled", "timed_out", "retry_exhausted")
            )
            failure_reasons: Dict[str, int] = {}
            for r in task_rows:
                if r["failure_category"]:
                    failure_reasons[r["failure_category"]] = failure_reasons.get(r["failure_category"], 0) + 1

            measured_sum = round(sum(float(r["measured_cost_usd"] or 0.0) for r in task_rows), 6)
            estimated_sum = round(sum(float(r["estimated_cost_usd"] or 0.0) for r in task_rows), 6)

            result: Dict[str, Any] = {
                "scope": f"tenant:{tenant_id}" if tenant_id is not None else "global_admin",
                "tasks_total": len(task_rows),
                "tasks_queued": queued,
                "tasks_succeeded": succ,
                "success_rate": round(succ / total_done, 4) if total_done > 0 else 1.0,
                "queue_wait_ms_p50": _percentile(q_waits, 50),
                "queue_wait_ms_p95": _percentile(q_waits, 95),
                "startup_latency_ms_p50": _percentile(startups, 50),
                "startup_latency_ms_p95": _percentile(startups, 95),
                "exec_latency_ms_p50": _percentile(execs, 50),
                "exec_latency_ms_p95": _percentile(execs, 95),
                "estimated_total_cost_usd": estimated_sum,
                "measured_total_cost_usd": measured_sum,
                "cost_per_successful_task_usd": round(measured_sum / succ, 6) if succ > 0 else 0.0,
                "failover_and_retry_events": failovers,
                "failure_categories": failure_reasons,
            }
            if tenant_id is None:
                result["active_provider_leases"] = int(
                    self._conn.execute(
                        "SELECT COUNT(*) FROM provider_leases WHERE expires_at > ?", (_utc_now().isoformat(),)
                    ).fetchone()[0]
                )
                result["active_workers"] = self.count_active_workers()
            return result

    # --- Sandboxes & Audit Events (SQL-level Tenant Filtering) ---

    def save_sandbox(self, rec: SandboxRecord) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO sandboxes (
                    sandbox_id, tenant_id, workspace_id, provider_id, provider_sandbox_id, state, workload,
                    vcpu, ram_gb, gpu, image, isolation, privacy_zone, timeout_sec,
                    enforces_timeout, reserved_cost_usd, actual_cost_usd, cost_source,
                    uses_free_tier, created_at, expires_at, terminated_at,
                    route_decision_json, metadata_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(sandbox_id) DO UPDATE SET
                    tenant_id = excluded.tenant_id,
                    workspace_id = excluded.workspace_id,
                    provider_id = excluded.provider_id,
                    provider_sandbox_id = excluded.provider_sandbox_id,
                    state = excluded.state,
                    workload = excluded.workload,
                    vcpu = excluded.vcpu,
                    ram_gb = excluded.ram_gb,
                    gpu = excluded.gpu,
                    image = excluded.image,
                    isolation = excluded.isolation,
                    privacy_zone = excluded.privacy_zone,
                    timeout_sec = excluded.timeout_sec,
                    enforces_timeout = excluded.enforces_timeout,
                    reserved_cost_usd = excluded.reserved_cost_usd,
                    actual_cost_usd = excluded.actual_cost_usd,
                    cost_source = excluded.cost_source,
                    uses_free_tier = excluded.uses_free_tier,
                    created_at = excluded.created_at,
                    expires_at = excluded.expires_at,
                    terminated_at = excluded.terminated_at,
                    route_decision_json = excluded.route_decision_json,
                    metadata_json = excluded.metadata_json
                """,
                (
                    rec.sandbox_id,
                    rec.tenant_id,
                    rec.workspace_id,
                    rec.provider_id,
                    rec.provider_sandbox_id,
                    rec.state.value,
                    rec.workload.value,
                    rec.vcpu,
                    rec.ram_gb,
                    rec.gpu,
                    rec.image,
                    rec.isolation.value,
                    rec.privacy_zone.value,
                    rec.timeout_sec,
                    int(rec.enforces_timeout),
                    rec.reserved_cost_usd,
                    rec.actual_cost_usd,
                    rec.cost_source.value,
                    int(rec.uses_free_tier),
                    rec.created_at.isoformat(),
                    rec.expires_at.isoformat() if rec.expires_at else None,
                    rec.terminated_at.isoformat() if rec.terminated_at else None,
                    rec.route_decision.model_dump_json() if rec.route_decision else None,
                    json.dumps(redact_dict(rec.metadata)),
                ),
            )

    def get_sandbox(self, sandbox_id: str, tenant_id: Optional[str] = None) -> Optional[SandboxRecord]:
        with self._lock:
            if tenant_id is not None:
                row = self._conn.execute(
                    "SELECT * FROM sandboxes WHERE sandbox_id = ? AND tenant_id = ?", (sandbox_id, tenant_id)
                ).fetchone()
            else:
                row = self._conn.execute("SELECT * FROM sandboxes WHERE sandbox_id = ?", (sandbox_id,)).fetchone()
            return self._row_to_sandbox(row) if row else None

    def list_sandboxes(
        self,
        state: Optional[SandboxState] = None,
        tenant_id: Optional[str] = None,
        limit: int = 100,
    ) -> List[SandboxRecord]:
        with self._lock:
            clauses: List[str] = []
            params: List[Any] = []
            if tenant_id is not None:
                clauses.append("tenant_id = ?")
                params.append(tenant_id)
            if state is not None:
                clauses.append("state = ?")
                params.append(state.value)
            where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
            params.append(limit)
            rows = self._conn.execute(
                f"SELECT * FROM sandboxes{where} ORDER BY created_at DESC LIMIT ?", params
            ).fetchall()
            return [self._row_to_sandbox(r) for r in rows]

    def _row_to_sandbox(self, row: Any) -> SandboxRecord:
        from boxrouter.models import RouteDecision

        route_dec = (
            RouteDecision.model_validate_json(row["route_decision_json"])
            if row["route_decision_json"]
            else None
        )
        return SandboxRecord(
            sandbox_id=row["sandbox_id"],
            tenant_id=row["tenant_id"],
            workspace_id=row["workspace_id"],
            provider_id=row["provider_id"],
            provider_sandbox_id=row["provider_sandbox_id"],
            state=SandboxState(row["state"]),
            workload=row["workload"],
            vcpu=row["vcpu"],
            ram_gb=row["ram_gb"],
            gpu=row["gpu"],
            image=row["image"],
            isolation=row["isolation"],
            privacy_zone=row["privacy_zone"],
            timeout_sec=row["timeout_sec"],
            enforces_timeout=bool(row["enforces_timeout"]),
            reserved_cost_usd=row["reserved_cost_usd"],
            actual_cost_usd=row["actual_cost_usd"],
            cost_source=CostSource(row["cost_source"]),
            uses_free_tier=bool(row["uses_free_tier"]),
            created_at=datetime.fromisoformat(row["created_at"]),
            expires_at=datetime.fromisoformat(row["expires_at"]) if row["expires_at"] else None,
            terminated_at=datetime.fromisoformat(row["terminated_at"]) if row["terminated_at"] else None,
            route_decision=route_dec,
            metadata=json.loads(row["metadata_json"] or "{}"),
        )

    def save_tenant_policy(self, tenant_id: str, policy_json: str) -> None:
        now_iso = _utc_now().isoformat()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO tenant_policies (tenant_id, policy_json, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(tenant_id) DO UPDATE SET
                    policy_json = excluded.policy_json,
                    updated_at = excluded.updated_at
                """,
                (tenant_id, policy_json, now_iso),
            )

    def load_tenant_policy(self, tenant_id: str) -> Optional[str]:
        with self._lock:
            row = self._conn.execute(
                "SELECT policy_json FROM tenant_policies WHERE tenant_id = ?",
                (tenant_id,),
            ).fetchone()
            return str(row["policy_json"]) if row else None

    def log_event(
        self,
        action: str,
        sandbox_id: Optional[str] = None,
        provider_id: Optional[str] = None,
        status: str = "ok",
        latency_ms: Optional[float] = None,
        cost_usd: Optional[float] = None,
        details: Optional[Dict[str, Any]] = None,
        trace_id: Optional[str] = None,
        tenant_id: Optional[str] = None,
        job_id: Optional[str] = None,
        extra_secrets: Optional[Iterable[str]] = None,
    ) -> AuditEvent:
        sanitized = redact_dict(details or {}, extra_secrets=extra_secrets)
        evt = AuditEvent(
            event_id=f"evt_{uuid.uuid4().hex[:12]}",
            trace_id=trace_id,
            tenant_id=tenant_id,
            sandbox_id=sandbox_id,
            job_id=job_id,
            provider_id=provider_id,
            action=action,
            status=status,
            latency_ms=latency_ms,
            cost_usd=cost_usd,
            details=sanitized,
        )
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO audit_events (
                    event_id, timestamp, trace_id, tenant_id, sandbox_id, job_id,
                    provider_id, action, status, latency_ms, cost_usd, details_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    evt.event_id,
                    evt.timestamp.isoformat(),
                    evt.trace_id,
                    evt.tenant_id,
                    evt.sandbox_id,
                    evt.job_id,
                    evt.provider_id,
                    evt.action,
                    evt.status,
                    evt.latency_ms,
                    evt.cost_usd,
                    json.dumps(evt.details),
                ),
            )
        return evt

    def list_audit_events(
        self,
        sandbox_id: Optional[str] = None,
        tenant_id: Optional[str] = None,
        limit: int = 50,
    ) -> List[AuditEvent]:
        with self._lock:
            clauses: List[str] = []
            params: List[Any] = []
            if tenant_id is not None:
                clauses.append("tenant_id = ?")
                params.append(tenant_id)
            if sandbox_id is not None:
                clauses.append("sandbox_id = ?")
                params.append(sandbox_id)
            where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
            params.append(limit)
            rows = self._conn.execute(
                f"SELECT * FROM audit_events{where} ORDER BY timestamp DESC LIMIT ?", params
            ).fetchall()
            return [
                AuditEvent(
                    event_id=r["event_id"],
                    timestamp=datetime.fromisoformat(r["timestamp"]),
                    trace_id=r["trace_id"],
                    tenant_id=r["tenant_id"],
                    sandbox_id=r["sandbox_id"],
                    job_id=r["job_id"],
                    provider_id=r["provider_id"],
                    action=r["action"],
                    status=r["status"],
                    latency_ms=r["latency_ms"],
                    cost_usd=r["cost_usd"],
                    details=json.loads(r["details_json"] or "{}"),
                )
                for r in rows
            ]

    def cost_summary(self, tenant_id: Optional[str] = None) -> Dict[str, Any]:
        with self._lock:
            if tenant_id is not None:
                rows = self._conn.execute(
                    """
                    SELECT provider_id,
                           COUNT(*) as total_runs,
                           SUM(reserved_cost_usd) as estimated_cost_usd,
                           SUM(actual_cost_usd) as measured_cost_usd,
                           SUM(CASE WHEN uses_free_tier = 1 THEN 1 ELSE 0 END) as free_tier_runs
                    FROM sandboxes WHERE tenant_id = ?
                    GROUP BY provider_id
                    """,
                    (tenant_id,),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    """
                    SELECT provider_id,
                           COUNT(*) as total_runs,
                           SUM(reserved_cost_usd) as estimated_cost_usd,
                           SUM(actual_cost_usd) as measured_cost_usd,
                           SUM(CASE WHEN uses_free_tier = 1 THEN 1 ELSE 0 END) as free_tier_runs
                    FROM sandboxes
                    GROUP BY provider_id
                    """
                ).fetchall()
            by_provider = {
                r["provider_id"]: {
                    "total_runs": r["total_runs"],
                    "estimated_cost_usd": round(r["estimated_cost_usd"] or 0.0, 6),
                    "measured_cost_usd": round(r["measured_cost_usd"] or 0.0, 6),
                    "free_tier_runs": r["free_tier_runs"],
                }
                for r in rows
            }
            return {
                "scope": f"tenant:{tenant_id}" if tenant_id is not None else "global_admin",
                "total_sandboxes": sum(v["total_runs"] for v in by_provider.values()),
                "total_estimated_cost_usd": round(sum(v["estimated_cost_usd"] for v in by_provider.values()), 6),
                "total_cost_usd": round(sum(v["measured_cost_usd"] for v in by_provider.values()), 6),
                "by_provider": by_provider,
            }

    def check_audit_integrity(self) -> Dict[str, Any]:
        """Verify required append-only SQLite triggers on audit_events.

        Note: SQLite triggers are NOT tamper-proof against a local file owner who
        can drop triggers and rewrite the .db file offline; this check detects
        missing triggers both at runtime and when missing upon opening an existing DB.
        """
        with self._lock:
            valid_present = self._conn.list_audit_triggers("audit_events")
            inc_rows = self._conn.execute(
                """
                SELECT incident_id, detected_at, missing_triggers_json
                FROM audit_integrity_incidents
                WHERE acknowledged = 0
                ORDER BY detected_at ASC
                """
            ).fetchall()
        missing_now = [t for t in self.REQUIRED_AUDIT_TRIGGERS if t not in valid_present]
        persisted_incidents: List[Dict[str, Any]] = []
        combined_missing: List[str] = list(self._audit_triggers_missing_on_open)
        for inc in inc_rows:
            try:
                trigs = json.loads(inc["missing_triggers_json"])
            except Exception:
                trigs = []
            persisted_incidents.append({
                "incident_id": inc["incident_id"],
                "detected_at": inc["detected_at"],
                "missing_triggers": trigs,
            })
            for t in trigs:
                if t not in combined_missing:
                    combined_missing.append(t)
        return {
            "ok": len(missing_now) == 0 and len(combined_missing) == 0 and len(persisted_incidents) == 0,
            "required_triggers": list(self.REQUIRED_AUDIT_TRIGGERS),
            "present_triggers": sorted(valid_present),
            "missing_triggers": missing_now,
            "missing_on_open": combined_missing,
            "persisted_incidents": persisted_incidents,
            "tamper_proof": False,
            "limitation": (
                "SQLite triggers guard against in-DB UPDATE/DELETE/REPLACE while present, and offline "
                "trigger deletion is persisted in audit_integrity_incidents across restarts until explicitly "
                "acknowledged, but neither triggers nor incident rows are tamper-proof against a local "
                "file owner who edits the .db file directly offline."
            ),
        }

    def acknowledge_audit_integrity_incidents(self, acknowledged_by: str = "admin") -> int:
        now_iso = _utc_now().isoformat()
        with self._lock:
            cur = self._conn.execute(
                """
                UPDATE audit_integrity_incidents
                SET acknowledged = 1, acknowledged_at = ?, acknowledged_by = ?
                WHERE acknowledged = 0
                """,
                (now_iso, acknowledged_by),
            )
            self._audit_triggers_missing_on_open = []
            return int(cur.rowcount or 0)

    def close(self) -> None:
        with self._lock:
            self._conn.close()


class TTLReaper:
    """Deterministic TTL Enforcer wired to sandboxes, Warm Pool entries, leases & stale tasks."""

    def __init__(
        self,
        store: GovernanceStore,
        terminate_fn: Callable[[str, str], None],
        interval_sec: float = 5.0,
    ) -> None:
        self.store = store
        self.terminate_fn = terminate_fn
        self.interval_sec = interval_sec
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="boxrouter-ttl-reaper", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=2.0)

    def reap_once(self) -> List[str]:
        now = _utc_now()
        reaped: List[str] = []

        for entry in self.store.pool_find_stale_or_expired():
            sid = entry["sandbox_id"]
            self.store.pool_transition(sid, PoolState.TERMINATING, clear_lease=True)
            try:
                self.terminate_fn(sid, "pool_ttl_expired")
                reaped.append(sid)
            except Exception:
                pass
            finally:
                self.store.pool_transition(sid, PoolState.TERMINATED, clear_lease=True)

        active = self.store.list_sandboxes(state=SandboxState.RUNNING) + self.store.list_sandboxes(
            state=SandboxState.PAUSED
        )
        for rec in active:
            if rec.expires_at and now >= rec.expires_at:
                try:
                    self.terminate_fn(rec.sandbox_id, "ttl_expired")
                    self.store.pool_transition(rec.sandbox_id, PoolState.TERMINATED, clear_lease=True)
                    reaped.append(rec.sandbox_id)
                except Exception:
                    pass

        self.store.cleanup_expired_leases()
        self.store.recover_stale_tasks()
        return reaped

    def _run(self) -> None:
        while not self._stop.is_set():
            self.reap_once()
            self._stop.wait(self.interval_sec)
