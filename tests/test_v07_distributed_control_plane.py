import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from boxrouter import (
    BatchRequest,
    BatchTaskGroup,
    BoxRouter,
    PoolState,
    SandboxRequest,
    TaskStatus,
    TaskType,
)
from boxrouter.adapters.base import AdapterError, ProviderAdapter
from boxrouter.errors import ErrorCategory, RetryAction, classify_error
from boxrouter.storage import (
    POSTGRES_MIGRATIONS,
    PostgresCoordinationStore,
    export_sqlite_snapshot,
    verify_migration_counts,
)


class AuthFailAdapter(ProviderAdapter):
    def __init__(self, spec):
        super().__init__(spec)
        self.attempts = 0

    def spawn(self, request):
        self.attempts += 1
        raise AdapterError("HTTP 401 Unauthorized: invalid API key")

    def exec(self, provider_sandbox_id, command, timeout_sec=120, env_vars=None):
        raise AdapterError("unreachable")

    def upload_file(self, provider_sandbox_id, remote_path, content):
        pass

    def download_file(self, provider_sandbox_id, remote_path):
        return b""

    def terminate(self, provider_sandbox_id):
        pass


class _FakePGCursor:
    def __init__(self, log):
        self.log = log
        self._next_rows = []

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass

    def execute(self, sql, params=None):
        self.log.append((sql.strip(), params))
        low = sql.lower()
        if "select version from schema_migrations" in low:
            self._next_rows = []
        elif "select count(*)" in low:
            self._next_rows = [(0,)]
        elif "from pool_entries" in low and "for update skip locked" in low:
            self._next_rows = [("sbx_pg_1", "local_process", "local_pg_1", 1, 0)]
        elif "from tasks" in low and "for update skip locked" in low:
            self._next_rows = [("tsk_pg_1", "job_1", "t1", "sh_1", "local_process", "ephemeral_per_call", "echo hi", 1, 1.0, None)]
        else:
            self._next_rows = []

    def fetchall(self):
        return list(self._next_rows)

    def fetchone(self):
        return self._next_rows[0] if self._next_rows else None


class _FakePGConn:
    def __init__(self):
        self.log = []
        self.commits = 0
        self.rollbacks = 0

    def cursor(self):
        return _FakePGCursor(self.log)

    def commit(self):
        self.commits += 1

    def rollback(self):
        self.rollbacks += 1

    def close(self):
        pass


class TestV07DistributedControlPlane(unittest.TestCase):
    # --- 4.1 PostgreSQL Repository Contract & SQLite->PG Migrator ---

    def test_postgres_repository_migrations_skip_locked_and_advisory_locks(self) -> None:
        conn = _FakePGConn()
        pg = PostgresCoordinationStore(dsn="postgresql://test/boxrouter", conn=conn)
        sql_blob = "\n".join(s.lower() for s, _ in conn.log)
        self.assertIn("schema_migrations", sql_blob)
        self.assertGreaterEqual(len(POSTGRES_MIGRATIONS), 1)

        # Advisory lock on provider lease
        lease_id = pg.acquire_provider_lease("e2b", "w1", 5, 0.01, False, 0.0, 0)
        self.assertIsNotNone(lease_id)
        self.assertTrue(any("pg_advisory_xact_lock" in s.lower() for s, _ in conn.log))

        # FOR UPDATE SKIP LOCKED on pool checkout & task claim
        checked = pg.pool_atomic_checkout("key1", "w2", tenant_id="t1")
        self.assertIsNotNone(checked)
        self.assertEqual(checked["owner_epoch"], 2)

        claimed = pg.claim_next_task("w2")
        self.assertIsNotNone(claimed)
        self.assertEqual(claimed.task_id, "tsk_pg_1")
        self.assertTrue(any("for update skip locked" in s.lower() for s, _ in conn.log))

    def test_sqlite_to_postgres_migration_export_and_parity(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = str(Path(tmpdir) / "src.db")
            export_path = str(Path(tmpdir) / "export.json")
            router = BoxRouter(db_path=db_path, allow_simulated_cloud=False, enable_ttl_reaper=False)
            router.registry.apply_overrides({"docker_local": {"enabled": False}})
            try:
                router.submit_job(
                    BatchRequest(
                        groups=[BatchTaskGroup(group_id="m", task_type=TaskType.LIGHTWEIGHT_SCRIPT, count=3, allow_providers=["local_process"])]
                    ),
                    tenant_id="t_mig",
                )
            finally:
                router.close()

            counts = export_sqlite_snapshot(db_path, export_path)
            self.assertEqual(counts["jobs"], 1)
            self.assertEqual(counts["tasks"], 3)
            self.assertEqual(verify_migration_counts(counts, dict(counts)), [])
            self.assertEqual(len(verify_migration_counts(counts, {**counts, "tasks": 2})), 1)

    # --- 4.3 Cross-Process Warm Pool Handle Reconstruction & Epoch Fencing ---

    def test_cross_node_warm_pool_reconnect_and_epoch_fencing(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = str(Path(tmpdir) / "shared_pool.db")
            router_a = BoxRouter(db_path=db_path, allow_simulated_cloud=False, enable_ttl_reaper=False, owner_id="worker_a")
            router_b = BoxRouter(db_path=db_path, allow_simulated_cloud=False, enable_ttl_reaper=False, owner_id="worker_b")
            for r in (router_a, router_b):
                r.registry.apply_overrides({"docker_local": {"enabled": False}})
            try:
                # Worker A prewarms a sandbox in shared DB
                req = SandboxRequest(vcpu=1, ram_gb=1.0, allow_providers=["local_process"])
                warmed_ids = router_a.warm_pool.prewarm(req, count=1, tenant_id="tenant_x")
                sid = warmed_ids[0]

                # Worker B has NO in-memory handle, yet acquires & reconnects cleanly!
                self.assertNotIn(sid, router_b.warm_pool._sessions)
                box_b = router_b.warm_pool.acquire(req, provider_id="local_process", lease_owner="worker_b", tenant_id="tenant_x")
                self.assertEqual(box_b.sandbox_id, sid)
                epoch_b = getattr(box_b, "_pool_epoch")
                self.assertEqual(epoch_b, 2)

                # Worker B actually executes a command inside Worker A's sandbox!
                out = box_b.exec("echo cross_node_ok")
                self.assertEqual(out.exit_code, 0)
                self.assertEqual(out.stdout.strip(), "cross_node_ok")

                # Fencing: stale Worker A (old epoch=1) CANNOT renew or transition Worker B's sandbox!
                self.assertFalse(router_a.store.pool_heartbeat(sid, "worker_a", expected_epoch=1))
                self.assertFalse(router_a.store.pool_transition_fenced(sid, PoolState.IDLE, expected_epoch=1, clear_lease=True))
                # Worker B with valid epoch=2 succeeds
                self.assertTrue(router_b.store.pool_heartbeat(sid, "worker_b", expected_epoch=2))

                router_b.warm_pool.release(box_b, healthy=True)
            finally:
                router_b.close()
                router_a.close()

    # --- 4.4 Shared Cross-Worker Circuit Breaker, Fair Tenant Scheduling & Error Classification ---

    def test_shared_circuit_breaker_across_workers(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = str(Path(tmpdir) / "shared_cb.db")
            router_a = BoxRouter(db_path=db_path, allow_simulated_cloud=False, enable_ttl_reaper=False, owner_id="w_a")
            router_b = BoxRouter(db_path=db_path, allow_simulated_cloud=False, enable_ttl_reaper=False, owner_id="w_b")
            try:
                self.assertTrue(router_b.registry.is_available("e2b"))
                # Worker A records 3 consecutive failures -> trips shared circuit breaker
                for i in range(3):
                    router_a.registry.record_failure("e2b", f"503 outage #{i}")
                # Worker B immediately observes e2b is unavailable via shared DB!
                self.assertFalse(router_b.registry.is_available("e2b"))
            finally:
                router_b.close()
                router_a.close()

    def test_fair_tenant_scheduling_and_worker_provider_tags(self) -> None:
        router = BoxRouter(allow_simulated_cloud=False, enable_ttl_reaper=False)
        router.registry.apply_overrides({"docker_local": {"enabled": False}})
        try:
            # Tenant A queues 5 tasks first
            router.submit_job(
                BatchRequest(groups=[BatchTaskGroup(group_id="a", task_type=TaskType.LIGHTWEIGHT_SCRIPT, count=5, allow_providers=["local_process"])]),
                tenant_id="tenant_a",
            )
            # Tenant B queues 1 task AFTER Tenant A
            router.submit_job(
                BatchRequest(groups=[BatchTaskGroup(group_id="b", task_type=TaskType.LIGHTWEIGHT_SCRIPT, count=1, allow_providers=["local_process"])]),
                tenant_id="tenant_b",
            )
            # First claim gets Tenant A (both have 0 active, A arrived first)
            t1 = router.store.claim_next_task("w1", fair_tenant=True)
            self.assertEqual(t1.tenant_id, "tenant_a")
            # Second claim MUST pick Tenant B (0 active < Tenant A's 1 active) — preventing starvation!
            t2 = router.store.claim_next_task("w2", fair_tenant=True)
            self.assertEqual(t2.tenant_id, "tenant_b")

            # Provider tag filter: worker restricted to ['daytona'] claims nothing when only local_process tasks exist
            self.assertIsNone(router.store.claim_next_task("w_cloud", allowed_providers=["daytona"]))
        finally:
            router.close()

    def test_structured_error_classification_no_retry_on_auth_error(self) -> None:
        self.assertEqual(classify_error("401 Unauthorized").category, ErrorCategory.AUTH_ERROR)
        self.assertEqual(classify_error("401 Unauthorized").action, RetryAction.NO_RETRY)
        self.assertEqual(classify_error("429 Too Many Requests").category, ErrorCategory.RATE_LIMITED)
        self.assertEqual(classify_error("402 Insufficient Credits").action, RetryAction.FAILOVER_PROVIDER)

        router = BoxRouter(allow_simulated_cloud=False, enable_ttl_reaper=False, num_workers=1)
        router.registry.apply_overrides({"docker_local": {"enabled": False}})
        try:
            spy = AuthFailAdapter(router.registry.get_spec("local_process"))
            router.register_adapter("local_process", spy)
            res = router.execute_batch(
                BatchRequest(
                    max_retries=3,
                    groups=[
                        BatchTaskGroup(
                            group_id="auth_fail",
                            task_type=TaskType.LIGHTWEIGHT_SCRIPT,
                            count=1,
                            allow_sandbox_reuse=False,
                            allow_providers=["local_process"],
                            commands=["echo hi"],
                        )
                    ],
                )
            )
            # Must fail fast after 1 attempt — NO blind retries on 401 auth errors!
            self.assertEqual(spy.attempts, 1)
            tasks = router.list_job_tasks(res.job_id)
            self.assertEqual(tasks[0].status, TaskStatus.FAILED)
            self.assertEqual(tasks[0].failure_category, ErrorCategory.AUTH_ERROR.value)
        finally:
            router.close()


if __name__ == "__main__":
    unittest.main()
