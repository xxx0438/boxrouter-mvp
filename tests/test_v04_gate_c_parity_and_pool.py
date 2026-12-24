import os
import threading
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from boxrouter import (
    BatchRequest,
    BatchTaskGroup,
    BoxRouter,
    InvocationMode,
    PoolState,
    SandboxRequest,
    TaskType,
)
from boxrouter.adapters.base import ProviderAdapter
from boxrouter.models import ExecResult


class TrackingBatchAndPauseAdapter(ProviderAdapter):
    """Spy adapter proving planner/executor parity for submit_batch and pause/resume."""

    def __init__(self, spec):
        super().__init__(spec)
        self.batch_calls = 0
        self.pause_calls = 0
        self.resume_calls = 0

    def spawn(self, request):
        return f"spy_{self.spec.id}_1"

    def exec(self, provider_sandbox_id, command, timeout_sec=120, env_vars=None):
        return ExecResult(exit_code=0, stdout=f"ok:{command}", stderr="", duration_ms=5.0, command=command)

    def upload_file(self, provider_sandbox_id, remote_path, content):
        pass

    def download_file(self, provider_sandbox_id, remote_path):
        return b""

    def pause(self, provider_sandbox_id):
        self.pause_calls += 1

    def resume(self, provider_sandbox_id):
        self.resume_calls += 1

    def submit_batch(self, request, commands):
        self.batch_calls += 1
        return [
            ExecResult(exit_code=0, stdout=f"batch_ok:{c}", stderr="", duration_ms=4.0, command=c)
            for c in commands
        ]

    def terminate(self, provider_sandbox_id):
        pass


class TestV04GateCParityAndPool(unittest.TestCase):
    def test_100_concurrent_pool_acquires_never_double_lease_same_sandbox(self) -> None:
        router = BoxRouter(allow_simulated_cloud=False, enable_ttl_reaper=False)
        router.registry.apply_overrides({
            "docker_local": {"enabled": False},
            "local_process": {"limits": {"max_concurrent": 10}},
        })
        try:
            # Prewarm 3 sandboxes in durable pool
            warmed = router.warm_pool.prewarm(
                SandboxRequest(vcpu=1, ram_gb=1.0, allow_providers=["local_process"]),
                count=3,
            )
            key = router.warm_pool.make_key("local_process", 1, 1.0, None)

            results = []
            lock = threading.Lock()
            barrier = threading.Barrier(100)

            def _attempt(i: int) -> None:
                barrier.wait()
                row = router.store.pool_atomic_checkout(pool_key=key, lease_owner=f"w_{i}", lease_ttl_sec=60)
                if row is not None:
                    with lock:
                        results.append(row["sandbox_id"])

            threads = [threading.Thread(target=_attempt, args=(i,)) for i in range(100)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()

            # Exactly 3 winners out of 100 concurrent callers, all distinct sandbox IDs!
            self.assertEqual(len(results), 3)
            self.assertEqual(len(set(results)), 3)
            self.assertEqual(set(results), set(warmed))
        finally:
            router.close()

    def test_expired_pool_sandbox_never_returned_and_reaped(self) -> None:
        router = BoxRouter(allow_simulated_cloud=False, enable_ttl_reaper=False)
        router.registry.apply_overrides({"docker_local": {"enabled": False}})
        try:
            warmed = router.warm_pool.prewarm(
                SandboxRequest(vcpu=1, ram_gb=1.0, allow_providers=["local_process"]),
                count=1,
            )
            sid = warmed[0]
            # Expire the pool entry in DB
            past = (datetime.now(timezone.utc) - timedelta(seconds=5)).isoformat()
            router.store._conn.execute("UPDATE pool_entries SET expires_at = ? WHERE sandbox_id = ?", (past, sid))

            key = router.warm_pool.make_key("local_process", 1, 1.0, None)
            # Atomic checkout must NEVER return the expired sandbox
            self.assertIsNone(router.store.pool_atomic_checkout(key, "worker_x"))

            # TTL reaper must terminate it and transition pool state to TERMINATED
            reaped = router.reaper.reap_once()
            self.assertIn(sid, reaped)
            rows = router.store.pool_list()
            entry = next(r for r in rows if r["sandbox_id"] == sid)
            self.assertEqual(entry["state"], PoolState.TERMINATED.value)
        finally:
            router.close()

    def test_plan_execute_parity_truthful_modes(self) -> None:
        with patch.dict(os.environ, {"E2B_API_KEY": "k1", "DAYTONA_API_KEY": "k2", "MODAL_TOKEN_ID": "k3"}):
            router = BoxRouter(allow_simulated_cloud=False, enable_ttl_reaper=False)
            router.registry.apply_overrides({"docker_local": {"enabled": False}})
            try:
                # 1. E2B has supports_batch_jobs=False -> planner must NEVER select BATCH_JOB for E2B
                plan_e2b = router.plan_batch(
                    BatchRequest(
                        groups=[
                            BatchTaskGroup(
                                group_id="e2b_only",
                                task_type=TaskType.UNTRUSTED_CODE_EVAL,
                                count=3,
                                allow_providers=["e2b"],
                            )
                        ]
                    )
                )
                for s in plan_e2b.shards:
                    self.assertNotEqual(s.invocation_mode, InvocationMode.BATCH_JOB)

                # 2. Modal has supports_pause_resume=False -> planner must NEVER select PAUSE_RESUME_SESSION for Modal
                plan_modal = router.plan_batch(
                    BatchRequest(
                        groups=[
                            BatchTaskGroup(
                                group_id="modal_only",
                                task_type=TaskType.INTERACTIVE_AGENT,
                                count=2,
                                avg_active_sec=30,
                                avg_idle_sec=300,
                                allow_providers=["modal"],
                            )
                        ]
                    )
                )
                for s in plan_modal.shards:
                    self.assertNotEqual(s.invocation_mode, InvocationMode.PAUSE_RESUME_SESSION)

                # 3. Daytona supports BOTH submit_batch and pause/resume -> verify executor invokes REAL methods!
                spy = TrackingBatchAndPauseAdapter(router.registry.get_spec("daytona"))
                router.register_adapter("daytona", spy)

                # UNTRUSTED_CODE_EVAL requires microVM; Daytona default class is container,
                # so use CI_BUILD_TEST to exercise Daytona's real submit_batch path.
                res_batch = router.execute_batch(
                    BatchRequest(
                        groups=[
                            BatchTaskGroup(
                                group_id="daytona_batch",
                                task_type=TaskType.CI_BUILD_TEST,
                                count=2,
                                allow_sandbox_reuse=False,
                                allow_providers=["daytona"],
                                commands=["echo b1", "echo b2"],
                            )
                        ]
                    )
                )
                self.assertEqual(res_batch.succeeded_commands, 2)
                self.assertEqual(spy.batch_calls, 1)

                res_pause = router.execute_batch(
                    BatchRequest(
                        groups=[
                            BatchTaskGroup(
                                group_id="daytona_pause",
                                task_type=TaskType.INTERACTIVE_AGENT,
                                count=1,
                                avg_active_sec=30,
                                avg_idle_sec=600,
                                allow_providers=["daytona"],
                                commands=["echo p1"],
                            )
                        ]
                    )
                )
                self.assertEqual(res_pause.succeeded_commands, 1)
                # Updated 2026-12-24: the Daytona adapter's pause calls stop, which
                # clears memory and processes, so pause/resume session mode is not
                # planned for Daytona and the adapter pause is not invoked.
                self.assertEqual(spy.pause_calls, 0)
                self.assertEqual(spy.resume_calls, 0)
            finally:
                router.close()


if __name__ == "__main__":
    unittest.main()
