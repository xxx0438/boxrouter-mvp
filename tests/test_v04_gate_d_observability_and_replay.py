import unittest
from fastapi.testclient import TestClient

from boxrouter import (
    BatchRequest,
    BatchTaskGroup,
    BoxRouter,
    CostSource,
    TaskType,
)
from boxrouter.adapters.base import AdapterError, ProviderAdapter
from boxrouter.models import ExecResult
from boxrouter.server import create_app


class FlakyAdapter(ProviderAdapter):
    """Fails first N spawns, then succeeds — validates bounded retries & audit trail."""

    def __init__(self, spec, fail_first: int = 1):
        super().__init__(spec)
        self.fail_first = fail_first
        self.attempts = 0

    def spawn(self, request):
        self.attempts += 1
        if self.attempts <= self.fail_first:
            raise AdapterError("HTTP 503 provider outage")
        return f"flaky_ok_{self.attempts}"

    def exec(self, provider_sandbox_id, command, timeout_sec=120, env_vars=None):
        return ExecResult(exit_code=0, stdout=f"recovered:{command}", stderr="", duration_ms=3.0, command=command)

    def upload_file(self, provider_sandbox_id, remote_path, content):
        pass

    def download_file(self, provider_sandbox_id, remote_path):
        return b""

    def terminate(self, provider_sandbox_id):
        pass


class TestV04GateDObservabilityAndReplay(unittest.TestCase):
    def test_measured_vs_estimated_cost_ledger_and_metrics_endpoint(self) -> None:
        router = BoxRouter(allow_simulated_cloud=False, enable_ttl_reaper=False)
        router.registry.apply_overrides({"docker_local": {"enabled": False}})
        try:
            res = router.execute_batch(
                BatchRequest(
                    groups=[
                        BatchTaskGroup(
                            group_id="replay_grp",
                            task_type=TaskType.LIGHTWEIGHT_SCRIPT,
                            count=6,
                            avg_active_sec=2,
                            calls_per_reused_sandbox=3,
                            allow_providers=["local_process"],
                            commands=[f"echo replay_{i}" for i in range(6)],
                        )
                    ]
                ),
                tenant_id="tenant_obs",
            )
            self.assertEqual(res.succeeded_commands, 6)
            tasks = router.store.list_tasks(res.job_id)
            self.assertEqual(len(tasks), 6)
            for t in tasks:
                self.assertEqual(t.cost_source, CostSource.RUNTIME_MEASURED)
                self.assertIsNotNone(t.measured_cost_usd)
                self.assertIsNotNone(t.queue_wait_ms)
                self.assertIsNotNone(t.exec_latency_ms)

            # Verify /v1/metrics endpoint reports p50/p95 latencies, warm pool & cost stats
            client = TestClient(create_app(router=router, api_keys={"k_obs": "tenant_obs"}))
            m = client.get("/v1/metrics", headers={"X-API-Key": "k_obs"})
            self.assertEqual(m.status_code, 200)
            body = m.json()
            self.assertEqual(body["tasks_succeeded"], 6)
            self.assertEqual(body["success_rate"], 1.0)
            self.assertIn("queue_wait_ms_p50", body)
            self.assertIn("queue_wait_ms_p95", body)
            self.assertIn("measured_total_cost_usd", body)
            self.assertIn("cost_per_successful_task_usd", body)
            self.assertIn("warm_pool", body)
        finally:
            router.close()

    def test_failure_injection_retries_and_audit_trail(self) -> None:
        router = BoxRouter(allow_simulated_cloud=False, enable_ttl_reaper=False, num_workers=1)
        router.registry.apply_overrides({"docker_local": {"enabled": False}})
        try:
            flaky = FlakyAdapter(router.registry.get_spec("local_process"), fail_first=1)
            router.register_adapter("local_process", flaky)

            res = router.execute_batch(
                BatchRequest(
                    max_retries=2,
                    groups=[
                        BatchTaskGroup(
                            group_id="flaky_grp",
                            task_type=TaskType.LIGHTWEIGHT_SCRIPT,
                            count=1,
                            allow_sandbox_reuse=False,
                            allow_providers=["local_process"],
                            commands=["echo hello"],
                        )
                    ],
                )
            )
            self.assertEqual(res.succeeded_commands, 1)
            self.assertEqual(flaky.attempts, 2)
            # Active leases must be 0 after failure + recovery
            self.assertEqual(router.store.count_active_leases("local_process"), 0)

            events = router.list_audit_events(limit=20)
            actions = {e.action for e in events}
            self.assertIn("task_retry", actions)
            self.assertIn("spawn_failover", actions)
        finally:
            router.close()


if __name__ == "__main__":
    unittest.main()
