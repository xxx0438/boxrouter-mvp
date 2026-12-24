import json
import os
import unittest
from unittest.mock import patch
from fastapi.testclient import TestClient

from boxrouter import (
    BatchRequest,
    BatchTaskGroup,
    BoxRouter,
    InvocationMode,
    TaskType,
)
from boxrouter.mcp_server import BoxRouterMCPServer
from boxrouter.server import create_app


class TestBatchCostOptimizer(unittest.TestCase):
    def setUp(self) -> None:
        self.router = BoxRouter(allow_simulated_cloud=True, enable_ttl_reaper=False)
        self.router.registry.apply_overrides({"docker_local": {"enabled": False}})

    def tearDown(self) -> None:
        self.router.close()

    def test_warm_pool_reuse_beats_ephemeral_on_short_high_count_calls(self) -> None:
        e2b = self.router.registry.get_spec("e2b")
        eph_cost, eph_boxes = e2b.pricing.estimate_mode_cost_usd(
            vcpu=1, ram_gb=1.0, active_sec_per_call=3, call_count=50, mode=InvocationMode.EPHEMERAL_PER_CALL
        )
        warm_cost, warm_boxes = e2b.pricing.estimate_mode_cost_usd(
            vcpu=1, ram_gb=1.0, active_sec_per_call=3, call_count=50,
            mode=InvocationMode.WARM_POOL_REUSE, calls_per_reused_sandbox=10,
        )
        self.assertEqual(eph_boxes, 50)
        self.assertEqual(warm_boxes, 5)
        self.assertLess(warm_cost, eph_cost * 0.3)

    def test_pause_resume_beats_ephemeral_on_long_idle_agent_sessions(self) -> None:
        daytona = self.router.registry.get_spec("daytona")
        eph_cost, _ = daytona.pricing.estimate_mode_cost_usd(
            vcpu=2, ram_gb=4.0, active_sec_per_call=60, idle_sec_per_call=1200,
            call_count=10, mode=InvocationMode.EPHEMERAL_PER_CALL,
        )
        pr_cost, _ = daytona.pricing.estimate_mode_cost_usd(
            vcpu=2, ram_gb=4.0, active_sec_per_call=60, idle_sec_per_call=1200,
            call_count=10, mode=InvocationMode.PAUSE_RESUME_SESSION,
        )
        self.assertLess(pr_cost, eph_cost * 0.35)

    def test_large_batch_splits_across_multiple_providers_and_saves_cost(self) -> None:
        with patch.dict(os.environ, {"E2B_API_KEY": "k1", "DAYTONA_API_KEY": "k2"}):
            req = BatchRequest(
                groups=[
                    BatchTaskGroup(
                        group_id="untrusted_batch",
                        task_type=TaskType.UNTRUSTED_CODE_EVAL,
                        count=20,
                        avg_active_sec=30,
                    )
                ]
            )
            # Planner-only: tenant egress hard reject is covered elsewhere.
            plan = self.router.plan_batch(req, apply_tenant_policy=False)
            self.assertEqual(plan.total_calls, 20)
            self.assertEqual(plan.unallocated_calls, 0)
            # Updated 2026-12-24: Daytona's default sandbox class is a Linux container
            # (daytona.io/docs/en/sandboxes), so it no longer satisfies the microVM
            # floor of untrusted_code_eval and the batch stays on e2b.
            providers_used = {s.provider_id for s in plan.shards}
            self.assertIn("e2b", providers_used)
            self.assertNotIn("daytona", providers_used)
            self.assertNotIn("local_process", providers_used)
            # Savings vs the naive baseline: 50.0% once batch planning prices on the
            # scheduler's billing basis (was 42.97% with catalog prices).
            self.assertGreater(plan.estimated_savings_pct, 40.0)
            self.assertAlmostEqual(plan.estimated_savings_pct, 50.0, delta=0.1)

    def test_mixed_task_types_right_size_and_choose_optimal_modes(self) -> None:
        with patch.dict(os.environ, {"E2B_API_KEY": "k1", "DAYTONA_API_KEY": "k2", "MODAL_TOKEN_ID": "k3"}):
            req = BatchRequest(
                groups=[
                    BatchTaskGroup(group_id="scripts", task_type=TaskType.LIGHTWEIGHT_SCRIPT, count=80, avg_active_sec=4),
                    BatchTaskGroup(group_id="agents", task_type=TaskType.INTERACTIVE_AGENT, count=4, avg_active_sec=60, avg_idle_sec=600),
                    BatchTaskGroup(group_id="gpu", task_type=TaskType.HEAVY_GPU_INFERENCE, count=2, avg_active_sec=60),
                ]
            )
            plan = self.router.plan_batch(req)
            self.assertEqual(plan.unallocated_calls, 0)
            by_group = {}
            for s in plan.shards:
                by_group.setdefault(s.group_id, []).append(s)
            self.assertEqual(by_group["scripts"][0].assigned_vcpu, 1)
            self.assertEqual(by_group["scripts"][0].invocation_mode, InvocationMode.WARM_POOL_REUSE)
            # Updated 2026-12-24: E2B paused billing is unknown, so paused idle is priced
            # as running and pause/resume ties ephemeral; a tie no longer picks pause/resume.
            self.assertEqual(by_group["agents"][0].invocation_mode, InvocationMode.EPHEMERAL_PER_CALL)
            self.assertEqual(by_group["gpu"][0].provider_id, "modal")
            self.assertEqual(by_group["gpu"][0].assigned_gpu, "A100")

    def test_execute_batch_reuses_single_sandbox_in_warm_pool_mode(self) -> None:
        # Use 1 worker to deterministically assert single-sandbox warm reuse
        self.router.scheduler.num_workers = 1
        req = BatchRequest(
            groups=[
                BatchTaskGroup(
                    group_id="warm_test",
                    task_type=TaskType.LIGHTWEIGHT_SCRIPT,
                    count=5,
                    avg_active_sec=2,
                    calls_per_reused_sandbox=5,
                    commands=[f"echo task_{i}" for i in range(5)],
                    allow_providers=["local_process"],
                )
            ]
        )
        result = self.router.execute_batch(req)
        self.assertEqual(result.executed_commands, 5)
        self.assertEqual(result.succeeded_commands, 5)
        self.assertEqual(result.failed_commands, 0)
        shard_id = result.plan.shards[0].shard_id
        sandbox_ids = {item["sandbox_id"] for item in result.shard_outputs[shard_id]}
        self.assertEqual(len(sandbox_ids), 1)

    def test_rest_and_mcp_batch_endpoints(self) -> None:
        # Operator-configured unrestricted egress so trusted REST batch calls run.
        from boxrouter.policy import EgressMode, EgressPolicy, TenantPolicyRule

        self.router.policy.set_tenant_policy(
            "tenant_b", TenantPolicyRule(default_egress=EgressPolicy(mode=EgressMode.UNRESTRICTED))
        )
        client = TestClient(create_app(router=self.router, api_keys={"k_batch": "tenant_b"}))
        headers = {"X-API-Key": "k_batch"}
        payload = {
            "groups": [
                {"group_id": "g1", "task_type": "lightweight_script", "count": 6, "avg_active_sec": 2, "calls_per_reused_sandbox": 3}
            ]
        }
        r = client.post("/v1/batch/plan", headers=headers, json=payload)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["total_calls"], 6)

        r2 = client.post("/v1/batch/execute", headers=headers, json=payload)
        self.assertEqual(r2.status_code, 200)
        self.assertEqual(r2.json()["succeeded_commands"], 6)

        mcp = BoxRouterMCPServer(self.router)
        resp = mcp.handle_request({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {"name": "plan_batch_optimization", "arguments": {"count": 40, "task_type": "lightweight_script"}},
        })
        self.assertFalse(resp["result"]["isError"])
        data = json.loads(resp["result"]["content"][0]["text"])
        self.assertEqual(data["total_calls"], 40)


if __name__ == "__main__":
    unittest.main()
