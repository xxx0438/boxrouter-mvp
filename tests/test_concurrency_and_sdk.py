import os
import sys
import time
import types
import unittest
from unittest.mock import patch
from fastapi.testclient import TestClient

from boxrouter import (
    BatchRequest,
    BatchTaskGroup,
    BoxRouter,
    IsolationLevel,
    SandboxRequest,
    TaskType,
)
from boxrouter.server import create_app


class TestHighConcurrencyAndRealSDK(unittest.TestCase):
    def setUp(self) -> None:
        self.router = BoxRouter(allow_simulated_cloud=True, enable_ttl_reaper=False, num_workers=8)
        self.router.registry.apply_overrides({"docker_local": {"enabled": False}})

    def tearDown(self) -> None:
        self.router.close()

    def test_true_parallel_multibox_fanout_speedup(self) -> None:
        # 10 tasks each sleeping 0.2s -> 2.0s if serial; bounded 8 workers finish in < 1.2s!
        req = BatchRequest(
            groups=[
                BatchTaskGroup(
                    group_id="parallel_eval",
                    task_type=TaskType.LIGHTWEIGHT_SCRIPT,
                    min_isolation=IsolationLevel.PROCESS,
                    allow_sandbox_reuse=False,
                    count=10,
                    avg_active_sec=5,
                    commands=[f"sleep 0.2 && echo ok_{i}" for i in range(10)],
                )
            ]
        )
        t0 = time.perf_counter()
        res = self.router.execute_batch(req)
        elapsed = time.perf_counter() - t0

        self.assertEqual(res.succeeded_commands, 10)
        self.assertEqual(res.failed_commands, 0)
        self.assertLess(elapsed, 1.5, f"Expected parallel speedup (<1.5s), got {elapsed:.2f}s")
        providers = {item["provider_id"] for outs in res.shard_outputs.values() for item in outs}
        # Updated 2026-12-24: unverified cloud credits no longer pull overflow
        # onto cloud providers at $0, so the batch stays on self-hosted capacity.
        self.assertGreaterEqual(len(providers), 1)
        self.assertEqual(providers, {"local_process"})

    def test_persistent_warm_pool_prewarm_and_hits(self) -> None:
        warmed = self.router.warm_pool.prewarm(
            SandboxRequest(vcpu=1, ram_gb=1.0, allow_providers=["local_process"]),
            count=2,
        )
        self.assertEqual(len(warmed), 2)

        req = BatchRequest(
            groups=[
                BatchTaskGroup(
                    group_id="warm_jobs",
                    task_type=TaskType.LIGHTWEIGHT_SCRIPT,
                    count=6,
                    avg_active_sec=2,
                    calls_per_reused_sandbox=3,
                    commands=[f"echo job_{i}" for i in range(6)],
                    allow_providers=["local_process"],
                )
            ]
        )
        res = self.router.execute_batch(req, use_warm_pool=True)
        self.assertEqual(res.succeeded_commands, 6)
        stats = self.router.warm_pool.stats()
        self.assertGreaterEqual(stats["hits"], 2)
        self.assertEqual(stats["in_use"], 0)
        self.assertGreaterEqual(stats["idle_total"], 2)

    def test_real_e2b_sdk_dispatch_contract(self) -> None:
        fake_e2b = types.ModuleType("e2b")
        calls = []

        class FakeCommands:
            def run(self, cmd, timeout=120, envs=None):
                calls.append(("exec", cmd))
                return types.SimpleNamespace(exit_code=0, stdout=f"e2b_sdk:{cmd}\n", stderr="")

        class FakeFiles:
            def __init__(self):
                self.store = {}

            def write(self, path, content):
                calls.append(("write", path))
                self.store[path] = content

            def read(self, path):
                calls.append(("read", path))
                return self.store[path]

        class FakeSandbox:
            def __init__(self, template="base", timeout=600, envs=None, api_key=None):
                calls.append(("spawn", template, api_key))
                self.sandbox_id = "e2b_live_123"
                self.commands = FakeCommands()
                self.files = FakeFiles()

            def kill(self):
                calls.append(("kill", self.sandbox_id))

        fake_e2b.Sandbox = FakeSandbox

        with patch.dict(sys.modules, {"e2b": fake_e2b}), patch.dict(os.environ, {"E2B_API_KEY": "test_e2b_key"}):
            with self.router.spawn(SandboxRequest(allow_providers=["e2b"])) as box:
                self.assertEqual(box.record.provider_sandbox_id, "e2b_live_123")
                box.upload_file("/hello.txt", "world")
                self.assertEqual(box.download_file("/hello.txt"), b"world")
                out = box.exec("uname -a")
                self.assertEqual(out.stdout.strip(), "e2b_sdk:uname -a")

        self.assertIn(("spawn", "base", "test_e2b_key"), calls)
        self.assertIn(("exec", "uname -a"), calls)
        self.assertIn(("kill", "e2b_live_123"), calls)

    def test_pool_rest_endpoints(self) -> None:
        # Operator-configured unrestricted egress so trusted pool prewarm runs.
        from boxrouter.policy import EgressMode, EgressPolicy, TenantPolicyRule

        self.router.policy.set_tenant_policy(
            "tenant_p", TenantPolicyRule(default_egress=EgressPolicy(mode=EgressMode.UNRESTRICTED))
        )
        client = TestClient(create_app(router=self.router, api_keys={"k_pool": "tenant_p"}))
        headers = {"Authorization": "Bearer k_pool"}
        r = client.post(
            "/v1/pool/prewarm",
            headers=headers,
            json={"request": {"vcpu": 1, "ram_gb": 1.0, "allow_providers": ["local_process"]}, "count": 2},
        )
        self.assertEqual(r.status_code, 200)
        self.assertEqual(len(r.json()["warmed_sandbox_ids"]), 2)

        r2 = client.get("/v1/pool/status", headers=headers)
        self.assertEqual(r2.status_code, 200)
        self.assertEqual(r2.json()["idle_total"], 2)


if __name__ == "__main__":
    unittest.main()
