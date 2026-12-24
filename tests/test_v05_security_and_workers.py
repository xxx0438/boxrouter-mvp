import time
import unittest
from datetime import datetime, timedelta, timezone
from fastapi.testclient import TestClient

from boxrouter import (
    BatchRequest,
    BatchTaskGroup,
    BoxRouter,
    IsolationLevel,
    JobStatus,
    PoolState,
    SandboxRequest,
    TaskStatus,
    TaskType,
)
from boxrouter.adapters.base import AdapterError
from boxrouter.adapters.docker import DockerAdapter
from boxrouter.security import APIKeyManager, redact_text
from boxrouter.server import create_app


class TestV05SecurityAndWorkers(unittest.TestCase):
    # --- 2.1 Warm Pool Tenant & Workspace Isolation ---

    def test_warm_pool_strict_tenant_and_workspace_isolation(self) -> None:
        router = BoxRouter(allow_simulated_cloud=False, enable_ttl_reaper=False)
        router.registry.apply_overrides({"docker_local": {"enabled": False}})
        try:
            req_a = SandboxRequest(vcpu=1, ram_gb=1.0, workspace_id="ws_1", allow_providers=["local_process"])
            box_a = router.warm_pool.acquire(req_a, provider_id="local_process", tenant_id="tenant_a")
            box_a.upload_file("/secret.txt", "tenant_a_only_data")
            # Release WITH clean_workspace=False to prove tenant B still cannot even get the same sandbox
            router.warm_pool.release(box_a, healthy=True, clean_workspace=False)

            # Tenant B requests identical spec + workspace_id -> MUST get a brand new sandbox
            req_b = SandboxRequest(vcpu=1, ram_gb=1.0, workspace_id="ws_1", allow_providers=["local_process"])
            box_b = router.warm_pool.acquire(req_b, provider_id="local_process", tenant_id="tenant_b")
            self.assertNotEqual(box_a.sandbox_id, box_b.sandbox_id)
            res = box_b.exec("test -f secret.txt && cat secret.txt || echo NOT_FOUND")
            self.assertEqual(res.stdout.strip(), "NOT_FOUND")
            router.warm_pool.release(box_b, healthy=True)

            # Same tenant A, DIFFERENT workspace_id ("ws_2") -> MUST NOT share sandbox with "ws_1"
            req_a_ws2 = SandboxRequest(vcpu=1, ram_gb=1.0, workspace_id="ws_2", allow_providers=["local_process"])
            box_a2 = router.warm_pool.acquire(req_a_ws2, provider_id="local_process", tenant_id="tenant_a")
            self.assertNotEqual(box_a.sandbox_id, box_a2.sandbox_id)
            router.warm_pool.release(box_a2, healthy=True)
        finally:
            router.close()

    def test_warm_pool_cleanup_failure_destroys_sandbox_and_legacy_purge(self) -> None:
        router = BoxRouter(allow_simulated_cloud=False, enable_ttl_reaper=False)
        router.registry.apply_overrides({"docker_local": {"enabled": False}})
        try:
            req = SandboxRequest(vcpu=1, ram_gb=1.0, allow_providers=["local_process"])
            box = router.warm_pool.acquire(req, provider_id="local_process", tenant_id="tenant_a")
            sid = box.sandbox_id

            # Simulate failed workspace cleanup -> sandbox MUST be destroyed, never returned to IDLE
            router.warm_pool.verify_and_clean_workspace = lambda _s: False  # type: ignore[method-assign]
            router.warm_pool.release(box, healthy=True, clean_workspace=True)

            entries = router.store.pool_list(tenant_id="tenant_a")
            entry = next(e for e in entries if e["sandbox_id"] == sid)
            self.assertEqual(entry["state"], PoolState.TERMINATED.value)

            # Test legacy unowned pool entry purge on upgrade
            router.store.pool_insert(
                sandbox_id="sbx_legacy_unowned",
                tenant_id="",
                workspace_id="default",
                template_version="v0",
                provider_id="local_process",
                provider_sandbox_id="local_legacy",
                pool_key="legacy_key",
                state=PoolState.IDLE,
                max_uses=10,
                expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
            )
            purged = router.warm_pool.purge_legacy_unowned()
            self.assertEqual(purged, 1)
            self.assertEqual(len(router.store.pool_find_legacy_unowned()), 0)
        finally:
            router.close()

    # --- 2.2 /v1/jobs Auto-Consumption & Truthful /ready ---

    def test_all_in_one_mode_auto_consumes_jobs_and_api_mode_ready_503(self) -> None:
        # 1. API-only mode with NO running workers -> /ready MUST return 503
        router_api = BoxRouter(allow_simulated_cloud=False, enable_ttl_reaper=False)
        router_api.registry.apply_overrides({"docker_local": {"enabled": False}})
        app_api = create_app(router=router_api, api_keys={"k_t1": "tenant_1"}, run_mode="api")
        with TestClient(app_api) as client_api:
            r_ready = client_api.get("/ready")
            self.assertEqual(r_ready.status_code, 503)
            self.assertFalse(r_ready.json()["ready"])
            self.assertEqual(r_ready.json()["active_workers"], 0)
        router_api.close()

        # 2. All-in-one mode -> lifespan starts workers -> /ready is 200 and /v1/jobs auto-completes!
        router_aio = BoxRouter(allow_simulated_cloud=False, enable_ttl_reaper=False, num_workers=2)
        router_aio.registry.apply_overrides({"docker_local": {"enabled": False}})
        from boxrouter.policy import EgressMode, EgressPolicy, TenantPolicyRule

        router_aio.policy.set_tenant_policy(
            "tenant_1", TenantPolicyRule(default_egress=EgressPolicy(mode=EgressMode.UNRESTRICTED))
        )
        app_aio = create_app(router=router_aio, api_keys={"k_t1": "tenant_1"}, run_mode="all-in-one")
        with TestClient(app_aio) as client:
            r_ready = client.get("/ready")
            self.assertEqual(r_ready.status_code, 200)
            self.assertTrue(r_ready.json()["ready"])
            self.assertGreaterEqual(r_ready.json()["active_workers"], 2)

            headers = {"Authorization": "Bearer k_t1"}
            sub = client.post(
                "/v1/jobs",
                headers=headers,
                json={
                    "groups": [{
                        "group_id": "auto_run",
                        "task_type": "lightweight_script",
                        "count": 4,
                        "allow_providers": ["local_process"],
                        "commands": [f"echo auto_{i}" for i in range(4)],
                    }]
                },
            )
            self.assertEqual(sub.status_code, 202)
            job_id = sub.json()["job_id"]

            # Poll until background workers finish consuming the job automatically
            final_status = None
            for _ in range(60):
                st = client.get(f"/v1/jobs/{job_id}", headers=headers).json()
                final_status = st["status"]
                if final_status == JobStatus.SUCCEEDED.value:
                    break
                time.sleep(0.05)
            self.assertEqual(final_status, JobStatus.SUCCEEDED.value)

            # Paginated task listing works and is tenant-scoped
            page = client.get(f"/v1/jobs/{job_id}/tasks?offset=0&limit=2", headers=headers)
            self.assertEqual(page.status_code, 200)
            self.assertEqual(page.json()["count"], 2)
        router_aio.close()

    # --- 2.3 Tenant View vs Admin View RBAC, Key Rotation/Disable & Secret Redaction ---

    def test_rbac_tenant_vs_admin_views_key_rotation_and_redaction(self) -> None:
        router = BoxRouter(allow_simulated_cloud=False, enable_ttl_reaper=False)
        router.registry.apply_overrides({"docker_local": {"enabled": False}})
        km = APIKeyManager({"admin_key": "ops:admin", "t1_key": "tenant_1:tenant", "t2_key": "tenant_2:tenant"})
        app = create_app(router=router, key_manager=km, run_mode="api")
        client = TestClient(app)

        h_admin = {"Authorization": "Bearer admin_key"}
        h_t1 = {"Authorization": "Bearer t1_key"}
        h_t2 = {"Authorization": "Bearer t2_key"}

        # Ordinary tenant blocked from Admin endpoints (403)
        self.assertEqual(client.get("/v1/admin/metrics", headers=h_t1).status_code, 403)
        self.assertEqual(client.get("/v1/admin/providers", headers=h_t1).status_code, 403)
        self.assertEqual(client.get("/v1/admin/cost", headers=h_t1).status_code, 403)
        self.assertEqual(client.get("/v1/admin/keys", headers=h_t1).status_code, 403)

        # Admin can access global endpoints
        self.assertEqual(client.get("/v1/admin/metrics", headers=h_admin).status_code, 200)
        self.assertEqual(client.get("/v1/admin/providers", headers=h_admin).status_code, 200)

        # Tenant 1 runs a command containing a secret; verify redaction & Tenant 2 isolation
        res = router.execute_batch(
            BatchRequest(
                groups=[
                    BatchTaskGroup(
                        group_id="sec_grp",
                        task_type=TaskType.LIGHTWEIGHT_SCRIPT,
                        count=1,
                        allow_providers=["local_process"],
                        commands=["echo OPENAI_API_KEY=sk-supersecret1234567890"],
                    )
                ]
            ),
            tenant_id="tenant_1",
        )
        tasks = router.list_job_tasks(res.job_id, tenant_id="tenant_1")
        self.assertNotIn("sk-supersecret1234567890", tasks[0].stdout)
        self.assertIn("REDACTED", tasks[0].stdout)

        # Tenant 2 metrics & cost must show 0 tasks (strictly isolated from Tenant 1)
        m_t1 = client.get("/v1/metrics", headers=h_t1).json()
        m_t2 = client.get("/v1/metrics", headers=h_t2).json()
        self.assertEqual(m_t1["tasks_succeeded"], 1)
        self.assertEqual(m_t2["tasks_succeeded"], 0)

        # Key creation, rotation (dual-key grace), and immediate disable
        created = client.post("/v1/admin/keys", headers=h_admin, json={"tenant_id": "tenant_3", "role": "tenant"}).json()
        old_raw = created["api_key"]
        old_id = created["key_id"]
        self.assertEqual(client.get("/v1/metrics", headers={"X-API-Key": old_raw}).status_code, 200)

        rotated = client.post(
            f"/v1/admin/keys/{old_id}/rotate", headers=h_admin, json={"grace_period_sec": 120}
        ).json()
        new_raw = rotated["api_key"]
        # Both old (in grace) and new key work
        self.assertEqual(client.get("/v1/metrics", headers={"X-API-Key": old_raw}).status_code, 200)
        self.assertEqual(client.get("/v1/metrics", headers={"X-API-Key": new_raw}).status_code, 200)

        # Disable old key -> immediate 401
        self.assertEqual(client.post(f"/v1/admin/keys/{old_id}/disable", headers=h_admin).status_code, 200)
        self.assertEqual(client.get("/v1/metrics", headers={"X-API-Key": old_raw}).status_code, 401)
        self.assertEqual(client.get("/v1/metrics", headers={"X-API-Key": new_raw}).status_code, 200)
        router.close()

    # --- 2.4 Docker Hardening & Secret Redaction ---

    def test_docker_hardening_flags_and_untrusted_rejection(self) -> None:
        router = BoxRouter(allow_simulated_cloud=False, enable_ttl_reaper=False)
        try:
            spec = router.registry.get_spec("docker_local")
            adapter = DockerAdapter(spec)
            cmd = adapter.build_run_command(SandboxRequest(vcpu=2, ram_gb=2.0), "test-box")
            joined = " ".join(cmd)
            self.assertIn("--user 65532:65532", joined)
            self.assertIn("--read-only", joined)
            self.assertIn("--cap-drop=ALL", joined)
            self.assertIn("--security-opt=no-new-privileges:true", joined)
            self.assertIn("--pids-limit=128", joined)
            self.assertIn("--network none", joined)

            with self.assertRaises(AdapterError):
                adapter.spawn(SandboxRequest(untrusted_code=True))
            with self.assertRaises(AdapterError):
                adapter.spawn(SandboxRequest(min_isolation=IsolationLevel.MICROVM))
        finally:
            router.close()


if __name__ == "__main__":
    unittest.main()
