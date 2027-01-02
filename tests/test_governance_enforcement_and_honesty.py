import os
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from boxrouter import (
    BatchRequest,
    BatchTaskGroup,
    BoxRouter,
    BudgetExceededError,
    OverBudgetAction,
    PolicyViolationError,
    SandboxRequest,
    TaskType,
    TenantPolicyRule,
)
from boxrouter.mcp_server import BoxRouterMCPServer
from boxrouter.server import create_app


class TestGovernanceEnforcementAndHonesty(unittest.TestCase):
    # --- 1. Server lifespan does not leak TTL reaper threads ---

    def test_create_app_lifespan_and_failed_startup_do_not_leak_reaper_threads(self) -> None:
        def _reaper_count() -> int:
            return sum(1 for th in threading.enumerate() if th.name == "boxrouter-ttl-reaper")

        before = _reaper_count()
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = str(Path(tmpdir) / "lifespan.db")
            app = create_app(db_path=db_path, api_keys={"k1": "t1:tenant"}, run_mode="api")
            # Creating the app does not start background threads before lifespan
            self.assertEqual(_reaper_count(), before)

            with TestClient(app) as client:
                r = client.get("/health")
                self.assertEqual(r.status_code, 200)
                self.assertEqual(_reaper_count(), before + 1)

            # Exiting lifespan stops the reaper and closes the owned router cleanly
            self.assertEqual(_reaper_count(), before)

            # Failed production startup also leaks zero reaper threads
            with patch.dict(os.environ, {"BOXROUTER_ENV": "production"}, clear=False):
                with self.assertRaises(RuntimeError):
                    create_app(db_path=db_path, api_keys={}, run_mode="api")
            self.assertEqual(_reaper_count(), before)

    # --- 2. Tenant policy persistence and real execution enforcement ---

    def test_tenant_policy_persists_and_enforces_on_all_execution_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = str(Path(tmpdir) / "policy.db")

            # Persist strict tenant policy (vCPU cap + pinned digest) and close router
            r1 = BoxRouter(db_path=db_path, allow_simulated_cloud=False, enable_ttl_reaper=False)
            r1.policy.set_tenant_policy(
                "tenant_strict",
                TenantPolicyRule(
                    version="v_strict",
                    max_vcpu=2,
                    require_pinned_image_digest=True,
                ),
            )
            r1.close()

            # Reopen on same DB: policy survives restart
            r2 = BoxRouter(db_path=db_path, allow_simulated_cloud=False, enable_ttl_reaper=False)
            r2.registry.apply_overrides({"docker_local": {"enabled": False}})
            try:
                loaded = r2.policy.get_tenant_policy("tenant_strict")
                self.assertEqual(loaded.version, "v_strict")
                self.assertEqual(loaded.max_vcpu, 2)
                self.assertTrue(loaded.require_pinned_image_digest)

                # Direct spawn rejected by vCPU cap -> zero sandboxes created, zero leases
                with self.assertRaises(PolicyViolationError):
                    r2.spawn(
                        SandboxRequest(
                            vcpu=4,
                            image="python:3.12-slim@sha256:abcdef1234567890",
                            allow_providers=["local_process"],
                        ),
                        tenant_id="tenant_strict",
                    )
                self.assertEqual(len(r2.list_sandboxes(tenant_id="tenant_strict")), 0)
                self.assertEqual(r2.store.count_active_leases("local_process"), 0)

                # Direct spawn rejected by unpinned image digest
                with self.assertRaises(PolicyViolationError):
                    r2.spawn(
                        SandboxRequest(
                            vcpu=1,
                            image="python:3.12-slim",
                            allow_providers=["local_process"],
                        ),
                        tenant_id="tenant_strict",
                    )
                self.assertEqual(len(r2.list_sandboxes(tenant_id="tenant_strict")), 0)

                # HTTP API: /v1/sandboxes, /v1/jobs, /v1/batch/execute, /v1/sessions all enforce policy
                app = create_app(router=r2, api_keys={"ks": "tenant_strict:tenant"}, run_mode="api")
                headers = {"Authorization": "Bearer ks"}
                with TestClient(app) as client:
                    # /v1/sandboxes rejected by vCPU cap
                    res_sbx = client.post(
                        "/v1/sandboxes",
                        headers=headers,
                        json={
                            "vcpu": 4,
                            "image": "python:3.12-slim@sha256:abcdef1234567890",
                            "allow_providers": ["local_process"],
                        },
                    )
                    self.assertEqual(res_sbx.status_code, 403)
                    self.assertEqual(len(r2.list_sandboxes(tenant_id="tenant_strict")), 0)

                    # /v1/jobs rejected by unpinned image digest
                    res_job = client.post(
                        "/v1/jobs",
                        headers=headers,
                        json={
                            "groups": [
                                {
                                    "group_id": "g1",
                                    "task_type": "lightweight_script",
                                    "count": 1,
                                    "image": "python:3.12-slim",
                                    "allow_providers": ["local_process"],
                                }
                            ]
                        },
                    )
                    self.assertEqual(res_job.status_code, 403)

                    # /v1/batch/execute rejected by vCPU cap
                    res_batch = client.post(
                        "/v1/batch/execute",
                        headers=headers,
                        json={
                            "groups": [
                                {
                                    "group_id": "g2",
                                    "task_type": "lightweight_script",
                                    "count": 1,
                                    "vcpu": 4,
                                    "image": "python:3.12-slim@sha256:abcdef1234567890",
                                    "allow_providers": ["local_process"],
                                }
                            ]
                        },
                    )
                    self.assertEqual(res_batch.status_code, 403)

                    # /v1/sessions rejected by unpinned image digest
                    ws = client.post("/v1/workspaces", headers=headers, json={"name": "ws_strict"}).json()
                    res_sess = client.post(
                        "/v1/sessions",
                        headers=headers,
                        json={
                            "workspace_id": ws["workspace_id"],
                            "request": {
                                "vcpu": 1,
                                "image": "python:3.12-slim",
                                "allow_providers": ["local_process"],
                            },
                        },
                    )
                    self.assertEqual(res_sess.status_code, 403)
                    self.assertEqual(len(r2.list_sandboxes(tenant_id="tenant_strict")), 0)

                # MCP run_in_sandbox enforces tenant policy (default image is unpinned)
                mcp = BoxRouterMCPServer(r2, api_keys={"ks": "tenant_strict:tenant"})
                mcp.handle_request(
                    {
                        "jsonrpc": "2.0",
                        "id": 98,
                        "method": "initialize",
                        "params": {"apiKey": "ks"},
                    }
                )
                mcp_resp = mcp.handle_request(
                    {
                        "jsonrpc": "2.0",
                        "id": 99,
                        "method": "tools/call",
                        "params": {"name": "run_in_sandbox", "arguments": {"command": "echo hi"}},
                    }
                )
                self.assertTrue(mcp_resp["result"]["isError"])
                self.assertIn("unpinned_image_digest", mcp_resp["result"]["content"][0]["text"])
                self.assertEqual(len(r2.list_sandboxes(tenant_id="tenant_strict")), 0)

                # Valid request satisfying both vCPU cap and pinned digest succeeds
                with r2.spawn(
                    SandboxRequest(
                        vcpu=2,
                        image="python:3.12-slim@sha256:abcdef1234567890",
                        allow_providers=["local_process"],
                    ),
                    tenant_id="tenant_strict",
                ) as box:
                    out = box.exec("echo policy_ok")
                    self.assertEqual(out.stdout.strip(), "policy_ok")
            finally:
                r2.close()

    # --- 3. Budget enforcement before sandbox creation or capacity reservation ---

    def test_over_budget_rejects_before_creating_sandbox_or_reserving_capacity(self) -> None:
        router = BoxRouter(allow_simulated_cloud=False, enable_ttl_reaper=False)
        router.registry.apply_overrides({"docker_local": {"enabled": False}})
        try:
            # Strict daily limit of $0.0001 with REJECT action, after recording $0.01 spend
            router.finops.set_budget(
                tenant_id="tenant_budget",
                daily_limit_usd=0.0001,
                over_budget_action=OverBudgetAction.REJECT,
            )
            router.finops.record_execution_cost(
                tenant_id="tenant_budget",
                provider_id="local_process",
                estimated_cost_usd=0.01,
                runtime_calculated_cost_usd=0.01,
            )

            # Direct spawn MUST fail with BudgetExceededError and create zero sandboxes / zero leases
            with self.assertRaises(BudgetExceededError):
                router.spawn(
                    SandboxRequest(allow_providers=["local_process"]),
                    tenant_id="tenant_budget",
                )
            self.assertEqual(len(router.list_sandboxes(tenant_id="tenant_budget")), 0)
            self.assertEqual(router.store.count_active_leases("local_process"), 0)

            # HTTP POST /v1/sandboxes returns 402 and creates zero sandboxes
            # Operator-configured unrestricted egress so the HTTP check reaches the budget check.
            from boxrouter.policy import EgressMode, EgressPolicy, TenantPolicyRule

            router.policy.set_tenant_policy(
                "tenant_budget", TenantPolicyRule(default_egress=EgressPolicy(mode=EgressMode.UNRESTRICTED))
            )
            app = create_app(router=router, api_keys={"kb": "tenant_budget:tenant"}, run_mode="api")
            with TestClient(app) as client:
                r = client.post(
                    "/v1/sandboxes",
                    headers={"Authorization": "Bearer kb"},
                    json={"allow_providers": ["local_process"]},
                )
                self.assertEqual(r.status_code, 402)
            self.assertEqual(len(router.list_sandboxes(tenant_id="tenant_budget")), 0)
            self.assertEqual(router.store.count_active_leases("local_process"), 0)

            # Job submission also respects budget rejection
            with self.assertRaises(BudgetExceededError):
                router.submit_job(
                    BatchRequest(
                        groups=[
                            BatchTaskGroup(
                                group_id="g_bdg",
                                task_type=TaskType.LIGHTWEIGHT_SCRIPT,
                                count=1,
                                allow_providers=["local_process"],
                            )
                        ]
                    ),
                    tenant_id="tenant_budget",
                )
        finally:
            router.close()

    def test_over_budget_switch_cheaper_provider_action(self) -> None:
        router = BoxRouter(allow_simulated_cloud=True, enable_ttl_reaper=False)
        router.registry.apply_overrides({"docker_local": {"enabled": False}})
        try:
            # Provider-specific budget on e2b is exceeded, while local_process ($0) is within budget
            router.finops.set_budget(
                tenant_id="tenant_switch",
                provider_id="e2b",
                daily_limit_usd=0.0001,
                over_budget_action=OverBudgetAction.SWITCH_CHEAPER_PROVIDER,
            )
            router.finops.record_execution_cost(
                tenant_id="tenant_switch",
                provider_id="e2b",
                estimated_cost_usd=0.05,
                runtime_calculated_cost_usd=0.05,
            )
            # Even if e2b is considered alongside local_process, switching selects local_process
            with router.spawn(
                SandboxRequest(
                    allow_providers=["e2b", "local_process"],
                    prefer_self_hosted=False,
                    use_free_tier_first=False,
                ),
                tenant_id="tenant_switch",
            ) as box:
                self.assertEqual(box.provider_id, "local_process")
        finally:
            router.close()

    # --- 4. Honest egress claims ---

    def test_egress_claims_are_honest(self) -> None:
        router = BoxRouter(allow_simulated_cloud=False, enable_ttl_reaper=False)
        try:
            enforcing = {
                "e2b", "daytona", "modal", "vercel", "beam", "koyeb", "riza",
                "freestyle", "hopx", "superserve", "agent37", "instabox", "maritime",
                "tensorlake", "declaw", "novita", "microsandbox", "boxlite",
            }
            for spec in router.registry.list_specs(enabled_only=False):
                if spec.id in enforcing:
                    self.assertTrue(spec.capabilities.supports_egress_policy, spec.id)
                else:
                    self.assertFalse(
                        spec.capabilities.supports_egress_policy,
                        f"Provider {spec.id} claims supports_egress_policy=True without adapter enforcement",
                    )
            app = create_app(router=router, api_keys={"ke": "t_egress:tenant"}, run_mode="api")
            with TestClient(app) as client:
                r = client.post(
                    "/v1/policy/egress/check",
                    headers={"Authorization": "Bearer ke"},
                    json={"target_host": "169.254.169.254", "target_port": 80},
                )
                self.assertEqual(r.status_code, 200)
                body = r.json()
                self.assertFalse(body["allowed"])
                self.assertTrue(body["advisory_only"])
                self.assertFalse(body["enforced_on_network"])
        finally:
            router.close()

    # --- 5. Exact injected secret redaction (non-pattern custom secret) ---

    def test_custom_injected_secret_redacted_from_stdout_stderr_and_audit(self) -> None:
        router = BoxRouter(allow_simulated_cloud=False, enable_ttl_reaper=False)
        router.registry.apply_overrides({"docker_local": {"enabled": False}})
        try:
            # Custom opaque value that does NOT match Bearer / sk- / ghp_ / e2b_ / KEY=val
            custom_secret = "opaque_canary_9384721_xyz_custom"
            router.vault.put_secret(
                tenant_id="tenant_sec",
                name="CUSTOM_OPAQUE",
                value=custom_secret,
            )
            with router.spawn(
                SandboxRequest(
                    allow_providers=["local_process"],
                    secret_refs=["CUSTOM_OPAQUE"],
                ),
                tenant_id="tenant_sec",
            ) as box:
                res = box.exec('echo "out:$CUSTOM_OPAQUE" && echo "err:$CUSTOM_OPAQUE" >&2')
                self.assertNotIn(custom_secret, res.stdout)
                self.assertNotIn(custom_secret, res.stderr)
                self.assertIn("[REDACTED_SECRET]", res.stdout)
                self.assertIn("[REDACTED_SECRET]", res.stderr)

            audit_dump = str([e.model_dump() for e in router.list_audit_events(tenant_id="tenant_sec", limit=50)])
            self.assertNotIn(custom_secret, audit_dump)
        finally:
            router.close()

    # --- 6. Audit records protected from UPDATE / DELETE / INSERT OR REPLACE ---

    def test_audit_events_protected_against_update_delete_and_replace(self) -> None:
        router = BoxRouter(allow_simulated_cloud=False, enable_ttl_reaper=False)
        try:
            evt = router.store.log_event(action="test_append_only", tenant_id="tenant_aud")
            with self.assertRaises(sqlite3.IntegrityError):
                router.store._conn.execute(
                    "UPDATE audit_events SET action = 'tampered' WHERE event_id = ?",
                    (evt.event_id,),
                )
            with self.assertRaises(sqlite3.IntegrityError):
                router.store._conn.execute(
                    "DELETE FROM audit_events WHERE event_id = ?",
                    (evt.event_id,),
                )
            with self.assertRaises(sqlite3.IntegrityError):
                router.store._conn.execute(
                    """
                    INSERT OR REPLACE INTO audit_events (
                        event_id, timestamp, action, status
                    ) VALUES (?, ?, 'replaced', 'ok')
                    """,
                    (evt.event_id, evt.timestamp.isoformat()),
                )
        finally:
            router.close()


if __name__ == "__main__":
    unittest.main()
