import os
import unittest
from unittest.mock import patch
from fastapi.testclient import TestClient

from boxrouter import (
    BatchRequest,
    BatchTaskGroup,
    BoxRouter,
    PauseStrategy,
    SandboxRequest,
    SessionState,
    TaskStatus,
    TaskType,
    WorkspaceState,
)
from boxrouter.adapters.base import ProviderAdapter
from boxrouter.models import ExecResult
from boxrouter.server import create_app


class MultiCommandBatchSpy(ProviderAdapter):
    """Records exact batch invocations and supports partial command failures."""

    def __init__(self, spec):
        super().__init__(spec)
        self.batch_invocations = []

    def spawn(self, request):
        return "spy_box_1"

    def exec(self, provider_sandbox_id, command, timeout_sec=120, env_vars=None):
        code = 1 if "FAIL_ME" in command else 0
        return ExecResult(exit_code=code, stdout=f"out:{command}", stderr=("err" if code else ""), duration_ms=3.0, command=command)

    def upload_file(self, provider_sandbox_id, remote_path, content):
        pass

    def download_file(self, provider_sandbox_id, remote_path):
        return b""

    def submit_batch(self, request, commands):
        self.batch_invocations.append(list(commands))
        return [self.exec("batch_box", c) for c in commands]

    def terminate(self, provider_sandbox_id):
        pass


class TestV06StatefulSessionsAndBatch(unittest.TestCase):
    # --- 3.1 & 3.2 Persistent Agent Session + Cross-Request Pause/Resume + Artifacts ---

    def test_persistent_session_pause_resume_file_continuity_and_tenant_isolation(self) -> None:
        router = BoxRouter(allow_simulated_cloud=False, enable_ttl_reaper=False)
        router.registry.apply_overrides({"docker_local": {"enabled": False}})
        app = create_app(
            router=router,
            api_keys={"k_t1": "tenant_a:tenant", "k_t2": "tenant_b:tenant"},
            run_mode="api",
        )
        client = TestClient(app)
        h_a = {"Authorization": "Bearer k_t1"}
        h_b = {"Authorization": "Bearer k_t2"}
        from boxrouter.policy import EgressMode, EgressPolicy, TenantPolicyRule

        for _t in ("tenant_a", "tenant_b"):
            router.policy.set_tenant_policy(
                _t, TenantPolicyRule(default_egress=EgressPolicy(mode=EgressMode.UNRESTRICTED))
            )

        try:
            # 1. Tenant A creates Workspace + Persistent Session
            ws = client.post("/v1/workspaces", headers=h_a, json={"name": "agent-repo"}).json()
            ws_id = ws["workspace_id"]

            sess = client.post(
                "/v1/sessions",
                headers=h_a,
                json={"workspace_id": ws_id, "request": {"vcpu": 1, "ram_gb": 1.0, "allow_providers": ["local_process"]}},
            ).json()
            sess_id = sess["session_id"]
            self.assertEqual(sess["state"], SessionState.ACTIVE.value)

            # 2. Turn 1: write state file inside session
            r1 = client.post(
                f"/v1/sessions/{sess_id}/exec",
                headers=h_a,
                json={"command": "echo 'hello_from_turn_1' > state.txt"},
            )
            self.assertEqual(r1.status_code, 200)
            self.assertEqual(r1.json()["exit_code"], 0)

            # 3. Tenant B cannot exec, pause, resume, or close Tenant A's session (403)
            self.assertEqual(
                client.post(f"/v1/sessions/{sess_id}/exec", headers=h_b, json={"command": "cat state.txt"}).status_code,
                403,
            )
            self.assertEqual(client.post(f"/v1/sessions/{sess_id}/pause", headers=h_b).status_code, 403)

            # 4. Pause Session -> local_process uses explicit snapshot_rebuild (releases live sandbox/lease!)
            paused = client.post(f"/v1/sessions/{sess_id}/pause", headers=h_a).json()
            self.assertEqual(paused["state"], SessionState.PAUSED.value)
            self.assertEqual(paused["pause_strategy"], PauseStrategy.SNAPSHOT_REBUILD.value)
            self.assertIsNone(paused["sandbox_id"])
            self.assertEqual(router.store.count_active_leases("local_process"), 0)

            # 5. Resume Session -> restores workspace snapshot into new sandbox -> Turn 2 reads state.txt!
            resumed = client.post(f"/v1/sessions/{sess_id}/resume", headers=h_a).json()
            self.assertEqual(resumed["state"], SessionState.ACTIVE.value)
            self.assertIsNotNone(resumed["sandbox_id"])

            r2 = client.post(
                f"/v1/sessions/{sess_id}/exec",
                headers=h_a,
                json={"command": "cat state.txt"},
            )
            self.assertEqual(r2.status_code, 200)
            self.assertEqual(r2.json()["stdout"].strip(), "hello_from_turn_1")

            # 6. Record artifact & close session with archive_workspace=True
            art = client.post(
                f"/v1/sessions/{sess_id}/artifacts",
                headers=h_a,
                json={"name": "state_out", "remote_path": "/state.txt"},
            ).json()
            self.assertGreater(art["size_bytes"], 0)
            self.assertEqual(len(art["sha256"]), 64)

            closed = client.post(
                f"/v1/sessions/{sess_id}/close",
                headers=h_a,
                json={"archive_workspace": True},
            ).json()
            self.assertEqual(closed["state"], SessionState.CLOSED.value)
            self.assertEqual(router.store.count_active_leases("local_process"), 0)
            ws_after = router.sessions.get_workspace(ws_id, tenant_id="tenant_a")
            self.assertEqual(ws_after.state, WorkspaceState.ARCHIVED)
        finally:
            router.close()

    # --- 3.3 True Multi-Command Batch Aggregation & Partial Failure ---

    def test_true_multi_command_batch_aggregation_and_partial_failure(self) -> None:
        with patch.dict(os.environ, {"DAYTONA_API_KEY": "live_k"}):
            router = BoxRouter(allow_simulated_cloud=False, enable_ttl_reaper=False, num_workers=1)
            router.registry.apply_overrides({"docker_local": {"enabled": False}})
            try:
                spy = MultiCommandBatchSpy(router.registry.get_spec("daytona"))
                router.register_adapter("daytona", spy)

                # 6 compatible commands including 1 partial failure -> must execute in 1 SINGLE submit_batch call!
                res = router.execute_batch(
                    BatchRequest(
                        use_free_tier_first=False,
                        groups=[
                            BatchTaskGroup(
                                group_id="agg_batch",
                                task_type=TaskType.CI_BUILD_TEST,
                                count=6,
                                allow_sandbox_reuse=False,
                                allow_providers=["daytona"],
                                commands=["cmd_0", "FAIL_ME_1", "cmd_2", "cmd_3", "cmd_4", "cmd_5"],
                            )
                        ]
                    )
                )
                # Proves N=6 tasks aggregated into 1 single provider batch call (not 6!)
                self.assertEqual(len(spy.batch_invocations), 1)
                self.assertEqual(len(spy.batch_invocations[0]), 6)

                # Partial failure preserves the other 5 succeeded tasks independently
                self.assertEqual(res.succeeded_commands, 5)
                self.assertEqual(res.failed_commands, 1)
                tasks = router.list_job_tasks(res.job_id)
                statuses = [t.status for t in tasks]
                self.assertEqual(statuses.count(TaskStatus.SUCCEEDED), 5)
                self.assertEqual(statuses.count(TaskStatus.FAILED), 1)
            finally:
                router.close()

    # --- 3.4 Truthful Snapshot Capability Contracts ---

    def test_cloud_provider_without_verified_snapshot_raises_not_implemented(self) -> None:
        with patch.dict(os.environ, {"E2B_API_KEY": "live_k"}):
            router = BoxRouter(allow_simulated_cloud=False, enable_ttl_reaper=False)
            try:
                e2b_spec = router.registry.get_spec("e2b")
                self.assertFalse(e2b_spec.capabilities.supports_snapshot)
                self.assertEqual(e2b_spec.capabilities.snapshot_support, "none")
                with self.assertRaises(NotImplementedError):
                    router._adapters["e2b"].snapshot("e2b_live_xyz")
            finally:
                router.close()


if __name__ == "__main__":
    unittest.main()
