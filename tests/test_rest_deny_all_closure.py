"""REST callers cannot escape restricted egress by relabeling trust or relaxing policy."""
import time
import unittest

from fastapi.testclient import TestClient

from boxrouter import BoxRouter
from boxrouter.policy import EgressMode, EgressPolicy, TenantPolicyRule
from boxrouter.server import create_app

DENIED = "no_provider_satisfies_security_policy"


class TestRestDenyAllClosure(unittest.TestCase):
    def setUp(self) -> None:
        self.router = BoxRouter(db_path=":memory:", allow_simulated_cloud=True, enable_ttl_reaper=False)
        self.app = create_app(
            router=self.router,
            api_keys={"k_a": "tenant_a", "k_adm": "tenant_a:admin"},
        )
        self.client = TestClient(self.app)
        self.client.__enter__()
        self.h = {"Authorization": "Bearer k_a"}
        self.adm = {"Authorization": "Bearer k_adm"}

    def tearDown(self) -> None:
        self.client.__exit__(None, None, None)
        self.router.close()

    def _set(self, mode: EgressMode, tenant: str = "tenant_a") -> None:
        kw = {"allowed_domains": ["example.com"]} if mode == EgressMode.ALLOWLIST else {}
        self.router.policy.set_tenant_policy(
            tenant, TenantPolicyRule(default_egress=EgressPolicy(mode=mode, **kw))
        )

    def test_tenant_key_cannot_change_own_policy(self) -> None:
        r = self.client.put(
            "/v1/policy/tenant", json={"default_egress": {"mode": "unrestricted"}}, headers=self.h
        )
        self.assertEqual(r.status_code, 403, r.text)
        self.assertEqual(
            self.router.policy.get_tenant_policy("tenant_a").default_egress.mode, EgressMode.DENY_ALL
        )
        # Operator (admin) can still configure the policy.
        r = self.client.put(
            "/v1/policy/tenant", json={"default_egress": {"mode": "unrestricted"}}, headers=self.adm
        )
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(self.client.get("/v1/policy/tenant", headers=self.h).status_code, 200)

    def test_rest_sandbox_omitted_or_false_is_untrusted_under_restricted_egress(self) -> None:
        for mode in (EgressMode.DENY_ALL, EgressMode.ALLOWLIST):
            self._set(mode)
            for body in (
                {"workload": "interactive_agent"},
                {"workload": "interactive_agent", "untrusted_code": False},
                {"workload": "interactive_agent", "untrusted_code": False, "allow_providers": ["local_process"]},
            ):
                r = self.client.post("/v1/sandboxes", json=body, headers=self.h)
                self.assertEqual(r.status_code, 403, (mode, body, r.text))
                self.assertIn(DENIED, r.text)
            self.assertEqual(self.router.list_sandboxes(tenant_id="tenant_a"), [])

    def test_rest_sandbox_false_trusted_only_under_operator_unrestricted(self) -> None:
        self._set(EgressMode.UNRESTRICTED)
        r = self.client.post(
            "/v1/sandboxes",
            json={"workload": "interactive_agent", "untrusted_code": False, "allow_providers": ["local_process"]},
            headers=self.h,
        )
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["provider_id"], "local_process")

    def test_sessions_prewarm_and_dry_run_follow_same_rule(self) -> None:
        ws = self.client.post("/v1/workspaces", json={"name": "w"}, headers=self.h).json()
        for mode in (EgressMode.DENY_ALL, EgressMode.ALLOWLIST):
            self._set(mode)
            for body in ({"workspace_id": ws["workspace_id"]},
                         {"workspace_id": ws["workspace_id"], "request": {"untrusted_code": False}}):
                r = self.client.post("/v1/sessions", json=body, headers=self.h)
                self.assertEqual(r.status_code, 403, (mode, body, r.text))
            r = self.client.post(
                "/v1/pool/prewarm",
                json={"request": {"allow_providers": ["local_process"]}, "count": 1},
                headers=self.h,
            )
            self.assertGreaterEqual(r.status_code, 400, r.text)
            self.assertEqual(self.router.warm_pool.stats(tenant_id="tenant_a").get("idle_total", 0), 0)
            r = self.client.post("/v1/route/dry-run", json={"workload": "interactive_agent"}, headers=self.h)
            self.assertEqual(r.status_code, 200)
            self.assertIsNone(r.json()["selected_provider"])
            r = self.client.post("/v1/policy/evaluate", json={"untrusted_code": False}, headers=self.h)
            self.assertFalse(r.json()["allowed"])
        self.assertEqual(self.router.list_sandboxes(tenant_id="tenant_a"), [])

    def _job_tasks(self, job_id):
        for _ in range(80):
            tasks = self.router.store.list_tasks(job_id)
            if tasks and all(t.status.value not in ("queued", "running", "leased", "retry_wait") for t in tasks):
                break
            time.sleep(0.1)
        return tasks

    def test_jobs_and_batch_trusted_task_types_rejected_under_restricted_egress(self) -> None:
        for mode in (EgressMode.DENY_ALL, EgressMode.ALLOWLIST):
            self._set(mode)
            for tt in ("lightweight_script", "interactive_agent", "ci_build_test"):
                body = {"groups": [{"group_id": "g", "task_type": tt, "count": 1, "commands": ["echo hi"]}]}
                r = self.client.post("/v1/jobs", json=body, headers=self.h)
                self.assertEqual(r.status_code, 503, (mode, tt, r.text))
                r = self.client.post("/v1/batch/execute", json=body, headers=self.h)
                self.assertEqual(r.status_code, 503, (mode, tt, r.text))
                r = self.client.post("/v1/batch/plan", json=body, headers=self.h)
                self.assertEqual(r.status_code, 200, r.text)
                self.assertEqual(r.json()["shards"], [], (mode, tt))
        self.assertEqual(self.router.list_sandboxes(tenant_id="tenant_a"), [])

    def test_relax_then_run_escape_is_closed(self) -> None:
        r = self.client.put(
            "/v1/policy/tenant", json={"default_egress": {"mode": "unrestricted"}}, headers=self.h
        )
        self.assertEqual(r.status_code, 403)
        r = self.client.post(
            "/v1/sandboxes", json={"untrusted_code": False}, headers=self.h
        )
        self.assertEqual(r.status_code, 403, r.text)


if __name__ == "__main__":
    unittest.main()
