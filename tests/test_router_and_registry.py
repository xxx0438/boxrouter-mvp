import os
import unittest
from unittest.mock import patch

from boxrouter import (
    BoxRouter,
    IsolationLevel,
    NoEligibleProviderError,
    PrivacyZone,
    SandboxRequest,
    WorkloadProfile,
)
from boxrouter.adapters.base import AdapterError, ProviderAdapter


class FailingAdapter(ProviderAdapter):
    def spawn(self, request):
        raise AdapterError("simulated 429 rate limit")

    def exec(self, provider_sandbox_id, command, timeout_sec=120, env_vars=None):
        raise AdapterError("unreachable")

    def upload_file(self, provider_sandbox_id, remote_path, content):
        raise AdapterError("unreachable")

    def download_file(self, provider_sandbox_id, remote_path):
        raise AdapterError("unreachable")

    def terminate(self, provider_sandbox_id):
        pass


class TestRouterAndRegistry(unittest.TestCase):
    def setUp(self) -> None:
        self.router = BoxRouter(allow_simulated_cloud=True, enable_ttl_reaper=False)
        self.router.registry.apply_overrides({
            "docker_local": {"enabled": False},
            "local_process": {"limits": {"max_concurrent": 2}},
        })

    def tearDown(self) -> None:
        self.router.close()

    def test_hybrid_baseline_then_burst_to_cloud(self) -> None:
        s1 = self.router.spawn(SandboxRequest(workload=WorkloadProfile.INTERACTIVE_AGENT))
        s2 = self.router.spawn(SandboxRequest(workload=WorkloadProfile.INTERACTIVE_AGENT))
        self.assertEqual(s1.provider_id, "local_process")
        self.assertEqual(s2.provider_id, "local_process")
        self.assertFalse(s1.record.route_decision.burst_triggered)

        s3 = self.router.spawn(SandboxRequest(workload=WorkloadProfile.INTERACTIVE_AGENT))
        self.assertNotIn(s3.provider_id, ("local_process", "docker_local", "edge_dgx_spark"))
        self.assertTrue(s3.record.route_decision.burst_triggered)
        # Updated 2026-12-24: the catalog cloud credits were never checked against
        # an account, so they are not applied and the burst sandbox is not free.
        self.assertFalse(s3.record.uses_free_tier)
        self.assertTrue(
            "catalog_credit_not_applied" in s3.record.route_decision.explanation
            or "no_free_credit" in s3.record.route_decision.explanation
        )
        self.assertIn("self_hosted_capacity_saturated", s3.record.route_decision.burst_reason or "")

        s1.terminate()
        s2.terminate()
        s3.terminate()

    def test_min_isolation_and_capability_filtering(self) -> None:
        with patch.dict(os.environ, {"E2B_API_KEY": "k1", "DAYTONA_API_KEY": "k2", "MODAL_TOKEN_ID": "k3"}):
            req = SandboxRequest(
                min_isolation=IsolationLevel.MICROVM,
                required_capabilities=["pause_resume"],
            )
            decision = self.router.explain_route(req)
            self.assertIn(decision.selected_provider, ("e2b", "daytona"))
            by_id = {c.provider_id: c for c in decision.candidates}
            self.assertFalse(by_id["local_process"].eligible)
            self.assertFalse(by_id["modal"].eligible)

    def test_privacy_local_only_blocks_cloud_burst(self) -> None:
        s1 = self.router.spawn(SandboxRequest(privacy_zone=PrivacyZone.LOCAL_ONLY))
        s2 = self.router.spawn(SandboxRequest(privacy_zone=PrivacyZone.LOCAL_ONLY))
        with self.assertRaises(NoEligibleProviderError):
            self.router.spawn(SandboxRequest(privacy_zone=PrivacyZone.LOCAL_ONLY))
        s1.terminate()
        s2.terminate()

    def test_gpu_routing_selects_modal(self) -> None:
        req = SandboxRequest(workload=WorkloadProfile.HEAVY_COMPUTE, gpu="A100")
        decision = self.router.explain_route(req)
        self.assertEqual(decision.selected_provider, "modal")

    def test_failover_and_circuit_breaker(self) -> None:
        self.router.register_adapter(
            "local_process",
            FailingAdapter(self.router.registry.get_spec("local_process")),
        )
        sess = self.router.spawn(SandboxRequest(workload=WorkloadProfile.INTERACTIVE_AGENT))
        self.assertNotIn(sess.provider_id, ("local_process", "docker_local"))
        sess.terminate()

        events = self.router.list_audit_events(limit=10)
        actions = [e.action for e in events]
        self.assertIn("spawn_failover", actions)


if __name__ == "__main__":
    unittest.main()
