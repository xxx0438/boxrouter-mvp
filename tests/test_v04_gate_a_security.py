import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from fastapi.testclient import TestClient

from boxrouter import (
    BoxRouter,
    IsolationLevel,
    NoEligibleProviderError,
    SandboxRequest,
)
from boxrouter.adapters.base import AdapterError
from boxrouter.server import create_app


class TestV04GateASecurity(unittest.TestCase):
    def test_default_app_disables_simulation_and_enforces_auth(self) -> None:
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("BOXROUTER_SIMULATE_CLOUD", None)
            app = create_app(db_path=":memory:", api_keys={"key_t1": "tenant_1", "key_t2": "tenant_2"})
            client = TestClient(app)

            # Health is public and confirms simulation is OFF by default
            h = client.get("/health")
            self.assertEqual(h.status_code, 200)
            self.assertFalse(h.json()["simulation_enabled"])

            # Unauthenticated /v1/* must return 401
            self.assertEqual(client.get("/v1/providers").status_code, 401)
            self.assertEqual(client.get("/v1/metrics").status_code, 401)
            self.assertEqual(client.post("/v1/sandboxes", json={}).status_code, 401)

            # Valid tenant_1 creates a job; tenant_2 gets 403 Forbidden
            # (operator-configured unrestricted egress so the trusted job is accepted)
            from boxrouter.policy import EgressMode, EgressPolicy, TenantPolicyRule

            app.state.router.policy.set_tenant_policy(
                "tenant_1", TenantPolicyRule(default_egress=EgressPolicy(mode=EgressMode.UNRESTRICTED))
            )
            r = client.post(
                "/v1/jobs",
                headers={"Authorization": "Bearer key_t1"},
                json={"groups": [{"group_id": "g", "task_type": "lightweight_script", "count": 2}]},
            )
            self.assertEqual(r.status_code, 202)
            job_id = r.json()["job_id"]

            r_own = client.get(f"/v1/jobs/{job_id}", headers={"Authorization": "Bearer key_t1"})
            self.assertEqual(r_own.status_code, 200)

            r_other = client.get(f"/v1/jobs/{job_id}", headers={"Authorization": "Bearer key_t2"})
            self.assertEqual(r_other.status_code, 403)
            app.state.router.close()

    def test_simulated_and_local_adapters_cannot_claim_microvm_or_untrusted(self) -> None:
        with patch.dict(os.environ, {}, clear=False):
            for k in ("E2B_API_KEY", "DAYTONA_API_KEY", "MODAL_TOKEN_ID"):
                os.environ.pop(k, None)
            router = BoxRouter(allow_simulated_cloud=True, enable_ttl_reaper=False)
            router.registry.apply_overrides({"docker_local": {"enabled": False}})
            try:
                # Simulated cloud providers must report simulation=True and effective_isolation=process
                e2b = router.registry.get_spec("e2b")
                self.assertTrue(e2b.simulation)
                self.assertEqual(e2b.effective_isolation(), IsolationLevel.PROCESS)

                # MicroVM request cannot be satisfied by simulated or local adapters
                with self.assertRaises(NoEligibleProviderError):
                    router.spawn(SandboxRequest(min_isolation=IsolationLevel.MICROVM))

                # Explicit untrusted_code policy rejects local_process and simulated cloud
                with self.assertRaises(NoEligibleProviderError):
                    router.spawn(SandboxRequest(untrusted_code=True))
            finally:
                router.close()

    def test_local_adapter_blocks_path_traversal_and_symlink_escape(self) -> None:
        router = BoxRouter(allow_simulated_cloud=False, enable_ttl_reaper=False)
        router.registry.apply_overrides({"docker_local": {"enabled": False}})
        try:
            with router.spawn(SandboxRequest(allow_providers=["local_process"])) as box:
                # 1. Classic ../ traversal blocked
                with self.assertRaises(AdapterError):
                    box.upload_file("/../../etc/evil.txt", b"nope")

                # 2. Symlink inside workspace pointing outside workspace blocked on read & write
                with tempfile.NamedTemporaryFile(delete=False) as outside:
                    outside.write(b"TOP_SECRET")
                    outside_path = Path(outside.name)
                try:
                    box.exec(f"ln -s {outside_path} escape_link")
                    with self.assertRaises(AdapterError):
                        box.download_file("/escape_link")
                    with self.assertRaises(AdapterError):
                        box.upload_file("/escape_link", b"overwrite_attempt")
                finally:
                    outside_path.unlink(missing_ok=True)
        finally:
            router.close()


if __name__ == "__main__":
    unittest.main()
