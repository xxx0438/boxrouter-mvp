from __future__ import annotations

import os
import tempfile
import unittest
from typing import Dict, List, Optional

from fastapi.testclient import TestClient

from boxrouter.adapters.base import ProviderAdapter
from boxrouter.adapters.cloud import E2BAdapter, ModalAdapter, bind_byok_credentials
from boxrouter.client import BoxRouter
from boxrouter.models import ExecResult, IsolationLevel, PrivacyZone, SandboxRequest, SandboxState
from boxrouter.policy import EgressMode, EgressPolicy, PolicyViolationError, TenantPolicyRule
from boxrouter.profiles import EnvironmentProfile
from boxrouter.security import APIKeyManager
from boxrouter.server import create_app


class _PausableTestAdapter(ProviderAdapter):
    """Minimal in-memory adapter supporting pause/resume for REST lifecycle testing."""

    def __init__(self, spec) -> None:
        super().__init__(spec)
        self.states: Dict[str, str] = {}

    def spawn(self, request: SandboxRequest) -> str:
        sid = f"pausable_{len(self.states) + 1}"
        self.states[sid] = "running"
        return sid

    def exec(
        self,
        provider_sandbox_id: str,
        command: str,
        timeout_sec: int = 120,
        env_vars: Optional[Dict[str, str]] = None,
    ) -> ExecResult:
        return ExecResult(exit_code=0, stdout="ok\n", stderr="", duration_ms=1.0)

    def upload_file(self, provider_sandbox_id: str, remote_path: str, content: bytes) -> None:
        return None

    def download_file(self, provider_sandbox_id: str, remote_path: str) -> bytes:
        return b"ok"

    def pause(self, provider_sandbox_id: str) -> None:
        self.states[provider_sandbox_id] = "paused"

    def resume(self, provider_sandbox_id: str) -> None:
        self.states[provider_sandbox_id] = "running"

    def terminate(self, provider_sandbox_id: str) -> None:
        self.states[provider_sandbox_id] = "terminated"


class TestBusinessPlanGaps(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self._tmpdir.name, "bp_test.db")
        self.router = BoxRouter(db_path=self.db_path, enable_ttl_reaper=False)
        from tests.test_review_bb23abe_fixes import disable_catalog_egress_claims
        disable_catalog_egress_claims(self.router)

    def tearDown(self) -> None:
        self.router.close()
        self._tmpdir.cleanup()

    # --- 1. Tenant-level provider allowlists ---
    def test_tenant_policy_allowed_providers_enforced(self) -> None:
        rule = TenantPolicyRule(
            version="v2",
            allowed_providers=["local_process"],
            default_egress=EgressPolicy(mode=EgressMode.UNRESTRICTED),
        )
        self.router.policy.set_tenant_policy("tenant_a", rule)

        # local_process allowed, e2b/daytona/modal rejected by tenant allowlist
        dec = self.router.policy.evaluate(
            tenant_id="tenant_a",
            request=SandboxRequest(vcpu=1, ram_gb=1.0, timeout_sec=60),
        )
        self.assertTrue(dec.allowed)
        self.assertEqual(dec.allowed_providers, ["local_process"])
        self.assertIn("provider_not_in_tenant_allowlist", dec.rejected_providers["e2b"])

        # Requesting a provider outside tenant allowlist must be denied
        with self.assertRaises(PolicyViolationError):
            self.router.policy.enforce(
                tenant_id="tenant_a",
                request=SandboxRequest(vcpu=1, ram_gb=1.0, timeout_sec=60, allow_providers=["e2b"]),
            )

    def test_tenant_allowlist_does_not_weaken_deny_all_egress(self) -> None:
        # Even if tenant allowlists e2b, untrusted_code + deny_all must STILL reject
        # because e2b does not enforce egress policy.
        rule = TenantPolicyRule(
            version="v2",
            allowed_providers=["e2b"],
            default_egress=EgressPolicy(mode=EgressMode.DENY_ALL),
        )
        self.router.policy.set_tenant_policy("tenant_strict", rule)
        dec = self.router.policy.evaluate(
            tenant_id="tenant_strict",
            request=SandboxRequest(
                vcpu=2,
                ram_gb=4.0,
                timeout_sec=60,
                untrusted_code=True,
                min_isolation=IsolationLevel.MICROVM,
            ),
        )
        self.assertFalse(dec.allowed)
        self.assertIn("egress_policy_not_enforced_by_provider", dec.rejected_providers["e2b"])

    # --- 2. Region hard-constraint routing ---
    def test_required_regions_hard_filter(self) -> None:
        # local_process is region="local", e2b/daytona are "us-east", modal is "us-west"
        dec_local = self.router.explain_route(
            SandboxRequest(vcpu=1, ram_gb=1.0, timeout_sec=60, required_regions=["local"])
        )
        self.assertEqual(dec_local.selected_provider, "local_process")
        self.assertTrue(any("region_mismatch" in r for r in dec_local.excluded.get("e2b", [])))

        dec_none = self.router.explain_route(
            SandboxRequest(vcpu=1, ram_gb=1.0, timeout_sec=60, required_regions=["eu-central-1"])
        )
        self.assertIsNone(dec_none.selected_provider)
        self.assertTrue(any("region_mismatch" in r for r in dec_none.excluded.get("local_process", [])))

    # --- 3. Environment Profiles / Environment Contract ---
    def test_environment_profile_crud_compile_and_conformance(self) -> None:
        prof = EnvironmentProfile(
            profile_id="py312-local",
            name="Python 3.12 Local Dev",
            version="v1",
            os="linux",
            base_image="python:3.12-slim",
            runtime="python:3.12",
            tools=["python3"],
            vcpu=1,
            ram_gb=1.0,
            timeout_sec=60,
            min_isolation=IsolationLevel.PROCESS,
            required_regions=["local"],
            provider_templates={"e2b": {"e2b_template": "python-3.12-custom"}},
        )
        saved = self.router.profiles.save_profile("tenant_p", prof)
        self.assertEqual(saved.tenant_id, "tenant_p")
        loaded = self.router.profiles.get_profile("tenant_p", "py312-local")
        self.assertIsNotNone(loaded)
        self.assertEqual(loaded.name, "Python 3.12 Local Dev")
        # Isolated per tenant
        self.assertIsNone(self.router.profiles.get_profile("other_tenant", "py312-local"))

        compiled = {c.provider_id: c for c in self.router.profiles.compile_all(saved, tenant_id="tenant_p")}
        self.assertTrue(compiled["local_process"].compatible)
        self.assertFalse(compiled["e2b"].compatible)
        self.assertTrue(any("region_mismatch" in r for r in compiled["e2b"].incompatibility_reasons))
        self.assertEqual(compiled["e2b"].native_config["e2b_template"], "python-3.12-custom")

        # Real conformance check on live local_process
        conf_local = self.router.profiles.check_conformance(saved, "local_process", tenant_id="tenant_p")
        self.assertEqual(conf_local["status"], "passed")
        self.assertTrue(conf_local["passed"])
        self.assertTrue(conf_local["checks"]["exec_echo"])
        self.assertTrue(conf_local["checks"]["tools"]["python3"])

        # Honest skipped_unconfigured for cloud provider when compatible on constraints but missing credentials
        cloud_prof = EnvironmentProfile(
            profile_id="py312-cloud",
            name="Python 3.12 Cloud",
            os="linux",
            vcpu=2,
            ram_gb=4.0,
            timeout_sec=60,
            min_isolation=IsolationLevel.MICROVM,
            untrusted_code=False,
            required_regions=["us-east"],
        )
        conf_e2b = self.router.profiles.check_conformance(cloud_prof, "e2b", tenant_id="tenant_p")
        self.assertEqual(conf_e2b["status"], "skipped_unconfigured")
        self.assertFalse(conf_e2b["passed"])

        # Untrusted profile + deny_all egress must compile as incompatible across all providers
        untrusted_prof = EnvironmentProfile(
            profile_id="untrusted-locked",
            name="Untrusted Locked Down",
            os="linux",
            vcpu=2,
            ram_gb=4.0,
            timeout_sec=60,
            min_isolation=IsolationLevel.MICROVM,
            untrusted_code=True,
            egress_mode=EgressMode.DENY_ALL,
        )
        compiled_untrusted = self.router.profiles.compile_all(untrusted_prof, tenant_id="tenant_p")
        self.assertTrue(all(not c.compatible for c in compiled_untrusted))
        e2b_u = [c for c in compiled_untrusted if c.provider_id == "e2b"][0]
        self.assertIn("egress_policy_not_enforced_by_provider", e2b_u.incompatibility_reasons)

        self.assertTrue(self.router.profiles.delete_profile("tenant_p", "py312-local"))
        self.assertIsNone(self.router.profiles.get_profile("tenant_p", "py312-local"))

    # --- 4. Tenant BYOK credential vault + contextvar adapter resolution ---
    def test_tenant_byok_vault_isolation_and_adapter_resolution(self) -> None:
        meta = self.router.vault.put_provider_credential(
            tenant_id="tenant_a",
            provider_id="e2b",
            api_key="e2b_byok_secret_tenant_a_12345",
        )
        self.assertEqual(meta["provider_id"], "e2b")
        self.assertTrue(meta["active"])

        # Tenant A resolves its key; Tenant B does not
        creds_a = self.router.vault.resolve_provider_credentials("tenant_a", "e2b")
        self.assertIsNotNone(creds_a)
        self.assertEqual(creds_a["api_key"], "e2b_byok_secret_tenant_a_12345")
        self.assertIsNone(self.router.vault.resolve_provider_credentials("tenant_b", "e2b"))

        # List metadata never exposes plaintext
        listed = self.router.vault.list_provider_credentials("tenant_a")
        self.assertEqual(len(listed), 1)
        self.assertNotIn("e2b_byok_secret_tenant_a_12345", str(listed))

        # E2BAdapter resolves BYOK key inside context manager without mutating os.environ
        e2b_adapter = self.router._adapters["e2b"]
        self.assertIsInstance(e2b_adapter, E2BAdapter)
        old_env = os.environ.pop("E2B_API_KEY", None)
        try:
            self.assertEqual(e2b_adapter.api_key, "")
            with self.router._provider_credentials_context("tenant_a", "e2b") as secrets_list:
                self.assertEqual(e2b_adapter.api_key, "e2b_byok_secret_tenant_a_12345")
                self.assertIn("e2b_byok_secret_tenant_a_12345", secrets_list)
                self.assertEqual(os.environ.get("E2B_API_KEY", ""), "")
            self.assertEqual(e2b_adapter.api_key, "")
        finally:
            if old_env is not None:
                os.environ["E2B_API_KEY"] = old_env

        # Modal api_secret also resolves cleanly
        self.router.vault.put_provider_credential(
            tenant_id="tenant_a",
            provider_id="modal",
            api_key="modal_id_abc",
            api_secret="modal_sec_xyz",
        )
        modal_adapter = self.router._adapters["modal"]
        self.assertIsInstance(modal_adapter, ModalAdapter)
        with self.router._provider_credentials_context("tenant_a", "modal"):
            self.assertEqual(modal_adapter.api_key, "modal_id_abc")
            self.assertEqual(modal_adapter.api_secret, "modal_sec_xyz")

        # Revocation stops resolution
        self.assertTrue(self.router.vault.revoke_provider_credential("tenant_a", "e2b"))
        self.assertIsNone(self.router.vault.resolve_provider_credentials("tenant_a", "e2b"))

    # --- 5. REST API endpoints: pause/resume, profiles, BYOK ---
    def test_rest_pause_resume_profiles_and_byok_endpoints(self) -> None:
        key_mgr = APIKeyManager()
        k_t1, _ = key_mgr.create_key(tenant_id="t1", role="tenant")
        k_t2, _ = key_mgr.create_key(tenant_id="t2", role="tenant")
        k_admin, _ = key_mgr.create_key(tenant_id="t1", role="admin")

        app = create_app(router=self.router, key_manager=key_mgr)
        # Swap local_process adapter to pausable adapter for REST pause/resume verification
        spec = self.router.registry.get_spec("local_process")
        self.router.register_adapter("local_process", _PausableTestAdapter(spec))

        client = TestClient(app)
        h_t1 = {"X-API-Key": k_t1}
        h_t2 = {"X-API-Key": k_t2}
        h_admin = {"X-API-Key": k_admin}

        # Under default deny_all egress, new REST caller spawn is rejected with 403
        r_denied = client.post(
            "/v1/sandboxes",
            headers=h_t1,
            json={"vcpu": 1, "ram_gb": 1.0, "timeout_sec": 60, "allow_providers": ["local_process"]},
        )
        self.assertEqual(r_denied.status_code, 403, r_denied.text)

        # Admin configures unrestricted egress + tenant allowlist for t1
        r_pol = client.put(
            "/v1/policy/tenant",
            headers=h_admin,
            json={
                "version": "v2",
                "allowed_providers": ["local_process"],
                "default_egress": {"mode": "unrestricted"},
            },
        )
        self.assertEqual(r_pol.status_code, 200, r_pol.text)
        self.assertEqual(r_pol.json()["allowed_providers"], ["local_process"])

        # Spawn sandbox as t1
        r_spawn = client.post(
            "/v1/sandboxes",
            headers=h_t1,
            json={"vcpu": 1, "ram_gb": 1.0, "timeout_sec": 60, "allow_providers": ["local_process"]},
        )
        self.assertEqual(r_spawn.status_code, 200, r_spawn.text)
        sbx_id = r_spawn.json()["sandbox_id"]

        # Tenant isolation on pause/resume
        self.assertEqual(client.post(f"/v1/sandboxes/{sbx_id}/pause", headers=h_t2).status_code, 403)
        self.assertEqual(client.post(f"/v1/sandboxes/{sbx_id}/resume", headers=h_t2).status_code, 403)

        # Pause & resume as owning tenant
        r_pause = client.post(f"/v1/sandboxes/{sbx_id}/pause", headers=h_t1)
        self.assertEqual(r_pause.status_code, 200, r_pause.text)
        self.assertEqual(r_pause.json()["state"], SandboxState.PAUSED.value)

        r_resume = client.post(f"/v1/sandboxes/{sbx_id}/resume", headers=h_t1)
        self.assertEqual(r_resume.status_code, 200, r_resume.text)
        self.assertEqual(r_resume.json()["state"], SandboxState.RUNNING.value)

        # Terminate
        self.assertEqual(client.delete(f"/v1/sandboxes/{sbx_id}", headers=h_t1).status_code, 200)

        # Profiles REST CRUD + compile + spawn
        r_prof = client.post(
            "/v1/profiles",
            headers=h_t1,
            json={
                "profile_id": "rest-py",
                "name": "REST Python Profile",
                "os": "linux",
                "base_image": "python:3.12-slim",
                "runtime": "python:3.12",
                "tools": ["python3"],
                "vcpu": 1,
                "ram_gb": 1.0,
                "timeout_sec": 60,
                "required_regions": ["local"],
            },
        )
        self.assertEqual(r_prof.status_code, 201, r_prof.text)
        self.assertEqual(client.get("/v1/profiles", headers=h_t1).status_code, 200)

        r_comp = client.post("/v1/profiles/rest-py/compile", headers=h_t1, json={"provider_ids": ["local_process", "e2b"]})
        self.assertEqual(r_comp.status_code, 200, r_comp.text)
        by_pid = {p["provider_id"]: p for p in r_comp.json()["providers"]}
        self.assertTrue(by_pid["local_process"]["compatible"])
        self.assertFalse(by_pid["e2b"]["compatible"])

        r_pspawn = client.post("/v1/profiles/rest-py/spawn", headers=h_t1)
        self.assertEqual(r_pspawn.status_code, 200, r_pspawn.text)
        psbx_id = r_pspawn.json()["sandbox_id"]
        self.assertEqual(client.delete(f"/v1/sandboxes/{psbx_id}", headers=h_t1).status_code, 200)

        # BYOK REST CRUD (never leaks plaintext)
        r_byok = client.post(
            "/v1/byok/credentials",
            headers=h_t1,
            json={"provider_id": "e2b", "api_key": "e2b_rest_secret_xyz999"},
        )
        self.assertEqual(r_byok.status_code, 201, r_byok.text)
        self.assertNotIn("e2b_rest_secret_xyz999", r_byok.text)

        r_list = client.get("/v1/byok/credentials", headers=h_t1)
        self.assertEqual(r_list.status_code, 200)
        self.assertEqual(len(r_list.json()["credentials"]), 1)
        self.assertNotIn("e2b_rest_secret_xyz999", r_list.text)

        r_del = client.delete("/v1/byok/credentials/e2b", headers=h_t1)
        self.assertEqual(r_del.status_code, 200)
        self.assertTrue(r_del.json()["revoked"])


if __name__ == "__main__":
    unittest.main()
