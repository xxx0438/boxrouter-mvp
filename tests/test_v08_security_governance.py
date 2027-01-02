import os
import unittest
from unittest.mock import patch
from fastapi.testclient import TestClient

from boxrouter import (
    BoxRouter,
    EgressMode,
    EgressPolicy,
    SandboxRequest,
    TenantPolicyRule,
    evaluate_egress,
)
from boxrouter.server import create_app


class TestV08SecurityGovernance(unittest.TestCase):
    # --- 5.1 Secret Vault Encryption, Injection, Rotation, Revocation & Zero Leakage ---

    def test_secret_vault_encryption_injection_revocation_and_zero_leak(self) -> None:
        router = BoxRouter(allow_simulated_cloud=False, enable_ttl_reaper=False)
        router.registry.apply_overrides({"docker_local": {"enabled": False}})
        app = create_app(
            router=router,
            api_keys={"k_a": "tenant_a:tenant", "k_b": "tenant_b:tenant"},
            run_mode="api",
        )
        client = TestClient(app)
        h_a = {"Authorization": "Bearer k_a"}
        h_b = {"Authorization": "Bearer k_b"}

        try:
            secret_val = "sk-live-super-secret-value-998877"
            r = client.post("/v1/secrets", headers=h_a, json={"name": "MY_PROVIDER_TOKEN", "value": secret_val})
            self.assertEqual(r.status_code, 201)
            sec_id = r.json()["secret_id"]
            # API response NEVER echoes plaintext secret
            self.assertNotIn(secret_val, r.text)

            # Raw SQLite row stores ciphertext, NEVER plaintext!
            row = router.store._conn.execute("SELECT ciphertext_b64 FROM secrets WHERE secret_id = ?", (sec_id,)).fetchone()
            self.assertNotIn(secret_val, row["ciphertext_b64"])

            # Runtime injection via secret_refs inside sandbox works for Tenant A
            with router.spawn(
                SandboxRequest(allow_providers=["local_process"], secret_refs=["MY_PROVIDER_TOKEN"]),
                tenant_id="tenant_a",
            ) as box:
                out = box.exec('test "$MY_PROVIDER_TOKEN" = "sk-live-super-secret-value-998877" && echo INJECTED_OK')
                self.assertEqual(out.stdout.strip(), "INJECTED_OK")

            # Verify plaintext secret NEVER leaked into audit_events or sandboxes tables
            audit_dump = str([e.model_dump() for e in router.list_audit_events(tenant_id="tenant_a", limit=50)])
            self.assertNotIn(secret_val, audit_dump)

            # Cross-tenant resolution MUST fail with PermissionError
            with self.assertRaises(PermissionError):
                router.vault.resolve_for_execution("tenant_b", [sec_id])

            # Revoke secret -> subsequent resolution MUST fail immediately
            rev = client.post(f"/v1/secrets/{sec_id}/revoke", headers=h_a)
            self.assertEqual(rev.status_code, 200)
            with self.assertRaises(PermissionError):
                router.vault.resolve_for_execution("tenant_a", [sec_id])
        finally:
            router.close()

    # --- 5.2 Network Egress Policy & SSRF / Cloud Metadata Protection ---

    def test_egress_policy_blocks_ssrf_metadata_private_nets_and_enforces_allowlist(self) -> None:
        allow_pol = EgressPolicy(
            version="v2",
            mode=EgressMode.ALLOWLIST,
            allowed_domains=["pypi.org", "github.com"],
            allowed_ports=[443],
            block_metadata_and_private=True,
        )
        # Cloud metadata endpoints & private IPs ALWAYS blocked (SSRF protection)
        self.assertFalse(evaluate_egress(allow_pol, "169.254.169.254", 80).allowed)
        self.assertEqual(evaluate_egress(allow_pol, "169.254.169.254", 80).reason, "blocked_cloud_metadata_ssrf")
        self.assertFalse(evaluate_egress(allow_pol, "metadata.google.internal", 80).allowed)
        self.assertFalse(evaluate_egress(allow_pol, "10.0.0.12", 443).allowed)
        self.assertFalse(evaluate_egress(allow_pol, "192.168.1.5", 443).allowed)
        self.assertFalse(evaluate_egress(allow_pol, "127.0.0.1", 8080).allowed)

        # Allowed domain on allowed port passes
        self.assertTrue(evaluate_egress(allow_pol, "files.pypi.org", 443).allowed)
        # Disallowed port or domain blocked
        self.assertFalse(evaluate_egress(allow_pol, "github.com", 22).allowed)
        self.assertFalse(evaluate_egress(allow_pol, "evil-exfil.example.com", 443).allowed)

        # Default deny_all blocks everything
        deny_pol = EgressPolicy(mode=EgressMode.DENY_ALL)
        self.assertFalse(evaluate_egress(deny_pol, "pypi.org", 443).allowed)

    # --- 5.3 Unified Policy Engine Dry-Run / Explain & Image Digest Pinning ---

    def test_policy_engine_digest_pinning_limits_and_audit_export(self) -> None:
        with patch.dict(os.environ, {"E2B_API_KEY": "live_k"}):
            router = BoxRouter(allow_simulated_cloud=False, enable_ttl_reaper=False)
            router.registry.apply_overrides({"docker_local": {"enabled": False}})
            from tests.test_review_bb23abe_fixes import disable_catalog_egress_claims
            disable_catalog_egress_claims(router)
            router.policy.set_tenant_policy(
                "tenant_strict",
                TenantPolicyRule(
                    version="sec-2026.1",
                    max_vcpu=4,
                    require_pinned_image_digest=True,
                    default_egress=EgressPolicy(mode=EgressMode.DENY_ALL),
                ),
            )
            app = create_app(router=router, api_keys={"k_s": "tenant_strict:tenant"}, run_mode="api")
            client = TestClient(app)
            headers = {"Authorization": "Bearer k_s"}

            try:
                # Unpinned image rejected by Policy Engine
                r_bad = client.post(
                    "/v1/policy/evaluate",
                    headers=headers,
                    json={"image": "python:3.12-slim", "vcpu": 2, "untrusted_code": True},
                )
                self.assertEqual(r_bad.status_code, 200)
                self.assertFalse(r_bad.json()["allowed"])
                self.assertTrue(any("unpinned_image_digest" in x for x in r_bad.json()["denial_reasons"]))

                # Truthful egress check: untrusted_code with DENY_ALL egress rejects providers
                # whose adapters do not enforce egress policy (e2b reports supports_egress_policy=False)
                r_no_egress = client.post(
                    "/v1/policy/evaluate",
                    headers=headers,
                    json={
                        "image": "python:3.12-slim@sha256:abcdef1234567890",
                        "vcpu": 2,
                        "untrusted_code": True,
                    },
                )
                self.assertEqual(r_no_egress.status_code, 200)
                self.assertFalse(r_no_egress.json()["allowed"])
                self.assertIn(
                    "egress_policy_not_enforced_by_provider",
                    r_no_egress.json()["rejected_providers"]["e2b"],
                )

                # Under DENY_ALL a REST caller cannot claim to be trusted (untrusted_code
                # omitted), so the pinned microvm request is refused as untrusted code.
                r_ok = client.post(
                    "/v1/policy/evaluate",
                    headers=headers,
                    json={
                        "image": "python:3.12-slim@sha256:abcdef1234567890",
                        "vcpu": 2,
                        "min_isolation": "microvm",
                    },
                )
                self.assertEqual(r_ok.status_code, 200)
                self.assertFalse(r_ok.json()["allowed"])
                self.assertNotIn("local_process", r_ok.json()["allowed_providers"])

                # Once the operator configures unrestricted egress, the same trusted
                # request with pinned digest and microvm isolation still allows E2B.
                router.policy.set_tenant_policy(
                    "tenant_strict",
                    TenantPolicyRule(
                        version="sec-2026.1",
                        max_vcpu=4,
                        require_pinned_image_digest=True,
                        default_egress=EgressPolicy(mode=EgressMode.UNRESTRICTED),
                    ),
                )
                r_ok = client.post(
                    "/v1/policy/evaluate",
                    headers=headers,
                    json={
                        "image": "python:3.12-slim@sha256:abcdef1234567890",
                        "vcpu": 2,
                        "min_isolation": "microvm",
                    },
                )
                self.assertEqual(r_ok.status_code, 200)
                self.assertTrue(r_ok.json()["allowed"])
                self.assertIn("e2b", r_ok.json()["allowed_providers"])
                self.assertNotIn("local_process", r_ok.json()["allowed_providers"])

                # Audit export returns immutable tenant-scoped events including policy_denied
                exp = client.get("/v1/audit/export", headers=headers)
                self.assertEqual(exp.status_code, 200)
                self.assertTrue(exp.json()["immutable"])
                actions = {e["action"] for e in exp.json()["events"]}
                self.assertIn("policy_denied", actions)
            finally:
                router.close()


if __name__ == "__main__":
    unittest.main()
