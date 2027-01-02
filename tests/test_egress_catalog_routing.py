"""Every catalog provider without deny-all support rejects untrusted deny-all work."""
from boxrouter import BoxRouter
from boxrouter.models import NoEligibleProviderError, SandboxRequest


def test_catalog_deny_all_routing():
    router = BoxRouter(allow_simulated_cloud=False, enable_ttl_reaper=False)
    try:
        specs = router.registry.list_specs(enabled_only=False)
        unsupported = [s for s in specs if s.enabled and not s.capabilities.supports_egress_policy]
        assert {"orgo", "judge0", "codapi", "piston"} <= {s.id for s in unsupported}
        decision = router.policy.evaluate(tenant_id="default", request=SandboxRequest(untrusted_code=True))
        for spec in unsupported:
            assert "egress_policy_not_enforced_by_provider" in decision.rejected_providers[spec.id], spec.id
        for spec in specs:
            if spec.enabled and spec.capabilities.supports_egress_policy:
                assert "egress_policy_not_enforced_by_provider" not in decision.rejected_providers.get(spec.id, []), spec.id

        for pid in ("orgo", "judge0", "codapi", "piston", "declaw"):
            with_error = False
            try:
                router.spawn(SandboxRequest(untrusted_code=True, allow_providers=[pid]))
            except (NoEligibleProviderError, ValueError, RuntimeError):
                with_error = True
            assert with_error, pid

        declaw = router.registry.get_spec("declaw")
        assert not declaw.enabled
        assert not declaw.capabilities.supports_egress_policy
    finally:
        router.close()
