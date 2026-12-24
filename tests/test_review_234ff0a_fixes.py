"""Fixes for the challenge review and independent verification of 234ff0a."""
from __future__ import annotations

import os
from unittest.mock import patch

import pytest

from boxrouter.client import BoxRouter
from boxrouter.models import BatchRequest, BatchTaskGroup, SandboxRequest, TaskType
from boxrouter.router import WorkloadAwareRouter, adapter_memory_pause, adapter_snapshot

CLOUD = ["e2b", "daytona", "modal"]


@pytest.fixture()
def router():
    r = BoxRouter(db_path=":memory:", allow_simulated_cloud=True, enable_ttl_reaper=False)
    try:
        yield r
    finally:
        r.close()


def cand(d, pid):
    return next(c for c in d.candidates if c.provider_id == pid)


def passing(d):
    return {d.selected_provider, *d.fallback_chain} - {None}


# 1. snapshots must be possible through the BoxRouter adapter
def test_memory_snapshot_not_placed_on_provider_whose_adapter_cannot_snapshot(router):
    d = router.explain_route(SandboxRequest(require_snapshot_memory=True, allow_providers=["e2b"]))
    assert d.selected_provider is None
    assert any(r.startswith("snapshot_not_available_through_boxrouter") for r in d.excluded["e2b"])
    with pytest.raises(Exception):
        router.spawn(SandboxRequest(require_snapshot_memory=True, allow_providers=["e2b"]))


@pytest.mark.parametrize("cap", ["snapshot_support", "supports_snapshot", "snapshot"])
def test_legacy_snapshot_capability_rejects_cloud_adapters_without_snapshot(router, cap):
    d = router.explain_route(SandboxRequest(required_capabilities=[cap], allow_providers=CLOUD))
    assert d.selected_provider is None
    for pid in CLOUD:
        assert any("adapter_snapshot_not_implemented" in r for r in d.excluded[pid]), pid
    d2 = router.explain_route(SandboxRequest(required_capabilities=[cap]))
    assert passing(d2) <= {"local_process", "docker_local"}
    assert "local_process" in passing(d2)


def test_adapter_snapshot_table_matches_real_adapter_behaviour(router):
    # Non-simulated ids: cloud adapters raise, local adapter creates a snapshot.
    for pid in CLOUD:
        with pytest.raises(NotImplementedError):
            router._adapters[pid].snapshot(pid + "_live_xyz")
        assert adapter_snapshot(router.registry.get_spec(pid))[0] is False
    assert adapter_snapshot(router.registry.get_spec("local_process"))[0] is True


# 2. legacy pause flags
REAL_KEYS = {"E2B_API_KEY": "k1", "DAYTONA_API_KEY": "k2", "MODAL_TOKEN_ID": "k3"}


@pytest.mark.parametrize("cap", ["pause_resume", "supports_pause_resume"])
def test_legacy_pause_capability_rejects_daytona(router, cap):
    # Updated 2026-12-24: with simulation on and no keys, cloud sandboxes are
    # simulated and simulated pause does not keep memory, so this check of the
    # real adapters runs with (fake) keys present and no provider is contacted.
    with patch.dict(os.environ, REAL_KEYS):
        _legacy_pause_real(router, cap)


def _legacy_pause_real(router, cap):
    d = router.explain_route(SandboxRequest(required_capabilities=[cap], allow_providers=CLOUD))
    assert d.selected_provider == "e2b"
    assert "daytona" not in d.fallback_chain
    assert any("adapter_pause_is_stop_start" in r for r in d.excluded["daytona"])
    assert "modal" not in d.fallback_chain


def test_daytona_pause_flag_agrees_with_capability_file(router):
    # Updated 2026-12-24: checked with keys present so the specs are the real
    # adapters, not simulated cloud sandboxes.
    with patch.dict(os.environ, REAL_KEYS):
        _daytona_pause_flag_real(router)


def _daytona_pause_flag_real(router):
    spec = router.registry.get_spec("daytona")
    assert spec.execution_profile["pause_resume"]["supported"] is False
    assert adapter_memory_pause(spec) == (False, "adapter_pause_is_stop_start(memory_cleared)")
    assert adapter_memory_pause(router.registry.get_spec("e2b"))[0] is True


# 3. unverified free credits
def test_unverified_catalog_credits_do_not_decide_and_basis_is_explained(router):
    req = SandboxRequest(
        allow_providers=CLOUD, prefer_self_hosted=False, timeout_sec=3600, expected_duration_sec=3600, vcpu=2, ram_gb=4.0
    )
    assert req.use_free_tier_first is True
    d = router.explain_route(req)
    costs = {pid: cand(d, pid).total_cost_usd for pid in CLOUD}
    assert all(c > 0 for c in costs.values()), costs
    assert costs["modal"] > costs["e2b"]
    assert costs[d.selected_provider] == min(costs.values())
    assert d.selected_provider in ("e2b", "daytona")
    for pid in CLOUD:
        c = cand(d, pid)
        assert c.uses_free_tier is False
        assert c.cost_breakdown["credit_note"].startswith("catalog_credit_not_applied")
        assert c.cost_breakdown["credited_cost_usd"] == 0.0  # what credit would have given
        assert c.cost_breakdown["list_cost_usd"] == c.total_cost_usd
    assert "cost basis: provider_billing_basis_list_price" in d.explanation
    assert "catalog_credit_not_applied" in d.explanation


def test_known_credit_is_applied(router):
    spec = router.registry.get_spec("modal")
    spec.execution_profile["billing"]["free_credit_evidence"] = "verified"
    d = router.explain_route(
        SandboxRequest(
            allow_providers=["modal"], prefer_self_hosted=False, timeout_sec=3600, expected_duration_sec=3600
        )
    )
    c = cand(d, "modal")
    assert c.uses_free_tier is True
    assert c.total_cost_usd == 0.0
    assert c.cost_breakdown["cost_basis"] == "billing_basis_minus_known_credit"


# 4. GPU rates
def test_modal_t4_uses_published_gpu_rate(router):
    req = SandboxRequest(gpu="T4", allow_providers=["modal"], timeout_sec=3600, expected_duration_sec=3600, vcpu=2, ram_gb=4.0)
    cost, bd = WorkloadAwareRouter.compute_total_cost(router.registry.get_spec("modal"), req, 3600)
    assert bd["gpu_hour_usd"] == pytest.approx(0.54)
    assert bd["gpu_rate_source"] == "provider_capabilities.yaml"
    assert cost == pytest.approx(0.54 + 2 * 0.070956 + 4 * 0.024012, abs=1e-6)
    d = router.explain_route(req)
    assert d.selected_provider == "modal"


# 5. recorded limits
def test_daytona_recorded_org_limit_is_enforced(router):
    d = router.explain_route(SandboxRequest(vcpu=6, ram_gb=12, allow_providers=["daytona"]))
    assert d.selected_provider is None
    assert "vcpu_exceeds_recorded_limit(6>4)" in d.excluded["daytona"]
    assert "ram_exceeds_recorded_limit(12>8)" in d.excluded["daytona"]
    ok = router.explain_route(SandboxRequest(vcpu=4, ram_gb=8, allow_providers=["daytona"]))
    assert ok.selected_provider == "daytona"
    prof = router.registry.get_spec("daytona").execution_profile
    assert prof["limits"]["variants_selectable"] is False


def test_batch_planning_enforces_recorded_limits(router):
    with patch.dict(os.environ, {"DAYTONA_API_KEY": "k"}):
        plan = router.plan_batch(
            BatchRequest(groups=[BatchTaskGroup(count=2, vcpu=6, ram_gb=12, allow_providers=["daytona"])])
        )
    assert plan.shards == []
    assert plan.unallocated_calls == 2


# batch uses scheduler billing basis
def test_batch_cost_uses_scheduler_billing_basis(router):
    from boxrouter.models import InvocationMode

    opt = router.batch_optimizer
    for pid, rate in (("daytona", 0.0504), ("modal", 0.070956)):
        spec = router.registry.get_spec(pid)
        cost, boxes = opt._mode_cost(
            spec, vcpu=2, ram_gb=4.0, active_sec_per_call=3600, call_count=1,
            mode=InvocationMode.EPHEMERAL_PER_CALL,
        )
        single, bd = WorkloadAwareRouter.compute_total_cost(spec, SandboxRequest(vcpu=2, ram_gb=4.0), 3600)
        assert bd["vcpu_hour_usd"] == rate
        assert cost == pytest.approx(single, abs=1e-6), pid
    spec = router.registry.get_spec("modal")
    cost, _ = opt._mode_cost(
        spec, vcpu=2, ram_gb=4.0, active_sec_per_call=3600, call_count=1,
        mode=InvocationMode.EPHEMERAL_PER_CALL, gpu="T4",
    )
    assert cost == pytest.approx(0.77796, abs=1e-6)


def test_batch_savings_assertion_is_meaningful(router):
    router.registry.apply_overrides({"docker_local": {"enabled": False}})
    with patch.dict(os.environ, {"E2B_API_KEY": "k1", "DAYTONA_API_KEY": "k2"}):
        plan = router.plan_batch(
            BatchRequest(groups=[BatchTaskGroup(
                group_id="untrusted_batch", task_type=TaskType.UNTRUSTED_CODE_EVAL, count=20, avg_active_sec=30
            )]),
            apply_tenant_policy=False,
        )
    assert {s.provider_id for s in plan.shards} == {"e2b"}
    assert plan.estimated_savings_pct > 40.0
    assert plan.estimated_savings_pct == pytest.approx(50.0, abs=0.1)


# expected duration
def test_expected_duration_above_timeout_is_rejected(router):
    d = router.explain_route(SandboxRequest(timeout_sec=60, expected_duration_sec=7200))
    assert d.selected_provider is None
    assert all(
        any(r.startswith("expected_duration_exceeds_timeout") and "rejected" in r for r in rs)
        for rs in d.excluded.values()
    )
    assert "rejected" in d.cost_duration_basis


def test_expected_duration_above_provider_limit_excludes_provider(router):
    # timeout within modal limit (86400) but expected above e2b limit is impossible
    # because expected > timeout is rejected first; so check the provider-limit
    # reason appears for providers whose limit is below the expected duration.
    d = router.explain_route(SandboxRequest(timeout_sec=60, expected_duration_sec=7200, allow_providers=["e2b"]))
    assert "expected_duration_exceeds_provider_limit(7200s>3600s)" in d.excluded["e2b"]
    ok = router.explain_route(SandboxRequest(timeout_sec=600, expected_duration_sec=600, allow_providers=["e2b"]))
    assert ok.selected_provider == "e2b"


# failure recovery
def test_required_failure_recovery_fails_closed_when_unknown(router):
    d = router.explain_route(SandboxRequest(required_failure_recovery="restart"))
    assert d.selected_provider is None
    for pid in ("local_process", "e2b", "daytona", "modal"):
        assert any(r.startswith("failure_recovery_unknown") for r in d.excluded[pid]), pid
    base = router.explain_route(SandboxRequest())
    assert base.selected_provider is not None


def test_required_failure_recovery_matches_declared_behaviour(router):
    spec = router.registry.get_spec("local_process")
    spec.execution_profile["failure_recovery"]["provider_behavior"] = "restart"
    d = router.explain_route(SandboxRequest(required_failure_recovery="restart"))
    assert d.selected_provider == "local_process"
    assert any(r.startswith("failure_recovery_unknown") for r in d.excluded["e2b"])


# 6. latency / reliability only filter when requested
def test_latency_and_reliability_filter_only_when_requested(router):
    req = SandboxRequest(allow_providers=["e2b", "modal"], prefer_self_hosted=False)
    d = router.explain_route(req)
    # modal starts slower (420 ms) but no latency limit was set, so it is not excluded for latency
    assert "modal" in passing(d)
    assert not any(r.startswith("startup_latency_exceeds_max") for rs in d.excluded.values() for r in rs)
