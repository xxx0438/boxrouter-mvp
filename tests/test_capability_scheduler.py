"""Capability scheduler: hard filters (security, latency, reliability), then lowest total cost."""
from __future__ import annotations

import os
from unittest.mock import patch

import pytest

from boxrouter.client import BoxRouter
from boxrouter.models import IsolationLevel, RoutingStrategy, SandboxRequest, TaskType
from boxrouter.registry import ProviderRegistry, load_capability_profiles
from boxrouter.router import WorkloadAwareRouter


@pytest.fixture()
def router():
    r = BoxRouter(db_path=":memory:", allow_simulated_cloud=False, enable_ttl_reaper=False)
    try:
        yield r
    finally:
        r.close()


def cand(decision, pid):
    return next(c for c in decision.candidates if c.provider_id == pid)


CLOUD = ["e2b", "daytona", "modal"]


def test_profiles_loaded_with_sources_and_evidence():
    profiles = load_capability_profiles()
    assert set(profiles) >= {"local_process", "docker_local", "e2b", "daytona", "modal"}
    sources = profiles["e2b"]["_sources"]
    assert sources["sandbox_sdk_capabilities"]["license"] == "MIT"
    assert sources["computesdk_providers"]["license"] == "MIT"
    for pid in CLOUD:
        prof = profiles[pid]
        assert prof["evidence_default"] == "declared"
        for key in ("isolation", "filesystem", "pause_resume", "snapshot", "failure_recovery", "billing"):
            assert key in prof, (pid, key)
    # resume semantics differ: E2B keeps memory, Daytona default class and Modal do not
    assert profiles["e2b"]["pause_resume"]["on_resume"]["memory"] == "yes"
    assert profiles["daytona"]["pause_resume"]["on_resume"]["memory"] == "no"
    assert profiles["modal"]["filesystem"]["survives_stop"] == "no"
    reg = ProviderRegistry()
    assert reg.get_spec("daytona").isolation.value == "container"
    assert reg.get_spec("e2b").execution_profile["snapshot"]["captures"]["memory"] == "yes"


def test_default_request_picks_lowest_cost_passing_provider(router):
    d = router.explain_route(SandboxRequest())
    assert d.selection_rule == "hard_filters_then_lowest_total_cost"
    assert d.selected_provider == "local_process"
    assert "docker_local" in d.excluded  # no docker runtime on this host or unhealthy


def test_latency_is_hard_filter_not_weight(router):
    req = SandboxRequest(
        min_isolation=IsolationLevel.GVISOR,
        use_free_tier_first=False,
        expected_duration_sec=60,
    )
    base = router.explain_route(req)
    assert base.selected_provider == "microsandbox"
    assert "e2b" in base.fallback_chain or "modal" in base.fallback_chain
    # Modal is slower to start (420 ms declared). With a 200 ms startup limit it is
    # excluded even though no score could trade it back in.
    req2 = req.model_copy(deep=True)
    req2.max_startup_latency_ms = 200
    d = router.explain_route(req2)
    assert d.selected_provider == "e2b"
    assert any(r.startswith("startup_latency_exceeds_max") for r in d.excluded["modal"])
    assert any(r.startswith("startup_latency_exceeds_max") for r in d.excluded["fly_sprites"])
    # A limit below every provider leaves nothing selected.
    req3 = req.model_copy(deep=True)
    req3.max_startup_latency_ms = 10
    d3 = router.explain_route(req3)
    assert d3.selected_provider is None
    assert "startup_latency_exceeds_max" in " ".join(d3.excluded["e2b"])


def test_reliability_is_hard_filter(router):
    req = SandboxRequest(allow_providers=CLOUD, use_free_tier_first=False, prefer_self_hosted=False)
    d = router.explain_route(req)
    assert d.selected_provider is not None
    req.min_reliability = 0.9993  # only modal declares 0.9995
    d = router.explain_route(req)
    assert d.selected_provider == "modal"
    for pid in ("e2b", "daytona"):
        assert any(r.startswith("reliability_below_min") for r in d.excluded[pid])


def test_lowest_total_cost_among_passing_and_reasons_for_others(router):
    req = SandboxRequest(
        min_isolation=IsolationLevel.GVISOR,
        use_free_tier_first=False,
        expected_duration_sec=600,
        vcpu=2,
        ram_gb=4.0,
    )
    d = router.explain_route(req)
    passing = [c for c in d.candidates if c.passed_hard_filters]
    assert {"e2b", "modal"} <= {c.provider_id for c in passing}
    costs = {c.provider_id: c.total_cost_usd for c in passing}
    assert d.selected_provider == min(costs, key=costs.get)
    # published per-second rates: e2b 2*0.0504 + 4*0.0162 = 0.1656/h -> 0.0276 for 600 s
    assert costs["e2b"] == pytest.approx(0.1656 * 600 / 3600, abs=1e-7)
    # modal sandbox rates: 2*0.070956 + 4*0.024012 = 0.23796/h
    assert costs["modal"] == pytest.approx(0.23796 * 600 / 3600, abs=1e-7)
    assert cand(d, "e2b").cost_breakdown["rate_source"] == "provider_capabilities.yaml"
    assert any(r.startswith("higher_total_cost") for r in d.excluded["modal"])
    assert any(r.startswith("isolation_below_min") for r in d.excluded["daytona"])
    assert "Excluded:" in d.explanation
    assert d.cost_duration_basis == "expected_duration_sec"


def test_billing_minimum_and_unit_round_up(router):
    spec = router.registry.get_spec("e2b").model_copy(deep=True)
    spec.pricing.min_billable_sec = 30
    spec.execution_profile = dict(spec.execution_profile)
    billing = dict(spec.execution_profile.get("billing", {}))
    billing["min_billable_sec"] = 30
    billing["billing_unit_sec"] = 60
    spec.execution_profile["billing"] = billing
    req = SandboxRequest(vcpu=1, ram_gb=1.0)
    cost, bd = WorkloadAwareRouter.compute_total_cost(spec, req, 5)
    assert bd["billable_sec"] == 60
    hourly = 0.0504 + 0.0162
    assert cost == pytest.approx(hourly * 60 / 3600, abs=1e-7)
    cost2, bd2 = WorkloadAwareRouter.compute_total_cost(spec, req, 61)
    assert bd2["billable_sec"] == 120


def test_expected_duration_changes_cost_basis(router):
    req = SandboxRequest(allow_providers=["e2b"], use_free_tier_first=False, timeout_sec=600)
    d = router.explain_route(req)
    assert d.cost_duration_basis.startswith("timeout_sec_upper_bound")
    req.expected_duration_sec = 60
    d2 = router.explain_route(req)
    assert d2.cost_duration_basis == "expected_duration_sec"
    assert cand(d2, "e2b").total_cost_usd == pytest.approx(cand(d, "e2b").total_cost_usd / 10, abs=1e-7)


@pytest.mark.parametrize("docker_available", [False, True])
def test_memory_preserving_resume_requirement(router, docker_available):
    # Fixed 2026-12-25: docker_local (docker pause freezes memory) also satisfies
    # memory-preserving resume and is self-hosted, so it is the lowest-cost choice
    # on hosts with a working Docker daemon (e.g. GitHub runners). Pin the Docker
    # probe so the expectation is explicit for both kinds of host.
    req = SandboxRequest(require_memory_preserving_resume=True, use_free_tier_first=False)
    with patch.object(router.registry, "docker_runtime_available", return_value=docker_available):
        d = router.explain_route(req)
    if docker_available:
        assert d.selected_provider == "docker_local"
        assert "e2b" in [d.selected_provider] + d.fallback_chain
    else:
        assert d.selected_provider == "e2b"
        assert "docker_local" in d.excluded
    assert "resume_does_not_preserve_memory(memory=no)" in d.excluded["daytona"]
    assert "resume_does_not_preserve_memory(memory=no)" in d.excluded["modal"]
    assert "resume_does_not_preserve_memory(memory=no)" in d.excluded["local_process"]


def test_filesystem_persistence_requirement(router):
    req = SandboxRequest(require_filesystem_persistence=True, allow_providers=CLOUD, use_free_tier_first=False)
    d = router.explain_route(req)
    assert set([d.selected_provider] + d.fallback_chain) == {"e2b", "daytona"}
    assert "filesystem_not_persistent_across_stop(no)" in d.excluded["modal"]


def test_snapshot_memory_requirement(router):
    req = SandboxRequest(require_snapshot_memory=True, allow_providers=CLOUD, use_free_tier_first=False)
    d = router.explain_route(req)
    # Updated 2026-12-24: E2B offers memory snapshots, but the BoxRouter E2B
    # adapter cannot take snapshots, so no cloud provider can satisfy this.
    assert d.selected_provider is None
    assert any(r.startswith("snapshot_not_available_through_boxrouter") for r in d.excluded["e2b"])
    assert any(r.startswith("snapshot_does_not_capture_memory") for r in d.excluded["daytona"])
    assert any(r.startswith("snapshot_does_not_capture_memory") for r in d.excluded["modal"])


def test_require_measured_capabilities_rejects_declared_only(router):
    d = router.explain_route(SandboxRequest(require_measured_capabilities=True))
    assert d.selected_provider is None
    assert all(any(r.startswith("capabilities_not_measured") for r in rs) for rs in d.excluded.values())


def test_routing_strategy_cannot_override_hard_filters(router):
    for strat in RoutingStrategy:
        req = SandboxRequest(
            routing_strategy=strat,
            min_isolation=IsolationLevel.GVISOR,
            max_startup_latency_ms=200,
            use_free_tier_first=False,
        )
        d = router.explain_route(req)
        assert d.selected_provider in {"e2b", "fly_sprites", "vercel", "beam"}, strat
        assert "modal" not in d.fallback_chain


def test_security_filters_still_apply(router):
    # Default tenant deny_all: untrusted microVM work may use a provider that enforces deny-all.
    d = router.explain_route(SandboxRequest(untrusted_code=True, min_isolation=IsolationLevel.MICROVM))
    assert d.selected_provider in {"e2b", "vercel", "microsandbox", "instabox", "novita", "freestyle", "hopx", "superserve"}
    # Low-level route still reports the untrusted-code capability filter.
    d2 = router.router.route(SandboxRequest(untrusted_code=True, min_isolation=IsolationLevel.MICROVM))
    assert "untrusted_code_policy_rejected" in d2.excluded["local_process"]


def test_probe_reports_missing_credentials_without_contact(monkeypatch):
    from boxrouter import provider_probe

    for names in provider_probe.PROVIDER_CREDENTIALS.values():
        for n in names:
            monkeypatch.delenv(n, raising=False)
    called = []
    monkeypatch.setitem(provider_probe.PROBES, "e2b", lambda: called.append("e2b"))
    res = provider_probe.run()
    assert called == []
    for pid, entry in res["providers"].items():
        assert entry["contacted"] is False
        assert entry["measured"] is None
        assert entry["missing_credentials"]
    assert "E2B_API_KEY" in res["providers"]["e2b"]["missing_credentials"]
    assert set(res["providers"]["modal"]["missing_credentials"]) == {"MODAL_TOKEN_ID", "MODAL_TOKEN_SECRET"}
