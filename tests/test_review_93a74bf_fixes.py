"""Fixes for the challenge review and independent verification of 93a74bf."""
from __future__ import annotations

import os
from unittest.mock import patch

import pytest

from boxrouter.batch_optimizer import paused_idle_pricing, sourced_batch_discount
from boxrouter.client import BoxRouter
from boxrouter.models import (
    BatchRequest,
    BatchTaskGroup,
    InvocationMode,
    SandboxRequest,
    TaskType,
)
from boxrouter.router import WorkloadAwareRouter, adapter_memory_pause, simulated_cloud_runtime

CLOUD = ["e2b", "daytona", "modal"]
REAL_KEYS = {"E2B_API_KEY": "k1", "DAYTONA_API_KEY": "k2", "MODAL_TOKEN_ID": "k3", "MODAL_TOKEN_SECRET": "s3"}
KEY_NAMES = ("E2B_API_KEY", "DAYTONA_API_KEY", "MODAL_TOKEN_ID", "MODAL_TOKEN_SECRET")


def no_keys():
    env = {k: v for k, v in os.environ.items() if k not in KEY_NAMES}
    return patch.dict(os.environ, env, clear=True)


@pytest.fixture()
def sim_router():
    r = BoxRouter(db_path=":memory:", allow_simulated_cloud=True, enable_ttl_reaper=False)
    r.registry.apply_overrides({"docker_local": {"enabled": False}})
    try:
        yield r
    finally:
        r.close()


@pytest.fixture()
def real_router():
    """Cloud providers with fake keys: specs describe the real adapters. Nothing is contacted."""
    with patch.dict(os.environ, REAL_KEYS):
        r = BoxRouter(db_path=":memory:", allow_simulated_cloud=False, enable_ttl_reaper=False)
        r.registry.apply_overrides({"docker_local": {"enabled": False}})
        try:
            yield r
        finally:
            r.close()


def excluded(d, pid):
    return d.excluded.get(pid, [])


# ---------------------------------------------------------------- finding 1
@pytest.mark.parametrize(
    "kw",
    [
        {"require_memory_preserving_resume": True},
        {"required_capabilities": ["pause_resume"]},
        {"required_capabilities": ["supports_pause_resume"]},
        {"required_capabilities": ["PAUSE_RESUME"]},
    ],
)
def test_simulated_e2b_does_not_satisfy_pause_requirements(sim_router, kw):
    with no_keys():
        spec = sim_router.registry.get_spec("e2b")
        assert spec.simulation is True
        assert simulated_cloud_runtime(spec) is True
        d = sim_router.explain_route(SandboxRequest(allow_providers=["e2b"], **kw))
        assert d.selected_provider is None
        assert any("simulated_cloud_pause_does_not_preserve_memory" in r for r in excluded(d, "e2b")), excluded(d, "e2b")
        d_all = sim_router.explain_route(SandboxRequest(allow_providers=CLOUD, **kw))
        assert d_all.selected_provider is None
        with pytest.raises(Exception):
            sim_router.spawn(SandboxRequest(allow_providers=["e2b"], **kw))


def test_real_e2b_keeps_its_memory_pause(real_router):
    with patch.dict(os.environ, REAL_KEYS):
        spec = real_router.registry.get_spec("e2b")
        assert spec.simulation is False
        assert adapter_memory_pause(spec) == (True, "ok")
        for kw in ({"require_memory_preserving_resume": True}, {"required_capabilities": ["pause_resume"]}):
            d = real_router.explain_route(SandboxRequest(allow_providers=CLOUD, **kw))
            assert d.selected_provider == "e2b", kw
            assert "daytona" not in d.fallback_chain
            assert excluded(d, "daytona")


def test_simulation_without_pause_requirement_still_selects_e2b(sim_router):
    with no_keys():
        d = sim_router.explain_route(SandboxRequest(allow_providers=["e2b"]))
        assert d.selected_provider == "e2b"
        assert next(c for c in d.candidates if c.provider_id == "e2b").capability_evidence.get("runtime") == "simulation"


def test_batch_planner_does_not_plan_pause_for_simulated_e2b(sim_router):
    with no_keys():
        spec = sim_router.registry.get_spec("e2b")
        modes = sim_router.batch_optimizer._valid_modes(
            spec, (InvocationMode.PAUSE_RESUME_SESSION, InvocationMode.EPHEMERAL_PER_CALL), False, 600
        )
        assert InvocationMode.PAUSE_RESUME_SESSION not in modes


# ---------------------------------------------------------------- finding 2
def _scheduler_cost(spec, vcpu, ram, seconds, gpu=None):
    cost, _ = WorkloadAwareRouter.compute_total_cost(
        spec, SandboxRequest(vcpu=vcpu, ram_gb=ram, gpu=gpu), seconds
    )
    return cost


def test_batch_job_mode_ignores_unsourced_catalog_discount(real_router):
    opt = real_router.batch_optimizer
    for pid, catalog_discount in (("daytona", 0.85), ("modal", 0.80)):
        spec = real_router.registry.get_spec(pid)
        assert spec.capabilities.supports_batch_jobs is True
        assert spec.pricing.batch_discount_multiplier == pytest.approx(catalog_discount)
        assert sourced_batch_discount(spec) == 1.0
        for seconds in (30, 600, 3600):
            batch, _ = opt._mode_cost(
                spec, vcpu=2, ram_gb=4.0, active_sec_per_call=seconds, call_count=1,
                mode=InvocationMode.BATCH_JOB,
            )
            eph, _ = opt._mode_cost(
                spec, vcpu=2, ram_gb=4.0, active_sec_per_call=seconds, call_count=1,
                mode=InvocationMode.EPHEMERAL_PER_CALL,
            )
            assert batch == pytest.approx(_scheduler_cost(spec, 2, 4.0, seconds), abs=1e-6), (pid, seconds)
            assert batch == pytest.approx(eph, abs=1e-6), (pid, seconds)
    spec = real_router.registry.get_spec("modal")
    batch, _ = opt._mode_cost(
        spec, vcpu=2, ram_gb=4.0, active_sec_per_call=3600, call_count=1,
        mode=InvocationMode.BATCH_JOB, gpu="T4",
    )
    assert batch == pytest.approx(0.77796, abs=1e-6)


def test_sourced_batch_discount_would_be_applied(real_router):
    spec = real_router.registry.get_spec("daytona").model_copy(deep=True)
    spec.execution_profile["billing"]["batch_discount_multiplier"] = 0.9
    assert sourced_batch_discount(spec) == 1.0  # value without sources is not used
    spec.execution_profile["billing"]["batch_discount_sources"] = ["example_source"]
    assert sourced_batch_discount(spec) == pytest.approx(0.9)


def test_pause_session_idle_priced_as_running_when_paused_billing_unknown(real_router):
    opt = real_router.batch_optimizer
    spec = real_router.registry.get_spec("e2b")
    assert spec.execution_profile["billing"]["paused_billing"] == "unknown"
    assert spec.pricing.pause_ram_gb_hour_usd == pytest.approx(0.0025)
    assert paused_idle_pricing(spec) == ("running", None)
    for active, idle in ((30, 3600), (60, 600), (10, 0)):
        pause, boxes = opt._mode_cost(
            spec, vcpu=2, ram_gb=4.0, active_sec_per_call=active, call_count=1,
            mode=InvocationMode.PAUSE_RESUME_SESSION, idle_sec_per_call=idle,
        )
        running = _scheduler_cost(spec, 2, 4.0, active + idle)
        assert pause == pytest.approx(running, abs=1e-6), (active, idle)
        assert boxes == 1
    # The review probe: 30 s active + 3600 s idle was $0.003055 with the catalog paused rate.
    pause, _ = opt._mode_cost(
        spec, vcpu=2, ram_gb=4.0, active_sec_per_call=30, call_count=1,
        mode=InvocationMode.PAUSE_RESUME_SESSION, idle_sec_per_call=3600,
    )
    assert pause > 0.003055 * 10


def test_sourced_paused_rate_would_be_used(real_router):
    spec = real_router.registry.get_spec("e2b").model_copy(deep=True)
    spec.execution_profile["billing"]["paused_ram_gb_hour_usd"] = 0.001
    assert paused_idle_pricing(spec) == ("running", None)  # no sources recorded
    spec.execution_profile["billing"]["paused_billing_sources"] = ["example_source"]
    assert paused_idle_pricing(spec) == ("rate", 0.001)


def test_interactive_group_mode_not_decided_by_unsourced_paused_rate(real_router):
    plan = real_router.plan_batch(
        BatchRequest(groups=[BatchTaskGroup(
            group_id="agents", task_type=TaskType.INTERACTIVE_AGENT, count=4,
            avg_active_sec=30, avg_idle_sec=3600, allow_providers=["e2b"],
        )])
    )
    assert plan.unallocated_calls == 0
    shard = plan.shards[0]
    running = _scheduler_cost(real_router.registry.get_spec("e2b"), 2, 4.0, 30 + 3600) * 4
    # Whatever mode is chosen, it is priced as if the sandbox were running while idle.
    assert shard.raw_cost_usd == pytest.approx(running, abs=1e-6)


def test_ci_batch_provider_not_decided_by_unsourced_discount(real_router):
    plan = real_router.plan_batch(
        BatchRequest(groups=[BatchTaskGroup(
            group_id="ci", task_type=TaskType.CI_BUILD_TEST, count=4, avg_active_sec=600,
            allow_providers=CLOUD,
        )])
    )
    costs = {}
    for pid in CLOUD:
        spec = real_router.registry.get_spec(pid)
        costs[pid] = _scheduler_cost(spec, 4, 8.0, 600) * 4
    for s in plan.shards:
        assert s.raw_cost_usd == pytest.approx(costs[s.provider_id], abs=1e-6)
        assert costs[s.provider_id] == pytest.approx(min(costs.values()), abs=1e-6)


# ---------------------------------------------------------------- coverage
def _plan_e2b_short(router, count, reuse=None):
    g = BatchTaskGroup(
        group_id="g1", count=count, task_type=TaskType.LIGHTWEIGHT_SCRIPT,
        avg_active_sec=2, avg_idle_sec=0, vcpu=1, ram_gb=0.5, allow_providers=["e2b"],
    )
    if reuse is not None:
        g.allow_sandbox_reuse = reuse
    return router.plan_batch(BatchRequest(groups=[g]))


def test_planner_mode_for_short_e2b_calls(real_router):
    # U-3 coverage: the planner itself (not a SQL update) decides the mode.
    # With warm-pool idle billed like ephemeral (and no unsourced +1 s), warm pool
    # ties ephemeral on CPU-seconds when per_invocation is 0 and wins on fewer
    # sandboxes. Disable reuse to assert the ephemeral path; with reuse, expect warm.
    for count in (1, 40):
        plan = _plan_e2b_short(real_router, count, reuse=False)
        assert plan.unallocated_calls == 0
        assert {s.provider_id for s in plan.shards} == {"e2b"}
        assert {s.invocation_mode for s in plan.shards} == {InvocationMode.EPHEMERAL_PER_CALL}, count
    warm = _plan_e2b_short(real_router, 40, reuse=True)
    assert {s.invocation_mode for s in warm.shards} == {InvocationMode.WARM_POOL_REUSE}
    # Self-hosted scripts are planned as warm-pool reuse.
    local = real_router.plan_batch(
        BatchRequest(groups=[BatchTaskGroup(
            group_id="scripts", task_type=TaskType.LIGHTWEIGHT_SCRIPT, count=10, avg_active_sec=4,
        )])
    )
    assert {s.provider_id for s in local.shards} == {"local_process"}
    assert {s.invocation_mode for s in local.shards} == {InvocationMode.WARM_POOL_REUSE}


def _untrusted(allow):
    return BatchRequest(groups=[BatchTaskGroup(
        group_id="u", task_type=TaskType.UNTRUSTED_CODE_EVAL, count=10, avg_active_sec=30,
        allow_providers=allow,
    )])


def test_planner_cloud_provider_choice_follows_list_price(real_router):
    # Provider-selection coverage without unverified free credits. Untrusted
    # code needs microVM isolation, so it cannot stay on local_process.
    both = real_router.plan_batch(_untrusted(["modal", "e2b"]), apply_tenant_policy=False)
    assert {s.provider_id for s in both.shards} == {"e2b"}
    assert all(s.uses_free_tier is False for s in both.shards)
    e2b_cost = _scheduler_cost(real_router.registry.get_spec("e2b"), 1, 2.0, 30) * 10
    assert both.optimized_effective_cost_usd == pytest.approx(e2b_cost, abs=1e-6)
    # Modal cannot run untrusted microVM work here; it is not silently substituted.
    modal_only = real_router.plan_batch(_untrusted(["modal"]))
    assert modal_only.shards == [] and modal_only.unallocated_calls == 10
    # Daytona's default class is a container, so it is not used for untrusted code either.
    daytona_only = real_router.plan_batch(_untrusted(["daytona"]))
    assert daytona_only.shards == [] and daytona_only.unallocated_calls == 10
    # Between Daytona and E2B for container-level CI work, list price decides.
    ci = real_router.plan_batch(BatchRequest(groups=[BatchTaskGroup(
        group_id="ci", task_type=TaskType.CI_BUILD_TEST, count=4, avg_active_sec=600,
        allow_providers=["daytona", "e2b"],
    )]))
    chosen = {s.provider_id for s in ci.shards}
    costs = {pid: _scheduler_cost(real_router.registry.get_spec(pid), 4, 8.0, 600) for pid in ("daytona", "e2b")}
    assert chosen and all(costs[p] == pytest.approx(min(costs.values()), abs=1e-6) for p in chosen), (chosen, costs)


def test_pause_resume_execution_path_runs_on_memory_preserving_provider(tmp_path):
    """Pause/resume session execution is still exercised, on E2B rather than Daytona."""
    from tests.test_v04_gate_c_parity_and_pool import TrackingBatchAndPauseAdapter

    with patch.dict(os.environ, REAL_KEYS):
        router = BoxRouter(db_path=str(tmp_path / "pause.db"), allow_simulated_cloud=False, enable_ttl_reaper=False)
        router.registry.apply_overrides({"docker_local": {"enabled": False}})
        try:
            spy = TrackingBatchAndPauseAdapter(router.registry.get_spec("e2b"))
            router.register_adapter("e2b", spy)
            group = BatchTaskGroup(
                group_id="e2b_pause", task_type=TaskType.INTERACTIVE_AGENT, count=1,
                avg_active_sec=30, avg_idle_sec=600, allow_providers=["e2b"], commands=["echo p1"],
            )
            plan = router.plan_batch(BatchRequest(groups=[group]))
            res = router.execute_batch(BatchRequest(groups=[group]))
            assert res.succeeded_commands == 1
            # Updated 2026-12-24: with paused idle time priced as running, pause/resume
            # ties ephemeral on cost, and a tie now picks ephemeral instead of
            # pause/resume (which the interactive profile lists first).
            assert plan.shards[0].invocation_mode == InvocationMode.EPHEMERAL_PER_CALL
            assert spy.pause_calls == 0
            # Pause/resume execution is still exercised when pausing is recorded to
            # save money: give E2B a sourced paused rate of 0 for this test only.
            spec = router.registry.get_spec("e2b")
            billing = spec.execution_profile["billing"]
            billing["paused_ram_gb_hour_usd"] = 0.0
            billing["paused_billing_sources"] = ["test_sourced_paused_rate"]
            try:
                plan2 = router.plan_batch(BatchRequest(groups=[group]))
                res2 = router.execute_batch(BatchRequest(groups=[group]))
            finally:
                billing.pop("paused_ram_gb_hour_usd", None)
                billing.pop("paused_billing_sources", None)
            assert plan2.shards[0].invocation_mode == InvocationMode.PAUSE_RESUME_SESSION
            assert res2.succeeded_commands == 1
            assert spy.pause_calls == 1
            assert spy.resume_calls == 1
        finally:
            router.close()
