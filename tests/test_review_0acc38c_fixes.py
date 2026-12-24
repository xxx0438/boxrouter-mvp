"""Fixes for the challenge review and independent verification of 0acc38c.

1. Execution enforces the same isolation / untrusted-code floor as planning.
2. Warm-pool idle time is billed like ephemeral idle unless a sourced flag says
   a warm sandbox is not billed while idle.
3. Recorded warm-pool cost uses the plan's packing so estimated and measured
   agree when runtime equals planned active time.
"""
from __future__ import annotations

import os
from unittest.mock import patch

import pytest

from boxrouter.batch_optimizer import warm_pool_idle_exclusion_sourced
from boxrouter.client import BoxRouter
from boxrouter.models import (
    BatchRequest,
    BatchTaskGroup,
    ExecResult,
    InvocationMode,
    NoEligibleProviderError,
    TaskType,
)
from tests.test_v04_gate_c_parity_and_pool import TrackingBatchAndPauseAdapter

REAL_KEYS = {"E2B_API_KEY": "k1", "DAYTONA_API_KEY": "k2", "MODAL_TOKEN_ID": "k3", "MODAL_TOKEN_SECRET": "s3"}


class TimedSpy(TrackingBatchAndPauseAdapter):
    def __init__(self, spec, duration_ms):
        super().__init__(spec)
        self.duration_ms = duration_ms

    def submit_batch(self, request, commands):
        self.batch_calls += 1
        return [
            ExecResult(exit_code=0, stdout="ok", stderr="", duration_ms=self.duration_ms, command=c)
            for c in commands
        ]

    def exec(self, provider_sandbox_id, command, timeout_sec=120, env_vars=None):
        return ExecResult(
            exit_code=0, stdout="ok", stderr="", duration_ms=self.duration_ms, command=command
        )


def _router(tmp_path, name="r.db"):
    r = BoxRouter(db_path=str(tmp_path / name), allow_simulated_cloud=False, enable_ttl_reaper=False)
    r.registry.apply_overrides({"docker_local": {"enabled": False}})
    return r


def _untrusted(pid, count=4, active=600, idle=600):
    return BatchRequest(
        groups=[
            BatchTaskGroup(
                group_id="g",
                task_type=TaskType.UNTRUSTED_CODE_EVAL,
                count=count,
                avg_active_sec=active,
                avg_idle_sec=idle,
                allow_providers=[pid],
                commands=["echo a"] * count,
            )
        ]
    )


# ------------------------------------------- 1. isolation at execution
@pytest.mark.parametrize("pid", ["daytona", "modal"])
def test_plan_batch_leaves_untrusted_unallocated_on_weak_isolation(tmp_path, pid):
    with patch.dict(os.environ, REAL_KEYS):
        r = _router(tmp_path, f"plan_{pid}.db")
        try:
            plan = r.plan_batch(_untrusted(pid))
            assert plan.shards == []
            assert plan.unallocated_calls == 4
        finally:
            r.close()


@pytest.mark.parametrize("pid", ["daytona", "modal"])
def test_submit_job_rejects_untrusted_on_provider_planning_would_exclude(tmp_path, pid):
    with patch.dict(os.environ, REAL_KEYS):
        r = _router(tmp_path, f"sub_{pid}.db")
        try:
            spy = TimedSpy(r.registry.get_spec(pid), 600_000.0)
            r.register_adapter(pid, spy)
            with pytest.raises(NoEligibleProviderError):
                r.submit_job(_untrusted(pid))
            assert spy.batch_calls == 0
        finally:
            r.close()


@pytest.mark.parametrize("pid", ["daytona", "modal"])
def test_execute_batch_rejects_untrusted_on_provider_planning_would_exclude(tmp_path, pid):
    with patch.dict(os.environ, REAL_KEYS):
        r = _router(tmp_path, f"ex_{pid}.db")
        try:
            spy = TimedSpy(r.registry.get_spec(pid), 600_000.0)
            r.register_adapter(pid, spy)
            with pytest.raises(NoEligibleProviderError):
                r.execute_batch(_untrusted(pid))
            assert spy.batch_calls == 0
        finally:
            r.close()


def test_submit_job_still_runs_untrusted_on_e2b_microvm(tmp_path):
    with patch.dict(os.environ, REAL_KEYS):
        r = _router(tmp_path, "e2b_ok.db")
        try:
            spy = TimedSpy(r.registry.get_spec("e2b"), 600_000.0)
            r.register_adapter("e2b", spy)
            # plan_batch accepts e2b for untrusted; submit_job must too.
            plan = r.plan_batch(_untrusted("e2b"))
            assert plan.unallocated_calls == 0
            assert {s.provider_id for s in plan.shards} == {"e2b"}
            job = r.submit_job(_untrusted("e2b"))
            assert job.total_tasks == 4
            assert all(t.provider_id == "e2b" for t in r.store.list_tasks(job.job_id, limit=10))
        finally:
            r.close()


# ------------------------------------------- 2. warm-pool idle pricing
def test_warm_pool_idle_priced_like_ephemeral_without_source(tmp_path):
    with patch.dict(os.environ, REAL_KEYS):
        r = _router(tmp_path, "warm_idle.db")
        try:
            opt = r.batch_optimizer
            for pid in ("daytona", "e2b", "modal"):
                spec = r.registry.get_spec(pid)
                assert warm_pool_idle_exclusion_sourced(spec) is False
                warm, _ = opt._mode_cost(
                    spec,
                    vcpu=4,
                    ram_gb=8.0,
                    active_sec_per_call=600,
                    call_count=4,
                    mode=InvocationMode.WARM_POOL_REUSE,
                    idle_sec_per_call=600,
                    calls_per_reused_sandbox=10,
                )
                eph, _ = opt._mode_cost(
                    spec,
                    vcpu=4,
                    ram_gb=8.0,
                    active_sec_per_call=600,
                    call_count=4,
                    mode=InvocationMode.EPHEMERAL_PER_CALL,
                    idle_sec_per_call=600,
                )
                # Same CPU-seconds when pack fits one sandbox and per_invocation is 0.
                assert warm == pytest.approx(eph)
            # Daytona CI group with idle is no longer ~half price via unsourced exclusion.
            group = BatchTaskGroup(
                group_id="g",
                task_type=TaskType.CI_BUILD_TEST,
                count=4,
                avg_active_sec=600,
                avg_idle_sec=600,
                allow_providers=["daytona"],
            )
            plan = r.plan_batch(BatchRequest(groups=[group]))
            assert plan.shards
            assert plan.shards[0].raw_cost_usd == pytest.approx(0.4416)
        finally:
            r.close()


def test_warm_pool_idle_exclusion_honours_sourced_flag(tmp_path):
    with patch.dict(os.environ, REAL_KEYS):
        r = _router(tmp_path, "warm_src.db")
        try:
            spec = r.registry.get_spec("daytona")
            billing = spec.execution_profile["billing"]
            billing["warm_pool_idle_not_billed"] = True
            billing["warm_pool_idle_not_billed_sources"] = ["test_sourced_warm_idle"]
            assert warm_pool_idle_exclusion_sourced(spec) is True
            warm, _ = r.batch_optimizer._mode_cost(
                spec,
                vcpu=4,
                ram_gb=8.0,
                active_sec_per_call=600,
                call_count=4,
                mode=InvocationMode.WARM_POOL_REUSE,
                idle_sec_per_call=600,
                calls_per_reused_sandbox=10,
            )
            # Active only for 4*600 s in one sandbox.
            assert warm == pytest.approx(0.2208)
        finally:
            r.close()


# ------------------------------------------- 3. warm-pool packing in recorded cost
def test_recorded_warm_pool_cost_matches_plan_packing(tmp_path):
    """Partly filled sandboxes: estimated and measured agree when runtime matches plan."""
    with patch.dict(os.environ, REAL_KEYS):
        r = _router(tmp_path, "pack.db")
        try:
            spy = TimedSpy(r.registry.get_spec("daytona"), 600_000.0)
            r.register_adapter("daytona", spy)
            group = BatchTaskGroup(
                group_id="g",
                task_type=TaskType.CI_BUILD_TEST,
                count=7,
                avg_active_sec=600,
                avg_idle_sec=0,
                calls_per_reused_sandbox=3,
                allow_providers=["daytona"],
                commands=["echo a"] * 7,
            )
            req = BatchRequest(groups=[group])
            plan = r.plan_batch(req)
            assert plan.shards
            assert plan.shards[0].invocation_mode == InvocationMode.WARM_POOL_REUSE
            assert plan.shards[0].sandboxes_needed == 3
            res = r.execute_batch(req)
            tasks = r.store.list_tasks(res.job_id, limit=100)
            assert len(tasks) == 7
            for t in tasks:
                assert t.estimated_cost_usd == pytest.approx(t.measured_cost_usd or 0.0, abs=2e-6)
            est = round(sum(t.estimated_cost_usd for t in tasks), 6)
            meas = round(sum(t.measured_cost_usd or 0.0 for t in tasks), 6)
            assert est == pytest.approx(plan.shards[0].effective_cost_usd, abs=2e-6)
            assert meas == pytest.approx(est, abs=2e-6)
            # Per-task values that previously diverged (0.055318 vs 0.055292) now match.
            assert tasks[0].estimated_cost_usd == pytest.approx(tasks[0].measured_cost_usd or 0.0, abs=1e-9)
        finally:
            r.close()


def test_terminate_uses_sourced_billing_basis(tmp_path):
    with patch.dict(os.environ, REAL_KEYS):
        r = _router(tmp_path, "term.db")
        try:
            from boxrouter.models import SandboxRequest, WorkloadProfile
            from tests.test_v04_gate_c_parity_and_pool import TrackingBatchAndPauseAdapter

            spy = TrackingBatchAndPauseAdapter(r.registry.get_spec("e2b"))
            r.register_adapter("e2b", spy)
            box = r.spawn(
                SandboxRequest(
                    workload=WorkloadProfile.COST_OPTIMIZED,
                    vcpu=4,
                    ram_gb=8.0,
                    timeout_sec=10,
                    allow_providers=["e2b"],
                )
            )
            # Force a short elapsed window by terminating immediately; cost uses
            # measured elapsed with sourced rates (no catalog 30 s minimum / fee).
            rec = r.terminate(box.sandbox_id)
            # Sourced 2 s at 4/8 is about 0.000184; catalog was 0.00426.
            assert rec.actual_cost_usd is not None
            assert rec.actual_cost_usd < 0.001
        finally:
            r.close()
