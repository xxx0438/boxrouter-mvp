"""Fixes for the challenge review and independent verification of f25f033.

Recorded executed cost uses the planner's sourced billing basis, pause/resume
does not win a cost tie against ephemeral, and batch-job idle time is priced
like ephemeral idle time unless a source says otherwise.
"""
from __future__ import annotations

import os
from unittest.mock import patch

import pytest

from boxrouter.batch_optimizer import batch_idle_exclusion_sourced
from boxrouter.client import BoxRouter
from boxrouter.models import (
    BatchRequest,
    BatchTaskGroup,
    ExecResult,
    InvocationMode,
    SandboxRequest,
    TaskType,
)
from boxrouter.router import WorkloadAwareRouter
from tests.test_v04_gate_c_parity_and_pool import TrackingBatchAndPauseAdapter

REAL_KEYS = {"E2B_API_KEY": "k1", "DAYTONA_API_KEY": "k2", "MODAL_TOKEN_ID": "k3", "MODAL_TOKEN_SECRET": "s3"}


class TimedSpy(TrackingBatchAndPauseAdapter):
    """Spy adapter whose exec and submit_batch report a fixed runtime."""

    def __init__(self, spec, duration_ms):
        super().__init__(spec)
        self.duration_ms = duration_ms

    def submit_batch(self, request, commands):
        self.batch_calls += 1
        return [ExecResult(exit_code=0, stdout="ok", stderr="", duration_ms=self.duration_ms, command=c) for c in commands]

    def exec(self, provider_sandbox_id, command, timeout_sec=120, env_vars=None):
        return ExecResult(exit_code=0, stdout="ok", stderr="", duration_ms=self.duration_ms, command=command)


def _router(tmp_path, name="r.db"):
    r = BoxRouter(db_path=str(tmp_path / name), allow_simulated_cloud=False, enable_ttl_reaper=False)
    r.registry.apply_overrides({"docker_local": {"enabled": False}})
    return r


def _run(tmp_path, pid, task_type, count, active, idle, runtime_sec, name="r.db", mutate=None, allow_reuse=None):
    with patch.dict(os.environ, REAL_KEYS):
        r = _router(tmp_path, name)
        try:
            spy = TimedSpy(r.registry.get_spec(pid), runtime_sec * 1000.0)
            r.register_adapter(pid, spy)
            if mutate is not None:
                mutate(r.registry.get_spec(pid))
            group = BatchTaskGroup(
                group_id="g", task_type=task_type, count=count, avg_active_sec=active, avg_idle_sec=idle,
                allow_providers=[pid], commands=["echo a"] * count,
                allow_sandbox_reuse=allow_reuse,
            )
            req = BatchRequest(groups=[group])
            plan = r.plan_batch(req)
            res = r.execute_batch(req)
            job_id = res.job_id
            tasks = r.store.list_tasks(job_id, limit=1000)
            finops = r.store._conn.execute(
                "SELECT provider_id, estimated_cost_usd, runtime_calculated_cost_usd FROM finops_cost_records"
            ).fetchall()
            spec = r.registry.get_spec(pid)
            catalog = spec.pricing
            return {
                "plan": plan,
                "res": res,
                "tasks": tasks,
                "finops": [tuple(x) for x in finops],
                "spy": spy,
                "catalog_discount": catalog.batch_discount_multiplier,
                "spec_pricing": (catalog.min_billable_sec, catalog.per_invocation_usd),
            }
        finally:
            r.close()


def _sums(out):
    est = round(sum(t.estimated_cost_usd for t in out["tasks"]), 6)
    meas = round(sum(t.measured_cost_usd or 0.0 for t in out["tasks"]), 6)
    return est, meas


# ------------------------------------------------ recorded cost on sourced basis
@pytest.mark.parametrize(
    "pid, runtime, planned",
    [
        ("daytona", 600, 0.2208),
        ("daytona", 2, 0.000736),  # catalog 15 s minimum previously inflated this
        ("modal", 600, 0.31728),
    ],
)
def test_recorded_batch_job_cost_matches_planned_sourced_cost(tmp_path, pid, runtime, planned):
    out = _run(tmp_path, pid, TaskType.CI_BUILD_TEST, 4, runtime, 0, runtime, allow_reuse=False)
    assert out["res"].succeeded_commands == 4
    assert all(t.invocation_mode == InvocationMode.BATCH_JOB for t in out["tasks"])
    assert out["spy"].batch_calls == 1
    assert out["plan"].shards[0].raw_cost_usd == pytest.approx(planned)
    est, meas = _sums(out)
    assert est == pytest.approx(planned)
    assert meas == pytest.approx(planned)
    assert out["res"].measured_total_cost_usd == pytest.approx(planned)
    for t in out["tasks"]:
        assert t.measured_cost_usd == pytest.approx(t.estimated_cost_usd)
    batch_rows = [row for row in out["finops"] if row[0] == pid]
    assert batch_rows
    assert round(sum(row[2] for row in batch_rows), 6) == pytest.approx(planned)


def test_short_daytona_batch_no_longer_uses_catalog_minimum(tmp_path):
    out = _run(tmp_path, "daytona", TaskType.CI_BUILD_TEST, 4, 2, 0, 2, allow_reuse=False)
    assert out["spec_pricing"][0] == 15  # catalog still says 15 s, but it is not used
    _, meas = _sums(out)
    # sourced: 2 s * (4 * 0.0504 + 8 * 0.0162) / 3600 = 0.000184 per call
    assert meas == pytest.approx(0.000736)
    assert meas < 0.001416  # old recorded value with catalog minimum and discount


def test_recorded_e2b_ephemeral_cost_has_no_catalog_invocation_fee(tmp_path):
    out = _run(tmp_path, "e2b", TaskType.CI_BUILD_TEST, 4, 600, 0, 600, allow_reuse=False)
    assert all(t.invocation_mode == InvocationMode.EPHEMERAL_PER_CALL for t in out["tasks"])
    assert out["spec_pricing"][1] == pytest.approx(0.0015)  # catalog fee still present, unused
    est, meas = _sums(out)
    assert est == pytest.approx(0.2208)
    assert meas == pytest.approx(0.2208)


def test_recorded_e2b_short_call_has_no_catalog_minimum_or_fee(tmp_path):
    out = _run(tmp_path, "e2b", TaskType.LIGHTWEIGHT_SCRIPT, 10, 4, 0, 4)
    est, meas = _sums(out)
    assert meas == pytest.approx(est)
    assert meas == pytest.approx(out["plan"].shards[0].raw_cost_usd)


def test_recorded_pause_resume_cost_prices_paused_idle_like_planning(tmp_path):
    def sourced_paused_zero(spec):
        # Test-only sourced paused rate so pausing is cheaper and gets planned.
        spec.execution_profile["billing"]["paused_ram_gb_hour_usd"] = 0.0
        spec.execution_profile["billing"]["paused_billing_sources"] = ["test_sourced_paused_rate"]

    out = _run(tmp_path, "e2b", TaskType.INTERACTIVE_AGENT, 2, 600, 600, 600, mutate=sourced_paused_zero)
    assert all(t.invocation_mode == InvocationMode.PAUSE_RESUME_SESSION for t in out["tasks"])
    assert out["spy"].pause_calls == 2
    est, meas = _sums(out)
    assert est == pytest.approx(0.0552)  # 600 s active, paused idle at the sourced 0 rate
    assert meas == pytest.approx(est)


def test_recorded_cost_includes_idle_priced_as_running_for_ephemeral(tmp_path):
    out = _run(tmp_path, "e2b", TaskType.INTERACTIVE_AGENT, 4, 30, 600, 30)
    assert all(t.invocation_mode == InvocationMode.EPHEMERAL_PER_CALL for t in out["tasks"])
    est, meas = _sums(out)
    assert est == pytest.approx(0.11592)
    assert meas == pytest.approx(0.11592)


def test_recorded_batch_job_cost_includes_idle_like_ephemeral(tmp_path):
    # Daytona supports batch_job; disable reuse so warm_pool cannot win the idle-cost tie.
    with patch.dict(os.environ, REAL_KEYS):
        r = _router(tmp_path, "batch_idle.db")
        try:
            spy = TimedSpy(r.registry.get_spec("daytona"), 600_000.0)
            r.register_adapter("daytona", spy)
            group = BatchTaskGroup(
                group_id="g",
                task_type=TaskType.CI_BUILD_TEST,
                count=4,
                avg_active_sec=600,
                avg_idle_sec=600,
                allow_sandbox_reuse=False,
                allow_providers=["daytona"],
                commands=["echo a"] * 4,
            )
            req = BatchRequest(groups=[group])
            plan = r.plan_batch(req)
            assert plan.shards[0].invocation_mode == InvocationMode.BATCH_JOB
            res = r.execute_batch(req)
            tasks = r.store.list_tasks(res.job_id, limit=10)
            assert all(t.invocation_mode == InvocationMode.BATCH_JOB for t in tasks)
            est = round(sum(t.estimated_cost_usd for t in tasks), 6)
            meas = round(sum(t.measured_cost_usd or 0.0 for t in tasks), 6)
            assert est == pytest.approx(0.4416)  # active + idle, 1200 s per call at 4 vCPU / 8 GiB
            assert meas == pytest.approx(0.4416)
        finally:
            r.close()


def test_recorded_warm_pool_cost_matches_plan_on_sourced_basis(tmp_path):
    out = _run(tmp_path, "e2b", TaskType.CI_BUILD_TEST, 4, 600, 600, 600, allow_reuse=True)
    # Idle is billed like ephemeral; warm ties ephemeral/batch on CPU-seconds and wins
    # on fewer sandboxes. Planned and recorded cost include the 600 s idle.
    assert all(t.invocation_mode == InvocationMode.WARM_POOL_REUSE for t in out["tasks"])
    est, meas = _sums(out)
    assert est == pytest.approx(0.4416)
    assert meas == pytest.approx(est, abs=2e-6)


def test_single_task_batch_path_records_sourced_cost(tmp_path):
    """A BATCH_JOB task claimed on its own goes through the single-task batch path."""
    with patch.dict(os.environ, REAL_KEYS):
        r = _router(tmp_path, "single.db")
        try:
            spy = TimedSpy(r.registry.get_spec("daytona"), 600_000.0)
            r.register_adapter("daytona", spy)
            group = BatchTaskGroup(
                group_id="g", task_type=TaskType.CI_BUILD_TEST, count=1, avg_active_sec=600,
                allow_providers=["daytona"], commands=["echo a"],
                allow_sandbox_reuse=False,
            )
            job = r.submit_job(BatchRequest(groups=[group]))
            claimed = r.store.claim_next_task(worker_id="w_single", allowed_providers=None)
            assert claimed is not None and claimed.invocation_mode == InvocationMode.BATCH_JOB
            r.scheduler._execute_claimed_task(claimed, worker_id="w_single", use_warm_pool=False)
            tasks = r.store.list_tasks(job.job_id, limit=10)
            assert tasks[0].measured_cost_usd == pytest.approx(0.0552)
            assert tasks[0].estimated_cost_usd == pytest.approx(0.0552)
        finally:
            r.close()


# ------------------------------------------------------------- low: tie on cost
def test_pause_resume_does_not_win_cost_tie_against_ephemeral(tmp_path):
    with patch.dict(os.environ, REAL_KEYS):
        r = _router(tmp_path, "tie.db")
        try:
            group = BatchTaskGroup(
                group_id="g", task_type=TaskType.INTERACTIVE_AGENT, count=4, avg_active_sec=30,
                avg_idle_sec=600, allow_providers=["e2b"],
            )
            plan = r.plan_batch(BatchRequest(groups=[group]))
            opt = r.batch_optimizer
            spec = r.registry.get_spec("e2b")
            pause, _ = opt._mode_cost(spec, vcpu=2, ram_gb=4.0, active_sec_per_call=30, call_count=4,
                                      mode=InvocationMode.PAUSE_RESUME_SESSION, idle_sec_per_call=600)
            eph, _ = opt._mode_cost(spec, vcpu=2, ram_gb=4.0, active_sec_per_call=30, call_count=4,
                                    mode=InvocationMode.EPHEMERAL_PER_CALL, idle_sec_per_call=600)
            assert pause == pytest.approx(eph)
            assert plan.shards[0].invocation_mode == InvocationMode.EPHEMERAL_PER_CALL
        finally:
            r.close()


def test_pause_resume_still_chosen_when_it_saves_on_sourced_basis(tmp_path):
    with patch.dict(os.environ, REAL_KEYS):
        r = _router(tmp_path, "save.db")
        try:
            billing = r.registry.get_spec("e2b").execution_profile["billing"]
            billing["paused_ram_gb_hour_usd"] = 0.0
            billing["paused_billing_sources"] = ["test_sourced_paused_rate"]
            group = BatchTaskGroup(
                group_id="g", task_type=TaskType.INTERACTIVE_AGENT, count=4, avg_active_sec=30,
                avg_idle_sec=600, allow_providers=["e2b"],
            )
            plan = r.plan_batch(BatchRequest(groups=[group]))
            assert plan.shards[0].invocation_mode == InvocationMode.PAUSE_RESUME_SESSION
        finally:
            r.close()


# ------------------------------------------- low: batch-job idle time unsourced
def test_batch_idle_exclusion_is_not_sourced_for_cloud_providers(tmp_path):
    with patch.dict(os.environ, REAL_KEYS):
        r = _router(tmp_path, "idle.db")
        try:
            for pid in ("e2b", "daytona", "modal"):
                assert batch_idle_exclusion_sourced(r.registry.get_spec(pid)) is False
        finally:
            r.close()


@pytest.mark.parametrize("pid", ["daytona", "modal"])
def test_batch_job_with_idle_costs_same_as_ephemeral(tmp_path, pid):
    with patch.dict(os.environ, REAL_KEYS):
        r = _router(tmp_path, f"b_{pid}.db")
        try:
            opt = r.batch_optimizer
            spec = r.registry.get_spec(pid)
            for idle in (0, 600, 3600):
                batch, _ = opt._mode_cost(spec, vcpu=4, ram_gb=8.0, active_sec_per_call=600, call_count=4,
                                          mode=InvocationMode.BATCH_JOB, idle_sec_per_call=idle)
                eph, _ = opt._mode_cost(spec, vcpu=4, ram_gb=8.0, active_sec_per_call=600, call_count=4,
                                        mode=InvocationMode.EPHEMERAL_PER_CALL, idle_sec_per_call=idle)
                sched, _ = WorkloadAwareRouter.compute_total_cost(
                    spec, SandboxRequest(vcpu=4, ram_gb=8.0), 600 + idle
                )
                assert batch == pytest.approx(eph)
                assert batch == pytest.approx(round(4 * sched, 6), abs=2e-6)
        finally:
            r.close()


def test_daytona_ci_group_with_idle_no_longer_planned_as_cheaper_batch(tmp_path):
    with patch.dict(os.environ, REAL_KEYS):
        r = _router(tmp_path, "ci.db")
        try:
            group = BatchTaskGroup(
                group_id="g", task_type=TaskType.CI_BUILD_TEST, count=4, avg_active_sec=600,
                avg_idle_sec=600, allow_providers=["daytona"],
            )
            plan = r.plan_batch(BatchRequest(groups=[group]))
            assert all(s.invocation_mode != InvocationMode.BATCH_JOB for s in plan.shards)
            assert plan.shards[0].raw_cost_usd > 0.2208
        finally:
            r.close()
