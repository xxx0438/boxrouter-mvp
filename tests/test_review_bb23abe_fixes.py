"""Fixes for the challenge review and independent verification of bb23abe.

1. Caller min_isolation cannot lower the task-type profile floor.
2. Direct spawn / warm-pool acquire treat task_type=untrusted_code_eval as untrusted.
3. Untrusted spawn is blocked when deny_all/allowlist egress cannot be enforced by the provider.
4. Mixed jobs with unallocated calls report them and finish as partial.
5. Warm-pool recorded cost uses the stored pack size, not sandboxes_needed recovery.
6. Spawn-time FinOps idle left unchanged (documented in the developer report).
"""
from __future__ import annotations

import os
from unittest.mock import patch

import pytest

from boxrouter.batch_optimizer import apply_task_type_security, raise_isolation_floor
from boxrouter.client import BoxRouter
from boxrouter.models import (
    BatchRequest,
    BatchTaskGroup,
    ExecResult,
    InvocationMode,
    IsolationLevel,
    NoEligibleProviderError,
    SandboxRequest,
    TaskType,
)
from boxrouter.policy import EgressMode, EgressPolicy, PolicyViolationError, TenantPolicyRule
from tests.test_v04_gate_c_parity_and_pool import TrackingBatchAndPauseAdapter

REAL_KEYS = {
    "E2B_API_KEY": "k1",
    "DAYTONA_API_KEY": "k2",
    "MODAL_TOKEN_ID": "k3",
    "MODAL_TOKEN_SECRET": "s3",
    "VERCEL_TOKEN": "k4",
    "SPRITES_TOKEN": "k5",
    "BL_API_KEY": "k6",
    "BEAM_TOKEN": "k7",
    "KOYEB_API_TOKEN": "k8",
    "MORPH_API_KEY": "k9",
    "RIZA_API_KEY": "k10",
    "TOGETHER_API_KEY": "k11",
    "NF_API_TOKEN": "k12",
    "CSB_API_KEY": "k13",
    "AWS_ACCESS_KEY_ID": "k14",
    "AZURE_SESSION_TOKEN": "k15",
}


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


def disable_catalog_egress_claims(router) -> None:
    """Keep older fail-closed regressions on the pre-enforcement catalog.

    Those tests assert that deny_all rejects a provider whose adapter cannot
    enforce egress. The live catalog now marks some providers as enforcing;
    this helper restores the unenforced flag on one test router only.
    """
    for spec in router.registry.list_specs(enabled_only=False):
        spec.capabilities.supports_egress_policy = False


def _router(tmp_path, name="r.db"):
    r = BoxRouter(db_path=str(tmp_path / name), allow_simulated_cloud=False, enable_ttl_reaper=False)
    r.registry.apply_overrides({"docker_local": {"enabled": False}})
    disable_catalog_egress_claims(r)
    return r


def _untrusted(pid=None, count=4, active=600, idle=600, min_isolation=None):
    g = BatchTaskGroup(
        group_id="g",
        task_type=TaskType.UNTRUSTED_CODE_EVAL,
        count=count,
        avg_active_sec=active,
        avg_idle_sec=idle,
        commands=["echo a"] * count,
    )
    if pid is not None:
        g.allow_providers = [pid]
    if min_isolation is not None:
        g.min_isolation = min_isolation
    return BatchRequest(groups=[g])


# ------------------------------------------- 1. isolation floor cannot be lowered
def test_raise_isolation_floor_helper():
    assert raise_isolation_floor(IsolationLevel.MICROVM, None) == IsolationLevel.MICROVM
    assert raise_isolation_floor(IsolationLevel.MICROVM, IsolationLevel.PROCESS) == IsolationLevel.MICROVM
    assert raise_isolation_floor(IsolationLevel.MICROVM, IsolationLevel.GVISOR) == IsolationLevel.MICROVM
    assert raise_isolation_floor(IsolationLevel.CONTAINER, IsolationLevel.MICROVM) == IsolationLevel.MICROVM


@pytest.mark.parametrize(
    "min_iso",
    [IsolationLevel.PROCESS, IsolationLevel.CONTAINER, IsolationLevel.GVISOR],
)
@pytest.mark.parametrize("pid", ["daytona", "modal"])
def test_caller_cannot_lower_untrusted_floor_on_plan_or_execute(tmp_path, pid, min_iso):
    with patch.dict(os.environ, REAL_KEYS):
        r = _router(tmp_path, f"floor_{pid}_{min_iso.value}.db")
        try:
            req = _untrusted(pid, min_isolation=min_iso)
            plan = r.plan_batch(req)
            assert plan.shards == []
            assert plan.unallocated_calls == 4
            with pytest.raises(NoEligibleProviderError):
                r.execute_batch(req, use_warm_pool=False)
        finally:
            r.close()


def test_caller_may_raise_floor_above_profile(tmp_path):
    with patch.dict(os.environ, REAL_KEYS):
        r = _router(tmp_path, "raise_floor.db")
        try:
            # LIGHTWEIGHT profile floor is PROCESS; raising to MICROVM forces e2b.
            req = BatchRequest(
                groups=[
                    BatchTaskGroup(
                        group_id="g",
                        task_type=TaskType.LIGHTWEIGHT_SCRIPT,
                        count=2,
                        avg_active_sec=10,
                        avg_idle_sec=0,
                        min_isolation=IsolationLevel.MICROVM,
                        allow_sandbox_reuse=False,
                        commands=["echo a", "echo b"],
                    )
                ]
            )
            plan = r.plan_batch(req)
            assert plan.unallocated_calls == 0
            assert plan.shards
            assert all(s.provider_id not in {"local_process", "docker_local", "daytona", "modal"} for s in plan.shards)
        finally:
            r.close()


# ------------------------------------------- 2+3. spawn path + egress
def test_apply_task_type_security_marks_untrusted_and_raises_floor():
    raw = SandboxRequest(task_type=TaskType.UNTRUSTED_CODE_EVAL, min_isolation=IsolationLevel.PROCESS)
    secured = apply_task_type_security(raw)
    assert secured.untrusted_code is True
    assert secured.min_isolation == IsolationLevel.MICROVM


def test_spawn_untrusted_task_type_rejects_daytona_without_flag(tmp_path):
    with patch.dict(os.environ, REAL_KEYS):
        r = _router(tmp_path, "spawn_daytona.db")
        try:
            with pytest.raises((NoEligibleProviderError, PolicyViolationError)):
                r.spawn(
                    SandboxRequest(
                        task_type=TaskType.UNTRUSTED_CODE_EVAL,
                        allow_providers=["daytona"],
                        # untrusted_code left False on purpose
                    )
                )
        finally:
            r.close()


def test_spawn_untrusted_task_type_rejects_e2b_when_deny_all_egress_unenforced(tmp_path):
    with patch.dict(os.environ, REAL_KEYS):
        r = _router(tmp_path, "spawn_e2b.db")
        r.policy.set_tenant_policy(
            "default",
            TenantPolicyRule(
                version="egress-test",
                default_egress=EgressPolicy(mode=EgressMode.DENY_ALL),
            ),
        )
        try:
            spy = TimedSpy(r.registry.get_spec("e2b"), duration_ms=5)
            r._adapters["e2b"] = spy
            with pytest.raises(PolicyViolationError) as ei:
                r.spawn(
                    SandboxRequest(
                        task_type=TaskType.UNTRUSTED_CODE_EVAL,
                        allow_providers=["e2b"],
                        timeout_sec=30,
                    )
                )
            dec = ei.value.policy_decision
            assert dec is not None
            assert dec.allowed is False
            assert "egress_policy_not_enforced_by_provider" in dec.rejected_providers.get("e2b", [])
        finally:
            r.close()


def test_warm_pool_acquire_rejects_untrusted_task_type_on_daytona(tmp_path):
    with patch.dict(os.environ, REAL_KEYS):
        r = _router(tmp_path, "pool_daytona.db")
        try:
            with pytest.raises((NoEligibleProviderError, PolicyViolationError, ValueError)):
                r.warm_pool.acquire(
                    SandboxRequest(
                        task_type=TaskType.UNTRUSTED_CODE_EVAL,
                        allow_providers=["daytona"],
                    ),
                    provider_id="daytona",
                    tenant_id="default",
                )
        finally:
            r.close()


# ------------------------------------------- 4. mixed unallocated reporting
def test_mixed_job_reports_unallocated_and_is_partial(tmp_path):
    with patch.dict(os.environ, REAL_KEYS):
        r = _router(tmp_path, "mixed.db")
        for pid in ("e2b", "daytona", "modal"):
            r._adapters[pid] = TimedSpy(r.registry.get_spec(pid), duration_ms=10)
        try:
            req = BatchRequest(
                groups=[
                    BatchTaskGroup(
                        group_id="ok",
                        task_type=TaskType.CI_BUILD_TEST,
                        count=2,
                        avg_active_sec=1,
                        avg_idle_sec=0,
                        allow_sandbox_reuse=False,
                        allow_providers=["daytona"],
                        commands=["echo ok1", "echo ok2"],
                    ),
                    BatchTaskGroup(
                        group_id="bad",
                        task_type=TaskType.UNTRUSTED_CODE_EVAL,
                        count=3,
                        avg_active_sec=1,
                        avg_idle_sec=0,
                        allow_providers=["daytona"],
                        commands=["echo bad1", "echo bad2", "echo bad3"],
                    ),
                ]
            )
            res = r.execute_batch(req, use_warm_pool=False)
            assert res.unallocated_calls == 3
            assert res.plan.unallocated_calls == 3
            assert res.succeeded_commands == 2
            job = r.store.get_job(res.job_id)
            assert job is not None
            assert job.status.value == "partial"
        finally:
            r.close()


# ------------------------------------------- 5. warm-pool pack storage
def test_warm_pool_pack_stored_not_recovered_from_capped_sandboxes(tmp_path):
    with patch.dict(os.environ, REAL_KEYS):
        r = _router(tmp_path, "pack.db")
        # Daytona max_concurrent=25; 100 calls pack 3 => boxes_used=34, capped sandboxes_needed=25.
        spy = TimedSpy(r.registry.get_spec("daytona"), duration_ms=600_000)
        r._adapters["daytona"] = spy
        try:
            req = BatchRequest(
                groups=[
                    BatchTaskGroup(
                        group_id="g",
                        task_type=TaskType.CI_BUILD_TEST,
                        count=100,
                        avg_active_sec=600,
                        avg_idle_sec=0,
                        calls_per_reused_sandbox=3,
                        allow_providers=["daytona"],
                        commands=["echo x"] * 100,
                    )
                ]
            )
            plan = r.plan_batch(req)
            assert len(plan.shards) == 1
            sh = plan.shards[0]
            assert sh.invocation_mode == InvocationMode.WARM_POOL_REUSE
            assert sh.sandboxes_needed == 25  # capped
            assert sh.calls_per_reused_sandbox == 3  # real pack
            assert plan.optimized_effective_cost_usd > 0

            res = r.execute_batch(req, use_warm_pool=True)
            assert res.succeeded_commands == 100
            # Estimated and measured must agree when runtime equals planned active time.
            assert abs(res.estimated_total_cost_usd - res.measured_total_cost_usd) < 0.0002
            # Recovering pack from sandboxes_needed would use ceil(100/25)=4 and misprice.
            wrong_pack_cost = r.batch_optimizer.recorded_execution_cost_usd(
                r.registry.get_spec("daytona"),
                vcpu=4,
                ram_gb=8.0,
                gpu=None,
                runtime_sec=600.0,
                mode=InvocationMode.WARM_POOL_REUSE,
                idle_sec=0.0,
                calls_per_reused_sandbox=4,
                shard_call_count=100,
            ) * 100
            assert abs(wrong_pack_cost - res.measured_total_cost_usd) > 0.0005
        finally:
            r.close()
