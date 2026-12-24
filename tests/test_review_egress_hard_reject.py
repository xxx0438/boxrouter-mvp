"""Egress hard reject for untrusted code (Connie 2026-12-24).

Deny-all / allowlist egress is a hard requirement. If untrusted code requires
egress to be restricted and the provider cannot guarantee that restriction,
BoxRouter must reject that untrusted code. Unrestricted egress skips the rule.
Trusted work is unaffected. task_type=untrusted_code_eval is untrusted even
when untrusted_code is left False. Spawn and batch agree.
"""
from __future__ import annotations

import os
from unittest.mock import patch

import pytest

from boxrouter.batch_optimizer import apply_task_type_security
from boxrouter.models import (
    BatchRequest,
    BatchTaskGroup,
    IsolationLevel,
    NoEligibleProviderError,
    SandboxRequest,
    TaskType,
)
from boxrouter.policy import EgressMode, EgressPolicy, PolicyViolationError, TenantPolicyRule
from tests.test_review_bb23abe_fixes import REAL_KEYS, TimedSpy, _router

UE = TaskType.UNTRUSTED_CODE_EVAL
CI = TaskType.CI_BUILD_TEST


def _spy(tmp_path, name):
    r = _router(tmp_path, name)
    for q in ("daytona", "modal", "e2b"):
        r.register_adapter(q, TimedSpy(r.registry.get_spec(q), duration_ms=5))
    return r


def test_policy_evaluate_rejects_untrusted_when_deny_all_unenforced(tmp_path):
    with patch.dict(os.environ, REAL_KEYS):
        r = _spy(tmp_path, "pol_deny.db")
        try:
            r.policy.set_tenant_policy(
                "default",
                TenantPolicyRule(default_egress=EgressPolicy(mode=EgressMode.DENY_ALL)),
            )
            for req in (
                SandboxRequest(untrusted_code=True, min_isolation=IsolationLevel.MICROVM, allow_providers=["e2b"]),
                apply_task_type_security(
                    SandboxRequest(task_type=UE, untrusted_code=False, allow_providers=["e2b"])
                ),
            ):
                dec = r.policy.evaluate(tenant_id="default", request=req)
                assert dec.allowed is False
                assert "egress_policy_not_enforced_by_provider" in dec.rejected_providers["e2b"]
        finally:
            r.close()


def test_policy_evaluate_rejects_untrusted_when_allowlist_unenforced(tmp_path):
    with patch.dict(os.environ, REAL_KEYS):
        r = _spy(tmp_path, "pol_allow.db")
        try:
            r.policy.set_tenant_policy(
                "default",
                TenantPolicyRule(
                    default_egress=EgressPolicy(mode=EgressMode.ALLOWLIST, allowed_domains=["example.com"])
                ),
            )
            dec = r.policy.evaluate(
                tenant_id="default",
                request=SandboxRequest(untrusted_code=True, min_isolation=IsolationLevel.MICROVM),
            )
            assert dec.allowed is False
            assert all(
                "egress_policy_not_enforced_by_provider" in rs
                for pid, rs in dec.rejected_providers.items()
                if pid == "e2b"
            )
        finally:
            r.close()


def test_policy_evaluate_allows_untrusted_when_egress_unrestricted(tmp_path):
    with patch.dict(os.environ, REAL_KEYS):
        r = _spy(tmp_path, "pol_unrest.db")
        try:
            r.policy.set_tenant_policy(
                "default",
                TenantPolicyRule(default_egress=EgressPolicy(mode=EgressMode.UNRESTRICTED)),
            )
            dec = r.policy.evaluate(
                tenant_id="default",
                request=apply_task_type_security(SandboxRequest(task_type=UE, allow_providers=["e2b"])),
            )
            assert dec.allowed is True
            assert "e2b" in dec.allowed_providers
            assert dec.egress_enforced_on_network is False
            assert "egress_policy_not_enforced_by_provider" not in dec.rejected_providers.get("e2b", [])
        finally:
            r.close()


def test_trusted_work_not_rejected_by_egress_rule(tmp_path):
    with patch.dict(os.environ, REAL_KEYS):
        r = _spy(tmp_path, "trusted.db")
        try:
            r.policy.set_tenant_policy(
                "default",
                TenantPolicyRule(default_egress=EgressPolicy(mode=EgressMode.DENY_ALL)),
            )
            dec = r.policy.evaluate(
                tenant_id="default",
                request=SandboxRequest(task_type=CI, allow_providers=["e2b"], min_isolation=IsolationLevel.CONTAINER),
            )
            assert dec.allowed is True
            assert "e2b" in dec.allowed_providers
            box = r.spawn(SandboxRequest(task_type=CI, allow_providers=["e2b"], timeout_sec=30))
            assert box.provider_id == "e2b"
            r.terminate(box.sandbox_id, reason="test_done")
        finally:
            r.close()


def test_spawn_rejects_ue_task_type_without_untrusted_flag(tmp_path):
    with patch.dict(os.environ, REAL_KEYS):
        r = _spy(tmp_path, "spawn_ue.db")
        try:
            with pytest.raises(PolicyViolationError) as ei:
                r.spawn(SandboxRequest(task_type=UE, allow_providers=["e2b"], timeout_sec=30))
            assert "egress_policy_not_enforced_by_provider" in (
                ei.value.policy_decision.rejected_providers.get("e2b", [])
            )
        finally:
            r.close()


def test_spawn_allows_ue_when_egress_unrestricted(tmp_path):
    with patch.dict(os.environ, REAL_KEYS):
        r = _spy(tmp_path, "spawn_unrest.db")
        r.policy.set_tenant_policy(
            "default",
            TenantPolicyRule(default_egress=EgressPolicy(mode=EgressMode.UNRESTRICTED)),
        )
        try:
            box = r.spawn(SandboxRequest(task_type=UE, allow_providers=["e2b"], timeout_sec=30))
            assert box.provider_id == "e2b"
            r.terminate(box.sandbox_id, reason="test_done")
        finally:
            r.close()


def test_warm_pool_acquire_rejects_ue(tmp_path):
    with patch.dict(os.environ, REAL_KEYS):
        r = _spy(tmp_path, "acq.db")
        try:
            with pytest.raises((PolicyViolationError, NoEligibleProviderError, ValueError)):
                r.warm_pool.acquire(
                    SandboxRequest(task_type=UE, allow_providers=["e2b"]),
                    provider_id="e2b",
                    tenant_id="default",
                )
        finally:
            r.close()


def test_batch_plan_and_submit_agree_with_spawn_on_ue(tmp_path):
    with patch.dict(os.environ, REAL_KEYS):
        r = _spy(tmp_path, "batch.db")
        try:
            req = BatchRequest(
                groups=[
                    BatchTaskGroup(
                        group_id="u",
                        task_type=UE,
                        count=4,
                        avg_active_sec=10,
                        allow_providers=["e2b"],
                        commands=["echo"] * 4,
                    )
                ]
            )
            plan = r.plan_batch(req)
            assert plan.shards == []
            assert plan.unallocated_calls == 4
            with pytest.raises(NoEligibleProviderError):
                r.submit_job(req)
            with pytest.raises(NoEligibleProviderError):
                r.execute_batch(req, use_warm_pool=False)
        finally:
            r.close()


def test_batch_plan_ue_succeeds_when_egress_unrestricted(tmp_path):
    with patch.dict(os.environ, REAL_KEYS):
        r = _spy(tmp_path, "batch_unrest.db")
        r.policy.set_tenant_policy(
            "default",
            TenantPolicyRule(default_egress=EgressPolicy(mode=EgressMode.UNRESTRICTED)),
        )
        try:
            req = BatchRequest(
                groups=[
                    BatchTaskGroup(
                        group_id="u",
                        task_type=UE,
                        count=4,
                        avg_active_sec=10,
                        allow_providers=["e2b"],
                        commands=["echo"] * 4,
                    )
                ]
            )
            plan = r.plan_batch(req)
            assert plan.unallocated_calls == 0
            assert {s.provider_id for s in plan.shards} == {"e2b"}
        finally:
            r.close()


def test_explain_route_and_dry_run_reject_ue_under_deny_all(tmp_path):
    from fastapi.testclient import TestClient
    from boxrouter.server import create_app

    with patch.dict(os.environ, REAL_KEYS):
        r = _spy(tmp_path, "dry.db")
        try:
            assert r.explain_route(SandboxRequest(task_type=UE)).selected_provider is None
            c = TestClient(create_app(router=r, api_keys={"k1": "default:tenant"}, run_mode="api"))
            h = {"Authorization": "Bearer k1"}
            d = c.post("/v1/route/dry-run", json={"task_type": "untrusted_code_eval"}, headers=h).json()
            assert d["selected_provider"] is None
            pe = c.post("/v1/policy/evaluate", json={"task_type": "untrusted_code_eval"}, headers=h).json()
            assert pe["allowed"] is False
            assert "egress_policy_not_enforced_by_provider" in pe["rejected_providers"]["e2b"]
        finally:
            r.close()


def test_http_sandboxes_rejects_ue(tmp_path):
    from fastapi.testclient import TestClient
    from boxrouter.server import create_app

    with patch.dict(os.environ, REAL_KEYS):
        r = _spy(tmp_path, "sbx.db")
        try:
            c = TestClient(create_app(router=r, api_keys={"k1": "default:tenant"}, run_mode="api"))
            h = {"Authorization": "Bearer k1"}
            resp = c.post(
                "/v1/sandboxes",
                json={"task_type": "untrusted_code_eval", "allow_providers": ["e2b"], "timeout_sec": 30},
                headers=h,
            )
            assert resp.status_code == 403
        finally:
            r.close()


def test_mixed_job_trusted_runs_untrusted_unallocated(tmp_path):
    with patch.dict(os.environ, REAL_KEYS):
        r = _spy(tmp_path, "mixed.db")
        try:
            req = BatchRequest(
                groups=[
                    BatchTaskGroup(
                        group_id="ci",
                        task_type=CI,
                        count=2,
                        avg_active_sec=5,
                        allow_providers=["e2b"],
                        commands=["echo ci1", "echo ci2"],
                    ),
                    BatchTaskGroup(
                        group_id="ue",
                        task_type=UE,
                        count=3,
                        avg_active_sec=5,
                        allow_providers=["e2b"],
                        commands=["echo u1", "echo u2", "echo u3"],
                    ),
                ]
            )
            res = r.execute_batch(req, use_warm_pool=False)
            assert res.unallocated_calls == 3
            assert res.succeeded_commands == 2
            job = r.store.get_job(res.job_id)
            assert job is not None
            assert job.status.value == "partial"
        finally:
            r.close()
