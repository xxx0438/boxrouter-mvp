"""Admitted-work egress re-check, MCP/CLI tenant, exclusion notes (on top of cbab91a)."""
from __future__ import annotations

import os
from unittest.mock import patch

import pytest

from boxrouter.models import (
    BatchRequest,
    BatchTaskGroup,
    IsolationLevel,
    SandboxRequest,
    SessionState,
    TaskStatus,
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


def test_queued_untrusted_refused_after_tenant_switches_to_deny_all(tmp_path):
    with patch.dict(os.environ, REAL_KEYS):
        r = _spy(tmp_path, "admit_job.db")
        try:
            r.policy.set_tenant_policy(
                "default",
                TenantPolicyRule(default_egress=EgressPolicy(mode=EgressMode.UNRESTRICTED)),
            )
            job = r.submit_job(
                BatchRequest(
                    groups=[
                        BatchTaskGroup(
                            group_id="ue",
                            task_type=UE,
                            count=2,
                            avg_active_sec=1,
                            avg_idle_sec=0,
                            commands=["echo a", "echo b"],
                        )
                    ]
                ),
                tenant_id="default",
            )
            tasks = r.list_job_tasks(job.job_id, tenant_id="default")
            assert len(tasks) == 2
            assert all(t.untrusted_code is True for t in tasks)
            assert all(t.task_type == UE for t in tasks)
            assert all(t.status == TaskStatus.QUEUED for t in tasks)

            r.policy.set_tenant_policy(
                "default",
                TenantPolicyRule(default_egress=EgressPolicy(mode=EgressMode.DENY_ALL)),
            )
            r.scheduler._execute_claimed_task(
                r.store.claim_next_task(worker_id="w1", job_id=job.job_id),
                worker_id="w1",
                use_warm_pool=False,
            )
            # claim may return None if first already processed — run remaining
            while True:
                t = r.store.claim_next_task(worker_id="w1", job_id=job.job_id)
                if t is None:
                    break
                r.scheduler._execute_claimed_task(t, worker_id="w1", use_warm_pool=False)

            done = r.list_job_tasks(job.job_id, tenant_id="default")
            assert all(t.status == TaskStatus.FAILED for t in done)
            assert all(t.failure_category == "policy_denied" for t in done)
        finally:
            r.close()


def test_paused_untrusted_session_resume_refused_after_deny_all(tmp_path):
    with patch.dict(os.environ, REAL_KEYS):
        r = _spy(tmp_path, "admit_sess.db")
        try:
            r.policy.set_tenant_policy(
                "t1",
                TenantPolicyRule(default_egress=EgressPolicy(mode=EgressMode.UNRESTRICTED)),
            )
            ws = r.sessions.create_workspace(tenant_id="t1", name="ws")
            sess = r.sessions.create_session(
                tenant_id="t1",
                workspace_id=ws.workspace_id,
                request=SandboxRequest(
                    task_type=UE,
                    allow_providers=["e2b"],
                    timeout_sec=60,
                ),
            )
            assert sess.untrusted_code is True
            assert sess.task_type == UE
            r.sessions.pause_session(sess.session_id, tenant_id="t1")
            paused = r.sessions.get_session(sess.session_id, tenant_id="t1")
            assert paused.state == SessionState.PAUSED

            r.policy.set_tenant_policy(
                "t1",
                TenantPolicyRule(default_egress=EgressPolicy(mode=EgressMode.DENY_ALL)),
            )
            with pytest.raises(PolicyViolationError):
                r.sessions.resume_session(sess.session_id, tenant_id="t1")
        finally:
            r.close()


def test_live_untrusted_sandbox_exec_refused_after_deny_all(tmp_path):
    with patch.dict(os.environ, REAL_KEYS):
        r = _spy(tmp_path, "admit_exec.db")
        try:
            r.policy.set_tenant_policy(
                "default",
                TenantPolicyRule(default_egress=EgressPolicy(mode=EgressMode.UNRESTRICTED)),
            )
            box = r.spawn(
                SandboxRequest(task_type=UE, allow_providers=["e2b"], timeout_sec=60),
                tenant_id="default",
            )
            assert box.record.metadata.get("boxrouter_untrusted_code") is True
            r.policy.set_tenant_policy(
                "default",
                TenantPolicyRule(default_egress=EgressPolicy(mode=EgressMode.DENY_ALL)),
            )
            with pytest.raises(PolicyViolationError):
                r.exec(box.sandbox_id, "echo hi")
            r.terminate(box.sandbox_id, reason="test_done")
        finally:
            r.close()


def test_legacy_plan_shard_recovers_untrusted_for_old_task_rows(tmp_path):
    """Old rows without columns: recover task_type from job.plan shard."""
    with patch.dict(os.environ, REAL_KEYS):
        r = _spy(tmp_path, "legacy_task.db")
        try:
            r.policy.set_tenant_policy(
                "default",
                TenantPolicyRule(default_egress=EgressPolicy(mode=EgressMode.UNRESTRICTED)),
            )
            job = r.submit_job(
                BatchRequest(
                    groups=[
                        BatchTaskGroup(
                            group_id="ue",
                            task_type=UE,
                            count=1,
                            avg_active_sec=1,
                            commands=["echo x"],
                        )
                    ]
                )
            )
            tasks = r.list_job_tasks(job.job_id)
            assert len(tasks) == 1
            # Simulate legacy row: clear persisted security fields in memory
            t = tasks[0]
            t.untrusted_code = None
            t.task_type = None
            job2 = r.store.get_job(job.job_id)
            untrusted, tt = r.scheduler._resolve_task_security(t, job2)
            assert untrusted is True
            assert tt == UE
        finally:
            r.close()


def test_batch_exclusion_notes_mention_egress_for_untrusted(tmp_path):
    with patch.dict(os.environ, REAL_KEYS):
        r = _spy(tmp_path, "excl_egress.db")
        try:
            r.policy.set_tenant_policy(
                "default",
                TenantPolicyRule(default_egress=EgressPolicy(mode=EgressMode.DENY_ALL)),
            )
            plan = r.plan_batch(
                BatchRequest(
                    groups=[
                        BatchTaskGroup(
                            group_id="ue",
                            task_type=UE,
                            count=3,
                            avg_active_sec=1,
                        )
                    ]
                ),
                tenant_id="default",
            )
            assert plan.shards == [] or sum(s.call_count for s in plan.shards) == 0
            joined = " | ".join(plan.notes)
            assert "egress_policy_not_enforced_by_provider" in joined
        finally:
            r.close()


def test_mcp_plan_batch_uses_resolved_tenant(tmp_path):
    from boxrouter.mcp_server import BoxRouterMCPServer
    from boxrouter.security import AuthPrincipal

    with patch.dict(os.environ, REAL_KEYS):
        r = _spy(tmp_path, "mcp_tenant.db")
        try:
            r.policy.set_tenant_policy(
                "tenant_a",
                TenantPolicyRule(default_egress=EgressPolicy(mode=EgressMode.DENY_ALL)),
            )
            r.policy.set_tenant_policy(
                "default",
                TenantPolicyRule(default_egress=EgressPolicy(mode=EgressMode.UNRESTRICTED)),
            )
            mcp = BoxRouterMCPServer(r)
            principal = AuthPrincipal(
                key_id="k1", tenant_id="tenant_a", role="tenant"
            )
            # Bypass auth plumbing: call dispatch with principal
            out = mcp._dispatch_tool(
                "plan_batch_optimization",
                {"task_type": "untrusted_code_eval", "count": 2, "avg_active_sec": 1},
                principal=principal,
            )
            assert out["unallocated_calls"] == 2 or sum(
                s["call_count"] for s in out.get("shards", [])
            ) == 0
            # default tenant still allows UE advisory
            out_def = r.plan_batch(
                BatchRequest(
                    groups=[
                        BatchTaskGroup(
                            group_id="ue",
                            task_type=UE,
                            count=2,
                            avg_active_sec=1,
                        )
                    ]
                ),
                tenant_id="default",
            )
            assert sum(s.call_count for s in out_def.shards) == 2
        finally:
            r.close()


def test_trusted_queued_still_runs_under_deny_all(tmp_path):
    with patch.dict(os.environ, REAL_KEYS):
        r = _spy(tmp_path, "trusted_q.db")
        try:
            r.policy.set_tenant_policy(
                "default",
                TenantPolicyRule(default_egress=EgressPolicy(mode=EgressMode.DENY_ALL)),
            )
            job = r.submit_job(
                BatchRequest(
                    groups=[
                        BatchTaskGroup(
                            group_id="ci",
                            task_type=CI,
                            count=1,
                            avg_active_sec=1,
                            commands=["echo ok"],
                            allow_providers=["e2b"],
                        )
                    ]
                )
            )
            t = r.store.claim_next_task(worker_id="w1", job_id=job.job_id)
            assert t is not None
            r.scheduler._execute_claimed_task(t, worker_id="w1", use_warm_pool=False)
            done = r.list_job_tasks(job.job_id)[0]
            assert done.status == TaskStatus.SUCCEEDED
        finally:
            r.close()
