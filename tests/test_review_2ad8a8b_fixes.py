"""Fixes for the challenge review and independent verification of 2ad8a8b.

1. warm_pool.prewarm / POST /v1/pool/prewarm treat task_type=untrusted_code_eval as untrusted.
2. Advisory routing (route, explain_route, /v1/route/dry-run, /v1/policy/evaluate) applies
   the untrusted task-type security profile.
3. Batch plans explain why each provider was excluded when calls are left unallocated.
4. Legacy plans without the stored pack: left unchanged (not recoverable reliably).
5. Bare untrusted_code=True floor left unchanged.

Egress behavior is intentionally unchanged from 2ad8a8b (Connie's product decision).
"""
from __future__ import annotations

import os
from unittest.mock import patch

import pytest

from boxrouter.batch_optimizer import apply_untrusted_task_type_security
from boxrouter.models import (
    BatchRequest,
    BatchTaskGroup,
    IsolationLevel,
    SandboxRequest,
    TaskType,
)
from tests.test_review_bb23abe_fixes import REAL_KEYS, TimedSpy, _router

UE = TaskType.UNTRUSTED_CODE_EVAL
CI = TaskType.CI_BUILD_TEST


def _spy_router(tmp_path, name):
    r = _router(tmp_path, name)
    for q in ("daytona", "modal", "e2b"):
        r.register_adapter(q, TimedSpy(r.registry.get_spec(q), duration_ms=1000))
    return r


def _pool_rows(r):
    return r.store._conn.execute("SELECT COUNT(*) FROM pool_entries").fetchone()[0]


# ------------------------------------------------ 1. prewarm
@pytest.mark.parametrize("pid", ["daytona", "modal", "e2b", None])
def test_prewarm_untrusted_task_type_without_flag_is_refused(tmp_path, pid):
    with patch.dict(os.environ, REAL_KEYS):
        r = _spy_router(tmp_path, "prewarm.db")
        try:
            req = SandboxRequest(task_type=UE, allow_providers=[pid] if pid else None)
            assert req.untrusted_code is False
            with pytest.raises(ValueError, match="cannot enter shared WarmSandboxPool"):
                r.warm_pool.prewarm(req, count=1, tenant_id="default")
            assert _pool_rows(r) == 0
        finally:
            r.close()


def test_prewarm_trusted_task_type_still_pools_and_is_reused(tmp_path):
    with patch.dict(os.environ, REAL_KEYS):
        r = _spy_router(tmp_path, "prewarm_ci.db")
        try:
            ids = r.warm_pool.prewarm(SandboxRequest(task_type=CI, allow_providers=["e2b"]), count=1)
            assert len(ids) == 1
            got = r.warm_pool.acquire(SandboxRequest(task_type=CI), provider_id="e2b", tenant_id="default")
            assert got.sandbox_id == ids[0]
        finally:
            r.close()


def test_http_prewarm_untrusted_task_type_without_flag_is_refused(tmp_path):
    from fastapi.testclient import TestClient
    from boxrouter.server import create_app

    with patch.dict(os.environ, REAL_KEYS):
        r = _spy_router(tmp_path, "prewarm_http.db")
        try:
            c = TestClient(create_app(router=r, api_keys={"k1": "default:tenant"}, run_mode="api"))
            h = {"Authorization": "Bearer k1"}
            for pid in ("daytona", "modal", "e2b"):
                resp = c.post(
                    "/v1/pool/prewarm",
                    json={"request": {"task_type": "untrusted_code_eval", "allow_providers": [pid]}, "count": 1},
                    headers=h,
                )
                assert resp.status_code == 400, (pid, resp.text)
            assert _pool_rows(r) == 0
        finally:
            r.close()


# ------------------------------------------------ 2. advisory routing
def test_helper_only_changes_untrusted_task_types():
    ci = SandboxRequest(task_type=CI)
    assert apply_untrusted_task_type_security(ci) is ci
    ue = apply_untrusted_task_type_security(SandboxRequest(task_type=UE, min_isolation=IsolationLevel.PROCESS))
    assert ue.untrusted_code is True
    assert ue.min_isolation == IsolationLevel.MICROVM


def test_route_and_explain_route_untrusted_task_type(tmp_path):
    with patch.dict(os.environ, REAL_KEYS):
        r = _spy_router(tmp_path, "route.db")
        try:
            for fn in (r.router.route, r.explain_route):
                d = fn(SandboxRequest(task_type=UE))
                assert d.selected_provider == "e2b"
                allowed = {d.selected_provider, *d.fallback_chain}
                assert not allowed & {"local_process", "daytona", "modal"}
                for pid in ("daytona", "modal"):
                    d = fn(SandboxRequest(task_type=UE, allow_providers=[pid]))
                    assert d.selected_provider is None
                d = fn(SandboxRequest(task_type=UE, min_isolation=IsolationLevel.PROCESS))
                assert d.selected_provider == "e2b"
        finally:
            r.close()


def test_http_dry_run_and_policy_evaluate_untrusted_task_type(tmp_path):
    from fastapi.testclient import TestClient
    from boxrouter.server import create_app

    with patch.dict(os.environ, REAL_KEYS):
        r = _spy_router(tmp_path, "advisory_http.db")
        try:
            c = TestClient(create_app(router=r, api_keys={"k1": "default:tenant"}, run_mode="api"))
            h = {"Authorization": "Bearer k1"}
            d = c.post("/v1/route/dry-run", json={"task_type": "untrusted_code_eval"}, headers=h).json()
            assert d["selected_provider"] == "e2b"
            assert not set(d["fallback_chain"]) & {"local_process", "daytona", "modal"}
            for pid in ("daytona", "modal"):
                d = c.post(
                    "/v1/route/dry-run",
                    json={"task_type": "untrusted_code_eval", "allow_providers": [pid]},
                    headers=h,
                ).json()
                assert d["selected_provider"] is None
            pe = c.post("/v1/policy/evaluate", json={"task_type": "untrusted_code_eval"}, headers=h).json()
            assert pe["allowed"] is True
            assert pe["allowed_providers"] == ["e2b"]
            for pid in ("daytona", "modal", "local_process"):
                pe = c.post(
                    "/v1/policy/evaluate",
                    json={"task_type": "untrusted_code_eval", "allow_providers": [pid]},
                    headers=h,
                ).json()
                assert pe["allowed"] is False
                assert pid not in pe["allowed_providers"]
        finally:
            r.close()


# ------------------------------------------------ 3. batch exclusion notes
@pytest.mark.parametrize("pid,reason", [("daytona", "isolation_below_min(container<microvm)"),
                                        ("modal", "isolation_below_min(gvisor<microvm)")])
def test_unallocated_untrusted_group_explains_exclusions(tmp_path, pid, reason):
    with patch.dict(os.environ, REAL_KEYS):
        r = _spy_router(tmp_path, "notes.db")
        try:
            g = BatchTaskGroup(group_id="g", task_type=UE, count=4, avg_active_sec=600,
                               allow_providers=[pid], commands=["echo"] * 4)
            plan = r.plan_batch(BatchRequest(groups=[g]))
            assert plan.unallocated_calls == 4 and not plan.shards
            assert plan.notes[0] == "Group 'g' had 4 calls with no eligible provider."
            line = [n for n in plan.notes if f"provider '{pid}' excluded" in n]
            assert len(line) == 1 and reason in line[0]
            # every catalog provider gets a line
            explained = {s.id for s in r.registry.list_specs(enabled_only=False)}
            assert all(any(f"provider '{p}' excluded" in n for n in plan.notes) for p in explained)
            assert any("provider 'e2b' excluded: not_in_allow_providers" in n for n in plan.notes)
        finally:
            r.close()


def test_fully_allocated_plan_has_no_exclusion_notes(tmp_path):
    with patch.dict(os.environ, REAL_KEYS):
        r = _spy_router(tmp_path, "notes_ok.db")
        try:
            g = BatchTaskGroup(group_id="g", task_type=UE, count=4, avg_active_sec=600,
                               allow_providers=["e2b"], commands=["echo"] * 4)
            plan = r.plan_batch(BatchRequest(groups=[g]))
            assert plan.unallocated_calls == 0
            assert plan.notes == []
        finally:
            r.close()
