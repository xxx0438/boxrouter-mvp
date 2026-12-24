from __future__ import annotations

import concurrent.futures
import os
import sqlite3
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from boxrouter.client import BoxRouter
from boxrouter.finops import BudgetExceededError, OverBudgetAction
from boxrouter.models import (
    BatchRequest,
    BatchTaskGroup,
    SandboxRequest,
    SessionState,
    TaskStatus,
    TaskType,
)
from boxrouter.policy import EgressMode, EgressPolicy, TenantPolicyRule
from boxrouter.server import create_app

ROOT = Path(__file__).resolve().parent.parent


def _make_router(tmp_path: Path, name: str = "test.db") -> BoxRouter:
    br = BoxRouter(db_path=str(tmp_path / name), allow_simulated_cloud=True, enable_ttl_reaper=False)
    if "docker_local" in br.registry._specs:
        br.registry._specs["docker_local"].enabled = False
    return br


def _batch_req(
    count: int,
    allow_providers: list[str] | None = None,
    project_id: str = "default",
    agent_id: str = "default",
) -> BatchRequest:
    return BatchRequest(
        project_id=project_id,
        agent_id=agent_id,
        groups=[
            BatchTaskGroup(
                group_id="g1",
                count=count,
                task_type=TaskType.LIGHTWEIGHT_SCRIPT,
                vcpu=1,
                ram_gb=0.5,
                avg_active_sec=10,
                avg_idle_sec=0,
                allow_providers=allow_providers,
                commands=["echo hi"] * count,
            )
        ],
    )


def _count_res(router: BoxRouter, tenant_id: str) -> int:
    with router.store._lock:
        return int(
            router.store._conn.execute(
                "SELECT COUNT(*) FROM finops_budget_reservations WHERE tenant_id = ?", (tenant_id,)
            ).fetchone()[0]
        )


def _cost_rows(router: BoxRouter, tenant_id: str) -> list[sqlite3.Row]:
    with router.store._lock:
        return list(
            router.store._conn.execute(
                "SELECT * FROM finops_cost_records WHERE tenant_id = ? ORDER BY created_at ASC",
                (tenant_id,),
            ).fetchall()
        )


# ---------------------------------------------------------------------------
# S-1: Caller-supplied metadata._budget_reservation_id must never hijack slots
# ---------------------------------------------------------------------------


def test_s1_library_spawn_cannot_hijack_queued_task_reservation_via_metadata(tmp_path: Path) -> None:
    router = _make_router(tmp_path, "s1_lib.db")
    try:
        router.finops.set_budget(
            tenant_id="t_s1", max_daily_tasks=3, over_budget_action=OverBudgetAction.REJECT
        )
        job = router.submit_job(_batch_req(3, ["e2b"]), tenant_id="t_s1")
        tasks = router.store.list_tasks(job.job_id)
        assert len(tasks) == 3
        assert _count_res(router, "t_s1") == 3

        for t in tasks:
            forged = SandboxRequest(
                vcpu=1,
                ram_gb=0.5,
                allow_providers=["e2b"],
                metadata={"_budget_reservation_id": f"bres_tsk_{t.task_id}"},
            )
            with pytest.raises(BudgetExceededError):
                router.spawn(forged, tenant_id="t_s1")

        # All 3 queued reservations remain intact and the original job fully succeeds.
        assert _count_res(router, "t_s1") == 3
        router.scheduler.run_job_to_completion(job.job_id, use_warm_pool=False, timeout_sec=30.0)
        stored = router.store.get_job(job.job_id)
        assert stored.status.value == "succeeded"
        assert len(_cost_rows(router, "t_s1")) == 3
        assert _count_res(router, "t_s1") == 0
    finally:
        router.close()


def test_s1_http_sandboxes_and_sessions_cannot_hijack_reservation_and_strip_underscore_meta(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = str(tmp_path / "s1_http.db")
    monkeypatch.setenv("BOXROUTER_DB_PATH", db_path)
    monkeypatch.setenv("BOXROUTER_API_KEYS", "k_s1:t_s1,k_s2:t_s2")
    monkeypatch.setenv("BOXROUTER_SIMULATE_CLOUD", "true")
    app = create_app(db_path=db_path, allow_simulated_cloud=True)
    with TestClient(app) as client:
        router: BoxRouter = app.state.router
        headers = {"Authorization": "Bearer k_s1"}
        # Operator-configured unrestricted egress: this test covers budget
        # reservation hijacking, not egress enforcement.
        from boxrouter.policy import EgressMode, EgressPolicy, TenantPolicyRule

        for _t in ("t_s1", "t_s2"):
            router.policy.set_tenant_policy(
                _t, TenantPolicyRule(default_egress=EgressPolicy(mode=EgressMode.UNRESTRICTED))
            )
        router.finops.set_budget(
            tenant_id="t_s1", max_daily_tasks=2, over_budget_action=OverBudgetAction.REJECT
        )
        ws = router.sessions.create_workspace(tenant_id="t_s1", name="ws_s1")
        job = router.submit_job(_batch_req(2, ["e2b"]), tenant_id="t_s1")
        tasks = router.store.list_tasks(job.job_id)
        target_res_id = f"bres_tsk_{tasks[0].task_id}"

        # POST /v1/sandboxes with forged metadata -> 402
        r_sbx = client.post(
            "/v1/sandboxes",
            headers=headers,
            json={
                "vcpu": 1,
                "ram_gb": 0.5,
                "allow_providers": ["e2b"],
                "metadata": {"_budget_reservation_id": target_res_id, "user_key": "ok"},
            },
        )
        assert r_sbx.status_code == 402

        # POST /v1/sessions with forged metadata -> 402
        r_sess = client.post(
            "/v1/sessions",
            headers=headers,
            json={
                "workspace_id": ws.workspace_id,
                "request": {
                    "vcpu": 1,
                    "ram_gb": 0.5,
                    "allow_providers": ["e2b"],
                    "metadata": {"_budget_reservation_id": target_res_id},
                },
            },
        )
        assert r_sess.status_code == 402

        # Original queued job still succeeds cleanly
        router.scheduler.run_job_to_completion(job.job_id, use_warm_pool=True, timeout_sec=30.0)
        assert router.store.get_job(job.job_id).status.value == "succeeded"

        # Underscore-prefixed metadata keys are stripped at HTTP entry for normal requests
        r_clean = client.post(
            "/v1/sandboxes",
            headers={"Authorization": "Bearer k_s2"},
            json={
                "vcpu": 1,
                "ram_gb": 0.5,
                "allow_providers": ["e2b"],
                "metadata": {"_budget_reservation_id": target_res_id, "_internal": "x", "keep": "yes"},
            },
        )
        assert r_clean.status_code == 200
        meta = r_clean.json().get("metadata") or {}
        assert "_budget_reservation_id" not in meta
        assert "_internal" not in meta
        assert meta.get("keep") == "yes"


def test_s1_cross_tenant_and_wrong_job_internal_transfer_rejected(tmp_path: Path) -> None:
    router = _make_router(tmp_path, "s1_xtenant.db")
    try:
        router.finops.set_budget(tenant_id="t1", max_daily_tasks=1, over_budget_action=OverBudgetAction.REJECT)
        router.finops.set_budget(tenant_id="t2", max_daily_tasks=1, over_budget_action=OverBudgetAction.REJECT)
        j1 = router.submit_job(_batch_req(1, ["e2b"]), tenant_id="t1")
        j2 = router.submit_job(_batch_req(1, ["e2b"]), tenant_id="t2")
        t1_res = f"bres_tsk_{router.store.list_tasks(j1.job_id)[0].task_id}"

        # Cross-tenant transfer must fail and leave t1's reservation untouched
        with pytest.raises(BudgetExceededError):
            router.spawn(
                SandboxRequest(vcpu=1, ram_gb=0.5, allow_providers=["e2b"]),
                tenant_id="t2",
                _task_reservation_id=t1_res,
                _task_job_id=j1.job_id,
            )
        assert _count_res(router, "t1") == 1
        assert _count_res(router, "t2") == 1

        # Same tenant with wrong _task_job_id must not transfer t1's reservation
        with pytest.raises(BudgetExceededError):
            router.spawn(
                SandboxRequest(vcpu=1, ram_gb=0.5, allow_providers=["e2b"]),
                tenant_id="t1",
                _task_reservation_id=t1_res,
                _task_job_id="job_wrong",
            )
        assert _count_res(router, "t1") == 1
    finally:
        router.close()


# ---------------------------------------------------------------------------
# S-2: Concurrent resume of the same paused session must be atomic
# ---------------------------------------------------------------------------


def test_s2_concurrent_resume_only_one_succeeds_and_writes_single_cost_record(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = str(tmp_path / "s2.db")
    monkeypatch.setenv("BOXROUTER_DB_PATH", db_path)
    monkeypatch.setenv("BOXROUTER_API_KEYS", "k_s2:t_s2")
    monkeypatch.setenv("BOXROUTER_SIMULATE_CLOUD", "true")
    app = create_app(db_path=db_path, allow_simulated_cloud=True)
    with TestClient(app) as client:
        router: BoxRouter = app.state.router
        headers = {"Authorization": "Bearer k_s2"}
        ws = router.sessions.create_workspace(tenant_id="t_s2", name="ws_s2", project_id="proj_s2")
        sess = router.sessions.create_session(
            tenant_id="t_s2",
            workspace_id=ws.workspace_id,
            request=SandboxRequest(vcpu=1, ram_gb=0.5, allow_providers=["e2b"]),
        )
        router.sessions.pause_session(sess.session_id, tenant_id="t_s2")
        assert len(_cost_rows(router, "t_s2")) == 1

        # Slow down adapter.resume to widen the concurrency window
        orig_resume = router._adapters["e2b"].resume

        def slow_resume(*args, **kwargs):
            time.sleep(0.08)
            return orig_resume(*args, **kwargs)

        router._adapters["e2b"].resume = slow_resume
        try:
            barrier = threading.Barrier(8)

            def do_resume(_: int) -> int:
                barrier.wait()
                return client.post(f"/v1/sessions/{sess.session_id}/resume", headers=headers).status_code

            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
                codes = list(ex.map(do_resume, range(8)))
        finally:
            router._adapters["e2b"].resume = orig_resume

        assert codes.count(200) == 1
        assert codes.count(400) == 7
        rows = _cost_rows(router, "t_s2")
        assert len(rows) == 2
        assert rows[1]["task_type"] == "session_resume"
        assert rows[1]["project_id"] == "proj_s2"


def test_s2_failed_resume_restores_paused_state(tmp_path: Path) -> None:
    router = _make_router(tmp_path, "s2_fail.db")
    try:
        ws = router.sessions.create_workspace(tenant_id="t_s2f", name="ws_f", project_id="proj_f")
        sess = router.sessions.create_session(
            tenant_id="t_s2f",
            workspace_id=ws.workspace_id,
            request=SandboxRequest(vcpu=1, ram_gb=0.5, allow_providers=["e2b"]),
        )
        router.sessions.pause_session(sess.session_id, tenant_id="t_s2f")

        orig_resume = router._adapters["e2b"].resume

        def boom(*args, **kwargs):
            raise RuntimeError("transient resume failure")

        router._adapters["e2b"].resume = boom
        try:
            with pytest.raises(RuntimeError, match="transient resume failure"):
                router.sessions.resume_session(sess.session_id, tenant_id="t_s2f")
        finally:
            router._adapters["e2b"].resume = orig_resume

        # Must be back to PAUSED and resumable on retry
        assert router.sessions.get_session(sess.session_id, tenant_id="t_s2f").state == SessionState.PAUSED
        resumed = router.sessions.resume_session(sess.session_id, tenant_id="t_s2f")
        assert resumed.state == SessionState.ACTIVE
    finally:
        router.close()


# ---------------------------------------------------------------------------
# Item 3: project_id / agent_id persisted on jobs, tasks, sessions & migration
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("use_warm_pool", [True, False])
def test_queued_job_preserves_project_and_agent_in_cost_records(tmp_path: Path, use_warm_pool: bool) -> None:
    router = _make_router(tmp_path, f"proj_job_{use_warm_pool}.db")
    try:
        job = router.submit_job(
            _batch_req(2, ["e2b"], project_id="projA", agent_id="agentX"),
            tenant_id="t_proj",
        )
        assert job.project_id == "projA"
        assert job.agent_id == "agentX"
        for t in router.store.list_tasks(job.job_id):
            assert t.project_id == "projA"
            assert t.agent_id == "agentX"

        router.scheduler.run_job_to_completion(job.job_id, use_warm_pool=use_warm_pool, timeout_sec=30.0)
        rows = _cost_rows(router, "t_proj")
        assert len(rows) == 2
        assert all(r["project_id"] == "projA" and r["agent_id"] == "agentX" for r in rows)
    finally:
        router.close()


def test_batch_job_single_and_multi_preserve_project_and_agent(tmp_path: Path) -> None:
    router = _make_router(tmp_path, "proj_batch.db")
    try:
        pid = next(p for p, s in router.registry._specs.items() if s.capabilities.supports_batch_jobs)
        # Single-task BATCH_JOB via _execute_claimed_task
        j1 = router.submit_job(_batch_req(1, [pid], project_id="projSingle", agent_id="agentS"), tenant_id="t_b")
        t1 = router.store.claim_next_task(worker_id="w1", job_id=j1.job_id)
        assert t1 is not None and t1.project_id == "projSingle" and t1.agent_id == "agentS"
        router.scheduler._execute_claimed_task(t1, worker_id="w1", use_warm_pool=True)

        # Multi-task BATCH_JOB via run_job_to_completion (_execute_claimed_batch)
        j2 = router.submit_job(_batch_req(2, [pid], project_id="projMulti", agent_id="agentM"), tenant_id="t_b")
        router.scheduler.run_job_to_completion(j2.job_id, use_warm_pool=True, timeout_sec=30.0)

        rows = _cost_rows(router, "t_b")
        assert len(rows) == 3
        pairs = {(r["project_id"], r["agent_id"]) for r in rows}
        assert ("projSingle", "agentS") in pairs
        assert ("projMulti", "agentM") in pairs
    finally:
        router.close()


def test_compat_0631944_database_migrates_cleanly(tmp_path: Path) -> None:
    db = tmp_path / "old063.db"
    env = dict(os.environ, PYTHONPATH=str(ROOT), BOXROUTER_DB_PATH=str(db))
    env.pop("BOXROUTER_DATABASE_URL", None)
    proc = subprocess.run(
        ["git", "-C", str(ROOT), "cat-file", "-e", "0631944^{commit}"], capture_output=True
    )
    if proc.returncode != 0:
        pytest.skip("0631944 commit not available")
    snap = tmp_path / "old063_src"
    snap.mkdir()
    archive = subprocess.run(["git", "-C", str(ROOT), "archive", "0631944"], capture_output=True, check=True)
    subprocess.run(["tar", "-x", "-C", str(snap)], input=archive.stdout, check=True)
    code = (
        "from boxrouter.client import BoxRouter\n"
        "from boxrouter.models import BatchRequest, BatchTaskGroup, SandboxRequest, TaskType\n"
        f"r = BoxRouter(db_path={str(db)!r}, allow_simulated_cloud=True, enable_ttl_reaper=False)\n"
        "r.finops.set_budget(tenant_id='t_old', max_daily_tasks=10)\n"
        "j = r.submit_job(BatchRequest(project_id='proj_old', groups=[BatchTaskGroup(task_type=TaskType.LIGHTWEIGHT_SCRIPT, count=2, allow_providers=['e2b'], commands=['echo a','echo b'])]), tenant_id='t_old')\n"
        "ws = r.sessions.create_workspace(tenant_id='t_old', name='ws_old', project_id='proj_ws_old')\n"
        "s = r.sessions.create_session(tenant_id='t_old', workspace_id=ws.workspace_id, request=SandboxRequest(vcpu=1, ram_gb=0.5, allow_providers=['e2b']))\n"
        "r.sessions.pause_session(s.session_id, tenant_id='t_old')\n"
        "print(f'{j.job_id}|{s.session_id}')\n"
        "r.close()\n"
    )
    old = subprocess.run(
        [sys.executable, "-c", code],
        cwd=str(snap),
        env=dict(env, PYTHONPATH=str(snap)),
        check=True,
        capture_output=True,
        text=True,
    )
    old_job_id, old_sess_id = old.stdout.strip().splitlines()[-1].split("|")

    router = BoxRouter(db_path=str(db), allow_simulated_cloud=True, enable_ttl_reaper=False)
    try:
        from boxrouter.diagnostics import run_doctor

        assert router.store._conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert run_doctor(router)["healthy"] is True

        # Old queued job completes cleanly
        router.scheduler.run_job_to_completion(old_job_id, use_warm_pool=True, timeout_sec=30.0)
        assert router.store.get_job(old_job_id, tenant_id="t_old").status.value == "succeeded"

        # Old paused session resumes and inherits its workspace's project_id
        resumed = router.sessions.resume_session(old_sess_id, tenant_id="t_old")
        assert resumed.state == SessionState.ACTIVE
        resume_rows = [r for r in _cost_rows(router, "t_old") if r["task_type"] == "session_resume"]
        assert len(resume_rows) == 1
        assert resume_rows[0]["project_id"] == "proj_ws_old"

        # New job on migrated DB persists project_id and agent_id
        new_job = router.submit_job(
            _batch_req(1, ["e2b"], project_id="proj_new", agent_id="agent_new"),
            tenant_id="t_old",
        )
        router.scheduler.run_job_to_completion(new_job.job_id, use_warm_pool=False, timeout_sec=30.0)
        new_rows = [r for r in _cost_rows(router, "t_old") if r["project_id"] == "proj_new"]
        assert len(new_rows) == 1 and new_rows[0]["agent_id"] == "agent_new"
    finally:
        router.close()


# ---------------------------------------------------------------------------
# Item 4: Rule-scoped project budgets (isolated projects + tenant-wide intact)
# ---------------------------------------------------------------------------


def test_project_budgets_isolated_and_tenant_wide_still_enforced(tmp_path: Path) -> None:
    router = _make_router(tmp_path, "proj_budget.db")
    try:
        # Project-scoped budgets: projA=2, projB=2
        router.finops.set_budget(
            tenant_id="t_pb", project_id="projA", max_daily_tasks=2, over_budget_action=OverBudgetAction.REJECT
        )
        router.finops.set_budget(
            tenant_id="t_pb", project_id="projB", max_daily_tasks=2, over_budget_action=OverBudgetAction.REJECT
        )

        # projA runs 2 tasks via queued job -> succeeds
        ja = router.submit_job(_batch_req(2, ["e2b"], project_id="projA"), tenant_id="t_pb")
        router.scheduler.run_job_to_completion(ja.job_id, use_warm_pool=False, timeout_sec=30.0)
        assert router.store.get_job(ja.job_id).status.value == "succeeded"

        # projA 3rd task is rejected
        with pytest.raises(BudgetExceededError):
            router.spawn(SandboxRequest(vcpu=1, ram_gb=0.5, project_id="projA", allow_providers=["e2b"]), tenant_id="t_pb")

        # projB is isolated from projA and can still run 2 tasks
        jb = router.submit_job(_batch_req(2, ["e2b"], project_id="projB"), tenant_id="t_pb")
        router.scheduler.run_job_to_completion(jb.job_id, use_warm_pool=False, timeout_sec=30.0)
        assert router.store.get_job(jb.job_id).status.value == "succeeded"

        # projB 3rd task is rejected
        with pytest.raises(BudgetExceededError):
            router.spawn(SandboxRequest(vcpu=1, ram_gb=0.5, project_id="projB", allow_providers=["e2b"]), tenant_id="t_pb")
    finally:
        router.close()

    # Tenant-wide rule aggregates across all projects alongside project rules
    router2 = _make_router(tmp_path, "proj_budget_tenant.db")
    try:
        router2.finops.set_budget(
            tenant_id="t_tw", project_id="*", max_daily_tasks=3, over_budget_action=OverBudgetAction.REJECT
        )
        router2.finops.set_budget(
            tenant_id="t_tw", project_id="projA", max_daily_tasks=2, over_budget_action=OverBudgetAction.REJECT
        )
        router2.finops.set_budget(
            tenant_id="t_tw", project_id="projB", max_daily_tasks=2, over_budget_action=OverBudgetAction.REJECT
        )
        router2.spawn(SandboxRequest(vcpu=1, ram_gb=0.5, project_id="projA", allow_providers=["e2b"]), tenant_id="t_tw")
        router2.spawn(SandboxRequest(vcpu=1, ram_gb=0.5, project_id="projA", allow_providers=["e2b"]), tenant_id="t_tw")
        # projA hit its own limit (2)
        with pytest.raises(BudgetExceededError):
            router2.spawn(SandboxRequest(vcpu=1, ram_gb=0.5, project_id="projA", allow_providers=["e2b"]), tenant_id="t_tw")
        # projB can run 1 (total tenant=3)
        router2.spawn(SandboxRequest(vcpu=1, ram_gb=0.5, project_id="projB", allow_providers=["e2b"]), tenant_id="t_tw")
        # projB 2nd hits tenant-wide limit (3+1>3)
        with pytest.raises(BudgetExceededError):
            router2.spawn(SandboxRequest(vcpu=1, ram_gb=0.5, project_id="projB", allow_providers=["e2b"]), tenant_id="t_tw")
    finally:
        router2.close()


# ---------------------------------------------------------------------------
# S-3: BaseException releases reservation AND ends the task claim cleanly
# ---------------------------------------------------------------------------


def test_s3_base_exception_ends_claim_and_releases_reservation(tmp_path: Path) -> None:
    router = _make_router(tmp_path, "s3.db")
    try:
        router.finops.set_budget(
            tenant_id="t_s3", max_daily_tasks=1, over_budget_action=OverBudgetAction.REJECT
        )
        job = router.submit_job(_batch_req(1, ["e2b"]), tenant_id="t_s3")
        task = router.store.claim_next_task(worker_id="w_s3", job_id=job.job_id)
        assert task is not None and task.status == TaskStatus.CLAIMED

        adapter = router._adapters["e2b"]
        orig = adapter.spawn

        def kbd(*args, **kwargs):
            raise KeyboardInterrupt("worker interrupted")

        adapter.spawn = kbd
        try:
            with pytest.raises(KeyboardInterrupt):
                router.scheduler._execute_claimed_task(task, worker_id="w_s3", use_warm_pool=False)
        finally:
            adapter.spawn = orig

        # Reservation released AND claim ended (no orphaned 'claimed' task)
        assert _count_res(router, "t_s3") == 0
        updated = router.store.list_tasks(job.job_id)[0]
        # T-2: an interrupted task is retryable (queued), not terminally failed.
        assert updated.status == TaskStatus.QUEUED
        assert updated.failure_category == "worker_interrupted"
        assert updated.lease_owner is None

        # Another submit can safely take the freed slot and succeed
        job2 = router.submit_job(_batch_req(1, ["e2b"]), tenant_id="t_s3")
        router.scheduler.run_job_to_completion(job2.job_id, use_warm_pool=False, timeout_sec=30.0)
        assert router.store.get_job(job2.job_id).status.value == "succeeded"
    finally:
        router.close()
