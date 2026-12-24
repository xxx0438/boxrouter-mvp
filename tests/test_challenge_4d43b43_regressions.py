"""Regression tests for challenge 4d43b43 findings (U-1, U-2, U-3, O-1, O-2, T-1 tight budget)."""
from __future__ import annotations

import os

import subprocess
import sys
import textwrap
import threading
from pathlib import Path

import pytest

from boxrouter.client import BoxRouter
from boxrouter.finops import BudgetExceededError, OverBudgetAction
from boxrouter.models import (
    IsolationLevel,
    BatchRequest,
    InvocationMode,
    SandboxRequest,
    SessionState,
    BatchTaskGroup,
    TaskType,
)
from boxrouter.task_transfer import tag_resume_costs

ROOT = Path(__file__).resolve().parents[1]


def _make_router(tmp_path: Path, name: str = "ch4d43.db") -> BoxRouter:
    router = BoxRouter(db_path=str(tmp_path / name), allow_simulated_cloud=True, enable_ttl_reaper=False)
    router.registry._specs["docker_local"].enabled = False
    return router


def _count_cost(router: BoxRouter, tenant: str) -> int:
    with router.store._lock:
        return int(
            router.store._conn.execute(
                "SELECT COUNT(*) FROM finops_cost_records WHERE tenant_id = ?", (tenant,)
            ).fetchone()[0]
        )


def _count_res(router: BoxRouter, tenant: str) -> int:
    with router.store._lock:
        return int(
            router.store._conn.execute(
                "SELECT COUNT(*) FROM finops_budget_reservations WHERE tenant_id = ?", (tenant,)
            ).fetchone()[0]
        )


def _running_sbxs(router: BoxRouter, tenant: str) -> list[str]:
    with router.store._lock:
        rows = router.store._conn.execute(
            "SELECT sandbox_id FROM sandboxes WHERE tenant_id = ? AND state = 'running'",
            (tenant,),
        ).fetchall()
        return [str(r[0]) for r in rows]


def _sess_row(router: BoxRouter, sid: str) -> dict:
    with router.store._lock:
        return dict(
            router.store._conn.execute("SELECT * FROM agent_sessions WHERE session_id = ?", (sid,)).fetchone()
        )


def _batch_job_req(count: int, provider: str = "modal") -> BatchRequest:
    return BatchRequest(
        groups=[
            BatchTaskGroup(
                group_id="g1",
                count=count,
                task_type=TaskType.HEAVY_GPU_INFERENCE,
                avg_active_sec=2,
                avg_idle_sec=0,
                vcpu=1,
                ram_gb=0.5,
                # Simulated cloud reports PROCESS isolation; pin the floor so these
                # adapter-retry tests can run without live provider credentials.
                min_isolation=IsolationLevel.PROCESS,
                allow_sandbox_reuse=False,
                commands=[f"echo task_{i}" for i in range(count)],
                allow_providers=[provider],
            )
        ]
    )


# ---------------------------------------------------------------------------
# U-2: BATCH_JOB retry after BaseException must check/reserve budget
# ---------------------------------------------------------------------------


def test_u2_batch_job_single_task_retry_after_base_exception_respects_budget(tmp_path: Path) -> None:
    router = _make_router(tmp_path, "u2_single.db")
    try:
        tenant = "t_u2_single"
        router.finops.set_budget(
            tenant_id=tenant, max_daily_tasks=1, over_budget_action=OverBudgetAction.REJECT
        )
        job1 = router.submit_job(_batch_job_req(1, "modal"), tenant_id=tenant)
        task1 = router.store.list_tasks(job1.job_id)[0]
        assert task1.invocation_mode == InvocationMode.BATCH_JOB

        adapter = router._adapters["modal"]
        orig_submit = adapter.submit_batch
        submit_calls = 0

        def interrupt_once(req, cmds):
            nonlocal submit_calls
            submit_calls += 1
            raise KeyboardInterrupt("simulated_interrupt")

        adapter.submit_batch = interrupt_once
        claimed = router.store.claim_next_task(worker_id="w1")
        assert claimed is not None and claimed.task_id == task1.task_id
        with pytest.raises(KeyboardInterrupt):
            router.scheduler._execute_claimed_task(claimed, worker_id="w1", use_warm_pool=False)

        # Reservation was released and task1 returned to queued.
        assert _count_res(router, tenant) == 0
        assert router.store.list_tasks(job1.job_id)[0].status.value == "queued"

        # Restore adapter and let job2 consume the single daily quota slot.
        adapter.submit_batch = orig_submit
        job2 = router.submit_job(_batch_job_req(1, "modal"), tenant_id=tenant)
        router.scheduler.run_job_to_completion(job2.job_id, use_warm_pool=False, timeout_sec=30.0)
        assert router.store.get_job(job2.job_id).status.value == "succeeded"
        assert _count_cost(router, tenant) == 1

        # Now retry job1: must NOT call submit_batch and must NOT bypass max_daily_tasks=1.
        retry_calls = 0

        def spy_submit(req, cmds):
            nonlocal retry_calls
            retry_calls += 1
            return orig_submit(req, cmds)

        adapter.submit_batch = spy_submit
        router.scheduler.run_job_to_completion(job1.job_id, use_warm_pool=False, timeout_sec=30.0)
        assert retry_calls == 0
        assert router.store.get_job(job1.job_id).status.value == "failed"
        assert _count_cost(router, tenant) == 1
        assert _count_res(router, tenant) == 0
    finally:
        router.close()


def test_u2_batch_job_shard_retry_after_base_exception_respects_budget(tmp_path: Path) -> None:
    router = _make_router(tmp_path, "u2_shard.db")
    try:
        tenant = "t_u2_shard"
        router.finops.set_budget(
            tenant_id=tenant, max_daily_tasks=2, over_budget_action=OverBudgetAction.REJECT
        )
        job1 = router.submit_job(_batch_job_req(2, "modal"), tenant_id=tenant)
        adapter = router._adapters["modal"]
        orig_submit = adapter.submit_batch

        def interrupt_batch(req, cmds):
            raise KeyboardInterrupt("shard_interrupt")

        adapter.submit_batch = interrupt_batch
        shard_tasks = router.store.claim_batch_shard_tasks(worker_id="w1", max_batch_size=16, job_id=job1.job_id)
        assert len(shard_tasks) == 2
        with pytest.raises(KeyboardInterrupt):
            router.scheduler._execute_claimed_batch(shard_tasks, worker_id="w1")

        assert _count_res(router, tenant) == 0
        assert all(t.status.value == "queued" for t in router.store.list_tasks(job1.job_id))

        # Another job fills 1 of the 2 daily task slots.
        adapter.submit_batch = orig_submit
        job2 = router.submit_job(_batch_job_req(1, "modal"), tenant_id=tenant)
        router.scheduler.run_job_to_completion(job2.job_id, use_warm_pool=False, timeout_sec=30.0)
        assert router.store.get_job(job2.job_id).status.value == "succeeded"
        assert _count_cost(router, tenant) == 1

        # Retry job1 shard: only 1 slot remains, so at most 1 task runs and total cost stays 2.
        shard_retry = router.store.claim_batch_shard_tasks(worker_id="w2", max_batch_size=16, job_id=job1.job_id)
        assert len(shard_retry) == 2
        router.scheduler._execute_claimed_batch(shard_retry, worker_id="w2")
        tasks_after = router.store.list_tasks(job1.job_id)
        statuses = sorted(t.status.value for t in tasks_after)
        assert statuses == ["failed", "succeeded"]
        assert _count_cost(router, tenant) == 2
        assert _count_res(router, tenant) == 0
    finally:
        router.close()


def test_u2_batch_job_retry_succeeds_when_budget_still_available(tmp_path: Path) -> None:
    router = _make_router(tmp_path, "u2_ok.db")
    try:
        tenant = "t_u2_ok"
        router.finops.set_budget(
            tenant_id=tenant, max_daily_tasks=1, over_budget_action=OverBudgetAction.REJECT
        )
        job1 = router.submit_job(_batch_job_req(1, "modal"), tenant_id=tenant)
        adapter = router._adapters["modal"]
        orig_submit = adapter.submit_batch
        adapter.submit_batch = lambda req, cmds: (_ for _ in ()).throw(KeyboardInterrupt("transient_kill"))

        claimed = router.store.claim_next_task(worker_id="w1")
        with pytest.raises(KeyboardInterrupt):
            router.scheduler._execute_claimed_task(claimed, worker_id="w1", use_warm_pool=False)

        assert _count_res(router, tenant) == 0
        adapter.submit_batch = orig_submit
        router.scheduler.run_job_to_completion(job1.job_id, use_warm_pool=False, timeout_sec=30.0)
        assert router.store.get_job(job1.job_id).status.value == "succeeded"
        assert _count_cost(router, tenant) == 1
        assert _count_res(router, tenant) == 0
    finally:
        router.close()


# ---------------------------------------------------------------------------
# O-1: close_session during in-progress resume wins and terminates sandboxes
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "provider,hook_attr",
    [("e2b", "resume"), ("local_process", "spawn"), ("local_process", "restore_snapshot")],
)
def test_o1_close_during_in_progress_resume_wins_and_terminates_sandbox(
    tmp_path: Path, provider: str, hook_attr: str
) -> None:
    router = _make_router(tmp_path, f"o1_{provider}.db")
    try:
        tenant = f"t_o1_{provider}"
        ws = router.sessions.create_workspace(tenant_id=tenant, name="w", project_id="projA")
        sess = router.sessions.create_session(
            tenant_id=tenant,
            workspace_id=ws.workspace_id,
            request=SandboxRequest(vcpu=1, ram_gb=0.5, allow_providers=[provider], project_id="projA"),
        )
        router.sessions.pause_session(sess.session_id, tenant_id=tenant)

        adapter = router._adapters[provider]
        orig_fn = getattr(adapter, hook_attr)
        entered = threading.Event()
        proceed = threading.Event()

        def hooked(*args, **kwargs):
            entered.set()
            assert proceed.wait(timeout=10.0)
            return orig_fn(*args, **kwargs)

        setattr(adapter, hook_attr, hooked)
        resume_err: list[BaseException] = []

        def worker():
            try:
                router.sessions.resume_session(sess.session_id, tenant_id=tenant)
            except BaseException as exc:
                resume_err.append(exc)

        t = threading.Thread(target=worker)
        t.start()
        assert entered.wait(timeout=10.0)

        closed = router.sessions.close_session(sess.session_id, tenant_id=tenant)
        assert closed.state == SessionState.CLOSED

        proceed.set()
        t.join(timeout=10.0)
        assert not t.is_alive()

        # Concurrent resume must notice the close and fail instead of reviving the session.
        assert len(resume_err) == 1
        row = _sess_row(router, sess.session_id)
        assert row["state"] == SessionState.CLOSED.value
        assert row["sandbox_id"] is None
        assert _running_sbxs(router, tenant) == []
        assert _count_res(router, tenant) == 0
    finally:
        router.close()


# ---------------------------------------------------------------------------
# O-2: restore_snapshot failure terminates rebuilt sandbox & leaves no charge
# ---------------------------------------------------------------------------


def test_o2_restore_snapshot_failure_terminates_sandbox_and_removes_charge(tmp_path: Path) -> None:
    router = _make_router(tmp_path, "o2.db")
    try:
        tenant = "t_o2"
        ws = router.sessions.create_workspace(tenant_id=tenant, name="w", project_id="projA")
        sess = router.sessions.create_session(
            tenant_id=tenant,
            workspace_id=ws.workspace_id,
            request=SandboxRequest(vcpu=1, ram_gb=0.5, allow_providers=["local_process"], project_id="projA"),
        )
        router.sessions.pause_session(sess.session_id, tenant_id=tenant)
        costs_before = _count_cost(router, tenant)
        assert costs_before == 1
        assert _running_sbxs(router, tenant) == []

        adapter = router._adapters["local_process"]
        orig_restore = adapter.restore_snapshot

        def corrupt_restore(*args, **kwargs):
            raise RuntimeError("snapshot_corrupt")

        adapter.restore_snapshot = corrupt_restore
        with pytest.raises(RuntimeError, match="snapshot_corrupt"):
            router.sessions.resume_session(sess.session_id, tenant_id=tenant)

        row = _sess_row(router, sess.session_id)
        assert row["state"] == SessionState.PAUSED.value
        assert row["resume_token"] is None
        assert _running_sbxs(router, tenant) == []
        assert _count_cost(router, tenant) == costs_before

        # Fix restore and retry: succeeds with exactly 1 running sandbox and 1 resume charge.
        adapter.restore_snapshot = orig_restore
        resumed = router.sessions.resume_session(sess.session_id, tenant_id=tenant)
        assert resumed.state == SessionState.ACTIVE
        assert len(_running_sbxs(router, tenant)) == 1
        assert _count_cost(router, tenant) == costs_before + 1
    finally:
        router.close()


# ---------------------------------------------------------------------------
# U-1 & Tight budget edge from T-1 (subprocess SIGKILL recovery)
# ---------------------------------------------------------------------------

_SNAP_CRASH_CHILD = textwrap.dedent(
    """
    import os, sys
    sys.path.insert(0, sys.argv[5])
    from boxrouter.client import BoxRouter
    from boxrouter.finops import OverBudgetAction
    from boxrouter.models import SandboxRequest

    db, tenant, mode, sid_file = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
    r = BoxRouter(db_path=db, allow_simulated_cloud=True, enable_ttl_reaper=False)
    r.registry._specs["docker_local"].enabled = False
    if mode == "tight_budget":
        r.finops.set_budget(tenant_id=tenant, max_daily_tasks=2, over_budget_action=OverBudgetAction.REJECT)
    ws = r.sessions.create_workspace(tenant_id=tenant, name="w", project_id="projA")
    s = r.sessions.create_session(
        tenant_id=tenant,
        workspace_id=ws.workspace_id,
        request=SandboxRequest(vcpu=1, ram_gb=0.5, allow_providers=["local_process"], project_id="projA"),
    )
    r.sessions.pause_session(s.session_id, tenant_id=tenant)
    open(sid_file, "w").write(s.session_id)

    if mode == "after_spawn_before_res_sbx":
        orig_spawn = r.spawn
        def kill_after_spawn(*a, **k):
            box = orig_spawn(*a, **k)
            os._exit(137)
            return box
        r.spawn = kill_after_spawn
    elif mode == "tight_budget":
        r._adapters["local_process"].restore_snapshot = lambda *a, **k: os._exit(137)

    r.sessions.resume_session(s.session_id, tenant_id=tenant)
    """
)


def _run_crash_child(tmp_path: Path, tenant: str, mode: str) -> tuple[str, str]:
    db = str(tmp_path / f"{mode}.db")
    sid_file = db + ".sid"
    cp = subprocess.run(
        [sys.executable, "-c", _SNAP_CRASH_CHILD, db, tenant, mode, sid_file, str(ROOT)],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert cp.returncode == 137, cp.stderr
    return db, Path(sid_file).read_text().strip()


def test_u1_snapshot_resume_killed_after_spawn_before_update_terminates_orphan(tmp_path: Path) -> None:
    tenant = "t_u1"
    db, sid = _run_crash_child(tmp_path, tenant, "after_spawn_before_res_sbx")
    router = BoxRouter(db_path=db, allow_simulated_cloud=True, enable_ttl_reaper=False)
    try:
        row = _sess_row(router, sid)
        assert row["state"] == SessionState.PAUSED.value
        # Orphan sandbox from charged_sbx must be terminated on recovery (not leaked!).
        assert _running_sbxs(router, tenant) == []
        assert _count_cost(router, tenant) == 2

        resumed = router.sessions.resume_session(sid, tenant_id=tenant)
        assert resumed.state == SessionState.ACTIVE
        assert len(_running_sbxs(router, tenant)) == 1
        assert _count_cost(router, tenant) == 2
    finally:
        router.close()


def test_t1_tight_budget_snapshot_resume_retry_reuses_charge_without_bypass(tmp_path: Path) -> None:
    tenant = "t_tight"
    db, sid = _run_crash_child(tmp_path, tenant, "tight_budget")
    router = BoxRouter(db_path=db, allow_simulated_cloud=True, enable_ttl_reaper=False)
    try:
        router.registry._specs["docker_local"].enabled = False
        row = _sess_row(router, sid)
        assert row["state"] == SessionState.PAUSED.value
        assert row["resume_token"] is not None
        assert _running_sbxs(router, tenant) == []
        assert _count_cost(router, tenant) == 2

        # With max_daily_tasks=2, retrying the already-charged resume must succeed and reuse the charge.
        resumed = router.sessions.resume_session(sid, tenant_id=tenant)
        assert resumed.state == SessionState.ACTIVE
        assert _sess_row(router, sid)["resume_token"] is None
        assert len(_running_sbxs(router, tenant)) == 1
        assert _count_cost(router, tenant) == 2
        assert _count_res(router, tenant) == 0

        # Verify no budget bypass was opened: additional spawns or fresh resumes are rejected.
        req = SandboxRequest(vcpu=1, ram_gb=0.5, allow_providers=["local_process"], project_id="projA")
        with pytest.raises(BudgetExceededError):
            router.spawn(req, tenant_id=tenant)
        with tag_resume_costs("forged_token"):
            with pytest.raises(BudgetExceededError):
                router.spawn(req, tenant_id=tenant)

        router.sessions.pause_session(sid, tenant_id=tenant)
        with pytest.raises(BudgetExceededError):
            router.sessions.resume_session(sid, tenant_id=tenant)
        assert _count_cost(router, tenant) == 2
    finally:
        router.close()


# ---------------------------------------------------------------------------
# U-3: WARM_POOL_REUSE BaseException marks sandbox unhealthy (not idle)
# ---------------------------------------------------------------------------


def test_u3_warm_pool_base_exception_does_not_return_dirty_sandbox_as_idle(tmp_path: Path) -> None:
    router = _make_router(tmp_path, "u3.db")
    try:
        tenant = "t_u3"
        router.warm_pool.prewarm(
            SandboxRequest(vcpu=1, ram_gb=0.5, allow_providers=["e2b"]),
            count=1,
            tenant_id=tenant,
        )
        entries_before = router.store.pool_list(tenant_id=tenant)
        assert len(entries_before) == 1
        prewarmed_sbx_id = entries_before[0]["sandbox_id"]

        job = router.submit_job(
            BatchRequest(
                groups=[
                    BatchTaskGroup(
                        group_id="g1",
                        count=1,
                        task_type=TaskType.LIGHTWEIGHT_SCRIPT,
                        avg_active_sec=2,
                        avg_idle_sec=0,
                        vcpu=1,
                        ram_gb=0.5,
                        commands=["echo hi"],
                        allow_providers=["e2b"],
                    )
                ]
            ),
            tenant_id=tenant,
        )
        task = router.store.list_tasks(job.job_id)[0]
        # Updated 2026-12-24: batch planning now prices on the published billing
        # basis (E2B per second, no per-invocation fee, no 30 s minimum), so a
        # single 2 s call is planned as ephemeral. This test is about the warm
        # pool execution path, so the claimed task is put in warm-pool mode.
        with router.store._lock:
            router.store._conn.execute(
                "UPDATE tasks SET invocation_mode = ? WHERE task_id = ?",
                (InvocationMode.WARM_POOL_REUSE.value, task.task_id),
            )
        task = router.store.list_tasks(job.job_id)[0]
        assert task.invocation_mode == InvocationMode.WARM_POOL_REUSE

        adapter = router._adapters["e2b"]
        orig_exec = adapter.exec

        def interrupt_exec(*args, **kwargs):
            raise KeyboardInterrupt("exec_interrupted")

        adapter.exec = interrupt_exec
        claimed = router.store.claim_next_task(worker_id="w1")
        assert claimed is not None and claimed.task_id == task.task_id
        with pytest.raises(KeyboardInterrupt):
            router.scheduler._execute_claimed_task(claimed, worker_id="w1", use_warm_pool=True)

        # Interrupted sandbox must NOT be returned as idle in the warm pool.
        entries_after = router.store.pool_list(tenant_id=tenant)
        by_id = {e["sandbox_id"]: e["state"] for e in entries_after}
        assert by_id[prewarmed_sbx_id] != "idle"
        assert by_id[prewarmed_sbx_id] == "terminated"
        assert _count_res(router, tenant) == 0
        assert router.store.list_tasks(job.job_id)[0].status.value == "queued"

        # Restore exec and verify the retried job still succeeds cleanly on a fresh sandbox.
        adapter.exec = orig_exec
        router.scheduler.run_job_to_completion(job.job_id, use_warm_pool=True, timeout_sec=30.0)
        assert router.store.get_job(job.job_id).status.value == "succeeded"
    finally:
        router.close()
