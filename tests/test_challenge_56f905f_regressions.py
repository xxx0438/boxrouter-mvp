from __future__ import annotations

import os

import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from boxrouter.client import BoxRouter
from boxrouter.finops import BudgetExceededError, OverBudgetAction
from boxrouter.models import (
    IsolationLevel,
    BatchRequest,
    BatchTaskGroup,
    SandboxRequest,
    TaskStatus,
    TaskType,
)
from boxrouter.task_transfer import bind_task_reservation

ROOT = Path(__file__).resolve().parent.parent


def _make_router(tmp_path: Path, name: str = "test.db") -> BoxRouter:
    br = BoxRouter(db_path=str(tmp_path / name), allow_simulated_cloud=True, enable_ttl_reaper=False)
    if "docker_local" in br.registry._specs:
        br.registry._specs["docker_local"].enabled = False
    return br


def _batch_req(count: int, allow_providers=None) -> BatchRequest:
    return BatchRequest(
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


def _count_res(router: BoxRouter, tenant: str) -> int:
    with router.store._lock:
        return router.store._conn.execute(
            "SELECT COUNT(*) FROM finops_budget_reservations WHERE tenant_id = ?", (tenant,)
        ).fetchone()[0]


def _count_cost(router: BoxRouter, tenant: str) -> int:
    with router.store._lock:
        return router.store._conn.execute(
            "SELECT COUNT(*) FROM finops_cost_records WHERE tenant_id = ?", (tenant,)
        ).fetchone()[0]


def _sess_row(router: BoxRouter, sid: str) -> dict:
    with router.store._lock:
        return dict(
            router.store._conn.execute("SELECT * FROM agent_sessions WHERE session_id = ?", (sid,)).fetchone()
        )


# ---------------------------------------------------------------------------
# T-3: reservation transfer only through the scheduler-only channel
# ---------------------------------------------------------------------------


def _queued_full_job(router: BoxRouter, tenant: str = "t3"):
    router.finops.set_budget(tenant_id=tenant, max_daily_tasks=3, over_budget_action=OverBudgetAction.REJECT)
    job = router.submit_job(_batch_req(3, ["e2b"]), tenant_id=tenant)
    task = router.store.list_tasks(job.job_id)[0]
    return job, f"bres_tsk_{task.task_id}"


def test_t3_public_spawn_and_acquire_ignore_or_reject_internal_transfer_kwargs(tmp_path: Path) -> None:
    router = _make_router(tmp_path, "t3.db")
    try:
        job, rid = _queued_full_job(router)
        req = SandboxRequest(vcpu=1, ram_gb=0.5, allow_providers=["e2b"])
        for kw in (
            {"_task_reservation_id": rid},
            {"_task_reservation_id": rid, "_task_job_id": job.job_id},
            dict(**{"_task_reservation_id": rid, "_task_job_id": job.job_id}),
        ):
            with pytest.raises(BudgetExceededError):
                router.spawn(req, tenant_id="t3", **kw)
        for kw in ({"_task_reservation_id": rid}, {"_task_reservation_id": rid, "_task_job_id": job.job_id}):
            with pytest.raises((TypeError, BudgetExceededError)):
                router.warm_pool.acquire(req, provider_id="e2b", tenant_id="t3", **kw)
        assert _count_res(router, "t3") == 3
        router.scheduler.run_job_to_completion(job.job_id, use_warm_pool=False, timeout_sec=30.0)
        j = router.store.get_job(job.job_id)
        assert j.status.value == "succeeded" and j.succeeded_tasks == 3
    finally:
        router.close()


def test_t3_transfer_refused_unless_task_is_claimed(tmp_path: Path) -> None:
    router = _make_router(tmp_path, "t3b.db")
    try:
        job, rid = _queued_full_job(router)
        req = SandboxRequest(vcpu=1, ram_gb=0.5, allow_providers=["e2b"])
        # Even the scheduler channel cannot transfer a QUEUED task's reservation.
        with bind_task_reservation(rid, job.job_id):
            with pytest.raises(BudgetExceededError):
                router.spawn(req, tenant_id="t3")
            with pytest.raises(BudgetExceededError):
                router.warm_pool.acquire(req, provider_id="e2b", tenant_id="t3")
        assert _count_res(router, "t3") == 3
    finally:
        router.close()


# ---------------------------------------------------------------------------
# T-2: BaseException releases the reservation but keeps the task retryable
# ---------------------------------------------------------------------------


def _interrupt_once(router: BoxRouter, provider: str, exc_type, attr: str):
    adapter = router._adapters[provider]
    orig = getattr(adapter, attr)
    state = {"n": 0}

    def boom(*a, **k):
        state["n"] += 1
        if state["n"] == 1:
            raise exc_type("interrupted")
        return orig(*a, **k)

    setattr(adapter, attr, boom)
    return adapter, orig



def test_t2_interrupted_task_is_requeued_and_job_completes_on_retry(tmp_path: Path) -> None:
    router = _make_router(tmp_path, "t2.db")
    try:
        router.finops.set_budget(tenant_id="t2", max_daily_tasks=1, over_budget_action=OverBudgetAction.REJECT)
        job = router.submit_job(_batch_req(1, ["e2b"]), tenant_id="t2")
        task = router.store.claim_next_task(worker_id="w", job_id=job.job_id)
        adapter, orig = _interrupt_once(router, "e2b", KeyboardInterrupt, "spawn")
        try:
            with pytest.raises(KeyboardInterrupt):
                router.scheduler._execute_claimed_task(task, worker_id="w", use_warm_pool=False)
            assert _count_res(router, "t2") == 0
            t = router.store.list_tasks(job.job_id)[0]
            assert t.status == TaskStatus.QUEUED
            assert t.lease_owner is None
            assert router.store.get_job(job.job_id).status.value in ("queued", "running")
            router.scheduler.run_job_to_completion(job.job_id, use_warm_pool=False, timeout_sec=30.0)
        finally:
            adapter.spawn = orig
        j = router.store.get_job(job.job_id)
        assert j.status.value == "succeeded" and j.succeeded_tasks == 1
        assert _count_res(router, "t2") == 0
        assert _count_cost(router, "t2") == 1
    finally:
        router.close()


def test_t2_interrupted_batch_tasks_are_requeued(tmp_path: Path) -> None:
    router = _make_router(tmp_path, "t2b.db")
    try:
        req = _batch_req(3, ["modal"])
        # LIGHTWEIGHT profile floor is PROCESS (matches simulated cloud isolation).
        req.groups[0].task_type = TaskType.LIGHTWEIGHT_SCRIPT
        req.groups[0].allow_sandbox_reuse = False
        job = router.submit_job(req, tenant_id="t2b")
        tasks = router.store.claim_batch_shard_tasks(worker_id="w", max_batch_size=16, job_id=job.job_id)
        assert len(tasks) == 3
        assert all(t.invocation_mode.value == "batch_job" for t in tasks)
        adapter = router._adapters["modal"]
        orig = adapter.submit_batch

        def kbd(*a, **k):
            raise SystemExit("interrupted")

        adapter.submit_batch = kbd
        try:
            with pytest.raises(SystemExit):
                router.scheduler._execute_claimed_batch(tasks, worker_id="w")
        finally:
            adapter.submit_batch = orig
        assert _count_res(router, "t2b") == 0
        sts = {t.status for t in router.store.list_tasks(job.job_id)}
        assert sts == {TaskStatus.QUEUED}
        router.scheduler.run_job_to_completion(job.job_id, timeout_sec=30.0)
        assert router.store.get_job(job.job_id).status.value == "succeeded"
        assert _count_res(router, "t2b") == 0
    finally:
        router.close()


# ---------------------------------------------------------------------------
# T-1: sessions left in 'resuming' by a killed process are recovered
# ---------------------------------------------------------------------------

_CHILD = textwrap.dedent(
    """
    import os, sys
    sys.path.insert(0, sys.argv[5])
    from boxrouter.client import BoxRouter
    from boxrouter.models import SandboxRequest
    db, prov, when, sid_file, root = sys.argv[1:6]
    r = BoxRouter(db_path=db, allow_simulated_cloud=True, enable_ttl_reaper=False)
    r.registry._specs["docker_local"].enabled = False
    ws = r.sessions.create_workspace(tenant_id="t1", name="w", project_id="projA")
    s = r.sessions.create_session(tenant_id="t1", workspace_id=ws.workspace_id,
        request=SandboxRequest(vcpu=1, ram_gb=0.5, allow_providers=[prov], project_id="projA"))
    r.sessions.pause_session(s.session_id, tenant_id="t1")
    open(sid_file, "w").write(s.session_id)
    a = r._adapters[prov]
    if when == "during":
        if prov == "e2b":
            a.resume = lambda *x, **k: os._exit(137)
        else:
            a.restore_snapshot = lambda *x, **k: os._exit(137)
    elif when == "after_restore":
        orig = a.restore_snapshot
        def rr(*x, **k):
            orig(*x, **k)
            os._exit(137)
        a.restore_snapshot = rr
    else:
        o = r.finops.record_execution_cost
        def rc(*x, **k):
            res = o(*x, **k)
            os._exit(137)
            return res
        r.finops.record_execution_cost = rc
    r.sessions.resume_session(s.session_id, tenant_id="t1")
    """
)


def _crash_resume(tmp_path: Path, prov: str, when: str):
    db = str(tmp_path / f"t1_{prov}_{when}.db")
    sid_file = db + ".sid"
    cp = subprocess.run(
        [sys.executable, "-c", _CHILD, db, prov, when, sid_file, str(ROOT)],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert cp.returncode == 137, cp.stderr
    return db, Path(sid_file).read_text()


def _legacy_stuck(router: BoxRouter, sid: str) -> None:
    """Simulate a row left by 56f905f: state resuming, no owner recorded."""
    with router.store._lock:
        router.store._conn.execute(
            "UPDATE agent_sessions SET state = 'resuming', resume_owner = NULL WHERE session_id = ?", (sid,)
        )



def test_t1_native_resume_killed_midway_recovers_to_paused_and_can_resume(tmp_path: Path) -> None:
    db, sid = _crash_resume(tmp_path, "e2b", "during")
    router = BoxRouter(db_path=db, allow_simulated_cloud=True, enable_ttl_reaper=False)
    try:
        row = _sess_row(router, sid)
        assert row["state"] == "paused"
        before = _count_cost(router, "t1")
        assert router.sessions.resume_session(sid, tenant_id="t1").state.value == "active"
        assert _count_cost(router, "t1") == before + 1
        assert router.sessions.pause_session(sid, tenant_id="t1").state.value == "paused"
        assert _count_res(router, "t1") == 0
    finally:
        router.close()


def test_t1_native_resume_killed_after_charge_completes_without_double_charge(tmp_path: Path) -> None:
    db, sid = _crash_resume(tmp_path, "e2b", "after_save")
    router = BoxRouter(db_path=db, allow_simulated_cloud=True, enable_ttl_reaper=False)
    try:
        assert _sess_row(router, sid)["state"] == "active"
        assert _count_cost(router, "t1") == 2
    finally:
        router.close()


def test_t1_snapshot_resume_killed_before_restore_recovers_paused_without_double_charge(tmp_path: Path) -> None:
    db, sid = _crash_resume(tmp_path, "local_process", "during")
    router = BoxRouter(db_path=db, allow_simulated_cloud=True, enable_ttl_reaper=False)
    try:
        assert _sess_row(router, sid)["state"] == "paused"
        before = _count_cost(router, "t1")
        assert router.sessions.resume_session(sid, tenant_id="t1").state.value == "active"
        # The crashed attempt was already charged by its rebuild spawn; the retry is not charged again.
        assert _count_cost(router, "t1") == before
    finally:
        router.close()


def test_t1_snapshot_resume_killed_after_restore_completes_as_active(tmp_path: Path) -> None:
    db, sid = _crash_resume(tmp_path, "local_process", "after_restore")
    router = BoxRouter(db_path=db, allow_simulated_cloud=True, enable_ttl_reaper=False)
    try:
        # Killed right after restore returned, before the completion flag was persisted:
        # recovered to paused (retryable); the retry is not charged a second time.
        row = _sess_row(router, sid)
        assert row["state"] in ("paused", "active")
        before = _count_cost(router, "t1")
        if row["state"] == "paused":
            assert router.sessions.resume_session(sid, tenant_id="t1").state.value == "active"
        assert _count_cost(router, "t1") == before
    finally:
        router.close()


def test_t1_legacy_resuming_row_without_owner_is_recovered_on_open(tmp_path: Path) -> None:
    router = _make_router(tmp_path, "legacy.db")
    ws = router.sessions.create_workspace(tenant_id="t1", name="w")
    s = router.sessions.create_session(
        tenant_id="t1", workspace_id=ws.workspace_id, request=SandboxRequest(vcpu=1, ram_gb=0.5, allow_providers=["e2b"])
    )
    router.sessions.pause_session(s.session_id, tenant_id="t1")
    _legacy_stuck(router, s.session_id)
    db = str(tmp_path / "legacy.db")
    router.close()
    router = BoxRouter(db_path=db, allow_simulated_cloud=True, enable_ttl_reaper=False)
    try:
        assert _sess_row(router, s.session_id)["state"] == "paused"
        assert router.sessions.resume_session(s.session_id, tenant_id="t1").state.value == "active"
    finally:
        router.close()


def test_t1_live_resume_in_another_instance_is_not_recovered(tmp_path: Path) -> None:
    import threading
    import time

    db = str(tmp_path / "live.db")
    r1 = BoxRouter(db_path=db, allow_simulated_cloud=True, enable_ttl_reaper=False)
    r1.registry._specs["docker_local"].enabled = False
    try:
        ws = r1.sessions.create_workspace(tenant_id="t1", name="w")
        s = r1.sessions.create_session(
            tenant_id="t1", workspace_id=ws.workspace_id, request=SandboxRequest(vcpu=1, ram_gb=0.5, allow_providers=["e2b"])
        )
        r1.sessions.pause_session(s.session_id, tenant_id="t1")
        a = r1._adapters["e2b"]
        orig = a.resume
        a.resume = lambda *x, **k: (time.sleep(1.5), orig(*x, **k))[1]
        out = []
        th = threading.Thread(target=lambda: out.append(r1.sessions.resume_session(s.session_id, "t1").state.value))
        th.start()
        time.sleep(0.4)
        r2 = BoxRouter(db_path=db, allow_simulated_cloud=True, enable_ttl_reaper=False)
        try:
            assert _sess_row(r2, s.session_id)["state"] == "resuming"
            with pytest.raises(RuntimeError):
                r2.sessions.resume_session(s.session_id, tenant_id="t1")
        finally:
            r2.close()
        th.join()
        assert out == ["active"]
        with r1.store._lock:
            n = r1.store._conn.execute(
                "SELECT COUNT(*) FROM finops_cost_records WHERE task_type = 'session_resume'"
            ).fetchone()[0]
        assert n == 1
    finally:
        r1.close()
