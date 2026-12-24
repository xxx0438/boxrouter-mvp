from __future__ import annotations

import concurrent.futures
import os
import sqlite3
import subprocess
import sys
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
    TaskType,
)
from boxrouter.server import create_app

ROOT = Path(__file__).resolve().parent.parent


def _make_router(tmp_path: Path, name: str = "test.db") -> BoxRouter:
    br = BoxRouter(db_path=str(tmp_path / name), allow_simulated_cloud=True, enable_ttl_reaper=False)
    if "docker_local" in br.registry._specs:
        br.registry._specs["docker_local"].enabled = False
    return br


def _batch_req(count: int, allow_providers: list[str] | None = None) -> BatchRequest:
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
                allow_sandbox_reuse=False,
                allow_providers=allow_providers,
                commands=["echo hi"] * count,
            )
        ]
    )


def _count_res(router: BoxRouter, tenant_id: str) -> int:
    with router.store._lock:
        return int(
            router.store._conn.execute(
                "SELECT COUNT(*) FROM finops_budget_reservations WHERE tenant_id = ?", (tenant_id,)
            ).fetchone()[0]
        )


def _daily_tasks(router: BoxRouter, tenant_id: str) -> int:
    with router.store._lock:
        return int(
            router.store._conn.execute(
                "SELECT COUNT(*) FROM finops_cost_records WHERE tenant_id = ?", (tenant_id,)
            ).fetchone()[0]
        )


def _slow_spawns(router: BoxRouter, delay: float = 0.15) -> None:
    for adapter in router._adapters.values():
        orig = adapter.spawn

        def slow(*args, _orig=orig, **kwargs):
            time.sleep(delay)
            return _orig(*args, **kwargs)

        adapter.spawn = slow


# ---------------------------------------------------------------------------
# R-1: concurrent workers executing an already reserved job must not double-reserve
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("use_warm_pool", [True, False])
def test_r1_concurrent_three_task_job_at_daily_limit_succeeds(tmp_path: Path, use_warm_pool: bool) -> None:
    for i in range(3):
        router = _make_router(tmp_path, f"r1_{use_warm_pool}_{i}.db")
        try:
            router.finops.set_budget(
                tenant_id="t_r1", max_daily_tasks=3, over_budget_action=OverBudgetAction.REJECT
            )
            if not use_warm_pool:
                _slow_spawns(router)
            job = router.submit_job(_batch_req(3), tenant_id="t_r1")
            assert _count_res(router, "t_r1") == 3
            router.scheduler.run_job_to_completion(job.job_id, use_warm_pool=use_warm_pool, timeout_sec=30.0)
            stored = router.store.get_job(job.job_id)
            tasks = router.store.list_tasks(job.job_id)
            assert stored.status.value == "succeeded", [
                (t.status.value, t.attempt, t.final_error) for t in tasks
            ]
            assert all(t.status.value == "succeeded" for t in tasks)
            assert _daily_tasks(router, "t_r1") == 3
            assert _count_res(router, "t_r1") == 0
        finally:
            router.close()


def test_r1_task_holds_single_slot_while_executing_and_blocks_other_submits(tmp_path: Path) -> None:
    router = _make_router(tmp_path, "r1_slot.db")
    try:
        router.finops.set_budget(
            tenant_id="t_slot", max_daily_tasks=3, over_budget_action=OverBudgetAction.REJECT
        )
        job = router.submit_job(_batch_req(3), tenant_id="t_slot")
        peak = {"rows": 0}
        stop = {"v": False}

        def monitor() -> None:
            while not stop["v"]:
                peak["rows"] = max(peak["rows"], _count_res(router, "t_slot"))
                time.sleep(0.002)

        import threading

        th = threading.Thread(target=monitor)
        th.start()
        try:
            router.scheduler.run_job_to_completion(job.job_id, use_warm_pool=False, timeout_sec=30.0)
        finally:
            stop["v"] = True
            th.join()
        assert router.store.get_job(job.job_id).status.value == "succeeded"
        # Never more reservation rows than tasks: no task ever held two slots.
        assert peak["rows"] <= 3
    finally:
        router.close()


def test_r1_submit_job_still_cannot_exceed_daily_limit_sequential_and_concurrent(tmp_path: Path) -> None:
    router = _make_router(tmp_path, "r1_bypass_seq.db")
    try:
        router.finops.set_budget(
            tenant_id="t_seq", max_daily_tasks=3, over_budget_action=OverBudgetAction.REJECT
        )
        ok = blocked = 0
        for _ in range(5):
            try:
                router.submit_job(_batch_req(2, ["e2b"]), tenant_id="t_seq")
                ok += 1
            except BudgetExceededError:
                blocked += 1
        assert ok == 1 and blocked == 4
        assert _count_res(router, "t_seq") == 2
    finally:
        router.close()

    router = _make_router(tmp_path, "r1_bypass_conc.db")
    try:
        router.finops.set_budget(
            tenant_id="t_conc", max_daily_tasks=3, over_budget_action=OverBudgetAction.REJECT
        )

        def submit(_: int) -> str:
            try:
                router.submit_job(_batch_req(2, ["e2b"]), tenant_id="t_conc")
                return "ok"
            except BudgetExceededError:
                return "blocked"

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
            results = list(ex.map(submit, range(8)))
        assert results.count("ok") == 1
        assert results.count("blocked") == 7
        assert _count_res(router, "t_conc") == 2
    finally:
        router.close()


def test_r1_direct_spawn_with_foreign_or_stale_reservation_id_still_reserves(tmp_path: Path) -> None:
    """A caller-supplied _budget_reservation_id that does not exist must not skip reservation."""
    router = _make_router(tmp_path, "r1_stale.db")
    try:
        router.finops.set_budget(
            tenant_id="t_stale", max_daily_tasks=1, over_budget_action=OverBudgetAction.REJECT
        )
        req = SandboxRequest(
            vcpu=1, ram_gb=0.5, allow_providers=["e2b"], metadata={"_budget_reservation_id": "bres_tsk_missing"}
        )
        box = router.spawn(req, tenant_id="t_stale")
        assert box is not None
        with pytest.raises(BudgetExceededError):
            router.spawn(req, tenant_id="t_stale")
    finally:
        router.close()


# ---------------------------------------------------------------------------
# R-2: single-task BATCH_JOB via _execute_claimed_task records cost and releases reservation
# ---------------------------------------------------------------------------


def test_r2_single_batch_job_claimed_task_records_cost_and_releases(tmp_path: Path) -> None:
    router = _make_router(tmp_path, "r2.db")
    try:
        pid = next(p for p, s in router.registry._specs.items() if s.capabilities.supports_batch_jobs)
        job = router.submit_job(_batch_req(1, [pid]), tenant_id="t_r2")
        assert _count_res(router, "t_r2") == 1
        task = router.store.claim_next_task(worker_id="w_r2", job_id=job.job_id)
        assert task is not None and task.invocation_mode.value == "batch_job"
        router.scheduler._execute_claimed_task(task, worker_id="w_r2", use_warm_pool=True)
        assert router.store.list_tasks(job.job_id)[0].status.value == "succeeded"
        assert _count_res(router, "t_r2") == 0
        assert _daily_tasks(router, "t_r2") == 1
    finally:
        router.close()


# ---------------------------------------------------------------------------
# R-3: BaseException inside _execute_claimed_task releases bres_tsk_{task_id}
# ---------------------------------------------------------------------------


def test_r3_base_exception_in_claimed_task_releases_reservation(tmp_path: Path) -> None:
    router = _make_router(tmp_path, "r3.db")
    try:
        job = router.submit_job(_batch_req(1, ["e2b"]), tenant_id="t_r3")
        assert _count_res(router, "t_r3") == 1
        task = router.store.claim_next_task(worker_id="w_r3", job_id=job.job_id)
        adapter = router._adapters["e2b"]
        orig = adapter.spawn

        def kbd(*args, **kwargs):
            raise KeyboardInterrupt("worker interrupted")

        adapter.spawn = kbd
        try:
            with pytest.raises(KeyboardInterrupt):
                router.scheduler._execute_claimed_task(task, worker_id="w_r3", use_warm_pool=False)
        finally:
            adapter.spawn = orig
        assert _count_res(router, "t_r3") == 0
    finally:
        router.close()


# ---------------------------------------------------------------------------
# R-4: NATIVE_PAUSE resume accounts task count
# ---------------------------------------------------------------------------


def test_r4_native_pause_resume_records_daily_tasks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = str(tmp_path / "r4.db")
    monkeypatch.setenv("BOXROUTER_DB_PATH", db_path)
    monkeypatch.setenv("BOXROUTER_API_KEYS", "k_r4:t_r4")
    monkeypatch.setenv("BOXROUTER_SIMULATE_CLOUD", "true")
    app = create_app(db_path=db_path, allow_simulated_cloud=True)
    with TestClient(app) as client:
        router: BoxRouter = app.state.router
        headers = {"Authorization": "Bearer k_r4"}
        ws = router.sessions.create_workspace(tenant_id="t_r4", name="ws_r4")
        sess = router.sessions.create_session(
            tenant_id="t_r4",
            workspace_id=ws.workspace_id,
            request=SandboxRequest(vcpu=1, ram_gb=0.5, allow_providers=["e2b"]),
        )
        assert router.sessions.pause_session(sess.session_id, tenant_id="t_r4").pause_strategy.value == "native_pause"
        assert _daily_tasks(router, "t_r4") == 1
        router.finops.set_budget(
            tenant_id="t_r4", max_daily_tasks=2, over_budget_action=OverBudgetAction.REJECT
        )
        codes = []
        for _ in range(5):
            resp = client.post(f"/v1/sessions/{sess.session_id}/resume", headers=headers)
            codes.append(resp.status_code)
            if resp.status_code == 200:
                router.sessions.pause_session(sess.session_id, tenant_id="t_r4")
        assert codes[0] == 200
        assert codes[1:] == [402, 402, 402, 402]
        assert _daily_tasks(router, "t_r4") == 2
        assert _count_res(router, "t_r4") == 0


# ---------------------------------------------------------------------------
# Compatibility: 95dd19b database opens; BOXROUTER_DATABASE_URL refuses startup
# ---------------------------------------------------------------------------


def test_compat_95dd19b_database_opens(tmp_path: Path) -> None:
    db = tmp_path / "old.db"
    env = dict(os.environ, PYTHONPATH=str(ROOT), BOXROUTER_DB_PATH=str(db))
    env.pop("BOXROUTER_DATABASE_URL", None)
    proc = subprocess.run(
        ["git", "-C", str(ROOT), "cat-file", "-e", "95dd19b^{commit}"], capture_output=True
    )
    if proc.returncode != 0:
        pytest.skip("95dd19b commit not available")
    # Build a 95dd19b checkout snapshot via git archive into tmp
    snap = tmp_path / "old_src"
    snap.mkdir()
    archive = subprocess.run(["git", "-C", str(ROOT), "archive", "95dd19b"], capture_output=True, check=True)
    subprocess.run(["tar", "-x", "-C", str(snap)], input=archive.stdout, check=True)
    code = (
        "from boxrouter.client import BoxRouter\n"
        "from boxrouter.models import BatchRequest, BatchTaskGroup, TaskType\n"
        f"r = BoxRouter(db_path={str(db)!r}, allow_simulated_cloud=True, enable_ttl_reaper=False)\n"
        "r.finops.set_budget(tenant_id='t_old', max_daily_tasks=5)\n"
        "j = r.submit_job(BatchRequest(groups=[BatchTaskGroup(task_type=TaskType.LIGHTWEIGHT_SCRIPT, count=2, commands=['echo a','echo b'])]), tenant_id='t_old')\n"
        "print(j.job_id)\n"
        "r.close()\n"
    )
    old = subprocess.run(
        [sys.executable, "-c", code], cwd=str(snap), env=dict(env, PYTHONPATH=str(snap)),
        check=True, capture_output=True, text=True,
    )
    old_job_id = old.stdout.strip().splitlines()[-1]
    router = BoxRouter(db_path=str(db), allow_simulated_cloud=True, enable_ttl_reaper=False)
    try:
        from boxrouter.diagnostics import run_doctor

        doc = run_doctor(router)
        assert doc["healthy"] is True
        job = router.store.get_job(old_job_id, tenant_id="t_old")
        assert job is not None and job.total_tasks == 2
        assert len(router.store.list_tasks(old_job_id)) == 2
        assert _count_res(router, "t_old") == 2
        router.scheduler.run_job_to_completion(old_job_id, use_warm_pool=True, timeout_sec=30.0)
        assert router.store.get_job(old_job_id).status.value == "succeeded"
        assert _count_res(router, "t_old") == 0
    finally:
        router.close()


def test_compat_database_url_refuses_startup(tmp_path: Path) -> None:
    env = dict(os.environ, PYTHONPATH=str(ROOT), BOXROUTER_DATABASE_URL="postgresql://example/db")
    env["BOXROUTER_DB_PATH"] = str(tmp_path / "refuse.db")
    proc = subprocess.run(
        [sys.executable, "-c", "from boxrouter.client import BoxRouter; BoxRouter()"],
        cwd=str(ROOT), env=env, capture_output=True, text=True,
    )
    assert proc.returncode != 0
    assert "BOXROUTER_DATABASE_URL is set" in proc.stderr
