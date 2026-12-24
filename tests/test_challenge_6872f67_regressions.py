"""Regression tests for challenge 6872f67 findings (N-1, N-2, N-3)."""
from __future__ import annotations

import subprocess
import sys
import textwrap
import threading
from pathlib import Path

import pytest

from boxrouter.client import BoxRouter
from boxrouter.models import SandboxRequest, SessionState

ROOT = Path(__file__).resolve().parents[1]


def _make_router(tmp_path: Path, name: str) -> BoxRouter:
    router = BoxRouter(db_path=str(tmp_path / name), allow_simulated_cloud=True, enable_ttl_reaper=False)
    router.registry._specs["docker_local"].enabled = False
    return router


def _count_cost(router: BoxRouter, tenant: str) -> int:
    with router.store._lock:
        return int(router.store._conn.execute(
            "SELECT COUNT(*) FROM finops_cost_records WHERE tenant_id = ?", (tenant,)).fetchone()[0])


def _count_res(router: BoxRouter, tenant: str) -> int:
    with router.store._lock:
        return int(router.store._conn.execute(
            "SELECT COUNT(*) FROM finops_budget_reservations WHERE tenant_id = ?", (tenant,)).fetchone()[0])


def _running_sbxs(router: BoxRouter, tenant: str) -> list[str]:
    with router.store._lock:
        return [str(r[0]) for r in router.store._conn.execute(
            "SELECT sandbox_id FROM sandboxes WHERE tenant_id = ? AND state = 'running'", (tenant,)).fetchall()]


def _sbx_state(router: BoxRouter, sbx: str) -> str:
    with router.store._lock:
        return str(router.store._conn.execute(
            "SELECT state FROM sandboxes WHERE sandbox_id = ?", (sbx,)).fetchone()[0])


def _sess_row(router: BoxRouter, sid: str) -> dict:
    with router.store._lock:
        return dict(router.store._conn.execute(
            "SELECT * FROM agent_sessions WHERE session_id = ?", (sid,)).fetchone())


def _mk_session(router: BoxRouter, tenant: str, prov: str, ws_id: str | None = None):
    if ws_id is None:
        ws_id = router.sessions.create_workspace(tenant_id=tenant, name="w", project_id="projA").workspace_id
    return router.sessions.create_session(
        tenant_id=tenant, workspace_id=ws_id,
        request=SandboxRequest(vcpu=1, ram_gb=0.5, allow_providers=[prov], project_id="projA"))


# ---------------------------------------------------------------------------
# N-1: crash inside spawn() after save_sandbox, before record_execution_cost
# ---------------------------------------------------------------------------

_CHILD = textwrap.dedent(
    """
    import os, sys
    sys.path.insert(0, sys.argv[4])
    from boxrouter.client import BoxRouter
    from boxrouter.models import SandboxRequest

    db, tenant, ids_file = sys.argv[1], sys.argv[2], sys.argv[3]
    r = BoxRouter(db_path=db, allow_simulated_cloud=True, enable_ttl_reaper=False)
    r.registry._specs["docker_local"].enabled = False
    ws = r.sessions.create_workspace(tenant_id=tenant, name="w", project_id="projA")
    req = SandboxRequest(vcpu=1, ram_gb=0.5, allow_providers=["local_process"], project_id="projA")
    s = r.sessions.create_session(tenant_id=tenant, workspace_id=ws.workspace_id, request=req)
    # Another active session in the SAME workspace: recovery must not kill its sandbox.
    other = r.sessions.create_session(tenant_id=tenant, workspace_id=ws.workspace_id, request=req)
    r.sessions.pause_session(s.session_id, tenant_id=tenant)
    open(ids_file, "w").write(s.session_id + "\\n" + other.sandbox_id)
    orig = r.finops.record_execution_cost
    def before_cost(*a, **k):
        os._exit(137)
    r.finops.record_execution_cost = before_cost
    r.sessions.resume_session(s.session_id, tenant_id=tenant)
    """
)


def test_n1_crash_inside_spawn_before_cost_record_terminates_orphan_and_releases_reservation(tmp_path: Path) -> None:
    tenant = "t_n1"
    db = str(tmp_path / "n1.db")
    ids_file = db + ".ids"
    cp = subprocess.run([sys.executable, "-c", _CHILD, db, tenant, ids_file, str(ROOT)],
                        capture_output=True, text=True, timeout=60)
    assert cp.returncode == 137, cp.stderr
    sid, other_sbx = Path(ids_file).read_text().split("\n")
    router = BoxRouter(db_path=db, allow_simulated_cloud=True, enable_ttl_reaper=False)
    try:
        router.registry._specs["docker_local"].enabled = False
        row = _sess_row(router, sid)
        assert row["state"] == SessionState.PAUSED.value
        assert _count_cost(router, tenant) == 2  # two session creations, no resume charge
        assert _sbx_state(router, other_sbx) == "running"
        assert _running_sbxs(router, tenant) == [other_sbx]
        assert _count_res(router, tenant) == 0

        resumed = router.sessions.resume_session(sid, tenant_id=tenant)
        assert resumed.state == SessionState.ACTIVE
        assert sorted(_running_sbxs(router, tenant)) == sorted([other_sbx, resumed.sandbox_id])
        assert _count_res(router, tenant) == 0
    finally:
        router.close()


# ---------------------------------------------------------------------------
# N-2 / N-3: close_session interrupting a resume -> consistent error + no resume charge
# ---------------------------------------------------------------------------

def _close_during(router: BoxRouter, tenant: str, sid: str, obj, attr: str, after: bool):
    orig = getattr(obj, attr)
    entered, proceed = threading.Event(), threading.Event()

    def hooked(*a, **k):
        if after:
            res = orig(*a, **k)
        entered.set()
        assert proceed.wait(10.0)
        if not after:
            return orig(*a, **k)
        return res

    setattr(obj, attr, hooked)
    errs: list[BaseException] = []

    def worker():
        try:
            router.sessions.resume_session(sid, tenant_id=tenant)
        except BaseException as e:  # noqa: BLE001
            errs.append(e)

    t = threading.Thread(target=worker)
    t.start()
    assert entered.wait(10.0)
    assert router.sessions.close_session(sid, tenant_id=tenant).state == SessionState.CLOSED
    proceed.set()
    t.join(10.0)
    setattr(obj, attr, orig)
    assert not t.is_alive()
    return errs


@pytest.mark.parametrize(
    "prov,target,attr,after",
    [
        ("local_process", "spawn", "spawn", False),
        ("local_process", "spawn", "spawn", True),
        ("local_process", "adapter", "restore_snapshot", False),
        ("local_process", "adapter", "restore_snapshot", True),
        ("e2b", "adapter", "resume", False),
        ("e2b", "finops", "record_execution_cost", True),
    ],
)
def test_close_during_resume_reports_closed_and_leaves_no_resume_charge(
    tmp_path: Path, prov: str, target: str, attr: str, after: bool
) -> None:
    router = _make_router(tmp_path, f"n23_{prov}_{attr}_{after}.db")
    try:
        tenant = "t_n23"
        s = _mk_session(router, tenant, prov)
        router.sessions.pause_session(s.session_id, tenant_id=tenant)
        before = _count_cost(router, tenant)
        obj = {"spawn": router, "adapter": router._adapters[prov], "finops": router.finops}[target]
        if target == "spawn":
            obj = router.sessions._router
        errs = _close_during(router, tenant, s.session_id, obj, attr, after)
        assert len(errs) == 1
        assert isinstance(errs[0], RuntimeError), repr(errs[0])
        assert "during resume" in str(errs[0])
        assert _sess_row(router, s.session_id)["state"] == SessionState.CLOSED.value
        assert _running_sbxs(router, tenant) == []
        assert _count_cost(router, tenant) == before
        assert _count_res(router, tenant) == 0
    finally:
        router.close()


def test_o2_restore_failure_without_close_still_raises_original_error(tmp_path: Path) -> None:
    router = _make_router(tmp_path, "o2_keep.db")
    try:
        tenant = "t_o2k"
        s = _mk_session(router, tenant, "local_process")
        router.sessions.pause_session(s.session_id, tenant_id=tenant)
        adapter = router._adapters["local_process"]
        orig = adapter.restore_snapshot

        def bad(*a, **k):
            raise RuntimeError("snapshot_corrupt")

        adapter.restore_snapshot = bad
        with pytest.raises(RuntimeError, match="snapshot_corrupt"):
            router.sessions.resume_session(s.session_id, tenant_id=tenant)
        adapter.restore_snapshot = orig
        assert _sess_row(router, s.session_id)["state"] == SessionState.PAUSED.value
        assert _count_cost(router, tenant) == 1
        assert router.sessions.resume_session(s.session_id, tenant_id=tenant).state == SessionState.ACTIVE
        assert _count_cost(router, tenant) == 2
    finally:
        router.close()
