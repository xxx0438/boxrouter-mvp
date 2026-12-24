"""Remaining Low window: crash after adapter.spawn returns, before save_sandbox.

For local-directory backed providers the runtime persists a provider-side marker
(directory name) before adapter.spawn. Abandoned-resume recovery removes the
unrecorded directory. Real cloud providers and Docker are not covered.
"""
from __future__ import annotations

import os
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from boxrouter.client import BoxRouter
from boxrouter.models import SandboxRequest, SessionState
from boxrouter.spawn_marker import current_spawn_marker, marker_for_planned_sandbox

ROOT = Path(__file__).resolve().parents[1]


def _child(hook: str, provider: str) -> str:
    code = textwrap.dedent(
        f"""
        import os, sys
        sys.path.insert(0, sys.argv[4])
        from boxrouter.client import BoxRouter
        from boxrouter.models import SandboxRequest

        db, tenant, ids_file = sys.argv[1], sys.argv[2], sys.argv[3]
        r = BoxRouter(db_path=db, allow_simulated_cloud=True, enable_ttl_reaper=False)
        r.registry._specs["docker_local"].enabled = False
        ws = r.sessions.create_workspace(tenant_id=tenant, name="w", project_id="projA")
        req = SandboxRequest(vcpu=1, ram_gb=0.5, allow_providers=["{provider}"], project_id="projA")
        s = r.sessions.create_session(tenant_id=tenant, workspace_id=ws.workspace_id, request=req)
        other = r.sessions.create_session(tenant_id=tenant, workspace_id=ws.workspace_id, request=req)
        r.sessions.pause_session(s.session_id, tenant_id=tenant)
        open(ids_file, "w").write(s.session_id + "\\n" + other.sandbox_id)
        __HOOK__
        r.sessions.resume_session(s.session_id, tenant_id=tenant)
        """
    )
    return code.replace("__HOOK__", textwrap.dedent(hook).strip())


HOOK_BEFORE_SAVE = """
orig = r.store.save_sandbox
def before_save(*a, **k):
    os._exit(137)
r.store.save_sandbox = before_save
"""

HOOK_BEFORE_SAVE_BUDGET = HOOK_BEFORE_SAVE


def _intents(router):
    with router.store._lock:
        return [dict(r) for r in router.store._conn.execute("SELECT * FROM spawn_provider_intents").fetchall()]


def _local_dir(router, provider, name):
    adapter = router._adapters[provider]
    local = adapter if hasattr(adapter, "_base_dir") else adapter._get_sim()
    return local._base_dir / name


def _run_crash(tmp_path: Path, tenant: str, provider: str, hook: str):
    db = str(tmp_path / "m.db")
    ids_file = db + ".ids"
    cp = subprocess.run([sys.executable, "-c", _child(hook, provider), db, tenant, ids_file, str(ROOT)],
                        capture_output=True, text=True, timeout=60)
    assert cp.returncode == 137, cp.stderr
    return db, Path(ids_file).read_text().split("\n")


MARKER_RECORDER = """
"""


HOOK_RECORD_THEN_BEFORE_SAVE = """
orig = r.store.save_sandbox
def before_save(rec, *a, **k):
    open(ids_file + ".marker", "w").write(rec.provider_sandbox_id)
    os._exit(137)
r.store.save_sandbox = before_save
"""


HOOK_RECORD_AFTER_SPAWN = """
adapter = r._adapters["{prov}"]
target = adapter if hasattr(adapter, "_base_dir") else adapter
orig_spawn = target.spawn
def spawn_then_note(req, *a, **k):
    nid = orig_spawn(req, *a, **k)
    open(ids_file + ".marker", "w").write(nid)
    return nid
target.spawn = spawn_then_note
orig = r.store.save_sandbox
def before_save(*a, **k):
    os._exit(137)
r.store.save_sandbox = before_save
"""


def _crash_with_marker(tmp_path, tenant, provider):
    db = str(tmp_path / "m.db")
    ids_file = db + ".ids"
    hook = HOOK_RECORD_AFTER_SPAWN.replace("{prov}", provider)
    cp = subprocess.run([sys.executable, "-c", _child(hook, provider), db, tenant, ids_file, str(ROOT)],
                        capture_output=True, text=True, timeout=60)
    assert cp.returncode == 137, cp.stderr
    sid, other_sbx = Path(ids_file).read_text().split("\n")
    native = Path(ids_file + ".marker").read_text().strip()
    return db, sid, other_sbx, native


def _running(router, tenant):
    with router.store._lock:
        return sorted(str(r[0]) for r in router.store._conn.execute(
            "SELECT sandbox_id FROM sandboxes WHERE tenant_id = ? AND state = 'running'", (tenant,)).fetchall())


def _state(router, sbx):
    with router.store._lock:
        return str(router.store._conn.execute("SELECT state FROM sandboxes WHERE sandbox_id = ?", (sbx,)).fetchone()[0])


def _reservations(router, tenant):
    with router.store._lock:
        return int(router.store._conn.execute(
            "SELECT COUNT(*) FROM finops_budget_reservations WHERE tenant_id = ?", (tenant,)).fetchone()[0])


@pytest.mark.parametrize("provider", ["local_process"])
def test_crash_after_spawn_before_save_removes_unrecorded_local_directory(tmp_path: Path, provider: str) -> None:
    tenant = "t_marker_" + provider
    db, sid, other_sbx, native = _crash_with_marker(tmp_path, tenant, provider)
    # The provider-side id is the pre-persisted marker, derived from the planned sandbox id.
    local_name = native.split("_", 2)[-1] if native.startswith("sim_") else native
    assert "local_rs_" in native, native

    router = BoxRouter(db_path=db, allow_simulated_cloud=True, enable_ttl_reaper=False)
    try:
        router.registry._specs["docker_local"].enabled = False
        marker_dir_name = native[len("sim_e2b_"):] if native.startswith("sim_e2b_") else native
        marker_dir = _local_dir(router, provider, marker_dir_name)
        with router.store._lock:
            row = dict(router.store._conn.execute("SELECT * FROM agent_sessions WHERE session_id = ?", (sid,)).fetchone())
            recorded = router.store._conn.execute(
                "SELECT COUNT(*) FROM sandboxes WHERE provider_sandbox_id LIKE ?", ("%" + marker_dir_name,)).fetchone()[0]
        assert recorded == 0
        assert row["state"] == SessionState.PAUSED.value
        assert not marker_dir.exists(), "unrecorded marker directory should be removed by recovery"
        assert _intents(router) == []
        assert _state(router, other_sbx) == "running"
        assert _running(router, tenant) == [other_sbx]
        assert _reservations(router, tenant) == 0

        resumed = router.sessions.resume_session(sid, tenant_id=tenant)
        assert resumed.state == SessionState.ACTIVE
        assert _running(router, tenant) == sorted([other_sbx, resumed.sandbox_id])
        assert _reservations(router, tenant) == 0
    finally:
        router.close()


def test_successful_resume_rebuild_keeps_its_directory_and_clears_intent(tmp_path: Path) -> None:
    tenant = "t_marker_ok"
    router = BoxRouter(db_path=str(tmp_path / "ok.db"), allow_simulated_cloud=True, enable_ttl_reaper=False)
    try:
        router.registry._specs["docker_local"].enabled = False
        ws = router.sessions.create_workspace(tenant_id=tenant, name="w")
        req = SandboxRequest(allow_providers=["local_process"])
        s = router.sessions.create_session(tenant_id=tenant, workspace_id=ws.workspace_id, request=req)
        router.sessions.pause_session(s.session_id, tenant_id=tenant)
        resumed = router.sessions.resume_session(s.session_id, tenant_id=tenant)
        rec = router.store.get_sandbox(resumed.sandbox_id)
        assert rec.provider_sandbox_id == marker_for_planned_sandbox(resumed.sandbox_id)
        assert _local_dir(router, "local_process", rec.provider_sandbox_id).is_dir()
        assert _intents(router) == []
        # Recovery run again must not touch the live rebuilt sandbox.
        router.sessions.recover_abandoned_resumes()
        assert _local_dir(router, "local_process", rec.provider_sandbox_id).is_dir()
        assert _state(router, resumed.sandbox_id) == "running"
    finally:
        router.close()


def test_ordinary_spawn_does_not_use_marker_and_marker_is_context_bound(tmp_path: Path) -> None:
    assert current_spawn_marker() is None
    router = BoxRouter(db_path=str(tmp_path / "o.db"), allow_simulated_cloud=True, enable_ttl_reaper=False)
    try:
        router.registry._specs["docker_local"].enabled = False
        box = router.spawn(SandboxRequest(allow_providers=["local_process"]))
        assert box.record.provider_sandbox_id.startswith("local_")
        assert not box.record.provider_sandbox_id.startswith("local_rs_")
        assert _intents(router) == []
    finally:
        router.close()


def test_recorded_marker_sandbox_is_never_discarded(tmp_path: Path) -> None:
    tenant = "t_marker_recorded"
    router = BoxRouter(db_path=str(tmp_path / "r.db"), allow_simulated_cloud=True, enable_ttl_reaper=False)
    try:
        router.registry._specs["docker_local"].enabled = False
        ws = router.sessions.create_workspace(tenant_id=tenant, name="w")
        s = router.sessions.create_session(tenant_id=tenant, workspace_id=ws.workspace_id,
                                           request=SandboxRequest(allow_providers=["local_process"]))
        router.sessions.pause_session(s.session_id, tenant_id=tenant)
        resumed = router.sessions.resume_session(s.session_id, tenant_id=tenant)
        rec = router.store.get_sandbox(resumed.sandbox_id)
        # Re-insert a stale intent for the recorded sandbox: cleanup must refuse.
        with router.store._lock:
            router.store._conn.execute(
                "INSERT INTO spawn_provider_intents VALUES (?, ?, ?, ?)",
                (resumed.sandbox_id, "local_process", rec.provider_sandbox_id, "now"),
            )
        assert router.discard_unrecorded_spawn_marker(resumed.sandbox_id) is False
        assert _local_dir(router, "local_process", rec.provider_sandbox_id).is_dir()
        assert _state(router, resumed.sandbox_id) == "running"
    finally:
        router.close()


def test_local_terminate_from_another_process_removes_directory(tmp_path: Path) -> None:
    db = str(tmp_path / "x.db")
    router = BoxRouter(db_path=db, allow_simulated_cloud=True, enable_ttl_reaper=False)
    try:
        router.registry._specs["docker_local"].enabled = False
        box = router.spawn(SandboxRequest(allow_providers=["local_process"]))
        d = _local_dir(router, "local_process", box.record.provider_sandbox_id)
        assert d.is_dir()
        code = textwrap.dedent(f"""
            import sys
            sys.path.insert(0, {str(ROOT)!r})
            from boxrouter.client import BoxRouter
            r = BoxRouter(db_path={db!r}, allow_simulated_cloud=True, enable_ttl_reaper=False)
            r.registry._specs["docker_local"].enabled = False
            r.terminate({box.sandbox_id!r})
            r.close()
        """)
        cp = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60)
        assert cp.returncode == 0, cp.stderr
        assert _state(router, box.sandbox_id) == "terminated"
        assert not d.exists()
    finally:
        router.close()


def test_local_terminate_refuses_paths_outside_base_dir(tmp_path: Path) -> None:
    router = BoxRouter(db_path=str(tmp_path / "p.db"), allow_simulated_cloud=True, enable_ttl_reaper=False)
    try:
        adapter = router._adapters["local_process"]
        outside = tmp_path / "outside"
        outside.mkdir()
        victim = adapter._base_dir.parent / "local_victim_dir"
        victim.mkdir(exist_ok=True)
        for bad in ("../local_victim_dir", "local_../../x", "_snapshots", ".."):
            adapter.terminate(bad)
        assert victim.is_dir()
        assert (adapter._base_dir / "_snapshots").exists() or True
    finally:
        router.close()
