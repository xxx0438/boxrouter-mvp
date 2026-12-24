"""Challenge 20f2c16 finding 1: BaseException between adapter.spawn and save_sandbox.

During a local_process resume rebuild, a KeyboardInterrupt (or other BaseException)
raised after adapter.spawn returned and before save_sandbox used to leave the
marker directory and the spawn_provider_intents row behind: spawn's cleanup only
caught Exception, and the resume failure path cleared resume_sandbox_id, so later
recovery could not find the marker.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from boxrouter.client import BoxRouter
from boxrouter.models import SandboxRequest, SessionState


class _CustomBase(BaseException):
    pass


def _setup(tmp_path: Path, tenant: str, monkeypatch: pytest.MonkeyPatch):
    # Keep local sandbox directories inside this test's temp dir, not the shared temp dir.
    from boxrouter.adapters import local as local_mod

    orig_init = local_mod.LocalProcessAdapter.__init__

    def isolated_init(self, spec, base_dir=None):
        orig_init(self, spec, base_dir or (tmp_path / "local_sandboxes"))

    monkeypatch.setattr(local_mod.LocalProcessAdapter, "__init__", isolated_init)
    router = BoxRouter(db_path=str(tmp_path / "b.db"), allow_simulated_cloud=True, enable_ttl_reaper=False)
    router.registry._specs["docker_local"].enabled = False
    ws = router.sessions.create_workspace(tenant_id=tenant, name="w")
    req = SandboxRequest(allow_providers=["local_process"])
    s = router.sessions.create_session(tenant_id=tenant, workspace_id=ws.workspace_id, request=req)
    router.sessions.pause_session(s.session_id, tenant_id=tenant)
    return router, s.session_id


def _intents(router):
    with router.store._lock:
        return [dict(r) for r in router.store._conn.execute("SELECT * FROM spawn_provider_intents").fetchall()]


def _marker_dirs(router):
    base = router._adapters["local_process"]._base_dir
    if not base.exists():
        return []
    return sorted(p.name for p in base.iterdir() if p.is_dir() and p.name.startswith("local_rs_"))


def _session_row(router, sid):
    with router.store._lock:
        return dict(router.store._conn.execute("SELECT * FROM agent_sessions WHERE session_id = ?", (sid,)).fetchone())


def _raise_in_save_sandbox_after_spawn(router, exc_type):
    adapter = router._adapters["local_process"]
    spawned = []
    orig_spawn = adapter.spawn

    def spawn_note(req, *a, **k):
        nid = orig_spawn(req, *a, **k)
        spawned.append(nid)
        return nid

    adapter.spawn = spawn_note

    def failing_save(*a, **k):
        assert spawned, "save_sandbox reached before adapter.spawn"
        raise exc_type("injected between adapter.spawn and save_sandbox")

    router.store.save_sandbox = failing_save
    return spawned


def _check_cleaned_and_resumable(router, sid, tenant, before):
    row = _session_row(router, sid)
    assert row["state"] == SessionState.PAUSED.value
    assert _marker_dirs(router) == before, "marker directory left behind after BaseException"
    assert _intents(router) == [], "spawn_provider_intents row left behind after BaseException"
    router.sessions.recover_abandoned_resumes()
    assert _marker_dirs(router) == before
    assert _intents(router) == []
    resumed = router.sessions.resume_session(sid, tenant_id=tenant)
    assert resumed.state == SessionState.ACTIVE
    assert _intents(router) == []


@pytest.mark.parametrize("exc_type", [KeyboardInterrupt, SystemExit, _CustomBase])
def test_baseexception_after_resume_spawn_before_save_cleans_marker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, exc_type
) -> None:
    tenant = "t_base_" + exc_type.__name__
    router, sid = _setup(tmp_path, tenant, monkeypatch)
    try:
        before = _marker_dirs(router)
        spawned = _raise_in_save_sandbox_after_spawn(router, exc_type)
        with pytest.raises(exc_type):
            router.sessions.resume_session(sid, tenant_id=tenant)
        assert spawned and spawned[0].startswith("local_rs_"), spawned
        del router.store.save_sandbox
        _check_cleaned_and_resumable(router, sid, tenant, before)
    finally:
        router.close()


@pytest.mark.parametrize("exc_type", [KeyboardInterrupt, _CustomBase])
def test_resume_failure_path_cleans_marker_when_spawn_cleanup_is_skipped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, exc_type
) -> None:
    """Second line of defence: if spawn's own cleanup does not run, the resume failure
    path still removes the marker before it clears resume_sandbox_id."""
    tenant = "t_base_resume_" + exc_type.__name__
    router, sid = _setup(tmp_path, tenant, monkeypatch)
    try:
        before = _marker_dirs(router)
        spawned = _raise_in_save_sandbox_after_spawn(router, exc_type)
        real_spawn = router.spawn

        def spawn_swallowing_cleanup(*a, **k):
            # Simulate the pre-fix spawn behaviour: on BaseException release nothing here
            # and skip marker cleanup, then let the exception reach resume_session.
            real_discard = router.discard_unrecorded_spawn_marker
            router.discard_unrecorded_spawn_marker = lambda planned: False
            try:
                return real_spawn(*a, **k)
            finally:
                router.discard_unrecorded_spawn_marker = real_discard

        router.spawn = spawn_swallowing_cleanup
        with pytest.raises(exc_type):
            router.sessions.resume_session(sid, tenant_id=tenant)
        del router.store.save_sandbox
        assert spawned and spawned[0].startswith("local_rs_"), spawned
        _check_cleaned_and_resumable(router, sid, tenant, before)
    finally:
        router.close()
