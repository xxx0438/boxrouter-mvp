"""Regression tests for the three low-severity spawn/resume leftovers from challenge 8807132:

1. Exception / BaseException after save_sandbox commits but before spawn returns must not
   leave an orphaned sandbox (ordinary spawn and session-resume rebuild).
2. If the session is closed during the resume spawn window and client cleanup is skipped,
   the unrecorded resume marker directory and intent row must still be removed.
3. Ordinary spawn and warm-pool creation windows must use the local_sp_ marker and clean
   up unrecorded directories on Exception, BaseException, or stale-intent recovery.
"""
from __future__ import annotations

from pathlib import Path
import pytest

from boxrouter.client import BoxRouter
from boxrouter.models import SandboxRequest, SandboxState


def _local_dir(router: BoxRouter, provider_id: str, native_id: str) -> Path:
    return router._adapters[provider_id]._base_dir / native_id


def _intents(router: BoxRouter):
    with router.store._lock:
        return [
            dict(r)
            for r in router.store._conn.execute("SELECT * FROM spawn_provider_intents").fetchall()
        ]


def _make_router(tmp_path: Path, name: str) -> BoxRouter:
    router = BoxRouter(
        db_path=str(tmp_path / f"{name}.db"),
        allow_simulated_cloud=True,
        enable_ttl_reaper=False,
    )
    router.registry._specs["docker_local"].enabled = False
    local_root = tmp_path / f"{name}_sandboxes"
    local_root.mkdir(parents=True, exist_ok=True)
    router._adapters["local_process"]._base_dir = local_root
    return router


@pytest.mark.parametrize("exc_cls", [RuntimeError, KeyboardInterrupt])
def test_leftover1_post_save_failure_in_resume_does_not_orphan_sandbox(
    tmp_path: Path, exc_cls: type[BaseException]
) -> None:
    router = _make_router(tmp_path, f"l1_resume_{exc_cls.__name__}")
    try:
        tenant = "t_l1_res"
        ws = router.sessions.create_workspace(tenant_id=tenant, name="w")
        sess = router.sessions.create_session(
            tenant_id=tenant,
            workspace_id=ws.workspace_id,
            request=SandboxRequest(allow_providers=["local_process"]),
        )
        router.sessions.pause_session(sess.session_id, tenant_id=tenant)

        saved_ids = []
        orig_save = router.store.save_sandbox
        orig_record = router.finops.record_execution_cost

        def spy_save(rec):
            saved_ids.append((rec.sandbox_id, rec.provider_sandbox_id))
            return orig_save(rec)

        def boom_record(*args, **kwargs):
            raise exc_cls("injected failure after save_sandbox")

        router.store.save_sandbox = spy_save
        router.finops.record_execution_cost = boom_record

        with pytest.raises(BaseException):
            router.sessions.resume_session(sess.session_id, tenant_id=tenant)

        unique_saved = list(dict.fromkeys(saved_ids))
        assert len(unique_saved) == 1
        sbx_id, native_id = unique_saved[0]
        rec = router.store.get_sandbox(sbx_id)
        assert rec is not None
        assert rec.state == SandboxState.TERMINATED
        assert not _local_dir(router, "local_process", native_id).exists()
        assert _intents(router) == []

        # Restore and verify session can still be resumed cleanly
        router.finops.record_execution_cost = orig_record
        resumed = router.sessions.resume_session(sess.session_id, tenant_id=tenant)
        assert resumed.state.value == "active"
    finally:
        router.close()


@pytest.mark.parametrize("exc_cls", [RuntimeError, KeyboardInterrupt])
def test_leftover1_post_save_failure_in_ordinary_spawn_does_not_orphan_sandbox(
    tmp_path: Path, exc_cls: type[BaseException]
) -> None:
    router = _make_router(tmp_path, f"l1_ord_{exc_cls.__name__}")
    try:
        saved_ids = []
        orig_save = router.store.save_sandbox

        def spy_save(rec):
            saved_ids.append((rec.sandbox_id, rec.provider_sandbox_id))
            return orig_save(rec)

        def boom_record(*args, **kwargs):
            raise exc_cls("injected failure after save_sandbox")

        router.store.save_sandbox = spy_save
        router.finops.record_execution_cost = boom_record

        with pytest.raises(BaseException):
            router.spawn(SandboxRequest(allow_providers=["local_process"]))

        unique_saved = list(dict.fromkeys(saved_ids))
        assert len(unique_saved) == 1
        sbx_id, native_id = unique_saved[0]
        rec = router.store.get_sandbox(sbx_id)
        assert rec is not None
        assert rec.state == SandboxState.TERMINATED
        assert not _local_dir(router, "local_process", native_id).exists()
        assert _intents(router) == []
    finally:
        router.close()


def test_leftover2_close_during_resume_window_cleans_marker_even_if_client_cleanup_skipped(
    tmp_path: Path,
) -> None:
    router = _make_router(tmp_path, "l2_close")
    try:
        tenant = "t_l2"
        ws = router.sessions.create_workspace(tenant_id=tenant, name="w")
        sess = router.sessions.create_session(
            tenant_id=tenant,
            workspace_id=ws.workspace_id,
            request=SandboxRequest(allow_providers=["local_process"]),
        )
        router.sessions.pause_session(sess.session_id, tenant_id=tenant)

        created_markers = []
        adapter = router._adapters["local_process"]
        orig_spawn = adapter.spawn
        orig_discard = router.discard_unrecorded_spawn_marker
        skip_first_discard = {"skip": True}

        def spawn_then_close_and_interrupt(req):
            native_id = orig_spawn(req)
            created_markers.append(native_id)
            assert _local_dir(router, "local_process", native_id).is_dir()
            # Simulate concurrent close_session() while spawn is between adapter.spawn and save_sandbox
            router.sessions.close_session(sess.session_id, tenant_id=tenant)
            raise KeyboardInterrupt("interrupted after close_session")

        def maybe_skip_discard(planned_id: str) -> bool:
            if skip_first_discard["skip"]:
                skip_first_discard["skip"] = False
                return False
            return orig_discard(planned_id)

        adapter.spawn = spawn_then_close_and_interrupt
        router.discard_unrecorded_spawn_marker = maybe_skip_discard

        with pytest.raises(KeyboardInterrupt):
            router.sessions.resume_session(sess.session_id, tenant_id=tenant)

        assert len(created_markers) == 1
        assert created_markers[0].startswith("local_rs_")
        assert not _local_dir(router, "local_process", created_markers[0]).exists()
        assert _intents(router) == []
    finally:
        router.close()


@pytest.mark.parametrize("exc_cls", [RuntimeError, KeyboardInterrupt])
def test_leftover3_ordinary_spawn_window_cleans_unrecorded_marker(
    tmp_path: Path, exc_cls: type[BaseException]
) -> None:
    router = _make_router(tmp_path, f"l3_ord_{exc_cls.__name__}")
    try:
        created_markers = []
        adapter = router._adapters["local_process"]
        orig_spawn = adapter.spawn

        def spawn_then_fail(req):
            native_id = orig_spawn(req)
            created_markers.append(native_id)
            assert _local_dir(router, "local_process", native_id).is_dir()
            raise exc_cls("fail before save_sandbox")

        adapter.spawn = spawn_then_fail
        with pytest.raises(BaseException):
            router.spawn(SandboxRequest(allow_providers=["local_process"]))

        assert len(created_markers) == 1
        assert created_markers[0].startswith("local_sp_")
        assert not _local_dir(router, "local_process", created_markers[0]).exists()
        assert _intents(router) == []
    finally:
        router.close()


@pytest.mark.parametrize("exc_cls", [RuntimeError, KeyboardInterrupt])
def test_leftover3_warm_pool_creation_window_cleans_unrecorded_marker(
    tmp_path: Path, exc_cls: type[BaseException]
) -> None:
    router = _make_router(tmp_path, f"l3_pool_{exc_cls.__name__}")
    try:
        created_markers = []
        adapter = router._adapters["local_process"]
        orig_spawn = adapter.spawn

        def spawn_then_fail(req):
            native_id = orig_spawn(req)
            created_markers.append(native_id)
            assert _local_dir(router, "local_process", native_id).is_dir()
            raise exc_cls("fail during warm pool creation")

        adapter.spawn = spawn_then_fail
        with pytest.raises(BaseException):
            router.warm_pool.acquire(
                SandboxRequest(allow_providers=["local_process"]),
                tenant_id="t_pool",
            )

        assert len(created_markers) == 1
        assert created_markers[0].startswith("local_sp_")
        assert not _local_dir(router, "local_process", created_markers[0]).exists()
        assert _intents(router) == []
    finally:
        router.close()


def test_leftover3_stale_ordinary_intent_recovery(tmp_path: Path) -> None:
    router = _make_router(tmp_path, "l3_stale")
    try:
        marker = "local_sp_abcdef012345"
        planned = "sbx_abcdef012345"
        d = _local_dir(router, "local_process", marker)
        d.mkdir(parents=True, exist_ok=True)
        with router.store._lock:
            router.store._conn.execute(
                "INSERT INTO spawn_provider_intents (planned_sandbox_id, provider_id, provider_marker, created_at) "
                "VALUES (?, ?, ?, ?)",
                (planned, "local_process", marker, "2020-01-01T00:00:00+00:00"),
            )
        cleaned = router.recover_unrecorded_spawn_intents(stale_after_sec=10.0)
        assert cleaned == 1
        assert not d.exists()
        assert _intents(router) == []
    finally:
        router.close()
