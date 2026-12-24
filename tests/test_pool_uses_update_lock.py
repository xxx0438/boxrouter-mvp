"""Regression: warm-pool miss path must update pool_entries.uses under store._lock.

An unlocked execute on the shared SQLite connection raced concurrent workers and
raised sqlite3.InterfaceError "bad parameter or other API misuse" after the spawn
cost was recorded. The task then retried and was rejected by the daily budget.
"""
from pathlib import Path

from boxrouter.client import BoxRouter
from boxrouter.models import BatchRequest, BatchTaskGroup, TaskType


def test_pool_uses_update_runs_under_store_lock(tmp_path: Path) -> None:
    router = BoxRouter(db_path=str(tmp_path / "pool_lock.db"), enable_ttl_reaper=False)
    try:
        router.finops.set_budget(tenant_id="t_lock", max_daily_tasks=10)
        store = router.store
        conn = store._conn
        seen = []

        class _ConnProxy:
            def __getattr__(self, name):
                return getattr(conn, name)

            def execute(self, sql, *args, **kwargs):
                if "UPDATE pool_entries SET uses = 1" in " ".join(str(sql).split()):
                    seen.append(store._lock._is_owned())
                return conn.execute(sql, *args, **kwargs)

        store._conn = _ConnProxy()
        try:
            job = router.submit_job(
                BatchRequest(
                    groups=[
                        BatchTaskGroup(
                            group_id="g1",
                            count=2,
                            task_type=TaskType.LIGHTWEIGHT_SCRIPT,
                            vcpu=1,
                            ram_gb=0.5,
                            avg_active_sec=10,
                            avg_idle_sec=0,
                            commands=["echo hi", "echo hi"],
                        )
                    ]
                ),
                tenant_id="t_lock",
            )
            router.scheduler.run_job_to_completion(job.job_id, use_warm_pool=True, timeout_sec=30.0)
        finally:
            store._conn = conn
        tasks = router.store.list_tasks(job.job_id)
        assert all(t.status.value == "succeeded" for t in tasks), [(t.status.value, t.final_error) for t in tasks]
        assert seen, "warm-pool miss path did not run the pool_entries uses update"
        assert all(seen), f"pool_entries uses update executed without store._lock: {seen}"
    finally:
        router.close()


def test_local_snapshot_write_is_atomic(tmp_path: Path) -> None:
    """A snapshot with a shared name must never be observable as a partial archive."""
    import os

    from boxrouter.adapters.local import LocalProcessAdapter
    from boxrouter.models import SandboxRequest
    from boxrouter.registry import ProviderRegistry

    spec = ProviderRegistry().get_spec("local_process")
    adapter = LocalProcessAdapter(spec, base_dir=tmp_path / "sbx")
    native = adapter.spawn(SandboxRequest(vcpu=1, ram_gb=0.5))
    adapter.upload_file(native, "a.txt", b"one")
    replaced = []
    real_replace = os.replace

    def spy(src, dst):
        replaced.append((str(src), str(dst)))
        # Before the rename the published archive must not be a partial write.
        return real_replace(src, dst)

    import boxrouter.adapters.local as local_mod

    orig = local_mod.os.replace
    local_mod.os.replace = spy
    try:
        snap = adapter.snapshot(native, name="shared-name")
    finally:
        local_mod.os.replace = orig
    assert snap == "shared-name"
    assert replaced and replaced[0][1].endswith("shared-name.tar.gz")
    assert not list((tmp_path / "sbx" / "_snapshots").glob(".*.tmp"))
    adapter.upload_file(native, "a.txt", b"two")
    adapter.restore_snapshot(native, snap)
    assert adapter.download_file(native, "a.txt") == b"one"
    adapter.terminate(native)
