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


def _snapshot_fixture(tmp_path: Path):
    from boxrouter.adapters.local import LocalProcessAdapter
    from boxrouter.models import SandboxRequest
    from boxrouter.registry import ProviderRegistry

    spec = ProviderRegistry().get_spec("local_process")
    adapter = LocalProcessAdapter(spec, base_dir=tmp_path / "sbx")
    native = adapter.spawn(SandboxRequest(vcpu=1, ram_gb=0.5))
    return adapter, native


def test_local_snapshot_write_is_atomic(tmp_path: Path) -> None:
    """A snapshot with a shared name must never be observable as a partial archive.

    Strengthened after challenge 20f2c16: besides checking that os.replace publishes the
    archive, record every write-mode open of files in the snapshot directory. The published
    ``<name>.tar.gz`` path must never be opened for writing, so an implementation that writes
    the target directly (even if it still calls os.replace) fails this test.
    """
    import builtins
    import io
    import os

    adapter, native = _snapshot_fixture(tmp_path)
    adapter.upload_file(native, "a.txt", b"one")
    snap_dir = (tmp_path / "sbx" / "_snapshots").resolve()
    target = snap_dir / "shared-name.tar.gz"

    replaced = []
    real_replace = os.replace

    def spy_replace(src, dst, *a, **k):
        replaced.append((str(src), str(dst)))
        return real_replace(src, dst, *a, **k)

    write_opens = []
    real_io_open = io.open

    def _record(file, mode):
        if isinstance(file, int):
            return
        try:
            path = Path(os.fsdecode(file)).resolve()
        except (TypeError, ValueError):
            return
        if path.parent == snap_dir and any(c in str(mode) for c in "wax+"):
            write_opens.append((path.name, str(mode)))

    def spy_io_open(file, mode="r", *a, **k):
        _record(file, mode)
        return real_io_open(file, mode, *a, **k)

    real_os_open = os.open

    def spy_os_open(path, flags, *a, **k):
        if flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC):
            _record(path, "w")
        return real_os_open(path, flags, *a, **k)

    import boxrouter.adapters.local as local_mod

    orig_replace = local_mod.os.replace
    local_mod.os.replace = spy_replace
    io.open = spy_io_open
    builtins.open = spy_io_open
    os.open = spy_os_open
    try:
        # First write publishes a new archive; second overwrites an existing one.
        snap = adapter.snapshot(native, name="shared-name")
        adapter.upload_file(native, "a.txt", b"two")
        adapter.snapshot(native, name="shared-name")
    finally:
        local_mod.os.replace = orig_replace
        io.open = real_io_open
        builtins.open = real_io_open
        os.open = real_os_open

    assert snap == "shared-name"
    assert replaced and all(dst.endswith("shared-name.tar.gz") for _, dst in replaced), replaced
    assert write_opens, "no write into the snapshot directory was observed"
    direct = [w for w in write_opens if w[0] == target.name]
    assert not direct, f"published snapshot archive opened for writing directly: {direct}"
    assert not list(snap_dir.glob(".*.tmp"))
    from boxrouter.models import SandboxRequest

    restored = adapter.spawn(SandboxRequest(vcpu=1, ram_gb=0.5))
    adapter.restore_snapshot(restored, snap)
    assert adapter.download_file(restored, "a.txt") == b"two"
    adapter.terminate(native)
    adapter.terminate(restored)


def _mp_snapshot_worker(base: str, idx: int, iterations: int, q) -> None:
    from boxrouter.adapters.local import LocalProcessAdapter
    from boxrouter.models import SandboxRequest
    from boxrouter.registry import ProviderRegistry

    spec = ProviderRegistry().get_spec("local_process")
    a = LocalProcessAdapter(spec, base_dir=Path(base))
    payload = (f"writer-{idx}-" + "x" * 20000).encode()
    valid = {(f"writer-{j}-" + "x" * 20000).encode() for j in range(8)} | {b"seed-" + b"s" * 20000}
    src = a.spawn(SandboxRequest(vcpu=1, ram_gb=0.5))
    a.upload_file(src, "a.txt", payload)
    dst = a.spawn(SandboxRequest(vcpu=1, ram_gb=0.5))
    restores = 0
    errors = []
    for _ in range(iterations):
        try:
            a.snapshot(src, name="shared-mp-snap")
        except Exception as e:  # noqa: BLE001
            errors.append(f"snapshot:{type(e).__name__}:{e}"[:120])
        try:
            a.restore_snapshot(dst, "shared-mp-snap")
            restores += 1
            content = a.download_file(dst, "a.txt")
            if content not in valid:
                errors.append(f"restore:unexpected content {content[:20]!r}")
        except Exception as e:  # noqa: BLE001
            errors.append(f"restore:{type(e).__name__}:{e}"[:120])
    q.put((restores, errors))


def test_local_snapshot_concurrent_processes_never_read_partial_archive(tmp_path: Path) -> None:
    """Several processes share one snapshot directory and one snapshot name, writing and
    restoring at the same time. Every restore must read a complete archive."""
    import multiprocessing as mp

    base = tmp_path / "shared"
    adapter, native = _snapshot_fixture_at(base)
    adapter.upload_file(native, "a.txt", b"seed-" + b"s" * 20000)
    adapter.snapshot(native, name="shared-mp-snap")

    ctx = mp.get_context("spawn")
    q = ctx.Queue()
    procs = [ctx.Process(target=_mp_snapshot_worker, args=(str(base), i, 40, q)) for i in range(4)]
    for p in procs:
        p.start()
    results = [q.get(timeout=120) for _ in procs]
    for p in procs:
        p.join(timeout=60)
        assert p.exitcode == 0, p.exitcode
    restores = sum(r for r, _ in results)
    errors = [e for _, errs in results for e in errs]
    assert not errors, errors[:10]
    assert restores == 4 * 40
    assert not list((base / "_snapshots").glob(".*.tmp"))


def _snapshot_fixture_at(base: Path):
    from boxrouter.adapters.local import LocalProcessAdapter
    from boxrouter.models import SandboxRequest
    from boxrouter.registry import ProviderRegistry

    spec = ProviderRegistry().get_spec("local_process")
    adapter = LocalProcessAdapter(spec, base_dir=base)
    native = adapter.spawn(SandboxRequest(vcpu=1, ram_gb=0.5))
    return adapter, native
