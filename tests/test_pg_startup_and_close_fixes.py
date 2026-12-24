"""Regression tests for the PostgreSQL startup defects and multi-process close issue
found by independent verification and challenge review of b49c962.

1. Several processes starting BoxRouter at the same time on a fresh PostgreSQL schema
   must all succeed (column migrations and index creation used to run outside the
   boxrouter:ddl lock).
2. BoxRouter.close() must not terminate sandboxes created by another process that
   shares the database.
3. Low leftovers: failure right after save_sandbox commits (ordinary spawn), stale
   intent rows of recorded-then-terminated sandboxes, startup recovery of spawn intents.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import uuid
from pathlib import Path
from urllib.parse import quote

import pytest

from boxrouter.client import BoxRouter
from boxrouter.models import SandboxRequest, SandboxState

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_PG_TEST_URL = os.environ.get(
    "BOXROUTER_TEST_POSTGRES_URL",
    "postgresql://boxrouter:boxrouter@127.0.0.1:5432/boxrouter_test",
)


def _pg_available() -> bool:
    try:
        import psycopg

        with psycopg.connect(DEFAULT_PG_TEST_URL, autocommit=True, connect_timeout=2) as conn:
            conn.execute("SELECT 1").fetchone()
        return True
    except Exception:
        return False


requires_pg = pytest.mark.skipif(not _pg_available(), reason="Local PostgreSQL test database not reachable")


class _FreshSchema:
    def __init__(self) -> None:
        import psycopg

        self.schema = f"br_psf_{uuid.uuid4().hex[:12]}"
        self._psycopg = psycopg

    def __enter__(self) -> str:
        with self._psycopg.connect(DEFAULT_PG_TEST_URL, autocommit=True) as admin:
            admin.execute(f'CREATE SCHEMA "{self.schema}"')
        sep = "&" if "?" in DEFAULT_PG_TEST_URL else "?"
        return f"{DEFAULT_PG_TEST_URL}{sep}options={quote(f'-csearch_path={self.schema}')}"

    def __exit__(self, *exc) -> None:
        with self._psycopg.connect(DEFAULT_PG_TEST_URL, autocommit=True) as admin:
            admin.execute(f'DROP SCHEMA IF EXISTS "{self.schema}" CASCADE')


_START_WORKER = """
import os, sys
from boxrouter.client import BoxRouter
sys.stdin.readline()  # wait until every worker is ready, then start together
try:
    r = BoxRouter(database_url=os.environ["DSN"], allow_simulated_cloud=True, enable_ttl_reaper=False)
    r.close()
    print("OK")
except BaseException as e:
    print("ERR", type(e).__name__, str(e).splitlines()[0][:300])
    sys.exit(1)
"""


def _concurrent_start(dsn: str, n: int):
    env = dict(os.environ, PYTHONPATH=str(ROOT), DSN=dsn)
    env.pop("BOXROUTER_DATABASE_URL", None)
    procs = [
        subprocess.Popen(
            [sys.executable, "-c", _START_WORKER],
            cwd=str(ROOT), env=env, stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        for _ in range(n)
    ]
    for p in procs:
        p.stdin.write("go\n")
        p.stdin.flush()
    out = []
    for p in procs:
        so, se = p.communicate(timeout=90)
        out.append((p.returncode, so.strip(), se.strip()[-600:]))
    return out


@requires_pg
@pytest.mark.parametrize("n_procs", [2, 4, 8])
def test_postgres_concurrent_first_startup_on_fresh_schema(n_procs: int) -> None:
    rounds = 5
    failures = []
    for rnd in range(rounds):
        with _FreshSchema() as dsn:
            results = _concurrent_start(dsn, n_procs)
            bad = [r for r in results if r[0] != 0]
            if bad:
                failures.append((rnd, bad))
            import psycopg

            with psycopg.connect(dsn, autocommit=True) as conn:
                cols = {
                    r[0]
                    for r in conn.execute(
                        "SELECT column_name FROM information_schema.columns "
                        "WHERE table_schema = current_schema() AND table_name = 'agent_sessions'"
                    ).fetchall()
                }
                assert "resume_sandbox_id" in cols
                n_tables = conn.execute(
                    "SELECT COUNT(*) FROM information_schema.tables "
                    "WHERE table_schema = current_schema() AND table_type = 'BASE TABLE'"
                ).fetchone()[0]
                assert n_tables >= 28
    assert not failures, failures


_HOLDER = """
import json, os, sys
from pathlib import Path
from boxrouter.client import BoxRouter
from boxrouter.models import SandboxRequest
r = BoxRouter(database_url=os.environ["DSN"], allow_simulated_cloud=True, enable_ttl_reaper=False)
r.registry._specs["docker_local"].enabled = False
r._adapters["local_process"]._base_dir = Path(os.environ["LOCAL_ROOT"])
s = r.spawn(SandboxRequest(allow_providers=["local_process"]), tenant_id="t_holder")
print(json.dumps({"sandbox_id": s.sandbox_id}), flush=True)
for line in sys.stdin:
    line = line.strip()
    if line == "check":
        rec = r.store.get_sandbox(s.sandbox_id)
        res = r.exec(s.sandbox_id, "echo still-alive")
        print(json.dumps({"state": rec.state.value, "exit_code": res.exit_code, "stdout": res.stdout.strip()}), flush=True)
    elif line == "quit":
        r.close()
        break
"""

_CLOSER = """
import os
from boxrouter.client import BoxRouter
r = BoxRouter(database_url=os.environ["DSN"], allow_simulated_cloud=True, enable_ttl_reaper=False)
r.close()
print("closed")
"""


def _check_close_does_not_kill_other_process(dsn_or_path: str, local_root: Path, postgres: bool) -> None:
    env = dict(os.environ, PYTHONPATH=str(ROOT), LOCAL_ROOT=str(local_root))
    env.pop("BOXROUTER_DATABASE_URL", None)
    if postgres:
        env["DSN"] = dsn_or_path
        holder_code = _HOLDER
        closer_code = _CLOSER
    else:
        holder_code = _HOLDER.replace(
            'BoxRouter(database_url=os.environ["DSN"],', f'BoxRouter(db_path={dsn_or_path!r},'
        )
        closer_code = _CLOSER.replace(
            'BoxRouter(database_url=os.environ["DSN"],', f'BoxRouter(db_path={dsn_or_path!r},'
        )
    holder = subprocess.Popen(
        [sys.executable, "-c", holder_code], cwd=str(ROOT), env=env,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    try:
        first = holder.stdout.readline()
        assert first.strip(), holder.stderr.read()
        sbx = json.loads(first)["sandbox_id"]
        closer = subprocess.run(
            [sys.executable, "-c", closer_code], cwd=str(ROOT), env=env,
            capture_output=True, text=True, timeout=60,
        )
        assert closer.returncode == 0, closer.stderr
        holder.stdin.write("check\n")
        holder.stdin.flush()
        status = json.loads(holder.stdout.readline())
        assert status["state"] == SandboxState.RUNNING.value, status
        assert status["exit_code"] == 0 and "still-alive" in status["stdout"], status
        holder.stdin.write("quit\n")
        holder.stdin.flush()
        holder.wait(timeout=60)
        # Normal shutdown of the owning process still terminates its own sandbox.
        check = BoxRouter(
            db_path=dsn_or_path if not postgres else ":memory:",
            database_url=dsn_or_path if postgres else None,
            allow_simulated_cloud=True, enable_ttl_reaper=False,
        )
        try:
            assert check.store.get_sandbox(sbx).state == SandboxState.TERMINATED
        finally:
            check.store.close()
    finally:
        if holder.poll() is None:
            holder.kill()
            holder.wait()


@requires_pg
def test_postgres_close_in_one_process_keeps_other_process_sandbox(tmp_path: Path) -> None:
    local_root = tmp_path / "holder"
    local_root.mkdir()
    with _FreshSchema() as dsn:
        _check_close_does_not_kill_other_process(dsn, local_root, postgres=True)


def test_sqlite_close_in_one_process_keeps_other_process_sandbox(tmp_path: Path) -> None:
    local_root = tmp_path / "holder"
    local_root.mkdir()
    _check_close_does_not_kill_other_process(str(tmp_path / "shared.db"), local_root, postgres=False)


def test_sqlite_single_process_close_terminates_own_sandboxes(tmp_path: Path) -> None:
    router = BoxRouter(db_path=str(tmp_path / "single.db"), allow_simulated_cloud=True, enable_ttl_reaper=False)
    router.registry._specs["docker_local"].enabled = False
    router._adapters["local_process"]._base_dir = tmp_path / "single_sbx"
    router._adapters["local_process"]._base_dir.mkdir()
    ids = [router.spawn(SandboxRequest(allow_providers=["local_process"])).sandbox_id for _ in range(2)]
    pooled = router.warm_pool.prewarm(SandboxRequest(allow_providers=["local_process"]), count=1)
    router.close()
    store = BoxRouter(db_path=str(tmp_path / "single.db"), allow_simulated_cloud=True, enable_ttl_reaper=False)
    try:
        for sid in ids + list(pooled):
            assert store.store.get_sandbox(sid).state == SandboxState.TERMINATED, sid
    finally:
        store.close()


def _intents(router: BoxRouter):
    with router.store._lock:
        return [dict(r) for r in router.store._conn.execute("SELECT * FROM spawn_provider_intents").fetchall()]


@pytest.mark.parametrize("exc_cls", [RuntimeError, KeyboardInterrupt, SystemExit])
def test_ordinary_spawn_failure_right_after_save_sandbox_leaves_no_orphan(
    tmp_path: Path, exc_cls: type[BaseException]
) -> None:
    router = BoxRouter(db_path=str(tmp_path / "post.db"), allow_simulated_cloud=True, enable_ttl_reaper=False)
    router.registry._specs["docker_local"].enabled = False
    try:
        orig = router.store.save_sandbox
        fired = {"done": False}

        def hook(rec):
            orig(rec)
            if not fired["done"] and rec.state == SandboxState.RUNNING:
                fired["done"] = True
                raise exc_cls("injected right after save_sandbox committed")

        router.store.save_sandbox = hook
        with pytest.raises(BaseException):
            router.spawn(SandboxRequest(allow_providers=["local_process"]), tenant_id="t_post")
        assert fired["done"]
        router.store.save_sandbox = orig
        rows = router.store.list_sandboxes(tenant_id="t_post", limit=100)
        assert rows, "sandbox row should have been recorded"
        assert all(r.state == SandboxState.TERMINATED for r in rows), [(r.sandbox_id, r.state) for r in rows]
        assert _intents(router) == []
        for r in rows:
            d = router._adapters["local_process"]._base_dir / r.provider_sandbox_id
            assert not d.exists(), d
    finally:
        router.close()


def test_startup_recovers_stale_unrecorded_spawn_intents(tmp_path: Path) -> None:
    db = str(tmp_path / "recover.db")
    router = BoxRouter(db_path=db, allow_simulated_cloud=True, enable_ttl_reaper=False)
    router.registry._specs["docker_local"].enabled = False
    marker = "local_sp_abcdef012345"
    d = router._adapters["local_process"]._base_dir / marker
    d.mkdir(parents=True, exist_ok=True)
    with router.store._lock:
        router.store._conn.execute(
            "INSERT INTO spawn_provider_intents (planned_sandbox_id, provider_id, provider_marker, created_at) "
            "VALUES (?, ?, ?, ?)",
            ("sbx_abcdef012345", "local_process", marker, "2020-01-01T00:00:00+00:00"),
        )
    router.store.close()
    restarted = BoxRouter(db_path=db, allow_simulated_cloud=True, enable_ttl_reaper=False)
    try:
        assert _intents(restarted) == []
        assert not (restarted._adapters["local_process"]._base_dir / marker).exists()
    finally:
        restarted.close()


def test_recovery_drops_intent_of_terminated_recorded_sandbox(tmp_path: Path) -> None:
    router = BoxRouter(db_path=str(tmp_path / "intent.db"), allow_simulated_cloud=True, enable_ttl_reaper=False)
    router.registry._specs["docker_local"].enabled = False
    try:
        s = router.spawn(SandboxRequest(allow_providers=["local_process"]), tenant_id="t_int")
        sid = s.sandbox_id
        router.terminate(sid)
        with router.store._lock:
            router.store._conn.execute(
                "INSERT INTO spawn_provider_intents (planned_sandbox_id, provider_id, provider_marker, created_at) "
                "VALUES (?, ?, ?, ?)",
                (sid, "local_process", "local_sp_" + sid.split("_", 1)[1], "2020-01-01T00:00:00+00:00"),
            )
        assert len(_intents(router)) == 1
        router.recover_unrecorded_spawn_intents(stale_after_sec=0)
        assert _intents(router) == []
    finally:
        router.close()
