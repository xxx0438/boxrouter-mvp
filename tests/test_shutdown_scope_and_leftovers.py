"""Regressions for the ad91c9a challenge review.

1. Default all-in-one API shutdown must not terminate warm-pool sandboxes that
   another process sharing the database created or leased, while a single
   process shutting down still terminates its own pool sandboxes.
2. Sandboxes left running by a crashed process are cleaned up when the next
   process starts, including entry points that never start the TTL reaper
   (MCP server, CLI commands), without touching sandboxes owned or leased by a
   live process.
3. Restarting on an initialized PostgreSQL schema does not re-run the four
   CREATE INDEX IF NOT EXISTS statements that used to take ShareLocks.
"""
from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import uuid
from pathlib import Path
from urllib.parse import quote

import pytest

from boxrouter.client import BoxRouter
from boxrouter.models import SandboxRequest

ROOT = Path(__file__).resolve().parents[1]
PG_URL = os.environ.get(
    "BOXROUTER_TEST_POSTGRES_URL",
    "postgresql://boxrouter:boxrouter@127.0.0.1:5432/boxrouter_test",
)


def _pg_available() -> bool:
    try:
        import psycopg

        with psycopg.connect(PG_URL, autocommit=True, connect_timeout=2) as conn:
            conn.execute("SELECT 1").fetchone()
        return True
    except Exception:
        return False


requires_pg = pytest.mark.skipif(not _pg_available(), reason="Local PostgreSQL test database not reachable")


class _FreshSchema:
    def __enter__(self) -> str:
        import psycopg

        self.schema = f"br_sdl_{uuid.uuid4().hex[:12]}"
        with psycopg.connect(PG_URL, autocommit=True) as admin:
            admin.execute(f'CREATE SCHEMA "{self.schema}"')
        sep = "&" if "?" in PG_URL else "?"
        return f"{PG_URL}{sep}options={quote(f'-csearch_path={self.schema}')}"

    def __exit__(self, *exc) -> None:
        import psycopg

        with psycopg.connect(PG_URL, autocommit=True) as admin:
            admin.execute(f'DROP SCHEMA IF EXISTS "{self.schema}" CASCADE')


# A process that creates one ordinary sandbox and prewarms pool sandboxes, then
# either waits for "quit" (and closes normally) or crashes with os._exit.
_HOLDER = r'''
import json, os, sys
from boxrouter.client import BoxRouter
from boxrouter.models import SandboxRequest
kw = {"database_url": os.environ["DSN"]} if os.environ.get("DSN") else {"db_path": os.environ["DB"]}
r = BoxRouter(allow_simulated_cloud=True, enable_ttl_reaper=False, **kw)
r.registry._specs["docker_local"].enabled = False
req = SandboxRequest(allow_providers=["local_process"], timeout_sec=3600)
out = {}
if os.environ.get("ORDINARY", "1") == "1":
    out["sbx"] = r.spawn(req, tenant_id="t_hold").sandbox_id
out["pool"] = r.warm_pool.prewarm(req, count=int(os.environ.get("POOL", "2")), tenant_id="t_hold")
print(json.dumps(out), flush=True)
if os.environ.get("WAIT_BEFORE_CRASH"):
    sys.stdin.readline()
if os.environ.get("CRASH"):
    os._exit(9)
for line in sys.stdin:
    cmd = line.strip()
    if cmd == "check":
        sid = out.get("sbx") or out["pool"][0]
        rec = r.store.get_sandbox(sid)
        res = r.exec(sid, "echo still-alive")
        print(json.dumps({"state": rec.state.value, "stdout": res.stdout.strip()}), flush=True)
    elif cmd == "quit":
        r.close()
        break
'''

_LESSEE = r'''
import json, os, sys
from boxrouter.client import BoxRouter
from boxrouter.models import SandboxRequest
kw = {"database_url": os.environ["DSN"]} if os.environ.get("DSN") else {"db_path": os.environ["DB"]}
r = BoxRouter(allow_simulated_cloud=True, enable_ttl_reaper=False, **kw)
r.registry._specs["docker_local"].enabled = False
s = r.warm_pool.acquire(SandboxRequest(allow_providers=["local_process"], timeout_sec=3600), tenant_id="t_hold")
print(json.dumps({"sbx": s.sandbox_id}), flush=True)
if os.environ.get("CRASH"):
    os._exit(9)
for line in sys.stdin:
    cmd = line.strip()
    if cmd == "check":
        rec = r.store.get_sandbox(s.sandbox_id)
        res = s.exec("echo leased-alive")
        print(json.dumps({"state": rec.state.value, "stdout": res.stdout.strip()}), flush=True)
    elif cmd == "quit":
        r.close()
        break
'''

_API_SHUTDOWN = r'''
import os
from fastapi.testclient import TestClient
from boxrouter.server import create_app
kw = {"database_url": os.environ["DSN"]} if os.environ.get("DSN") else {"db_path": os.environ["DB"]}
app = create_app(allow_simulated_cloud=True, **kw)
with TestClient(app):
    pass
print("api stopped")
'''

_MCP = r'''
import sys
from boxrouter.mcp_server import run_stdio_server
sys.stdin = __import__("io").StringIO("")
run_stdio_server()
'''

_LIB_START_CLOSE = r'''
import os
from boxrouter.client import BoxRouter
kw = {"database_url": os.environ["DSN"]} if os.environ.get("DSN") else {"db_path": os.environ["DB"]}
r = BoxRouter(allow_simulated_cloud=True, enable_ttl_reaper=False, **kw)
r.close()
'''


def _env(target: str, postgres: bool, **extra: str) -> dict:
    env = dict(os.environ, PYTHONPATH=str(ROOT))
    env.pop("BOXROUTER_DATABASE_URL", None)
    env.pop("BOXROUTER_DB_PATH", None)
    if postgres:
        env["DSN"] = target
        env["BOXROUTER_DATABASE_URL"] = target
    else:
        env["DB"] = target
        env["BOXROUTER_DB_PATH"] = target
    env.update(extra)
    return env


def _start(code: str, env: dict) -> subprocess.Popen:
    p = subprocess.Popen(
        [sys.executable, "-c", code], cwd=str(ROOT), env=env,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    line = p.stdout.readline()
    if not line.strip():
        err = p.stderr.read()
        p.kill()
        raise AssertionError(f"child failed to start: {err}")
    p.first = json.loads(line)  # type: ignore[attr-defined]
    return p


def _run(code_or_args, env: dict) -> subprocess.CompletedProcess:
    args = [sys.executable, "-c", code_or_args] if isinstance(code_or_args, str) else code_or_args
    res = subprocess.run(args, cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=120)
    assert res.returncode == 0, res.stderr
    return res


def _stop(p: subprocess.Popen) -> None:
    if p.poll() is None:
        try:
            p.stdin.write("quit\n")
            p.stdin.flush()
            p.wait(timeout=60)
        except Exception:
            p.kill()
            p.wait()


def _check_alive(p: subprocess.Popen) -> None:
    p.stdin.write("check\n")
    p.stdin.flush()
    status = json.loads(p.stdout.readline())
    assert status["state"] == "running", status
    assert "alive" in status["stdout"], status


class _States:
    def __init__(self, target: str, postgres: bool) -> None:
        self.target, self.postgres = target, postgres

    def get(self, sid: str):
        if self.postgres:
            import psycopg

            with psycopg.connect(self.target, autocommit=True) as c:
                s = c.execute("SELECT state FROM sandboxes WHERE sandbox_id=%s", (sid,)).fetchone()
                p = c.execute("SELECT state FROM pool_entries WHERE sandbox_id=%s", (sid,)).fetchone()
        else:
            c = sqlite3.connect(self.target)
            try:
                s = c.execute("SELECT state FROM sandboxes WHERE sandbox_id=?", (sid,)).fetchone()
                p = c.execute("SELECT state FROM pool_entries WHERE sandbox_id=?", (sid,)).fetchone()
            finally:
                c.close()
        return (s[0] if s else None, p[0] if p else None)


def _open(target: str, postgres: bool) -> BoxRouter:
    r = BoxRouter(
        db_path=":memory:" if postgres else target,
        database_url=target if postgres else None,
        allow_simulated_cloud=True,
        enable_ttl_reaper=False,
    )
    r.registry._specs["docker_local"].enabled = False
    return r


# ---------------------------------------------------------------- shutdown scope

def _api_shutdown_keeps_other_process_pool(target: str, postgres: bool) -> None:
    st = _States(target, postgres)
    holder = _start(_HOLDER, _env(target, postgres))
    try:
        info = holder.first
        _run(_API_SHUTDOWN, _env(target, postgres))
        assert st.get(info["sbx"])[0] == "running"
        for sid in info["pool"]:
            assert st.get(sid) == ("running", "idle"), (sid, st.get(sid))
        _check_alive(holder)
    finally:
        _stop(holder)
    # The owning process closed normally: its own sandboxes are terminated.
    assert st.get(info["sbx"])[0] == "terminated"
    for sid in info["pool"]:
        assert st.get(sid) == ("terminated", "terminated")


def _api_shutdown_keeps_pool_leased_by_other_process(target: str, postgres: bool) -> None:
    st = _States(target, postgres)
    creator = _start(_HOLDER, _env(target, postgres, ORDINARY="0", POOL="1"))
    lessee = None
    try:
        pooled = creator.first["pool"][0]
        lessee = _start(_LESSEE, _env(target, postgres))
        assert lessee.first["sbx"] == pooled
        _stop(creator)  # creator closes; the entry is leased by the lessee and must survive
        assert st.get(pooled) == ("running", "leased")
        _run(_API_SHUTDOWN, _env(target, postgres))
        assert st.get(pooled) == ("running", "leased"), st.get(pooled)
        _check_alive(lessee)
    finally:
        _stop(creator)
        if lessee is not None:
            _stop(lessee)


def _api_shutdown_terminates_own_pool(target: str, postgres: bool) -> None:
    from fastapi.testclient import TestClient
    from boxrouter.server import create_app

    kw = {"database_url": target} if postgres else {"db_path": target}
    app = create_app(allow_simulated_cloud=True, **kw)
    st = _States(target, postgres)
    with TestClient(app):
        r = app.state.router
        r.registry._specs["docker_local"].enabled = False
        ids = r.warm_pool.prewarm(SandboxRequest(allow_providers=["local_process"]), count=2, tenant_id="t_api")
    for sid in ids:
        assert st.get(sid) == ("terminated", "terminated"), (sid, st.get(sid))


@requires_pg
def test_postgres_api_shutdown_keeps_other_process_pool_sandboxes() -> None:
    with _FreshSchema() as dsn:
        _api_shutdown_keeps_other_process_pool(dsn, True)


def test_sqlite_api_shutdown_keeps_other_process_pool_sandboxes(tmp_path: Path) -> None:
    _api_shutdown_keeps_other_process_pool(str(tmp_path / "shared.db"), False)


@requires_pg
def test_postgres_api_shutdown_keeps_pool_sandbox_leased_by_other_process() -> None:
    with _FreshSchema() as dsn:
        _api_shutdown_keeps_pool_leased_by_other_process(dsn, True)


def test_sqlite_api_shutdown_keeps_pool_sandbox_leased_by_other_process(tmp_path: Path) -> None:
    _api_shutdown_keeps_pool_leased_by_other_process(str(tmp_path / "shared.db"), False)


@requires_pg
def test_postgres_api_shutdown_terminates_own_pool_sandboxes() -> None:
    with _FreshSchema() as dsn:
        _api_shutdown_terminates_own_pool(dsn, True)


def test_sqlite_api_shutdown_terminates_own_pool_sandboxes(tmp_path: Path) -> None:
    _api_shutdown_terminates_own_pool(str(tmp_path / "single.db"), False)


# ---------------------------------------------------------------- leftover cleanup

def _leftovers_cleaned_on_entry(target: str, postgres: bool, entry: str) -> None:
    st = _States(target, postgres)
    # The live process starts first, so it cannot be the one that cleans up the
    # crashed process's sandboxes; only the entry point under test runs afterwards.
    live = _start(_HOLDER, _env(target, postgres, POOL="1"))
    try:
        crashed = subprocess.run(
            [sys.executable, "-c", _HOLDER], cwd=str(ROOT), env=_env(target, postgres, CRASH="1", POOL="1"),
            capture_output=True, text=True, timeout=120,
        )
        assert crashed.returncode == 9, crashed.stderr
        info = json.loads(crashed.stdout.strip().splitlines()[-1])
        assert st.get(info["sbx"])[0] == "running"
        if entry == "mcp":
            _run(_MCP, _env(target, postgres))
        elif entry == "cli":
            _run([sys.executable, "-m", "boxrouter.cli", "providers"], _env(target, postgres))
        else:
            _run(_LIB_START_CLOSE, _env(target, postgres))
        assert st.get(info["sbx"])[0] == "terminated", st.get(info["sbx"])
        for sid in info["pool"]:
            assert st.get(sid) == ("terminated", "terminated"), (sid, st.get(sid))
        # Sandboxes of the live process are untouched.
        assert st.get(live.first["sbx"])[0] == "running"
        for sid in live.first["pool"]:
            assert st.get(sid) == ("running", "idle"), (sid, st.get(sid))
        _check_alive(live)
    finally:
        _stop(live)


def _crashed_creator_leased_by_live_process_is_kept(target: str, postgres: bool) -> None:
    st = _States(target, postgres)
    creator = _start(_HOLDER, _env(target, postgres, ORDINARY="0", WAIT_BEFORE_CRASH="1", CRASH="1"))
    lessee = None
    try:
        idle, leased = creator.first["pool"]
        lessee = _start(_LESSEE, _env(target, postgres))
        leased = lessee.first["sbx"]
        idle = [s for s in creator.first["pool"] if s != leased][0]
        creator.stdin.write("go\n")
        creator.stdin.flush()
        assert creator.wait(timeout=60) == 9
        _run(_MCP, _env(target, postgres))
        assert st.get(idle) == ("terminated", "terminated"), st.get(idle)
        assert st.get(leased) == ("running", "leased"), st.get(leased)
        _check_alive(lessee)
    finally:
        if creator.poll() is None:
            creator.kill()
            creator.wait()
        if lessee is not None:
            _stop(lessee)


def _crashed_lessee_sandbox_is_cleaned(target: str, postgres: bool) -> None:
    st = _States(target, postgres)
    creator = _start(_HOLDER, _env(target, postgres, ORDINARY="0", POOL="1"))
    try:
        pooled = creator.first["pool"][0]
        lessee = subprocess.run(
            [sys.executable, "-c", _LESSEE], cwd=str(ROOT), env=_env(target, postgres, CRASH="1", POOL="1"),
            capture_output=True, text=True, timeout=120,
        )
        assert lessee.returncode == 9, lessee.stderr
        assert st.get(pooled) == ("running", "leased")
        _run(_LIB_START_CLOSE, _env(target, postgres))
        assert st.get(pooled) == ("terminated", "terminated"), st.get(pooled)
    finally:
        _stop(creator)


_BACKENDS = [pytest.param(True, marks=requires_pg, id="postgres"), pytest.param(False, id="sqlite")]


def _target(postgres: bool, tmp_path: Path, stack) -> str:
    if postgres:
        return stack.enter_context(_FreshSchema())
    return str(tmp_path / "shared.db")


@pytest.mark.parametrize("postgres", _BACKENDS)
@pytest.mark.parametrize("entry", ["mcp", "cli", "library"])
def test_crashed_process_leftovers_cleaned_on_next_start(tmp_path: Path, postgres: bool, entry: str) -> None:
    from contextlib import ExitStack

    with ExitStack() as stack:
        _leftovers_cleaned_on_entry(_target(postgres, tmp_path, stack), postgres, entry)


@pytest.mark.parametrize("postgres", _BACKENDS)
def test_pool_sandbox_leased_by_live_process_survives_creator_crash_cleanup(tmp_path: Path, postgres: bool) -> None:
    from contextlib import ExitStack

    with ExitStack() as stack:
        _crashed_creator_leased_by_live_process_is_kept(_target(postgres, tmp_path, stack), postgres)


@pytest.mark.parametrize("postgres", _BACKENDS)
def test_pool_sandbox_leased_by_crashed_process_is_cleaned(tmp_path: Path, postgres: bool) -> None:
    from contextlib import ExitStack

    with ExitStack() as stack:
        _crashed_lessee_sandbox_is_cleaned(_target(postgres, tmp_path, stack), postgres)


# ---------------------------------------------------------------- index DDL skip

@requires_pg
def test_postgres_restart_skips_existing_index_creation() -> None:
    import psycopg

    with _FreshSchema() as dsn:
        r = _open(dsn, True)
        r.close()
        log: list = []
        orig = psycopg.Connection.execute

        def spy(self, query, *a, **k):
            log.append(str(query))
            return orig(self, query, *a, **k)

        psycopg.Connection.execute = spy
        try:
            r = _open(dsn, True)
            r.close()
        finally:
            psycopg.Connection.execute = orig
        creates = [" ".join(q.split()) for q in log if "CREATE INDEX" in q.upper()]
        for name in ("idx_pool_lookup", "idx_sandboxes_tenant", "idx_audit_tenant", "idx_tasks_job"):
            assert not any(name in q for q in creates), (name, creates)
        with psycopg.connect(dsn, autocommit=True) as c:
            names = {row[0] for row in c.execute(
                "SELECT indexname FROM pg_indexes WHERE schemaname = current_schema()"
            ).fetchall()}
        for name in ("idx_pool_lookup", "idx_sandboxes_tenant", "idx_audit_tenant", "idx_tasks_job"):
            assert name in names
