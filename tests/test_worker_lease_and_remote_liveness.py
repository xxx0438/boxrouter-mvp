"""Regressions for the 65060f9 reviews.

1. Pool sandboxes leased by a scheduler worker (lessee <owner_id>_wN) and left
   behind when that process crashes are cleaned up when the next process starts,
   including MCP and CLI entry points, while a live scheduler worker's lease is kept.
   The default all-in-one API shutting down while one of its workers holds a lease
   terminates that pool sandbox itself.
2. Across hosts, a dropped advisory-lock connection is not treated as proof that a
   live instance died: the instance reconnects and re-takes its lock, and another
   host requires a stale heartbeat as well as a free lock.
3. runtime_instances / sandbox_owners rows of dead, unreferenced instances are pruned.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from contextlib import ExitStack
from pathlib import Path

import pytest

from test_shutdown_scope_and_leftovers import (  # noqa: F401
    _HOLDER,
    _MCP,
    _FreshSchema,
    _States,
    _check_alive,
    _env,
    _run,
    _start,
    _stop,
    requires_pg,
)

ROOT = Path(__file__).resolve().parents[1]
_BACKENDS = [pytest.param(True, marks=requires_pg, id="postgres"), pytest.param(False, id="sqlite")]

# Default all-in-one API that prewarms one pool sandbox and runs a warm-pool job.
# Prints the leased pool entry once a scheduler worker holds it, then either
# crashes (MODE=crash), keeps running until told to quit (MODE=hold), or shuts the
# API down while the task is still running (MODE=shutdown).
_API_JOB = r'''
import json, os, sys, time
from fastapi.testclient import TestClient
from boxrouter.server import create_app
from boxrouter.models import SandboxRequest, BatchRequest, BatchTaskGroup
kw = {"database_url": os.environ["DSN"]} if os.environ.get("DSN") else {"db_path": os.environ["DB"]}
app = create_app(allow_simulated_cloud=True, **kw)
mode = os.environ.get("MODE", "shutdown")
cl = TestClient(app)
cl.__enter__()
r = app.state.router
r.registry._specs["docker_local"].enabled = False
req = SandboxRequest(allow_providers=["local_process"], timeout_sec=3600)
r.warm_pool.prewarm(req, count=1, tenant_id="default")
job = r.submit_job(BatchRequest(groups=[BatchTaskGroup(
    count=1, commands=["sleep " + os.environ.get("SLEEP", "8")],
    allow_providers=["local_process"], allow_sandbox_reuse=True)]), tenant_id="default")
def leased():
    return [e for e in r.store.pool_list() if str(e["state"]).lower().endswith("leased")]
t0 = time.time()
while not leased() and time.time() - t0 < 30:
    time.sleep(0.2)
L = leased()
print(json.dumps({"leased": [[e["sandbox_id"], e.get("lease_owner")] for e in L], "owner": r.owner_id}), flush=True)
if mode == "crash":
    os._exit(9)
for line in sys.stdin:
    cmd = line.strip()
    if cmd == "shutdown":
        cl.__exit__(None, None, None)
        print(json.dumps({"shutdown": True}), flush=True)
        break
    elif cmd == "quit":
        break
'''

_CLI = [sys.executable, "-m", "boxrouter.cli", "providers"]
_LIB = r'''
import os
from boxrouter.client import BoxRouter
kw = {"database_url": os.environ["DSN"]} if os.environ.get("DSN") else {"db_path": os.environ["DB"]}
BoxRouter(allow_simulated_cloud=True, enable_ttl_reaper=False, **kw).close()
'''


def _target(postgres: bool, tmp_path: Path, stack: ExitStack) -> str:
    if postgres:
        return stack.enter_context(_FreshSchema())
    return str(tmp_path / "shared.db")


def _wait_exit(p: subprocess.Popen, code: int) -> None:
    p.wait(timeout=90)
    assert p.returncode == code, p.stderr.read()


# ------------------------------------------------------- scheduler worker leases

def _worker_lease_crash_cleaned(target: str, postgres: bool, entry) -> None:
    st = _States(target, postgres)
    live = _start(_HOLDER, _env(target, postgres, POOL="1"))
    try:
        api = _start(_API_JOB, _env(target, postgres, MODE="crash", SLEEP="6"))
        info = api.first
        assert info["leased"], info
        sid, lessee = info["leased"][0]
        assert lessee and lessee.startswith(info["owner"] + "_w"), info
        _wait_exit(api, 9)
        assert st.get(sid) == ("running", "leased"), st.get(sid)
        _run(entry, _env(target, postgres))
        assert st.get(sid) == ("terminated", "terminated"), st.get(sid)
        for other in live.first["pool"]:
            assert st.get(other) == ("running", "idle"), st.get(other)
        _check_alive(live)
    finally:
        _stop(live)


@pytest.mark.parametrize("postgres", _BACKENDS)
@pytest.mark.parametrize("entry", [_MCP, _CLI, _LIB], ids=["mcp", "cli", "lib"])
def test_scheduler_worker_lease_left_by_crash_is_cleaned_on_startup(
    tmp_path: Path, postgres: bool, entry
) -> None:
    with ExitStack() as stack:
        _worker_lease_crash_cleaned(_target(postgres, tmp_path, stack), postgres, entry)


def _live_worker_lease_kept(target: str, postgres: bool) -> None:
    st = _States(target, postgres)
    api = _start(_API_JOB, _env(target, postgres, MODE="hold", SLEEP="20"))
    try:
        info = api.first
        assert info["leased"], info
        sid = info["leased"][0][0]
        for entry in (_MCP, _CLI, _LIB):
            _run(entry, _env(target, postgres))
            assert st.get(sid) == ("running", "leased"), st.get(sid)
    finally:
        if api.poll() is None:
            api.stdin.write("quit\n")
            api.stdin.flush()
            api.kill()
            api.wait(timeout=30)


@pytest.mark.parametrize("postgres", _BACKENDS)
def test_live_scheduler_worker_lease_is_kept(tmp_path: Path, postgres: bool) -> None:
    with ExitStack() as stack:
        _live_worker_lease_kept(_target(postgres, tmp_path, stack), postgres)


def _api_shutdown_during_job_cleans_own_worker_lease(target: str, postgres: bool) -> None:
    st = _States(target, postgres)
    live = _start(_HOLDER, _env(target, postgres, POOL="1"))
    try:
        api = _start(_API_JOB, _env(target, postgres, MODE="shutdown", SLEEP="8"))
        info = api.first
        assert info["leased"], info
        sid = info["leased"][0][0]
        api.stdin.write("shutdown\n")
        api.stdin.flush()
        assert json.loads(api.stdout.readline())["shutdown"] is True
        api.wait(timeout=90)
        assert st.get(sid) == ("terminated", "terminated"), st.get(sid)
        for other in live.first["pool"]:
            assert st.get(other) == ("running", "idle"), st.get(other)
        _check_alive(live)
    finally:
        _stop(live)


@pytest.mark.parametrize("postgres", _BACKENDS)
def test_api_shutdown_during_scheduler_job_terminates_own_worker_leased_pool_sandbox(
    tmp_path: Path, postgres: bool
) -> None:
    with ExitStack() as stack:
        _api_shutdown_during_job_cleans_own_worker_lease(_target(postgres, tmp_path, stack), postgres)


# --------------------------------------------------------- cross-host liveness

_REMOTE_HOLDER = r'''
import json, os, sys
from boxrouter.client import BoxRouter
from boxrouter.models import SandboxRequest
r = BoxRouter(allow_simulated_cloud=True, enable_ttl_reaper=False, database_url=os.environ["DSN"])
r.registry._specs["docker_local"].enabled = False
sid = r.spawn(SandboxRequest(allow_providers=["local_process"], timeout_sec=3600), tenant_id="t_remote").sandbox_id
reg = r._instance_registration
print(json.dumps({"sbx": sid, "owner": r.owner_id, "lock_pid": reg._lock_conn.info.backend_pid}), flush=True)
for line in sys.stdin:
    cmd = line.strip()
    if cmd == "check":
        try:
            out = r.exec(sid, "echo still-alive").stdout.strip()
        except Exception as e:
            out = "ERR " + type(e).__name__
        print(json.dumps({"state": r.store.get_sandbox(sid).state.value, "stdout": out,
                          "lock_held": reg.lock_held}), flush=True)
    elif cmd == "quit":
        r.close()
        break
'''


def _set_remote(dsn: str, owner: str, heartbeat_age=None, clear_heartbeat: bool = False) -> None:
    import psycopg

    with psycopg.connect(dsn, autocommit=True) as c:
        c.execute("UPDATE runtime_instances SET hostname = 'other-host' WHERE owner_id = %s", (owner,))
        if clear_heartbeat:
            c.execute("UPDATE runtime_instances SET heartbeat_at = NULL WHERE owner_id = %s", (owner,))
        elif heartbeat_age is not None:
            c.execute(
                "UPDATE runtime_instances SET heartbeat_at = %s WHERE owner_id = %s",
                (time.time() - heartbeat_age, owner),
            )


def _drop_lock(lock_pid: int) -> None:
    import psycopg

    from test_shutdown_scope_and_leftovers import PG_URL

    with psycopg.connect(PG_URL, autocommit=True) as c:
        c.execute("SELECT pg_terminate_backend(%s)", (lock_pid,))


def _advisory_lock_pids(dsn: str) -> list:
    import psycopg

    with psycopg.connect(dsn, autocommit=True) as c:
        return [
            row[0]
            for row in c.execute(
                "SELECT pid FROM pg_locks WHERE locktype = 'advisory' AND granted AND pid <> pg_backend_pid()"
            ).fetchall()
        ]


@requires_pg
def test_cross_host_dropped_lock_connection_does_not_kill_live_instance() -> None:
    with _FreshSchema() as dsn:
        st = _States(dsn, True)
        h = _start(_REMOTE_HOLDER, _env(dsn, True))
        try:
            info = h.first
            _set_remote(dsn, info["owner"])
            _drop_lock(info["lock_pid"])
            time.sleep(0.5)
            _run(_LIB, _env(dsn, True))
            assert st.get(info["sbx"])[0] == "running"
            _check_alive(h)
            # The owner reconnects and takes its lock again within a few heartbeats.
            time.sleep(5)
            h.stdin.write("check\n")
            h.stdin.flush()
            status = json.loads(h.stdout.readline())
            assert status["lock_held"] is True, status
            assert _advisory_lock_pids(dsn), "owner should hold its advisory lock again"
            # Even if the heartbeat looks stale, the re-held lock keeps it alive.
            _set_remote(dsn, info["owner"], heartbeat_age=3600)
            _run(_MCP, _env(dsn, True))
            assert st.get(info["sbx"])[0] == "running"
            _check_alive(h)
        finally:
            _stop(h)


@requires_pg
def test_cross_host_crashed_instance_is_cleaned_once_heartbeat_is_stale() -> None:
    with _FreshSchema() as dsn:
        st = _States(dsn, True)
        h = _start(_REMOTE_HOLDER, _env(dsn, True))
        info = h.first
        h.kill()
        h.wait(timeout=30)
        _set_remote(dsn, info["owner"])
        _run(_LIB, _env(dsn, True))
        # Heartbeat still fresh: not yet proven dead across hosts.
        assert st.get(info["sbx"])[0] == "running"
        _set_remote(dsn, info["owner"], heartbeat_age=3600)
        _run(_MCP, _env(dsn, True))
        assert st.get(info["sbx"])[0] == "terminated"


@requires_pg
def test_cross_host_instance_without_heartbeat_is_treated_as_alive() -> None:
    with _FreshSchema() as dsn:
        st = _States(dsn, True)
        h = _start(_REMOTE_HOLDER, _env(dsn, True))
        info = h.first
        h.kill()
        h.wait(timeout=30)
        _set_remote(dsn, info["owner"], clear_heartbeat=True)
        _run(_LIB, _env(dsn, True))
        assert st.get(info["sbx"])[0] == "running"


# --------------------------------------------------------------- record pruning

_CRASH_ONE = r'''
import os
from boxrouter.client import BoxRouter
from boxrouter.models import SandboxRequest
kw = {"database_url": os.environ["DSN"]} if os.environ.get("DSN") else {"db_path": os.environ["DB"]}
r = BoxRouter(allow_simulated_cloud=True, enable_ttl_reaper=False, **kw)
r.registry._specs["docker_local"].enabled = False
r.spawn(SandboxRequest(allow_providers=["local_process"], timeout_sec=3600), tenant_id="t_rows")
os._exit(9)
'''


def _counts(target: str, postgres: bool):
    if postgres:
        import psycopg

        with psycopg.connect(target, autocommit=True) as c:
            a = c.execute("SELECT count(*) FROM runtime_instances").fetchone()[0]
            b = c.execute("SELECT count(*) FROM sandbox_owners").fetchone()[0]
    else:
        import sqlite3

        c = sqlite3.connect(target)
        try:
            a = c.execute("SELECT count(*) FROM runtime_instances").fetchone()[0]
            b = c.execute("SELECT count(*) FROM sandbox_owners").fetchone()[0]
        finally:
            c.close()
    return a, b


def _records_stay_bounded(target: str, postgres: bool) -> None:
    for _ in range(4):
        res = subprocess.run(
            [sys.executable, "-c", _CRASH_ONE], cwd=str(ROOT), env=_env(target, postgres),
            capture_output=True, text=True, timeout=120,
        )
        assert res.returncode == 9, res.stderr
        _run(_CLI, _env(target, postgres))
    for _ in range(4):
        _run(_CLI, _env(target, postgres))
    instances, owners = _counts(target, postgres)
    assert instances <= 2, instances
    assert owners == 0, owners


@pytest.mark.parametrize("postgres", _BACKENDS)
def test_instance_records_of_dead_unreferenced_instances_are_pruned(tmp_path: Path, postgres: bool) -> None:
    with ExitStack() as stack:
        _records_stay_bounded(_target(postgres, tmp_path, stack), postgres)
