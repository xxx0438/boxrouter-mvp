"""PostgreSQL runtime wiring tests: unit checks, full end-to-end runtime, and multi-process concurrency."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterator
from unittest.mock import patch
from urllib.parse import quote

import pytest
from fastapi.testclient import TestClient

from boxrouter.client import BoxRouter
from boxrouter.diagnostics import check_migrations
from boxrouter.finops import BudgetExceededError, OverBudgetAction
from boxrouter.mcp_server import build_mcp_key_manager
from boxrouter.models import (
    BatchRequest,
    BatchTaskGroup,
    JobStatus,
    SandboxRequest,
    SandboxState,
    TaskRecord,
    TaskStatus,
    InvocationMode,
)
from boxrouter.security import APIKeyManager, PostgresAPIKeyStore
from boxrouter.server import create_app
from boxrouter.storage.db import (
    HybridRow,
    PostgresDatabase,
    open_database,
    resolve_database_url,
    translate_qmark_to_pyformat,
)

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


PG_AVAILABLE = _pg_available()
requires_pg = pytest.mark.skipif(
    not PG_AVAILABLE,
    reason="Local PostgreSQL test database not reachable (set BOXROUTER_TEST_POSTGRES_URL)",
)


@pytest.fixture()
def pg_schema_url() -> Iterator[str]:
    """Create an isolated PostgreSQL schema for a test and drop it on teardown."""
    import psycopg

    schema = f"br_test_{uuid.uuid4().hex[:12]}"
    with psycopg.connect(DEFAULT_PG_TEST_URL, autocommit=True) as admin:
        admin.execute(f'CREATE SCHEMA "{schema}"')
    sep = "&" if "?" in DEFAULT_PG_TEST_URL else "?"
    dsn = f"{DEFAULT_PG_TEST_URL}{sep}options={quote(f'-csearch_path={schema}')}"
    try:
        yield dsn
    finally:
        with psycopg.connect(DEFAULT_PG_TEST_URL, autocommit=True) as admin:
            admin.execute(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE')


# ---------------------------------------------------------------------------
# Unit tests (always run, no live PG required)
# ---------------------------------------------------------------------------


def test_resolve_database_url_validation() -> None:
    with patch.dict(os.environ, {}, clear=False):
        os.environ.pop("BOXROUTER_DATABASE_URL", None)
        assert resolve_database_url() is None
        assert resolve_database_url("") is None
        assert resolve_database_url("postgresql://u:p@h/db") == "postgresql://u:p@h/db"
        assert resolve_database_url("postgres://u:p@h/db") == "postgres://u:p@h/db"
        with pytest.raises(RuntimeError, match="Refusing to fall back to SQLite"):
            resolve_database_url("mysql://u:p@h/db")


def test_translate_qmark_to_pyformat_respects_literals_and_percent() -> None:
    sql = "SELECT * FROM t WHERE a = ? AND b = '?' AND c LIKE '%100%' AND d = ?"
    out = translate_qmark_to_pyformat(sql)
    assert out == "SELECT * FROM t WHERE a = %s AND b = '?' AND c LIKE '%%100%%' AND d = %s"


def test_hybrid_row_sqlite_compatibility() -> None:
    r = HybridRow(("id", "val"), ("k1", 42))
    assert r[0] == "k1"
    assert r[1] == 42
    assert r["id"] == "k1"
    assert r["val"] == 42
    assert list(r) == ["k1", 42]
    assert dict(r) == {"id": "k1", "val": 42}
    assert len(r) == 2


def test_pg_failure_modes_never_create_sqlite_file(tmp_path: Path) -> None:
    sqlite_file = tmp_path / "must_not_be_created.db"

    # 1. Unsupported scheme
    with pytest.raises(RuntimeError, match="Refusing to fall back to SQLite"):
        BoxRouter(
            db_path=str(sqlite_file),
            database_url="mysql://u:p@127.0.0.1/db",
            enable_ttl_reaper=False,
        )
    assert not sqlite_file.exists()

    # 2. Unreachable PostgreSQL endpoint. Fixed 2026-12-25: without the optional
    # psycopg driver (CI installs plain `pip install .`) the backend refuses
    # earlier, naming the missing driver; either way it must refuse and never
    # fall back to SQLite. The missing-driver path is also covered in step 3.
    try:
        import psycopg  # noqa: F401

        unreachable_expected = "PostgreSQL connection failed"
    except ImportError:
        unreachable_expected = "requires psycopg"
    with pytest.raises(RuntimeError, match=unreachable_expected) as unreachable_exc:
        BoxRouter(
            db_path=str(sqlite_file),
            database_url="postgresql://boxrouter:boxrouter@127.0.0.1:1/boxrouter_test",
            enable_ttl_reaper=False,
        )
    assert "Refusing to fall back to SQLite" in str(unreachable_exc.value)
    assert not sqlite_file.exists()

    # 3. Missing psycopg driver
    with patch("boxrouter.storage.db.importlib.import_module", side_effect=ImportError("no psycopg")):
        with pytest.raises(RuntimeError, match="requires psycopg"):
            open_database(
                db_path=str(sqlite_file),
                database_url="postgresql://boxrouter:boxrouter@127.0.0.1:5432/boxrouter_test",
            )
    assert not sqlite_file.exists()


# ---------------------------------------------------------------------------
# Live PostgreSQL end-to-end runtime tests
# ---------------------------------------------------------------------------


@requires_pg
def test_postgres_full_runtime_lifecycle(pg_schema_url: str, tmp_path: Path) -> None:
    never_sqlite = tmp_path / "should_not_exist.db"
    local_root = tmp_path / "local_sandboxes"
    local_root.mkdir(parents=True, exist_ok=True)

    router = BoxRouter(
        db_path=str(never_sqlite),
        database_url=pg_schema_url,
        allow_simulated_cloud=True,
        enable_ttl_reaper=False,
    )
    try:
        router.registry._specs["docker_local"].enabled = False
        router._adapters["local_process"]._base_dir = local_root

        # Backend honesty & no SQLite file created
        assert router.store.backend == "postgresql"
        assert not never_sqlite.exists()

        # Schema diagnostics & migration record
        diag = check_migrations(router)
        assert diag["ok"] is True, diag
        mig = router.store._conn.execute(
            "SELECT version, name FROM schema_migrations WHERE version = 100"
        ).fetchone()
        assert mig is not None and mig["version"] == 100

        # 1. Spawn -> exec -> terminate & cross-instance persistence
        req = SandboxRequest(allow_providers=["local_process"])
        box = router.spawn(req, tenant_id="t_pg")
        res = box.exec("echo pg_ok")
        assert res.exit_code == 0 and "pg_ok" in res.stdout

        router2 = BoxRouter(
            db_path=str(never_sqlite),
            database_url=pg_schema_url,
            allow_simulated_cloud=True,
            enable_ttl_reaper=False,
        )
        try:
            seen = router2.store.get_sandbox(box.sandbox_id)
            assert seen is not None and seen.state == SandboxState.RUNNING
        finally:
            router2.close()

        router.terminate(box.sandbox_id)
        assert router.store.get_sandbox(box.sandbox_id).state == SandboxState.TERMINATED

        # 2. Warm pool acquire -> release -> reuse
        p1 = router.warm_pool.acquire(req, tenant_id="t_pg")
        sid1 = p1.sandbox_id
        router.warm_pool.release(p1, healthy=True, clean_workspace=True)
        p2 = router.warm_pool.acquire(req, tenant_id="t_pg")
        assert p2.sandbox_id == sid1
        router.warm_pool.release(p2, healthy=False, clean_workspace=False)

        # 3. Durable batch job execution
        job = router.submit_job(
            BatchRequest(
                groups=[
                    BatchTaskGroup(
                        count=2,
                        command="echo pg_task",
                        allow_providers=["local_process"],
                    )
                ]
            ),
            tenant_id="t_pg",
        )
        router.scheduler.run_job_to_completion(job.job_id, use_warm_pool=True, timeout_sec=30.0)
        done = router.store.get_job(job.job_id, tenant_id="t_pg")
        assert done is not None and done.status == JobStatus.SUCCEEDED
        assert len(router.store.list_tasks(job.job_id)) == 2

        # 4. FinOps budget enforcement (use priced simulated cloud provider)
        router.finops.set_budget(
            tenant_id="t_budget",
            daily_limit_usd=0.0001,
            over_budget_action=OverBudgetAction.REJECT,
        )
        with pytest.raises(BudgetExceededError):
            router.spawn(
                SandboxRequest(allow_providers=["e2b"], timeout_sec=3600),
                tenant_id="t_budget",
            )

        # 5. Stateful sessions: create -> pause -> resume -> close
        ws = router.sessions.create_workspace(tenant_id="t_pg", name="pg_ws")
        sess = router.sessions.create_session(tenant_id="t_pg", workspace_id=ws.workspace_id, request=req)
        router.sessions.pause_session(sess.session_id, tenant_id="t_pg")
        resumed = router.sessions.resume_session(sess.session_id, tenant_id="t_pg")
        assert resumed.state.value == "active"
        closed = router.sessions.close_session(sess.session_id, tenant_id="t_pg")
        assert closed.state.value == "closed"

        # 6. Secret Vault
        meta = router.vault.put_secret(tenant_id="t_pg", name="API_TOKEN", value="super-secret-pg")
        env_map, raw = router.vault.resolve_for_execution("t_pg", [meta.secret_id])
        assert env_map["API_TOKEN"] == "super-secret-pg"
        assert raw == ["super-secret-pg"]
        assert router.vault.revoke_secret("t_pg", meta.secret_id) is True

        assert not never_sqlite.exists()
    finally:
        router.close()


@requires_pg
def test_postgres_audit_triggers_enforce_append_only_and_detect_tampering(
    pg_schema_url: str, tmp_path: Path
) -> None:
    router = BoxRouter(
        db_path=str(tmp_path / "unused.db"),
        database_url=pg_schema_url,
        allow_simulated_cloud=True,
        enable_ttl_reaper=False,
    )
    try:
        integrity = router.store.check_audit_integrity()
        assert integrity["ok"] is True, integrity

        router.store.log_event(action="pg_audit_test", tenant_id="t_aud", details={"k": "v"})
        row = router.store._conn.execute(
            "SELECT event_id FROM audit_events WHERE action = ? LIMIT 1", ("pg_audit_test",)
        ).fetchone()
        assert row is not None
        eid = row["event_id"]

        # UPDATE and DELETE must be rejected by PostgreSQL append-only triggers
        with pytest.raises(Exception, match="append-only"):
            router.store._conn.execute(
                "UPDATE audit_events SET action = ? WHERE event_id = ?", ("tampered", eid)
            )
        with pytest.raises(Exception, match="append-only"):
            router.store._conn.execute("DELETE FROM audit_events WHERE event_id = ?", (eid,))

        # Dropping a trigger must be detected immediately AND persisted on reopen
        router.store._conn.execute("DROP TRIGGER trg_audit_events_no_update ON audit_events")
        bad = router.store.check_audit_integrity()
        assert bad["ok"] is False
        assert "trg_audit_events_no_update" in bad["missing_triggers"]
    finally:
        router.close()

    router2 = BoxRouter(
        db_path=str(tmp_path / "unused.db"),
        database_url=pg_schema_url,
        allow_simulated_cloud=True,
        enable_ttl_reaper=False,
    )
    try:
        after_reopen = router2.store.check_audit_integrity()
        assert after_reopen["ok"] is False
        assert "trg_audit_events_no_update" in after_reopen["missing_on_open"]
    finally:
        router2.close()


@requires_pg
def test_postgres_api_key_store_server_and_mcp_sharing(pg_schema_url: str, tmp_path: Path) -> None:
    never_sqlite = tmp_path / "api_should_not_exist.db"
    env_keys = {"admin-pg-key": "admin"}

    app = create_app(
        db_path=str(never_sqlite),
        database_url=pg_schema_url,
        api_keys=env_keys,
        allow_simulated_cloud=True,
    )
    with TestClient(app) as client:
        r = client.post(
            "/v1/admin/keys",
            headers={"X-API-Key": "admin-pg-key"},
            json={"tenant_id": "t_pg_key", "name": "pg-client", "scopes": ["sandbox:read"]},
        )
        assert r.status_code == 201, r.text
        created = r.json()
        raw_key = created["api_key"]
        key_id = created["key_id"]
        assert not never_sqlite.exists()

        # Verify stdio MCP key manager reads the same key from PostgreSQL
        with patch.dict(
            os.environ,
            {"BOXROUTER_DATABASE_URL": pg_schema_url, "BOXROUTER_DB_PATH": str(never_sqlite)},
            clear=False,
        ):
            mcp_km, mcp_store = build_mcp_key_manager({})
            try:
                assert isinstance(mcp_store, PostgresAPIKeyStore)
                principal = mcp_km.authenticate(raw_key)
                assert principal is not None and principal.tenant_id == "t_pg_key"
            finally:
                if mcp_store is not None:
                    mcp_store.close()

        # Revoke via API and verify fresh PostgresAPIKeyStore sees revocation
        rev = client.post(
            f"/v1/admin/keys/{key_id}/disable",
            headers={"X-API-Key": "admin-pg-key"},
        )
        assert rev.status_code == 200, rev.text

    with PostgresAPIKeyStore(pg_schema_url) as verify_store:
        km2 = APIKeyManager()
        km2.attach_store(verify_store)
        assert km2.authenticate(raw_key) is None
    assert not never_sqlite.exists()


# ---------------------------------------------------------------------------
# Real multi-process concurrency tests against PostgreSQL 17
# ---------------------------------------------------------------------------


@requires_pg
def test_postgres_multiprocess_budget_task_claim_and_session_resume(
    pg_schema_url: str, tmp_path: Path
) -> None:
    local_root = tmp_path / "mp_sandboxes"
    local_root.mkdir(parents=True, exist_ok=True)

    # Seed shared state in PostgreSQL
    router = BoxRouter(
        db_path=str(tmp_path / "unused.db"),
        database_url=pg_schema_url,
        allow_simulated_cloud=True,
        enable_ttl_reaper=False,
    )
    try:
        router.registry._specs["docker_local"].enabled = False
        router._adapters["local_process"]._base_dir = local_root

        # 1. Seed budget: daily limit $1.00
        router.finops.set_budget(
            tenant_id="t_mp_budget",
            daily_limit_usd=1.00,
            over_budget_action=OverBudgetAction.REJECT,
        )

        # 2. Seed 8 queued tasks for claim contention
        mp_job = router.submit_job(
            BatchRequest(
                groups=[
                    BatchTaskGroup(
                        count=8,
                        command="echo mp",
                        allow_providers=["local_process"],
                    )
                ]
            ),
            tenant_id="t_mp_tasks",
        )
        job_id = mp_job.job_id
        expected_task_ids = sorted(t.task_id for t in router.store.list_tasks(job_id))

        # 3. Seed 1 paused session for resume contention
        ws = router.sessions.create_workspace(tenant_id="t_mp_sess", name="mp_ws")
        sess = router.sessions.create_session(
            tenant_id="t_mp_sess",
            workspace_id=ws.workspace_id,
            request=SandboxRequest(allow_providers=["local_process"]),
        )
        router.sessions.pause_session(sess.session_id, tenant_id="t_mp_sess")
        session_id = sess.session_id
    finally:
        router.close()

    worker_code = """
import json, os, sys
from pathlib import Path
from boxrouter.client import BoxRouter

dsn = os.environ["TEST_PG_DSN"]
local_root = Path(os.environ["TEST_LOCAL_ROOT"])
session_id = os.environ["TEST_SESSION_ID"]
worker_idx = os.environ["TEST_WORKER_IDX"]

router = BoxRouter(database_url=dsn, allow_simulated_cloud=True, enable_ttl_reaper=False)
router.registry._specs["docker_local"].enabled = False
router._adapters["local_process"]._base_dir = local_root

try:
    # A. Budget reservation contention: 3 attempts of $0.40 against $1.00 limit
    budget_ok = 0
    for _ in range(3):
        ev, res_id = router.finops.reserve_budget(
            tenant_id="t_mp_budget",
            estimated_cost_usd=0.40,
            provider_id="local_process",
        )
        if ev.allowed and res_id:
            budget_ok += 1

    # B. Task claiming contention: drain all tasks
    claimed = []
    while True:
        t = router.store.claim_next_task(worker_id=f"w_{worker_idx}", job_id=os.environ["TEST_JOB_ID"])
        if t is None:
            break
        claimed.append(t.task_id)

    # C. Session resume contention: all workers race to resume the same paused session
    resume_ok = False
    resume_err = ""
    try:
        router.sessions.resume_session(session_id, tenant_id="t_mp_sess")
        resume_ok = True
    except Exception as exc:
        resume_err = str(exc)

    print(json.dumps({
        "worker": worker_idx,
        "budget_ok": budget_ok,
        "claimed": claimed,
        "resume_ok": resume_ok,
        "resume_err": resume_err,
    }))
finally:
    router.close()
"""
    procs = []
    for idx in range(4):
        env = dict(
            os.environ,
            PYTHONPATH=str(ROOT),
            TEST_PG_DSN=pg_schema_url,
            TEST_LOCAL_ROOT=str(local_root),
            TEST_SESSION_ID=session_id,
            TEST_JOB_ID=job_id,
            TEST_WORKER_IDX=str(idx),
        )
        env.pop("BOXROUTER_DATABASE_URL", None)
        procs.append(
            subprocess.Popen(
                [sys.executable, "-c", worker_code],
                cwd=str(ROOT),
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
        )

    results = []
    for p in procs:
        out, err = p.communicate(timeout=45)
        assert p.returncode == 0, f"worker failed (rc={p.returncode}): {err}"
        results.append(json.loads(out.strip().splitlines()[-1]))

    # Assert A: Budget never exceeded ($1.00 limit with $0.40 reservations => strictly 2 succeed)
    total_budget_ok = sum(r["budget_ok"] for r in results)
    assert total_budget_ok == 2, results

    # Assert B: Every task claimed strictly once (no duplicates, no drops)
    all_claimed = [tid for r in results for tid in r["claimed"]]
    assert len(all_claimed) == 8, results
    assert sorted(all_claimed) == expected_task_ids, results

    # Assert C: Session resumed by strictly 1 worker
    resume_winners = [r for r in results if r["resume_ok"]]
    assert len(resume_winners) == 1, results
