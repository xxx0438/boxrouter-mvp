from __future__ import annotations

import ast
import concurrent.futures
import os
import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from boxrouter.adapters import AdapterError
from boxrouter.client import BoxRouter
from boxrouter.diagnostics import run_doctor
from boxrouter.finops import BudgetExceededError, OverBudgetAction
from boxrouter.models import (
    BatchRequest,
    BatchTaskGroup,
    ExecResult,
    NoEligibleProviderError,
    SandboxRequest,
    TaskType,
)
from boxrouter.policy import TenantPolicyRule
from boxrouter.server import create_app


def _make_router(tmp_path: Path, name: str = "test.db", master_key: str | None = None) -> BoxRouter:
    db_path = str(tmp_path / name)
    if master_key is not None:
        os.environ["BOXROUTER_VAULT_MASTER_KEY"] = master_key
    br = BoxRouter(db_path=db_path, allow_simulated_cloud=True, enable_ttl_reaper=False)
    if "docker_local" in br.registry._specs:
        br.registry._specs["docker_local"].enabled = False
    return br


def _batch_req(
    count: int = 2,
    allow_providers: list[str] | None = None,
    vcpu: int = 1,
    ram_gb: float = 0.5,
) -> BatchRequest:
    return BatchRequest(
        groups=[
            BatchTaskGroup(
                group_id="g1",
                count=count,
                task_type=TaskType.LIGHTWEIGHT_SCRIPT,
                vcpu=vcpu,
                ram_gb=ram_gb,
                avg_active_sec=10,
                avg_idle_sec=0,
                allow_providers=allow_providers,
                commands=["echo hi"] * count,
            )
        ]
    )


# ---------------------------------------------------------------------------
# N-1: submit_job must atomically reserve budget (sequential + concurrent + cancel + worker no double-count)
# ---------------------------------------------------------------------------


def test_n1_submit_job_reserves_budget_sequential_and_concurrent(tmp_path: Path) -> None:
    router = _make_router(tmp_path, "n1_seq.db")
    try:
        router.finops.set_budget(
            tenant_id="t_n1",
            max_daily_tasks=3,
            over_budget_action=OverBudgetAction.REJECT,
        )
        # First job (2 tasks) succeeds and reserves 2 tasks before any worker runs
        job1 = router.submit_job(_batch_req(count=2, allow_providers=["e2b"]), tenant_id="t_n1")
        assert job1.total_tasks == 2

        # Second job (2 tasks) would push reserved tasks to 4 > 3 -> rejected
        with pytest.raises(BudgetExceededError):
            router.submit_job(_batch_req(count=2, allow_providers=["e2b"]), tenant_id="t_n1")

        # Third job (1 task) fits (2 + 1 == 3)
        job3 = router.submit_job(_batch_req(count=1, allow_providers=["e2b"]), tenant_id="t_n1")
        assert job3.total_tasks == 1

        # Fourth job (1 task) rejected (3 + 1 == 4 > 3)
        with pytest.raises(BudgetExceededError):
            router.submit_job(_batch_req(count=1, allow_providers=["e2b"]), tenant_id="t_n1")

        # Cancelling job1 releases its 2 reserved tasks so a new 2-task job can be submitted
        router.cancel_job(job1.job_id, tenant_id="t_n1")
        job5 = router.submit_job(_batch_req(count=2, allow_providers=["e2b"]), tenant_id="t_n1")
        assert job5.total_tasks == 2
    finally:
        router.close()


def test_n1_submit_job_concurrent_race_and_worker_no_double_count(tmp_path: Path) -> None:
    router = _make_router(tmp_path, "n1_conc.db")
    try:
        router.finops.set_budget(
            tenant_id="t_race",
            max_daily_tasks=3,
            over_budget_action=OverBudgetAction.REJECT,
        )

        def _submit() -> str:
            try:
                j = router.submit_job(_batch_req(count=2, allow_providers=["e2b"]), tenant_id="t_race")
                return f"ok:{j.job_id}"
            except BudgetExceededError:
                return "budget_denied"

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
            results = list(ex.map(lambda _: _submit(), range(6)))

        ok_jobs = [r.split(":", 1)[1] for r in results if r.startswith("ok:")]
        denied = [r for r in results if r == "budget_denied"]
        assert len(ok_jobs) == 1
        assert len(denied) == 5

        # Running the accepted 2-task job to completion must NOT double-count its reservations
        res = router.scheduler.run_job_to_completion(ok_jobs[0], use_warm_pool=False, timeout_sec=30.0)
        assert res.succeeded_commands == 2
        assert res.failed_commands == 0
    finally:
        router.close()


# ---------------------------------------------------------------------------
# N-2: WarmSandboxPool.acquire() must record FinOps task count & cost on hit
# ---------------------------------------------------------------------------


def test_n2_warm_pool_hit_records_finops_and_enforces_max_daily_tasks(tmp_path: Path) -> None:
    router = _make_router(tmp_path, "n2.db")
    try:
        req = SandboxRequest(vcpu=1, ram_gb=0.5, timeout_sec=60, allow_providers=["e2b"])
        warmed = router.warm_pool.prewarm(req, count=2, tenant_id="t_pool")
        assert len(warmed) == 2

        # Prewarm recorded 2 tasks; set max_daily_tasks=3 so only 1 warm-pool hit is allowed
        router.finops.set_budget(
            tenant_id="t_pool",
            max_daily_tasks=3,
            over_budget_action=OverBudgetAction.REJECT,
        )

        # Hit #1 succeeds (daily_tasks: 2 -> 3)
        s1 = router.warm_pool.acquire(req, provider_id="e2b", tenant_id="t_pool")
        router.warm_pool.release(s1, healthy=True)

        # Hit #2 must be rejected (3 + 1 > 3)
        with pytest.raises(BudgetExceededError):
            router.warm_pool.acquire(req, provider_id="e2b", tenant_id="t_pool")
    finally:
        router.close()


# ---------------------------------------------------------------------------
# N-3: BoxRouter.exec() and HTTP 400 path must redact injected secrets in exceptions
# ---------------------------------------------------------------------------


def test_n3_exec_exception_and_http_400_redact_injected_secrets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret_val = "NONSTANDARD_EXEC_SECRET_991122"
    db_path = str(tmp_path / "n3.db")
    monkeypatch.setenv("BOXROUTER_DB_PATH", db_path)
    monkeypatch.setenv("BOXROUTER_API_KEYS", "k_n3:t_n3")
    monkeypatch.setenv("BOXROUTER_SIMULATE_CLOUD", "true")
    monkeypatch.setenv("BOXROUTER_VAULT_MASTER_KEY", "test-master-key-n3")

    app = create_app(db_path=db_path, allow_simulated_cloud=True)
    with TestClient(app) as client:
        router: BoxRouter = app.state.router
        router.vault.put_secret("t_n3", "MY_CUSTOM_TOK", secret_val)
        session = router.spawn(
            SandboxRequest(vcpu=1, ram_gb=0.5, allow_providers=["e2b"], secret_refs=["MY_CUSTOM_TOK"]),
            tenant_id="t_n3",
        )
        adapter = router._adapters[session.provider_id]

        # 1) RuntimeError raised by adapter.exec() is redacted by BoxRouter.exec()
        def _boom_runtime(*args, **kwargs):
            raise RuntimeError(f"exec crashed leaking {secret_val}")

        monkeypatch.setattr(adapter, "exec", _boom_runtime)
        with pytest.raises(RuntimeError) as exc_info:
            router.exec(session.sandbox_id, "echo test")
        assert secret_val not in str(exc_info.value)
        assert "[REDACTED_SECRET]" in str(exc_info.value)

        # 2) AdapterError raised by adapter.exec() returns redacted HTTP 400
        def _boom_adapter(*args, **kwargs):
            raise AdapterError(f"upstream adapter failed with {secret_val}")

        monkeypatch.setattr(adapter, "exec", _boom_adapter)
        resp = client.post(
            f"/v1/sandboxes/{session.sandbox_id}/exec",
            json={"command": "echo test", "timeout_sec": 30},
            headers={"Authorization": "Bearer k_n3"},
        )
        assert resp.status_code == 400
        assert secret_val not in resp.text
        assert "[REDACTED_SECRET]" in resp.text


# ---------------------------------------------------------------------------
# N-4: spawn() must release budget reservations on BaseException (KeyboardInterrupt)
# ---------------------------------------------------------------------------


def test_n4_spawn_releases_reservation_on_base_exception(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    router = _make_router(tmp_path, "n4.db")
    try:
        router.finops.set_budget(
            tenant_id="t_n4",
            max_daily_tasks=1,
            max_concurrent=1,
            over_budget_action=OverBudgetAction.REJECT,
        )
        adapter = router._adapters["e2b"]
        orig_spawn = adapter.spawn
        calls = {"n": 0}

        def _interrupt_once(req):
            calls["n"] += 1
            if calls["n"] == 1:
                raise KeyboardInterrupt("simulated cancellation")
            return orig_spawn(req)

        monkeypatch.setattr(adapter, "spawn", _interrupt_once)
        req = SandboxRequest(vcpu=1, ram_gb=0.5, timeout_sec=300, allow_providers=["e2b"])

        with pytest.raises(KeyboardInterrupt):
            router.spawn(req, tenant_id="t_n4")

        remaining = router.store._conn.execute(
            "SELECT COUNT(*) AS c FROM finops_budget_reservations WHERE tenant_id = 't_n4'"
        ).fetchone()["c"]
        assert remaining == 0

        # Subsequent normal spawn must succeed immediately (not blocked by leaked reservation)
        session = router.spawn(req, tenant_id="t_n4")
        assert session.sandbox_id
    finally:
        router.close()


# ---------------------------------------------------------------------------
# N-5: offline deletion of audit_events triggers persists across subsequent opens
# ---------------------------------------------------------------------------


def test_n5_offline_audit_trigger_deletion_persists_across_reopens(tmp_path: Path) -> None:
    db_path = str(tmp_path / "n5.db")
    r1 = BoxRouter(db_path=db_path, allow_simulated_cloud=True, enable_ttl_reaper=False)
    assert run_doctor(r1)["healthy"] is True
    r1.close()

    # Offline tamper: drop trigger directly on the SQLite file
    conn = sqlite3.connect(db_path)
    conn.execute("DROP TRIGGER trg_audit_events_no_delete")
    conn.commit()
    conn.close()

    # Open #1: detects missing trigger, persists incident, self-heals trigger
    r2 = BoxRouter(db_path=db_path, allow_simulated_cloud=True, enable_ttl_reaper=False)
    doc2 = run_doctor(r2)
    assert doc2["healthy"] is False
    assert doc2["audit_integrity"]["ok"] is False
    assert "trg_audit_events_no_delete" in doc2["audit_integrity"]["missing_on_open"]
    assert len(doc2["audit_integrity"]["persisted_incidents"]) >= 1
    assert doc2["audit_integrity"]["tamper_proof"] is False
    r2.close()

    # Open #2: trigger now exists again, but persisted incident MUST keep doctor unhealthy
    r3 = BoxRouter(db_path=db_path, allow_simulated_cloud=True, enable_ttl_reaper=False)
    try:
        doc3 = run_doctor(r3)
        assert doc3["healthy"] is False
        assert doc3["audit_integrity"]["ok"] is False
        assert "trg_audit_events_no_delete" in doc3["audit_integrity"]["missing_on_open"]
        assert len(doc3["audit_integrity"]["persisted_incidents"]) >= 1

        # Explicit admin acknowledgment clears the persisted incident
        acked = r3.store.acknowledge_audit_integrity_incidents("secops_reviewer")
        assert acked >= 1
        doc4 = run_doctor(r3)
        assert doc4["healthy"] is True
        assert doc4["audit_integrity"]["ok"] is True
    finally:
        r3.close()


# ---------------------------------------------------------------------------
# N-6: NATIVE_PAUSE session resume rechecks tenant policy & budget + no duplicate imports
# ---------------------------------------------------------------------------


def test_n6_native_pause_resume_enforces_policy_and_budget(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = str(tmp_path / "n6.db")
    monkeypatch.setenv("BOXROUTER_DB_PATH", db_path)
    monkeypatch.setenv("BOXROUTER_API_KEYS", "k_n6:t_n6")
    monkeypatch.setenv("BOXROUTER_SIMULATE_CLOUD", "true")

    app = create_app(db_path=db_path, allow_simulated_cloud=True)
    with TestClient(app) as client:
        router: BoxRouter = app.state.router
        headers = {"Authorization": "Bearer k_n6"}
        ws = router.sessions.create_workspace(tenant_id="t_n6", name="ws_n6")
        sess = router.sessions.create_session(
            tenant_id="t_n6",
            workspace_id=ws.workspace_id,
            request=SandboxRequest(vcpu=1, ram_gb=0.5, allow_providers=["e2b"]),
        )
        paused = router.sessions.pause_session(sess.session_id, tenant_id="t_n6")
        assert paused.pause_strategy.value == "native_pause"

        # 1) Policy deny e2b -> POST /v1/sessions/{id}/resume must return HTTP 403
        router.policy.set_tenant_policy(
            "t_n6", TenantPolicyRule(tenant_id="t_n6", denied_providers=["e2b"])
        )
        resp_pol = client.post(f"/v1/sessions/{sess.session_id}/resume", headers=headers)
        assert resp_pol.status_code == 403

        # 2) Re-allow e2b, set tight budget -> POST /v1/sessions/{id}/resume must return HTTP 402
        router.policy.set_tenant_policy("t_n6", TenantPolicyRule(tenant_id="t_n6", denied_providers=[]))
        router.finops.set_budget(
            tenant_id="t_n6",
            daily_limit_usd=0.000001,
            over_budget_action=OverBudgetAction.REJECT,
        )
        resp_bud = client.post(f"/v1/sessions/{sess.session_id}/resume", headers=headers)
        assert resp_bud.status_code == 402

        # 3) Lift budget -> resume succeeds with HTTP 200
        router.finops.set_budget(
            tenant_id="t_n6",
            daily_limit_usd=100.0,
            over_budget_action=OverBudgetAction.REJECT,
        )
        resp_ok = client.post(f"/v1/sessions/{sess.session_id}/resume", headers=headers)
        assert resp_ok.status_code == 200
        assert resp_ok.json()["state"] == "active"


def test_n6_no_duplicate_imports_in_client_and_finops() -> None:
    root = Path(__file__).resolve().parent.parent
    for rel in ("boxrouter/client.py", "boxrouter/finops.py"):
        tree = ast.parse((root / rel).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                names = [a.asname or a.name for a in node.names]
                assert len(names) == len(set(names)), f"Duplicate import in {rel}: {names}"


# ---------------------------------------------------------------------------
# N-7: submit_job rejects 0-shard empty plans
# ---------------------------------------------------------------------------


def test_n7_submit_job_rejects_empty_zero_shard_plan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = str(tmp_path / "n7.db")
    monkeypatch.setenv("BOXROUTER_DB_PATH", db_path)
    monkeypatch.setenv("BOXROUTER_API_KEYS", "k_n7:t_n7")
    monkeypatch.setenv("BOXROUTER_SIMULATE_CLOUD", "true")

    app = create_app(db_path=db_path, allow_simulated_cloud=True)
    with TestClient(app) as client:
        router: BoxRouter = app.state.router
        # e2b max hardware is smaller than 8 vCPU / 16 GB RAM -> plan_batch yields 0 shards
        impossible_req = _batch_req(count=2, allow_providers=["e2b"], vcpu=8, ram_gb=16.0)
        with pytest.raises(NoEligibleProviderError):
            router.submit_job(impossible_req, tenant_id="t_n7")

        job_count = router.store._conn.execute("SELECT COUNT(*) AS c FROM jobs").fetchone()["c"]
        assert job_count == 0

        resp = client.post(
            "/v1/jobs",
            json=impossible_req.model_dump(mode="json"),
            headers={"Authorization": "Bearer k_n7"},
        )
        assert resp.status_code == 503


# ---------------------------------------------------------------------------
# Key rotation: cross-process redaction fails closed without crashing normal sandboxes
# ---------------------------------------------------------------------------


def test_key_rotation_cross_process_redaction_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret_val = "ROTATION_SECRET_774411"
    db_path = str(tmp_path / "rot.db")

    # Process 1: spawn secret-bearing sandbox and normal sandbox under key A
    monkeypatch.setenv("BOXROUTER_VAULT_MASTER_KEY", "master-key-version-A")
    r1 = BoxRouter(db_path=db_path, allow_simulated_cloud=True, enable_ttl_reaper=False)
    r1.vault.put_secret("t_rot", "ROT_TOK", secret_val)
    secret_box = r1.spawn(
        SandboxRequest(vcpu=1, ram_gb=0.5, allow_providers=["e2b"], secret_refs=["ROT_TOK"]),
        tenant_id="t_rot",
    )
    plain_box = r1.spawn(
        SandboxRequest(vcpu=1, ram_gb=0.5, allow_providers=["e2b"]),
        tenant_id="t_rot",
    )
    secret_sbx_id = secret_box.sandbox_id
    plain_sbx_id = plain_box.sandbox_id
    # Close SQLite directly without terminating sandboxes (simulating crash/restart)
    r1.store.close()

    # Verify no plaintext secret anywhere in SQLite
    raw_bytes = Path(db_path).read_bytes()
    assert secret_val.encode("utf-8") not in raw_bytes

    # Process 2: reopen DB with rotated master key B
    monkeypatch.setenv("BOXROUTER_VAULT_MASTER_KEY", "master-key-version-B-rotated")
    r2 = BoxRouter(db_path=db_path, allow_simulated_cloud=True, enable_ttl_reaper=False)
    try:
        adapter = r2._adapters["e2b"]

        def _fake_exec(provider_sbx_id: str, command: str, timeout_sec: int = 120, env_vars=None) -> ExecResult:
            if provider_sbx_id == secret_box.record.provider_sandbox_id:
                return ExecResult(
                    exit_code=0,
                    stdout=f"leaked:{secret_val}",
                    stderr=f"err:{secret_val}",
                    duration_ms=5.0,
                    command=command,
                )
            return ExecResult(exit_code=0, stdout="plain-ok", stderr="", duration_ms=2.0, command=command)

        monkeypatch.setattr(adapter, "exec", _fake_exec)

        # Secret-bearing sandbox fails closed on output redaction
        res_sec = r2.exec(secret_sbx_id, "echo secret")
        assert secret_val not in res_sec.stdout
        assert secret_val not in res_sec.stderr
        assert "REDACTED_OUTPUT" in res_sec.stdout
        assert "REDACTED_OUTPUT" in res_sec.stderr

        # Audit event surfaced the key-rotation redaction failure
        events = r2.list_audit_events(sandbox_id=secret_sbx_id, tenant_id="t_rot", limit=20)
        assert any(e.action == "redaction_key_unavailable" for e in events)

        # Normal sandbox without secrets continues working normally
        res_plain = r2.exec(plain_sbx_id, "echo plain")
        assert res_plain.stdout == "plain-ok"

        # Exception path on secret-bearing sandbox also fails closed
        def _fake_exec_err(*args, **kwargs):
            raise AdapterError(f"boom {secret_val}")

        monkeypatch.setattr(adapter, "exec", _fake_exec_err)
        with pytest.raises(AdapterError) as exc_info:
            r2.exec(secret_sbx_id, "echo err")
        assert secret_val not in str(exc_info.value)
        assert "REDACTED_ERROR" in str(exc_info.value)
    finally:
        r2.close()
