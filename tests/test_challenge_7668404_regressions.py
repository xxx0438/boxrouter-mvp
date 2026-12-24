from __future__ import annotations

import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from boxrouter import (
    BatchRequest,
    BatchTaskGroup,
    BoxRouter,
    BudgetExceededError,
    OverBudgetAction,
    PolicyViolationError,
    SandboxRequest,
    TaskType,
    TenantPolicyRule,
)
from boxrouter.diagnostics import run_doctor
from boxrouter.models import IsolationLevel, PrivacyZone
from boxrouter.policy import EgressMode, EgressPolicy
from boxrouter.server import create_app


class TestChallenge7668404Regressions(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self._tmp.name) / "challenge.db")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _make_router(self, **kwargs) -> BoxRouter:
        defaults = dict(
            db_path=self.db_path,
            allow_simulated_cloud=True,
            enable_ttl_reaper=False,
        )
        defaults.update(kwargs)
        br = BoxRouter(**defaults)
        if "docker_local" in br.registry._specs:
            br.registry._specs["docker_local"].enabled = False
        return br

    # H-1: Plaintext secret leak to SQLite provider_health.last_error
    def test_h1_spawn_failure_redacts_secret_in_provider_health_last_error(self) -> None:
        secret_val = "ZX9Q_RAW_NONPATTERN_SECRET_774411"
        br = self._make_router()
        try:
            br.vault.put_secret("t1", "CUSTOM_RAW_CRED", secret_val)
            adapter = br._adapters["local_process"]

            def _boom(_req):
                raise RuntimeError(f"backend failure while provisioning {secret_val}")

            with patch.object(adapter, "spawn", side_effect=_boom):
                with self.assertRaises(Exception):
                    br.spawn(
                        SandboxRequest(
                            allow_providers=["local_process"],
                            secret_refs=["CUSTOM_RAW_CRED"],
                        ),
                        tenant_id="t1",
                    )

            row = br.store._conn.execute(
                "SELECT last_error FROM provider_health WHERE provider_id = 'local_process'"
            ).fetchone()
            self.assertIsNotNone(row)
            self.assertNotIn(secret_val, str(row["last_error"]))
            self.assertIn("[REDACTED_SECRET]", str(row["last_error"]))
        finally:
            br.close()

    # H-2: Secret redaction persists across processes/restarts without plaintext in SQLite
    def test_h2_secret_redaction_persists_across_router_restarts_without_plaintext(self) -> None:
        secret_val = "BR_CHALLENGE_SECRET_9f8e7d6c5b4a"
        env_key = "test-master-key-for-redaction-12345"
        with patch.dict(os.environ, {"BOXROUTER_VAULT_MASTER_KEY": env_key}, clear=False):
            br_a = self._make_router()
            try:
                br_a.vault.put_secret("t1", "MY_TOKEN", secret_val)
                sess = br_a.spawn(
                    SandboxRequest(
                        allow_providers=["local_process"],
                        secret_refs=["MY_TOKEN"],
                        timeout_sec=120,
                    ),
                    tenant_id="t1",
                )
                sid = sess.sandbox_id
                res_a = br_a.exec(sid, 'echo "OUT1:$MY_TOKEN"')
                self.assertNotIn(secret_val, res_a.stdout)
                self.assertIn("[REDACTED_SECRET]", res_a.stdout)

                # Confirm SQLite never stores the raw secret in plaintext
                raw_rows = br_a.store._conn.execute(
                    "SELECT ciphertext_b64 FROM sandbox_secret_redactions WHERE sandbox_id = ?",
                    (sid,),
                ).fetchall()
                self.assertEqual(len(raw_rows), 1)
                self.assertNotIn(secret_val, raw_rows[0]["ciphertext_b64"])

                # Simulate second process / restart sharing the same SQLite DB
                br_b = self._make_router()
                try:
                    # Rebind the in-memory local_process adapter handle for cross-instance test
                    br_b._adapters["local_process"] = br_a._adapters["local_process"]
                    res_b = br_b.exec(sid, 'echo "OUT2:$MY_TOKEN"')
                    self.assertNotIn(secret_val, res_b.stdout)
                    self.assertIn("[REDACTED_SECRET]", res_b.stdout)
                finally:
                    br_b.store.close()

                # Terminating removes the persisted redaction blob
                br_a.terminate(sid)
                after = br_a.store._conn.execute(
                    "SELECT COUNT(*) FROM sandbox_secret_redactions WHERE sandbox_id = ?",
                    (sid,),
                ).fetchone()[0]
                self.assertEqual(after, 0)
            finally:
                br_a.close()

    def test_h2_secret_redaction_graceful_on_master_key_change(self) -> None:
        secret_val = "BR_KEY_ROTATION_SECRET_887766"
        with patch.dict(os.environ, {"BOXROUTER_VAULT_MASTER_KEY": "key-alpha"}, clear=False):
            br_a = self._make_router()
            try:
                br_a.vault.store_sandbox_redaction_secrets("sbx_rot", "t1", [secret_val])
            finally:
                br_a.close()
        with patch.dict(os.environ, {"BOXROUTER_VAULT_MASTER_KEY": "key-beta"}, clear=False):
            br_b = self._make_router()
            try:
                self.assertEqual(br_b.vault.load_sandbox_redaction_secrets("sbx_rot"), [])
            finally:
                br_b.close()

    # H-3: WarmSandboxPool.acquire() enforces policy and budget before checkout
    def test_h3_warm_pool_acquire_enforces_policy_and_budget(self) -> None:
        br = self._make_router()
        try:
            req = SandboxRequest(allow_providers=["local_process"], timeout_sec=60)
            warmed = br.warm_pool.prewarm(request=req, count=1, tenant_id="t1")
            self.assertEqual(len(warmed), 1)

            # Tighten tenant policy to deny local_process
            br.policy.set_tenant_policy(
                "t1", TenantPolicyRule(denied_providers=["local_process"])
            )
            with self.assertRaises(PolicyViolationError):
                br.warm_pool.acquire(req, provider_id="local_process", tenant_id="t1")

            # Restore policy, tighten budget to REJECT
            br.policy.set_tenant_policy("t1", TenantPolicyRule(denied_providers=[]))
            br.finops.set_budget(
                tenant_id="t1",
                daily_limit_usd=0.0,
                max_daily_tasks=0,
                over_budget_action=OverBudgetAction.REJECT,
            )
            with self.assertRaises(BudgetExceededError):
                br.warm_pool.acquire(req, provider_id="local_process", tenant_id="t1")
        finally:
            br.close()

    # H-4: submit_job budget bypasses (4 sub-cases)
    def test_h4_submit_job_switch_cheaper_provider_switches_or_rejects(self) -> None:
        br = self._make_router()
        try:
            # 1) e2b over budget with SWITCH_CHEAPER_PROVIDER, local_process allowed -> switches to local_process
            br.finops.set_budget(
                tenant_id="t_switch",
                provider_id="e2b",
                daily_limit_usd=0.0,
                over_budget_action=OverBudgetAction.SWITCH_CHEAPER_PROVIDER,
            )
            req_multi = BatchRequest(
                groups=[
                    BatchTaskGroup(
                        group_id="g1",
                        task_type=TaskType.LIGHTWEIGHT_SCRIPT,
                        count=2,
                        avg_active_sec=10,
                        vcpu=2,
                        ram_gb=2.0,
                        allow_providers=["e2b", "local_process"],
                    )
                ],
                prefer_self_hosted=False,
            )
            job = br.submit_job(req_multi, tenant_id="t_switch")
            self.assertTrue(all(s.provider_id != "e2b" for s in job.plan.shards))

            # 2) Only e2b allowed -> cannot switch -> must reject with BudgetExceededError
            req_only_e2b = BatchRequest(
                groups=[
                    BatchTaskGroup(
                        group_id="g2",
                        task_type=TaskType.LIGHTWEIGHT_SCRIPT,
                        count=2,
                        avg_active_sec=10,
                        vcpu=2,
                        ram_gb=2.0,
                        allow_providers=["e2b"],
                    )
                ],
                prefer_self_hosted=False,
            )
            with self.assertRaises(BudgetExceededError):
                br.submit_job(req_only_e2b, tenant_id="t_switch")
        finally:
            br.close()

    def test_h4_submit_job_downgrade_downgrades_or_rejects(self) -> None:
        br = self._make_router()
        try:
            # Compute cost of 1vcpu/0.5GB vs 4vcpu/8GB on e2b
            e2b_spec = br.registry.get_spec("e2b")
            small_cost = e2b_spec.pricing.estimate_cost_usd(vcpu=1, ram_gb=0.5, duration_sec=60)
            big_cost = e2b_spec.pricing.estimate_cost_usd(vcpu=4, ram_gb=8.0, duration_sec=60)
            mid_limit = round((small_cost + big_cost) / 2.0, 6)

            br.finops.set_budget(
                tenant_id="t_dg",
                daily_limit_usd=mid_limit,
                over_budget_action=OverBudgetAction.DOWNGRADE,
            )
            req = BatchRequest(
                groups=[
                    BatchTaskGroup(
                        group_id="g_dg",
                        task_type=TaskType.LIGHTWEIGHT_SCRIPT,
                        count=1,
                        avg_active_sec=60,
                        vcpu=4,
                        ram_gb=8.0,
                        allow_providers=["e2b"],
                    )
                ],
                prefer_self_hosted=False,
            )
            job = br.submit_job(req, tenant_id="t_dg")
            self.assertEqual(job.plan.shards[0].assigned_vcpu, 1)
            self.assertLessEqual(job.plan.shards[0].assigned_ram_gb, 0.5)

            # Impossible budget (0.0) with DOWNGRADE must reject instead of accepting
            br.finops.set_budget(
                tenant_id="t_dg_zero",
                daily_limit_usd=0.0,
                over_budget_action=OverBudgetAction.DOWNGRADE,
            )
            with self.assertRaises(BudgetExceededError):
                br.submit_job(req, tenant_id="t_dg_zero")
        finally:
            br.close()

    def test_h4_submit_job_scoped_budgets_and_batch_daily_tasks_and_gpu_hours(self) -> None:
        br = self._make_router()
        try:
            # 1) Provider-scoped budget
            br.finops.set_budget(
                tenant_id="t_scope",
                provider_id="e2b",
                daily_limit_usd=0.0,
                over_budget_action=OverBudgetAction.REJECT,
            )
            req_e2b = BatchRequest(
                groups=[
                    BatchTaskGroup(
                        group_id="g1", count=1, avg_active_sec=10, allow_providers=["e2b"]
                    )
                ],
                prefer_self_hosted=False,
            )
            with self.assertRaises(BudgetExceededError):
                br.submit_job(req_e2b, tenant_id="t_scope")

            # 2) Project-scoped & agent-scoped budget
            br.finops.set_budget(
                tenant_id="t_proj",
                project_id="proj_tight",
                agent_id="agent_9",
                max_daily_tasks=0,
                over_budget_action=OverBudgetAction.REJECT,
            )
            req_proj = BatchRequest(
                project_id="proj_tight",
                agent_id="agent_9",
                groups=[
                    BatchTaskGroup(
                        group_id="g1", count=1, avg_active_sec=5, allow_providers=["local_process"]
                    )
                ],
            )
            with self.assertRaises(BudgetExceededError):
                br.submit_job(req_proj, tenant_id="t_proj")

            # 3) max_daily_tasks counts submitted batch size (5 > 1)
            br.finops.set_budget(
                tenant_id="t_batch_cnt",
                max_daily_tasks=1,
                over_budget_action=OverBudgetAction.REJECT,
            )
            req_five = BatchRequest(
                groups=[
                    BatchTaskGroup(
                        group_id="g1", count=5, avg_active_sec=5, allow_providers=["local_process"]
                    )
                ]
            )
            with self.assertRaises(BudgetExceededError):
                br.submit_job(req_five, tenant_id="t_batch_cnt")

            # 4) max_gpu_hours_daily enforced in check_budget, spawn, and submit_job
            br.finops.set_budget(
                tenant_id="t_gpu",
                max_gpu_hours_daily=0.0,
                over_budget_action=OverBudgetAction.REJECT,
            )
            chk = br.finops.check_budget("t_gpu", estimated_cost_usd=0.0, gpu_hours=0.1)
            self.assertFalse(chk.allowed)
            self.assertTrue(any("max_gpu_hours_daily_exceeded" in r for r in chk.reasons))

            with self.assertRaises(BudgetExceededError):
                br.spawn(
                    SandboxRequest(gpu="T4", timeout_sec=60, allow_providers=["modal"]),
                    tenant_id="t_gpu",
                )
            with self.assertRaises(BudgetExceededError):
                br.submit_job(
                    BatchRequest(
                        groups=[
                            BatchTaskGroup(
                                group_id="g_gpu",
                                task_type=TaskType.LIGHTWEIGHT_SCRIPT,
                                count=1,
                                avg_active_sec=60,
                                gpu="T4",
                                allow_providers=["modal"],
                            )
                        ],
                        prefer_self_hosted=False,
                    ),
                    tenant_id="t_gpu",
                )
        finally:
            br.close()

    # H-5: Concurrent spawn budget TOCTOU race
    def test_h5_concurrent_spawn_budget_atomic_no_toctou(self) -> None:
        br = self._make_router()
        try:
            br.finops.set_budget(
                tenant_id="t_race",
                max_concurrent=1,
                max_daily_tasks=1,
                over_budget_action=OverBudgetAction.REJECT,
            )
            n = 6
            barrier = threading.Barrier(n)
            successes = []
            budget_errors = []
            other_errors = []
            lock = threading.Lock()

            def _worker():
                barrier.wait()
                try:
                    s = br.spawn(
                        SandboxRequest(allow_providers=["local_process"], timeout_sec=30),
                        tenant_id="t_race",
                    )
                    with lock:
                        successes.append(s.sandbox_id)
                except BudgetExceededError as exc:
                    with lock:
                        budget_errors.append(str(exc))
                except Exception as exc:
                    with lock:
                        other_errors.append(repr(exc))

            threads = [threading.Thread(target=_worker) for _ in range(n)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=30)

            self.assertEqual(other_errors, [], f"unexpected errors: {other_errors}")
            self.assertEqual(len(successes), 1, f"expected 1 success, got {len(successes)}")
            self.assertEqual(len(budget_errors), n - 1)
        finally:
            br.close()

    # M-6: CLI run respects BOXROUTER_DB_PATH
    def test_m6_cli_run_respects_boxrouter_db_path(self) -> None:
        br = self._make_router()
        try:
            br.policy.set_tenant_policy(
                "default",
                TenantPolicyRule(max_vcpu=1, denied_providers=["local_process"]),
            )
        finally:
            br.close()

        env = os.environ.copy()
        env["BOXROUTER_DB_PATH"] = self.db_path
        env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1])
        proc = subprocess.run(
            [sys.executable, "-m", "boxrouter.cli", "run", "--vcpu", "2", "echo cli_bypass"],
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertNotIn("cli_bypass", proc.stdout)

    # M-7: exec() enforces TenantPolicyRule.max_timeout_sec
    def test_m7_exec_enforces_max_timeout_sec_sdk_and_http(self) -> None:
        with patch.dict(os.environ, {"BOXROUTER_API_KEYS": "k_t1:t1"}, clear=False):
            app = create_app(db_path=self.db_path, run_mode="api", allow_simulated_cloud=True)
            with TestClient(app) as client:
                app.state.router.registry._specs["docker_local"].enabled = False
                headers = {"X-API-Key": "k_t1"}
                app.state.router.policy.set_tenant_policy(
                    "t1",
                    TenantPolicyRule(
                        max_timeout_sec=10, default_egress=EgressPolicy(mode=EgressMode.UNRESTRICTED)
                    ),
                )
                r_spawn = client.post(
                    "/v1/sandboxes",
                    json={"allow_providers": ["local_process"], "timeout_sec": 10},
                    headers=headers,
                )
                self.assertEqual(r_spawn.status_code, 200, r_spawn.text)
                sid = r_spawn.json()["sandbox_id"]

                r_exec = client.post(
                    f"/v1/sandboxes/{sid}/exec",
                    json={"command": "echo hi", "timeout_sec": 9999},
                    headers=headers,
                )
                self.assertEqual(r_exec.status_code, 403, r_exec.text)

                with self.assertRaises(PolicyViolationError):
                    app.state.router.exec(sid, "echo hi", timeout_sec=9999)

    # M-8: Dropped audit_events triggers detected live and after reopen
    def test_m8_dropped_audit_triggers_detected_live_and_on_reopen(self) -> None:
        br = self._make_router()
        try:
            doc_ok = run_doctor(br)
            self.assertTrue(doc_ok["healthy"])
            self.assertTrue(doc_ok["audit_integrity"]["ok"])
            self.assertFalse(doc_ok["audit_integrity"]["tamper_proof"])

            # Live trigger drop
            br.store._conn.execute("DROP TRIGGER trg_audit_events_no_update")
            doc_live = run_doctor(br)
            self.assertFalse(doc_live["healthy"])
            self.assertFalse(doc_live["audit_integrity"]["ok"])
            self.assertIn("trg_audit_events_no_update", doc_live["audit_integrity"]["missing_triggers"])
        finally:
            br.close()

        # Reopen after offline trigger drop
        conn = sqlite3.connect(self.db_path)
        try:
            conn.execute("DROP TRIGGER IF EXISTS trg_audit_events_no_delete")
            conn.commit()
        finally:
            conn.close()

        br2 = self._make_router()
        try:
            doc_reopen = run_doctor(br2)
            self.assertFalse(doc_reopen["healthy"])
            self.assertFalse(doc_reopen["audit_integrity"]["ok"])
            self.assertIn("trg_audit_events_no_delete", doc_reopen["audit_integrity"]["missing_on_open"])
        finally:
            br2.close()

    # L-9: POST /v1/sessions/{id}/resume returns 403/402 for policy/budget errors
    def test_l9_session_resume_returns_403_and_402(self) -> None:
        with patch.dict(os.environ, {"BOXROUTER_API_KEYS": "k_sess:t_sess"}, clear=False):
            app = create_app(db_path=self.db_path, run_mode="api", allow_simulated_cloud=True)
            with TestClient(app) as client:
                app.state.router.registry._specs["docker_local"].enabled = False
                headers = {"X-API-Key": "k_sess"}
                app.state.router.policy.set_tenant_policy(
                    "t_sess", TenantPolicyRule(default_egress=EgressPolicy(mode=EgressMode.UNRESTRICTED))
                )
                r_ws = client.post("/v1/workspaces", json={"name": "ws_resume"}, headers=headers)
                self.assertIn(r_ws.status_code, (200, 201), r_ws.text)
                ws_id = r_ws.json()["workspace_id"]
                r_create = client.post(
                    "/v1/sessions",
                    json={"workspace_id": ws_id, "request": {"allow_providers": ["local_process"], "timeout_sec": 60}},
                    headers=headers,
                )
                self.assertIn(r_create.status_code, (200, 201), r_create.text)
                sess_id = r_create.json()["session_id"]

                r_pause = client.post(f"/v1/sessions/{sess_id}/pause", headers=headers)
                self.assertEqual(r_pause.status_code, 200, r_pause.text)

                # Policy violation on resume -> 403
                app.state.router.policy.set_tenant_policy(
                    "t_sess",
                    TenantPolicyRule(
                        denied_providers=["local_process"],
                        default_egress=EgressPolicy(mode=EgressMode.UNRESTRICTED),
                    ),
                )
                r_res_pol = client.post(f"/v1/sessions/{sess_id}/resume", headers=headers)
                self.assertEqual(r_res_pol.status_code, 403, r_res_pol.text)

                # Budget violation on resume -> 402
                app.state.router.policy.set_tenant_policy(
                    "t_sess",
                    TenantPolicyRule(
                        denied_providers=[], default_egress=EgressPolicy(mode=EgressMode.UNRESTRICTED)
                    ),
                )
                app.state.router.finops.set_budget(
                    tenant_id="t_sess",
                    daily_limit_usd=0.0,
                    max_daily_tasks=0,
                    over_budget_action=OverBudgetAction.REJECT,
                )
                r_res_bud = client.post(f"/v1/sessions/{sess_id}/resume", headers=headers)
                self.assertEqual(r_res_bud.status_code, 402, r_res_bud.text)

    # L-10: /v1/policy/evaluate qualifies egress mode honestly
    def test_l10_policy_evaluate_qualifies_egress_mode(self) -> None:
        with patch.dict(os.environ, {"BOXROUTER_API_KEYS": "k_pol:t_pol"}, clear=False):
            app = create_app(db_path=self.db_path, run_mode="api", allow_simulated_cloud=True)
            with TestClient(app) as client:
                app.state.router.registry._specs["docker_local"].enabled = False
                headers = {"X-API-Key": "k_pol"}
                # Trusted evaluation is only honored when the operator configured unrestricted egress.
                app.state.router.policy.set_tenant_policy(
                    "t_pol", TenantPolicyRule(default_egress=EgressPolicy(mode=EgressMode.UNRESTRICTED))
                )
                resp = client.post(
                    "/v1/policy/evaluate",
                    json={"allow_providers": ["local_process"], "untrusted_code": False},
                    headers=headers,
                )
                self.assertEqual(resp.status_code, 200, resp.text)
                body = resp.json()
                self.assertNotIn("enforced_egress_mode", body)
                self.assertIn("configured_egress_mode", body)
                self.assertIs(body["egress_enforced_on_network"], False)
                self.assertIn("network_enforced=false", body["explanation"])


if __name__ == "__main__":
    unittest.main()
