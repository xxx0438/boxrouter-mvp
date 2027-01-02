"""fix9: legacy session/sandbox classification, stopping refused sandboxes,
unclassified legacy task rows, and batch-note egress wording (on top of ff080d5)."""
from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path
from unittest.mock import patch

import pytest

from boxrouter.models import (
    BatchRequest,
    BatchTaskGroup,
    SandboxRequest,
    SandboxState,
    SessionState,
    TaskStatus,
    TaskType,
)
from boxrouter.policy import EgressMode, EgressPolicy, PolicyViolationError, TenantPolicyRule
from tests.test_review_bb23abe_fixes import REAL_KEYS, TimedSpy, _router

UE = TaskType.UNTRUSTED_CODE_EVAL
CI = TaskType.CI_BUILD_TEST
ROOT = Path(__file__).resolve().parents[1]
EGRESS = "egress_policy_not_enforced_by_provider"


def _spy(tmp_path, name):
    r = _router(tmp_path, name)
    spies = {}
    for spec in r.registry.list_specs(enabled_only=False):
        if spec.api_key_env:
            spies[spec.id] = TimedSpy(spec, duration_ms=5)
            r.register_adapter(spec.id, spies[spec.id])
    return r, spies


def _mode(r, mode, tenant="default"):
    kw = {"allowed_domains": ["example.com"]} if mode == EgressMode.ALLOWLIST else {}
    r.policy.set_tenant_policy(tenant, TenantPolicyRule(default_egress=EgressPolicy(mode=mode, **kw)))


def _job(r, tt, count=2):
    return r.submit_job(
        BatchRequest(
            groups=[
                BatchTaskGroup(
                    group_id="g", task_type=tt, count=count, avg_active_sec=1, avg_idle_sec=0,
                    commands=["echo a"] * count,
                )
            ]
        )
    )


def _drain(r, job_id):
    while True:
        t = r.store.claim_next_task(worker_id="w1", job_id=job_id)
        if t is None:
            break
        r.scheduler._execute_claimed_task(t, worker_id="w1", use_warm_pool=False)


def _statuses(r, job_id):
    return sorted((t.status.value, t.failure_category) for t in r.list_job_tasks(job_id))


# --------------------------------------------------------------------------
# Old code (cbab91a) builds the database; the current code opens it.
# --------------------------------------------------------------------------

_OLD_SCRIPT = r'''
import json, os, sys
from pathlib import Path
from unittest.mock import patch
db = Path(sys.argv[1]); crash = sys.argv[2] == "crash"
from tests.test_review_bb23abe_fixes import REAL_KEYS, TimedSpy, _router
from boxrouter.models import SandboxRequest, TaskType, BatchRequest, BatchTaskGroup
from boxrouter.policy import EgressMode, EgressPolicy, TenantPolicyRule
UE = TaskType.UNTRUSTED_CODE_EVAL
CI = TaskType.CI_BUILD_TEST
info = {}
with patch.dict(os.environ, REAL_KEYS):
    r = _router(db.parent, db.name)
    for q in ("daytona", "modal", "e2b"):
        r.register_adapter(q, TimedSpy(r.registry.get_spec(q), duration_ms=5))
    r.policy.set_tenant_policy("default", TenantPolicyRule(default_egress=EgressPolicy(mode=EgressMode.UNRESTRICTED)))
    def job(tt):
        return r.submit_job(BatchRequest(groups=[BatchTaskGroup(group_id="g", task_type=tt, count=2,
            avg_active_sec=1, avg_idle_sec=0, commands=["echo a"] * 2)]))
    info["ue_job"] = job(UE).job_id
    info["ci_job"] = job(CI).job_id
    ws = r.sessions.create_workspace(tenant_id="default", name="w")
    def sess(**kw):
        return r.sessions.create_session(tenant_id="default", workspace_id=ws.workspace_id,
            request=SandboxRequest(allow_providers=["e2b"], timeout_sec=600, **kw))
    s = sess(task_type=UE); r.sessions.pause_session(s.session_id, tenant_id="default"); info["ue_paused"] = s.session_id
    s = sess(task_type=CI); r.sessions.pause_session(s.session_id, tenant_id="default"); info["ci_paused"] = s.session_id
    s = sess(); r.sessions.pause_session(s.session_id, tenant_id="default"); info["interactive_paused"] = s.session_id
    s = sess(untrusted_code=True); r.sessions.pause_session(s.session_id, tenant_id="default"); info["bare_paused"] = s.session_id
    s = sess(task_type=UE); info["ue_live"] = s.session_id; info["ue_live_sbx"] = s.sandbox_id
    s = sess(task_type=CI); info["ci_live"] = s.session_id; info["ci_live_sbx"] = s.sandbox_id
    b = r.spawn(SandboxRequest(task_type=UE, allow_providers=["e2b"], timeout_sec=600)); info["ue_box"] = b.sandbox_id
    b = r.spawn(SandboxRequest(task_type=CI, allow_providers=["e2b"], timeout_sec=600)); info["ci_box"] = b.sandbox_id
    Path(str(db) + ".info.json").write_text(json.dumps(info))
    if crash:
        sys.stdout.flush()
        os._exit(0)
    r.close()
'''


def _old_source(tmp_path) -> Path:
    dst = tmp_path / "old_cbab91a"
    dst.mkdir()
    proc = subprocess.run(["git", "-C", str(ROOT), "cat-file", "-e", "cbab91a^{commit}"], capture_output=True)
    if proc.returncode == 0:
        arc = subprocess.run(["git", "-C", str(ROOT), "archive", "cbab91a"], capture_output=True, check=True)
        with tarfile.open(fileobj=io.BytesIO(arc.stdout)) as tf:
            tf.extractall(dst, filter="data") if sys.version_info >= (3, 12) else tf.extractall(dst)
        return dst
    fallback = Path("/workspace/challenge-ff080d5/old-cbab91a")
    if (fallback / "boxrouter").is_dir():
        shutil.copytree(fallback, dst, dirs_exist_ok=True)
        return dst
    pytest.skip("cbab91a source not available")


def _make_old_db(tmp_path, crash: bool):
    src = _old_source(tmp_path)
    db = tmp_path / "state.db"
    env = dict(os.environ, PYTHONPATH=str(src))
    env.pop("BOXROUTER_DATABASE_URL", None)
    subprocess.run(
        [sys.executable, "-c", _OLD_SCRIPT, str(db), "crash" if crash else "clean"],
        cwd=str(src), env=env, check=True, capture_output=True,
    )
    return db, json.loads(Path(str(db) + ".info.json").read_text())


def _open_current(tmp_path, db):
    r, spies = _spy(tmp_path, db.name)
    return r, spies


@pytest.mark.parametrize("restricted", [EgressMode.DENY_ALL, EgressMode.ALLOWLIST])
def test_upgrade_legacy_paused_untrusted_session_with_finops_evidence_refuses_resume(tmp_path, restricted):
    db, info = _make_old_db(tmp_path, crash=False)
    with patch.dict(os.environ, REAL_KEYS):
        r, _ = _open_current(tmp_path, db)
        try:
            _mode(r, restricted)
            legacy = r.sessions.get_session(info["ue_paused"], tenant_id="default")
            assert legacy.untrusted_code is None and legacy.task_type is None
            assert r.classify_session_untrusted(legacy) is True
            with pytest.raises(PolicyViolationError):
                r.sessions.resume_session(info["ue_paused"], tenant_id="default")
            assert r.sessions.get_session(info["ue_paused"], tenant_id="default").state == SessionState.PAUSED
            # Trusted legacy sessions still resume.
            for key in ("ci_paused", "interactive_paused"):
                out = r.sessions.resume_session(info[key], tenant_id="default")
                assert out.state == SessionState.ACTIVE, key
                r.sessions.exec_in_session(info[key], "default", "echo ok")
            # Switching back to unrestricted lets the legacy untrusted session resume.
            _mode(r, EgressMode.UNRESTRICTED)
            assert r.sessions.resume_session(info["ue_paused"], tenant_id="default").state == SessionState.ACTIVE
        finally:
            r.close()


def test_upgrade_legacy_bare_flag_session_refused_via_route_decision_evidence(tmp_path):
    """Bare untrusted_code=True leaves untrusted_code_policy_rejected in route_decision_json."""
    db, info = _make_old_db(tmp_path, crash=False)
    with patch.dict(os.environ, REAL_KEYS):
        r, _ = _open_current(tmp_path, db)
        try:
            _mode(r, EgressMode.DENY_ALL)
            legacy = r.sessions.get_session(info["bare_paused"], tenant_id="default")
            assert legacy.untrusted_code is None and legacy.task_type is None
            assert r.classify_session_untrusted(legacy) is True
            with pytest.raises(PolicyViolationError):
                r.sessions.resume_session(info["bare_paused"], tenant_id="default")
            assert r.sessions.get_session(info["bare_paused"], tenant_id="default").state == SessionState.PAUSED
            # Trusted interactive legacy session still resumes.
            assert r.sessions.resume_session(info["interactive_paused"], tenant_id="default").state == SessionState.ACTIVE
            # Switching back to unrestricted lets the legacy bare-flag session resume.
            _mode(r, EgressMode.UNRESTRICTED)
            assert r.sessions.resume_session(info["bare_paused"], tenant_id="default").state == SessionState.ACTIVE
        finally:
            r.close()


def test_upgrade_crash_surviving_legacy_live_untrusted_session_sandbox_refuses_exec(tmp_path):
    db, info = _make_old_db(tmp_path, crash=True)
    with patch.dict(os.environ, REAL_KEYS):
        r, _ = _open_current(tmp_path, db)
        try:
            live = r.store.get_sandbox(info["ue_live_sbx"])
            assert live.state == SandboxState.RUNNING
            assert "boxrouter_untrusted_code" not in (live.metadata or {})
            _mode(r, EgressMode.DENY_ALL)
            with pytest.raises(PolicyViolationError):
                r.sessions.exec_in_session(info["ue_live"], "default", "echo hi")
            # The refused untrusted sandbox is stopped.
            assert r.store.get_sandbox(info["ue_live_sbx"]).state == SandboxState.TERMINATED
            # Trusted live session still works, and its sandbox is untouched.
            assert r.store.get_sandbox(info["ci_live_sbx"]).state == SandboxState.RUNNING
            r.sessions.exec_in_session(info["ci_live"], "default", "echo ok")
            assert r.store.get_sandbox(info["ci_live_sbx"]).state == SandboxState.RUNNING
        finally:
            r.close()


def test_upgrade_legacy_queued_tasks_still_classified_from_plan(tmp_path):
    db, info = _make_old_db(tmp_path, crash=False)
    with patch.dict(os.environ, REAL_KEYS):
        r, _ = _open_current(tmp_path, db)
        try:
            _mode(r, EgressMode.DENY_ALL)
            _drain(r, info["ue_job"])
            _drain(r, info["ci_job"])
            assert _statuses(r, info["ue_job"]) == [("failed", "policy_denied")] * 2
            assert _statuses(r, info["ci_job"]) == [("succeeded", None)] * 2
        finally:
            r.close()


# --------------------------------------------------------------------------
# Legacy task rows with no plan
# --------------------------------------------------------------------------

def _legacy_no_plan(r, job_id, drop_shard=False):
    with r.store._lock:
        if drop_shard:
            row = r.store._conn.execute("SELECT plan_json FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
            plan = json.loads(row[0])
            for sh in plan["shards"]:
                sh["shard_id"] = "shard_other"
            r.store._conn.execute("UPDATE jobs SET plan_json = ? WHERE job_id = ?", (json.dumps(plan), job_id))
        else:
            r.store._conn.execute("UPDATE jobs SET plan_json = NULL WHERE job_id = ?", (job_id,))
        r.store._conn.execute(
            "UPDATE tasks SET task_type = NULL, untrusted_code = NULL WHERE job_id = ?", (job_id,)
        )


@pytest.mark.parametrize("drop_shard", [False, True])
def test_legacy_task_without_plan_evidence_not_run_as_trusted_under_deny_all(tmp_path, drop_shard):
    with patch.dict(os.environ, REAL_KEYS):
        r, spies = _spy(tmp_path, "noplan.db")
        try:
            _mode(r, EgressMode.UNRESTRICTED)
            ue = _job(r, UE)
            ci = _job(r, CI)
            ci_trusted_legacy = _job(r, CI)
            _legacy_no_plan(r, ue.job_id, drop_shard)
            _legacy_no_plan(r, ci.job_id, drop_shard)
            # A legacy trusted row whose plan still names its shard is shown trusted.
            with r.store._lock:
                r.store._conn.execute(
                    "UPDATE tasks SET task_type = NULL, untrusted_code = NULL WHERE job_id = ?",
                    (ci_trusted_legacy.job_id,),
                )
            _mode(r, EgressMode.DENY_ALL)
            for j in (ue, ci, ci_trusted_legacy):
                _drain(r, j.job_id)
            assert _statuses(r, ue.job_id) == [("failed", "policy_denied")] * 2
            # Cannot be shown trusted -> refused rather than run as trusted.
            assert _statuses(r, ci.job_id) == [("failed", "policy_denied")] * 2
            assert _statuses(r, ci_trusted_legacy.job_id) == [("succeeded", None)] * 2
        finally:
            r.close()


def test_legacy_task_without_plan_runs_under_unrestricted(tmp_path):
    with patch.dict(os.environ, REAL_KEYS):
        r, _ = _spy(tmp_path, "noplan_unres.db")
        try:
            _mode(r, EgressMode.UNRESTRICTED)
            ci = _job(r, CI)
            _legacy_no_plan(r, ci.job_id)
            _drain(r, ci.job_id)
            assert _statuses(r, ci.job_id) == [("succeeded", None)] * 2
        finally:
            r.close()


# --------------------------------------------------------------------------
# Refused live sandbox is stopped; upload/download blocked
# --------------------------------------------------------------------------

def test_refused_untrusted_sandbox_is_stopped_and_files_blocked(tmp_path):
    with patch.dict(os.environ, REAL_KEYS):
        r, _ = _spy(tmp_path, "stop.db")
        try:
            _mode(r, EgressMode.UNRESTRICTED)
            ue = r.spawn(SandboxRequest(task_type=UE, allow_providers=["e2b"], timeout_sec=60))
            ci = r.spawn(SandboxRequest(task_type=CI, allow_providers=["e2b"], timeout_sec=60))
            ue.upload_file("/w/a.txt", b"before")
            _mode(r, EgressMode.DENY_ALL)
            # Upload before any refused exec is blocked too, and stops the sandbox.
            with pytest.raises(PolicyViolationError):
                r.upload_file(ue.sandbox_id, "/w/b.txt", b"x")
            assert r.store.get_sandbox(ue.sandbox_id).state == SandboxState.TERMINATED
            with pytest.raises(PolicyViolationError):
                r.download_file(ue.sandbox_id, "/w/a.txt")
            with pytest.raises(Exception):
                r.exec(ue.sandbox_id, "echo hi")
            # Unrelated trusted sandbox keeps running and file access works.
            assert r.store.get_sandbox(ci.sandbox_id).state == SandboxState.RUNNING
            r.upload_file(ci.sandbox_id, "/w/c.txt", b"ok")
            r.exec(ci.sandbox_id, "echo ok")
        finally:
            r.close()


def test_refused_untrusted_sandbox_exec_stops_it(tmp_path):
    with patch.dict(os.environ, REAL_KEYS):
        r, _ = _spy(tmp_path, "stop_exec.db")
        try:
            _mode(r, EgressMode.UNRESTRICTED)
            ue = r.spawn(SandboxRequest(untrusted_code=True, allow_providers=["e2b"], timeout_sec=60))
            _mode(r, EgressMode.ALLOWLIST)
            with pytest.raises(PolicyViolationError):
                r.exec(ue.sandbox_id, "echo hi")
            rec = r.store.get_sandbox(ue.sandbox_id)
            assert rec.state == SandboxState.TERMINATED
            assert rec.metadata.get("boxrouter_egress_blocked") is True
            with pytest.raises(PolicyViolationError):
                r.download_file(ue.sandbox_id, "/w/a.txt")
        finally:
            r.close()


def test_untrusted_sandbox_files_work_under_unrestricted(tmp_path):
    with patch.dict(os.environ, REAL_KEYS):
        r, _ = _spy(tmp_path, "files_ok.db")
        try:
            _mode(r, EgressMode.UNRESTRICTED)
            ue = r.spawn(SandboxRequest(task_type=UE, allow_providers=["e2b"], timeout_sec=60))
            r.upload_file(ue.sandbox_id, "/w/a.txt", b"x")
            r.exec(ue.sandbox_id, "echo hi")
            assert r.store.get_sandbox(ue.sandbox_id).state == SandboxState.RUNNING
        finally:
            r.close()


# --------------------------------------------------------------------------
# Batch note wording
# --------------------------------------------------------------------------

def _ue_plan(r, **group_kw):
    return r.plan_batch(
        BatchRequest(groups=[BatchTaskGroup(group_id="ue", task_type=UE, count=3, avg_active_sec=1, **group_kw)])
    )


def test_batch_notes_no_egress_reason_under_unrestricted_allow_list(tmp_path):
    with patch.dict(os.environ, REAL_KEYS):
        r, _ = _spy(tmp_path, "notes_unres.db")
        try:
            _mode(r, EgressMode.UNRESTRICTED)
            plan = _ue_plan(r, allow_providers=["daytona"])
            e2b_notes = [n for n in plan.notes if "e2b" in n]
            assert e2b_notes, plan.notes
            assert all(EGRESS not in n for n in plan.notes), plan.notes
        finally:
            r.close()


def test_batch_notes_no_egress_reason_under_unrestricted_denied_provider(tmp_path):
    with patch.dict(os.environ, REAL_KEYS):
        r, _ = _spy(tmp_path, "notes_denied.db")
        try:
            r.policy.set_tenant_policy(
                "default",
                TenantPolicyRule(
                    default_egress=EgressPolicy(mode=EgressMode.UNRESTRICTED), denied_providers=["e2b"]
                ),
            )
            plan = _ue_plan(r)
            assert all(EGRESS not in n for n in plan.notes), plan.notes
        finally:
            r.close()


@pytest.mark.parametrize("restricted", [EgressMode.DENY_ALL, EgressMode.ALLOWLIST])
def test_batch_notes_keep_egress_reason_when_egress_restricted(tmp_path, restricted):
    with patch.dict(os.environ, REAL_KEYS):
        r, _ = _spy(tmp_path, "notes_restricted.db")
        try:
            _mode(r, restricted)
            plan = _ue_plan(r)
            assert any(EGRESS in n for n in plan.notes), plan.notes
        finally:
            r.close()
