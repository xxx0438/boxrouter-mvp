"""fix10: close remaining egress gaps on top of fc53bba.

Covers:
1. Legacy bare-flag untrusted_code=True sessions & standalone sandboxes classified via
   persisted route_decision_json ('untrusted_code_policy_rejected'), without refusing
   legacy interactive sessions that lack untrusted evidence; new bare-flag sessions
   and sandboxes persist untrusted_code=True.
2. Snapshot-rebuild resume of legacy sessions (both task_type=untrusted_code_eval and
   bare untrusted_code=True refused under deny_all/allowlist; trusted snapshot-rebuild
   still resumes and restores state; untrusted resumes under unrestricted).
3. MCP explain_route and CLI route accept task_type and untrusted_code and match
   BoxRouter.explain_route under deny_all, allowlist, and unrestricted.
4. Direct library PolicyEngine.evaluate applies untrusted task-type security so
   SandboxRequest(task_type=untrusted_code_eval) is rejected under deny_all/allowlist.
"""
from __future__ import annotations

import json
import os
import uuid
from typing import Dict, List, Optional
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from boxrouter.adapters.base import ProviderAdapter
from boxrouter.cli import main as cli_main
from boxrouter.mcp_server import BoxRouterMCPServer
from boxrouter.models import (
    ExecResult,
    IsolationLevel,
    PauseStrategy,
    ProviderSpec,
    SandboxRequest,
    SandboxState,
    SessionState,
    TaskType,
)
from boxrouter.policy import EgressMode, EgressPolicy, PolicyViolationError, TenantPolicyRule
from tests.test_review_bb23abe_fixes import REAL_KEYS, TimedSpy, _router

UE = TaskType.UNTRUSTED_CODE_EVAL
EGRESS_REASON = "egress_policy_not_enforced_by_provider"


class SnapshotOnlyTestAdapter(ProviderAdapter):
    """Test double that supports filesystem snapshots (snapshot_rebuild) but not native pause."""

    def __init__(self, spec: ProviderSpec) -> None:
        super().__init__(spec)
        self.sandboxes: Dict[str, Dict[str, bytes]] = {}
        self.snapshots: Dict[str, Dict[str, bytes]] = {}
        self.restored_snapshots: List[str] = []

    def spawn(self, request: SandboxRequest) -> str:
        nid = f"snapbox_{uuid.uuid4().hex[:10]}"
        self.sandboxes[nid] = {}
        return nid

    def exec(
        self,
        provider_sandbox_id: str,
        command: str,
        timeout_sec: int = 120,
        env_vars: Optional[Dict[str, str]] = None,
    ) -> ExecResult:
        if provider_sandbox_id not in self.sandboxes:
            raise RuntimeError(f"Sandbox {provider_sandbox_id} not running")
        return ExecResult(exit_code=0, stdout=f"ran:{command}", stderr="", duration_ms=1.0, command=command)

    def upload_file(self, provider_sandbox_id: str, remote_path: str, content: bytes) -> None:
        self.sandboxes[provider_sandbox_id][remote_path] = bytes(content)

    def download_file(self, provider_sandbox_id: str, remote_path: str) -> bytes:
        return self.sandboxes[provider_sandbox_id][remote_path]

    def snapshot(self, provider_sandbox_id: str, name: Optional[str] = None) -> str:
        sid = f"psnap_{uuid.uuid4().hex[:10]}"
        self.snapshots[sid] = dict(self.sandboxes[provider_sandbox_id])
        return sid

    def restore_snapshot(self, provider_sandbox_id: str, snapshot_id: str) -> None:
        self.sandboxes[provider_sandbox_id] = dict(self.snapshots[snapshot_id])
        self.restored_snapshots.append(snapshot_id)

    def terminate(self, provider_sandbox_id: str) -> None:
        self.sandboxes.pop(provider_sandbox_id, None)


def _set_egress(r, mode: EgressMode, tenant: str = "default") -> None:
    kw = {"allowed_domains": ["example.com"]} if mode == EgressMode.ALLOWLIST else {}
    r.policy.set_tenant_policy(tenant, TenantPolicyRule(default_egress=EgressPolicy(mode=mode, **kw)))


def _strip_modern_security_markers(r, session_id: Optional[str] = None, sandbox_ids: Optional[List[str]] = None) -> None:
    """Convert newly created rows to pre-ff080d5 legacy shape (NULL session flags, no boxrouter_* metadata)."""
    with r.store._lock:
        if session_id:
            r.store._conn.execute(
                "UPDATE agent_sessions SET task_type = NULL, untrusted_code = NULL WHERE session_id = ?",
                (session_id,),
            )
        for sbx_id in sandbox_ids or []:
            row = r.store._conn.execute(
                "SELECT metadata_json FROM sandboxes WHERE sandbox_id = ?",
                (sbx_id,),
            ).fetchone()
            if row is not None:
                meta = json.loads(row["metadata_json"] or "{}")
                meta.pop("boxrouter_untrusted_code", None)
                meta.pop("boxrouter_task_type", None)
                r.store._conn.execute(
                    "UPDATE sandboxes SET metadata_json = ? WHERE sandbox_id = ?",
                    (json.dumps(meta), sbx_id),
                )


def _make_snapshot_only_router(tmp_path, name: str = "snap.db"):
    r = _router(tmp_path, name)
    for q in ("daytona", "modal"):
        r.register_adapter(q, TimedSpy(r.registry.get_spec(q), duration_ms=5))
    e2b_spec = r.registry.get_spec("e2b")
    e2b_spec.capabilities.supports_pause_resume = False
    e2b_spec.capabilities.supports_snapshot = True
    e2b_spec.capabilities.snapshot_support = "filesystem"
    # The snapshot-only test adapter does not enforce egress. Clear the catalog
    # flag on this copy so the fixture stays fail-closed.
    e2b_spec.capabilities.supports_egress_policy = False
    assert e2b_spec.capabilities.supports_egress_policy is False
    snap_adapter = SnapshotOnlyTestAdapter(e2b_spec)
    r.register_adapter("e2b", snap_adapter)
    return r, snap_adapter


# ---------------------------------------------------------------------------
# Gap 1: Legacy bare-flag untrusted_code=True via route_decision_json + persistence
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("restricted", [EgressMode.DENY_ALL, EgressMode.ALLOWLIST])
def test_legacy_bare_flag_standalone_sandbox_refused_and_stopped(tmp_path, restricted):
    """Legacy standalone sandbox with bare untrusted_code=True (no task_type) is classified via route_decision_json."""
    with patch.dict(os.environ, REAL_KEYS):
        r = _router(tmp_path, "bare_sbx.db")
        for q in ("daytona", "modal", "e2b"):
            r.register_adapter(q, TimedSpy(r.registry.get_spec(q), duration_ms=5))
        try:
            _set_egress(r, EgressMode.UNRESTRICTED)
            bare_box = r.spawn(SandboxRequest(untrusted_code=True, allow_providers=["e2b"], timeout_sec=600))
            trusted_box = r.spawn(SandboxRequest(allow_providers=["e2b"], timeout_sec=600))

            # Verify new rows persist boxrouter_untrusted_code=True/False
            assert r.store.get_sandbox(bare_box.sandbox_id).metadata["boxrouter_untrusted_code"] is True
            assert r.store.get_sandbox(trusted_box.sandbox_id).metadata["boxrouter_untrusted_code"] is False

            # Strip metadata to simulate a pre-ff080d5 legacy sandbox row
            _strip_modern_security_markers(r, sandbox_ids=[bare_box.sandbox_id, trusted_box.sandbox_id])
            assert "boxrouter_untrusted_code" not in (r.store.get_sandbox(bare_box.sandbox_id).metadata or {})

            _set_egress(r, restricted)
            assert r.classify_sandbox_untrusted(r.store.get_sandbox(bare_box.sandbox_id)) is True
            assert r.classify_sandbox_untrusted(r.store.get_sandbox(trusted_box.sandbox_id)) is False

            with pytest.raises(PolicyViolationError):
                r.exec(bare_box.sandbox_id, "echo nope")
            assert r.store.get_sandbox(bare_box.sandbox_id).state == SandboxState.TERMINATED

            # Trusted legacy sandbox is untouched and keeps running
            res = r.exec(trusted_box.sandbox_id, "echo ok")
            assert res.exit_code == 0
            assert r.store.get_sandbox(trusted_box.sandbox_id).state == SandboxState.RUNNING
        finally:
            r.close()


def test_legacy_row_without_any_evidence_is_not_refused(tmp_path):
    """If a legacy interactive row has no flags, no finops UE, and no route_decision untrusted evidence, do not refuse."""
    with patch.dict(os.environ, REAL_KEYS):
        r = _router(tmp_path, "no_evidence.db")
        for q in ("daytona", "modal", "e2b"):
            r.register_adapter(q, TimedSpy(r.registry.get_spec(q), duration_ms=5))
        try:
            _set_egress(r, EgressMode.UNRESTRICTED)
            ws = r.sessions.create_workspace(tenant_id="default", name="w")
            sess = r.sessions.create_session(
                tenant_id="default",
                workspace_id=ws.workspace_id,
                request=SandboxRequest(allow_providers=["e2b"], timeout_sec=600),
            )
            r.sessions.pause_session(sess.session_id, tenant_id="default")
            _strip_modern_security_markers(r, session_id=sess.session_id, sandbox_ids=[sess.sandbox_id])
            # Also clear route_decision_json to simulate a stripped historical row with zero evidence
            with r.store._lock:
                r.store._conn.execute(
                    "UPDATE sandboxes SET route_decision_json = NULL WHERE sandbox_id = ?",
                    (sess.sandbox_id,),
                )
            _set_egress(r, EgressMode.DENY_ALL)
            legacy = r.sessions.get_session(sess.session_id, tenant_id="default")
            assert r.classify_session_untrusted(legacy) is False
            resumed = r.sessions.resume_session(sess.session_id, tenant_id="default")
            assert resumed.state == SessionState.ACTIVE
        finally:
            r.close()


def test_new_bare_flag_session_persists_untrusted_code(tmp_path):
    """Sessions created with bare untrusted_code=True persist untrusted_code=True on agent_sessions and sandbox."""
    with patch.dict(os.environ, REAL_KEYS):
        r = _router(tmp_path, "persist_bare.db")
        for q in ("daytona", "modal", "e2b"):
            r.register_adapter(q, TimedSpy(r.registry.get_spec(q), duration_ms=5))
        try:
            _set_egress(r, EgressMode.UNRESTRICTED)
            ws = r.sessions.create_workspace(tenant_id="default", name="w")
            sess = r.sessions.create_session(
                tenant_id="default",
                workspace_id=ws.workspace_id,
                request=SandboxRequest(untrusted_code=True, allow_providers=["e2b"], timeout_sec=600),
            )
            reloaded = r.sessions.get_session(sess.session_id, tenant_id="default")
            assert reloaded.untrusted_code is True
            assert reloaded.task_type is None
            sbx = r.store.get_sandbox(reloaded.sandbox_id)
            assert sbx.metadata["boxrouter_untrusted_code"] is True
        finally:
            r.close()


# ---------------------------------------------------------------------------
# Gap 2: Snapshot-rebuild resume of legacy sessions (untrusted & trusted)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("restricted", [EgressMode.DENY_ALL, EgressMode.ALLOWLIST])
@pytest.mark.parametrize("kind", ["task_type_ue", "bare_flag"])
def test_legacy_untrusted_snapshot_rebuild_resume_refused_under_restricted_egress(tmp_path, restricted, kind):
    """Legacy untrusted sessions paused via snapshot_rebuild (sandbox_id=None) refuse resume under deny_all/allowlist."""
    with patch.dict(os.environ, REAL_KEYS):
        r, adapter = _make_snapshot_only_router(tmp_path, f"snap_{restricted.value}_{kind}.db")
        try:
            _set_egress(r, EgressMode.UNRESTRICTED)
            ws = r.sessions.create_workspace(tenant_id="default", name="ws_snap")
            req_kw = {"task_type": UE} if kind == "task_type_ue" else {"untrusted_code": True}
            sess = r.sessions.create_session(
                tenant_id="default",
                workspace_id=ws.workspace_id,
                request=SandboxRequest(allow_providers=["e2b"], timeout_sec=600, **req_kw),
            )
            orig_sbx_id = sess.sandbox_id
            r.upload_file(orig_sbx_id, "/workspace/state.txt", b"snapshot-payload")

            paused = r.sessions.pause_session(sess.session_id, tenant_id="default")
            assert paused.state == SessionState.PAUSED
            assert paused.pause_strategy == PauseStrategy.SNAPSHOT_REBUILD
            assert paused.sandbox_id is None
            assert paused.last_snapshot_id is not None

            # Convert to legacy pre-ff080d5 row shape
            _strip_modern_security_markers(r, session_id=sess.session_id, sandbox_ids=[orig_sbx_id])
            legacy = r.sessions.get_session(sess.session_id, tenant_id="default")
            assert legacy.untrusted_code is None and legacy.task_type is None
            assert legacy.sandbox_id is None

            _set_egress(r, restricted)
            assert r.classify_session_untrusted(legacy) is True
            with pytest.raises(PolicyViolationError):
                r.sessions.resume_session(sess.session_id, tenant_id="default")
            after_refuse = r.sessions.get_session(sess.session_id, tenant_id="default")
            assert after_refuse.state == SessionState.PAUSED
            assert after_refuse.sandbox_id is None

            # Switching back to unrestricted allows snapshot-rebuild resume and restores the snapshot file
            _set_egress(r, EgressMode.UNRESTRICTED)
            resumed = r.sessions.resume_session(sess.session_id, tenant_id="default")
            assert resumed.state == SessionState.ACTIVE
            assert resumed.sandbox_id is not None
            assert r.download_file(resumed.sandbox_id, "/workspace/state.txt") == b"snapshot-payload"
            assert len(adapter.restored_snapshots) == 1
        finally:
            r.close()


def test_legacy_trusted_snapshot_rebuild_resume_succeeds_under_deny_all(tmp_path):
    """Legacy trusted interactive session paused via snapshot_rebuild still resumes under deny_all."""
    with patch.dict(os.environ, REAL_KEYS):
        r, adapter = _make_snapshot_only_router(tmp_path, "snap_trusted.db")
        try:
            _set_egress(r, EgressMode.UNRESTRICTED)
            ws = r.sessions.create_workspace(tenant_id="default", name="ws_trusted")
            sess = r.sessions.create_session(
                tenant_id="default",
                workspace_id=ws.workspace_id,
                request=SandboxRequest(allow_providers=["e2b"], timeout_sec=600),
            )
            orig_sbx_id = sess.sandbox_id
            r.upload_file(orig_sbx_id, "/workspace/trusted.txt", b"trusted-state")

            paused = r.sessions.pause_session(sess.session_id, tenant_id="default")
            assert paused.pause_strategy == PauseStrategy.SNAPSHOT_REBUILD
            assert paused.sandbox_id is None

            _strip_modern_security_markers(r, session_id=sess.session_id, sandbox_ids=[orig_sbx_id])
            _set_egress(r, EgressMode.DENY_ALL)

            legacy = r.sessions.get_session(sess.session_id, tenant_id="default")
            assert r.classify_session_untrusted(legacy) is False
            resumed = r.sessions.resume_session(sess.session_id, tenant_id="default")
            assert resumed.state == SessionState.ACTIVE
            assert resumed.sandbox_id is not None
            assert r.download_file(resumed.sandbox_id, "/workspace/trusted.txt") == b"trusted-state"
            assert len(adapter.restored_snapshots) == 1
        finally:
            r.close()


# ---------------------------------------------------------------------------
# Gap 3: MCP explain_route and CLI route accept task_type and untrusted_code
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("restricted", [EgressMode.DENY_ALL, EgressMode.ALLOWLIST])
@pytest.mark.parametrize(
    "extra_args,req_kw",
    [
        ({"task_type": "untrusted_code_eval"}, {"task_type": UE}),
        ({"untrusted_code": True}, {"untrusted_code": True}),
    ],
)
def test_mcp_explain_route_untrusted_matches_library(tmp_path, restricted, extra_args, req_kw):
    with patch.dict(os.environ, REAL_KEYS):
        r = _router(tmp_path, f"mcp_route_{restricted.value}.db")
        try:
            _set_egress(r, restricted)
            srv = BoxRouterMCPServer(router=r, require_auth=False)

            lib_dec = r.explain_route(SandboxRequest(**req_kw), tenant_id="default").model_dump(mode="json")
            mcp_dec = srv._dispatch_tool("explain_route", dict(extra_args))

            assert lib_dec["selected_provider"] is None
            assert mcp_dec["selected_provider"] is None
            assert mcp_dec["selected_provider"] == lib_dec["selected_provider"]

            # MCP explain_route now defaults to untrusted like run_in_sandbox, and a
            # caller-supplied false is not trusted under restricted egress, so the
            # dry run shows no provider, matching the refused execution.
            for advisory_args in ({}, {"untrusted_code": False}):
                closed_dec = srv._dispatch_tool("explain_route", dict(advisory_args))
                assert closed_dec["selected_provider"] is None

            # Under unrestricted, untrusted advisory matches library and selects a provider
            _set_egress(r, EgressMode.UNRESTRICTED)
            lib_unres = r.explain_route(SandboxRequest(**req_kw), tenant_id="default").model_dump(mode="json")
            mcp_unres = srv._dispatch_tool("explain_route", dict(extra_args))
            assert mcp_unres["selected_provider"] == lib_unres["selected_provider"]
            assert mcp_unres["selected_provider"] is not None
        finally:
            r.close()


@pytest.mark.parametrize("restricted", [EgressMode.DENY_ALL, EgressMode.ALLOWLIST])
@pytest.mark.parametrize(
    "cli_flags,req_kw",
    [
        (["--task-type", "untrusted_code_eval"], {"task_type": UE}),
        (["--untrusted-code"], {"untrusted_code": True}),
    ],
)
def test_cli_route_untrusted_matches_library(tmp_path, restricted, cli_flags, req_kw):
    db_path = str(tmp_path / f"cli_route_{restricted.value}.db")
    with patch.dict(os.environ, {**REAL_KEYS, "BOXROUTER_DB_PATH": db_path}):
        from boxrouter.client import BoxRouter
        r = BoxRouter(db_path=db_path, allow_simulated_cloud=False, enable_ttl_reaper=False)
        try:
            _set_egress(r, restricted)
            lib_dec = r.explain_route(SandboxRequest(**req_kw), tenant_id="default").model_dump(mode="json")
        finally:
            r.close()

        runner = CliRunner()
        res = runner.invoke(cli_main, ["route", "--tenant-id", "default", *cli_flags])
        assert res.exit_code == 0, res.output
        cli_dec = json.loads(res.output)
        assert lib_dec["selected_provider"] == cli_dec["selected_provider"]
        if restricted == EgressMode.ALLOWLIST:
            assert lib_dec["selected_provider"] is None
        else:
            assert lib_dec["selected_provider"] in {
                "e2b", "vercel", "microsandbox", "instabox", "novita", "freestyle", "hopx", "superserve",
            }

        # Trusted CLI route still selects a provider
        res_trusted = runner.invoke(cli_main, ["route", "--tenant-id", "default"])
        assert res_trusted.exit_code == 0, res_trusted.output
        assert json.loads(res_trusted.output)["selected_provider"] is not None


# ---------------------------------------------------------------------------
# Gap 4: Direct library PolicyEngine.evaluate applies untrusted task_type security
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("restricted", [EgressMode.DENY_ALL, EgressMode.ALLOWLIST])
def test_policy_evaluate_direct_task_type_ue_rejected_under_restricted_egress(tmp_path, restricted):
    with patch.dict(os.environ, REAL_KEYS):
        r = _router(tmp_path, f"pol_eval_{restricted.value}.db")
        try:
            _set_egress(r, restricted)
            dec = r.policy.evaluate(tenant_id="default", request=SandboxRequest(task_type=UE))
            assert dec.allowed is False
            assert dec.allowed_providers == []
            assert EGRESS_REASON in dec.rejected_providers.get("e2b", [])
            assert dec.enforced_min_isolation == IsolationLevel.MICROVM

            # Under unrestricted, direct policy.evaluate allows UE with microVM floor
            _set_egress(r, EgressMode.UNRESTRICTED)
            dec_ok = r.policy.evaluate(tenant_id="default", request=SandboxRequest(task_type=UE))
            assert dec_ok.allowed is True
            assert dec_ok.enforced_min_isolation == IsolationLevel.MICROVM
            assert "local_process" not in dec_ok.allowed_providers
        finally:
            r.close()
