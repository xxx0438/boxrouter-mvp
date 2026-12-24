from __future__ import annotations

import hashlib
import os
import uuid
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, Dict, List, Optional

from boxrouter.models import (
    AgentSessionRecord,
    ArtifactRecord,
    PauseStrategy,
    SandboxRequest,
    SessionExecutionRecord,
    SessionState,
    SnapshotRecord,
    TaskType,
    WorkspaceRecord,
    WorkspaceState,
)
from boxrouter.security import redact_text
from boxrouter.task_transfer import (
    RESUME_COST_TAG_PREFIX,
    RESUME_RESERVATION_JOB_PREFIX,
    bind_resume_session,
    tag_resume_costs,
)


def _process_identity() -> str:
    """Identity of this OS process: pid plus its kernel start time (guards against PID reuse)."""
    pid = os.getpid()
    start = "?"
    try:
        with open(f"/proc/{pid}/stat", "r") as fh:
            data = fh.read()
        start = data[data.rindex(")") + 2 :].split()[19]
    except Exception:
        pass
    return f"{pid}:{start}"


def _process_alive(identity: Optional[str]) -> bool:
    """True if the process recorded by :func:`_process_identity` is still running."""
    if not identity:
        return False
    pid_s, _, start = identity.partition(":")
    try:
        pid = int(pid_s)
    except ValueError:
        return False
    if pid <= 0:
        return False
    try:
        with open(f"/proc/{pid}/stat", "r") as fh:
            data = fh.read()
        fields = data[data.rindex(")") + 2 :].split()
        if fields[0] == "Z":
            return False
        return start == "?" or fields[19] == start
    except FileNotFoundError:
        return False
    except Exception:
        try:
            os.kill(pid, 0)
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            return True


RESUME_COST_TAG_PREFIX = "sresume:"

if TYPE_CHECKING:
    from boxrouter.client import BoxRouter


class SessionManager:
    """
    Stateful Agent Session & Workspace Runtime Manager (v0.6).

    Manages the full hierarchy:
        Tenant -> Project -> Workspace -> Agent Session -> (Sandbox, Executions, Snapshots, Artifacts)

    Supports:
    - Multi-turn execution inside the SAME persistent sandbox across API calls.
    - Truthful Pause / Resume:
        * `native_pause` when provider declares `supports_pause_resume=True`
        * `snapshot_rebuild` when provider lacks native pause but supports restorable snapshots
        * Never fakes native pause/resume or fake snapshot IDs.
    - Strict tenant & workspace ownership enforcement on every operation.
    """

    def __init__(self, router: "BoxRouter") -> None:
        self._router = router
        self._init_tables()
        self._resume_owner = _process_identity()
        # T-1: recover sessions left in 'resuming' by a process that died mid-resume.
        try:
            self.recover_abandoned_resumes()
        except Exception:
            pass

    def _init_tables(self) -> None:
        conn = self._router.store._conn
        with self._router.store._lock, conn.schema_guard():
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS workspaces (
                    workspace_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    project_id TEXT NOT NULL DEFAULT 'default',
                    name TEXT NOT NULL,
                    template_version TEXT NOT NULL DEFAULT 'v1',
                    git_repo TEXT,
                    git_branch TEXT,
                    state TEXT NOT NULL DEFAULT 'active',
                    last_snapshot_id TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_ws_tenant ON workspaces(tenant_id, state);

                CREATE TABLE IF NOT EXISTS agent_sessions (
                    session_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    project_id TEXT NOT NULL DEFAULT 'default',
                    agent_id TEXT NOT NULL DEFAULT 'default',
                    workspace_id TEXT NOT NULL,
                    provider_id TEXT NOT NULL,
                    sandbox_id TEXT,
                    state TEXT NOT NULL,
                    pause_strategy TEXT,
                    vcpu INTEGER NOT NULL,
                    ram_gb REAL NOT NULL,
                    gpu TEXT,
                    image TEXT NOT NULL,
                    template_version TEXT NOT NULL DEFAULT 'v1',
                    max_idle_sec INTEGER NOT NULL DEFAULT 1800,
                    max_duration_sec INTEGER NOT NULL DEFAULT 14400,
                    last_snapshot_id TEXT,
                    created_at TEXT NOT NULL,
                    last_activity_at TEXT NOT NULL,
                    closed_at TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_sess_tenant ON agent_sessions(tenant_id, workspace_id, state);

                CREATE TABLE IF NOT EXISTS session_executions (
                    execution_id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    command TEXT NOT NULL,
                    exit_code INTEGER NOT NULL,
                    stdout TEXT DEFAULT '',
                    stderr TEXT DEFAULT '',
                    duration_ms REAL NOT NULL DEFAULT 0.0,
                    cost_usd REAL NOT NULL DEFAULT 0.0,
                    trace_id TEXT,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_sexec_sess ON session_executions(session_id, created_at);

                CREATE TABLE IF NOT EXISTS snapshots (
                    snapshot_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    workspace_id TEXT NOT NULL,
                    session_id TEXT,
                    provider_id TEXT NOT NULL,
                    provider_snapshot_id TEXT NOT NULL,
                    support_level TEXT NOT NULL,
                    region TEXT NOT NULL,
                    image TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS artifacts (
                    artifact_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    workspace_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    name TEXT NOT NULL,
                    remote_path TEXT NOT NULL,
                    size_bytes INTEGER NOT NULL,
                    sha256 TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS spawn_provider_intents (
                    planned_sandbox_id TEXT PRIMARY KEY,
                    provider_id TEXT NOT NULL,
                    provider_marker TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            sess_cols = conn.columns("agent_sessions")
            for col, ddl in (
                ("project_id", "TEXT NOT NULL DEFAULT 'default'"),
                ("agent_id", "TEXT NOT NULL DEFAULT 'default'"),
                # T-1: owner / token of an in-flight PAUSED -> RESUMING transition
                ("resume_owner", "TEXT"),
                ("resume_token", "TEXT"),
                ("resume_started_at", "TEXT"),
                ("resume_reservation_id", "TEXT"),
                ("resume_sandbox_id", "TEXT"),
                ("resume_restored", "INTEGER NOT NULL DEFAULT 0"),
                ("task_type", "TEXT"),
                ("untrusted_code", "INTEGER"),
            ):
                if col not in sess_cols:
                    conn.add_column_if_missing("agent_sessions", col, ddl)

    # --- Workspaces ---

    def create_workspace(
        self,
        tenant_id: str,
        name: str,
        project_id: str = "default",
        template_version: str = "v1",
        git_repo: Optional[str] = None,
        git_branch: Optional[str] = None,
    ) -> WorkspaceRecord:
        now = datetime.now(timezone.utc)
        rec = WorkspaceRecord(
            workspace_id=f"ws_{uuid.uuid4().hex[:12]}",
            tenant_id=tenant_id,
            project_id=project_id,
            name=name,
            template_version=template_version,
            git_repo=git_repo,
            git_branch=git_branch,
            state=WorkspaceState.ACTIVE,
            created_at=now,
            updated_at=now,
        )
        with self._router.store._lock:
            self._router.store._conn.execute(
                """
                INSERT INTO workspaces (
                    workspace_id, tenant_id, project_id, name, template_version,
                    git_repo, git_branch, state, last_snapshot_id, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)
                """,
                (
                    rec.workspace_id,
                    rec.tenant_id,
                    rec.project_id,
                    rec.name,
                    rec.template_version,
                    rec.git_repo,
                    rec.git_branch,
                    rec.state.value,
                    rec.created_at.isoformat(),
                    rec.updated_at.isoformat(),
                ),
            )
        return rec

    def get_workspace(self, workspace_id: str, tenant_id: Optional[str] = None) -> Optional[WorkspaceRecord]:
        with self._router.store._lock:
            if tenant_id is not None:
                row = self._router.store._conn.execute(
                    "SELECT * FROM workspaces WHERE workspace_id = ? AND tenant_id = ?",
                    (workspace_id, tenant_id),
                ).fetchone()
            else:
                row = self._router.store._conn.execute(
                    "SELECT * FROM workspaces WHERE workspace_id = ?", (workspace_id,)
                ).fetchone()
            if not row:
                return None
            return WorkspaceRecord(
                workspace_id=row["workspace_id"],
                tenant_id=row["tenant_id"],
                project_id=row["project_id"],
                name=row["name"],
                template_version=row["template_version"],
                git_repo=row["git_repo"],
                git_branch=row["git_branch"],
                state=WorkspaceState(row["state"]),
                last_snapshot_id=row["last_snapshot_id"],
                created_at=datetime.fromisoformat(row["created_at"]),
                updated_at=datetime.fromisoformat(row["updated_at"]),
            )

    def list_workspaces(self, tenant_id: str) -> List[WorkspaceRecord]:
        with self._router.store._lock:
            rows = self._router.store._conn.execute(
                "SELECT * FROM workspaces WHERE tenant_id = ? ORDER BY created_at DESC", (tenant_id,)
            ).fetchall()
            return [
                WorkspaceRecord(
                    workspace_id=r["workspace_id"],
                    tenant_id=r["tenant_id"],
                    project_id=r["project_id"],
                    name=r["name"],
                    template_version=r["template_version"],
                    git_repo=r["git_repo"],
                    git_branch=r["git_branch"],
                    state=WorkspaceState(r["state"]),
                    last_snapshot_id=r["last_snapshot_id"],
                    created_at=datetime.fromisoformat(r["created_at"]),
                    updated_at=datetime.fromisoformat(r["updated_at"]),
                )
                for r in rows
            ]

    def archive_workspace(self, workspace_id: str, tenant_id: str) -> WorkspaceRecord:
        ws = self.get_workspace(workspace_id, tenant_id=tenant_id)
        if not ws:
            raise PermissionError(f"Workspace '{workspace_id}' not found for tenant '{tenant_id}'")
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._router.store._lock:
            self._router.store._conn.execute(
                "UPDATE workspaces SET state = ?, updated_at = ? WHERE workspace_id = ? AND tenant_id = ?",
                (WorkspaceState.ARCHIVED.value, now_iso, workspace_id, tenant_id),
            )
        ws.state = WorkspaceState.ARCHIVED
        return ws

    # --- Persistent Agent Sessions ---

    def create_session(
        self,
        tenant_id: str,
        workspace_id: str,
        request: Optional[SandboxRequest] = None,
        max_idle_sec: int = 1800,
        max_duration_sec: int = 14400,
    ) -> AgentSessionRecord:
        ws = self.get_workspace(workspace_id, tenant_id=tenant_id)
        if not ws:
            raise PermissionError(f"Workspace '{workspace_id}' not found for tenant '{tenant_id}'")
        from boxrouter.batch_optimizer import apply_task_type_security

        req = apply_task_type_security((request or SandboxRequest()).model_copy(deep=True))
        req.workspace_id = workspace_id
        req.template_version = ws.template_version
        if req.project_id == "default" and ws.project_id and ws.project_id != "default":
            req.project_id = ws.project_id

        box = self._router.spawn(req, tenant_id=tenant_id)
        now = datetime.now(timezone.utc)
        sess = AgentSessionRecord(
            session_id=f"sess_{uuid.uuid4().hex[:12]}",
            tenant_id=tenant_id,
            project_id=req.project_id,
            agent_id=req.agent_id,
            workspace_id=workspace_id,
            provider_id=box.provider_id,
            sandbox_id=box.sandbox_id,
            state=SessionState.ACTIVE,
            vcpu=req.vcpu,
            ram_gb=req.ram_gb,
            gpu=req.gpu,
            image=req.image,
            template_version=req.template_version,
            max_idle_sec=max_idle_sec,
            max_duration_sec=max_duration_sec,
            last_snapshot_id=ws.last_snapshot_id,
            task_type=req.task_type,
            untrusted_code=bool(req.untrusted_code),
            created_at=now,
            last_activity_at=now,
        )
        # If workspace has a prior snapshot on a compatible provider, restore it automatically
        if ws.last_snapshot_id:
            snap = self.get_snapshot(ws.last_snapshot_id, tenant_id=tenant_id)
            if snap and snap.provider_id == box.provider_id:
                adapter = self._router._adapters[box.provider_id]
                adapter.restore_snapshot(box.record.provider_sandbox_id, snap.provider_snapshot_id)

        self._save_session(sess)
        self._router.store.log_event(
            action="session_created",
            tenant_id=tenant_id,
            sandbox_id=box.sandbox_id,
            provider_id=box.provider_id,
            details={"session_id": sess.session_id, "workspace_id": workspace_id},
        )
        return sess

    def _save_session(self, s: AgentSessionRecord) -> None:
        with self._router.store._lock:
            self._router.store._conn.execute(
                """
                INSERT INTO agent_sessions (
                    session_id, tenant_id, project_id, agent_id, workspace_id, provider_id, sandbox_id,
                    state, pause_strategy, vcpu, ram_gb, gpu, image, template_version,
                    max_idle_sec, max_duration_sec, last_snapshot_id,
                    created_at, last_activity_at, closed_at, task_type, untrusted_code
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(session_id) DO UPDATE SET
                    tenant_id = excluded.tenant_id,
                    project_id = excluded.project_id,
                    agent_id = excluded.agent_id,
                    workspace_id = excluded.workspace_id,
                    provider_id = excluded.provider_id,
                    sandbox_id = excluded.sandbox_id,
                    state = excluded.state,
                    pause_strategy = excluded.pause_strategy,
                    vcpu = excluded.vcpu,
                    ram_gb = excluded.ram_gb,
                    gpu = excluded.gpu,
                    image = excluded.image,
                    template_version = excluded.template_version,
                    max_idle_sec = excluded.max_idle_sec,
                    max_duration_sec = excluded.max_duration_sec,
                    last_snapshot_id = excluded.last_snapshot_id,
                    created_at = excluded.created_at,
                    last_activity_at = excluded.last_activity_at,
                    closed_at = excluded.closed_at,
                    task_type = excluded.task_type,
                    untrusted_code = excluded.untrusted_code
                """,
                (
                    s.session_id,
                    s.tenant_id,
                    s.project_id,
                    s.agent_id,
                    s.workspace_id,
                    s.provider_id,
                    s.sandbox_id,
                    s.state.value,
                    s.pause_strategy.value if s.pause_strategy else None,
                    s.vcpu,
                    s.ram_gb,
                    s.gpu,
                    s.image,
                    s.template_version,
                    s.max_idle_sec,
                    s.max_duration_sec,
                    s.last_snapshot_id,
                    s.created_at.isoformat(),
                    s.last_activity_at.isoformat(),
                    s.closed_at.isoformat() if s.closed_at else None,
                    s.task_type.value if s.task_type else None,
                    (None if s.untrusted_code is None else (1 if s.untrusted_code else 0)),
                ),
            )

    def get_session(self, session_id: str, tenant_id: Optional[str] = None) -> Optional[AgentSessionRecord]:
        with self._router.store._lock:
            if tenant_id is not None:
                row = self._router.store._conn.execute(
                    "SELECT * FROM agent_sessions WHERE session_id = ? AND tenant_id = ?",
                    (session_id, tenant_id),
                ).fetchone()
            else:
                row = self._router.store._conn.execute(
                    "SELECT * FROM agent_sessions WHERE session_id = ?", (session_id,)
                ).fetchone()
            if not row:
                return None
            return AgentSessionRecord(
                session_id=row["session_id"],
                tenant_id=row["tenant_id"],
                project_id=row["project_id"] if "project_id" in row.keys() and row["project_id"] else "default",
                agent_id=row["agent_id"] if "agent_id" in row.keys() and row["agent_id"] else "default",
                workspace_id=row["workspace_id"],
                provider_id=row["provider_id"],
                sandbox_id=row["sandbox_id"],
                state=SessionState(row["state"]),
                pause_strategy=PauseStrategy(row["pause_strategy"]) if row["pause_strategy"] else None,
                vcpu=int(row["vcpu"]),
                ram_gb=float(row["ram_gb"]),
                gpu=row["gpu"],
                image=row["image"],
                template_version=row["template_version"],
                max_idle_sec=int(row["max_idle_sec"]),
                max_duration_sec=int(row["max_duration_sec"]),
                last_snapshot_id=row["last_snapshot_id"],
                task_type=(
                    TaskType(row["task_type"])
                    if "task_type" in row.keys() and row["task_type"]
                    else None
                ),
                untrusted_code=(
                    bool(row["untrusted_code"])
                    if "untrusted_code" in row.keys() and row["untrusted_code"] is not None
                    else None
                ),
                created_at=datetime.fromisoformat(row["created_at"]),
                last_activity_at=datetime.fromisoformat(row["last_activity_at"]),
                closed_at=datetime.fromisoformat(row["closed_at"]) if row["closed_at"] else None,
            )

    def _require_tenant_session(self, session_id: str, tenant_id: str) -> AgentSessionRecord:
        sess = self.get_session(session_id, tenant_id=tenant_id)
        if not sess:
            if self.get_session(session_id) is not None:
                raise PermissionError("Forbidden: session belongs to another tenant")
            raise KeyError(f"Session '{session_id}' not found")
        return sess

    def exec_in_session(
        self,
        session_id: str,
        tenant_id: str,
        command: str,
        timeout_sec: int = 120,
        env_vars: Optional[Dict[str, str]] = None,
        trace_id: Optional[str] = None,
    ) -> SessionExecutionRecord:
        sess = self._require_tenant_session(session_id, tenant_id)
        if sess.state != SessionState.ACTIVE or not sess.sandbox_id:
            raise RuntimeError(f"Session '{session_id}' is in state '{sess.state.value}', not active")

        # Legacy sessions (created before ff080d5) have no flag; classify them
        # from finops task_type evidence recorded for their sandbox.
        untrusted = self._router.classify_session_untrusted(sess)
        if untrusted:
            from boxrouter.batch_optimizer import apply_task_type_security
            from boxrouter.policy import PolicyViolationError

            # Same check as BoxRouter.exec: refuses and stops the sandbox when
            # current tenant egress cannot be enforced by its provider.
            _sbx_rec = self._router.store.get_sandbox(sess.sandbox_id)
            if _sbx_rec is not None:
                self._router._enforce_sandbox_egress(_sbx_rec)

            check_req = apply_task_type_security(
                SandboxRequest(
                    task_type=sess.task_type,
                    untrusted_code=True,
                    vcpu=sess.vcpu,
                    ram_gb=sess.ram_gb,
                    gpu=sess.gpu,
                    image=sess.image,
                    workspace_id=sess.workspace_id,
                    template_version=sess.template_version,
                    allow_providers=[sess.provider_id],
                )
            )
            pol = self._router.policy.enforce(tenant_id=tenant_id, request=check_req)
            if sess.provider_id not in pol.allowed_providers:
                raise PolicyViolationError(
                    f"Provider '{sess.provider_id}' is not allowed by current tenant policy",
                    policy_decision=pol,
                )

        res = self._router.exec(sess.sandbox_id, command, timeout_sec=timeout_sec, env_vars=env_vars)
        now = datetime.now(timezone.utc)
        sess.last_activity_at = now
        self._save_session(sess)

        spec = self._router.registry.get_spec(sess.provider_id)
        from boxrouter.router import WorkloadAwareRouter
        from boxrouter.models import SandboxRequest as _SourcedSandboxRequest
        _dur = max(0.01, res.duration_ms / 1000.0)
        _exec_req = _SourcedSandboxRequest(
            vcpu=sess.vcpu, ram_gb=sess.ram_gb, gpu=sess.gpu, timeout_sec=max(10, int(_dur)),
        )
        exec_cost, _ = WorkloadAwareRouter.compute_total_cost(spec, _exec_req, _dur)
        exec_cost = round(float(exec_cost), 6)
        exec_rec = SessionExecutionRecord(
            execution_id=f"sexec_{uuid.uuid4().hex[:12]}",
            session_id=session_id,
            tenant_id=tenant_id,
            command=redact_text(command, max_len=2000),
            exit_code=res.exit_code,
            stdout=redact_text(res.stdout, max_len=8000),
            stderr=redact_text(res.stderr, max_len=4000),
            duration_ms=res.duration_ms,
            cost_usd=exec_cost,
            trace_id=trace_id,
            created_at=now,
        )
        with self._router.store._lock:
            self._router.store._conn.execute(
                """
                INSERT INTO session_executions (
                    execution_id, session_id, tenant_id, command, exit_code,
                    stdout, stderr, duration_ms, cost_usd, trace_id, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    exec_rec.execution_id,
                    exec_rec.session_id,
                    exec_rec.tenant_id,
                    exec_rec.command,
                    exec_rec.exit_code,
                    exec_rec.stdout,
                    exec_rec.stderr,
                    exec_rec.duration_ms,
                    exec_rec.cost_usd,
                    exec_rec.trace_id,
                    exec_rec.created_at.isoformat(),
                ),
            )
        return exec_rec

    def snapshot_session(
        self,
        session_id: str,
        tenant_id: str,
        name: Optional[str] = None,
    ) -> SnapshotRecord:
        sess = self._require_tenant_session(session_id, tenant_id)
        if not sess.sandbox_id or sess.state not in (SessionState.ACTIVE, SessionState.PAUSED):
            raise RuntimeError(f"Session '{session_id}' has no active sandbox to snapshot")
        spec = self._router.registry.get_spec(sess.provider_id)
        if not spec.capabilities.supports_snapshot:
            raise NotImplementedError(
                f"Provider '{sess.provider_id}' does not support verified snapshots (snapshot_support={spec.capabilities.snapshot_support})"
            )

        provider_snap_id = self._router.snapshot(sess.sandbox_id, name=name)
        now = datetime.now(timezone.utc)
        snap = SnapshotRecord(
            snapshot_id=f"snp_{uuid.uuid4().hex[:12]}",
            tenant_id=tenant_id,
            workspace_id=sess.workspace_id,
            session_id=session_id,
            provider_id=sess.provider_id,
            provider_snapshot_id=provider_snap_id,
            support_level=spec.capabilities.snapshot_support,
            region=spec.region,
            image=sess.image,
            created_at=now,
        )
        with self._router.store._lock:
            self._router.store._conn.execute(
                """
                INSERT INTO snapshots (
                    snapshot_id, tenant_id, workspace_id, session_id, provider_id,
                    provider_snapshot_id, support_level, region, image, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    snap.snapshot_id,
                    snap.tenant_id,
                    snap.workspace_id,
                    snap.session_id,
                    snap.provider_id,
                    snap.provider_snapshot_id,
                    snap.support_level,
                    snap.region,
                    snap.image,
                    snap.created_at.isoformat(),
                ),
            )
            self._router.store._conn.execute(
                "UPDATE workspaces SET last_snapshot_id = ?, updated_at = ? WHERE workspace_id = ?",
                (snap.snapshot_id, now.isoformat(), sess.workspace_id),
            )
        sess.last_snapshot_id = snap.snapshot_id
        self._save_session(sess)
        return snap

    def get_snapshot(self, snapshot_id: str, tenant_id: str) -> Optional[SnapshotRecord]:
        with self._router.store._lock:
            row = self._router.store._conn.execute(
                "SELECT * FROM snapshots WHERE snapshot_id = ? AND tenant_id = ?",
                (snapshot_id, tenant_id),
            ).fetchone()
            if not row:
                return None
            return SnapshotRecord(
                snapshot_id=row["snapshot_id"],
                tenant_id=row["tenant_id"],
                workspace_id=row["workspace_id"],
                session_id=row["session_id"],
                provider_id=row["provider_id"],
                provider_snapshot_id=row["provider_snapshot_id"],
                support_level=row["support_level"],
                region=row["region"],
                image=row["image"],
                created_at=datetime.fromisoformat(row["created_at"]),
            )

    def pause_session(self, session_id: str, tenant_id: str) -> AgentSessionRecord:
        """
        Pause an active Agent Session across HTTP requests.
        Uses `native_pause` if provider supports it; otherwise uses explicit
        `snapshot_rebuild` (never fakes native pause).
        """
        self.recover_abandoned_resumes(session_id=session_id)
        sess = self._require_tenant_session(session_id, tenant_id)
        if sess.state != SessionState.ACTIVE or not sess.sandbox_id:
            raise RuntimeError(f"Session '{session_id}' is not active")

        spec = self._router.registry.get_spec(sess.provider_id)
        if spec.capabilities.supports_pause_resume:
            self._router.pause(sess.sandbox_id)
            sess.pause_strategy = PauseStrategy.NATIVE_PAUSE
            sess.state = SessionState.PAUSED
        elif spec.capabilities.supports_snapshot:
            snap = self.snapshot_session(session_id, tenant_id)
            old_sbx = sess.sandbox_id
            self._router.terminate(old_sbx, reason="session_paused_snapshot_rebuild")
            sess.sandbox_id = None
            sess.last_snapshot_id = snap.snapshot_id
            sess.pause_strategy = PauseStrategy.SNAPSHOT_REBUILD
            sess.state = SessionState.PAUSED
        else:
            raise NotImplementedError(
                f"Provider '{sess.provider_id}' supports neither native pause nor restorable snapshots"
            )

        sess.last_activity_at = datetime.now(timezone.utc)
        self._save_session(sess)
        self._router.store.log_event(
            action="session_paused",
            tenant_id=tenant_id,
            provider_id=sess.provider_id,
            details={"session_id": session_id, "strategy": sess.pause_strategy.value, "snapshot_id": sess.last_snapshot_id},
        )
        return sess

    def _resume_claim_lost(self, session_id: str, tenant_id: str, resume_token: str) -> Optional[str]:
        """Return the current session state if this resume attempt no longer owns the row (e.g. closed)."""
        with self._router.store._lock:
            row = self._router.store._conn.execute(
                "SELECT state, resume_owner, resume_token FROM agent_sessions WHERE session_id = ? AND tenant_id = ?",
                (session_id, tenant_id),
            ).fetchone()
        if row is None:
            return "missing"
        if (
            str(row["state"]) == SessionState.RESUMING.value
            and (row["resume_owner"] or "") == self._resume_owner
            and (row["resume_token"] or "") == resume_token
        ):
            return None
        return str(row["state"])

    def _discard_aborted_resume_cost(self, tenant_id: str, resume_token: str) -> None:
        """N-2/N-3: a resume interrupted by close_session did not complete; drop its resume charge."""
        try:
            self._router.finops.delete_resume_cost_record(tenant_id, resume_token)
        except Exception:
            pass

    def recover_abandoned_resumes(self, session_id: Optional[str] = None) -> int:
        """Recover sessions stuck in 'resuming' whose resume owner process no longer exists (T-1).

        A resume that is still running in a live process (this one or another process on the
        same SQLite file) is never touched, so the S-2 guarantee of a single in-flight resume
        holds. Legacy 'resuming' rows without an owner (written by 56f905f) are treated as
        abandoned.

        Outcome per abandoned session:
        - the interrupted attempt already wrote its cost record (tagged ``sresume:<token>``)
          and, for snapshot_rebuild, the rebuilt sandbox: finish as ACTIVE without charging again;
        - otherwise: back to PAUSED so it can be resumed again. If the attempt was charged but
          did not finish (snapshot_rebuild crashed before restore), the token is kept so the
          retry reuses that charge instead of writing a second cost record.
        Any budget reservation left by the dead attempt is released.
        """
        recovered = 0
        store = self._router.store
        with store._lock:
            sql = "SELECT * FROM agent_sessions WHERE state = ?"
            params: List[Any] = [SessionState.RESUMING.value]
            if session_id is not None:
                sql += " AND session_id = ?"
                params.append(session_id)
            rows = [dict(r) for r in store._conn.execute(sql, params).fetchall()]
        for row in rows:
            owner = row.get("resume_owner")
            if owner and _process_alive(owner):
                continue
            sid = row["session_id"]
            token = row.get("resume_token")
            tag = f"{RESUME_COST_TAG_PREFIX}{token}" if token else None
            with store._lock:
                charged_sbx = None
                charged = False
                if tag:
                    c = store._conn.execute(
                        "SELECT sandbox_id FROM finops_cost_records WHERE task_id = ? AND tenant_id = ? LIMIT 1",
                        (tag, row["tenant_id"]),
                    ).fetchone()
                    if c is not None:
                        charged = True
                        charged_sbx = c["sandbox_id"]
                new_state = SessionState.PAUSED.value
                new_sbx = row.get("sandbox_id")
                keep_token = charged
                if charged and row.get("pause_strategy") == PauseStrategy.NATIVE_PAUSE.value:
                    # Native resume records its cost only after adapter.resume succeeded.
                    new_state = SessionState.ACTIVE.value
                    keep_token = False
                elif (
                    row.get("pause_strategy") == PauseStrategy.SNAPSHOT_REBUILD.value
                    and int(row.get("resume_restored") or 0) == 1
                    and row.get("resume_sandbox_id")
                ):
                    sb = store._conn.execute(
                        "SELECT state FROM sandboxes WHERE sandbox_id = ?", (row["resume_sandbox_id"],)
                    ).fetchone()
                    if sb is not None and str(sb["state"]) == "running":
                        # Restore finished before the crash: complete the resume.
                        new_state = SessionState.ACTIVE.value
                        new_sbx = row["resume_sandbox_id"]
                        keep_token = False
                orphan_sbxs: List[str] = []
                if new_state == SessionState.PAUSED.value:
                    for cand in (row.get("resume_sandbox_id"), charged_sbx):
                        if cand and cand != row.get("sandbox_id") and str(cand) not in orphan_sbxs:
                            orphan_sbxs.append(str(cand))
                cur = store._conn.execute(
                    """
                    UPDATE agent_sessions
                    SET state = ?, sandbox_id = ?, resume_owner = NULL, resume_started_at = NULL,
                        resume_reservation_id = NULL, resume_token = ?,
                        resume_sandbox_id = NULL, resume_restored = 0
                    WHERE session_id = ? AND state = ?
                      AND COALESCE(resume_owner, '') = COALESCE(?, '')
                    """,
                    (
                        new_state,
                        new_sbx,
                        token if keep_token else None,
                        sid,
                        SessionState.RESUMING.value,
                        owner,
                    ),
                )
                changed = cur.rowcount == 1
            if not changed:
                continue
            recovered += 1
            res_id = row.get("resume_reservation_id")
            if res_id:
                try:
                    self._router.finops.release_budget_reservation(res_id)
                except Exception:
                    pass
            # N-1: release budget reservations left by the dead resume's spawn().
            try:
                with store._lock:
                    store._conn.execute(
                        "DELETE FROM finops_budget_reservations WHERE tenant_id = ? AND job_id = ?",
                        (row["tenant_id"], f"{RESUME_RESERVATION_JOB_PREFIX}{sid}"),
                    )
            except Exception:
                pass
            for orphan_sbx in orphan_sbxs:
                # Rebuilt sandbox of an unfinished snapshot resume: do not leak it.
                try:
                    self._router.terminate(orphan_sbx, reason="session_resume_abandoned")
                except Exception:
                    pass
            if new_state == SessionState.PAUSED.value and row.get("resume_sandbox_id"):
                # Remaining spawn window: adapter.spawn returned but save_sandbox never ran,
                # so there is no sandbox row. Use the provider-side marker persisted before
                # spawn (local-directory backed providers only) to remove the resource.
                try:
                    self._router.discard_unrecorded_spawn_marker(str(row["resume_sandbox_id"]))
                except Exception:
                    pass
            try:
                store.log_event(
                    action="session_resume_recovered",
                    tenant_id=row["tenant_id"],
                    details={"session_id": sid, "new_state": new_state, "charged": charged},
                )
            except Exception:
                pass
        return recovered

    def resume_session(self, session_id: str, tenant_id: str) -> AgentSessionRecord:
        # T-1: if a previous resume owner died, bring the session back to paused/active first.
        self.recover_abandoned_resumes(session_id=session_id)
        sess = self._require_tenant_session(session_id, tenant_id)
        if sess.state != SessionState.PAUSED:
            raise RuntimeError(f"Session '{session_id}' is in state '{sess.state.value}', not paused")

        # S-2: atomically claim the PAUSED -> RESUMING transition in SQLite so concurrent
        # resumes of the same paused session cannot all pass the state check and double-charge.
        not_paused_state: Optional[str] = None
        with self._router.store._lock:
            conn = self._router.store._conn
            conn.begin_write("boxrouter:sessions")
            try:
                prev = conn.execute(
                    "SELECT resume_token FROM agent_sessions WHERE session_id = ? AND tenant_id = ? AND state = ?",
                    (session_id, tenant_id, SessionState.PAUSED.value),
                ).fetchone()
                # T-1: reuse the token of a crashed attempt that was already charged, so the
                # retry does not write a second cost record.
                resume_token = (
                    str(prev["resume_token"]) if prev is not None and prev["resume_token"] else uuid.uuid4().hex
                )
                cur = conn.execute(
                    """
                    UPDATE agent_sessions
                    SET state = ?, resume_owner = ?, resume_token = ?, resume_started_at = ?,
                        resume_reservation_id = NULL
                    WHERE session_id = ? AND tenant_id = ? AND state = ?
                    """,
                    (
                        SessionState.RESUMING.value,
                        self._resume_owner,
                        resume_token,
                        datetime.now(timezone.utc).isoformat(),
                        session_id,
                        tenant_id,
                        SessionState.PAUSED.value,
                    ),
                )
                if cur.rowcount != 1:
                    row = conn.execute(
                        "SELECT state FROM agent_sessions WHERE session_id = ? AND tenant_id = ?",
                        (session_id, tenant_id),
                    ).fetchone()
                    not_paused_state = str(row["state"]) if row else "unknown"
                conn.commit()
            except BaseException:
                try:
                    conn.rollback()
                except Exception:
                    pass
                raise
        if not_paused_state is not None:
            raise RuntimeError(f"Session '{session_id}' is in state '{not_paused_state}', not paused")

        sess_project_id = sess.project_id
        if sess_project_id == "default":
            ws = self.get_workspace(sess.workspace_id, tenant_id=tenant_id)
            if ws and ws.project_id:
                sess_project_id = ws.project_id
        sess_agent_id = sess.agent_id

        rebuilt_sandbox_id: Optional[str] = None
        planned_sbx_for_cleanup: Optional[str] = None
        try:
            with tag_resume_costs(resume_token):
                if sess.pause_strategy == PauseStrategy.NATIVE_PAUSE and sess.sandbox_id:
                    from boxrouter.finops import BudgetExceededError
                    from boxrouter.policy import PolicyViolationError

                    untrusted = self._router.classify_session_untrusted(sess)
                    req = SandboxRequest(
                        project_id=sess_project_id,
                        agent_id=sess_agent_id,
                        vcpu=sess.vcpu,
                        ram_gb=sess.ram_gb,
                        gpu=sess.gpu,
                        image=sess.image,
                        workspace_id=sess.workspace_id,
                        template_version=sess.template_version,
                        allow_providers=[sess.provider_id],
                        task_type=sess.task_type,
                        untrusted_code=untrusted,
                    )
                    from boxrouter.batch_optimizer import apply_task_type_security
                    req = apply_task_type_security(req)
                    pol_dec = self._router.policy.enforce(tenant_id=tenant_id, request=req)
                    if sess.provider_id not in pol_dec.allowed_providers:
                        raise PolicyViolationError(
                            f"Provider '{sess.provider_id}' is not allowed by tenant policy",
                            policy_decision=pol_dec,
                        )
                    est_cost = 0.0
                    try:
                        spec = self._router.registry.get_spec(sess.provider_id)
                        from boxrouter.router import WorkloadAwareRouter
                        est_cost, _ = WorkloadAwareRouter.compute_total_cost(
                            spec, req, float(req.timeout_sec)
                        )
                        est_cost = round(float(est_cost), 6)
                    except KeyError:
                        pass
                    gpu_hours = (req.timeout_sec / 3600.0) if sess.gpu else 0.0
                    # R-4: atomically check AND reserve so a successful native resume is accounted
                    # like any other task (previously a read-only check let pause/resume loops run
                    # without ever incrementing daily_tasks).
                    budget_res, resume_res_id = self._router.finops.reserve_budget(
                        tenant_id=tenant_id,
                        estimated_cost_usd=est_cost,
                        project_id=sess_project_id,
                        agent_id=sess_agent_id,
                        provider_id=sess.provider_id,
                        duration_sec=req.timeout_sec,
                        task_count=1,
                        gpu_hours=gpu_hours,
                        concurrent_increment=0,
                        concurrent_count=0,
                        ttl_sec=max(60, req.timeout_sec + 30),
                    )
                    if resume_res_id:
                        with self._router.store._lock:
                            self._router.store._conn.execute(
                                "UPDATE agent_sessions SET resume_reservation_id = ? WHERE session_id = ? AND state = ?",
                                (resume_res_id, session_id, SessionState.RESUMING.value),
                            )
                    if not budget_res.allowed:
                        self._router.store.log_event(
                            action="budget_rejected",
                            tenant_id=tenant_id,
                            provider_id=sess.provider_id,
                            status="denied",
                            details={"action": budget_res.action, "reasons": budget_res.reasons, "source": "session_resume"},
                        )
                        raise BudgetExceededError(
                            f"Budget exceeded ({budget_res.action}): {'; '.join(budget_res.reasons)}",
                            result=budget_res,
                            action=budget_res.action,
                        )
                    try:
                        self._router.resume(sess.sandbox_id)
                        self._router.finops.record_execution_cost(
                            tenant_id=tenant_id,
                            provider_id=sess.provider_id,
                            estimated_cost_usd=est_cost,
                            runtime_calculated_cost_usd=est_cost,
                            sandbox_id=sess.sandbox_id,
                            project_id=sess_project_id,
                            agent_id=sess_agent_id,
                            task_type="session_resume",
                            duration_sec=max(1.0, float(req.timeout_sec)),
                            vcpu=sess.vcpu,
                            gpu_hours=gpu_hours,
                            release_reservation_ids=[resume_res_id],
                        )
                    finally:
                        self._router.finops.release_budget_reservation(resume_res_id)
                    sess.project_id = sess_project_id
                    sess.state = SessionState.ACTIVE
                elif sess.pause_strategy == PauseStrategy.SNAPSHOT_REBUILD and sess.last_snapshot_id:
                    snap = self.get_snapshot(sess.last_snapshot_id, tenant_id=tenant_id)
                    if not snap:
                        raise RuntimeError(f"Snapshot '{sess.last_snapshot_id}' missing for session resume")
                    untrusted = self._router.classify_session_untrusted(sess)
                    req = SandboxRequest(
                        project_id=sess_project_id,
                        agent_id=sess_agent_id,
                        vcpu=sess.vcpu,
                        ram_gb=sess.ram_gb,
                        gpu=sess.gpu,
                        image=sess.image,
                        workspace_id=sess.workspace_id,
                        template_version=sess.template_version,
                        allow_providers=[sess.provider_id],
                        task_type=sess.task_type,
                        untrusted_code=untrusted,
                    )
                    from boxrouter.batch_optimizer import apply_task_type_security
                    req = apply_task_type_security(req)
                    # N-1: persist the rebuilt sandbox id on the session row BEFORE spawn(), so a
                    # crash inside spawn() (after the sandbox row is saved, before its cost
                    # record) still lets recovery find and terminate the orphan.
                    planned_sbx = f"sbx_{uuid.uuid4().hex[:12]}"
                    planned_sbx_for_cleanup = planned_sbx
                    with self._router.store._lock:
                        cur = self._router.store._conn.execute(
                            """
                            UPDATE agent_sessions
                            SET resume_sandbox_id = ?
                            WHERE session_id = ? AND tenant_id = ? AND state = ?
                              AND resume_owner = ? AND resume_token = ?
                            """,
                            (
                                planned_sbx,
                                session_id,
                                tenant_id,
                                SessionState.RESUMING.value,
                                self._resume_owner,
                                resume_token,
                            ),
                        )
                        still_resuming = cur.rowcount == 1
                    if not still_resuming:
                        raise RuntimeError(f"Session '{session_id}' was closed during resume")
                    with bind_resume_session(session_id, planned_sbx):
                        new_box = self._router.spawn(req, tenant_id=tenant_id)
                    rebuilt_sandbox_id = new_box.sandbox_id
                    if rebuilt_sandbox_id != planned_sbx:
                        # Defensive: spawn did not honour the planned id; track the real one.
                        with self._router.store._lock:
                            self._router.store._conn.execute(
                                """
                                UPDATE agent_sessions SET resume_sandbox_id = ?
                                WHERE session_id = ? AND tenant_id = ? AND state = ?
                                  AND resume_owner = ? AND resume_token = ?
                                """,
                                (
                                    rebuilt_sandbox_id,
                                    session_id,
                                    tenant_id,
                                    SessionState.RESUMING.value,
                                    self._resume_owner,
                                    resume_token,
                                ),
                            )
                    with self._router.store._lock:
                        cur = self._router.store._conn.execute(
                            """
                            UPDATE agent_sessions
                            SET resume_sandbox_id = ?
                            WHERE session_id = ? AND tenant_id = ? AND state = ?
                              AND resume_owner = ? AND resume_token = ?
                            """,
                            (
                                new_box.sandbox_id,
                                session_id,
                                tenant_id,
                                SessionState.RESUMING.value,
                                self._resume_owner,
                                resume_token,
                            ),
                        )
                        still_resuming = cur.rowcount == 1
                    if not still_resuming:
                        # O-1: session was closed while spawn() was in flight.
                        try:
                            self._router.terminate(rebuilt_sandbox_id, reason="session_closed_during_resume")
                        except Exception:
                            pass
                        rebuilt_sandbox_id = None
                        self._discard_aborted_resume_cost(tenant_id, resume_token)
                        raise RuntimeError(f"Session '{session_id}' was closed during resume")
                    adapter = self._router._adapters[sess.provider_id]
                    try:
                        adapter.restore_snapshot(new_box.record.provider_sandbox_id, snap.provider_snapshot_id)
                    except BaseException as restore_exc:
                        # O-2: terminate the rebuilt sandbox and remove the incomplete resume's
                        # cost record so failed restores neither leak sandboxes nor leave charges.
                        try:
                            self._router.terminate(rebuilt_sandbox_id, reason="session_resume_restore_failed")
                        except Exception:
                            pass
                        rebuilt_sandbox_id = None
                        try:
                            self._router.finops.delete_resume_cost_record(tenant_id, resume_token)
                        except Exception:
                            pass
                        # N-2: if close_session() terminated the rebuilt sandbox meanwhile, the
                        # adapter error is really "closed during resume"; report it like the
                        # other close windows.
                        lost_state = self._resume_claim_lost(session_id, tenant_id, resume_token)
                        if lost_state is not None and isinstance(restore_exc, Exception):
                            raise RuntimeError(
                                f"Session '{session_id}' changed to state '{lost_state}' during resume; resume aborted"
                            ) from None
                        raise
                    with self._router.store._lock:
                        cur = self._router.store._conn.execute(
                            """
                            UPDATE agent_sessions
                            SET resume_restored = 1
                            WHERE session_id = ? AND tenant_id = ? AND state = ?
                              AND resume_owner = ? AND resume_token = ?
                            """,
                            (
                                session_id,
                                tenant_id,
                                SessionState.RESUMING.value,
                                self._resume_owner,
                                resume_token,
                            ),
                        )
                        still_resuming = cur.rowcount == 1
                    if not still_resuming:
                        try:
                            self._router.terminate(rebuilt_sandbox_id, reason="session_closed_during_resume")
                        except Exception:
                            pass
                        rebuilt_sandbox_id = None
                        self._discard_aborted_resume_cost(tenant_id, resume_token)
                        raise RuntimeError(f"Session '{session_id}' was closed during resume")
                    sess.sandbox_id = new_box.sandbox_id
                    sess.project_id = sess_project_id
                    sess.state = SessionState.ACTIVE
                else:
                    raise RuntimeError(f"Cannot resume session '{session_id}' with strategy={sess.pause_strategy}")

                sess.last_activity_at = datetime.now(timezone.utc)
                # O-1: atomically transition RESUMING -> ACTIVE only if our resume claim still
                # owns the session. If close_session() won concurrently, do not revive the
                # session and terminate any sandbox created/woken by this lost resume.
                cur_state = "unknown"
                with self._router.store._lock:
                    cur = self._router.store._conn.execute(
                        """
                        UPDATE agent_sessions
                        SET state = ?, sandbox_id = ?, project_id = ?, last_activity_at = ?,
                            resume_owner = NULL, resume_token = NULL, resume_started_at = NULL,
                            resume_reservation_id = NULL, resume_sandbox_id = NULL, resume_restored = 0
                        WHERE session_id = ? AND tenant_id = ? AND state = ?
                          AND resume_owner = ? AND resume_token = ?
                        """,
                        (
                            SessionState.ACTIVE.value,
                            sess.sandbox_id,
                            sess.project_id,
                            sess.last_activity_at.isoformat(),
                            session_id,
                            tenant_id,
                            SessionState.RESUMING.value,
                            self._resume_owner,
                            resume_token,
                        ),
                    )
                    activated = cur.rowcount == 1
                    if not activated:
                        row = self._router.store._conn.execute(
                            "SELECT state FROM agent_sessions WHERE session_id = ? AND tenant_id = ?",
                            (session_id, tenant_id),
                        ).fetchone()
                        cur_state = str(row["state"]) if row else "unknown"
                if not activated:
                    lost_sbxs: List[str] = []
                    if rebuilt_sandbox_id:
                        lost_sbxs.append(rebuilt_sandbox_id)
                    if sess.sandbox_id and sess.sandbox_id not in lost_sbxs:
                        lost_sbxs.append(sess.sandbox_id)
                    for sbx_id in lost_sbxs:
                        try:
                            self._router.terminate(sbx_id, reason="session_closed_during_resume")
                        except Exception:
                            pass
                    rebuilt_sandbox_id = None
                    if cur_state == SessionState.CLOSED.value:
                        self._discard_aborted_resume_cost(tenant_id, resume_token)
                    raise RuntimeError(
                        f"Session '{session_id}' changed to state '{cur_state}' during resume; resume aborted"
                    )
                rebuilt_sandbox_id = None
        except BaseException as exc:
            if rebuilt_sandbox_id:
                try:
                    self._router.terminate(rebuilt_sandbox_id, reason="session_resume_failed")
                except Exception:
                    pass
                rebuilt_sandbox_id = None
            elif planned_sbx_for_cleanup:
                # Leftover 1: if spawn() saved the rebuilt sandbox row before failing
                # (e.g. error in record_execution_cost / log_event), ensure the recorded
                # sandbox is terminated rather than orphaned.
                try:
                    existing_sbx = self._router.store.get_sandbox(planned_sbx_for_cleanup)
                    if existing_sbx is not None and existing_sbx.state.value != "terminated":
                        self._router.terminate(planned_sbx_for_cleanup, reason="session_resume_failed")
                except Exception:
                    pass
            # Clean any unrecorded provider-side spawn marker for this attempt.
            # Using our attempt-unique planned_sbx_for_cleanup also covers the case where
            # close_session() transitioned the session to CLOSED during the spawn window
            # and client-side cleanup was skipped (Leftover 2).
            marker_targets: List[str] = []
            if planned_sbx_for_cleanup:
                marker_targets.append(planned_sbx_for_cleanup)
            try:
                with self._router.store._lock:
                    prow = self._router.store._conn.execute(
                        """
                        SELECT resume_sandbox_id FROM agent_sessions
                        WHERE session_id = ? AND tenant_id = ? AND state = ?
                          AND COALESCE(resume_owner, '') = COALESCE(?, '')
                          AND COALESCE(resume_token, '') = COALESCE(?, '')
                        """,
                        (
                            session_id,
                            tenant_id,
                            SessionState.RESUMING.value,
                            self._resume_owner,
                            resume_token,
                        ),
                    ).fetchone()
                if prow is not None and prow["resume_sandbox_id"]:
                    pid_str = str(prow["resume_sandbox_id"])
                    if pid_str not in marker_targets:
                        marker_targets.append(pid_str)
            except Exception:
                pass
            for target_sbx in marker_targets:
                try:
                    self._router.discard_unrecorded_spawn_marker(target_sbx)
                except Exception:
                    pass
            with self._router.store._lock:
                # Failed attempt: back to paused ONLY if our resume claim still owns the row
                # (never overwrite CLOSED). Keep resume_token only if this attempt was already
                # charged, so a later retry is not charged twice.
                self._router.store._conn.execute(
                    """
                    UPDATE agent_sessions
                    SET state = ?,
                        resume_token = CASE WHEN EXISTS (
                            SELECT 1 FROM finops_cost_records c
                            WHERE c.task_id = ? || COALESCE(agent_sessions.resume_token, '')
                        ) THEN resume_token ELSE NULL END,
                        resume_owner = NULL, resume_started_at = NULL, resume_reservation_id = NULL,
                        resume_sandbox_id = NULL, resume_restored = 0
                    WHERE session_id = ? AND tenant_id = ? AND state = ?
                      AND COALESCE(resume_owner, '') = COALESCE(?, '')
                      AND COALESCE(resume_token, '') = COALESCE(?, '')
                    """,
                    (
                        SessionState.PAUSED.value,
                        RESUME_COST_TAG_PREFIX,
                        session_id,
                        tenant_id,
                        SessionState.RESUMING.value,
                        self._resume_owner,
                        resume_token,
                    ),
                )
                st = self._router.store._conn.execute(
                    "SELECT state FROM agent_sessions WHERE session_id = ? AND tenant_id = ?",
                    (session_id, tenant_id),
                ).fetchone()
                closed_now = st is not None and str(st["state"]) == SessionState.CLOSED.value
            if closed_now and not isinstance(exc, RuntimeError):
                # N-3: native resume (or spawn) failed because close_session() interrupted it.
                self._discard_aborted_resume_cost(tenant_id, resume_token)
                if isinstance(exc, Exception):
                    raise RuntimeError(
                        f"Session '{session_id}' changed to state 'closed' during resume; resume aborted"
                    ) from None
            raise
        self._router.store.log_event(
            action="session_resumed",
            tenant_id=tenant_id,
            sandbox_id=sess.sandbox_id,
            provider_id=sess.provider_id,
            details={"session_id": session_id, "strategy": sess.pause_strategy.value if sess.pause_strategy else None},
        )
        return sess

    def record_artifact(
        self,
        session_id: str,
        tenant_id: str,
        name: str,
        remote_path: str,
    ) -> ArtifactRecord:
        sess = self._require_tenant_session(session_id, tenant_id)
        if not sess.sandbox_id or sess.state != SessionState.ACTIVE:
            raise RuntimeError(f"Session '{session_id}' is not active")
        raw = self._router.download_file(sess.sandbox_id, remote_path)
        art = ArtifactRecord(
            artifact_id=f"art_{uuid.uuid4().hex[:12]}",
            tenant_id=tenant_id,
            workspace_id=sess.workspace_id,
            session_id=session_id,
            name=name,
            remote_path=remote_path,
            size_bytes=len(raw),
            sha256=hashlib.sha256(raw).hexdigest(),
        )
        with self._router.store._lock:
            self._router.store._conn.execute(
                """
                INSERT INTO artifacts (
                    artifact_id, tenant_id, workspace_id, session_id,
                    name, remote_path, size_bytes, sha256, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    art.artifact_id,
                    art.tenant_id,
                    art.workspace_id,
                    art.session_id,
                    art.name,
                    art.remote_path,
                    art.size_bytes,
                    art.sha256,
                    art.created_at.isoformat(),
                ),
            )
        return art

    def list_artifacts(self, session_id: str, tenant_id: str) -> List[ArtifactRecord]:
        self._require_tenant_session(session_id, tenant_id)
        with self._router.store._lock:
            rows = self._router.store._conn.execute(
                "SELECT * FROM artifacts WHERE session_id = ? AND tenant_id = ? ORDER BY created_at DESC",
                (session_id, tenant_id),
            ).fetchall()
            return [
                ArtifactRecord(
                    artifact_id=r["artifact_id"],
                    tenant_id=r["tenant_id"],
                    workspace_id=r["workspace_id"],
                    session_id=r["session_id"],
                    name=r["name"],
                    remote_path=r["remote_path"],
                    size_bytes=int(r["size_bytes"]),
                    sha256=r["sha256"],
                    created_at=datetime.fromisoformat(r["created_at"]),
                )
                for r in rows
            ]

    def close_session(
        self,
        session_id: str,
        tenant_id: str,
        archive_workspace: bool = False,
    ) -> AgentSessionRecord:
        sess = self._require_tenant_session(session_id, tenant_id)
        now = datetime.now(timezone.utc)
        now_iso = now.isoformat()
        sbxs_to_terminate: List[str] = []
        res_id_to_release: Optional[str] = None
        # O-1: mark CLOSED and clear any in-flight resume claim atomically before terminating
        # sandboxes so any concurrent resume_session() sees CLOSED and cannot revive the session.
        with self._router.store._lock:
            row = self._router.store._conn.execute(
                "SELECT sandbox_id, resume_sandbox_id, resume_reservation_id FROM agent_sessions WHERE session_id = ? AND tenant_id = ?",
                (session_id, tenant_id),
            ).fetchone()
            if row is not None:
                for col in ("sandbox_id", "resume_sandbox_id"):
                    val = row[col]
                    if val and str(val) not in sbxs_to_terminate:
                        sbxs_to_terminate.append(str(val))
                if row["resume_reservation_id"]:
                    res_id_to_release = str(row["resume_reservation_id"])
            if sess.sandbox_id and sess.sandbox_id not in sbxs_to_terminate:
                sbxs_to_terminate.append(sess.sandbox_id)
            self._router.store._conn.execute(
                """
                UPDATE agent_sessions
                SET state = ?, sandbox_id = NULL, closed_at = ?, last_activity_at = ?,
                    resume_owner = NULL, resume_token = NULL, resume_started_at = NULL,
                    resume_reservation_id = NULL, resume_sandbox_id = NULL, resume_restored = 0
                WHERE session_id = ? AND tenant_id = ?
                """,
                (SessionState.CLOSED.value, now_iso, now_iso, session_id, tenant_id),
            )
        if res_id_to_release:
            try:
                self._router.finops.release_budget_reservation(res_id_to_release)
            except Exception:
                pass
        for sbx_id in sbxs_to_terminate:
            try:
                self._router.terminate(sbx_id, reason="session_closed")
            except Exception:
                pass
            try:
                self._router.discard_unrecorded_spawn_marker(sbx_id)
            except Exception:
                pass
        sess.sandbox_id = None
        sess.state = SessionState.CLOSED
        sess.closed_at = now
        sess.last_activity_at = now
        if archive_workspace:
            self.archive_workspace(sess.workspace_id, tenant_id=tenant_id)
        self._router.store.log_event(
            action="session_closed",
            tenant_id=tenant_id,
            provider_id=sess.provider_id,
            details={"session_id": session_id, "archive_workspace": archive_workspace},
        )
        return sess
