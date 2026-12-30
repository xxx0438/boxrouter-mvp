"""Lifecycle MCP tools: durable batch jobs, stateful sessions, sandbox termination.

Every function here calls the same BoxRouter internals the REST API uses
(router.submit_job, router.get_job, router.cancel_job, router.sessions
create_session / exec_in_session / close_session, router.terminate), so tenant
policy, the policy engine, FinOps budgets, egress enforcement and audit logging
apply exactly as they do over REST.

The tenant id is always the one the MCP server resolved from the caller's API
key. Lookups are scoped to that tenant, so an id that belongs to another tenant
is reported exactly like an unknown id (not found).
"""
from __future__ import annotations

import threading
from typing import Any, Dict, List, Optional

from boxrouter.security import redact_dict, redact_text

LIFECYCLE_TOOLS = (
    "submit_batch_job",
    "get_job",
    "cancel_job",
    "create_session",
    "exec_in_session",
    "close_session",
    "terminate_sandbox",
)

MAX_TASKS_PER_JOB = 25000  # same ceiling as REST POST /v1/jobs
MAX_JOB_TASK_ROWS = 100

_worker_lock = threading.Lock()


class LifecycleNotFound(ValueError):
    """The requested job, session, sandbox or workspace does not exist for the caller's tenant."""


def _clean(value: Any) -> Any:
    if isinstance(value, dict):
        return redact_dict(value)
    if isinstance(value, list):
        return [_clean(v) for v in value]
    if isinstance(value, str):
        return redact_text(value)
    return value


def _iso(value: Any) -> Optional[str]:
    if value is None:
        return None
    if hasattr(value, "isoformat"):
        return value.isoformat()
    return str(value)


def _ensure_workers(router: Any) -> None:
    """Start this MCP process's durable scheduler workers on first job submission.

    The stdio MCP server does not start scheduler workers at startup. A durable
    job is executed by scheduler workers that claim queued tasks from the shared
    control-plane database, so without workers a submitted job would stay queued
    unless another BoxRouter process (for example the REST API) runs workers
    against the same database. Workers are started once per process and stopped
    by BoxRouter.close().
    """
    sched = router.scheduler
    with _worker_lock:
        if any(t.is_alive() for t in getattr(sched, "_threads", [])):
            return
        sched.start_workers()


def _job_view(router: Any, job: Any, include_tasks: bool = True) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "tenant_id": job.tenant_id,
        "job_id": job.job_id,
        "status": job.status.value,
        "total_tasks": job.total_tasks,
        "queued_tasks": job.queued_tasks,
        "running_tasks": job.running_tasks,
        "succeeded_tasks": job.succeeded_tasks,
        "failed_tasks": job.failed_tasks,
        "cancelled_tasks": job.cancelled_tasks,
        "estimated_cost_usd": job.estimated_cost_usd,
        "measured_cost_usd": job.measured_cost_usd,
        "created_at": _iso(job.created_at),
        "deadline_at": _iso(job.deadline_at),
        "completed_at": _iso(job.completed_at),
    }
    if include_tasks:
        tasks = router.store.list_tasks(job.job_id, tenant_id=job.tenant_id, limit=MAX_JOB_TASK_ROWS)
        out["tasks"] = [
            {
                "task_id": t.task_id,
                "shard_id": t.shard_id,
                "provider_id": t.provider_id,
                "sandbox_id": t.sandbox_id,
                "status": t.status.value,
                "attempt": t.attempt,
            }
            for t in tasks
        ]
        out["tasks_truncated"] = job.total_tasks > len(tasks)
    return _clean(out)


def submit_batch_job(router: Any, tenant_id: str, request: Any) -> Dict[str, Any]:
    total = sum(g.count for g in request.groups)
    if total > MAX_TASKS_PER_JOB:
        raise ValueError(f"Job size {total} exceeds max limit {MAX_TASKS_PER_JOB}")
    # Same call as REST POST /v1/jobs: caller_controlled=True makes restricted
    # tenant egress (deny_all / allowlist) plan and persist every task as untrusted.
    job = router.submit_job(request, tenant_id=tenant_id, caller_controlled=True)
    _ensure_workers(router)
    out = _job_view(router, job, include_tasks=False)
    plan = job.plan
    out["shards"] = [
        {
            "shard_id": s.shard_id,
            "group_id": s.group_id,
            "provider_id": s.provider_id,
            "call_count": s.call_count,
            "invocation_mode": s.invocation_mode.value,
        }
        for s in (plan.shards if plan is not None else [])
    ]
    out["unallocated_calls"] = int(plan.unallocated_calls or 0) if plan is not None else 0
    out["next_steps"] = (
        "Check progress with get_job using this job_id. Read stored task stdout/stderr with "
        "get_run_artifacts using this job_id, and the stored plan and audit trail with "
        "get_route_audit using this job_id. Stop queued work with cancel_job."
    )
    return out


def get_job(router: Any, tenant_id: str, job_id: str) -> Dict[str, Any]:
    job = router.get_job(job_id, tenant_id=tenant_id)
    if job is None:
        raise LifecycleNotFound(f"Job not found: {job_id}")
    out = _job_view(router, job)
    out["next_steps"] = (
        "Task stdout/stderr are not included here; read them with get_run_artifacts using this job_id. "
        "Routing reasons are in get_route_audit using this job_id."
    )
    return out


def cancel_job(router: Any, tenant_id: str, job_id: str) -> Dict[str, Any]:
    job = router.get_job(job_id, tenant_id=tenant_id)
    if job is None:
        raise LifecycleNotFound(f"Job not found: {job_id}")
    if job.status.value == "cancelled":
        out = _job_view(router, job, include_tasks=False)
        out["already_cancelled"] = True
        return out
    cancelled = router.cancel_job(job_id, tenant_id=tenant_id)
    if cancelled is None:
        raise LifecycleNotFound(f"Job not found: {job_id}")
    out = _job_view(router, cancelled, include_tasks=False)
    out["already_cancelled"] = False
    out["note"] = (
        "Queued, retry-waiting and claimed tasks were cancelled. A task that was already running may "
        "still finish on its sandbox."
    )
    return out


def _session_view(sess: Any) -> Dict[str, Any]:
    return _clean(
        {
            "tenant_id": sess.tenant_id,
            "session_id": sess.session_id,
            "workspace_id": sess.workspace_id,
            "provider_id": sess.provider_id,
            "sandbox_id": sess.sandbox_id,
            "state": sess.state.value,
            "vcpu": sess.vcpu,
            "ram_gb": sess.ram_gb,
            "gpu": sess.gpu,
            "image": sess.image,
            "task_type": sess.task_type.value if sess.task_type is not None else None,
            "untrusted_code": sess.untrusted_code,
            "max_idle_sec": sess.max_idle_sec,
            "max_duration_sec": sess.max_duration_sec,
            "created_at": _iso(sess.created_at),
            "last_activity_at": _iso(sess.last_activity_at),
            "closed_at": _iso(sess.closed_at),
        }
    )


def _require_session(router: Any, tenant_id: str, session_id: str) -> Any:
    sess = router.sessions.get_session(session_id, tenant_id=tenant_id)
    if sess is None:
        # Another tenant's session is reported exactly like an unknown one.
        raise LifecycleNotFound(f"Session not found: {session_id}")
    return sess


def create_session(
    router: Any,
    tenant_id: str,
    request: Any,
    workspace_id: Optional[str] = None,
    max_idle_sec: int = 1800,
    max_duration_sec: int = 14400,
) -> Dict[str, Any]:
    created_workspace = False
    if workspace_id is None:
        ws = router.sessions.create_workspace(tenant_id=tenant_id, name="mcp-session")
        workspace_id = ws.workspace_id
        created_workspace = True
    elif router.sessions.get_workspace(workspace_id, tenant_id=tenant_id) is None:
        raise LifecycleNotFound(f"Workspace not found: {workspace_id}")
    # Same call as REST POST /v1/sessions; the request was already made fail-closed
    # by the MCP server (untrusted by default, always untrusted under restricted egress).
    sess = router.sessions.create_session(
        tenant_id=tenant_id,
        workspace_id=workspace_id,
        request=request,
        max_idle_sec=max_idle_sec,
        max_duration_sec=max_duration_sec,
    )
    out = _session_view(sess)
    out["workspace_created"] = created_workspace
    out["next_steps"] = (
        "Run commands that share this sandbox's files with exec_in_session, then release it with close_session."
    )
    return out


def exec_in_session(
    router: Any,
    tenant_id: str,
    session_id: str,
    command: str,
    timeout_sec: int = 120,
    env_vars: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    _require_session(router, tenant_id, session_id)
    try:
        rec = router.sessions.exec_in_session(
            session_id=session_id,
            tenant_id=tenant_id,
            command=command,
            timeout_sec=timeout_sec,
            env_vars=env_vars,
        )
    except PermissionError as exc:
        raise LifecycleNotFound(f"Session not found: {session_id}") from exc
    except KeyError as exc:
        raise LifecycleNotFound(f"Session not found: {session_id}") from exc
    return _clean(
        {
            "tenant_id": tenant_id,
            "session_id": session_id,
            "execution_id": rec.execution_id,
            "command": rec.command,
            "exit_code": rec.exit_code,
            "stdout": rec.stdout,
            "stderr": rec.stderr,
            "duration_ms": rec.duration_ms,
            "cost_usd": rec.cost_usd,
            "created_at": _iso(rec.created_at),
        }
    )


def close_session(router: Any, tenant_id: str, session_id: str, archive_workspace: bool = False) -> Dict[str, Any]:
    sess = _require_session(router, tenant_id, session_id)
    if sess.state.value == "closed":
        out = _session_view(sess)
        out["already_closed"] = True
        return out
    sandbox_id = sess.sandbox_id
    closed = router.sessions.close_session(session_id, tenant_id=tenant_id, archive_workspace=archive_workspace)
    out = _session_view(closed)
    out["already_closed"] = False
    out["terminated_sandbox_id"] = sandbox_id
    return out


def terminate_sandbox(router: Any, tenant_id: str, sandbox_id: str) -> Dict[str, Any]:
    rec = router.store.get_sandbox(sandbox_id, tenant_id=tenant_id)
    if rec is None:
        raise LifecycleNotFound(f"Sandbox not found: {sandbox_id}")
    already = rec.state.value == "terminated"
    # Same call as REST DELETE /v1/sandboxes/{sandbox_id}; it is a no-op when the
    # sandbox is already terminated.
    result = router.terminate(sandbox_id, reason="mcp_terminated")
    session_ids: List[str] = []
    try:
        from boxrouter.mcp_inspection import _sessions_for_sandbox

        session_ids = _sessions_for_sandbox(router.store, tenant_id, sandbox_id)
    except Exception:
        session_ids = []
    out: Dict[str, Any] = {
        "tenant_id": tenant_id,
        "sandbox_id": sandbox_id,
        "provider_id": result.provider_id,
        "state": result.state.value,
        "already_terminated": already,
        "terminated_at": _iso(result.terminated_at),
        "actual_cost_usd": result.actual_cost_usd,
    }
    if session_ids:
        out["session_ids"] = session_ids
        out["note"] = (
            "This sandbox belongs to a stateful session. Terminating it does not close the session; "
            "use close_session to close the session and terminate its sandbox."
        )
    return _clean(out)
