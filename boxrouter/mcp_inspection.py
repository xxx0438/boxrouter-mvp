"""Read-only inspection helpers for the stdio MCP server.

These functions only read persisted control-plane rows (sandboxes, jobs, tasks,
sessions, session executions, artifact metadata, audit events). They never
spawn, execute, terminate, or change policy, and they never read the vault.
Every query is scoped to one tenant id that the MCP server resolved from the
caller's API key.
"""
from __future__ import annotations

import json
from typing import Any, Dict, List, Optional, Tuple

from boxrouter.security import redact_dict, redact_text

SANDBOX_STATES: Tuple[str, ...] = ("pending", "running", "paused", "terminated", "failed")

DEFAULT_LIST_LIMIT = 20
MAX_LIST_LIMIT = 100
DEFAULT_AUDIT_LIMIT = 50
MAX_AUDIT_LIMIT = 200
MAX_OUTPUT_ROWS = 100

ARTIFACT_LIMITATIONS: Tuple[str, ...] = (
    "run_in_sandbox returns stdout, stderr and return_files to the caller but does not store them, "
    "and it terminates the sandbox when the call ends, so those outputs and files cannot be fetched later.",
    "Stored outputs exist only for durable batch job tasks (tasks table) and stateful session executions "
    "(session_executions table). Stored stdout is truncated to 8000 characters and stderr to 4000 characters.",
    "Session artifacts record metadata only (name, remote path, size, sha256); file contents are not stored.",
    "Exec audit entries, exit codes recorded in the audit trail, and termination reasons are not returned here; "
    "use get_route_audit for the audit trail and get_sandbox for the sandbox's current state.",
)


class InspectionNotFound(ValueError):
    """The requested sandbox or job does not exist for the caller's tenant."""


def _iso(value: Any) -> Optional[str]:
    if value is None:
        return None
    if hasattr(value, "isoformat"):
        return value.isoformat()
    return str(value)


def _loads(text: Any, default: Any) -> Any:
    if not text:
        return default
    try:
        return json.loads(text)
    except (TypeError, ValueError):
        return default


def _clean(value: Any) -> Any:
    """Apply the standard pattern redaction again before returning stored data."""
    if isinstance(value, dict):
        return redact_dict(value)
    if isinstance(value, list):
        return [_clean(v) for v in value]
    if isinstance(value, str):
        return redact_text(value)
    return value


def _table_exists(conn: Any, table: str) -> bool:
    try:
        return bool(conn.table_exists(table))
    except Exception:
        return False


def _audit_row(r: Any) -> Dict[str, Any]:
    return {
        "event_id": r["event_id"],
        "timestamp": r["timestamp"],
        "action": r["action"],
        "status": r["status"],
        "sandbox_id": r["sandbox_id"],
        "job_id": r["job_id"],
        "provider_id": r["provider_id"],
        "trace_id": r["trace_id"],
        "latency_ms": r["latency_ms"],
        "cost_usd": r["cost_usd"],
        "details": _clean(_loads(r["details_json"], {})),
    }


def _sandbox_events(store: Any, sandbox_id: str, tenant_id: str, limit: int, offset: int = 0) -> List[Dict[str, Any]]:
    # The sandbox row was already confirmed to belong to tenant_id. Events with a
    # NULL tenant are included only for that owned sandbox id.
    with store._lock:
        rows = store._conn.execute(
            "SELECT * FROM audit_events WHERE sandbox_id = ? AND (tenant_id = ? OR tenant_id IS NULL) "
            "ORDER BY timestamp ASC, event_id ASC LIMIT ? OFFSET ?",
            (sandbox_id, tenant_id, limit, offset),
        ).fetchall()
    return [_audit_row(r) for r in rows]


def _count_sandbox_events(store: Any, sandbox_id: str, tenant_id: str) -> int:
    with store._lock:
        row = store._conn.execute(
            "SELECT COUNT(*) AS n FROM audit_events WHERE sandbox_id = ? AND (tenant_id = ? OR tenant_id IS NULL)",
            (sandbox_id, tenant_id),
        ).fetchone()
    return int(row["n"])


def _job_events(store: Any, job_id: str, tenant_id: str, limit: int, offset: int = 0) -> List[Dict[str, Any]]:
    with store._lock:
        rows = store._conn.execute(
            "SELECT * FROM audit_events WHERE job_id = ? AND (tenant_id = ? OR tenant_id IS NULL) "
            "ORDER BY timestamp ASC, event_id ASC LIMIT ? OFFSET ?",
            (job_id, tenant_id, limit, offset),
        ).fetchall()
    return [_audit_row(r) for r in rows]


def _count_job_events(store: Any, job_id: str, tenant_id: str) -> int:
    with store._lock:
        row = store._conn.execute(
            "SELECT COUNT(*) AS n FROM audit_events WHERE job_id = ? AND (tenant_id = ? OR tenant_id IS NULL)",
            (job_id, tenant_id),
        ).fetchone()
    return int(row["n"])


def _sandbox_view(rec: Any, events: List[Dict[str, Any]], detailed: bool) -> Dict[str, Any]:
    meta = dict(rec.metadata or {})
    out: Dict[str, Any] = {
        "sandbox_id": rec.sandbox_id,
        "tenant_id": rec.tenant_id,
        "workspace_id": rec.workspace_id,
        "provider_id": rec.provider_id,
        "state": rec.state.value,
        "workload": rec.workload.value if hasattr(rec.workload, "value") else str(rec.workload),
        "isolation": rec.isolation.value if hasattr(rec.isolation, "value") else str(rec.isolation),
        "privacy_zone": rec.privacy_zone.value if hasattr(rec.privacy_zone, "value") else str(rec.privacy_zone),
        "created_at": _iso(rec.created_at),
        "expires_at": _iso(rec.expires_at),
        "terminated_at": _iso(rec.terminated_at),
        "untrusted_code": meta.get("boxrouter_untrusted_code"),
        "task_type": meta.get("boxrouter_task_type"),
    }
    if detailed:
        out.update(
            {
                "provider_sandbox_id": rec.provider_sandbox_id,
                "vcpu": rec.vcpu,
                "ram_gb": rec.ram_gb,
                "gpu": rec.gpu,
                "image": rec.image,
                "timeout_sec": rec.timeout_sec,
                "enforces_timeout": rec.enforces_timeout,
                "reserved_cost_usd": rec.reserved_cost_usd,
                "actual_cost_usd": rec.actual_cost_usd,
                "cost_source": rec.cost_source.value if hasattr(rec.cost_source, "value") else str(rec.cost_source),
                "uses_free_tier": rec.uses_free_tier,
                "egress_blocked": bool(meta.get("boxrouter_egress_blocked", False)),
                "metadata": _clean(meta),
            }
        )
    return out


def get_sandbox(store: Any, tenant_id: str, sandbox_id: str) -> Dict[str, Any]:
    rec = store.get_sandbox(sandbox_id, tenant_id=tenant_id)
    if rec is None:
        raise InspectionNotFound(f"Sandbox not found: {sandbox_id}")
    # Current state only: route decisions and exec/terminate events belong to
    # get_route_audit, stored outputs belong to get_run_artifacts.
    return _sandbox_view(rec, [], detailed=True)


def list_sandboxes(
    store: Any,
    tenant_id: str,
    status: Optional[str] = None,
    provider_id: Optional[str] = None,
    limit: int = DEFAULT_LIST_LIMIT,
    offset: int = 0,
) -> Dict[str, Any]:
    clauses = ["tenant_id = ?"]
    params: List[Any] = [tenant_id]
    if status is not None:
        clauses.append("state = ?")
        params.append(status)
    if provider_id is not None:
        clauses.append("provider_id = ?")
        params.append(provider_id)
    where = " WHERE " + " AND ".join(clauses)
    with store._lock:
        total = int(store._conn.execute(f"SELECT COUNT(*) AS n FROM sandboxes{where}", params).fetchone()["n"])
        rows = store._conn.execute(
            f"SELECT sandbox_id FROM sandboxes{where} ORDER BY created_at DESC, sandbox_id DESC LIMIT ? OFFSET ?",
            params + [limit, offset],
        ).fetchall()
        ids = [r["sandbox_id"] for r in rows]
    items = []
    for sid in ids:
        rec = store.get_sandbox(sid, tenant_id=tenant_id)
        if rec is not None:
            items.append(_sandbox_view(rec, [], detailed=False))
    next_offset = offset + len(ids) if offset + len(ids) < total else None
    return {
        "tenant_id": tenant_id,
        "sandboxes": items,
        "count": len(items),
        "total": total,
        "limit": limit,
        "offset": offset,
        "next_offset": next_offset,
        "has_more": next_offset is not None,
        "status_filter": status,
        "provider_filter": provider_id,
    }


def _tasks_for(store: Any, tenant_id: str, sandbox_id: Optional[str], job_id: Optional[str]) -> List[Dict[str, Any]]:
    clauses = ["tenant_id = ?"]
    params: List[Any] = [tenant_id]
    if sandbox_id is not None:
        clauses.append("sandbox_id = ?")
        params.append(sandbox_id)
    if job_id is not None:
        clauses.append("job_id = ?")
        params.append(job_id)
    with store._lock:
        rows = store._conn.execute(
            "SELECT * FROM tasks WHERE " + " AND ".join(clauses) + " ORDER BY created_at ASC, task_id ASC LIMIT ?",
            params + [MAX_OUTPUT_ROWS],
        ).fetchall()
    return [
        {
            "task_id": r["task_id"],
            "job_id": r["job_id"],
            "sandbox_id": r["sandbox_id"],
            "provider_id": r["provider_id"],
            "shard_id": r["shard_id"],
            "status": r["status"],
            "attempt": r["attempt"],
            "command": _clean(r["command"]),
            "exit_code": r["exit_code"],
            "failure_category": r["failure_category"],
            "final_error": _clean(r["final_error"]),
            "stdout": _clean(r["stdout"] or ""),
            "stderr": _clean(r["stderr"] or ""),
            "created_at": r["created_at"],
            "updated_at": r["updated_at"],
        }
        for r in rows
    ]


def _sessions_for_sandbox(store: Any, tenant_id: str, sandbox_id: str) -> List[str]:
    conn = store._conn
    with store._lock:
        if not _table_exists(conn, "agent_sessions"):
            return []
        cols = conn.columns("agent_sessions")
        if "resume_sandbox_id" in cols:
            rows = conn.execute(
                "SELECT session_id FROM agent_sessions WHERE tenant_id = ? AND (sandbox_id = ? OR resume_sandbox_id = ?)",
                (tenant_id, sandbox_id, sandbox_id),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT session_id FROM agent_sessions WHERE tenant_id = ? AND sandbox_id = ?",
                (tenant_id, sandbox_id),
            ).fetchall()
    return [r["session_id"] for r in rows]


def _session_executions(store: Any, tenant_id: str, session_ids: List[str]) -> List[Dict[str, Any]]:
    if not session_ids:
        return []
    conn = store._conn
    marks = ",".join("?" for _ in session_ids)
    with store._lock:
        if not _table_exists(conn, "session_executions"):
            return []
        rows = conn.execute(
            f"SELECT * FROM session_executions WHERE tenant_id = ? AND session_id IN ({marks}) "
            "ORDER BY created_at ASC LIMIT ?",
            [tenant_id] + session_ids + [MAX_OUTPUT_ROWS],
        ).fetchall()
    return [
        {
            "execution_id": r["execution_id"],
            "session_id": r["session_id"],
            "command": _clean(r["command"]),
            "exit_code": r["exit_code"],
            "stdout": _clean(r["stdout"] or ""),
            "stderr": _clean(r["stderr"] or ""),
            "duration_ms": r["duration_ms"],
            "created_at": r["created_at"],
        }
        for r in rows
    ]


def _session_artifacts(store: Any, tenant_id: str, session_ids: List[str]) -> List[Dict[str, Any]]:
    if not session_ids:
        return []
    conn = store._conn
    marks = ",".join("?" for _ in session_ids)
    with store._lock:
        if not _table_exists(conn, "artifacts"):
            return []
        rows = conn.execute(
            f"SELECT * FROM artifacts WHERE tenant_id = ? AND session_id IN ({marks}) ORDER BY created_at ASC LIMIT ?",
            [tenant_id] + session_ids + [MAX_OUTPUT_ROWS],
        ).fetchall()
    return [
        {
            "artifact_id": r["artifact_id"],
            "session_id": r["session_id"],
            "name": _clean(r["name"]),
            "remote_path": _clean(r["remote_path"]),
            "size_bytes": int(r["size_bytes"]),
            "sha256": r["sha256"],
            "created_at": r["created_at"],
            "content_stored": False,
        }
        for r in rows
    ]


def get_run_artifacts(
    store: Any, tenant_id: str, sandbox_id: Optional[str] = None, job_id: Optional[str] = None
) -> Dict[str, Any]:
    if sandbox_id is None and job_id is None:
        raise ValueError("Provide sandbox_id or job_id")
    sandbox_found = False
    if sandbox_id is not None:
        sandbox_found = store.get_sandbox(sandbox_id, tenant_id=tenant_id) is not None
    job = None
    if job_id is not None:
        job = store.get_job(job_id, tenant_id=tenant_id)
        if job is None:
            raise InspectionNotFound(f"Job not found: {job_id}")
    tasks = _tasks_for(store, tenant_id, sandbox_id, job_id)
    if sandbox_id is not None and not sandbox_found and not tasks:
        raise InspectionNotFound(f"Sandbox not found: {sandbox_id}")
    session_ids = _sessions_for_sandbox(store, tenant_id, sandbox_id) if sandbox_id is not None else []
    execs = _session_executions(store, tenant_id, session_ids)
    artifacts = _session_artifacts(store, tenant_id, session_ids)
    # Outputs only. Exec audit entries (command snippet, exit code, duration) are
    # part of the audit trail and are returned only by get_route_audit.
    has_outputs = bool(tasks or execs)
    return {
        "tenant_id": tenant_id,
        "sandbox_id": sandbox_id,
        "job_id": job_id,
        "job_status": job.status.value if job is not None else None,
        "stored_outputs_available": has_outputs,
        "task_outputs": tasks,
        "session_ids": session_ids,
        "session_executions": execs,
        "session_artifacts": artifacts,
        "file_contents_stored": False,
        "limitations": list(ARTIFACT_LIMITATIONS),
    }


def get_route_audit(
    store: Any,
    tenant_id: str,
    sandbox_id: Optional[str] = None,
    job_id: Optional[str] = None,
    limit: int = DEFAULT_AUDIT_LIMIT,
    offset: int = 0,
) -> Dict[str, Any]:
    if (sandbox_id is None) == (job_id is None):
        raise ValueError("Provide exactly one of sandbox_id or job_id")
    if sandbox_id is not None:
        rec = store.get_sandbox(sandbox_id, tenant_id=tenant_id)
        if rec is None:
            raise InspectionNotFound(f"Sandbox not found: {sandbox_id}")
        total = _count_sandbox_events(store, sandbox_id, tenant_id)
        events = _sandbox_events(store, sandbox_id, tenant_id, limit, offset)
        route = rec.route_decision.model_dump(mode="json") if rec.route_decision is not None else None
        policy_events = [
            e for e in events
            if e["action"] in (
                "policy_denied", "egress_policy_refused", "budget_rejected", "budget_downgraded",
                "budget_switched_provider", "route_failed", "spawn_failover",
            )
        ]
        next_offset = offset + len(events) if offset + len(events) < total else None
        return {
            "tenant_id": tenant_id,
            "sandbox_id": sandbox_id,
            "provider_id": rec.provider_id,
            "state": rec.state.value,
            "route_decision": _clean(route),
            "route_decision_stored": route is not None,
            "policy_events": policy_events,
            "audit_events": events,
            "audit_total": total,
            "limit": limit,
            "offset": offset,
            "next_offset": next_offset,
            "has_more": next_offset is not None,
        }
    job = store.get_job(job_id, tenant_id=tenant_id)
    if job is None:
        raise InspectionNotFound(f"Job not found: {job_id}")
    total = _count_job_events(store, job_id, tenant_id)
    events = _job_events(store, job_id, tenant_id, limit, offset)
    tasks = store.list_tasks(job_id, tenant_id=tenant_id, limit=MAX_OUTPUT_ROWS)
    task_routes = []
    sandbox_ids: List[str] = []
    for t in tasks:
        if t.sandbox_id and t.sandbox_id not in sandbox_ids:
            sandbox_ids.append(t.sandbox_id)
    for sid in sandbox_ids:
        rec = store.get_sandbox(sid, tenant_id=tenant_id)
        task_routes.append(
            {
                "sandbox_id": sid,
                "provider_id": rec.provider_id if rec is not None else None,
                "route_decision": _clean(rec.route_decision.model_dump(mode="json"))
                if rec is not None and rec.route_decision is not None
                else None,
            }
        )
    next_offset = offset + len(events) if offset + len(events) < total else None
    plan = job.plan.model_dump(mode="json") if job.plan is not None else None
    return {
        "tenant_id": tenant_id,
        "job_id": job_id,
        "job_status": job.status.value,
        "batch_plan": _clean(plan),
        "task_providers": [
            {"task_id": t.task_id, "shard_id": t.shard_id, "provider_id": t.provider_id, "sandbox_id": t.sandbox_id, "status": t.status.value}
            for t in tasks
        ],
        "sandbox_route_decisions": task_routes,
        "audit_events": events,
        "audit_total": total,
        "limit": limit,
        "offset": offset,
        "next_offset": next_offset,
        "has_more": next_offset is not None,
        "note": "Job audit lists events recorded with this job_id. Per-sandbox events are available with sandbox_id.",
    }
