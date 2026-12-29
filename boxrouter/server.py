from __future__ import annotations
import uuid

import base64
import binascii
import os
import threading
import time
from collections import deque
from contextlib import asynccontextmanager
from typing import Any, Deque, Dict, Optional
from boxrouter.finops import BudgetExceededError, OverBudgetAction
from boxrouter.diagnostics import run_doctor, slo_snapshot
from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.responses import JSONResponse
from starlette.requests import Request
from pydantic import BaseModel

from boxrouter.adapters.base import AdapterError
from boxrouter.client import BoxRouter, NoEligibleProviderError
from boxrouter.models import BatchRequest, SandboxRequest, SandboxState, TaskStatus
from boxrouter.policy import EgressPolicy, PolicyViolationError, TenantPolicyRule, evaluate_egress
from boxrouter.profiles import EnvironmentProfile
from boxrouter.router import describe_execution_differences
from boxrouter.security import APIKeyManager, AuthPrincipal, SQLiteAPIKeyStore, open_api_key_store, redact_text
from boxrouter.vault import is_production_env


class ExecPayload(BaseModel):
    command: str
    timeout_sec: int = 120
    env_vars: Optional[Dict[str, str]] = None


class FileUploadPayload(BaseModel):
    path: str
    content_b64: str


class SnapshotPayload(BaseModel):
    name: Optional[str] = None


class BYOKCredentialPayload(BaseModel):
    provider_id: str
    api_key: str
    api_secret: Optional[str] = None


class ProfileCompilePayload(BaseModel):
    provider_ids: Optional[list[str]] = None


class ShadowRoutePayload(BaseModel):
    request: SandboxRequest
    actual_provider_id: str


class ProfileConformancePayload(BaseModel):
    provider_id: str


class ProfileSpawnPayload(BaseModel):
    overrides: Optional[Dict[str, Any]] = None


class PrewarmPayload(BaseModel):
    request: SandboxRequest
    count: int = 2


class CreateKeyPayload(BaseModel):
    tenant_id: str
    role: str = "tenant"
    ttl_sec: Optional[int] = None




class PutSecretPayload(BaseModel):
    name: str
    value: str
    project_id: str = "default"
    workspace_id: Optional[str] = None
    ttl_sec: Optional[int] = None


class EgressCheckPayload(BaseModel):
    target_host: str
    target_port: int = 443
    policy: Optional[EgressPolicy] = None


class CreateWorkspacePayload(BaseModel):
    name: str
    project_id: str = "default"
    template_version: str = "v1"
    git_repo: Optional[str] = None
    git_branch: Optional[str] = None


class CreateSessionPayload(BaseModel):
    workspace_id: str
    request: Optional[SandboxRequest] = None
    max_idle_sec: int = 1800
    max_duration_sec: int = 14400


class CloseSessionPayload(BaseModel):
    archive_workspace: bool = False


class RecordArtifactPayload(BaseModel):
    name: str
    remote_path: str


class RotateKeyPayload(BaseModel):
    grace_period_sec: int = 300


class TenantRateLimiter:
    def __init__(self, max_requests_per_min: int = 600) -> None:
        self.max_rpm = max_requests_per_min
        self._lock = threading.Lock()
        self._buckets: Dict[str, Deque[float]] = {}

    def check(self, tenant_id: str) -> bool:
        now = time.monotonic()
        cutoff = now - 60.0
        with self._lock:
            q = self._buckets.setdefault(tenant_id, deque())
            while q and q[0] < cutoff:
                q.popleft()
            if len(q) >= self.max_rpm:
                return False
            q.append(now)
            return True


def _parse_api_keys_env() -> Dict[str, str]:
    """Parse BOXROUTER_API_KEYS in format `key1:tenantA,key2:tenantB:admin`."""
    raw = os.environ.get("BOXROUTER_API_KEYS", "").strip()
    if not raw:
        return {}
    mapping: Dict[str, str] = {}
    for pair in raw.split(","):
        pair = pair.strip()
        if not pair:
            continue
        if ":" in pair:
            k, rest = pair.split(":", 1)
            mapping[k.strip()] = rest.strip()
        else:
            mapping[pair] = "default"
    return mapping


class UsageImportPayload(BaseModel):
    adapter_format: str = "e2b"
    record_kind: str = "provider_reported"
    payload: Any
    tolerance_usd: float = 0.005
    tolerance_pct: float = 0.05


class SetBudgetPayload(BaseModel):
    project_id: str = "*"
    agent_id: str = "*"
    provider_id: str = "*"
    daily_limit_usd: Optional[float] = None
    monthly_limit_usd: Optional[float] = None
    max_concurrent: Optional[int] = None
    max_duration_sec: Optional[int] = None
    max_gpu_hours_daily: Optional[float] = None
    max_daily_tasks: Optional[int] = None
    over_budget_action: OverBudgetAction = OverBudgetAction.REJECT


class BudgetCheckPayload(BaseModel):
    estimated_cost_usd: float
    project_id: str = "default"
    agent_id: str = "default"
    provider_id: Optional[str] = None
    duration_sec: int = 0


def create_app(
    router: Optional[BoxRouter] = None,
    db_path: Optional[str] = None,
    allow_simulated_cloud: Optional[bool] = None,
    database_url: Optional[str] = None,
    api_keys: Optional[Dict[str, str]] = None,
    key_manager: Optional[APIKeyManager] = None,
    run_mode: Optional[str] = None,  # "all-in-one" | "api"
    max_tasks_per_job: int = 25000,
    max_requests_per_min: int = 600,
) -> FastAPI:
    resolved_mode = (run_mode or os.environ.get("BOXROUTER_RUN_MODE", "all-in-one")).lower()

    owns_router = router is None
    if owns_router:
        resolved_db = db_path or os.environ.get("BOXROUTER_DB_PATH", "boxrouter_control_plane.db")
        resolved_sim = (
            allow_simulated_cloud
            if allow_simulated_cloud is not None
            else os.environ.get("BOXROUTER_SIMULATE_CLOUD", "0") == "1"
        )
        # Start the TTL reaper inside ASGI lifespan rather than during create_app()
        # so creating an app or failing startup never leaks background threads.
        router = BoxRouter(
            db_path=resolved_db,
            allow_simulated_cloud=resolved_sim,
            enable_ttl_reaper=False,
            start_background_workers=False,
            database_url=database_url,
        )

    resolved_keys = api_keys if api_keys is not None else _parse_api_keys_env()
    key_store: Optional[Any] = None
    try:
        if key_manager is None:
            km = APIKeyManager()
            # Persist admin-created keys alongside the control-plane DB (PostgreSQL or file-backed SQLite),
            # so keys survive restarts and are shared across API and MCP processes.
            store_db_url = getattr(router.store, "database_url", None)
            store_path = getattr(router.store, "db_path", ":memory:")
            key_store = open_api_key_store(db_path=store_path, database_url=store_db_url)
            if key_store is not None:
                km.attach_store(key_store)
            km.add_env_keys(resolved_keys)
            if is_production_env() and not km.has_usable_keys():
                raise RuntimeError(
                    "BOXROUTER_API_KEYS must configure at least one API key when BOXROUTER_ENV=production "
                    "(or a usable key created through the admin API must be persisted); "
                    "refusing to start an API with no configured credentials."
                )
        else:
            km = key_manager
    except BaseException:
        if key_store is not None:
            try:
                key_store.close()
            except Exception:
                pass
        if owns_router:
            try:
                router.close()
            except Exception:
                pass
        raise
    limiter = TenantRateLimiter(max_requests_per_min=max_requests_per_min)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        if owns_router:
            app.state.router.reaper.start()
        if resolved_mode == "all-in-one":
            app.state.router.scheduler.recover_on_startup()
            app.state.router.scheduler.start_workers()
        try:
            yield
        finally:
            if resolved_mode == "all-in-one":
                app.state.router.scheduler.stop_workers()
                # Only pool entries this instance created or leased. warm_pool.drain()
                # would terminate pool sandboxes of every other process sharing the database.
                app.state.router._drain_owned_pool_entries()
            if owns_router:
                app.state.router.close()
            if key_store is not None:
                key_store.close()

    app = FastAPI(
        title="BoxRouter Control Plane",
        version="1.0.0",
        description="Provider-neutral Agent Sandbox Control Plane (v0.5: tenant-isolated Warm Pool, runnable API/Worker modes, RBAC).",
        lifespan=lifespan,
    )

    @app.middleware("http")
    async def request_id_middleware(request: Request, call_next: Any):
        req_id = request.headers.get("X-Request-Id") or f"req_{uuid.uuid4().hex[:12]}"
        response = await call_next(request)
        response.headers["X-Request-Id"] = req_id
        response.headers["X-BoxRouter-Version"] = "1.0.0"
        return response

    app.state.router = router
    app.state.key_manager = km
    app.state.key_store = key_store
    app.state.run_mode = resolved_mode
    app.state.max_tasks_per_job = max_tasks_per_job

    def require_principal(
        authorization: Optional[str] = Header(default=None),
        x_api_key: Optional[str] = Header(default=None),
    ) -> AuthPrincipal:
        token: Optional[str] = None
        if authorization and authorization.lower().startswith("bearer "):
            token = authorization[7:].strip()
        elif x_api_key:
            token = x_api_key.strip()
        if not token:
            raise HTTPException(status_code=401, detail="Missing API key")
        principal = app.state.key_manager.authenticate(token)
        if not principal:
            raise HTTPException(status_code=401, detail="Invalid, expired, or disabled API key")
        if not limiter.check(principal.tenant_id):
            raise HTTPException(status_code=429, detail="Tenant rate limit exceeded")
        return principal

    def require_admin(principal: AuthPrincipal = Depends(require_principal)) -> AuthPrincipal:
        if principal.role != "admin":
            raise HTTPException(status_code=403, detail="Admin role required for global operational views")
        return principal

    @app.get("/health")
    def health() -> Dict[str, Any]:
        return {
            "status": "ok",
            "version": "1.0.0",
            "run_mode": app.state.run_mode,
            "simulation_enabled": app.state.router.allow_simulated_cloud,
        }

    @app.get("/ready")
    def ready() -> Any:
        snap = app.state.router.store.readiness_snapshot()
        snap["run_mode"] = app.state.run_mode
        if not snap["ready"]:
            return JSONResponse(status_code=503, content=snap)
        return snap

    # --- Tenant View Endpoints ---

    @app.get("/v1/providers")
    def list_providers(principal: AuthPrincipal = Depends(require_principal)) -> Dict[str, Any]:
        """Tenant View: sanitized capability catalog without exposing global concurrency or other tenants."""
        catalog = []
        for s in app.state.router.registry.list_specs(enabled_only=True):
            catalog.append({
                "id": s.id,
                "name": s.name,
                "tier": s.tier.value,
                "simulation": s.simulation,
                "effective_isolation": s.effective_isolation().value,
                "capabilities": s.capabilities.model_dump(),
                "region": s.region,
                "execution_differences": describe_execution_differences(s),
            })
        return {"tenant_id": principal.tenant_id, "providers": catalog}

    @app.get("/v1/metrics")
    def get_tenant_metrics(principal: AuthPrincipal = Depends(require_principal)) -> Dict[str, Any]:
        """Tenant View: strictly scoped to the authenticated tenant."""
        return app.state.router.metrics(tenant_id=principal.tenant_id)

    @app.get("/v1/cost")
    def get_tenant_cost(principal: AuthPrincipal = Depends(require_principal)) -> Dict[str, Any]:
        """Tenant View: strictly scoped to the authenticated tenant."""
        return app.state.router.store.cost_summary(tenant_id=principal.tenant_id)

    @app.get("/v1/pool/status")
    def pool_status(principal: AuthPrincipal = Depends(require_principal)) -> Dict[str, Any]:
        return app.state.router.warm_pool.stats(tenant_id=principal.tenant_id)

    def _sanitize_request_metadata(req: Optional[SandboxRequest]) -> Optional[SandboxRequest]:
        if req is None or not isinstance(req.metadata, dict):
            return req
        if not any(str(k).startswith("_") for k in req.metadata):
            return req
        cleaned = req.model_copy(deep=True)
        cleaned.metadata = {k: v for k, v in req.metadata.items() if not str(k).startswith("_")}
        return cleaned

    def _caller_sandbox_request(req: Optional[SandboxRequest], tenant_id: str) -> Optional[SandboxRequest]:
        """Fail-closed trust for REST callers.

        A REST caller supplies untrusted_code itself, so false or omitted is not
        evidence that the workload is trusted. Under restricted tenant egress
        (deny_all / allowlist) the request is treated as untrusted whatever the
        caller sent, so it only runs where the provider enforces egress. The
        caller's value is kept only when the operator configured unrestricted egress.
        """
        if req is None:
            req = SandboxRequest()
        if not req.untrusted_code and app.state.router.caller_egress_restricted(tenant_id):
            req = req.model_copy(deep=True)
            req.untrusted_code = True
        return req

    def _caller_batch_untrusted(tenant_id: str) -> bool:
        return app.state.router.caller_egress_restricted(tenant_id)

    @app.post("/v1/pool/prewarm")
    def pool_prewarm(
        payload: PrewarmPayload, principal: AuthPrincipal = Depends(require_principal)
    ) -> Dict[str, Any]:
        try:
            ids = app.state.router.warm_pool.prewarm(
                _caller_sandbox_request(_sanitize_request_metadata(payload.request), principal.tenant_id),
                count=payload.count,
                tenant_id=principal.tenant_id,
            )
            return {
                "tenant_id": principal.tenant_id,
                "warmed_sandbox_ids": ids,
                "pool": app.state.router.warm_pool.stats(tenant_id=principal.tenant_id),
            }
        except PolicyViolationError as exc:
            raise HTTPException(status_code=403, detail=redact_text(str(exc), max_len=300)) from exc
        except BudgetExceededError as exc:
            raise HTTPException(status_code=402, detail=redact_text(str(exc), max_len=300)) from exc
        except (NoEligibleProviderError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=redact_text(str(exc), max_len=300)) from exc

    @app.post("/v1/route/dry-run")
    def dry_run_route(
        req: SandboxRequest, principal: AuthPrincipal = Depends(require_principal)
    ) -> Dict[str, Any]:
        # Same tenant security policy as spawn (egress hard reject for untrusted).
        req = _caller_sandbox_request(req, principal.tenant_id)
        return app.state.router.explain_route(req, tenant_id=principal.tenant_id).model_dump(mode="json")

    @app.post("/v1/route/shadow")
    def shadow_route(
        payload: ShadowRoutePayload, principal: AuthPrincipal = Depends(require_principal)
    ) -> Dict[str, Any]:
        # Same caller trust rule as dry-run: restricted egress treats the caller as untrusted.
        req = _caller_sandbox_request(payload.request, principal.tenant_id)
        try:
            return app.state.router.shadow_route(
                req, payload.actual_provider_id, tenant_id=principal.tenant_id
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=redact_text(str(exc), max_len=300)) from exc
        except PolicyViolationError as exc:
            raise HTTPException(status_code=403, detail=redact_text(str(exc), max_len=300)) from exc

    @app.post("/v1/batch/plan")
    def plan_batch(
        req: BatchRequest, principal: AuthPrincipal = Depends(require_principal)
    ) -> Dict[str, Any]:
        total = sum(g.count for g in req.groups)
        if total > app.state.max_tasks_per_job:
            raise HTTPException(status_code=413, detail=f"Batch size {total} exceeds max limit {app.state.max_tasks_per_job}")
        try:
            if _caller_batch_untrusted(principal.tenant_id):
                enforced = app.state.router.apply_tenant_policy_to_batch(
                    req, tenant_id=principal.tenant_id, force_untrusted=True
                )
                plan = app.state.router.plan_batch(
                    enforced, tenant_id=principal.tenant_id, apply_tenant_policy=False
                )
            else:
                plan = app.state.router.plan_batch(req, tenant_id=principal.tenant_id)
            return plan.model_dump(mode="json")
        except PolicyViolationError as exc:
            raise HTTPException(status_code=403, detail=redact_text(str(exc), max_len=300)) from exc

    @app.post("/v1/jobs", status_code=202)
    def submit_job(
        req: BatchRequest, principal: AuthPrincipal = Depends(require_principal)
    ) -> Dict[str, Any]:
        total = sum(g.count for g in req.groups)
        if total > app.state.max_tasks_per_job:
            raise HTTPException(status_code=413, detail=f"Job size {total} exceeds max limit {app.state.max_tasks_per_job}")
        try:
            job = app.state.router.submit_job(req, tenant_id=principal.tenant_id, caller_controlled=True)
            return job.model_dump(mode="json")
        except PolicyViolationError as exc:
            raise HTTPException(status_code=403, detail=redact_text(str(exc), max_len=300)) from exc
        except BudgetExceededError as exc:
            raise HTTPException(status_code=402, detail=redact_text(str(exc), max_len=300)) from exc
        except NoEligibleProviderError as exc:
            raise HTTPException(status_code=503, detail=redact_text(str(exc), max_len=300)) from exc

    @app.get("/v1/jobs/{job_id}")
    def get_job(job_id: str, principal: AuthPrincipal = Depends(require_principal)) -> Dict[str, Any]:
        rec = app.state.router.get_job(job_id, tenant_id=principal.tenant_id)
        if not rec:
            # Distinguish 403 vs 404 only for existence check without leaking details
            exists = app.state.router.get_job(job_id)
            if exists:
                raise HTTPException(status_code=403, detail="Forbidden: job belongs to another tenant")
            raise HTTPException(status_code=404, detail="Job not found")
        return rec.model_dump(mode="json")

    @app.get("/v1/jobs/{job_id}/tasks")
    def list_job_tasks(
        job_id: str,
        status: Optional[TaskStatus] = Query(default=None),
        offset: int = Query(default=0, ge=0),
        limit: int = Query(default=50, ge=1, le=500),
        principal: AuthPrincipal = Depends(require_principal),
    ) -> Dict[str, Any]:
        rec = app.state.router.get_job(job_id, tenant_id=principal.tenant_id)
        if not rec:
            if app.state.router.get_job(job_id):
                raise HTTPException(status_code=403, detail="Forbidden")
            raise HTTPException(status_code=404, detail="Job not found")
        tasks = app.state.router.list_job_tasks(
            job_id=job_id, tenant_id=principal.tenant_id, status=status, offset=offset, limit=limit
        )
        return {
            "job_id": job_id,
            "offset": offset,
            "limit": limit,
            "count": len(tasks),
            "tasks": [t.model_dump(mode="json") for t in tasks],
        }

    @app.post("/v1/jobs/{job_id}/cancel")
    def cancel_job(job_id: str, principal: AuthPrincipal = Depends(require_principal)) -> Dict[str, Any]:
        rec = app.state.router.get_job(job_id, tenant_id=principal.tenant_id)
        if not rec:
            if app.state.router.get_job(job_id):
                raise HTTPException(status_code=403, detail="Forbidden")
            raise HTTPException(status_code=404, detail="Job not found")
        cancelled = app.state.router.cancel_job(job_id, tenant_id=principal.tenant_id)
        assert cancelled is not None
        return cancelled.model_dump(mode="json")

    @app.post("/v1/batch/execute")
    async def execute_batch(
        req: BatchRequest, principal: AuthPrincipal = Depends(require_principal)
    ) -> Dict[str, Any]:
        total = sum(g.count for g in req.groups)
        if total > app.state.max_tasks_per_job:
            raise HTTPException(status_code=413, detail=f"Batch size {total} exceeds max limit {app.state.max_tasks_per_job}")
        try:
            result = await app.state.router.execute_batch_async(
                req, tenant_id=principal.tenant_id, caller_controlled=True
            )
            return result.model_dump(mode="json")
        except PolicyViolationError as exc:
            raise HTTPException(status_code=403, detail=redact_text(str(exc), max_len=300)) from exc
        except BudgetExceededError as exc:
            raise HTTPException(status_code=402, detail=redact_text(str(exc), max_len=300)) from exc
        except NoEligibleProviderError as exc:
            raise HTTPException(status_code=503, detail=redact_text(str(exc), max_len=300)) from exc

    @app.post("/v1/sandboxes")
    def spawn_sandbox(
        req: SandboxRequest, principal: AuthPrincipal = Depends(require_principal)
    ) -> Dict[str, Any]:
        try:
            session = app.state.router.spawn(
                _caller_sandbox_request(_sanitize_request_metadata(req), principal.tenant_id),
                tenant_id=principal.tenant_id,
            )
            return session.record.model_dump(mode="json")
        except PolicyViolationError as exc:
            raise HTTPException(status_code=403, detail=redact_text(str(exc), max_len=300)) from exc
        except BudgetExceededError as exc:
            raise HTTPException(status_code=402, detail=redact_text(str(exc), max_len=300)) from exc
        except NoEligibleProviderError as exc:
            raise HTTPException(status_code=503, detail=redact_text(str(exc), max_len=300)) from exc

    @app.get("/v1/sandboxes")
    def list_sandboxes(
        state: Optional[SandboxState] = Query(default=None),
        principal: AuthPrincipal = Depends(require_principal),
    ) -> Dict[str, Any]:
        records = app.state.router.list_sandboxes(state=state, tenant_id=principal.tenant_id)
        return {"sandboxes": [r.model_dump(mode="json") for r in records]}

    @app.post("/v1/sandboxes/{sandbox_id}/exec")
    def exec_command(
        sandbox_id: str, payload: ExecPayload, principal: AuthPrincipal = Depends(require_principal)
    ) -> Dict[str, Any]:
        rec = app.state.router.store.get_sandbox(sandbox_id, tenant_id=principal.tenant_id)
        if not rec:
            if app.state.router.store.get_sandbox(sandbox_id):
                raise HTTPException(status_code=403, detail="Forbidden")
            raise HTTPException(status_code=404, detail="Sandbox not found")
        try:
            res = app.state.router.exec(
                sandbox_id, payload.command, timeout_sec=payload.timeout_sec, env_vars=payload.env_vars
            )
            return res.model_dump(mode="json")
        except PolicyViolationError as exc:
            raise HTTPException(status_code=403, detail=redact_text(str(exc), max_len=300)) from exc
        except AdapterError as exc:
            raw_secrets, redaction_unavailable = app.state.router._get_sandbox_redaction_state(sandbox_id)
            if redaction_unavailable:
                detail = "[REDACTED_ERROR: vault redaction key unavailable after master key rotation]"
            else:
                detail = redact_text(str(exc), max_len=300, extra_secrets=raw_secrets)
            raise HTTPException(status_code=400, detail=detail) from exc

    @app.post("/v1/sandboxes/{sandbox_id}/files")
    def upload_file(
        sandbox_id: str, payload: FileUploadPayload, principal: AuthPrincipal = Depends(require_principal)
    ) -> Dict[str, Any]:
        rec = app.state.router.store.get_sandbox(sandbox_id, tenant_id=principal.tenant_id)
        if not rec:
            if app.state.router.store.get_sandbox(sandbox_id):
                raise HTTPException(status_code=403, detail="Forbidden")
            raise HTTPException(status_code=404, detail="Sandbox not found")
        try:
            try:
                raw = base64.b64decode(payload.content_b64, validate=True)
            except (binascii.Error, ValueError) as exc:
                raise HTTPException(status_code=400, detail="content_b64 is not valid base64") from exc
            app.state.router.upload_file(sandbox_id, payload.path, raw)
            return {"status": "uploaded", "path": payload.path, "bytes": len(raw)}
        except AdapterError as exc:
            raise HTTPException(status_code=400, detail=redact_text(str(exc), max_len=300)) from exc

    @app.get("/v1/sandboxes/{sandbox_id}/files")
    def download_file(
        sandbox_id: str, path: str = Query(...), principal: AuthPrincipal = Depends(require_principal)
    ) -> Dict[str, Any]:
        rec = app.state.router.store.get_sandbox(sandbox_id, tenant_id=principal.tenant_id)
        if not rec:
            if app.state.router.store.get_sandbox(sandbox_id):
                raise HTTPException(status_code=403, detail="Forbidden")
            raise HTTPException(status_code=404, detail="Sandbox not found")
        try:
            raw = app.state.router.download_file(sandbox_id, path)
            return {"path": path, "content_b64": base64.b64encode(raw).decode("ascii")}
        except AdapterError as exc:
            raise HTTPException(status_code=404, detail=redact_text(str(exc), max_len=300)) from exc

    @app.post("/v1/sandboxes/{sandbox_id}/snapshot")
    def snapshot_sandbox(
        sandbox_id: str, payload: SnapshotPayload, principal: AuthPrincipal = Depends(require_principal)
    ) -> Dict[str, Any]:
        rec = app.state.router.store.get_sandbox(sandbox_id, tenant_id=principal.tenant_id)
        if not rec:
            if app.state.router.store.get_sandbox(sandbox_id):
                raise HTTPException(status_code=403, detail="Forbidden")
            raise HTTPException(status_code=404, detail="Sandbox not found")
        try:
            snap_id = app.state.router.snapshot(sandbox_id, name=payload.name)
            return {"sandbox_id": sandbox_id, "snapshot_id": snap_id}
        except (AdapterError, NotImplementedError) as exc:
            raise HTTPException(status_code=400, detail=redact_text(str(exc), max_len=300)) from exc

    @app.post("/v1/sandboxes/{sandbox_id}/pause")
    def pause_sandbox(
        sandbox_id: str, principal: AuthPrincipal = Depends(require_principal)
    ) -> Dict[str, Any]:
        rec = app.state.router.store.get_sandbox(sandbox_id, tenant_id=principal.tenant_id)
        if not rec:
            if app.state.router.store.get_sandbox(sandbox_id):
                raise HTTPException(status_code=403, detail="Forbidden")
            raise HTTPException(status_code=404, detail="Sandbox not found")
        try:
            updated = app.state.router.pause(sandbox_id)
            return updated.model_dump(mode="json")
        except (AdapterError, NotImplementedError) as exc:
            raise HTTPException(status_code=400, detail=redact_text(str(exc), max_len=300)) from exc

    @app.post("/v1/sandboxes/{sandbox_id}/resume")
    def resume_sandbox(
        sandbox_id: str, principal: AuthPrincipal = Depends(require_principal)
    ) -> Dict[str, Any]:
        rec = app.state.router.store.get_sandbox(sandbox_id, tenant_id=principal.tenant_id)
        if not rec:
            if app.state.router.store.get_sandbox(sandbox_id):
                raise HTTPException(status_code=403, detail="Forbidden")
            raise HTTPException(status_code=404, detail="Sandbox not found")
        try:
            updated = app.state.router.resume(sandbox_id)
            return updated.model_dump(mode="json")
        except PolicyViolationError as exc:
            raise HTTPException(status_code=403, detail=redact_text(str(exc), max_len=300)) from exc
        except (AdapterError, NotImplementedError) as exc:
            raise HTTPException(status_code=400, detail=redact_text(str(exc), max_len=300)) from exc

    @app.delete("/v1/sandboxes/{sandbox_id}")
    def terminate_sandbox(
        sandbox_id: str, principal: AuthPrincipal = Depends(require_principal)
    ) -> Dict[str, Any]:
        rec = app.state.router.store.get_sandbox(sandbox_id, tenant_id=principal.tenant_id)
        if not rec:
            if app.state.router.store.get_sandbox(sandbox_id):
                raise HTTPException(status_code=403, detail="Forbidden")
            raise HTTPException(status_code=404, detail="Sandbox not found")
        return app.state.router.terminate(sandbox_id).model_dump(mode="json")

    @app.get("/v1/audit")
    def list_audit(
        sandbox_id: Optional[str] = None,
        limit: int = 50,
        principal: AuthPrincipal = Depends(require_principal),
    ) -> Dict[str, Any]:
        events = app.state.router.list_audit_events(
            sandbox_id=sandbox_id, tenant_id=principal.tenant_id, limit=limit
        )
        return {
            "summary": app.state.router.store.cost_summary(tenant_id=principal.tenant_id),
            "events": [e.model_dump(mode="json") for e in events],
        }


    # --- v0.6 Workspaces & Stateful Agent Sessions ---

    @app.post("/v1/workspaces", status_code=201)
    def create_workspace(
        payload: CreateWorkspacePayload, principal: AuthPrincipal = Depends(require_principal)
    ) -> Dict[str, Any]:
        ws = app.state.router.sessions.create_workspace(
            tenant_id=principal.tenant_id,
            name=payload.name,
            project_id=payload.project_id,
            template_version=payload.template_version,
            git_repo=payload.git_repo,
            git_branch=payload.git_branch,
        )
        return ws.model_dump(mode="json")

    @app.get("/v1/workspaces")
    def list_workspaces(principal: AuthPrincipal = Depends(require_principal)) -> Dict[str, Any]:
        wss = app.state.router.sessions.list_workspaces(tenant_id=principal.tenant_id)
        return {"workspaces": [w.model_dump(mode="json") for w in wss]}

    @app.post("/v1/sessions", status_code=201)
    def create_session(
        payload: CreateSessionPayload, principal: AuthPrincipal = Depends(require_principal)
    ) -> Dict[str, Any]:
        try:
            sess = app.state.router.sessions.create_session(
                tenant_id=principal.tenant_id,
                workspace_id=payload.workspace_id,
                request=_caller_sandbox_request(_sanitize_request_metadata(payload.request), principal.tenant_id),
                max_idle_sec=payload.max_idle_sec,
                max_duration_sec=payload.max_duration_sec,
            )
            return sess.model_dump(mode="json")
        except BudgetExceededError as exc:
            raise HTTPException(status_code=402, detail=redact_text(str(exc), max_len=300)) from exc
        except PolicyViolationError as exc:
            raise HTTPException(status_code=403, detail=redact_text(str(exc), max_len=300)) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except NoEligibleProviderError as exc:
            raise HTTPException(status_code=503, detail=redact_text(str(exc), max_len=300)) from exc

    @app.get("/v1/sessions/{session_id}")
    def get_session(session_id: str, principal: AuthPrincipal = Depends(require_principal)) -> Dict[str, Any]:
        sess = app.state.router.sessions.get_session(session_id, tenant_id=principal.tenant_id)
        if not sess:
            if app.state.router.sessions.get_session(session_id):
                raise HTTPException(status_code=403, detail="Forbidden")
            raise HTTPException(status_code=404, detail="Session not found")
        return sess.model_dump(mode="json")

    @app.post("/v1/sessions/{session_id}/exec")
    def exec_session(
        session_id: str, payload: ExecPayload, principal: AuthPrincipal = Depends(require_principal)
    ) -> Dict[str, Any]:
        try:
            rec = app.state.router.sessions.exec_in_session(
                session_id=session_id,
                tenant_id=principal.tenant_id,
                command=payload.command,
                timeout_sec=payload.timeout_sec,
                env_vars=payload.env_vars,
            )
            return rec.model_dump(mode="json")
        except PolicyViolationError as exc:
            raise HTTPException(status_code=403, detail=redact_text(str(exc), max_len=300)) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/v1/sessions/{session_id}/pause")
    def pause_session(session_id: str, principal: AuthPrincipal = Depends(require_principal)) -> Dict[str, Any]:
        try:
            sess = app.state.router.sessions.pause_session(session_id, tenant_id=principal.tenant_id)
            return sess.model_dump(mode="json")
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except (RuntimeError, NotImplementedError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/v1/sessions/{session_id}/resume")
    def resume_session(session_id: str, principal: AuthPrincipal = Depends(require_principal)) -> Dict[str, Any]:
        try:
            sess = app.state.router.sessions.resume_session(session_id, tenant_id=principal.tenant_id)
            return sess.model_dump(mode="json")
        except PolicyViolationError as exc:
            raise HTTPException(status_code=403, detail=redact_text(str(exc), max_len=300)) from exc
        except BudgetExceededError as exc:
            raise HTTPException(status_code=402, detail=redact_text(str(exc), max_len=300)) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/v1/sessions/{session_id}/snapshot")
    def snapshot_session(
        session_id: str, payload: SnapshotPayload, principal: AuthPrincipal = Depends(require_principal)
    ) -> Dict[str, Any]:
        try:
            snap = app.state.router.sessions.snapshot_session(
                session_id, tenant_id=principal.tenant_id, name=payload.name
            )
            return snap.model_dump(mode="json")
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except (RuntimeError, NotImplementedError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/v1/sessions/{session_id}/artifacts", status_code=201)
    def record_artifact(
        session_id: str, payload: RecordArtifactPayload, principal: AuthPrincipal = Depends(require_principal)
    ) -> Dict[str, Any]:
        try:
            art = app.state.router.sessions.record_artifact(
                session_id, tenant_id=principal.tenant_id, name=payload.name, remote_path=payload.remote_path
            )
            return art.model_dump(mode="json")
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except (KeyError, RuntimeError, AdapterError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/v1/sessions/{session_id}/close")
    def close_session(
        session_id: str, payload: CloseSessionPayload, principal: AuthPrincipal = Depends(require_principal)
    ) -> Dict[str, Any]:
        try:
            sess = app.state.router.sessions.close_session(
                session_id, tenant_id=principal.tenant_id, archive_workspace=payload.archive_workspace
            )
            return sess.model_dump(mode="json")
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc


    # --- v0.8 Secret Vault, Policy Engine & Egress Governance ---

    @app.post("/v1/secrets", status_code=201)
    def put_secret(
        payload: PutSecretPayload, principal: AuthPrincipal = Depends(require_principal)
    ) -> Dict[str, Any]:
        if not payload.name.strip():
            raise HTTPException(status_code=400, detail="Secret name must not be empty")
        meta = app.state.router.vault.put_secret(
            tenant_id=principal.tenant_id,
            name=payload.name,
            value=payload.value,
            project_id=payload.project_id,
            workspace_id=payload.workspace_id,
            ttl_sec=payload.ttl_sec,
        )
        return meta.model_dump(mode="json")

    @app.get("/v1/secrets")
    def list_secrets(principal: AuthPrincipal = Depends(require_principal)) -> Dict[str, Any]:
        items = app.state.router.vault.list_secrets(tenant_id=principal.tenant_id)
        return {"secrets": [m.model_dump(mode="json") for m in items]}

    @app.post("/v1/secrets/{secret_id}/revoke")
    def revoke_secret(
        secret_id: str, principal: AuthPrincipal = Depends(require_principal)
    ) -> Dict[str, Any]:
        ok = app.state.router.vault.revoke_secret(tenant_id=principal.tenant_id, secret_id=secret_id)
        if not ok:
            raise HTTPException(status_code=404, detail="Secret not found")
        return {"secret_id": secret_id, "revoked": True}

    @app.get("/v1/policy/tenant")
    def get_tenant_policy(principal: AuthPrincipal = Depends(require_principal)) -> Dict[str, Any]:
        rule = app.state.router.policy.get_tenant_policy(principal.tenant_id)
        return rule.model_dump(mode="json")

    @app.put("/v1/policy/tenant")
    def set_tenant_policy(
        rule: TenantPolicyRule, principal: AuthPrincipal = Depends(require_admin)
    ) -> Dict[str, Any]:
        # Operator-only: a tenant key must not relax its own egress policy
        # (e.g. deny_all -> unrestricted) to escape restricted-egress enforcement.
        saved = app.state.router.policy.set_tenant_policy(principal.tenant_id, rule)
        return saved.model_dump(mode="json")

    @app.post("/v1/policy/evaluate")
    def evaluate_policy(
        req: SandboxRequest, principal: AuthPrincipal = Depends(require_principal)
    ) -> Dict[str, Any]:
        # Advisory evaluation applies the same task-type security as execution.
        # Applied here, not inside policy.evaluate, because submit_job uses policy
        # as a tenant-policy probe and applies the profile floor itself.
        from boxrouter.batch_optimizer import apply_untrusted_task_type_security

        dec = app.state.router.policy.evaluate(
            tenant_id=principal.tenant_id,
            request=apply_untrusted_task_type_security(_caller_sandbox_request(req, principal.tenant_id)),
        )
        return dec.model_dump(mode="json")

    @app.post("/v1/policy/egress/check")
    def check_egress(
        payload: EgressCheckPayload, principal: AuthPrincipal = Depends(require_principal)
    ) -> Dict[str, Any]:
        """Advisory egress policy evaluation only; does not intercept or block live network traffic."""
        pol = payload.policy or app.state.router.policy.get_tenant_policy(principal.tenant_id).default_egress
        dec = evaluate_egress(pol, payload.target_host, payload.target_port)
        if not dec.allowed:
            app.state.router.store.log_event(
                action="egress_check_denied",
                tenant_id=principal.tenant_id,
                status="denied",
                details={
                    "host": dec.target_host,
                    "port": dec.target_port,
                    "reason": dec.reason,
                    "advisory_only": True,
                },
            )
        out = dec.model_dump(mode="json")
        out["advisory_only"] = True
        out["enforced_on_network"] = False
        return out

    @app.get("/v1/audit/export")
    def export_audit(
        limit: int = Query(default=500, ge=1, le=5000),
        principal: AuthPrincipal = Depends(require_principal),
    ) -> Dict[str, Any]:
        events = app.state.router.list_audit_events(tenant_id=principal.tenant_id, limit=limit)
        return {
            "tenant_id": principal.tenant_id,
            "count": len(events),
            "immutable": True,
            "enforcement": "sqlite_append_only_triggers",
            "events": [e.model_dump(mode="json") for e in events],
        }

    # --- v0.9 FinOps, Cost Reconciliation, Budgets & Data-Driven Routing ---

    @app.get("/v1/finops/dashboard")
    def finops_dashboard(principal: AuthPrincipal = Depends(require_principal)) -> Dict[str, Any]:
        scope_tid = None if principal.role == "admin" else principal.tenant_id
        return app.state.router.finops.dashboard(tenant_id=scope_tid)

    @app.post("/v1/finops/usage/import")
    def finops_import_usage(
        payload: UsageImportPayload, principal: AuthPrincipal = Depends(require_admin)
    ) -> Dict[str, Any]:
        # Usage imports reconcile provider billing across all tenants, so they are admin-only.
        if payload.adapter_format.lower() not in ("e2b", "e2b_cloud", "daytona", "daytona_cloud", "csv", "generic_csv", "generic"):
            raise HTTPException(
                status_code=400,
                detail=f"Unknown adapter_format '{payload.adapter_format}'; expected e2b, daytona, or csv",
            )
        return app.state.router.finops.import_provider_usage(
            adapter_format=payload.adapter_format,
            payload=payload.payload,
            record_kind=payload.record_kind,
            tolerance_usd=payload.tolerance_usd,
            tolerance_pct=payload.tolerance_pct,
        )

    @app.get("/v1/finops/discrepancies")
    def finops_discrepancies(
        status: Optional[str] = None, principal: AuthPrincipal = Depends(require_principal)
    ) -> Dict[str, Any]:
        scope_tid = None if principal.role == "admin" else principal.tenant_id
        items = app.state.router.finops.list_discrepancies(tenant_id=scope_tid, status=status)
        return {"count": len(items), "discrepancies": items}

    @app.post("/v1/finops/budgets", status_code=201)
    def finops_set_budget(
        payload: SetBudgetPayload, principal: AuthPrincipal = Depends(require_principal)
    ) -> Dict[str, Any]:
        for field in (
            "daily_limit_usd",
            "monthly_limit_usd",
            "max_concurrent",
            "max_duration_sec",
            "max_gpu_hours_daily",
            "max_daily_tasks",
        ):
            value = getattr(payload, field)
            if value is not None and value < 0:
                raise HTTPException(status_code=400, detail=f"{field} must be >= 0")
        rule = app.state.router.finops.set_budget(
            tenant_id=principal.tenant_id,
            project_id=payload.project_id,
            agent_id=payload.agent_id,
            provider_id=payload.provider_id,
            daily_limit_usd=payload.daily_limit_usd,
            monthly_limit_usd=payload.monthly_limit_usd,
            max_concurrent=payload.max_concurrent,
            max_duration_sec=payload.max_duration_sec,
            max_gpu_hours_daily=payload.max_gpu_hours_daily,
            max_daily_tasks=payload.max_daily_tasks,
            over_budget_action=payload.over_budget_action,
        )
        return rule.model_dump(mode="json")

    @app.post("/v1/finops/budgets/check")
    def finops_check_budget(
        payload: BudgetCheckPayload, principal: AuthPrincipal = Depends(require_principal)
    ) -> Dict[str, Any]:
        res = app.state.router.finops.check_budget(
            tenant_id=principal.tenant_id,
            estimated_cost_usd=payload.estimated_cost_usd,
            project_id=payload.project_id,
            agent_id=payload.agent_id,
            provider_id=payload.provider_id,
            duration_sec=payload.duration_sec,
        )
        return res.model_dump(mode="json")

    @app.get("/v1/finops/routing-report")
    def finops_routing_report(principal: AuthPrincipal = Depends(require_admin)) -> Dict[str, Any]:
        return app.state.router.finops.routing_optimization_report()

    # --- Admin View Endpoints (Global Operational State & Key Lifecycle) ---

    @app.get("/v1/slo")
    def get_slo(principal: AuthPrincipal = Depends(require_admin)) -> Dict[str, Any]:
        return slo_snapshot(app.state.router)

    @app.get("/v1/admin/doctor")
    def admin_doctor(admin: AuthPrincipal = Depends(require_admin)) -> Dict[str, Any]:
        return run_doctor(app.state.router)

    @app.get("/v1/admin/metrics")
    def admin_metrics(admin: AuthPrincipal = Depends(require_admin)) -> Dict[str, Any]:
        return app.state.router.metrics(tenant_id=None)

    @app.get("/v1/admin/providers")
    def admin_providers(admin: AuthPrincipal = Depends(require_admin)) -> Dict[str, Any]:
        return {"providers": app.state.router.registry.snapshot_status()}

    @app.get("/v1/admin/cost")
    def admin_cost(admin: AuthPrincipal = Depends(require_admin)) -> Dict[str, Any]:
        return app.state.router.store.cost_summary(tenant_id=None)

    @app.get("/v1/admin/keys")
    def admin_list_keys(admin: AuthPrincipal = Depends(require_admin)) -> Dict[str, Any]:
        return {"keys": app.state.key_manager.list_keys()}

    @app.post("/v1/admin/keys", status_code=201)
    def admin_create_key(
        payload: CreateKeyPayload, admin: AuthPrincipal = Depends(require_admin)
    ) -> Dict[str, Any]:
        if payload.role not in ("tenant", "admin"):
            raise HTTPException(status_code=400, detail="role must be 'tenant' or 'admin'")
        if not payload.tenant_id.strip():
            raise HTTPException(status_code=400, detail="tenant_id must not be empty")
        raw_key, rec = app.state.key_manager.create_key(
            tenant_id=payload.tenant_id, role=payload.role, ttl_sec=payload.ttl_sec
        )
        return {"api_key": raw_key, "key_id": rec.key_id, "tenant_id": rec.tenant_id, "role": rec.role}

    @app.post("/v1/admin/keys/{key_id}/rotate")
    def admin_rotate_key(
        key_id: str, payload: RotateKeyPayload, admin: AuthPrincipal = Depends(require_admin)
    ) -> Dict[str, Any]:
        try:
            raw_key, rec = app.state.key_manager.rotate_key(key_id, grace_period_sec=payload.grace_period_sec)
            return {
                "api_key": raw_key,
                "key_id": rec.key_id,
                "rotated_from": key_id,
                "grace_period_sec": payload.grace_period_sec,
            }
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post("/v1/admin/keys/{key_id}/disable")
    def admin_disable_key(key_id: str, admin: AuthPrincipal = Depends(require_admin)) -> Dict[str, Any]:
        ok = app.state.key_manager.disable_key(key_id)
        if not ok:
            raise HTTPException(status_code=404, detail="Key not found")
        return {"key_id": key_id, "enabled": False}


    # --- Environment Profiles / Environment Contract ---

    @app.post("/v1/profiles", status_code=201)
    def save_environment_profile(
        profile: EnvironmentProfile, principal: AuthPrincipal = Depends(require_principal)
    ) -> Dict[str, Any]:
        saved = app.state.router.profiles.save_profile(principal.tenant_id, profile)
        return saved.model_dump(mode="json")

    @app.get("/v1/profiles")
    def list_environment_profiles(principal: AuthPrincipal = Depends(require_principal)) -> Dict[str, Any]:
        items = app.state.router.profiles.list_profiles(principal.tenant_id)
        return {"profiles": [p.model_dump(mode="json") for p in items]}

    @app.get("/v1/profiles/{profile_id}")
    def get_environment_profile(
        profile_id: str, principal: AuthPrincipal = Depends(require_principal)
    ) -> Dict[str, Any]:
        prof = app.state.router.profiles.get_profile(principal.tenant_id, profile_id)
        if not prof:
            raise HTTPException(status_code=404, detail="Environment profile not found")
        return prof.model_dump(mode="json")

    @app.delete("/v1/profiles/{profile_id}")
    def delete_environment_profile(
        profile_id: str, principal: AuthPrincipal = Depends(require_principal)
    ) -> Dict[str, Any]:
        ok = app.state.router.profiles.delete_profile(principal.tenant_id, profile_id)
        if not ok:
            raise HTTPException(status_code=404, detail="Environment profile not found")
        return {"profile_id": profile_id, "deleted": True}

    @app.post("/v1/profiles/{profile_id}/compile")
    def compile_environment_profile(
        profile_id: str,
        payload: Optional[ProfileCompilePayload] = None,
        principal: AuthPrincipal = Depends(require_principal),
    ) -> Dict[str, Any]:
        prof = app.state.router.profiles.get_profile(principal.tenant_id, profile_id)
        if not prof:
            raise HTTPException(status_code=404, detail="Environment profile not found")
        provider_ids = payload.provider_ids if payload else None
        # Same caller trust rule as spawn and conformance, so compile does not
        # report a profile compatible that spawn would refuse.
        if app.state.router.caller_egress_restricted(principal.tenant_id) and not prof.untrusted_code:
            prof = prof.model_copy(update={"untrusted_code": True})
        try:
            compiled = app.state.router.profiles.compile_all(
                prof, tenant_id=principal.tenant_id, provider_ids=provider_ids
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=f"Unknown provider: {exc}") from exc
        return {
            "profile_id": prof.profile_id,
            "version": prof.version,
            "providers": [c.model_dump(mode="json") for c in compiled],
        }

    @app.post("/v1/profiles/{profile_id}/spawn")
    def spawn_from_environment_profile(
        profile_id: str,
        payload: Optional[ProfileSpawnPayload] = None,
        principal: AuthPrincipal = Depends(require_principal),
    ) -> Dict[str, Any]:
        prof = app.state.router.profiles.get_profile(principal.tenant_id, profile_id)
        if not prof:
            raise HTTPException(status_code=404, detail="Environment profile not found")
        overrides = payload.overrides if payload else None
        req = app.state.router.profiles.to_sandbox_request(prof, overrides=overrides)
        try:
            sbx = app.state.router.spawn(_caller_sandbox_request(req, principal.tenant_id), tenant_id=principal.tenant_id)
            return sbx.record.model_dump(mode="json")
        except PolicyViolationError as exc:
            raise HTTPException(status_code=403, detail=redact_text(str(exc), max_len=300)) from exc
        except BudgetExceededError as exc:
            raise HTTPException(status_code=402, detail=redact_text(str(exc), max_len=300)) from exc
        except NoEligibleProviderError as exc:
            raise HTTPException(status_code=503, detail=redact_text(str(exc), max_len=300)) from exc

    @app.post("/v1/profiles/{profile_id}/conformance")
    def conformance_environment_profile(
        profile_id: str,
        payload: ProfileConformancePayload,
        principal: AuthPrincipal = Depends(require_principal),
    ) -> Dict[str, Any]:
        prof = app.state.router.profiles.get_profile(principal.tenant_id, profile_id)
        if not prof:
            raise HTTPException(status_code=404, detail="Environment profile not found")
        # REST callers cannot prove a workload is trusted. Under restricted egress,
        # conformance must not spawn the profile as trusted code.
        if app.state.router.caller_egress_restricted(principal.tenant_id) and not prof.untrusted_code:
            prof = prof.model_copy(update={"untrusted_code": True})
        try:
            return app.state.router.profiles.check_conformance(
                prof, payload.provider_id, tenant_id=principal.tenant_id
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=f"Unknown provider: {exc}") from exc

    # --- Tenant BYOK Provider Credentials ---

    @app.post("/v1/byok/credentials", status_code=201)
    def save_byok_credential(
        payload: BYOKCredentialPayload, principal: AuthPrincipal = Depends(require_principal)
    ) -> Dict[str, Any]:
        try:
            app.state.router.registry.get_spec(payload.provider_id.strip().lower())
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=f"Unknown provider: {payload.provider_id}") from exc
        try:
            return app.state.router.vault.put_provider_credential(
                tenant_id=principal.tenant_id,
                provider_id=payload.provider_id,
                api_key=payload.api_key,
                api_secret=payload.api_secret,
                created_by=principal.key_id,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/v1/byok/credentials")
    def list_byok_credentials(principal: AuthPrincipal = Depends(require_principal)) -> Dict[str, Any]:
        return {"credentials": app.state.router.vault.list_provider_credentials(principal.tenant_id)}

    @app.delete("/v1/byok/credentials/{provider_id}")
    def revoke_byok_credential(
        provider_id: str, principal: AuthPrincipal = Depends(require_principal)
    ) -> Dict[str, Any]:
        ok = app.state.router.vault.revoke_provider_credential(principal.tenant_id, provider_id)
        if not ok:
            raise HTTPException(status_code=404, detail="BYOK credential not found")
        return {"provider_id": provider_id.strip().lower(), "revoked": True}

    return app


app = create_app()
