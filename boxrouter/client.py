from __future__ import annotations

import os

import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from boxrouter.adapters import AdapterError, ProviderAdapter, create_adapter
from contextlib import contextmanager
from typing import Iterator
from boxrouter.adapters.cloud import BaseCloudAdapter, bind_byok_credentials
from boxrouter.adapters.local import LocalProcessAdapter
from boxrouter.async_engine import AsyncConcurrencyEngine
from boxrouter.batch_optimizer import BatchCostOptimizer
from boxrouter.governance import GovernanceStore, TTLReaper
from boxrouter.instance_liveness import InstanceRegistration, worker_instance_id
from boxrouter.models import (
    AuditEvent,
    NoEligibleProviderError,
    BatchExecutionResult,
    BatchPlan,
    BatchRequest,
    CostSource,
    ExecResult,
    IsolationLevel,
    JobRecord,
    ProviderSpec,
    RouteDecision,
    SandboxRecord,
    SandboxRequest,
    PoolState,
    SandboxState,
    TaskRecord,
    TaskStatus,
)
from boxrouter.pool import WarmSandboxPool
from boxrouter.task_transfer import bound_task_reservation, planned_resume_sandbox_id
from boxrouter.spawn_marker import bind_spawn_marker, marker_for_planned_sandbox
from boxrouter.registry import ProviderRegistry
from boxrouter.router import WorkloadAwareRouter
from boxrouter.scheduler import DurableScheduler
from boxrouter.sessions import SessionManager
from boxrouter.vault import SecretVault
from boxrouter.policy import PolicyEngine, PolicyViolationError
from boxrouter.profiles import EnvironmentProfileManager
from boxrouter.finops import BudgetExceededError, FinOpsEngine, OverBudgetAction
from boxrouter.security import redact_text


class SandboxSession:
    """Context-managed handle to a live BoxRouter sandbox."""

    def __init__(self, router: "BoxRouter", record: SandboxRecord) -> None:
        self._router = router
        self.record = record
        self._closed = False

    @property
    def sandbox_id(self) -> str:
        return self.record.sandbox_id

    @property
    def provider_id(self) -> str:
        return self.record.provider_id

    def exec(
        self,
        command: str,
        timeout_sec: int = 120,
        env_vars: Optional[Dict[str, str]] = None,
    ) -> ExecResult:
        return self._router.exec(self.sandbox_id, command, timeout_sec=timeout_sec, env_vars=env_vars)

    def upload_file(self, remote_path: str, content: bytes | str) -> None:
        raw = content.encode("utf-8") if isinstance(content, str) else content
        self._router.upload_file(self.sandbox_id, remote_path, raw)

    def download_file(self, remote_path: str) -> bytes:
        return self._router.download_file(self.sandbox_id, remote_path)

    def pause(self) -> SandboxRecord:
        self.record = self._router.pause(self.sandbox_id)
        return self.record

    def resume(self) -> SandboxRecord:
        self.record = self._router.resume(self.sandbox_id)
        return self.record

    def snapshot(self, name: Optional[str] = None) -> str:
        return self._router.snapshot(self.sandbox_id, name=name)

    def terminate(self, reason: str = "client_terminated") -> SandboxRecord:
        if not self._closed:
            self.record = self._router.terminate(self.sandbox_id, reason=reason)
            self._closed = True
        return self.record

    def __enter__(self) -> "SandboxSession":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.terminate(reason="context_exit")


class BoxRouter:
    """
    BoxRouter v0.5 — Secure & Executable Control Plane.

    - Tenant- & workspace-isolated WarmSandboxPool with verifiable cleanup.
    - Explicit API / Worker / All-in-one run modes with worker heartbeats.
    - SQL-level tenant isolation across Jobs, Tasks, Sandboxes, Pool, Audit & Metrics.
    """

    def __init__(
        self,
        catalog_path: Optional[Path] = None,
        db_path: str = ":memory:",
        allow_simulated_cloud: bool = False,
        enable_ttl_reaper: bool = True,
        reaper_interval_sec: float = 5.0,
        providers: Optional[List[ProviderSpec]] = None,
        num_workers: int = 8,
        start_background_workers: bool = False,
        owner_id: Optional[str] = None,
        database_url: Optional[str] = None,
    ) -> None:
        self.owner_id = owner_id or f"node_{uuid.uuid4().hex[:8]}"
        self.store = GovernanceStore(db_path=db_path, database_url=database_url)
        try:
            self.allow_simulated_cloud = allow_simulated_cloud
            self.registry = ProviderRegistry(
                catalog_path=catalog_path,
                providers=providers,
                store=self.store,
                owner_id=self.owner_id,
                allow_simulated_cloud=allow_simulated_cloud,
            )
            self.finops = FinOpsEngine(self)
            self.router = WorkloadAwareRouter(self.registry, finops=self.finops)
            self.batch_optimizer = BatchCostOptimizer(self.registry)
            self._adapters: Dict[str, ProviderAdapter] = {}
            self._sandbox_secrets: Dict[str, List[str]] = {}
            self._lock = threading.RLock()
            # Sandboxes created by this BoxRouter instance. close() only shuts down these
            # (plus pool sandboxes leased by this instance), so one process exiting does not
            # terminate sandboxes that other processes sharing the database still use.
            self._owned_sandbox_ids: set = set()

            for spec in self.registry.list_specs():
                self._adapters[spec.id] = create_adapter(spec, allow_simulated_cloud=allow_simulated_cloud)

            self.warm_pool = WarmSandboxPool(self, owner_id=self.owner_id)
            # Register this instance so later processes can tell whether it is still alive.
            self._instance_registration = InstanceRegistration(self.store, self.owner_id)
            try:
                self._instance_registration.register()
            except Exception:
                pass
            self.scheduler = DurableScheduler(self, num_workers=num_workers, worker_prefix=self.owner_id)
            self.sessions = SessionManager(self)
            # Clean spawn markers left by a process that died hard (os._exit / SIGKILL) during
            # a local spawn. Only intents older than the default 60 s threshold are considered,
            # and recorded live sandboxes are never touched.
            try:
                self.recover_unrecorded_spawn_intents()
            except Exception:
                pass
            self.vault = SecretVault(self)
            self.policy = PolicyEngine(self)
            self.profiles = EnvironmentProfileManager(self)
            self.concurrency_engine = AsyncConcurrencyEngine(self, max_global_concurrency=num_workers)

            self.reaper = TTLReaper(
                store=self.store,
                terminate_fn=lambda sid, reason: self.terminate(sid, reason=reason),
                interval_sec=reaper_interval_sec,
            )
            if enable_ttl_reaper:
                self.reaper.start()
            # Terminate sandboxes left running by an instance whose process has died
            # (crash, SIGKILL). Sandboxes owned or leased by a live process are kept.
            try:
                self.cleanup_abandoned_sandboxes()
            except Exception:
                pass
            if start_background_workers:
                self.scheduler.recover_on_startup()
                self.scheduler.start_workers()
        except BaseException:
            # Construction failed (for example the production vault refused the
            # master key). Close the database opened above instead of leaking it.
            try:
                self.store.close()
            except Exception:
                pass
            raise

    def register_adapter(self, provider_id: str, adapter: ProviderAdapter) -> None:
        with self._lock:
            self._adapters[provider_id] = adapter

    def explain_route(self, request: SandboxRequest, tenant_id: str = "default") -> RouteDecision:
        """Advisory route that applies the same tenant security policy as spawn.

        Untrusted work (including task_type=untrusted_code_eval) is held to the
        tenant egress mode: deny_all / allowlist rejects providers that do not
        declare supports_egress_policy; unrestricted does not.
        """
        from boxrouter.batch_optimizer import apply_untrusted_task_type_security

        secured = apply_untrusted_task_type_security(request)
        secured = secured.model_copy(deep=True)
        secured.metadata = dict(secured.metadata or {})
        secured.metadata["boxrouter_named_providers"] = list(request.allow_providers or [])
        pol = self.policy.evaluate(tenant_id=tenant_id, request=secured)
        effective = secured.model_copy(deep=True)
        effective.allow_providers = list(pol.allowed_providers)
        if pol.allowed:
            effective.min_isolation = pol.enforced_min_isolation
        return self.router.route(effective)

    def shadow_route(
        self,
        request: SandboxRequest,
        actual_provider_id: str,
        tenant_id: str = "default",
    ) -> Dict[str, Any]:
        """Compare the router recommendation with the provider actually used.

        Shadow routing does not provision a sandbox and does not change the
        provider that already ran. Costs are estimates from declared billing
        bases, not measured cloud invoices.
        """
        actual = (actual_provider_id or "").strip()
        if not actual:
            raise ValueError("actual_provider_id is required")
        try:
            self.registry.get_spec(actual)
        except Exception as exc:
            raise ValueError("unknown actual_provider_id: %s" % actual) from exc
        decision = self.explain_route(request, tenant_id=tenant_id)
        by_id = {c.provider_id: c for c in decision.candidates}
        actual_cand = by_id.get(actual)
        recommended = decision.selected_provider
        rec_cand = by_id.get(recommended) if recommended else None
        actual_cost = None if actual_cand is None else actual_cand.total_cost_usd
        rec_cost = None if rec_cand is None else rec_cand.total_cost_usd
        delta = None
        if actual_cost is not None and rec_cost is not None:
            delta = round(float(actual_cost) - float(rec_cost), 8)
        actual_eligible = bool(actual_cand and actual_cand.passed_hard_filters)
        result = {
            "mode": "shadow",
            "executed": False,
            "measured": False,
            "cost_evidence": "estimated_declared",
            "actual_provider_id": actual,
            "recommended_provider_id": recommended,
            "recommendation_matches_actual": recommended == actual,
            "actual_provider_eligible": actual_eligible,
            "actual_provider_exclusion": None if actual_eligible or actual_cand is None else list(actual_cand.rejection_reasons),
            "estimated_cost_actual_usd": actual_cost,
            "estimated_cost_recommended_usd": rec_cost,
            "estimated_delta_usd": delta,
            "selection_rule": decision.selection_rule,
            "decision": decision.model_dump(mode="json"),
        }
        self.store.log_event(
            action="shadow_route",
            tenant_id=tenant_id,
            provider_id=recommended,
            status="ok",
            details={
                "actual_provider_id": actual,
                "recommended_provider_id": recommended,
                "executed": False,
                "measured": False,
                "cost_evidence": "estimated_declared",
                "estimated_delta_usd": delta,
            },
        )
        return result

    def caller_egress_restricted(self, tenant_id: str) -> bool:
        """True when the tenant's egress policy is restricted (deny_all / allowlist).

        Caller-facing entry points (REST, MCP) cannot prove that a request is
        trusted, so under restricted egress they treat it as untrusted code.
        """
        from boxrouter.policy import EgressMode

        mode = self.policy.get_tenant_policy(tenant_id).default_egress.mode
        return mode in (EgressMode.DENY_ALL, EgressMode.ALLOWLIST)

    def apply_tenant_policy_to_batch(
        self, request: BatchRequest, tenant_id: str = "default", force_untrusted: bool = False
    ) -> BatchRequest:
        """Apply tenant policy (including egress hard reject) to each batch group.

        Matches submit_job: untrusted task types set untrusted_code so restricted
        egress rejects providers that cannot enforce it. Groups with no eligible
        provider get allow_providers=[] and stay unallocated (mixed jobs).
        """
        from boxrouter.batch_optimizer import TASK_PROFILES, raise_isolation_floor
        from boxrouter.models import ISOLATION_RANK
        from boxrouter.policy import PolicyViolationError

        enforced_request = request.model_copy(deep=True)
        for group in enforced_request.groups:
            prof = TASK_PROFILES[group.task_type]
            profile_min = raise_isolation_floor(prof.min_isolation, group.min_isolation)
            probe_min = group.min_isolation if group.min_isolation is not None else IsolationLevel.PROCESS
            group_req = SandboxRequest(
                task_type=group.task_type,
                vcpu=group.vcpu or 1,
                ram_gb=group.ram_gb or 1.0,
                gpu=group.gpu,
                image=group.image,
                timeout_sec=max(10, group.avg_active_sec + group.avg_idle_sec),
                min_isolation=probe_min,
                privacy_zone=group.privacy_zone,
                workspace_id=group.workspace_id,
                allow_providers=group.allow_providers,
                deny_providers=list(group.deny_providers),
                untrusted_code=prof.untrusted_code or force_untrusted,
            )
            try:
                pol_dec = self.policy.enforce(tenant_id=tenant_id, request=group_req)
            except PolicyViolationError as exc:
                dec = getattr(exc, "policy_decision", None)
                only_no_provider = bool(
                    dec is not None
                    and dec.denial_reasons == ["no_provider_satisfies_security_policy"]
                )
                if not only_no_provider:
                    raise
                group.allow_providers = []
                group.min_isolation = profile_min
                continue
            group.allow_providers = list(pol_dec.allowed_providers)
            enforced = pol_dec.enforced_min_isolation
            group.min_isolation = (
                enforced
                if ISOLATION_RANK[enforced] >= ISOLATION_RANK[profile_min]
                else profile_min
            )
        return enforced_request

    def plan_batch(
        self,
        request: BatchRequest,
        allow_queued_overflow: bool = True,
        tenant_id: str = "default",
        apply_tenant_policy: bool = True,
    ) -> BatchPlan:
        """Plan a batch. By default applies tenant policy so untrusted groups agree with spawn."""
        req = self.apply_tenant_policy_to_batch(request, tenant_id=tenant_id) if apply_tenant_policy else request
        restricted: Optional[bool] = None
        if apply_tenant_policy:
            from boxrouter.policy import EgressMode

            mode = self.policy.get_tenant_policy(tenant_id).default_egress.mode
            restricted = mode in (EgressMode.DENY_ALL, EgressMode.ALLOWLIST)
        return self.batch_optimizer.plan_batch(
            req, allow_queued_overflow=allow_queued_overflow, tenant_egress_restricted=restricted
        )

    def submit_job(
        self,
        request: BatchRequest,
        tenant_id: str = "default",
        trace_id: Optional[str] = None,
        caller_controlled: bool = False,
    ) -> JobRecord:
        return self.scheduler.submit_job(
            request, tenant_id=tenant_id, trace_id=trace_id, caller_controlled=caller_controlled
        )

    def get_job(self, job_id: str, tenant_id: Optional[str] = None) -> Optional[JobRecord]:
        return self.store.get_job(job_id, tenant_id=tenant_id)

    def list_job_tasks(
        self,
        job_id: str,
        tenant_id: Optional[str] = None,
        status: Optional[TaskStatus] = None,
        offset: int = 0,
        limit: int = 50,
    ) -> List[TaskRecord]:
        return self.store.list_tasks(
            job_id=job_id, tenant_id=tenant_id, status=status, offset=offset, limit=limit
        )

    def cancel_job(self, job_id: str, tenant_id: Optional[str] = None) -> Optional[JobRecord]:
        rec = self.store.cancel_job(job_id, tenant_id=tenant_id)
        if rec:
            self.finops.release_job_budget_reservations(job_id)
            self.store.log_event(action="job_cancelled", job_id=job_id, tenant_id=rec.tenant_id)
        return rec

    async def execute_batch_async(
        self,
        request: BatchRequest,
        use_warm_pool: bool = True,
        tenant_id: str = "default",
        caller_controlled: bool = False,
    ) -> BatchExecutionResult:
        return await self.concurrency_engine.execute_batch_async(
            request, use_warm_pool=use_warm_pool, tenant_id=tenant_id, caller_controlled=caller_controlled
        )

    def execute_batch(
        self, request: BatchRequest, use_warm_pool: bool = True, tenant_id: str = "default"
    ) -> BatchExecutionResult:
        job = self.submit_job(request, tenant_id=tenant_id)
        return self.scheduler.run_job_to_completion(job.job_id, use_warm_pool=use_warm_pool)

    def metrics(self, tenant_id: Optional[str] = None) -> Dict[str, Any]:
        snap = self.store.metrics_snapshot(tenant_id=tenant_id)
        snap["warm_pool"] = self.warm_pool.stats(tenant_id=tenant_id)
        if tenant_id is None:
            snap["providers"] = self.registry.snapshot_status()
        return snap

    @contextmanager
    def _provider_credentials_context(self, tenant_id: str, provider_id: str) -> Iterator[List[str]]:
        """Bind tenant BYOK provider credentials (if configured) for a single adapter call."""
        creds = self.vault.resolve_provider_credentials(tenant_id, provider_id)
        if not creds:
            yield []
            return
        secrets_list = [v for v in (creds.get("api_key"), creds.get("api_secret")) if v]
        with bind_byok_credentials(
            provider_id, creds["api_key"], creds.get("api_secret")
        ):
            yield secrets_list

    def _submit_batch_with_credentials(
        self, tenant_id: str, provider_id: str, adapter: ProviderAdapter, req: SandboxRequest, commands: List[str]
    ) -> List[ExecResult]:
        """Run a native batch under the tenant's BYOK credentials, redacting them."""
        if not isinstance(adapter, BaseCloudAdapter):
            return adapter.submit_batch(req, commands)
        with self._provider_credentials_context(tenant_id, provider_id) as byok_secrets:
            if not byok_secrets:
                return adapter.submit_batch(req, commands)
            try:
                results = adapter.submit_batch(req, commands)
            except Exception as exc:
                safe = redact_text(str(exc), extra_secrets=byok_secrets)
                try:
                    redacted: Exception = exc.__class__(safe)
                except Exception:
                    redacted = AdapterError(safe)
                raise redacted from None
        return [
            r.model_copy(update={
                "stdout": redact_text(r.stdout, extra_secrets=byok_secrets) if r.stdout else r.stdout,
                "stderr": redact_text(r.stderr, extra_secrets=byok_secrets) if r.stderr else r.stderr,
            })
            for r in results
        ]

    def _release_attempt_reservation(self, budget_res_id: Optional[str], task_res_id: Optional[str]) -> None:
        """Release the budget reservation taken for one spawn attempt.

        If the attempt transferred the task's own submit_job reservation in place
        (budget_res_id == task_res_id), the reservation is kept so the queued task does not
        lose its slot before a retry; only its in-flight concurrency count is reset.
        """
        if not budget_res_id:
            return
        if task_res_id and budget_res_id == task_res_id:
            self.finops.mark_reservation_not_executing(budget_res_id)
            return
        self.finops.release_budget_reservation(budget_res_id)

    def spawn(
        self,
        request: Optional[SandboxRequest] = None,
        tenant_id: str = "default",
        **kwargs: Any,
    ) -> SandboxSession:
        # T-3: reservation transfer is not part of the public signature. Legacy keyword
        # arguments are dropped here and never trigger a transfer.
        kwargs.pop("_task_reservation_id", None)
        kwargs.pop("_task_job_id", None)
        req = request or SandboxRequest(**kwargs)
        _bound = bound_task_reservation()
        _task_reservation_id = _bound[0] if _bound else None
        _task_job_id = _bound[1] if _bound else None

        # Align with batch security: task_type=untrusted_code_eval implies untrusted
        # and the profile isolation floor (caller may raise, not lower).
        from boxrouter.batch_optimizer import apply_task_type_security

        req = apply_task_type_security(req)
        req = req.model_copy(deep=True)
        req.metadata = dict(req.metadata or {})
        req.metadata["boxrouter_named_providers"] = list(req.allow_providers or [])

        # 1. Enforce persisted tenant policy BEFORE routing, capacity reservation, or execution
        policy_dec = self.policy.enforce(tenant_id=tenant_id, request=req)
        effective_req = req.model_copy(deep=True)
        effective_req.allow_providers = list(policy_dec.allowed_providers)
        effective_req.min_isolation = policy_dec.enforced_min_isolation

        decision = self.router.route(effective_req)
        if not decision.selected_provider:
            self.store.log_event(
                action="route_failed",
                tenant_id=tenant_id,
                status="error",
                details={
                    "workload": effective_req.workload.value,
                    "candidates": [c.model_dump() for c in decision.candidates],
                },
            )
            rejections = "; ".join(
                f"{c.provider_id}: {', '.join(c.rejection_reasons)}"
                for c in decision.candidates
                if c.rejection_reasons
            )
            message = (
                f"No eligible provider found for workload={effective_req.workload.value}, "
                f"isolation>={effective_req.min_isolation.value}, privacy={effective_req.privacy_zone.value}"
            )
            if rejections:
                message += f" ({rejections})"
            raise NoEligibleProviderError(message, decision=decision)

        attempt_order = [decision.selected_provider] + decision.fallback_chain
        candidate_map = {c.provider_id: c for c in decision.candidates}

        # 2. Enforce FinOps budget BEFORE reserving capacity or spawning any sandbox
        # A task executing an already reserved job passes its own reservation via the
        # internal _task_reservation_id argument (never via caller-controlled metadata, S-1)
        # so the pre-checks do not count that slot against itself (R-1).
        pre_task_res_id = _task_reservation_id
        primary_cand = candidate_map[decision.selected_provider]
        est_gpu_hours = (effective_req.timeout_sec / 3600.0) if effective_req.gpu else 0.0
        budget_res = self.finops.check_budget(
            tenant_id=tenant_id,
            estimated_cost_usd=primary_cand.estimated_cost_usd,
            project_id=effective_req.project_id,
            agent_id=effective_req.agent_id,
            provider_id=decision.selected_provider,
            duration_sec=effective_req.timeout_sec,
            task_count=1,
            gpu_hours=est_gpu_hours,
            exclude_reservation_id=pre_task_res_id,
        )
        if not budget_res.allowed:
            action = budget_res.action
            if action == OverBudgetAction.SWITCH_CHEAPER_PROVIDER.value:
                cheaper_order = sorted(
                    attempt_order, key=lambda p: candidate_map[p].effective_cost_usd
                )
                eligible_cheaper = [
                    p
                    for p in cheaper_order
                    if self.finops.check_budget(
                        tenant_id=tenant_id,
                        estimated_cost_usd=candidate_map[p].estimated_cost_usd,
                        project_id=effective_req.project_id,
                        agent_id=effective_req.agent_id,
                        provider_id=p,
                        duration_sec=effective_req.timeout_sec,
                        task_count=1,
                        gpu_hours=est_gpu_hours,
                        exclude_reservation_id=pre_task_res_id,
                    ).allowed
                ]
                if eligible_cheaper:
                    attempt_order = eligible_cheaper
                    self.store.log_event(
                        action="budget_switched_provider",
                        tenant_id=tenant_id,
                        details={
                            "original_provider": decision.selected_provider,
                            "selected_candidates": eligible_cheaper,
                            "reasons": budget_res.reasons,
                        },
                    )
                else:
                    self.store.log_event(
                        action="budget_rejected",
                        tenant_id=tenant_id,
                        status="denied",
                        details={"action": action, "reasons": budget_res.reasons},
                    )
                    raise BudgetExceededError(
                        f"Budget exceeded ({action}): {'; '.join(budget_res.reasons)}",
                        result=budget_res,
                        action=action,
                    )
            elif action == OverBudgetAction.DOWNGRADE.value:
                downgraded_req = effective_req.model_copy(deep=True)
                downgraded_req.vcpu = 1
                downgraded_req.ram_gb = min(downgraded_req.ram_gb, 0.5)
                downgraded_req.gpu = None
                self.policy.enforce(tenant_id=tenant_id, request=downgraded_req)
                dg_decision = self.router.route(downgraded_req)
                dg_order = (
                    [dg_decision.selected_provider] + dg_decision.fallback_chain
                    if dg_decision.selected_provider
                    else []
                )
                dg_map = {c.provider_id: c for c in dg_decision.candidates}
                dg_eligible = [
                    p
                    for p in sorted(dg_order, key=lambda pid_: dg_map[pid_].effective_cost_usd)
                    if self.finops.check_budget(
                        tenant_id=tenant_id,
                        estimated_cost_usd=dg_map[p].estimated_cost_usd,
                        project_id=downgraded_req.project_id,
                        agent_id=downgraded_req.agent_id,
                        provider_id=p,
                        duration_sec=downgraded_req.timeout_sec,
                        exclude_reservation_id=pre_task_res_id,
                    ).allowed
                ]
                if dg_eligible:
                    effective_req = downgraded_req
                    decision = dg_decision
                    candidate_map = dg_map
                    attempt_order = dg_eligible
                    self.store.log_event(
                        action="budget_downgraded",
                        tenant_id=tenant_id,
                        details={
                            "downgraded_vcpu": effective_req.vcpu,
                            "downgraded_ram_gb": effective_req.ram_gb,
                            "selected_candidates": dg_eligible,
                            "reasons": budget_res.reasons,
                        },
                    )
                else:
                    self.store.log_event(
                        action="budget_rejected",
                        tenant_id=tenant_id,
                        status="denied",
                        details={"action": action, "reasons": budget_res.reasons},
                    )
                    raise BudgetExceededError(
                        f"Budget exceeded ({action}): {'; '.join(budget_res.reasons)}",
                        result=budget_res,
                        action=action,
                    )
            else:
                self.store.log_event(
                    action="budget_rejected",
                    tenant_id=tenant_id,
                    status="denied",
                    details={"action": action, "reasons": budget_res.reasons},
                )
                raise BudgetExceededError(
                    f"Budget exceeded ({action}): {'; '.join(budget_res.reasons)}",
                    result=budget_res,
                    action=action,
                )

        req = effective_req
        req_gpu_hours = (req.timeout_sec / 3600.0) if req.gpu else 0.0
        errors: List[str] = []
        last_budget_rejection = None
        non_budget_failures = 0

        for pid in attempt_order:
            cand = candidate_map[pid]
            spec = self.registry.get_spec(pid)
            adapter = self._adapters[pid]

            # Atomically check and reserve FinOps budget to prevent concurrent TOCTOU bypasses
            task_res_id = _task_reservation_id
            cand_budget, budget_res_id = self.finops.reserve_budget(
                tenant_id=tenant_id,
                estimated_cost_usd=cand.estimated_cost_usd,
                project_id=req.project_id,
                agent_id=req.agent_id,
                provider_id=pid,
                duration_sec=req.timeout_sec,
                task_count=1,
                gpu_hours=req_gpu_hours,
                ttl_sec=max(60, req.timeout_sec + 30),
                # Transfer the task's own submit_job reservation (bres_tsk_{task_id}) in place
                # instead of inserting a second reservation next to it (R-1 double reservation).
                transfer_reservation_id=task_res_id,
                transfer_job_id=_task_job_id,
            )
            if not cand_budget.allowed:
                last_budget_rejection = cand_budget
                errors.append(f"{pid}: budget exceeded ({'; '.join(cand_budget.reasons)})")
                continue

            lease_id = None
            try:
                lease_id = self.registry.reserve_capacity(
                    pid, cand.estimated_cost_usd, cand.uses_free_tier, ttl_sec=max(60, req.timeout_sec + 30)
                )
            except BaseException:
                self._release_attempt_reservation(budget_res_id, task_res_id)
                raise
            if not lease_id:
                self._release_attempt_reservation(budget_res_id, task_res_id)
                non_budget_failures += 1
                errors.append(f"{pid}: capacity reservation raced/full")
                continue

            t0 = time.perf_counter()
            raw_secrets: List[str] = []
            lease_bound = False
            saved_sandbox_id: Optional[str] = None
            spawn_marker = None
            planned_for_marker = None
            try:
                spawn_req = req
                from boxrouter.profiles import apply_selected_provider_template
                spawn_req = apply_selected_provider_template(spawn_req, pid, spec.adapter)
                if spawn_req.image != req.image:
                    pinned = self.policy.get_tenant_policy(tenant_id).require_pinned_image_digest
                    if pinned and "@sha256:" not in spawn_req.image:
                        raise ValueError(
                            "unpinned_image_digest_rejected(%s)" % spawn_req.image
                        )
                if req.secret_refs:
                    resolved_env, raw_secrets = self.vault.resolve_for_execution(
                        tenant_id, req.secret_refs, workspace_id=req.workspace_id
                    )
                    spawn_req = spawn_req.model_copy(deep=True)
                    spawn_req.env_vars = {**spawn_req.env_vars, **resolved_env}
                # Pre-allocate the control-plane sandbox id and persist a provider-side marker
                # BEFORE adapter.spawn for local-directory backed providers (covering ordinary
                # spawn, warm-pool creation, and session-resume rebuilds).
                resume_planned = planned_resume_sandbox_id()
                planned_for_marker = resume_planned or f"sbx_{uuid.uuid4().hex[:12]}"
                spawn_marker = self._prepare_spawn_marker(
                    pid, adapter, planned_for_marker, resume=(resume_planned is not None)
                )
                with self._provider_credentials_context(tenant_id, pid) as byok_secrets:
                    if byok_secrets:
                        raw_secrets = list(raw_secrets) + byok_secrets
                    spawn_req = spawn_req.model_copy(deep=True)
                spawn_req.metadata = dict(spawn_req.metadata or {})
                spawn_req.metadata["boxrouter_egress_mode"] = self.policy.get_tenant_policy(tenant_id).default_egress.mode.value
                with bind_spawn_marker(spawn_marker):
                        native_id = adapter.spawn(spawn_req)
                cold_start_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                self.registry.record_success(pid, cold_start_ms=cold_start_ms)
                tt_label = req.task_type.value if req.task_type else req.workload.value
                self.finops.record_telemetry(
                    provider_id=pid,
                    task_type=tt_label,
                    cold_start_ms=cold_start_ms,
                    cost_usd=cand.effective_cost_usd,
                    succeeded=True,
                )

                now = datetime.now(timezone.utc)
                sandbox_id = planned_for_marker
                if raw_secrets:
                    with self._lock:
                        self._sandbox_secrets[sandbox_id] = list(raw_secrets)
                    self.vault.store_sandbox_redaction_secrets(sandbox_id, tenant_id, raw_secrets)
                self.store.bind_lease_sandbox(lease_id, sandbox_id)
                lease_bound = True

                meta = dict(req.metadata or {})
                meta["boxrouter_untrusted_code"] = bool(req.untrusted_code)
                if req.task_type is not None:
                    meta["boxrouter_task_type"] = req.task_type.value
                record = SandboxRecord(
                    sandbox_id=sandbox_id,
                    tenant_id=tenant_id,
                    workspace_id=req.workspace_id,
                    provider_id=pid,
                    provider_sandbox_id=native_id,
                    state=SandboxState.RUNNING,
                    workload=req.workload,
                    vcpu=req.vcpu,
                    ram_gb=req.ram_gb,
                    gpu=req.gpu,
                    image=spawn_req.image,
                    isolation=spec.effective_isolation(),
                    privacy_zone=req.privacy_zone,
                    timeout_sec=req.timeout_sec,
                    enforces_timeout=spec.capabilities.supports_native_ttl,
                    reserved_cost_usd=cand.estimated_cost_usd,
                    cost_source=CostSource.ESTIMATED_ONLY,
                    uses_free_tier=cand.uses_free_tier,
                    created_at=now,
                    expires_at=now + timedelta(seconds=req.timeout_sec),
                    route_decision=decision,
                    metadata=meta,
                )
                # Record the id before the write commits: if save_sandbox commits and then
                # raises (or a BaseException lands between the commit and the next line),
                # the failure handlers below still know which recorded sandbox to clean up.
                saved_sandbox_id = sandbox_id
                self.store.save_sandbox(record)
                with self._lock:
                    self._owned_sandbox_ids.add(sandbox_id)
                try:
                    self._instance_registration.record_sandbox_owner(sandbox_id)
                except Exception:
                    pass
                if spawn_marker:
                    # The sandbox row now carries the provider id; the intent is no longer needed.
                    try:
                        with self.store._lock:
                            self.store._conn.execute(
                                "DELETE FROM spawn_provider_intents WHERE provider_marker = ?",
                                (spawn_marker,),
                            )
                    except Exception:
                        pass
                self.finops.record_execution_cost(
                    tenant_id=tenant_id,
                    provider_id=pid,
                    estimated_cost_usd=cand.estimated_cost_usd,
                    runtime_calculated_cost_usd=cand.effective_cost_usd,
                    provider_resource_id=native_id,
                    sandbox_id=sandbox_id,
                    project_id=req.project_id,
                    agent_id=req.agent_id,
                    task_type=req.task_type.value if req.task_type else req.workload.value,
                    duration_sec=max(1.0, cold_start_ms / 1000.0),
                    vcpu=req.vcpu,
                    gpu_hours=req_gpu_hours,
                    # Release the reservations this cost replaces atomically with the insert.
                    release_reservation_ids=[budget_res_id, task_res_id],
                )
                budget_res_id = None
                self.store.log_event(
                    action="spawn",
                    tenant_id=tenant_id,
                    sandbox_id=sandbox_id,
                    provider_id=pid,
                    status="ok",
                    latency_ms=cold_start_ms,
                    cost_usd=cand.effective_cost_usd,
                    details={
                        "workspace_id": req.workspace_id,
                        "burst_triggered": decision.burst_triggered,
                        "burst_reason": decision.burst_reason,
                        "uses_free_tier": cand.uses_free_tier,
                        "simulation": spec.simulation,
                        "effective_isolation": spec.effective_isolation().value,
                        "failover_attempts": len(errors),
                    },
                )
                return SandboxSession(self, record)
            except Exception as exc:
                if saved_sandbox_id:
                    # Leftover 1: an exception after save_sandbox committed (e.g. in
                    # record_execution_cost or log_event) must not leave an orphaned sandbox.
                    try:
                        self.terminate(saved_sandbox_id, reason="spawn_post_save_failed")
                    except Exception:
                        pass
                if spawn_marker and planned_for_marker:
                    # adapter.spawn (or a later step before save_sandbox) failed in this process:
                    # remove the marker directory if no sandbox row was recorded for it.
                    # If the sandbox row was recorded, drop the now-useless intent row instead.
                    self.discard_unrecorded_spawn_marker(planned_for_marker)
                    self._drop_intent_for_recorded_sandbox(planned_for_marker)
                non_budget_failures += 1
                self._release_attempt_reservation(budget_res_id, task_res_id)
                budget_res_id = None
                if not lease_bound:
                    self.registry.release_capacity(
                        pid, cand.estimated_cost_usd, 0.0, cand.uses_free_tier, lease_id=lease_id
                    )
                safe_err = redact_text(str(exc), extra_secrets=raw_secrets)
                self.registry.record_failure(pid, safe_err)
                tt_label = req.task_type.value if req.task_type else req.workload.value
                self.finops.record_telemetry(
                    provider_id=pid,
                    task_type=tt_label,
                    cold_start_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                    cost_usd=0.0,
                    succeeded=False,
                )
                errors.append(f"{pid}: {safe_err}")
                self.store.log_event(
                    action="spawn_failover",
                    tenant_id=tenant_id,
                    provider_id=pid,
                    status="error",
                    details={"error": safe_err},
                    extra_secrets=raw_secrets,
                )
            except BaseException:
                if saved_sandbox_id:
                    # Leftover 1: BaseException after save_sandbox committed must also clean up
                    # the recorded sandbox so it does not become an orphan.
                    try:
                        self.terminate(saved_sandbox_id, reason="spawn_post_save_failed")
                    except Exception:
                        pass
                if spawn_marker and planned_for_marker:
                    # KeyboardInterrupt/SystemExit after adapter.spawn returned and before
                    # save_sandbox: remove the unrecorded marker now. If the sandbox row was
                    # recorded, drop the now-useless intent row instead.
                    try:
                        self.discard_unrecorded_spawn_marker(planned_for_marker)
                        self._drop_intent_for_recorded_sandbox(planned_for_marker)
                    except Exception:
                        pass
                self._release_attempt_reservation(budget_res_id, task_res_id)
                budget_res_id = None
                if not lease_bound:
                    self.registry.release_capacity(
                        pid, cand.estimated_cost_usd, 0.0, cand.uses_free_tier, lease_id=lease_id
                    )
                raise

        if non_budget_failures == 0 and last_budget_rejection is not None:
            self.store.log_event(
                action="budget_rejected",
                tenant_id=tenant_id,
                status="denied",
                details={
                    "action": last_budget_rejection.action,
                    "reasons": last_budget_rejection.reasons,
                },
            )
            raise BudgetExceededError(
                f"Budget exceeded ({last_budget_rejection.action}): {'; '.join(last_budget_rejection.reasons)}",
                result=last_budget_rejection,
                action=last_budget_rejection.action,
            )

        raise NoEligibleProviderError(
            "All candidate providers failed during spawn: " + "; ".join(errors),
            decision=decision,
        )

    def _require_record(self, sandbox_id: str) -> SandboxRecord:
        rec = self.store.get_sandbox(sandbox_id)
        if not rec:
            raise KeyError(f"Sandbox '{sandbox_id}' not found")
        return rec

    def _get_sandbox_redaction_state(self, sandbox_id: str) -> tuple[List[str], bool]:
        with self._lock:
            raw_secrets = list(self._sandbox_secrets.get(sandbox_id, ()))
        if raw_secrets:
            return raw_secrets, False
        persisted_secrets, undecryptable = self.vault.load_sandbox_redaction_state(sandbox_id)
        if persisted_secrets:
            with self._lock:
                self._sandbox_secrets[sandbox_id] = list(persisted_secrets)
            return persisted_secrets, False
        return [], undecryptable

    # ------------------------------------------------------------------
    # Egress classification of admitted sandboxes / sessions
    # ------------------------------------------------------------------
    def _finops_task_types_for_sandboxes(self, sandbox_ids: List[Optional[str]]) -> List[str]:
        ids = [s for s in sandbox_ids if s]
        if not ids:
            return []
        marks = ",".join("?" for _ in ids)
        try:
            with self.store._lock:
                rows = self.store._conn.execute(
                    f"SELECT task_type FROM finops_cost_records WHERE sandbox_id IN ({marks})",
                    tuple(ids),
                ).fetchall()
        except Exception:
            return []
        out: List[str] = []
        for row in rows:
            try:
                out.append(str(row["task_type"]))
            except Exception:
                out.append(str(row[0]))
        return out

    @staticmethod
    def _route_decision_has_untrusted_evidence(rec: Optional[SandboxRecord]) -> bool:
        """True if the persisted RouteDecision proves the sandbox was routed with untrusted_code=True.

        WorkloadAwareRouter._evaluate_candidate appends 'untrusted_code_policy_rejected'
        only when request.untrusted_code is True (for providers that cannot run untrusted
        code, such as local_process and docker_local). Trusted requests never emit this
        reason, so it reliably distinguishes legacy bare-flag untrusted_code=True rows.
        """
        if rec is None or rec.route_decision is None:
            return False
        rd = rec.route_decision
        for reasons in (getattr(rd, "excluded", None) or {}).values():
            if "untrusted_code_policy_rejected" in (reasons or []):
                return True
        for cand in getattr(rd, "candidates", None) or []:
            if "untrusted_code_policy_rejected" in (getattr(cand, "rejection_reasons", None) or []):
                return True
        return False

    def _session_audit_sandbox_ids(self, session_id: Optional[str]) -> List[str]:
        """Recover original sandbox_id(s) for a session from audit_events.

        When a legacy session was paused via snapshot_rebuild, agent_sessions.sandbox_id
        was cleared to None; session_created audit events still link session_id to its
        original sandbox_id.
        """
        if not session_id:
            return []
        import json as _json

        try:
            with self.store._lock:
                rows = self.store._conn.execute(
                    "SELECT sandbox_id, details_json FROM audit_events "
                    "WHERE action = 'session_created' AND sandbox_id IS NOT NULL "
                    "AND details_json LIKE ?",
                    (f"%{session_id}%",),
                ).fetchall()
        except Exception:
            return []
        out: List[str] = []
        for row in rows:
            try:
                details = _json.loads(row["details_json"] or "{}")
            except Exception:
                continue
            if isinstance(details, dict) and details.get("session_id") == session_id:
                sid = row["sandbox_id"]
                if sid and sid not in out:
                    out.append(str(sid))
        return out

    def _session_rows_for_sandbox(self, sandbox_id: str) -> List[Dict[str, Any]]:
        """Sessions that use this sandbox (current, or a snapshot-rebuild target)."""
        try:
            with self.store._lock:
                cols = self.store._conn.columns("agent_sessions")
                if "resume_sandbox_id" in cols:
                    rows = self.store._conn.execute(
                        "SELECT * FROM agent_sessions WHERE sandbox_id = ? OR resume_sandbox_id = ?",
                        (sandbox_id, sandbox_id),
                    ).fetchall()
                else:
                    rows = self.store._conn.execute(
                        "SELECT * FROM agent_sessions WHERE sandbox_id = ?", (sandbox_id,)
                    ).fetchall()
                return [{k: row[k] for k in row.keys()} for row in rows]
        except Exception:
            return []

    def classify_sandbox_untrusted(self, rec: SandboxRecord) -> bool:
        """Whether an admitted sandbox runs untrusted code.

        Evidence, in order:
        - sandbox metadata written at spawn (ff080d5 and later);
        - the owning session's persisted task_type / untrusted_code (ff080d5 and later);
        - the sandbox's persisted route_decision ('untrusted_code_policy_rejected' in
          excluded / candidate rejection_reasons, emitted only when untrusted_code=True,
          covering legacy bare-flag untrusted_code=True rows);
        - finops_cost_records.task_type recorded against the sandbox id at spawn
          (available for sandboxes created before ff080d5; untrusted_code_eval is
          reliable evidence).
        Without evidence the sandbox is not classified as untrusted.
        """
        meta = rec.metadata or {}
        if "boxrouter_untrusted_code" in meta or "boxrouter_task_type" in meta:
            return bool(meta.get("boxrouter_untrusted_code")) or meta.get("boxrouter_task_type") == "untrusted_code_eval"
        sbx_ids: List[Optional[str]] = [rec.sandbox_id]
        for srow in self._session_rows_for_sandbox(rec.sandbox_id):
            tt = srow.get("task_type")
            flag = srow.get("untrusted_code")
            if tt == "untrusted_code_eval" or (flag is not None and bool(flag)):
                return True
            if tt is not None or flag is not None:
                # Session created on ff080d5+ and recorded as trusted.
                return False
            sbx_ids.extend([srow.get("sandbox_id"), srow.get("resume_sandbox_id")])
        if self._route_decision_has_untrusted_evidence(rec):
            return True
        return "untrusted_code_eval" in self._finops_task_types_for_sandboxes(sbx_ids)

    def classify_session_untrusted(self, sess: Any) -> bool:
        """Whether a session runs untrusted code (see classify_sandbox_untrusted)."""
        if sess.untrusted_code is not None or sess.task_type is not None:
            if bool(sess.untrusted_code):
                return True
            from boxrouter.models import TaskType

            return sess.task_type == TaskType.UNTRUSTED_CODE_EVAL
        sbx_ids: List[Optional[str]] = []
        for cand_id in [sess.sandbox_id] + self._session_audit_sandbox_ids(getattr(sess, "session_id", None)):
            if cand_id and cand_id not in sbx_ids:
                sbx_ids.append(cand_id)
        if getattr(sess, "session_id", None):
            try:
                with self.store._lock:
                    cols = self.store._conn.columns("agent_sessions")
                    if "resume_sandbox_id" in cols:
                        row = self.store._conn.execute(
                            "SELECT resume_sandbox_id FROM agent_sessions WHERE session_id = ?",
                            (sess.session_id,),
                        ).fetchone()
                        if row and row["resume_sandbox_id"] and row["resume_sandbox_id"] not in sbx_ids:
                            sbx_ids.append(row["resume_sandbox_id"])
            except Exception:
                pass
        for srow in self._session_rows_for_sandbox(sess.sandbox_id) if sess.sandbox_id else []:
            rsid = srow.get("resume_sandbox_id")
            if rsid and rsid not in sbx_ids:
                sbx_ids.append(rsid)
        for sid in sbx_ids:
            if not sid:
                continue
            rec = self.store.get_sandbox(sid)
            if rec is None:
                continue
            meta = rec.metadata or {}
            if "boxrouter_untrusted_code" in meta or "boxrouter_task_type" in meta:
                return bool(meta.get("boxrouter_untrusted_code")) or meta.get("boxrouter_task_type") == "untrusted_code_eval"
            if self._route_decision_has_untrusted_evidence(rec):
                return True
        return "untrusted_code_eval" in self._finops_task_types_for_sandboxes(sbx_ids)

    def _egress_refusal_reason(self, tenant_id: str, provider_id: str, pol: Any) -> bool:
        reasons = (getattr(pol, "rejected_providers", None) or {}).get(provider_id, [])
        return "egress_policy_not_enforced_by_provider" in reasons

    def _stop_refused_untrusted_sandbox(self, rec: SandboxRecord) -> None:
        """Stop an untrusted sandbox refused by current tenant egress.

        Terminates only this sandbox so code already running inside it stops,
        and marks it so upload/download stay blocked. Other sandboxes are untouched.
        """
        try:
            fresh = self.store.get_sandbox(rec.sandbox_id) or rec
            meta = dict(fresh.metadata or {})
            if not meta.get("boxrouter_egress_blocked"):
                meta["boxrouter_egress_blocked"] = True
                fresh.metadata = meta
                self.store.save_sandbox(fresh)
        except Exception:
            pass
        try:
            self.terminate(rec.sandbox_id, reason="egress_policy_refused")
        except Exception:
            pass
        self.store.log_event(
            action="egress_policy_refused",
            tenant_id=rec.tenant_id,
            sandbox_id=rec.sandbox_id,
            provider_id=rec.provider_id,
            status="denied",
            details={"reason": "egress_policy_not_enforced_by_provider", "stopped": True},
        )

    def _enforce_sandbox_egress(self, rec: SandboxRecord) -> None:
        """Refuse (and stop) an untrusted sandbox if current tenant egress cannot be enforced."""
        meta = rec.metadata or {}
        if meta.get("boxrouter_egress_blocked"):
            raise PolicyViolationError(
                f"Sandbox '{rec.sandbox_id}' was stopped: current tenant egress policy cannot be enforced by provider '{rec.provider_id}'"
            )
        if not self.classify_sandbox_untrusted(rec):
            return
        from boxrouter.batch_optimizer import apply_task_type_security
        from boxrouter.models import TaskType

        check_req = apply_task_type_security(
            SandboxRequest(
                task_type=TaskType.UNTRUSTED_CODE_EVAL,
                untrusted_code=True,
                vcpu=rec.vcpu,
                ram_gb=rec.ram_gb,
                gpu=rec.gpu,
                image=rec.image,
                workspace_id=rec.workspace_id,
                allow_providers=[rec.provider_id],
                min_isolation=rec.isolation,
                privacy_zone=rec.privacy_zone,
            )
        )
        try:
            pol = self.policy.enforce(tenant_id=rec.tenant_id, request=check_req)
            refused = rec.provider_id not in pol.allowed_providers
        except PolicyViolationError as exc:
            pol = exc.policy_decision
            refused = True
            exc_saved = exc
        else:
            exc_saved = None
        if refused:
            if self._egress_refusal_reason(rec.tenant_id, rec.provider_id, pol):
                self._stop_refused_untrusted_sandbox(rec)
            if exc_saved is not None:
                raise exc_saved
            raise PolicyViolationError(
                f"Provider '{rec.provider_id}' is not allowed by current tenant policy",
                policy_decision=pol,
            )

    def exec(
        self,
        sandbox_id: str,
        command: str,
        timeout_sec: int = 120,
        env_vars: Optional[Dict[str, str]] = None,
    ) -> ExecResult:
        rec = self._require_record(sandbox_id)
        if rec.state != SandboxState.RUNNING:
            raise AdapterError(f"Sandbox '{sandbox_id}' is in state '{rec.state.value}', not running")
        # Re-check current tenant egress for untrusted sandboxes (policy may have
        # tightened since spawn). Legacy sandboxes are classified from session
        # columns or finops task_type evidence; without evidence they are not refused.
        self._enforce_sandbox_egress(rec)
        rule = self.policy.get_tenant_policy(rec.tenant_id)
        if timeout_sec > rule.max_timeout_sec:
            self.store.log_event(
                action="policy_denied",
                tenant_id=rec.tenant_id,
                sandbox_id=sandbox_id,
                provider_id=rec.provider_id,
                status="denied",
                details={"reason": f"exec_timeout_exceeds_policy({timeout_sec}>{rule.max_timeout_sec})"},
            )
            raise PolicyViolationError(
                f"Exec timeout {timeout_sec}s exceeds tenant policy max_timeout_sec={rule.max_timeout_sec}s"
            )
        raw_secrets, redaction_unavailable = self._get_sandbox_redaction_state(sandbox_id)
        adapter = self._adapters[rec.provider_id]
        try:
            with self._provider_credentials_context(rec.tenant_id, rec.provider_id) as byok_secrets:
                if byok_secrets:
                    raw_secrets = list(raw_secrets) + byok_secrets
                result = adapter.exec(rec.provider_sandbox_id, command, timeout_sec=timeout_sec, env_vars=env_vars)
        except Exception as exc:
            if redaction_unavailable:
                safe_err = "[REDACTED_ERROR: vault redaction key unavailable after master key rotation]"
                self.store.log_event(
                    action="redaction_key_unavailable",
                    tenant_id=rec.tenant_id,
                    sandbox_id=sandbox_id,
                    provider_id=rec.provider_id,
                    status="warning",
                    details={"reason": "sandbox_secret_redactions_undecryptable_after_key_rotation", "phase": "exec_error"},
                )
            else:
                safe_err = redact_text(str(exc), extra_secrets=raw_secrets)
            if isinstance(exc, AdapterError):
                raise AdapterError(safe_err) from None
            try:
                redacted_exc = exc.__class__(safe_err)
            except Exception:
                redacted_exc = RuntimeError(safe_err)
            raise redacted_exc from None

        if redaction_unavailable:
            self.store.log_event(
                action="redaction_key_unavailable",
                tenant_id=rec.tenant_id,
                sandbox_id=sandbox_id,
                provider_id=rec.provider_id,
                status="warning",
                details={"reason": "sandbox_secret_redactions_undecryptable_after_key_rotation", "phase": "exec_output"},
            )
            marker = "[REDACTED_OUTPUT: vault redaction key unavailable after master key rotation]"
            result = result.model_copy(
                update={
                    "stdout": marker if result.stdout else "",
                    "stderr": marker if result.stderr else "",
                }
            )
        elif raw_secrets:
            result = result.model_copy(
                update={
                    "stdout": redact_text(result.stdout, extra_secrets=raw_secrets),
                    "stderr": redact_text(result.stderr, extra_secrets=raw_secrets),
                }
            )
        self.store.log_event(
            action="exec",
            tenant_id=rec.tenant_id,
            sandbox_id=sandbox_id,
            provider_id=rec.provider_id,
            status="ok" if result.exit_code == 0 else ("timed_out" if result.exit_code == 124 else "nonzero_exit"),
            latency_ms=result.duration_ms,
            details={
                "command": (
                    "[REDACTED_COMMAND: vault redaction key unavailable]"
                    if redaction_unavailable
                    else redact_text(command[:200], extra_secrets=raw_secrets)
                ),
                "exit_code": result.exit_code,
            },
            extra_secrets=raw_secrets,
        )
        return result

    def _refuse_implicit_resume(self, rec: SandboxRecord) -> None:
        # Reconnecting to a paused E2B sandbox resumes it; only resume() may do that.
        from boxrouter.adapters.cloud import E2BAdapter

        adapter = self._adapters[rec.provider_id]
        if rec.state == SandboxState.PAUSED and isinstance(adapter, E2BAdapter):
            with adapter._lock:
                cached = rec.provider_sandbox_id in adapter._sdk_handles
            if not cached and not rec.provider_sandbox_id.startswith("sim_"):
                raise AdapterError(f"Sandbox '{rec.sandbox_id}' is paused; resume it first")

    def upload_file(self, sandbox_id: str, remote_path: str, content: bytes) -> None:
        rec = self._require_record(sandbox_id)
        self._enforce_sandbox_egress(rec)
        self._refuse_implicit_resume(rec)
        with self._provider_credentials_context(rec.tenant_id, rec.provider_id):
            self._adapters[rec.provider_id].upload_file(rec.provider_sandbox_id, remote_path, content)
        self.store.log_event(
            action="upload_file",
            tenant_id=rec.tenant_id,
            sandbox_id=sandbox_id,
            provider_id=rec.provider_id,
            details={"path": remote_path, "bytes": len(content)},
        )

    def download_file(self, sandbox_id: str, remote_path: str) -> bytes:
        rec = self._require_record(sandbox_id)
        self._enforce_sandbox_egress(rec)
        self._refuse_implicit_resume(rec)
        with self._provider_credentials_context(rec.tenant_id, rec.provider_id):
            data = self._adapters[rec.provider_id].download_file(rec.provider_sandbox_id, remote_path)
        self.store.log_event(
            action="download_file",
            tenant_id=rec.tenant_id,
            sandbox_id=sandbox_id,
            provider_id=rec.provider_id,
            details={"path": remote_path, "bytes": len(data)},
        )
        return data

    def pause(self, sandbox_id: str) -> SandboxRecord:
        rec = self._require_record(sandbox_id)
        with self._provider_credentials_context(rec.tenant_id, rec.provider_id):
            self._adapters[rec.provider_id].pause(rec.provider_sandbox_id)
        rec.state = SandboxState.PAUSED
        self.store.save_sandbox(rec)
        self.store.log_event(action="pause", tenant_id=rec.tenant_id, sandbox_id=sandbox_id, provider_id=rec.provider_id)
        return rec

    def resume(self, sandbox_id: str) -> SandboxRecord:
        rec = self._require_record(sandbox_id)
        self._enforce_sandbox_egress(rec)
        with self._provider_credentials_context(rec.tenant_id, rec.provider_id):
            self._adapters[rec.provider_id].resume(rec.provider_sandbox_id)
        rec.state = SandboxState.RUNNING
        self.store.save_sandbox(rec)
        self.store.log_event(action="resume", tenant_id=rec.tenant_id, sandbox_id=sandbox_id, provider_id=rec.provider_id)
        return rec

    def snapshot(self, sandbox_id: str, name: Optional[str] = None) -> str:
        rec = self._require_record(sandbox_id)
        with self._provider_credentials_context(rec.tenant_id, rec.provider_id):
            snap_id = self._adapters[rec.provider_id].snapshot(rec.provider_sandbox_id, name=name)
        self.store.log_event(
            action="snapshot",
            tenant_id=rec.tenant_id,
            sandbox_id=sandbox_id,
            provider_id=rec.provider_id,
            details={"snapshot_id": snap_id},
        )
        return snap_id

    def _prepare_spawn_marker(
        self,
        provider_id: str,
        adapter: Any,
        planned_sandbox_id: Optional[str],
        *,
        resume: bool = True,
    ) -> Optional[str]:
        marker = marker_for_planned_sandbox(planned_sandbox_id, resume=resume)
        if not marker or self._local_marker_adapter(adapter) is None:
            return None
        try:
            with self.store._lock:
                self.store._conn.execute(
                    """
                    INSERT INTO spawn_provider_intents
                        (planned_sandbox_id, provider_id, provider_marker, created_at)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(planned_sandbox_id) DO UPDATE SET
                        provider_id = excluded.provider_id,
                        provider_marker = excluded.provider_marker,
                        created_at = excluded.created_at
                    """,
                    (planned_sandbox_id, provider_id, marker, datetime.now(timezone.utc).isoformat()),
                )
        except Exception:
            # Without a persisted marker the behaviour is the previous one (known window).
            return None
        return marker

    def _prepare_resume_spawn_marker(self, provider_id: str, adapter: Any) -> Optional[str]:
        return self._prepare_spawn_marker(provider_id, adapter, planned_resume_sandbox_id())

    @staticmethod
    def _local_marker_adapter(adapter: Any) -> Optional[Any]:
        """Return the LocalProcessAdapter that backs this adapter, if any."""
        if isinstance(adapter, LocalProcessAdapter):
            return adapter
        if isinstance(adapter, BaseCloudAdapter) and getattr(adapter, "is_simulated_runtime", False):
            try:
                return adapter._get_sim()
            except Exception:
                return None
        return None

    def discard_unrecorded_spawn_marker(self, planned_sandbox_id: str) -> bool:
        """Remove the provider-side marker of a resume rebuild that has no sandbox row.

        Only acts when no sandbox row exists for ``planned_sandbox_id`` and no sandbox row
        references the marker, so a recorded (possibly live) sandbox is never touched.
        """
        try:
            with self.store._lock:
                intent = self.store._conn.execute(
                    "SELECT provider_id, provider_marker FROM spawn_provider_intents WHERE planned_sandbox_id = ?",
                    (planned_sandbox_id,),
                ).fetchone()
                if intent is None:
                    return False
                recorded = self.store._conn.execute(
                    "SELECT 1 FROM sandboxes WHERE sandbox_id = ? OR provider_sandbox_id LIKE ? LIMIT 1",
                    (planned_sandbox_id, "%" + intent["provider_marker"]),
                ).fetchone()
            if recorded is not None:
                return False
            adapter = self._adapters.get(intent["provider_id"])
            local = self._local_marker_adapter(adapter) if adapter is not None else None
            removed = bool(local.discard_unrecorded_marker(intent["provider_marker"])) if local else False
            if local is not None and not removed and local.marker_directory_exists(intent["provider_marker"]):
                # Directory is still there: keep the intent so a later recovery can retry.
                return False
            if removed:
                self.store.log_event(
                    action="session_resume_unrecorded_spawn_cleaned",
                    provider_id=intent["provider_id"],
                    details={"planned_sandbox_id": planned_sandbox_id, "provider_marker": intent["provider_marker"]},
                )
            with self.store._lock:
                self.store._conn.execute(
                    "DELETE FROM spawn_provider_intents WHERE planned_sandbox_id = ?", (planned_sandbox_id,)
                )
            return removed
        except Exception:
            return False

    def _drop_intent_for_recorded_sandbox(self, planned_sandbox_id: str) -> bool:
        """Delete an intent row whose sandbox row exists (the marker is no longer needed)."""
        try:
            with self.store._lock:
                recorded = self.store._conn.execute(
                    "SELECT 1 FROM sandboxes WHERE sandbox_id = ? LIMIT 1", (planned_sandbox_id,)
                ).fetchone()
                if recorded is None:
                    return False
                cur = self.store._conn.execute(
                    "DELETE FROM spawn_provider_intents WHERE planned_sandbox_id = ?", (planned_sandbox_id,)
                )
            return bool(getattr(cur, "rowcount", 0) > 0)
        except Exception:
            return False

    def recover_unrecorded_spawn_intents(self, stale_after_sec: float = 60.0) -> int:
        """Clean stale unrecorded spawn markers (e.g. after a hard crash during ordinary/pool spawn)."""
        cutoff = (datetime.now(timezone.utc) - timedelta(seconds=max(0.0, stale_after_sec))).isoformat()
        with self.store._lock:
            rows = self.store._conn.execute(
                "SELECT planned_sandbox_id FROM spawn_provider_intents WHERE created_at <= ?",
                (cutoff,),
            ).fetchall()
        cleaned = 0
        for row in rows:
            planned = str(row["planned_sandbox_id"])
            if self.discard_unrecorded_spawn_marker(planned):
                cleaned += 1
            elif self._drop_stale_recorded_intent(planned):
                # The sandbox was recorded (for example the process died after save_sandbox
                # but before deleting the intent): the intent row is stale bookkeeping only.
                cleaned += 1
        return cleaned

    def _drop_stale_recorded_intent(self, planned_sandbox_id: str) -> bool:
        try:
            with self.store._lock:
                recorded = self.store._conn.execute(
                    "SELECT state FROM sandboxes WHERE sandbox_id = ? LIMIT 1", (planned_sandbox_id,)
                ).fetchone()
            if recorded is None or str(recorded["state"]) != SandboxState.TERMINATED.value:
                # Never touch intents of live recorded sandboxes.
                return False
            return self._drop_intent_for_recorded_sandbox(planned_sandbox_id)
        except Exception:
            return False

    def terminate(self, sandbox_id: str, reason: str = "client_terminated") -> SandboxRecord:
        with self._lock:
            rec = self._require_record(sandbox_id)
            if rec.state == SandboxState.TERMINATED:
                return rec
            try:
                with self._provider_credentials_context(rec.tenant_id, rec.provider_id):
                    self._adapters[rec.provider_id].terminate(rec.provider_sandbox_id)
            finally:
                now = datetime.now(timezone.utc)
                elapsed_sec = max(0.01, (now - rec.created_at).total_seconds())
                spec = self.registry.get_spec(rec.provider_id)
                from boxrouter.router import WorkloadAwareRouter
                # timeout_sec must satisfy SandboxRequest's ge=10; billing uses elapsed_sec.
                term_req = SandboxRequest(
                    vcpu=rec.vcpu,
                    ram_gb=rec.ram_gb,
                    gpu=rec.gpu,
                    timeout_sec=max(10, int(elapsed_sec)),
                )
                actual_cost, _ = WorkloadAwareRouter.compute_total_cost(spec, term_req, elapsed_sec)
                actual_cost = round(float(actual_cost), 6)
                rec.actual_cost_usd = actual_cost
                rec.cost_source = CostSource.RUNTIME_MEASURED
                rec.state = SandboxState.TERMINATED
                rec.terminated_at = now
                self.store.save_sandbox(rec)
                self.registry.release_capacity(
                    rec.provider_id,
                    reserved_cost_usd=rec.reserved_cost_usd,
                    actual_cost_usd=actual_cost,
                    used_free_tier=rec.uses_free_tier,
                    sandbox_id=sandbox_id,
                )
                self._sandbox_secrets.pop(sandbox_id, None)
                self.vault.delete_sandbox_redaction_secrets(sandbox_id)
                self.store.log_event(
                    action="terminate",
                    tenant_id=rec.tenant_id,
                    sandbox_id=sandbox_id,
                    provider_id=rec.provider_id,
                    cost_usd=actual_cost,
                    details={"reason": reason, "elapsed_sec": round(elapsed_sec, 3)},
                )
            return rec

    def list_sandboxes(
        self, state: Optional[SandboxState] = None, tenant_id: Optional[str] = None
    ) -> List[SandboxRecord]:
        return self.store.list_sandboxes(state=state, tenant_id=tenant_id)

    def list_audit_events(
        self,
        sandbox_id: Optional[str] = None,
        tenant_id: Optional[str] = None,
        limit: int = 50,
    ) -> List[AuditEvent]:
        return self.store.list_audit_events(sandbox_id=sandbox_id, tenant_id=tenant_id, limit=limit)

    def _lessee_is_self(self, lease_owner: Optional[str], registered: Optional[set] = None) -> bool:
        """True if a pool lessee is this instance or one of its scheduler worker threads.

        Scheduler workers lease as <owner_id>_wN / <owner_id>_jN. A lessee that is
        itself a registered instance is never treated as one of this instance's workers.
        """
        if not lease_owner:
            return False
        if lease_owner == self.owner_id:
            return True
        reg = getattr(self, "_instance_registration", None)
        ids = registered
        if ids is None:
            ids = reg.registered_ids() if reg is not None else set()
        if lease_owner in ids:
            return False
        return worker_instance_id(lease_owner) == self.owner_id

    def _pool_entry_leased_by_other(self, sandbox_id: str) -> bool:
        rows = self.store.pool_list(states=[PoolState.LEASED])
        for r in rows:
            if r["sandbox_id"] == sandbox_id:
                owner = r.get("lease_owner") or r.get("owner_worker_id")
                return bool(owner) and not self._lessee_is_self(owner)
        return False

    def _drain_owned_pool_entries(self) -> int:
        """Drain pool entries this instance created or currently leases, never other processes'."""
        with self._lock:
            owned = set(self._owned_sandbox_ids)
        drained = 0
        rows = self.store.pool_list(
            states=[PoolState.IDLE, PoolState.LEASED, PoolState.EXPIRED, PoolState.UNHEALTHY],
        )
        reg = getattr(self, "_instance_registration", None)
        registered = reg.registered_ids() if reg is not None else set()
        for r in rows:
            sid = r["sandbox_id"]
            lease_owner = r.get("lease_owner") or r.get("owner_worker_id")
            leased = r["state"] == PoolState.LEASED.value
            leased_here = leased and self._lessee_is_self(lease_owner, registered)
            if leased and lease_owner and not leased_here:
                continue
            if sid not in owned and not leased_here:
                continue
            self.store.pool_transition(sid, PoolState.TERMINATING, clear_lease=True)
            try:
                self.terminate(sid, reason="pool_drained")
            except Exception:
                pass
            finally:
                with self.warm_pool._lock:
                    self.warm_pool._sessions.pop(sid, None)
                self.store.pool_transition(sid, PoolState.TERMINATED, clear_lease=True)
                drained += 1
        return drained

    def cleanup_abandoned_sandboxes(self) -> int:
        """Terminate running sandboxes whose responsible instance is provably dead.

        The responsible instance is the lease holder for a leased pool sandbox, and
        the creating instance otherwise. Sandboxes with no recorded owner (created by
        an older version), or whose owner cannot be proven dead, are left alone. Returns the number of sandboxes terminated.
        """
        reg = getattr(self, "_instance_registration", None)
        if reg is None or not reg.registered:
            return 0
        with self.store._lock:
            owners = {
                r["sandbox_id"]: r["owner_id"]
                for r in self.store._conn.execute("SELECT sandbox_id, owner_id FROM sandbox_owners").fetchall()
            }
        if not owners:
            try:
                self._prune_instance_records()
            except Exception:
                pass
            return 0
        pool = {r["sandbox_id"]: r for r in self.store.pool_list()}
        # Sandboxes of ACTIVE / RESUMING stateful sessions are durable session state that
        # another process can keep using after the creating process is gone; leave them
        # to the session lifecycle (pause / close / expiry).
        #
        # Known limitation (kept on purpose): if the process that created an ACTIVE
        # session crashes, that session's sandbox stays running until someone calls
        # close_session (MCP/CLI do not expire it). Cleaning it here would break two
        # existing recovery guarantees, where abandoned-resume recovery must leave the
        # sandbox of another ACTIVE session in the same workspace running:
        #   tests/test_challenge_6872f67_regressions.py::
        #     test_n1_crash_inside_spawn_before_cost_record_terminates_orphan_and_releases_reservation
        #   tests/test_resume_spawn_marker.py::
        #     test_crash_after_spawn_before_save_removes_unrecorded_local_directory
        # Startup cleanup cannot tell such a session apart from an abandoned one,
        # because a session row does not record which instance created it.
        session_bound: set = set()
        try:
            with self.store._lock:
                if self.store._conn.table_exists("agent_sessions"):
                    cols = self.store._conn.columns("agent_sessions")
                    extra = ", resume_sandbox_id" if "resume_sandbox_id" in cols else ""
                    for r in self.store._conn.execute(
                        f"SELECT sandbox_id{extra} FROM agent_sessions WHERE state IN ('active', 'resuming')"
                    ).fetchall():
                        vals = (r["sandbox_id"], r["resume_sandbox_id"]) if extra else (r["sandbox_id"],)
                        for v in vals:
                            if v:
                                session_bound.add(str(v))
        except Exception:
            session_bound = set()
        cleaned = 0
        dead_cache: Dict[str, bool] = {}
        registered = reg.registered_ids()

        def dead(owner: Optional[str]) -> bool:
            if not owner:
                return False
            if owner not in dead_cache:
                dead_cache[owner] = reg.owner_is_dead(owner)
            return dead_cache[owner]

        for sid, creator in sorted(owners.items()):
            try:
                rec = self.store.get_sandbox(sid)
                if rec is None or rec.state != SandboxState.RUNNING:
                    continue
                if sid in session_bound:
                    continue
                entry = pool.get(sid)
                responsible = creator
                leased = False
                if entry is not None and entry["state"] == PoolState.LEASED.value:
                    lease_owner = entry.get("lease_owner") or entry.get("owner_worker_id")
                    if lease_owner:
                        # Scheduler workers lease as <owner_id>_wN; map back to the instance.
                        responsible = reg.resolve_lessee(lease_owner, registered)
                        leased = True
                if leased:
                    if not dead(responsible):
                        continue
                else:
                    # Not leased: both the creator and, for pool entries, nothing else holds it.
                    if not dead(creator):
                        continue
                self.terminate(sid, reason="abandoned_owner_process_dead")
                if entry is not None and entry["state"] != PoolState.TERMINATED.value:
                    try:
                        self.store.pool_transition(sid, PoolState.TERMINATED, clear_lease=True)
                    except Exception:
                        pass
                cleaned += 1
            except Exception:
                continue
        try:
            self._prune_instance_records()
        except Exception:
            pass
        return cleaned

    def _prune_instance_records(self) -> None:
        """Bound the growth of runtime_instances and sandbox_owners.

        Deletes sandbox_owners rows whose sandbox is no longer running, and
        runtime_instances rows of instances that are proven dead and no longer
        responsible for any running sandbox (as creator or as pool lessee, including
        through a scheduler worker lessee). Rows of live or unknown instances stay.
        """
        reg = getattr(self, "_instance_registration", None)
        if reg is None or not reg.registered:
            return
        with self.store._lock:
            conn = self.store._conn
            conn.execute(
                "DELETE FROM sandbox_owners WHERE sandbox_id IN "
                "(SELECT sandbox_id FROM sandboxes WHERE state != ?)",
                (SandboxState.RUNNING.value,),
            )
            conn.execute(
                "DELETE FROM sandbox_owners WHERE sandbox_id NOT IN (SELECT sandbox_id FROM sandboxes)"
            )
        registered = reg.registered_ids()
        referenced: set = set()
        with self.store._lock:
            for r in self.store._conn.execute(
                "SELECT o.owner_id FROM sandbox_owners o JOIN sandboxes s ON s.sandbox_id = o.sandbox_id "
                "WHERE s.state = ?",
                (SandboxState.RUNNING.value,),
            ).fetchall():
                referenced.add(str(r["owner_id"]))
        for e in self.store.pool_list(states=[PoolState.LEASED]):
            lessee = e.get("lease_owner") or e.get("owner_worker_id")
            if lessee:
                referenced.add(str(reg.resolve_lessee(lessee, registered)))
                referenced.add(str(lessee))
        for owner in sorted(registered):
            if owner == self.owner_id or owner in referenced:
                continue
            if not reg.owner_is_dead(owner):
                continue
            with self.store._lock:
                self.store._conn.execute("DELETE FROM runtime_instances WHERE owner_id = ?", (owner,))

    def close(self) -> None:
        self.scheduler.stop_workers()
        self.reaper.stop()
        self._drain_owned_pool_entries()
        with self._lock:
            owned = set(self._owned_sandbox_ids)
        for sid in sorted(owned):
            try:
                rec = self.store.get_sandbox(sid)
                if rec is None or rec.state != SandboxState.RUNNING:
                    continue
                if self._pool_entry_leased_by_other(sid):
                    continue
                self.terminate(sid, reason="router_shutdown")
            except Exception:
                pass
        self._sandbox_secrets.clear()
        reg = getattr(self, "_instance_registration", None)
        if reg is not None:
            reg.unregister()
        self.store.close()
