from __future__ import annotations

import random
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any, Dict, List, Optional

from boxrouter.errors import RetryAction, classify_error
from boxrouter.task_transfer import bind_task_reservation
from boxrouter.models import (
    BatchExecutionResult,
    BatchRequest,
    CostSource,
    InvocationMode,
    IsolationLevel,
    JobRecord,
    JobStatus,
    NoEligibleProviderError,
    SandboxRequest,
    TaskRecord,
    TaskStatus,
    TaskType,
    WorkloadProfile,
)

if TYPE_CHECKING:
    from boxrouter.client import BoxRouter


class DurableScheduler:
    """
    Bounded-Worker Durable Job Scheduler (v0.5).

    v0.5 upgrades:
    - Live worker heartbeats written to `worker_heartbeats` so `/ready` reflects real consumption.
    - Passes explicit `tenant_id`, `workspace_id`, `template_version`, and `network_policy_version`
      into WarmSandboxPool & sandbox execution.
    - Task claim lease renewal + structured failure categories + terminal states
      (`succeeded`, `failed`, `cancelled`, `timed_out`, `retry_exhausted`).
    - Explicit at-least-once delivery semantics.
    """

    def __init__(
        self,
        router: "BoxRouter",
        num_workers: int = 8,
        worker_prefix: Optional[str] = None,
        poll_interval_sec: float = 0.02,
        allowed_providers: Optional[List[str]] = None,
    ) -> None:
        self._router = router
        self.num_workers = max(1, num_workers)
        self.worker_prefix = worker_prefix or f"sched_{uuid.uuid4().hex[:6]}"
        self.poll_interval_sec = poll_interval_sec
        self.allowed_providers = allowed_providers
        self._stop = threading.Event()
        self._threads: List[threading.Thread] = []
        self._worker_ids: List[str] = []

    def recover_on_startup(self) -> Dict[str, int]:
        """Run once per Worker process startup to recover stale leases & purge legacy pool entries."""
        requeued = self._router.store.recover_stale_tasks()
        leases = self._router.store.cleanup_expired_leases()
        pool_cleaned = self._router.warm_pool.recover_stale_leases()
        return {"requeued_tasks": requeued, "cleaned_leases": leases, "pool_cleaned": pool_cleaned}

    def start_workers(self) -> None:
        if any(t.is_alive() for t in self._threads):
            return
        self._stop.clear()
        self._threads = []
        self._worker_ids = []
        for i in range(self.num_workers):
            wid = f"{self.worker_prefix}_w{i}"
            self._worker_ids.append(wid)
            self._router.store.upsert_worker_heartbeat(wid, active_tasks=0, status="running")
            t = threading.Thread(target=self._worker_loop, args=(wid,), name=f"boxrouter-{wid}", daemon=True)
            t.start()
            self._threads.append(t)

    def stop_workers(self) -> None:
        self._stop.set()
        for t in self._threads:
            t.join(timeout=3.0)
        for wid in self._worker_ids:
            try:
                self._router.store.remove_worker_heartbeat(wid)
            except Exception:
                pass
        self._threads = []
        self._worker_ids = []

    def submit_job(
        self,
        request: BatchRequest,
        tenant_id: str = "default",
        trace_id: Optional[str] = None,
        caller_controlled: bool = False,
    ) -> JobRecord:
        if request.idempotency_key:
            existing = self._router.store.find_job_by_idempotency(tenant_id, request.idempotency_key)
            if existing is not None:
                return existing

        # Enforce persisted tenant policy on every task group BEFORE planning/enqueuing.
        # The policy probe keeps the caller's explicit min_isolation (or PROCESS) so
        # tenant size / allow-list checks are not confused with the task-profile floor.
        # The effective floor is max(caller min_isolation, profile floor): a caller may
        # raise the floor, never lower it. Untrusted_code_eval therefore stays at microVM
        # even when the request sets process/container/gvisor.
        from boxrouter.finops import BudgetExceededError, OverBudgetAction
        from boxrouter.batch_optimizer import TASK_PROFILES, raise_isolation_floor
        from boxrouter.models import ISOLATION_RANK

        # Tenant policy (including egress hard reject for untrusted) before planning.
        # REST callers choose task_type themselves, so under restricted egress a
        # caller-controlled submission is planned and persisted as untrusted code.
        force_untrusted = bool(caller_controlled) and self._router.caller_egress_restricted(tenant_id)
        enforced_request = self._router.apply_tenant_policy_to_batch(
            request, tenant_id=tenant_id, force_untrusted=force_untrusted
        )
        plan = self._router.plan_batch(
            enforced_request, allow_queued_overflow=True, apply_tenant_policy=False
        )
        if not plan.shards or sum(s.call_count for s in plan.shards) == 0:
            raise NoEligibleProviderError(
                "Batch plan produced 0 executable shards/tasks; no eligible provider satisfies the requested specifications"
            )

        now = datetime.now(timezone.utc)
        now_iso = now.isoformat()
        job_id = f"job_{uuid.uuid4().hex[:12]}"
        tid = trace_id or f"tr_{uuid.uuid4().hex[:12]}"

        def _build_tasks_and_reserve(
            cur_req: BatchRequest, cur_plan: Any
        ) -> tuple[Any, List[str], List[tuple[Any, ...]]]:
            gmap = {g.group_id: g for g in cur_req.groups}
            cmd_cursors: Dict[str, int] = {g.group_id: 0 for g in cur_req.groups}
            rows: List[tuple[Any, ...]] = []
            task_reservations: List[Dict[str, Any]] = []
            per_prov: Dict[str, Dict[str, Any]] = {}
            total_gpu_hours = 0.0
            max_dur = cur_req.deadline_sec or 0

            for sh in cur_plan.shards:
                grp = gmap[sh.group_id]
                dur = grp.avg_active_sec + grp.avg_idle_sec
                if dur > max_dur:
                    max_dur = dur
                sh_gpu_hrs = ((dur * sh.call_count) / 3600.0) if sh.assigned_gpu else 0.0
                total_gpu_hours += sh_gpu_hrs
                sh_cost = float(max(sh.raw_cost_usd, sh.effective_cost_usd))
                entry = per_prov.setdefault(
                    sh.provider_id, {"cost": 0.0, "tasks": 0, "gpu_hours": 0.0, "max_dur": 0}
                )
                entry["cost"] += sh_cost
                entry["tasks"] += int(sh.call_count)
                entry["gpu_hours"] += sh_gpu_hrs
                entry["max_dur"] = max(int(entry["max_dur"]), dur)

                start = cmd_cursors[sh.group_id]
                est_per_task = round(sh.effective_cost_usd / max(1, sh.call_count), 6)
                res_cost_per_task = round(sh_cost / max(1, sh.call_count), 6)
                res_gpu_per_task = round(sh_gpu_hrs / max(1, sh.call_count), 6)
                for i in range(sh.call_count):
                    if grp.commands:
                        cmd_idx = start + i
                        cmd = grp.commands[cmd_idx] if cmd_idx < len(grp.commands) else grp.commands[-1]
                    else:
                        cmd = f"echo ok_{sh.shard_id}_{i}"
                    task_id = f"tsk_{uuid.uuid4().hex[:14]}"
                    prof = TASK_PROFILES[grp.task_type]
                    rows.append((
                        task_id,
                        job_id,
                        tenant_id,
                        cur_req.project_id,
                        cur_req.agent_id,
                        grp.workspace_id,
                        grp.template_version,
                        grp.network_policy_version,
                        sh.shard_id,
                        sh.provider_id,
                        sh.invocation_mode.value,
                        cmd,
                        sh.assigned_vcpu,
                        sh.assigned_ram_gb,
                        sh.assigned_gpu,
                        grp.image,
                        grp.avg_idle_sec,
                        TaskStatus.QUEUED.value,
                        cur_req.max_retries,
                        est_per_task,
                        now_iso,
                        now_iso,
                        grp.task_type.value,
                        1 if (prof.untrusted_code or force_untrusted) else 0,
                    ))
                    task_reservations.append({
                        "reservation_id": f"bres_tsk_{task_id}",
                        "provider_id": sh.provider_id,
                        "cost": res_cost_per_task,
                        "gpu_hours": res_gpu_per_task,
                    })
                cmd_cursors[sh.group_id] = start + sh.call_count

            total_tasks = len(rows)
            res_ttl = max(3600, int(cur_req.deadline_sec or 0) + 300)
            b_res, offending, _ = self._router.finops.reserve_job_budget(
                tenant_id=tenant_id,
                project_id=cur_req.project_id,
                agent_id=cur_req.agent_id,
                total_cost_usd=max(cur_plan.optimized_raw_cost_usd, cur_plan.optimized_effective_cost_usd),
                total_tasks=total_tasks,
                total_gpu_hours=total_gpu_hours,
                max_duration_sec=max_dur,
                per_provider=per_prov,
                task_reservations=task_reservations,
                job_id=job_id,
                ttl_sec=res_ttl,
            )
            return b_res, offending, rows

        # Atomically enforce AND reserve FinOps budget before creating durable job tasks
        budget_res, offending_pids, task_rows = _build_tasks_and_reserve(enforced_request, plan)
        if not budget_res.allowed:
            action = budget_res.action
            resolved = False
            if action == OverBudgetAction.SWITCH_CHEAPER_PROVIDER.value:
                exclude_pids = set(offending_pids)
                if not exclude_pids and plan.shards:
                    most_exp = max(plan.shards, key=lambda s: s.effective_cost_usd)
                    exclude_pids.add(most_exp.provider_id)
                alt_req = enforced_request.model_copy(deep=True)
                can_replan = True
                for grp in alt_req.groups:
                    grp.deny_providers = sorted(set(grp.deny_providers) | exclude_pids)
                    if grp.allow_providers is not None:
                        grp.allow_providers = [p for p in grp.allow_providers if p not in exclude_pids]
                        if not grp.allow_providers:
                            can_replan = False
                            break
                if can_replan:
                    alt_plan = self._router.plan_batch(
                        alt_req, allow_queued_overflow=True, tenant_id=tenant_id, apply_tenant_policy=False
                    )
                    if alt_plan.shards and alt_plan.unallocated_calls == 0:
                        alt_budget, _, alt_rows = _build_tasks_and_reserve(alt_req, alt_plan)
                        if alt_budget.allowed:
                            enforced_request = alt_req
                            plan = alt_plan
                            task_rows = alt_rows
                            resolved = True
                            self._router.store.log_event(
                                action="budget_switched_provider",
                                tenant_id=tenant_id,
                                details={
                                    "excluded_providers": sorted(exclude_pids),
                                    "new_providers": sorted({s.provider_id for s in alt_plan.shards}),
                                    "reasons": budget_res.reasons,
                                },
                            )
            elif action == OverBudgetAction.DOWNGRADE.value:
                dg_req = enforced_request.model_copy(deep=True)
                policy_ok = True
                for grp in dg_req.groups:
                    prof = TASK_PROFILES[grp.task_type]
                    grp.vcpu = 1
                    grp.ram_gb = min(grp.ram_gb or 1.0, 0.5)
                    grp.gpu = None
                    profile_min = raise_isolation_floor(prof.min_isolation, grp.min_isolation)
                    probe_min = grp.min_isolation if grp.min_isolation is not None else IsolationLevel.PROCESS
                    dg_group_req = SandboxRequest(
                        task_type=grp.task_type,
                        vcpu=grp.vcpu,
                        ram_gb=grp.ram_gb,
                        gpu=None,
                        image=grp.image,
                        timeout_sec=max(10, grp.avg_active_sec + grp.avg_idle_sec),
                        min_isolation=probe_min,
                        privacy_zone=grp.privacy_zone,
                        workspace_id=grp.workspace_id,
                        allow_providers=grp.allow_providers,
                        deny_providers=list(grp.deny_providers),
                        untrusted_code=prof.untrusted_code or force_untrusted,
                    )
                    try:
                        dg_pol = self._router.policy.enforce(tenant_id=tenant_id, request=dg_group_req)
                    except Exception:
                        policy_ok = False
                        break
                    grp.allow_providers = list(dg_pol.allowed_providers)
                    enforced = dg_pol.enforced_min_isolation
                    grp.min_isolation = (
                        enforced
                        if ISOLATION_RANK[enforced] >= ISOLATION_RANK[profile_min]
                        else profile_min
                    )
                if policy_ok:
                    dg_plan = self._router.plan_batch(
                        dg_req, allow_queued_overflow=True, tenant_id=tenant_id, apply_tenant_policy=False
                    )
                    if dg_plan.shards and dg_plan.unallocated_calls == 0:
                        dg_budget, _, dg_rows = _build_tasks_and_reserve(dg_req, dg_plan)
                        if dg_budget.allowed:
                            enforced_request = dg_req
                            plan = dg_plan
                            task_rows = dg_rows
                            resolved = True
                            self._router.store.log_event(
                                action="budget_downgraded",
                                tenant_id=tenant_id,
                                details={
                                    "downgraded_vcpu": 1,
                                    "downgraded_ram_gb": 0.5,
                                    "reasons": budget_res.reasons,
                                },
                            )

            if not resolved:
                self._router.store.log_event(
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
        request = enforced_request
        deadline_at = now + timedelta(seconds=request.deadline_sec) if request.deadline_sec else None

        job = JobRecord(
            job_id=job_id,
            tenant_id=tenant_id,
            project_id=request.project_id,
            agent_id=request.agent_id,
            trace_id=tid,
            idempotency_key=request.idempotency_key,
            status=JobStatus.QUEUED,
            total_tasks=len(task_rows),
            queued_tasks=len(task_rows),
            estimated_cost_usd=plan.optimized_effective_cost_usd,
            measured_cost_usd=0.0,
            created_at=now,
            deadline_at=deadline_at,
            plan=plan,
        )
        try:
            self._router.store.create_job_with_tasks(job, task_rows)
        except BaseException:
            self._router.finops.release_job_budget_reservations(job_id)
            raise
        self._router.store.log_event(
            action="job_submitted",
            job_id=job_id,
            tenant_id=tenant_id,
            trace_id=tid,
            details={"total_tasks": len(task_rows), "shards": len(plan.shards)},
        )
        return self._router.store.get_job(job_id, tenant_id=tenant_id) or job

    def run_job_to_completion(
        self,
        job_id: str,
        use_warm_pool: bool = True,
        timeout_sec: float = 120.0,
    ) -> BatchExecutionResult:
        deadline = time.monotonic() + timeout_sec
        stop_local = threading.Event()

        def _local_worker(wid: str) -> None:
            while not stop_local.is_set() and time.monotonic() < deadline:
                batch_tasks = self._router.store.claim_batch_shard_tasks(worker_id=wid, max_batch_size=16, job_id=job_id)
                if batch_tasks:
                    self._execute_claimed_batch(batch_tasks, worker_id=wid)
                    continue
                task = self._router.store.claim_next_task(worker_id=wid, job_id=job_id)
                if task is None:
                    job = self._router.store.get_job(job_id)
                    if not job or job.status in (JobStatus.SUCCEEDED, JobStatus.FAILED, JobStatus.PARTIAL, JobStatus.CANCELLED):
                        break
                    if job.queued_tasks == 0 and job.running_tasks == 0:
                        break
                    time.sleep(self.poll_interval_sec)
                    continue
                self._execute_claimed_task(task, worker_id=wid, use_warm_pool=use_warm_pool)

        workers = [
            threading.Thread(target=_local_worker, args=(f"{self.worker_prefix}_j{i}",), daemon=True)
            for i in range(self.num_workers)
        ]
        for w in workers:
            w.start()
        for w in workers:
            w.join(timeout=max(0.1, deadline - time.monotonic()))
        stop_local.set()

        job = self._router.store.get_job(job_id)
        tasks = self._router.store.list_tasks(job_id, limit=50000)
        shard_outputs: Dict[str, List[Dict[str, Any]]] = {}
        for t in tasks:
            shard_outputs.setdefault(t.shard_id, []).append({
                "task_id": t.task_id,
                "sandbox_id": t.sandbox_id,
                "provider_id": t.provider_id,
                "mode": t.invocation_mode.value,
                "status": t.status.value,
                "exit_code": t.exit_code,
                "stdout": t.stdout.strip(),
                "estimated_cost_usd": t.estimated_cost_usd,
                "measured_cost_usd": t.measured_cost_usd,
                "cost_source": t.cost_source.value,
            })

        assert job is not None and job.plan is not None
        return BatchExecutionResult(
            job_id=job.job_id,
            plan=job.plan,
            unallocated_calls=int(job.plan.unallocated_calls or 0),
            executed_commands=job.succeeded_tasks + job.failed_tasks,
            succeeded_commands=job.succeeded_tasks,
            failed_commands=job.failed_tasks,
            cancelled_commands=job.cancelled_tasks,
            estimated_total_cost_usd=job.estimated_cost_usd,
            measured_total_cost_usd=job.measured_cost_usd,
            shard_outputs=shard_outputs,
        )

    def _worker_loop(self, worker_id: str) -> None:
        last_hb = 0.0
        while not self._stop.is_set():
            now_mono = time.monotonic()
            if now_mono - last_hb >= 2.0:
                self._router.store.upsert_worker_heartbeat(worker_id, active_tasks=0, status="running")
                last_hb = now_mono

            batch_tasks = self._router.store.claim_batch_shard_tasks(worker_id=worker_id, max_batch_size=16)
            if batch_tasks:
                self._router.store.upsert_worker_heartbeat(worker_id, active_tasks=len(batch_tasks), status="running")
                try:
                    self._execute_claimed_batch(batch_tasks, worker_id=worker_id)
                finally:
                    self._router.store.upsert_worker_heartbeat(worker_id, active_tasks=0, status="running")
                continue
            task = self._router.store.claim_next_task(worker_id=worker_id, allowed_providers=self.allowed_providers)
            if task is None:
                self._stop.wait(self.poll_interval_sec)
                continue

            self._router.store.upsert_worker_heartbeat(worker_id, active_tasks=1, status="running")
            try:
                self._execute_claimed_task(task, worker_id=worker_id, use_warm_pool=True)
            finally:
                self._router.store.upsert_worker_heartbeat(worker_id, active_tasks=0, status="running")


    def _execute_claimed_batch(self, tasks: List[TaskRecord], worker_id: str) -> None:
        """
        v0.6 True Multi-Command Batch Execution:
        Calls `adapter.submit_batch(req, commands)` ONCE for all compatible tasks in the shard
        under a single provider capacity lease, then maps each ExecResult back to its individual
        task_id with independent exit codes, outputs, and cost split.
        """
        if not tasks:
            return
        head = tasks[0]
        spec = self._router.registry.get_spec(head.provider_id)
        if not spec.capabilities.supports_batch_jobs:
            for t in tasks:
                self._execute_claimed_task(t, worker_id=worker_id, use_warm_pool=True)
            return

        # U-2: verify/re-reserve budget for each task before submit_batch(). If a task was
        # previously interrupted by BaseException, its submit_job reservation was released, so
        # retrying must not bypass tenant/project daily limits.
        allowed_tasks: List[TaskRecord] = []
        active_res_ids: Dict[str, Optional[str]] = {}
        for t in tasks:
            t_res_id = f"bres_tsk_{t.task_id}"
            b_res, b_res_id = self._router.finops.reserve_budget(
                tenant_id=t.tenant_id,
                estimated_cost_usd=t.estimated_cost_usd,
                project_id=t.project_id,
                agent_id=t.agent_id,
                provider_id=t.provider_id,
                duration_sec=300,
                task_count=1,
                gpu_hours=(300.0 / 3600.0) if t.gpu else 0.0,
                concurrent_increment=0,
                concurrent_count=0,
                ttl_sec=330,
                job_id=t.job_id,
                transfer_reservation_id=t_res_id,
                transfer_job_id=t.job_id,
            )
            if not b_res.allowed:
                err_str = f"Budget exceeded ({b_res.action}): {'; '.join(b_res.reasons)}"
                self._router.store.log_event(
                    action="budget_rejected",
                    tenant_id=t.tenant_id,
                    job_id=t.job_id,
                    provider_id=t.provider_id,
                    status="denied",
                    details={"action": b_res.action, "reasons": b_res.reasons, "task_id": t.task_id, "source": "batch_shard_execute"},
                )
                self._router.finops.release_budget_reservation(t_res_id)
                self._router.store.complete_task(
                    t.task_id,
                    TaskStatus.FAILED,
                    1,
                    "",
                    err_str,
                    0.0,
                    0.0,
                    CostSource.RUNTIME_MEASURED,
                    failure_category="budget_exceeded",
                    final_error=err_str,
                )
                continue
            allowed_tasks.append(t)
            active_res_ids[t.task_id] = b_res_id

        if not allowed_tasks:
            return

        def _release_task_res(task_id: str) -> None:
            orig_id = f"bres_tsk_{task_id}"
            act_id = active_res_ids.get(task_id)
            if act_id and act_id != orig_id:
                self._router.finops.release_budget_reservation(act_id)
            self._router.finops.release_budget_reservation(orig_id)

        total_est = round(sum(t.estimated_cost_usd for t in allowed_tasks), 6)
        lease_id = self._router.registry.reserve_capacity(head.provider_id, total_est, False)
        if not lease_id:
            for t in allowed_tasks:
                act_id = active_res_ids.get(t.task_id)
                if act_id and act_id != f"bres_tsk_{t.task_id}":
                    self._router.finops.release_budget_reservation(act_id)
                self._requeue_for_capacity(t, "provider_quota_busy")
            return

        job = self._router.store.get_job(head.job_id)
        untrusted, task_type = self._resolve_task_security(head, job)
        req = SandboxRequest(
            workload=WorkloadProfile.COST_OPTIMIZED,
            project_id=head.project_id,
            agent_id=head.agent_id,
            vcpu=head.vcpu,
            ram_gb=head.ram_gb,
            gpu=head.gpu,
            image=head.image,
            workspace_id=head.workspace_id,
            template_version=head.template_version,
            network_policy_version=head.network_policy_version,
            min_isolation=spec.effective_isolation(),
            allow_providers=[head.provider_id],
            task_type=task_type,
            untrusted_code=untrusted,
            metadata={"job_id": head.job_id, "shard_id": head.shard_id, "batch_size": len(allowed_tasks)},
        )
        if untrusted:
            from boxrouter.batch_optimizer import apply_task_type_security
            from boxrouter.policy import PolicyViolationError

            check_req = apply_task_type_security(req)
            try:
                pol = self._router.policy.enforce(tenant_id=head.tenant_id, request=check_req)
                if head.provider_id not in pol.allowed_providers:
                    raise PolicyViolationError(
                        f"Provider '{head.provider_id}' is not allowed by current tenant policy",
                        policy_decision=pol,
                    )
            except PolicyViolationError as exc:
                err = str(exc)
                for t in allowed_tasks:
                    self._fail_task_policy(t, f"bres_tsk_{t.task_id}", err)
                return
        t_start = time.perf_counter()
        batch_sbx_id = f"batch_{head.shard_id}_{uuid.uuid4().hex[:6]}"
        try:
            now = datetime.now(timezone.utc)
            startup_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
            for t in allowed_tasks:
                q_wait = max(0.0, round((now - t.created_at).total_seconds() * 1000.0, 2))
                self._router.store.mark_task_running(t.task_id, batch_sbx_id, q_wait, startup_ms)

            adapter = self._router._adapters[head.provider_id]
            commands = [t.command for t in allowed_tasks]
            results = self._router._submit_batch_with_credentials(
                head.tenant_id, head.provider_id, adapter, req, commands
            )

            # Recorded cost uses the planner's sourced billing basis
            # (provider_capabilities.yaml), per task, not the providers.yaml
            # catalog rates, minimums, fees or batch discount.
            per_task_costs = [
                self._router.batch_optimizer.recorded_execution_cost_usd(
                    spec,
                    vcpu=t.vcpu,
                    ram_gb=t.ram_gb,
                    gpu=t.gpu,
                    runtime_sec=max(0.001, res.duration_ms / 1000.0),
                    mode=InvocationMode.BATCH_JOB,
                    idle_sec=t.avg_idle_sec,
                )
                for t, res in zip(allowed_tasks, results)
            ]

            for (t, res), per_task_cost in zip(zip(allowed_tasks, results), per_task_costs):
                runtime_sec = max(0.001, res.duration_ms / 1000.0)
                self._router.finops.record_execution_cost(
                    tenant_id=t.tenant_id,
                    provider_id=t.provider_id,
                    estimated_cost_usd=t.estimated_cost_usd,
                    runtime_calculated_cost_usd=per_task_cost,
                    sandbox_id=batch_sbx_id,
                    job_id=t.job_id,
                    task_id=t.task_id,
                    project_id=t.project_id,
                    agent_id=t.agent_id,
                    duration_sec=runtime_sec,
                    vcpu=t.vcpu,
                    gpu_hours=(runtime_sec / 3600.0) if t.gpu else 0.0,
                    release_reservation_ids=[f"bres_tsk_{t.task_id}", active_res_ids.get(t.task_id)],
                )
                _release_task_res(t.task_id)
                self._finalize_task(
                    t,
                    batch_sbx_id,
                    res.exit_code,
                    res.stdout,
                    res.stderr,
                    startup_ms,
                    res.duration_ms,
                    per_task_cost,
                    runtime_sec,
                )
        except Exception as exc:
            err_str = str(exc)
            for t in allowed_tasks:
                _release_task_res(t.task_id)
                self._router.store.complete_task(
                    t.task_id,
                    TaskStatus.FAILED,
                    1,
                    "",
                    err_str,
                    round((time.perf_counter() - t_start) * 1000.0, 2),
                    0.0,
                    CostSource.RUNTIME_MEASURED,
                    failure_category="batch_provider_error",
                    final_error=err_str,
                )
        except BaseException as exc:
            # T-2: release each task reservation but keep interrupted batch tasks retryable.
            for t in allowed_tasks:
                _release_task_res(t.task_id)
                try:
                    self._requeue_interrupted_task(t.task_id, exc)
                except Exception:
                    pass
            raise
        finally:
            self._router.registry.release_capacity(head.provider_id, total_est, 0.0, False, lease_id=lease_id)

    def _resolve_task_security(
        self, task: TaskRecord, job: Optional[JobRecord]
    ) -> tuple[bool, Optional[TaskType]]:
        """Return (untrusted_code, task_type) for execution-time policy re-check.

        Prefer columns persisted on the task. For legacy rows without those
        columns, recover task_type from the job plan shard when possible.
        If the row cannot be classified at all, treat it as untrusted when the
        tenant's current egress is restricted (deny_all / allowlist), so it is
        not run as trusted without evidence; under unrestricted egress it runs
        as before.
        """
        from boxrouter.batch_optimizer import TASK_PROFILES

        task_type = task.task_type
        untrusted = task.untrusted_code
        if task_type is None and job is not None and job.plan is not None:
            for sh in job.plan.shards:
                if sh.shard_id == task.shard_id:
                    task_type = sh.task_type
                    break
        if untrusted is None and task_type is not None:
            prof = TASK_PROFILES.get(task_type)
            if prof is not None:
                untrusted = bool(prof.untrusted_code)
        if untrusted is None:
            # Legacy row with no stored security fields and no plan shard to
            # recover from: it cannot be shown to be trusted. Under restricted
            # tenant egress (deny_all / allowlist) treat it as untrusted so it is
            # not silently run on a provider that cannot enforce egress. Under
            # unrestricted egress it keeps running as before.
            from boxrouter.policy import EgressMode

            mode = self._router.policy.get_tenant_policy(task.tenant_id).default_egress.mode
            untrusted = mode in (EgressMode.DENY_ALL, EgressMode.ALLOWLIST)
        return bool(untrusted), task_type

    def _fail_task_policy(self, task: TaskRecord, task_res_id: str, err: str) -> None:
        self._router.finops.release_budget_reservation(task_res_id)
        self._router.store.complete_task(
            task.task_id,
            TaskStatus.FAILED,
            1,
            "",
            err,
            0.0,
            0.0,
            CostSource.RUNTIME_MEASURED,
            failure_category="policy_denied",
            final_error=err,
        )
        self._router.store.log_event(
            action="policy_denied",
            tenant_id=task.tenant_id,
            job_id=task.job_id,
            provider_id=task.provider_id,
            status="denied",
            details={"task_id": task.task_id, "reason": err, "phase": "task_execute"},
        )

    def _execute_claimed_task(self, task: TaskRecord, worker_id: str, use_warm_pool: bool) -> None:
        task_res_id = f"bres_tsk_{task.task_id}"
        job = self._router.store.get_job(task.job_id)
        if job and job.status == JobStatus.CANCELLED:
            self._router.finops.release_budget_reservation(task_res_id)
            self._router.store.complete_task(
                task.task_id, TaskStatus.CANCELLED, None, "", "job_cancelled", 0.0, 0.0, CostSource.RUNTIME_MEASURED
            )
            return

        now = datetime.now(timezone.utc)
        queue_wait_ms = max(0.0, round((now - task.created_at).total_seconds() * 1000.0, 2))
        spec = self._router.registry.get_spec(task.provider_id)
        untrusted, task_type = self._resolve_task_security(task, job)
        req = SandboxRequest(
            workload=WorkloadProfile.COST_OPTIMIZED,
            project_id=task.project_id,
            agent_id=task.agent_id,
            vcpu=task.vcpu,
            ram_gb=task.ram_gb,
            gpu=task.gpu,
            image=task.image,
            workspace_id=task.workspace_id,
            template_version=task.template_version,
            network_policy_version=task.network_policy_version,
            min_isolation=spec.effective_isolation(),
            allow_providers=[task.provider_id],
            task_type=task_type,
            untrusted_code=untrusted,
            metadata={
                "job_id": task.job_id,
                "task_id": task.task_id,
                "mode": task.invocation_mode.value,
            },
        )
        # Re-check current tenant egress before any provider call. Refuse without
        # retry when the assigned provider cannot enforce restricted egress.
        if untrusted:
            from boxrouter.batch_optimizer import apply_task_type_security
            from boxrouter.policy import PolicyViolationError

            check_req = apply_task_type_security(req)
            try:
                pol = self._router.policy.enforce(tenant_id=task.tenant_id, request=check_req)
                if task.provider_id not in pol.allowed_providers:
                    raise PolicyViolationError(
                        f"Provider '{task.provider_id}' is not allowed by current tenant policy",
                        policy_decision=pol,
                    )
            except PolicyViolationError as exc:
                self._fail_task_policy(task, task_res_id, str(exc))
                return

        t_start = time.perf_counter()
        # T-3: bind this claimed task's reservation for spawn()/warm_pool.acquire() through
        # the scheduler-only context channel instead of public keyword arguments.
        with bind_task_reservation(task_res_id, task.job_id):
            try:
                self._router.store.renew_task_lease(task.task_id, worker_id, lease_ttl_sec=120)

                if task.invocation_mode == InvocationMode.WARM_POOL_REUSE and use_warm_pool:
                    box = self._router.warm_pool.acquire(
                        req,
                        provider_id=task.provider_id,
                        lease_owner=worker_id,
                        tenant_id=task.tenant_id,
                    )
                    startup_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
                    self._router.store.mark_task_running(task.task_id, box.sandbox_id, queue_wait_ms, startup_ms)
                    healthy = True
                    try:
                        res = box.exec(task.command)
                        if res.exit_code == 124:
                            healthy = False
                    except BaseException:
                        healthy = False
                        raise
                    finally:
                        self._router.warm_pool.release(box, healthy=healthy)

                    runtime_sec = max(0.001, res.duration_ms / 1000.0)
                    measured = 0.0 if box.record.uses_free_tier else self._recorded_cost(
                        spec, task, runtime_sec, InvocationMode.WARM_POOL_REUSE
                    )
                    self._finalize_task(task, box.sandbox_id, res.exit_code, res.stdout, res.stderr, startup_ms, res.duration_ms, measured, runtime_sec)
                    return

                if task.invocation_mode == InvocationMode.BATCH_JOB and spec.capabilities.supports_batch_jobs:
                    from boxrouter.finops import BudgetExceededError

                    lease_id = self._router.registry.reserve_capacity(task.provider_id, task.estimated_cost_usd, False)
                    if not lease_id:
                        self._requeue_for_capacity(task, "provider_quota_busy")
                        return
                    active_batch_res_id: Optional[str] = None
                    try:
                        # U-2: verify or re-reserve budget before submit_batch() so an interrupted
                        # and requeued BATCH_JOB task cannot bypass tenant/project daily limits.
                        b_res, active_batch_res_id = self._router.finops.reserve_budget(
                            tenant_id=task.tenant_id,
                            estimated_cost_usd=task.estimated_cost_usd,
                            project_id=task.project_id,
                            agent_id=task.agent_id,
                            provider_id=task.provider_id,
                            duration_sec=req.timeout_sec,
                            task_count=1,
                            gpu_hours=(req.timeout_sec / 3600.0) if task.gpu else 0.0,
                            concurrent_increment=0,
                            concurrent_count=0,
                            ttl_sec=max(60, req.timeout_sec + 30),
                            job_id=task.job_id,
                            transfer_reservation_id=task_res_id,
                            transfer_job_id=task.job_id,
                        )
                        if not b_res.allowed:
                            self._router.store.log_event(
                                action="budget_rejected",
                                tenant_id=task.tenant_id,
                                job_id=task.job_id,
                                provider_id=task.provider_id,
                                status="denied",
                                details={
                                    "action": b_res.action,
                                    "reasons": b_res.reasons,
                                    "task_id": task.task_id,
                                    "source": "batch_task_execute",
                                },
                            )
                            raise BudgetExceededError(
                                f"Budget exceeded ({b_res.action}): {'; '.join(b_res.reasons)}",
                                result=b_res,
                                action=b_res.action,
                            )
                        adapter = self._router._adapters[task.provider_id]
                        startup_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
                        self._router.store.mark_task_running(task.task_id, f"batch_{task.task_id}", queue_wait_ms, startup_ms)
                        results = self._router._submit_batch_with_credentials(
                            task.tenant_id, task.provider_id, adapter, req, [task.command]
                        )
                        res = results[0]
                        runtime_sec = max(0.001, res.duration_ms / 1000.0)
                        measured = self._recorded_cost(spec, task, runtime_sec, InvocationMode.BATCH_JOB)
                        # R-2: record FinOps cost (daily task count) and release the task's
                        # submit_job reservation, mirroring _execute_claimed_batch.
                        self._router.finops.record_execution_cost(
                            tenant_id=task.tenant_id,
                            provider_id=task.provider_id,
                            estimated_cost_usd=task.estimated_cost_usd,
                            runtime_calculated_cost_usd=measured,
                            sandbox_id=f"batch_{task.task_id}",
                            job_id=task.job_id,
                            task_id=task.task_id,
                            project_id=task.project_id,
                            agent_id=task.agent_id,
                            duration_sec=runtime_sec,
                            vcpu=task.vcpu,
                            gpu_hours=(runtime_sec / 3600.0) if task.gpu else 0.0,
                            release_reservation_ids=[task_res_id, active_batch_res_id],
                        )
                        if active_batch_res_id and active_batch_res_id != task_res_id:
                            self._router.finops.release_budget_reservation(active_batch_res_id)
                            active_batch_res_id = None
                        self._router.finops.release_budget_reservation(task_res_id)
                        self._finalize_task(task, f"batch_{task.task_id}", res.exit_code, res.stdout, res.stderr, startup_ms, res.duration_ms, measured, runtime_sec)
                    except BaseException:
                        if active_batch_res_id and active_batch_res_id != task_res_id:
                            self._router.finops.release_budget_reservation(active_batch_res_id)
                        raise
                    finally:
                        self._router.registry.release_capacity(task.provider_id, task.estimated_cost_usd, 0.0, False, lease_id=lease_id)
                    return

                if task.invocation_mode == InvocationMode.PAUSE_RESUME_SESSION and spec.capabilities.supports_pause_resume:
                    with self._router.spawn(
                        req,
                        tenant_id=task.tenant_id,
                    ) as box:
                        startup_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
                        self._router.store.mark_task_running(task.task_id, box.sandbox_id, queue_wait_ms, startup_ms)
                        res = box.exec(task.command)
                        box.pause()
                        box.resume()
                        runtime_sec = max(0.001, res.duration_ms / 1000.0)
                        measured = 0.0 if box.record.uses_free_tier else self._recorded_cost(
                            spec, task, runtime_sec, InvocationMode.PAUSE_RESUME_SESSION
                        )
                        self._finalize_task(task, box.sandbox_id, res.exit_code, res.stdout, res.stderr, startup_ms, res.duration_ms, measured, runtime_sec)
                    return

                with self._router.spawn(
                    req,
                    tenant_id=task.tenant_id,
                ) as box:
                    startup_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
                    self._router.store.mark_task_running(task.task_id, box.sandbox_id, queue_wait_ms, startup_ms)
                    res = box.exec(task.command)
                    runtime_sec = max(0.001, res.duration_ms / 1000.0)
                    measured = 0.0 if box.record.uses_free_tier else self._recorded_cost(
                        spec, task, runtime_sec, task.invocation_mode
                    )
                    self._finalize_task(task, box.sandbox_id, res.exit_code, res.stdout, res.stderr, startup_ms, res.duration_ms, measured, runtime_sec)

            except Exception as exc:
                from boxrouter.policy import PolicyViolationError

                err_str = str(exc)
                if isinstance(exc, PolicyViolationError):
                    self._fail_task_policy(task, task_res_id, err_str)
                    return
                if self._is_capacity_wait(exc, err_str):
                    # Provider capacity is temporarily busy (e.g. more parallel tasks than
                    # max_concurrent). This is back-pressure, not a task failure, so keep
                    # re-queueing until a slot frees up or the job deadline expires,
                    # instead of exhausting the failure retry budget after a few short waits.
                    self._requeue_for_capacity(task, err_str)
                    return

                classified = classify_error(exc)
                if classified.action == RetryAction.NO_RETRY:
                    self._router.finops.release_budget_reservation(task_res_id)
                    self._router.store.complete_task(
                        task.task_id,
                        TaskStatus.FAILED,
                        1,
                        "",
                        err_str,
                        round((time.perf_counter() - t_start) * 1000.0, 2),
                        0.0,
                        CostSource.RUNTIME_MEASURED,
                        failure_category=classified.category.value,
                        final_error=err_str,
                    )
                    return
                if task.attempt <= task.max_retries:
                    backoff_sec = min(5.0, (0.05 * (2 ** task.attempt)) + random.uniform(0.0, 0.05))
                    next_retry = datetime.now(timezone.utc) + timedelta(seconds=backoff_sec)
                    self._router.store.complete_task(
                        task.task_id,
                        TaskStatus.RETRY_WAIT,
                        None,
                        "",
                        err_str,
                        round((time.perf_counter() - t_start) * 1000.0, 2),
                        0.0,
                        CostSource.RUNTIME_MEASURED,
                        next_retry_at=next_retry,
                        failure_category="provider_error",
                        final_error=err_str,
                    )
                    self._router.store.log_event(
                        action="task_retry",
                        tenant_id=task.tenant_id,
                        job_id=task.job_id,
                        provider_id=task.provider_id,
                        status="retry_wait",
                        details={"task_id": task.task_id, "attempt": task.attempt, "error": err_str},
                    )
                else:
                    self._router.finops.release_budget_reservation(task_res_id)
                    self._router.store.complete_task(
                        task.task_id,
                        TaskStatus.RETRY_EXHAUSTED,
                        1,
                        "",
                        err_str,
                        round((time.perf_counter() - t_start) * 1000.0, 2),
                        0.0,
                        CostSource.RUNTIME_MEASURED,
                        failure_category="retry_exhausted",
                        final_error=err_str,
                    )

            except BaseException as exc:
                # T-2 (and S-3/R-3): release bres_tsk_{task_id} so the reservation is never
                # leaked, but keep the interrupted task retryable (at-least-once delivery)
                # instead of failing it terminally. The task goes back to 'queued' and the
                # retry takes a fresh reservation.
                self._router.finops.release_budget_reservation(task_res_id)
                try:
                    self._requeue_interrupted_task(task.task_id, exc)
                except Exception:
                    # Leave it 'claimed'/'running'; lease expiry recovery re-queues it.
                    pass
                raise

    def _warm_pool_packing(self, task: TaskRecord) -> tuple[int, int]:
        """Shard call_count and calls_per_reused_sandbox from the job plan.

        Uses the pack size stored on the shard. sandboxes_needed is capped by
        max_concurrent for capacity accounting and must not be used to recover
        packing (that misprices shards above provider concurrency).
        """
        import math

        from boxrouter.models import InvocationMode

        job = self._router.store.get_job(task.job_id)
        if job is not None and job.plan is not None:
            for sh in job.plan.shards:
                if sh.shard_id == task.shard_id:
                    n = max(1, int(sh.call_count))
                    stored = int(getattr(sh, "calls_per_reused_sandbox", 0) or 0)
                    if sh.invocation_mode == InvocationMode.WARM_POOL_REUSE and stored >= 1:
                        return n, stored
                    boxes = max(1, int(sh.sandboxes_needed))
                    pack = max(1, int(math.ceil(n / boxes)))
                    return n, pack
        return 1, 10

    def _recorded_cost(self, spec: Any, task: TaskRecord, runtime_sec: float, mode: InvocationMode) -> float:
        """Executed-task cost on the planner's sourced billing basis."""
        if mode not in (
            InvocationMode.EPHEMERAL_PER_CALL,
            InvocationMode.WARM_POOL_REUSE,
            InvocationMode.BATCH_JOB,
            InvocationMode.PAUSE_RESUME_SESSION,
        ):
            mode = InvocationMode.EPHEMERAL_PER_CALL
        shard_n, pack = (1, 10)
        if mode == InvocationMode.WARM_POOL_REUSE:
            shard_n, pack = self._warm_pool_packing(task)
        return self._router.batch_optimizer.recorded_execution_cost_usd(
            spec,
            vcpu=task.vcpu,
            ram_gb=task.ram_gb,
            gpu=task.gpu,
            runtime_sec=runtime_sec,
            mode=mode,
            idle_sec=task.avg_idle_sec,
            calls_per_reused_sandbox=pack,
            shard_call_count=shard_n,
        )

    def _requeue_interrupted_task(self, task_id: str, exc: BaseException) -> None:
        """Return a task interrupted by a BaseException to a retryable state (T-2).

        Mirrors stale-lease recovery: back to 'queued' while the attempt budget allows,
        otherwise 'retry_exhausted'. Only tasks still owned by this execution
        ('claimed'/'running') are touched, so a task that already reached a terminal
        state is never resurrected.
        """
        now_iso = datetime.now(timezone.utc).isoformat()
        err_str = f"worker_interrupted: {type(exc).__name__}"
        store = self._router.store
        with store._lock:
            store._conn.execute(
                """
                UPDATE tasks
                SET status = CASE WHEN attempt <= max_retries THEN 'queued' ELSE 'retry_exhausted' END,
                    lease_owner = NULL, lease_expires_at = NULL,
                    failure_category = 'worker_interrupted', final_error = ?, updated_at = ?
                WHERE task_id = ? AND status IN ('claimed', 'running')
                """,
                (err_str, now_iso, task_id),
            )

    @staticmethod
    def _is_capacity_wait(exc: Exception, err_str: str) -> bool:
        """True when the error means 'try again once capacity frees', not a real failure."""
        if "concurrency_saturated" in err_str or "capacity reservation" in err_str or "provider_quota_busy" in err_str:
            return True
        decision = getattr(exc, "decision", None)
        if decision is not None and getattr(decision, "selected_provider", None) is None:
            # Only a capacity wait if some candidate is blocked solely by concurrency;
            # candidates rejected for isolation/policy reasons will not free up later.
            if any(
                c.rejection_reasons and all(r.startswith("concurrency_saturated") for r in c.rejection_reasons)
                for c in decision.candidates
            ):
                return True
        return False

    def _requeue_for_capacity(self, task: TaskRecord, reason: str) -> None:
        next_retry = datetime.now(timezone.utc) + timedelta(milliseconds=40 + random.randint(0, 30))
        self._router.store.complete_task(
            task.task_id,
            TaskStatus.RETRY_WAIT,
            None,
            "",
            reason,
            0.0,
            0.0,
            CostSource.RUNTIME_MEASURED,
            next_retry_at=next_retry,
            failure_category="capacity_busy",
        )

    def _finalize_task(
        self,
        task: TaskRecord,
        sandbox_id: str,
        exit_code: int,
        stdout: str,
        stderr: str,
        startup_ms: float,
        exec_ms: float,
        measured_cost: float,
        runtime_sec: float,
    ) -> None:
        if exit_code == 0:
            status = TaskStatus.SUCCEEDED
            fail_cat = None
            final_err = None
        elif exit_code == 124:
            status = TaskStatus.TIMED_OUT
            fail_cat = "command_timeout"
            final_err = stderr or "Command timed out"
        else:
            status = TaskStatus.FAILED
            fail_cat = "nonzero_exit"
            final_err = stderr or f"Exit code {exit_code}"

        self._router.store.complete_task(
            task.task_id,
            status,
            exit_code,
            stdout,
            stderr,
            exec_ms,
            measured_cost,
            CostSource.RUNTIME_MEASURED,
            failure_category=fail_cat,
            final_error=final_err,
        )
        self._router.store.record_cost_entry(
            tenant_id=task.tenant_id,
            provider_id=task.provider_id,
            estimated_cost_usd=task.estimated_cost_usd,
            measured_cost_usd=measured_cost,
            cost_source=CostSource.RUNTIME_MEASURED,
            job_id=task.job_id,
            task_id=task.task_id,
            sandbox_id=sandbox_id,
            invocation_mode=task.invocation_mode.value,
            cold_start_ms=startup_ms,
            runtime_sec=runtime_sec,
        )
