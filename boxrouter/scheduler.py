from __future__ import annotations

import random
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any, Dict, List, Optional

from boxrouter.errors import RetryAction, classify_error
from boxrouter.models import (
    BatchExecutionResult,
    BatchRequest,
    CostSource,
    InvocationMode,
    IsolationLevel,
    JobRecord,
    JobStatus,
    SandboxRequest,
    TaskRecord,
    TaskStatus,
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
    ) -> JobRecord:
        if request.idempotency_key:
            existing = self._router.store.find_job_by_idempotency(tenant_id, request.idempotency_key)
            if existing is not None:
                return existing

        # Enforce persisted tenant policy on every task group BEFORE planning/enqueuing
        from boxrouter.finops import BudgetExceededError, OverBudgetAction

        enforced_request = request.model_copy(deep=True)
        for group in enforced_request.groups:
            group_req = SandboxRequest(
                task_type=group.task_type,
                vcpu=group.vcpu or 1,
                ram_gb=group.ram_gb or 1.0,
                gpu=group.gpu,
                image=group.image,
                timeout_sec=max(10, group.avg_active_sec + group.avg_idle_sec),
                min_isolation=group.min_isolation or IsolationLevel.PROCESS,
                privacy_zone=group.privacy_zone,
                workspace_id=group.workspace_id,
                allow_providers=group.allow_providers,
                deny_providers=list(group.deny_providers),
            )
            pol_dec = self._router.policy.enforce(tenant_id=tenant_id, request=group_req)
            group.allow_providers = list(pol_dec.allowed_providers)
            group.min_isolation = pol_dec.enforced_min_isolation

        plan = self._router.plan_batch(enforced_request, allow_queued_overflow=True)

        def _evaluate_plan_budget(cur_req: BatchRequest, cur_plan: Any) -> tuple[Any, List[str]]:
            gmap = {g.group_id: g for g in cur_req.groups}
            total_tasks = sum(s.call_count for s in cur_plan.shards) or sum(g.count for g in cur_req.groups)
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
                entry = per_prov.setdefault(
                    sh.provider_id, {"cost": 0.0, "tasks": 0, "gpu_hours": 0.0, "max_dur": 0}
                )
                entry["cost"] += float(max(sh.raw_cost_usd, sh.effective_cost_usd))
                entry["tasks"] += int(sh.call_count)
                entry["gpu_hours"] += sh_gpu_hrs
                entry["max_dur"] = max(int(entry["max_dur"]), dur)

            overall = self._router.finops.check_budget(
                tenant_id=tenant_id,
                estimated_cost_usd=max(cur_plan.optimized_raw_cost_usd, cur_plan.optimized_effective_cost_usd),
                project_id=cur_req.project_id,
                agent_id=cur_req.agent_id,
                provider_id=None,
                duration_sec=max_dur,
                task_count=total_tasks,
                gpu_hours=total_gpu_hours,
                concurrent_increment=1 if total_tasks > 0 else 0,
            )
            offending: List[str] = []
            first_fail = None if overall.allowed else overall
            for pid, info in per_prov.items():
                p_res = self._router.finops.check_budget(
                    tenant_id=tenant_id,
                    estimated_cost_usd=info["cost"],
                    project_id=cur_req.project_id,
                    agent_id=cur_req.agent_id,
                    provider_id=pid,
                    duration_sec=info["max_dur"],
                    task_count=info["tasks"],
                    gpu_hours=info["gpu_hours"],
                    concurrent_increment=1 if info["tasks"] > 0 else 0,
                )
                if not p_res.allowed:
                    offending.append(pid)
                    if first_fail is None:
                        first_fail = p_res
            return (first_fail if first_fail is not None else overall), offending

        # Enforce FinOps budget honestly before creating durable job tasks
        budget_res, offending_pids = _evaluate_plan_budget(enforced_request, plan)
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
                    alt_plan = self._router.plan_batch(alt_req, allow_queued_overflow=True)
                    if alt_plan.shards and alt_plan.unallocated_calls == 0:
                        alt_budget, _ = _evaluate_plan_budget(alt_req, alt_plan)
                        if alt_budget.allowed:
                            enforced_request = alt_req
                            plan = alt_plan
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
                    grp.vcpu = 1
                    grp.ram_gb = min(grp.ram_gb or 1.0, 0.5)
                    grp.gpu = None
                    dg_group_req = SandboxRequest(
                        task_type=grp.task_type,
                        vcpu=grp.vcpu,
                        ram_gb=grp.ram_gb,
                        gpu=None,
                        image=grp.image,
                        timeout_sec=max(10, grp.avg_active_sec + grp.avg_idle_sec),
                        min_isolation=grp.min_isolation or IsolationLevel.PROCESS,
                        privacy_zone=grp.privacy_zone,
                        workspace_id=grp.workspace_id,
                        allow_providers=grp.allow_providers,
                        deny_providers=list(grp.deny_providers),
                    )
                    try:
                        dg_pol = self._router.policy.enforce(tenant_id=tenant_id, request=dg_group_req)
                    except Exception:
                        policy_ok = False
                        break
                    grp.allow_providers = list(dg_pol.allowed_providers)
                    grp.min_isolation = dg_pol.enforced_min_isolation
                if policy_ok:
                    dg_plan = self._router.plan_batch(dg_req, allow_queued_overflow=True)
                    if dg_plan.shards and dg_plan.unallocated_calls == 0:
                        dg_budget, _ = _evaluate_plan_budget(dg_req, dg_plan)
                        if dg_budget.allowed:
                            enforced_request = dg_req
                            plan = dg_plan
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
        now = datetime.now(timezone.utc)
        now_iso = now.isoformat()
        job_id = f"job_{uuid.uuid4().hex[:12]}"
        tid = trace_id or f"tr_{uuid.uuid4().hex[:12]}"
        deadline_at = now + timedelta(seconds=request.deadline_sec) if request.deadline_sec else None

        group_map = {g.group_id: g for g in request.groups}
        cmd_cursors: Dict[str, int] = {g.group_id: 0 for g in request.groups}
        task_rows: List[tuple[Any, ...]] = []

        for shard in plan.shards:
            group = group_map[shard.group_id]
            start = cmd_cursors[shard.group_id]
            est_per_task = round(shard.effective_cost_usd / max(1, shard.call_count), 6)
            for i in range(shard.call_count):
                if group.commands:
                    cmd_idx = start + i
                    cmd = group.commands[cmd_idx] if cmd_idx < len(group.commands) else group.commands[-1]
                else:
                    cmd = f"echo ok_{shard.shard_id}_{i}"
                task_rows.append((
                    f"tsk_{uuid.uuid4().hex[:14]}",
                    job_id,
                    tenant_id,
                    group.workspace_id,
                    group.template_version,
                    group.network_policy_version,
                    shard.shard_id,
                    shard.provider_id,
                    shard.invocation_mode.value,
                    cmd,
                    shard.assigned_vcpu,
                    shard.assigned_ram_gb,
                    shard.assigned_gpu,
                    group.image,
                    group.avg_idle_sec,
                    TaskStatus.QUEUED.value,
                    request.max_retries,
                    est_per_task,
                    now_iso,
                    now_iso,
                ))
            cmd_cursors[shard.group_id] = start + shard.call_count

        job = JobRecord(
            job_id=job_id,
            tenant_id=tenant_id,
            trace_id=tid,
            idempotency_key=request.idempotency_key,
            status=JobStatus.QUEUED if task_rows else JobStatus.FAILED,
            total_tasks=len(task_rows),
            queued_tasks=len(task_rows),
            estimated_cost_usd=plan.optimized_effective_cost_usd,
            measured_cost_usd=0.0,
            created_at=now,
            deadline_at=deadline_at,
            plan=plan,
        )
        self._router.store.create_job_with_tasks(job, task_rows)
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

        total_est = round(sum(t.estimated_cost_usd for t in tasks), 6)
        lease_id = self._router.registry.reserve_capacity(head.provider_id, total_est, False)
        if not lease_id:
            for t in tasks:
                self._requeue_for_capacity(t, "provider_quota_busy")
            return

        req = SandboxRequest(
            workload=WorkloadProfile.COST_OPTIMIZED,
            vcpu=head.vcpu,
            ram_gb=head.ram_gb,
            gpu=head.gpu,
            image=head.image,
            workspace_id=head.workspace_id,
            template_version=head.template_version,
            network_policy_version=head.network_policy_version,
            min_isolation=spec.effective_isolation(),
            allow_providers=[head.provider_id],
            metadata={"job_id": head.job_id, "shard_id": head.shard_id, "batch_size": len(tasks)},
        )
        t_start = time.perf_counter()
        batch_sbx_id = f"batch_{head.shard_id}_{uuid.uuid4().hex[:6]}"
        try:
            now = datetime.now(timezone.utc)
            startup_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
            for t in tasks:
                q_wait = max(0.0, round((now - t.created_at).total_seconds() * 1000.0, 2))
                self._router.store.mark_task_running(t.task_id, batch_sbx_id, q_wait, startup_ms)

            adapter = self._router._adapters[head.provider_id]
            commands = [t.command for t in tasks]
            results = adapter.submit_batch(req, commands)

            total_runtime_sec = max(0.01, sum(r.duration_ms for r in results) / 1000.0)
            total_batch_cost = round(
                spec.pricing.estimate_cost_usd(head.vcpu, head.ram_gb, total_runtime_sec, gpu=head.gpu)
                * spec.pricing.batch_discount_multiplier,
                6,
            )
            per_task_cost = round(total_batch_cost / max(1, len(tasks)), 6)

            for t, res in zip(tasks, results):
                self._finalize_task(
                    t,
                    batch_sbx_id,
                    res.exit_code,
                    res.stdout,
                    res.stderr,
                    startup_ms,
                    res.duration_ms,
                    per_task_cost,
                    max(0.001, res.duration_ms / 1000.0),
                )
        except Exception as exc:
            err_str = str(exc)
            for t in tasks:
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
        finally:
            self._router.registry.release_capacity(head.provider_id, total_est, 0.0, False, lease_id=lease_id)

    def _execute_claimed_task(self, task: TaskRecord, worker_id: str, use_warm_pool: bool) -> None:
        job = self._router.store.get_job(task.job_id)
        if job and job.status == JobStatus.CANCELLED:
            self._router.store.complete_task(
                task.task_id, TaskStatus.CANCELLED, None, "", "job_cancelled", 0.0, 0.0, CostSource.RUNTIME_MEASURED
            )
            return

        now = datetime.now(timezone.utc)
        queue_wait_ms = max(0.0, round((now - task.created_at).total_seconds() * 1000.0, 2))
        spec = self._router.registry.get_spec(task.provider_id)
        req = SandboxRequest(
            workload=WorkloadProfile.COST_OPTIMIZED,
            vcpu=task.vcpu,
            ram_gb=task.ram_gb,
            gpu=task.gpu,
            image=task.image,
            workspace_id=task.workspace_id,
            template_version=task.template_version,
            network_policy_version=task.network_policy_version,
            min_isolation=spec.effective_isolation(),
            allow_providers=[task.provider_id],
            metadata={"job_id": task.job_id, "task_id": task.task_id, "mode": task.invocation_mode.value},
        )

        t_start = time.perf_counter()
        try:
            self._router.store.renew_task_lease(task.task_id, worker_id, lease_ttl_sec=120)

            if task.invocation_mode == InvocationMode.WARM_POOL_REUSE and use_warm_pool:
                box = self._router.warm_pool.acquire(
                    req, provider_id=task.provider_id, lease_owner=worker_id, tenant_id=task.tenant_id
                )
                startup_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
                self._router.store.mark_task_running(task.task_id, box.sandbox_id, queue_wait_ms, startup_ms)
                healthy = True
                try:
                    res = box.exec(task.command)
                    if res.exit_code == 124:
                        healthy = False
                except Exception:
                    healthy = False
                    raise
                finally:
                    self._router.warm_pool.release(box, healthy=healthy)

                runtime_sec = max(0.001, res.duration_ms / 1000.0)
                measured = 0.0 if box.record.uses_free_tier else spec.pricing.estimate_cost_usd(
                    task.vcpu, task.ram_gb, runtime_sec, gpu=task.gpu
                )
                self._finalize_task(task, box.sandbox_id, res.exit_code, res.stdout, res.stderr, startup_ms, res.duration_ms, measured, runtime_sec)
                return

            if task.invocation_mode == InvocationMode.BATCH_JOB and spec.capabilities.supports_batch_jobs:
                lease_id = self._router.registry.reserve_capacity(task.provider_id, task.estimated_cost_usd, False)
                if not lease_id:
                    self._requeue_for_capacity(task, "provider_quota_busy")
                    return
                try:
                    adapter = self._router._adapters[task.provider_id]
                    startup_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
                    self._router.store.mark_task_running(task.task_id, f"batch_{task.task_id}", queue_wait_ms, startup_ms)
                    results = adapter.submit_batch(req, [task.command])
                    res = results[0]
                    runtime_sec = max(0.001, res.duration_ms / 1000.0)
                    raw_m = spec.pricing.estimate_cost_usd(task.vcpu, task.ram_gb, runtime_sec, gpu=task.gpu)
                    measured = round(raw_m * spec.pricing.batch_discount_multiplier, 6)
                    self._finalize_task(task, f"batch_{task.task_id}", res.exit_code, res.stdout, res.stderr, startup_ms, res.duration_ms, measured, runtime_sec)
                finally:
                    self._router.registry.release_capacity(task.provider_id, task.estimated_cost_usd, 0.0, False, lease_id=lease_id)
                return

            if task.invocation_mode == InvocationMode.PAUSE_RESUME_SESSION and spec.capabilities.supports_pause_resume:
                with self._router.spawn(req, tenant_id=task.tenant_id) as box:
                    startup_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
                    self._router.store.mark_task_running(task.task_id, box.sandbox_id, queue_wait_ms, startup_ms)
                    res = box.exec(task.command)
                    box.pause()
                    box.resume()
                    runtime_sec = max(0.001, res.duration_ms / 1000.0)
                    measured = 0.0 if box.record.uses_free_tier else spec.pricing.estimate_cost_usd(
                        task.vcpu, task.ram_gb, runtime_sec, gpu=task.gpu
                    )
                    self._finalize_task(task, box.sandbox_id, res.exit_code, res.stdout, res.stderr, startup_ms, res.duration_ms, measured, runtime_sec)
                return

            with self._router.spawn(req, tenant_id=task.tenant_id) as box:
                startup_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
                self._router.store.mark_task_running(task.task_id, box.sandbox_id, queue_wait_ms, startup_ms)
                res = box.exec(task.command)
                runtime_sec = max(0.001, res.duration_ms / 1000.0)
                measured = 0.0 if box.record.uses_free_tier else spec.pricing.estimate_cost_usd(
                    task.vcpu, task.ram_gb, runtime_sec, gpu=task.gpu
                )
                self._finalize_task(task, box.sandbox_id, res.exit_code, res.stdout, res.stderr, startup_ms, res.duration_ms, measured, runtime_sec)

        except Exception as exc:
            err_str = str(exc)
            if self._is_capacity_wait(exc, err_str):
                # Provider capacity is temporarily busy (e.g. more parallel tasks than
                # max_concurrent). This is back-pressure, not a task failure, so keep
                # re-queueing until a slot frees up or the job deadline expires,
                # instead of exhausting the failure retry budget after a few short waits.
                self._requeue_for_capacity(task, err_str)
                return

            classified = classify_error(exc)
            if classified.action == RetryAction.NO_RETRY:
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
