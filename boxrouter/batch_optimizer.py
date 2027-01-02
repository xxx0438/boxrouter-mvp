from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from boxrouter.models import (
    ISOLATION_RANK,
    BatchPlan,
    BatchRequest,
    BatchSplitShard,
    BatchTaskGroup,
    InvocationMode,
    IsolationLevel,
    ProviderSpec,
    ProviderTier,
    TaskType,
)
from boxrouter.registry import ProviderRegistry
from boxrouter.router import WorkloadAwareRouter, adapter_memory_pause, profile_resource_limits


@dataclass(frozen=True)
class TaskRightSizeProfile:
    vcpu: int
    ram_gb: float
    gpu: Optional[str]
    min_isolation: IsolationLevel
    allow_reuse: bool
    untrusted_code: bool
    preferred_modes: Tuple[InvocationMode, ...]


TASK_PROFILES: Dict[TaskType, TaskRightSizeProfile] = {
    TaskType.LIGHTWEIGHT_SCRIPT: TaskRightSizeProfile(
        vcpu=1,
        ram_gb=1.0,
        gpu=None,
        min_isolation=IsolationLevel.PROCESS,
        allow_reuse=True,
        untrusted_code=False,
        preferred_modes=(
            InvocationMode.WARM_POOL_REUSE,
            InvocationMode.BATCH_JOB,
            InvocationMode.EPHEMERAL_PER_CALL,
        ),
    ),
    TaskType.INTERACTIVE_AGENT: TaskRightSizeProfile(
        vcpu=2,
        ram_gb=4.0,
        gpu=None,
        min_isolation=IsolationLevel.CONTAINER,
        allow_reuse=False,
        untrusted_code=False,
        preferred_modes=(
            InvocationMode.PAUSE_RESUME_SESSION,
            InvocationMode.EPHEMERAL_PER_CALL,
        ),
    ),
    TaskType.CI_BUILD_TEST: TaskRightSizeProfile(
        vcpu=4,
        ram_gb=8.0,
        gpu=None,
        min_isolation=IsolationLevel.CONTAINER,
        allow_reuse=True,
        untrusted_code=False,
        preferred_modes=(
            InvocationMode.BATCH_JOB,
            InvocationMode.WARM_POOL_REUSE,
            InvocationMode.EPHEMERAL_PER_CALL,
        ),
    ),
    TaskType.HEAVY_GPU_INFERENCE: TaskRightSizeProfile(
        vcpu=4,
        ram_gb=16.0,
        gpu="A100",
        min_isolation=IsolationLevel.GVISOR,
        allow_reuse=True,
        untrusted_code=False,
        preferred_modes=(
            InvocationMode.WARM_POOL_REUSE,
            InvocationMode.BATCH_JOB,
            InvocationMode.EPHEMERAL_PER_CALL,
        ),
    ),
    TaskType.UNTRUSTED_CODE_EVAL: TaskRightSizeProfile(
        vcpu=1,
        ram_gb=2.0,
        gpu=None,
        min_isolation=IsolationLevel.MICROVM,
        allow_reuse=False,
        untrusted_code=True,
        preferred_modes=(
            InvocationMode.BATCH_JOB,
            InvocationMode.EPHEMERAL_PER_CALL,
        ),
    ),
}



def raise_isolation_floor(
    profile_floor: IsolationLevel, caller_min: Optional[IsolationLevel]
) -> IsolationLevel:
    """Effective isolation floor: caller may raise the profile floor, never lower it."""
    if caller_min is None:
        return profile_floor
    if ISOLATION_RANK[caller_min] >= ISOLATION_RANK[profile_floor]:
        return caller_min
    return profile_floor


def apply_task_type_security(request: "SandboxRequest") -> "SandboxRequest":
    """Align direct spawn / warm-pool acquire with the batch security profile.

    When task_type is set, raise min_isolation to at least the profile floor and
    treat untrusted_code_eval as untrusted even if untrusted_code was left False.
    """
    if request.task_type is None:
        return request
    prof = TASK_PROFILES.get(request.task_type)
    if prof is None:
        return request
    out = request.model_copy(deep=True)
    if prof.untrusted_code:
        out.untrusted_code = True
    out.min_isolation = raise_isolation_floor(prof.min_isolation, out.min_isolation)
    return out


def apply_untrusted_task_type_security(request: "SandboxRequest") -> "SandboxRequest":
    """Advisory paths (route / dry-run / policy evaluate): apply the security
    profile only when the task type is untrusted (untrusted_code_eval).

    Such a request is treated as untrusted and held to at least the profile
    floor (microVM), whatever the caller set. Other task types keep the
    advisory result they had, e.g. simulated cloud providers, whose effective
    isolation is PROCESS, are not newly excluded by trusted profile floors.
    """
    if request.task_type is None:
        return request
    prof = TASK_PROFILES.get(request.task_type)
    if prof is None or not prof.untrusted_code:
        return request
    return apply_task_type_security(request)


def sourced_batch_discount(spec: ProviderSpec) -> float:
    """Batch-job discount, only if provider_capabilities.yaml records one with sources."""
    billing = (spec.execution_profile or {}).get("billing", {}) or {}
    value = billing.get("batch_discount_multiplier")
    sources = billing.get("batch_discount_sources") or []
    if isinstance(value, (int, float)) and not isinstance(value, bool) and 0.0 < float(value) <= 1.0 and sources:
        return float(value)
    return 1.0


def paused_idle_pricing(spec: ProviderSpec) -> Tuple[str, Optional[float]]:
    """How to price idle time of a paused sandbox.

    Returns ("rate", usd_per_gib_hour) when provider_capabilities.yaml records a
    paused rate with sources, ("catalog", None) for self-hosted providers with no
    usage charge, otherwise ("running", None): unknown paused billing is priced
    as if the sandbox were still running.
    """
    billing = (spec.execution_profile or {}).get("billing", {}) or {}
    if spec.tier == ProviderTier.SELF_HOSTED or billing.get("basis") == "none_self_hosted":
        return "catalog", None
    value = billing.get("paused_ram_gb_hour_usd")
    sources = billing.get("paused_billing_sources") or []
    if isinstance(value, (int, float)) and not isinstance(value, bool) and float(value) >= 0.0 and sources:
        return "rate", float(value)
    return "running", None


def batch_idle_exclusion_sourced(spec: ProviderSpec) -> bool:
    """True only if provider_capabilities.yaml records, with sources, that batch
    jobs are billed for active time only. Otherwise batch idle time is billed
    like ephemeral idle time."""
    billing = (spec.execution_profile or {}).get("billing", {}) or {}
    return billing.get("batch_billed_active_only") is True and bool(billing.get("batch_billed_active_only_sources"))


def warm_pool_idle_exclusion_sourced(spec: ProviderSpec) -> bool:
    """True only if provider_capabilities.yaml records, with sources, that a
    reused warm sandbox is not billed while idle between calls. Otherwise warm
    pool idle time is billed like ephemeral idle time."""
    billing = (spec.execution_profile or {}).get("billing", {}) or {}
    return billing.get("warm_pool_idle_not_billed") is True and bool(
        billing.get("warm_pool_idle_not_billed_sources")
    )


def _prefer_on_tie(candidate: InvocationMode, current: InvocationMode) -> bool:
    """On equal cost, ephemeral wins over pause/resume session mode.

    With unknown paused billing priced as running, pause/resume costs the same as
    ephemeral; picking pause/resume only because the profile lists it first would
    label a tie as if pausing saved money.
    """
    return candidate == InvocationMode.EPHEMERAL_PER_CALL and current == InvocationMode.PAUSE_RESUME_SESSION


class BatchCostOptimizer:
    """
    Truthful Batch Planner & Cost Optimizer (v0.4).

    Gate C Parity Guarantees:
    - Never selects `BATCH_JOB` unless `spec.capabilities.supports_batch_jobs` is True.
    - Never selects `PAUSE_RESUME_SESSION` unless pause keeps memory through the adapter
      and in the capability file (`adapter_memory_pause`), and the sandbox is not a
      simulated cloud sandbox.
    - Never selects `WARM_POOL_REUSE` unless `spec.capabilities.supports_warm_reuse` is True and reuse allowed.
    - Uses `spec.effective_isolation()` and enforces untrusted-code policy (blocks local_process/simulation).
    - Supports durable queued batches (e.g., 20,000 logical tasks) by planning bounded active
      concurrency (`sandboxes_needed <= provider.max_concurrent`) while allocating all logical calls.
    """

    def __init__(self, registry: ProviderRegistry) -> None:
        self.registry = registry

    def _mode_cost(self, spec: ProviderSpec, **kwargs: Any) -> Tuple[float, int]:
        """Mode cost on the scheduler's billing basis (provider_capabilities.yaml rates).

        Uses the same sourced CPU/RAM/GPU rates, billing unit, minimum billable
        duration, per-invocation fee and Modal minimums as
        WorkloadAwareRouter.compute_total_cost. Catalog volume tiers are not
        applied, because the scheduler does not apply them either.
        """
        billing = (spec.execution_profile or {}).get("billing", {}) or {}
        pricing = spec.pricing.model_copy(deep=True)
        for key in ("vcpu_hour_usd", "ram_gb_hour_usd", "per_invocation_usd", "min_billable_sec", "billing_unit_sec"):
            if billing.get(key) is not None:
                setattr(pricing, key, type(getattr(pricing, key))(billing[key]))
        pricing.volume_tiers = []
        # Catalog batch discounts have no recorded source; only a discount with
        # recorded sources in provider_capabilities.yaml may lower batch-job cost.
        pricing.batch_discount_multiplier = sourced_batch_discount(spec)
        vcpu = float(kwargs.get("vcpu", 1))
        ram = float(kwargs.get("ram_gb", 1.0))
        min_cores = billing.get("min_cpu_cores")
        if min_cores:
            vcpu = max(vcpu, float(min_cores) * 2.0)
        min_mem = billing.get("min_memory_mib")
        if min_mem:
            ram = max(ram, float(min_mem) / 1024.0)
        kwargs["vcpu"] = vcpu
        kwargs["ram_gb"] = ram
        gpu = kwargs.get("gpu")
        if gpu:
            rate, _src = WorkloadAwareRouter._gpu_hour_rate(spec, gpu)
            pricing.gpu_hour_usd = float(rate) if rate is not None else 0.0
        mode = kwargs.get("mode")
        if mode == InvocationMode.BATCH_JOB and not batch_idle_exclusion_sourced(spec):
            # No source says a batch job is billed only for active seconds, so its
            # idle time is priced like an ephemeral sandbox (active + idle). A
            # sourced batch discount, if recorded, still applies.
            cost, boxes = pricing.estimate_mode_cost_usd(
                **{**kwargs, "mode": InvocationMode.EPHEMERAL_PER_CALL}
            )
            return round(cost * pricing.batch_discount_multiplier, 6), boxes
        if mode == InvocationMode.WARM_POOL_REUSE and warm_pool_idle_exclusion_sourced(spec):
            # Sourced: warm sandbox not billed while idle; price active time only.
            kwargs = {**kwargs, "idle_sec_per_call": 0}
        if mode == InvocationMode.PAUSE_RESUME_SESSION:
            paused = paused_idle_pricing(spec)
            if paused[0] == "rate":
                pricing.pause_ram_gb_hour_usd = float(paused[1])
            elif paused[0] != "catalog":
                # Unknown paused billing: price idle time as if the sandbox kept
                # running (CPU + RAM + GPU at the sourced running rates).
                return self._pause_cost_idle_as_running(pricing, **kwargs)
        return pricing.estimate_mode_cost_usd(**kwargs)

    @staticmethod
    def _pause_cost_idle_as_running(pricing: Any, **kwargs: Any) -> Tuple[float, int]:
        call_count = int(kwargs.get("call_count", 0))
        if call_count <= 0:
            return 0.0, 0
        hourly = float(kwargs.get("vcpu", 1)) * pricing.vcpu_hour_usd + float(kwargs.get("ram_gb", 1.0)) * pricing.ram_gb_hour_usd
        if kwargs.get("gpu"):
            hourly += pricing.gpu_hour_usd
        unit = max(1, int(pricing.billing_unit_sec or 1))
        active = float(kwargs.get("active_sec_per_call", 0))
        active_billable = max(active, float(pricing.min_billable_sec), float(unit))
        active_billable = math.ceil(active_billable / unit) * unit
        idle = max(0.0, float(kwargs.get("idle_sec_per_call", 0)))
        idle_billable = math.ceil(idle / unit) * unit
        per_box = pricing.per_invocation_usd + hourly * ((active_billable + idle_billable) / 3600.0)
        return round(call_count * per_box, 6), call_count

    def plan_batch(
        self,
        request: BatchRequest,
        allow_queued_overflow: bool = True,
        tenant_egress_restricted: Optional[bool] = None,
    ) -> BatchPlan:
        """Plan a batch.

        tenant_egress_restricted: True when the tenant policy applied to this
        plan restricts egress (deny_all / allowlist). Used only for exclusion
        notes; None means unknown and no egress reason is added to notes.
        """
        rem_slots: Dict[str, int] = {}
        rem_free_slots: Dict[str, int] = {}
        rem_free_credit: Dict[str, float] = {}

        for spec in self.registry.list_specs(enabled_only=True):
            if not self.registry.is_available(spec.id):
                continue
            st = self.registry.get_state(spec.id)
            avail = max(0, spec.limits.max_concurrent - st.active_sandboxes)
            rem_slots[spec.id] = avail
            if spec.free_tier.kind == "unlimited_local":
                rem_free_slots[spec.id] = avail
                rem_free_credit[spec.id] = float("inf")
            elif spec.free_tier.kind in ("monthly_credit", "one_time_credit"):
                rem_free_slots[spec.id] = max(0, min(avail, spec.free_tier.max_free_concurrent - st.active_sandboxes))
                rem_free_credit[spec.id] = self.registry.available_free_credit_usd(spec.id)
            else:
                rem_free_slots[spec.id] = 0
                rem_free_credit[spec.id] = 0.0

        shards: List[BatchSplitShard] = []
        notes: List[str] = []
        unallocated_total = 0
        naive_total_cost = 0.0
        naive_provider_id: Optional[str] = None
        shard_counter = 0

        for group in request.groups:
            vcpu, ram_gb, gpu, min_iso, allow_reuse, untrusted, candidate_modes = self._resolve_group_profile(group)
            eligible = self._filter_eligible_providers(group, vcpu, ram_gb, gpu, min_iso, untrusted)

            naive_pid, naive_cost = self._estimate_naive_baseline(group, eligible, gpu)
            naive_total_cost += naive_cost
            if naive_pid and naive_provider_id is None:
                naive_provider_id = naive_pid

            remaining_calls = group.count

            # --- LANE 1: Self-hosted baseline ($0 marginal cost) ---
            if request.prefer_self_hosted and remaining_calls > 0:
                self_hosted = [s for s in eligible if s.tier == ProviderTier.SELF_HOSTED]
                self_hosted.sort(key=lambda s: s.priority, reverse=True)
                for spec in self_hosted:
                    if remaining_calls <= 0:
                        break
                    avail_boxes = rem_slots.get(spec.id, 0)
                    if avail_boxes <= 0:
                        continue
                    mode, max_calls_in_slots = self._best_mode_for_capacity(
                        spec, vcpu, ram_gb, gpu, group, candidate_modes, allow_reuse, avail_boxes
                    )
                    take = min(remaining_calls, max_calls_in_slots)
                    if take <= 0:
                        continue
                    raw_cost, boxes_used = self._mode_cost(
                        spec,
                        vcpu=vcpu,
                        ram_gb=ram_gb,
                        active_sec_per_call=group.avg_active_sec,
                        call_count=take,
                        mode=mode,
                        idle_sec_per_call=group.avg_idle_sec,
                        gpu=gpu,
                        calls_per_reused_sandbox=group.calls_per_reused_sandbox,
                    )
                    rem_slots[spec.id] = max(0, rem_slots[spec.id] - boxes_used)
                    shard_counter += 1
                    shards.append(
                        BatchSplitShard(
                            shard_id=f"shard_{shard_counter}",
                            group_id=group.group_id,
                            task_type=group.task_type,
                            provider_id=spec.id,
                            invocation_mode=mode,
                            call_count=take,
                            sandboxes_needed=min(boxes_used, spec.limits.max_concurrent),
                            calls_per_reused_sandbox=(group.calls_per_reused_sandbox if mode == InvocationMode.WARM_POOL_REUSE else 1),
                            assigned_vcpu=vcpu,
                            assigned_ram_gb=ram_gb,
                            assigned_gpu=gpu,
                            uses_free_tier=True,
                            raw_cost_usd=raw_cost,
                            effective_cost_usd=0.0,
                            rationale=f"self_hosted_baseline({mode.value}, right_sized={vcpu}vCPU/{ram_gb}GB)",
                        )
                    )
                    remaining_calls -= take

            # --- LANE 2: Multi-provider cloud free tiers / promotional credits ---
            if request.use_free_tier_first and remaining_calls > 0:
                # Unverified catalog credits do not make a provider free, as in the scheduler.
                cloud_free = [
                    s for s in eligible
                    if s.tier != ProviderTier.SELF_HOSTED
                    and rem_free_slots.get(s.id, 0) > 0
                    and rem_free_credit.get(s.id, 0.0) > 0.0
                    and str(((s.execution_profile or {}).get("billing", {}) or {}).get("free_credit_evidence", "unknown")).lower()
                    in ("measured", "verified", "account_balance")
                ]

                def _free_tier_rank(s: ProviderSpec) -> float:
                    sample_n = max(1, min(remaining_calls, 10))
                    _, raw_c, _ = self._best_mode_cost(s, vcpu, ram_gb, gpu, group, candidate_modes, allow_reuse, sample_n)
                    credit_pref = 0.85 if s.free_tier.kind == "monthly_credit" else 1.0
                    return (raw_c / sample_n) * credit_pref

                cloud_free.sort(key=_free_tier_rank)
                for spec in cloud_free:
                    if remaining_calls <= 0:
                        break
                    avail_free_boxes = min(rem_slots.get(spec.id, 0), rem_free_slots.get(spec.id, 0))
                    if avail_free_boxes <= 0:
                        continue
                    mode, max_calls_in_slots = self._best_mode_for_capacity(
                        spec, vcpu, ram_gb, gpu, group, candidate_modes, allow_reuse, avail_free_boxes
                    )
                    take = min(remaining_calls, max_calls_in_slots)
                    while take > 0:
                        raw_cost, boxes_used = self._mode_cost(
                        spec,
                            vcpu=vcpu,
                            ram_gb=ram_gb,
                            active_sec_per_call=group.avg_active_sec,
                            call_count=take,
                            mode=mode,
                            idle_sec_per_call=group.avg_idle_sec,
                            gpu=gpu,
                            calls_per_reused_sandbox=group.calls_per_reused_sandbox,
                        )
                        if raw_cost <= rem_free_credit[spec.id]:
                            break
                        take = max(0, take // 2)
                    if take <= 0:
                        continue
                    rem_slots[spec.id] = max(0, rem_slots[spec.id] - boxes_used)
                    rem_free_slots[spec.id] = max(0, rem_free_slots[spec.id] - boxes_used)
                    rem_free_credit[spec.id] = max(0.0, round(rem_free_credit[spec.id] - raw_cost, 6))
                    shard_counter += 1
                    shards.append(
                        BatchSplitShard(
                            shard_id=f"shard_{shard_counter}",
                            group_id=group.group_id,
                            task_type=group.task_type,
                            provider_id=spec.id,
                            invocation_mode=mode,
                            call_count=take,
                            sandboxes_needed=min(boxes_used, spec.limits.max_concurrent),
                            calls_per_reused_sandbox=(group.calls_per_reused_sandbox if mode == InvocationMode.WARM_POOL_REUSE else 1),
                            assigned_vcpu=vcpu,
                            assigned_ram_gb=ram_gb,
                            assigned_gpu=gpu,
                            uses_free_tier=True,
                            raw_cost_usd=raw_cost,
                            effective_cost_usd=0.0,
                            rationale=f"free_tier_split({spec.free_tier.kind}, {mode.value})",
                        )
                    )
                    remaining_calls -= take

            # --- LANE 3: Paid overflow (or durable queued overflow for large batches like 20,000 tasks) ---
            if remaining_calls > 0 and eligible:
                scored_paid: List[Tuple[float, ProviderSpec, InvocationMode, int]] = []
                for spec in eligible:
                    avail_boxes = rem_slots.get(spec.id, 0)
                    if avail_boxes <= 0 and not allow_queued_overflow:
                        continue
                    cap_boxes = max(1, avail_boxes if avail_boxes > 0 else spec.limits.max_concurrent)
                    mode, max_calls = self._best_mode_for_capacity(
                        spec, vcpu, ram_gb, gpu, group, candidate_modes, allow_reuse, cap_boxes
                    )
                    eval_n = remaining_calls if allow_queued_overflow else min(remaining_calls, max_calls)
                    if eval_n <= 0:
                        continue
                    cost, _ = self._mode_cost(
                        spec,
                        vcpu=vcpu,
                        ram_gb=ram_gb,
                        active_sec_per_call=group.avg_active_sec,
                        call_count=eval_n,
                        mode=mode,
                        idle_sec_per_call=group.avg_idle_sec,
                        gpu=gpu,
                        calls_per_reused_sandbox=group.calls_per_reused_sandbox,
                    )
                    scored_paid.append((cost / eval_n, spec, mode, max_calls))

                scored_paid.sort(key=lambda item: item[0])
                for idx, (_, spec, mode, max_calls) in enumerate(scored_paid):
                    if remaining_calls <= 0:
                        break
                    # For durable queued batches, assign remaining calls to cheapest eligible provider
                    # while keeping active concurrency bounded by spec.limits.max_concurrent
                    take = remaining_calls if (allow_queued_overflow and idx == 0) else min(remaining_calls, max_calls)
                    if take <= 0:
                        continue
                    raw_cost, boxes_used = self._mode_cost(
                        spec,
                        vcpu=vcpu,
                        ram_gb=ram_gb,
                        active_sec_per_call=group.avg_active_sec,
                        call_count=take,
                        mode=mode,
                        idle_sec_per_call=group.avg_idle_sec,
                        gpu=gpu,
                        calls_per_reused_sandbox=group.calls_per_reused_sandbox,
                    )
                    bounded_boxes = min(boxes_used, spec.limits.max_concurrent)
                    rem_slots[spec.id] = max(0, rem_slots.get(spec.id, 0) - bounded_boxes)
                    vol_mult = spec.pricing.volume_multiplier(take)
                    shard_counter += 1
                    shards.append(
                        BatchSplitShard(
                            shard_id=f"shard_{shard_counter}",
                            group_id=group.group_id,
                            task_type=group.task_type,
                            provider_id=spec.id,
                            invocation_mode=mode,
                            call_count=take,
                            sandboxes_needed=bounded_boxes,
                            calls_per_reused_sandbox=(group.calls_per_reused_sandbox if mode == InvocationMode.WARM_POOL_REUSE else 1),
                            assigned_vcpu=vcpu,
                            assigned_ram_gb=ram_gb,
                            assigned_gpu=gpu,
                            uses_free_tier=(spec.tier == ProviderTier.SELF_HOSTED),
                            raw_cost_usd=raw_cost,
                            effective_cost_usd=0.0 if spec.tier == ProviderTier.SELF_HOSTED else raw_cost,
                            rationale=f"queued_overflow({mode.value}, vol_mult={vol_mult}x, bounded_cap={bounded_boxes})",
                        )
                    )
                    remaining_calls -= take

            if remaining_calls > 0:
                unallocated_total += remaining_calls
                notes.append(
                    f"Group '{group.group_id}' had {remaining_calls} calls with no eligible provider."
                )
                notes.extend(
                    self._explain_group_exclusions(
                        group, vcpu, ram_gb, gpu, min_iso, untrusted, eligible, rem_slots,
                        tenant_egress_restricted=tenant_egress_restricted,
                    )
                )

        opt_raw = round(sum(s.raw_cost_usd for s in shards), 6)
        opt_eff = round(sum(s.effective_cost_usd for s in shards), 6)
        naive_total_cost = round(naive_total_cost, 6)
        savings_usd = round(max(0.0, naive_total_cost - opt_eff), 6)
        savings_pct = round((savings_usd / naive_total_cost) * 100.0, 2) if naive_total_cost > 0 else 0.0

        return BatchPlan(
            shards=shards,
            unallocated_calls=unallocated_total,
            total_calls=sum(g.count for g in request.groups),
            total_sandboxes_needed=sum(s.sandboxes_needed for s in shards),
            optimized_raw_cost_usd=opt_raw,
            optimized_effective_cost_usd=opt_eff,
            naive_single_provider_id=naive_provider_id,
            naive_single_provider_cost_usd=naive_total_cost,
            estimated_savings_usd=savings_usd,
            estimated_savings_pct=savings_pct,
            notes=notes,
        )

    def _resolve_group_profile(
        self, group: BatchTaskGroup
    ) -> Tuple[int, float, Optional[str], IsolationLevel, bool, bool, Tuple[InvocationMode, ...]]:
        prof = TASK_PROFILES[group.task_type]
        vcpu = group.vcpu if group.vcpu is not None else prof.vcpu
        ram_gb = group.ram_gb if group.ram_gb is not None else prof.ram_gb
        gpu = group.gpu if group.gpu is not None else prof.gpu
        # Caller min_isolation may raise the profile floor; it must not lower it.
        min_iso = raise_isolation_floor(prof.min_isolation, group.min_isolation)
        allow_reuse = group.allow_sandbox_reuse if group.allow_sandbox_reuse is not None else prof.allow_reuse
        return vcpu, ram_gb, gpu, min_iso, allow_reuse, prof.untrusted_code, prof.preferred_modes

    def _filter_eligible_providers(
        self,
        group: BatchTaskGroup,
        vcpu: int,
        ram_gb: float,
        gpu: Optional[str],
        min_iso: IsolationLevel,
        untrusted_code: bool,
    ) -> List[ProviderSpec]:
        eligible: List[ProviderSpec] = []
        for spec in self.registry.list_specs(enabled_only=True):
            if not self.registry.is_available(spec.id):
                continue
            if (
                spec.tier == ProviderTier.CLOUD_MANAGED
                and float(spec.pricing.vcpu_hour_usd) == 0.0
                and float(spec.pricing.ram_gb_hour_usd) == 0.0
                and float(spec.pricing.per_invocation_usd) == 0.0
                and (not group.allow_providers or spec.id not in group.allow_providers)
            ):
                continue
            if group.allow_providers is not None and spec.id not in group.allow_providers:
                continue
            if spec.id in group.deny_providers:
                continue
            if group.privacy_zone not in spec.privacy_zones:
                continue
            # Gate A: Truthful isolation & untrusted code check
            if untrusted_code:
                if not spec.capabilities.supports_untrusted_code or spec.simulation or spec.adapter == "local":
                    continue
            if ISOLATION_RANK[spec.effective_isolation()] < ISOLATION_RANK[min_iso]:
                continue
            if vcpu > spec.hardware.max_vcpu or ram_gb > spec.hardware.max_ram_gb:
                continue
            rec = profile_resource_limits(spec)
            if vcpu > rec.get("max_vcpu", float("inf")) or ram_gb > rec.get("max_ram_gb", float("inf")):
                continue
            if gpu and spec.tier != ProviderTier.SELF_HOSTED:
                rate, _src = WorkloadAwareRouter._gpu_hour_rate(spec, gpu)
                if rate is None:
                    continue
            if gpu:
                supported = [g.upper() for g in spec.hardware.gpu_types]
                if not spec.capabilities.supports_gpu or (gpu.upper() not in supported and gpu.upper() != "ANY"):
                    continue
                if gpu.upper() == "ANY" and not supported:
                    continue
            eligible.append(spec)
        return eligible

    def _explain_group_exclusions(
        self,
        group: BatchTaskGroup,
        vcpu: int,
        ram_gb: float,
        gpu: Optional[str],
        min_iso: IsolationLevel,
        untrusted_code: bool,
        eligible: List[ProviderSpec],
        rem_slots: Dict[str, int],
        tenant_egress_restricted: Optional[bool] = None,
    ) -> List[str]:
        """Explain why each provider was not used for calls left unallocated.

        Mirrors the checks in _filter_eligible_providers and only reports facts
        that filter already uses (declared capabilities, isolation, limits).
        """
        eligible_ids = {s.id for s in eligible}
        out: List[str] = []
        for spec in self.registry.list_specs(enabled_only=False):
            reasons: List[str] = []
            if spec.id in eligible_ids:
                # Eligible, but nothing was assigned (capacity / mode limits).
                reasons.append(
                    f"eligible_but_not_assigned(remaining_slots={rem_slots.get(spec.id, 0)})"
                )
            else:
                if not spec.enabled:
                    reasons.append("provider_disabled")
                elif not self.registry.is_available(spec.id):
                    reasons.append("circuit_open_or_unhealthy")
                if group.allow_providers is not None and spec.id not in group.allow_providers:
                    reasons.append("not_in_allow_providers")
                if spec.id in group.deny_providers:
                    reasons.append("in_deny_providers")
                if (
                    spec.tier.value == "cloud_managed"
                    and float(spec.pricing.vcpu_hour_usd) == 0.0
                    and float(spec.pricing.ram_gb_hour_usd) == 0.0
                    and float(spec.pricing.per_invocation_usd) == 0.0
                    and (not group.allow_providers or spec.id not in group.allow_providers)
                ):
                    reasons.append("list_price_not_recorded")
                if group.privacy_zone not in spec.privacy_zones:
                    reasons.append(f"privacy_zone_unsupported({group.privacy_zone.value})")
                if untrusted_code and (
                    not spec.capabilities.supports_untrusted_code or spec.simulation or spec.adapter == "local"
                ):
                    reasons.append("untrusted_code_policy_rejected")
                # When tenant policy emptied allow_providers for an untrusted group
                # because of the egress hard reject, also name the egress reason —
                # not_in_allow_providers alone does not explain why. Only when the
                # tenant egress is actually restricted; a group's own allow_providers
                # or denied providers can also produce not_in_allow_providers.
                if (
                    untrusted_code
                    and tenant_egress_restricted is True
                    and "not_in_allow_providers" in reasons
                    and not getattr(spec.capabilities, "supports_egress_policy", False)
                    and "egress_policy_not_enforced_by_provider" not in reasons
                ):
                    reasons.append("egress_policy_not_enforced_by_provider")
                eff_iso = spec.effective_isolation()
                if ISOLATION_RANK[eff_iso] < ISOLATION_RANK[min_iso]:
                    reasons.append(f"isolation_below_min({eff_iso.value}<{min_iso.value})")
                if vcpu > spec.hardware.max_vcpu:
                    reasons.append(f"vcpu_exceeds_max({vcpu}>{spec.hardware.max_vcpu})")
                if ram_gb > spec.hardware.max_ram_gb:
                    reasons.append(f"ram_exceeds_max({ram_gb:g}>{spec.hardware.max_ram_gb:g})")
                rec = profile_resource_limits(spec)
                if vcpu > rec.get("max_vcpu", float("inf")) and not vcpu > spec.hardware.max_vcpu:
                    reasons.append(f"vcpu_exceeds_recorded_limit({vcpu}>{rec['max_vcpu']:g})")
                if ram_gb > rec.get("max_ram_gb", float("inf")) and not ram_gb > spec.hardware.max_ram_gb:
                    reasons.append(f"ram_exceeds_recorded_limit({ram_gb:g}>{rec['max_ram_gb']:g})")
                if gpu:
                    supported = [g.upper() for g in spec.hardware.gpu_types]
                    if spec.tier != ProviderTier.SELF_HOSTED:
                        rate, _src = WorkloadAwareRouter._gpu_hour_rate(spec, gpu)
                        if rate is None:
                            reasons.append(f"gpu_rate_not_sourced({gpu})")
                    if not spec.capabilities.supports_gpu or (
                        gpu.upper() not in supported and gpu.upper() != "ANY"
                    ):
                        reasons.append(f"gpu_unsupported({gpu})")
                    elif gpu.upper() == "ANY" and not supported:
                        reasons.append("no_gpu_available")
                if not reasons:
                    reasons.append("excluded_by_planner_filter")
            out.append(
                f"Group '{group.group_id}' (task_type={group.task_type.value}, "
                f"required_isolation>={min_iso.value}): provider '{spec.id}' excluded: "
                + ", ".join(reasons)
            )
        return out

    def _valid_modes(
        self,
        spec: ProviderSpec,
        candidate_modes: Tuple[InvocationMode, ...],
        allow_reuse: bool,
        avg_idle_sec: int,
    ) -> List[InvocationMode]:
        """Gate C: Only return invocation modes genuinely supported by the provider's adapter."""
        modes: List[InvocationMode] = []
        for m in candidate_modes:
            if m == InvocationMode.WARM_POOL_REUSE:
                if not allow_reuse or not spec.capabilities.supports_warm_reuse:
                    continue
            elif m == InvocationMode.PAUSE_RESUME_SESSION:
                # Same rule as the scheduler: pause must keep memory, both in the
                # adapter and in the capability file.
                if not adapter_memory_pause(spec)[0] or avg_idle_sec <= 0:
                    continue
            elif m == InvocationMode.BATCH_JOB:
                if not spec.capabilities.supports_batch_jobs:
                    continue
            modes.append(m)
        if not modes:
            modes.append(InvocationMode.EPHEMERAL_PER_CALL)
        return modes

    def _best_mode_cost(
        self,
        spec: ProviderSpec,
        vcpu: int,
        ram_gb: float,
        gpu: Optional[str],
        group: BatchTaskGroup,
        candidate_modes: Tuple[InvocationMode, ...],
        allow_reuse: bool,
        call_count: int,
    ) -> Tuple[InvocationMode, float, int]:
        modes = self._valid_modes(spec, candidate_modes, allow_reuse, group.avg_idle_sec)
        best: Optional[Tuple[InvocationMode, float, int]] = None
        for m in modes:
            cost, boxes = self._mode_cost(
                        spec,
                vcpu=vcpu,
                ram_gb=ram_gb,
                active_sec_per_call=group.avg_active_sec,
                call_count=call_count,
                mode=m,
                idle_sec_per_call=group.avg_idle_sec,
                gpu=gpu,
                calls_per_reused_sandbox=group.calls_per_reused_sandbox,
            )
            if best is None or cost < best[1]:
                best = (m, cost, boxes)
            elif cost == best[1]:
                if _prefer_on_tie(m, best[0]) or (not _prefer_on_tie(best[0], m) and boxes < best[2]):
                    best = (m, cost, boxes)
        assert best is not None
        return best

    def _best_mode_for_capacity(
        self,
        spec: ProviderSpec,
        vcpu: int,
        ram_gb: float,
        gpu: Optional[str],
        group: BatchTaskGroup,
        candidate_modes: Tuple[InvocationMode, ...],
        allow_reuse: bool,
        avail_boxes: int,
    ) -> Tuple[InvocationMode, int]:
        modes = self._valid_modes(spec, candidate_modes, allow_reuse, group.avg_idle_sec)
        best_mode = InvocationMode.EPHEMERAL_PER_CALL
        best_unit = float("inf")
        best_max_calls = avail_boxes

        for m in modes:
            max_calls = (
                avail_boxes * group.calls_per_reused_sandbox
                if m == InvocationMode.WARM_POOL_REUSE
                else avail_boxes
            )
            sample_n = max(1, min(group.count, max_calls))
            cost, _ = self._mode_cost(
                        spec,
                vcpu=vcpu,
                ram_gb=ram_gb,
                active_sec_per_call=group.avg_active_sec,
                call_count=sample_n,
                mode=m,
                idle_sec_per_call=group.avg_idle_sec,
                gpu=gpu,
                calls_per_reused_sandbox=group.calls_per_reused_sandbox,
            )
            unit = cost / sample_n
            if unit < best_unit:
                best_unit = unit
                best_mode = m
                best_max_calls = max_calls
            elif unit == best_unit and (
                _prefer_on_tie(m, best_mode)
                or (not _prefer_on_tie(best_mode, m) and max_calls > best_max_calls)
            ):
                best_mode = m
                best_max_calls = max_calls

        return best_mode, best_max_calls

    def recorded_execution_cost_usd(
        self,
        spec: ProviderSpec,
        *,
        vcpu: int,
        ram_gb: float,
        gpu: Optional[str],
        runtime_sec: float,
        mode: InvocationMode,
        idle_sec: float = 0.0,
        calls_per_reused_sandbox: int = 10,
        shard_call_count: int = 1,
    ) -> float:
        """Cost of one executed call on the same sourced billing basis as planning.

        Uses the measured runtime as the active time and the task's planned idle
        seconds, priced by the mode rules in _mode_cost (sourced rates, sourced
        minimums and fees only, no catalog batch discount, paused idle as running
        when paused billing is unknown, batch idle like ephemeral unless sourced).

        For warm_pool_reuse, pass the shard's call_count and the group's
        calls_per_reused_sandbox so the recorded cost uses the same packing as
        the plan. The return value is an equal share of that packed shard cost.
        """
        n = max(1, int(shard_call_count or 1))
        pack = max(1, int(calls_per_reused_sandbox or 10))
        if mode == InvocationMode.WARM_POOL_REUSE and n > 1:
            cost, _ = self._mode_cost(
                spec,
                vcpu=vcpu,
                ram_gb=ram_gb,
                active_sec_per_call=max(0.0, float(runtime_sec)),
                call_count=n,
                mode=mode,
                idle_sec_per_call=max(0.0, float(idle_sec or 0)),
                gpu=gpu,
                calls_per_reused_sandbox=pack,
            )
            return round(float(cost) / n, 6)
        cost, _ = self._mode_cost(
            spec,
            vcpu=vcpu,
            ram_gb=ram_gb,
            active_sec_per_call=max(0.0, float(runtime_sec)),
            call_count=1,
            mode=mode,
            idle_sec_per_call=max(0.0, float(idle_sec or 0)),
            gpu=gpu,
            calls_per_reused_sandbox=pack,
        )
        return round(float(cost), 6)

    def _estimate_naive_baseline(
        self, group: BatchTaskGroup, eligible: List[ProviderSpec], gpu: Optional[str]
    ) -> Tuple[Optional[str], float]:
        cloud_specs = [s for s in eligible if s.tier != ProviderTier.SELF_HOSTED]
        if not cloud_specs:
            return None, 0.0
        ref = sorted(cloud_specs, key=lambda s: s.priority, reverse=True)[0]
        naive_vcpu = max(2, group.vcpu or (4 if gpu else 2))
        naive_ram = max(4.0, group.ram_gb or (16.0 if gpu else 4.0))
        cost, _ = self._mode_cost(
            ref,
            vcpu=naive_vcpu,
            ram_gb=naive_ram,
            active_sec_per_call=group.avg_active_sec,
            call_count=group.count,
            mode=InvocationMode.EPHEMERAL_PER_CALL,
            idle_sec_per_call=group.avg_idle_sec,
            gpu=gpu,
        )
        return ref.id, cost
