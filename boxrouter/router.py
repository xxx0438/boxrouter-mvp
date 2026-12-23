from __future__ import annotations

import math
from typing import Any, Dict, List, Optional, Tuple

from boxrouter.models import (
    ISOLATION_RANK,
    CandidateScore,
    ProviderSpec,
    ProviderTier,
    RouteDecision,
    RoutingStrategy,
    SandboxRequest,
    WorkloadProfile,
)
from boxrouter.registry import ProviderRegistry


WORKLOAD_WEIGHTS: Dict[WorkloadProfile, Dict[str, float]] = {
    WorkloadProfile.INTERACTIVE_AGENT: {
        "latency": 0.45,
        "cost": 0.25,
        "reliability": 0.15,
        "priority": 0.15,
    },
    WorkloadProfile.CI_BUILD: {
        "latency": 0.20,
        "cost": 0.45,
        "reliability": 0.20,
        "priority": 0.15,
    },
    WorkloadProfile.HEAVY_COMPUTE: {
        "latency": 0.15,
        "cost": 0.45,
        "reliability": 0.25,
        "priority": 0.15,
    },
    WorkloadProfile.COST_OPTIMIZED: {
        "latency": 0.10,
        "cost": 0.65,
        "reliability": 0.15,
        "priority": 0.10,
    },
}

STRATEGY_WEIGHTS: Dict[RoutingStrategy, Dict[str, float]] = {
    RoutingStrategy.COST_FIRST: {
        "latency": 0.10,
        "cost": 0.65,
        "reliability": 0.15,
        "priority": 0.10,
    },
    RoutingStrategy.LATENCY_FIRST: {
        "latency": 0.60,
        "cost": 0.15,
        "reliability": 0.15,
        "priority": 0.10,
    },
    RoutingStrategy.RELIABILITY_FIRST: {
        "latency": 0.15,
        "cost": 0.15,
        "reliability": 0.60,
        "priority": 0.10,
    },
    RoutingStrategy.LOCAL_FIRST: {
        "latency": 0.25,
        "cost": 0.35,
        "reliability": 0.20,
        "priority": 0.20,
    },
}


class WorkloadAwareRouter:
    """
    Data-Driven Multi-Objective Intelligent Router (v0.9).

    - Enforces truthful effective isolation and live transactional concurrency leases.
    - Blends per-(provider_id, task_type) observed telemetry (cold start, queue wait,
      success rate, actual cost) with static priors via Empirical-Bayes confidence
      weighting so low-sample noise never hijacks routing.
    - Supports user-configurable routing strategies (balanced, cost_first, latency_first,
      reliability_first, local_first) and emits human-readable selection explanations.
    """

    def __init__(self, registry: ProviderRegistry, finops: Optional[Any] = None) -> None:
        self.registry = registry
        self.finops = finops

    def route(self, request: SandboxRequest) -> RouteDecision:
        candidates: List[CandidateScore] = []
        eligible_candidates: List[CandidateScore] = []
        self_hosted_saturated = False
        self_hosted_rejection_reasons: List[str] = []

        for spec in self.registry.list_specs(enabled_only=False):
            score, saturated = self._evaluate_candidate(spec, request)
            candidates.append(score)
            if score.eligible:
                eligible_candidates.append(score)
            elif spec.tier == ProviderTier.SELF_HOSTED and saturated:
                self_hosted_saturated = True
                self_hosted_rejection_reasons.append(f"{spec.id}: {', '.join(score.rejection_reasons)}")

        eligible_candidates.sort(key=lambda c: c.total_score, reverse=True)
        ineligible = [c for c in candidates if not c.eligible]
        ordered_candidates = eligible_candidates + ineligible

        if not eligible_candidates:
            return RouteDecision(
                selected_provider=None,
                fallback_chain=[],
                burst_triggered=False,
                burst_reason="no_eligible_provider",
                candidates=ordered_candidates,
                strategy=request.routing_strategy.value,
                explanation="No eligible provider satisfied all isolation, resource, privacy, and budget constraints.",
            )

        winner = eligible_candidates[0]
        winner_spec = self.registry.get_spec(winner.provider_id)
        prefer_local = request.prefer_self_hosted or request.routing_strategy == RoutingStrategy.LOCAL_FIRST
        burst_triggered = prefer_local and winner_spec.tier != ProviderTier.SELF_HOSTED
        burst_reason = None
        if burst_triggered:
            if self_hosted_saturated:
                burst_reason = "self_hosted_capacity_saturated: " + "; ".join(self_hosted_rejection_reasons)
            else:
                burst_reason = "self_hosted_ineligible_for_workload_constraints"

        explanation = self._build_explanation(winner, eligible_candidates[1] if len(eligible_candidates) > 1 else None, request)

        return RouteDecision(
            selected_provider=winner.provider_id,
            fallback_chain=[c.provider_id for c in eligible_candidates[1:]],
            burst_triggered=burst_triggered,
            burst_reason=burst_reason,
            candidates=ordered_candidates,
            strategy=request.routing_strategy.value,
            explanation=explanation,
        )

    def _build_explanation(
        self,
        winner: CandidateScore,
        runner_up: Optional[CandidateScore],
        request: SandboxRequest,
    ) -> str:
        task_label = request.task_type.value if request.task_type else request.workload.value
        w_rel = f"{winner.observed_success_rate * 100:.1f}%" if winner.observed_success_rate is not None else "prior"
        base = (
            f"Selected '{winner.provider_id}' (score={winner.total_score:.2f}, strategy={request.routing_strategy.value}, "
            f"task_type={task_label}): est_cost=${winner.effective_cost_usd:.5f}, "
            f"latency={winner.cold_start_ms + winner.observed_queue_wait_ms:.0f}ms, "
            f"success={w_rel} (samples={winner.telemetry_sample_count}, conf={winner.telemetry_confidence:.2f})"
        )
        if runner_up is None:
            return base + "; only eligible provider."
        r_rel = f"{runner_up.observed_success_rate * 100:.1f}%" if runner_up.observed_success_rate is not None else "prior"
        delta = round(winner.total_score - runner_up.total_score, 2)
        return (
            base
            + f" over runner-up '{runner_up.provider_id}' (score={runner_up.total_score:.2f}, +{delta:.2f} pts; "
            f"runner-up cost=${runner_up.effective_cost_usd:.5f}, "
            f"latency={runner_up.cold_start_ms + runner_up.observed_queue_wait_ms:.0f}ms, "
            f"success={r_rel}, samples={runner_up.telemetry_sample_count})."
        )

    def _evaluate_candidate(
        self, spec: ProviderSpec, request: SandboxRequest
    ) -> Tuple[CandidateScore, bool]:
        reasons: List[str] = []
        saturated = False

        if not spec.enabled:
            reasons.append("provider_disabled")
        if request.allow_providers is not None and spec.id not in request.allow_providers:
            reasons.append("not_in_allow_providers")
        if spec.id in request.deny_providers:
            reasons.append("in_deny_providers")
        if spec.enabled and not self.registry.is_available(spec.id):
            reasons.append("circuit_open_or_unhealthy")

        if request.privacy_zone not in spec.privacy_zones:
            reasons.append(f"privacy_zone_unsupported({request.privacy_zone.value})")

        eff_iso = spec.effective_isolation()
        if request.untrusted_code:
            if not spec.capabilities.supports_untrusted_code or spec.simulation or spec.adapter == "local":
                reasons.append("untrusted_code_policy_rejected")
        if ISOLATION_RANK[eff_iso] < ISOLATION_RANK[request.min_isolation]:
            reasons.append(f"isolation_below_min({eff_iso.value}<{request.min_isolation.value})")

        if spec.os.lower() != request.os.lower():
            reasons.append(f"os_mismatch({spec.os}!={request.os})")
        if request.vcpu > spec.hardware.max_vcpu:
            reasons.append(f"vcpu_exceeds_max({request.vcpu}>{spec.hardware.max_vcpu})")
        if request.ram_gb > spec.hardware.max_ram_gb:
            reasons.append(f"ram_exceeds_max({request.ram_gb}>{spec.hardware.max_ram_gb})")
        if request.gpu:
            gpu_upper = request.gpu.upper()
            supported = [g.upper() for g in spec.hardware.gpu_types]
            if not spec.capabilities.supports_gpu or (gpu_upper not in supported and gpu_upper != "ANY"):
                reasons.append(f"gpu_unsupported({request.gpu})")
            elif gpu_upper == "ANY" and not supported:
                reasons.append("no_gpu_available")

        if request.timeout_sec > spec.limits.max_duration_sec:
            reasons.append(f"timeout_exceeds_limit({request.timeout_sec}>{spec.limits.max_duration_sec})")
        for cap in request.required_capabilities:
            if not getattr(spec.capabilities, cap, False):
                reasons.append(f"missing_capability({cap})")

        state = self.registry.get_state(spec.id)
        if state.active_sandboxes >= spec.limits.max_concurrent:
            reasons.append(f"concurrency_saturated({state.active_sandboxes}/{spec.limits.max_concurrent})")
            saturated = True

        est_cost = spec.pricing.estimate_cost_usd(
            vcpu=request.vcpu,
            ram_gb=request.ram_gb,
            duration_sec=request.timeout_sec,
            gpu=request.gpu,
        )
        avail_free = self.registry.available_free_credit_usd(spec.id)
        can_use_free_tier = False
        if spec.free_tier.kind == "unlimited_local":
            can_use_free_tier = True
        elif (
            request.use_free_tier_first
            and spec.free_tier.kind in ("monthly_credit", "one_time_credit")
            and state.active_sandboxes < spec.free_tier.max_free_concurrent
            and avail_free >= est_cost
        ):
            can_use_free_tier = True

        effective_cost = 0.0 if can_use_free_tier else est_cost
        if request.max_cost_usd is not None and effective_cost > request.max_cost_usd:
            reasons.append(f"cost_exceeds_budget({effective_cost}>{request.max_cost_usd})")

        # Per-(provider, task_type) observed telemetry with Empirical-Bayes shrinkage
        task_type_key = request.task_type.value if request.task_type else request.workload.value
        telemetry = self.finops.get_telemetry(spec.id, task_type_key) if self.finops is not None else None

        prior_cold_ms = float(state.observed_cold_start_ms or spec.hardware.cold_start_ms)
        prior_success = float(spec.sla_uptime)
        sample_count = telemetry.sample_count if telemetry else 0
        confidence = telemetry.confidence if telemetry else 0.0
        obs_queue_ms = telemetry.avg_queue_wait_ms if telemetry else 0.0
        obs_success = telemetry.success_rate if telemetry else None

        if telemetry and sample_count > 0:
            blended_cold_ms = (1.0 - confidence) * prior_cold_ms + confidence * telemetry.avg_cold_start_ms
            blended_success = (1.0 - confidence) * prior_success + confidence * telemetry.success_rate
            if not can_use_free_tier and telemetry.avg_cost_usd > 0:
                blended_cost = (1.0 - confidence) * effective_cost + confidence * telemetry.avg_cost_usd
            else:
                blended_cost = effective_cost
        else:
            blended_cold_ms = prior_cold_ms
            blended_success = prior_success
            blended_cost = effective_cost

        total_latency_ms = blended_cold_ms + (confidence * obs_queue_ms)

        if reasons:
            return (
                CandidateScore(
                    provider_id=spec.id,
                    eligible=False,
                    total_score=0.0,
                    estimated_cost_usd=est_cost,
                    effective_cost_usd=effective_cost,
                    uses_free_tier=can_use_free_tier,
                    is_burst=(spec.tier != ProviderTier.SELF_HOSTED),
                    cold_start_ms=round(blended_cold_ms, 2),
                    telemetry_sample_count=sample_count,
                    telemetry_confidence=confidence,
                    observed_success_rate=obs_success,
                    observed_queue_wait_ms=round(obs_queue_ms, 2),
                    rejection_reasons=reasons,
                ),
                saturated,
            )

        if request.routing_strategy == RoutingStrategy.BALANCED:
            weights = WORKLOAD_WEIGHTS[request.workload]
        else:
            weights = STRATEGY_WEIGHTS[request.routing_strategy]

        latency_score = 100.0 / (1.0 + (total_latency_ms / 1000.0))
        cost_score = 100.0 / (1.0 + (blended_cost * 25.0))
        if can_use_free_tier and spec.tier != ProviderTier.SELF_HOSTED and spec.free_tier.kind == "monthly_credit":
            cost_score = min(100.0, cost_score + 4.0)

        reliability_score = blended_success * 100.0
        priority_score = min(100.0, max(0.0, float(spec.priority)))

        base_score = (
            weights["latency"] * latency_score
            + weights["cost"] * cost_score
            + weights["reliability"] * reliability_score
            + weights["priority"] * priority_score
        )
        local_pref = request.prefer_self_hosted or request.routing_strategy == RoutingStrategy.LOCAL_FIRST
        hybrid_bonus = 24.0 if (request.routing_strategy == RoutingStrategy.LOCAL_FIRST and spec.tier == ProviderTier.SELF_HOSTED) else (
            18.0 if (local_pref and spec.tier == ProviderTier.SELF_HOSTED) else 0.0
        )
        utilization = state.active_sandboxes / max(1, spec.limits.max_concurrent)
        load_penalty = utilization * 10.0

        # Small UCB-like exploration bonus only when telemetry is active and sample count is low
        exploration_bonus = 0.0
        if self.finops is not None and sample_count < 5:
            exploration_bonus = round(min(2.0, 2.0 / math.sqrt(sample_count + 1)), 2)

        total_score = round(base_score + hybrid_bonus + exploration_bonus - load_penalty, 3)

        return (
            CandidateScore(
                provider_id=spec.id,
                eligible=True,
                total_score=total_score,
                estimated_cost_usd=est_cost,
                effective_cost_usd=effective_cost,
                uses_free_tier=can_use_free_tier,
                is_burst=(spec.tier != ProviderTier.SELF_HOSTED),
                cold_start_ms=round(blended_cold_ms, 2),
                telemetry_sample_count=sample_count,
                telemetry_confidence=confidence,
                observed_success_rate=obs_success,
                observed_queue_wait_ms=round(obs_queue_ms, 2),
                score_breakdown={
                    "latency": round(latency_score, 2),
                    "cost": round(cost_score, 2),
                    "reliability": round(reliability_score, 2),
                    "priority": round(priority_score, 2),
                    "hybrid_bonus": round(hybrid_bonus, 2),
                    "exploration_bonus": round(exploration_bonus, 2),
                    "load_penalty": round(-load_penalty, 2),
                },
            ),
            False,
        )
