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
)
from boxrouter.registry import ProviderRegistry


SELECTION_RULE = "hard_filters_then_lowest_total_cost"


def _selection_rule_for(strategy: RoutingStrategy) -> str:
    if strategy == RoutingStrategy.LATENCY_FIRST:
        return "hard_filters_then_lowest_startup_latency"
    if strategy == RoutingStrategy.RELIABILITY_FIRST:
        return "hard_filters_then_highest_reliability"
    if strategy == RoutingStrategy.LOCAL_FIRST:
        return "hard_filters_then_self_hosted_then_lowest_total_cost"
    return SELECTION_RULE


def _selection_phrase(strategy: RoutingStrategy) -> str:
    if strategy == RoutingStrategy.LATENCY_FIRST:
        return "lowest startup latency among survivors, total cost"
    if strategy == RoutingStrategy.RELIABILITY_FIRST:
        return "highest reliability among survivors, total cost"
    if strategy == RoutingStrategy.LOCAL_FIRST:
        return "self-hosted preferred among survivors, total cost"
    return "lowest total cost"


def _survivor_sort_key(
    c: CandidateScore,
    request: SandboxRequest,
    specs: Dict[str, ProviderSpec],
    prefer_self_hosted: bool,
):
    cost = round(float(c.total_cost_usd or 0.0), 9)
    self_hosted_tie = 0 if (prefer_self_hosted and specs[c.provider_id].tier == ProviderTier.SELF_HOSTED) else 1
    latency = float(c.startup_latency_ms or 0.0)
    priority = -int(specs[c.provider_id].priority)
    pid = c.provider_id
    if request.routing_strategy == RoutingStrategy.LATENCY_FIRST:
        return (latency, cost, self_hosted_tie, priority, pid)
    if request.routing_strategy == RoutingStrategy.RELIABILITY_FIRST:
        return (-float(c.reliability or 0.0), cost, latency, priority, pid)
    if request.routing_strategy == RoutingStrategy.LOCAL_FIRST:
        self_hosted_first = 0 if specs[c.provider_id].tier == ProviderTier.SELF_HOSTED else 1
        return (self_hosted_first, cost, latency, priority, pid)
    return (cost, self_hosted_tie, latency, priority, pid)


_PRICING_RETRIEVED_AT: Optional[str] = None


def _pricing_retrieved_at() -> str:
    global _PRICING_RETRIEVED_AT
    if _PRICING_RETRIEVED_AT is None:
        try:
            import yaml
            from pathlib import Path

            raw = yaml.safe_load(
                (Path(__file__).resolve().parent / "provider_capabilities.yaml").read_text(encoding="utf-8")
            ) or {}
            _PRICING_RETRIEVED_AT = str(raw.get("retrieved_at") or "unknown")
        except Exception:
            _PRICING_RETRIEVED_AT = "unknown"
    return _PRICING_RETRIEVED_AT




def _tri(value: Any) -> str:
    """Normalize a survival value to yes | no | frozen | unknown."""
    if value is True:
        return "yes"
    if value is False:
        return "no"
    if value is None:
        return "unknown"
    v = str(value).strip().lower()
    return v if v in ("yes", "no", "frozen", "unknown") else "unknown"


def _survives(value: Any) -> bool:
    return _tri(value) in ("yes", "frozen")


# What the BoxRouter adapter can actually do through BoxRouter's own API, as
# opposed to what the provider offers natively (provider_capabilities.yaml).
# Derived from the adapter implementations in boxrouter/adapters/:
#   pause "memory"  - pause/resume keeps memory and processes (E2B pause; docker pause freezes)
#   pause "stop"    - the adapter's pause calls stop/start, which clears memory and processes (Daytona)
#   pause None      - the adapter does not implement pause
#   snapshot        - "filesystem" when snapshot() creates a real snapshot through BoxRouter
# Simulated cloud sandboxes are delegated to the local process adapter, whose
# snapshots hold files only, so simulation never adds memory snapshots.
ADAPTER_OPERATIONS: Dict[str, Dict[str, Optional[str]]] = {
    "local": {"pause": None, "snapshot": "filesystem"},
    "docker": {"pause": "memory", "snapshot": "filesystem"},
    "edge_daemon": {"pause": None, "snapshot": None},
    "e2b": {"pause": "memory", "snapshot": None},
    "daytona": {"pause": "stop", "snapshot": None},
    "modal": {"pause": None, "snapshot": None},
    "vercel": {"pause": None, "snapshot": None},
    "blaxel": {"pause": None, "snapshot": None},
    "fly_sprites": {"pause": None, "snapshot": None},
    "morph": {"pause": None, "snapshot": None},
    "riza": {"pause": None, "snapshot": None},
    "together": {"pause": None, "snapshot": None},
    "beam": {"pause": None, "snapshot": None},
    "koyeb": {"pause": None, "snapshot": None},
    "northflank": {"pause": None, "snapshot": None},
    "codesandbox": {"pause": None, "snapshot": None},
    "aws_agentcore": {"pause": None, "snapshot": None},
    "azure_sessions": {"pause": None, "snapshot": None},
}

_CAP_ALIASES = {
    "pause_resume": "pause_resume",
    "supports_pause_resume": "pause_resume",
    "snapshot": "snapshot",
    "supports_snapshot": "snapshot",
    "snapshot_support": "snapshot",
    "gpu": "supports_gpu",
    "supports_gpu": "supports_gpu",
    "batch_jobs": "supports_batch_jobs",
    "supports_batch_jobs": "supports_batch_jobs",
}


def adapter_operations(spec: ProviderSpec) -> Dict[str, Optional[str]]:
    return ADAPTER_OPERATIONS.get(spec.adapter, {"pause": None, "snapshot": None})


_CLOUD_ADAPTERS = (
    "e2b", "daytona", "modal", "vercel", "blaxel", "fly_sprites", "morph",
    "riza", "together", "beam", "koyeb", "northflank", "codesandbox",
    "aws_agentcore", "azure_sessions",
)


def simulated_cloud_runtime(spec: ProviderSpec) -> bool:
    """True when this cloud provider would run as a local simulation.

    The registry marks a cloud provider simulation=True when simulation is
    enabled and its API key is missing, which is the same condition the cloud
    adapter uses to delegate to the local process adapter.
    """
    return bool(spec.simulation) and spec.adapter in _CLOUD_ADAPTERS


def adapter_memory_pause(spec: ProviderSpec) -> Tuple[bool, str]:
    """Pause/resume that keeps memory, as both the adapter and the capability file say."""
    if simulated_cloud_runtime(spec):
        # Simulated cloud sandboxes run on the local process delegate, and the
        # simulated pause()/resume() return without freezing anything, so a
        # background process keeps running while the sandbox is marked paused.
        # Real E2B (key present, simulation off) is not affected.
        return False, "simulated_cloud_pause_does_not_preserve_memory"
    op = adapter_operations(spec).get("pause")
    pr = (spec.execution_profile or {}).get("pause_resume", {}) or {}
    mem = _tri((pr.get("on_resume", {}) or {}).get("memory"))
    if op is None:
        return False, "adapter_pause_not_implemented"
    if op != "memory":
        return False, "adapter_pause_is_stop_start(memory_cleared)"
    if not pr:
        return False, "pause_semantics_unknown"
    if pr.get("supported") is not True or not _survives(mem):
        return False, "resume_does_not_preserve_memory(memory=%s)" % mem
    return True, "ok"


def adapter_snapshot(spec: ProviderSpec) -> Tuple[bool, str]:
    op = adapter_operations(spec).get("snapshot")
    declared = str(spec.capabilities.snapshot_support or "none").strip().lower()
    if op is None or declared in ("", "none"):
        return False, "adapter_snapshot_not_implemented(snapshot_support=%s)" % declared
    return True, "ok"


def adapter_memory_snapshot(spec: ProviderSpec) -> Tuple[bool, str]:
    ok, why = adapter_snapshot(spec)
    if not ok:
        return False, why
    if adapter_operations(spec).get("snapshot") != "memory":
        return False, "adapter_snapshot_is_filesystem_only"
    return True, "ok"


def profile_resource_limits(spec: ProviderSpec) -> Dict[str, float]:
    limits = (spec.execution_profile or {}).get("limits", {}) or {}
    out: Dict[str, float] = {}
    for key in ("max_vcpu", "max_ram_gb"):
        if limits.get(key) is not None:
            out[key] = float(limits[key])
    return out


_DIFFERENCE_SECTIONS = ("isolation", "filesystem", "pause_resume", "snapshot", "failure_recovery", "billing", "limits")


def describe_execution_differences(spec: ProviderSpec) -> Dict[str, Any]:
    """Public view of one provider's execution differences.

    Keeps what the provider offers natively (sourced catalog facts) apart from
    what BoxRouter's adapter can actually do. Contains static catalog data only:
    no endpoints, credential names, concurrency usage or tenant data.
    """
    import copy
    import json as _json

    profile = spec.execution_profile or {}
    all_sources = profile.get("_sources") or {}
    sections: Dict[str, Any] = {}
    cited: List[str] = []
    for name in _DIFFERENCE_SECTIONS:
        section = profile.get(name)
        if not isinstance(section, dict):
            continue
        sections[name] = copy.deepcopy(section)
        for key in ("sources", "gpu_rate_sources"):
            for src in section.get(key) or []:
                if src not in cited:
                    cited.append(src)
    limits = profile_resource_limits(spec)
    mem_ok, mem_why = adapter_memory_pause(spec)
    snap_ok, snap_why = adapter_snapshot(spec)
    msnap_ok, msnap_why = adapter_memory_snapshot(spec)
    out = {
        "os": spec.os,
        "region": spec.region,
        "gpu_types": list(spec.hardware.gpu_types) if spec.capabilities.supports_gpu else [],
        "effective_limits": {
            "max_vcpu": min(float(spec.hardware.max_vcpu), limits.get("max_vcpu", float("inf"))),
            "max_ram_gb": min(float(spec.hardware.max_ram_gb), limits.get("max_ram_gb", float("inf"))),
            "max_duration_sec": spec.limits.max_duration_sec,
        },
        "declared_sla_uptime": spec.sla_uptime,
        "evidence": str(profile.get("evidence_default", "unknown")) if profile else "unknown",
        "catalog_retrieved_at": _pricing_retrieved_at() if "_sources" in profile else None,
        "provider_native": sections,
        "available_through_boxrouter": {
            "memory_preserving_resume": {"available": mem_ok, "reason": mem_why},
            "snapshot": {"available": snap_ok, "reason": snap_why},
            "memory_snapshot": {"available": msnap_ok, "reason": msnap_why},
            "egress_enforcement": bool(spec.capabilities.supports_egress_policy),
        },
        "adapter_gaps": list(profile.get("adapter_gap") or []),
        "sources": {
            src: {k: all_sources[src].get(k) for k in ("name", "url", "license") if all_sources[src].get(k)}
            for src in cited
            if isinstance(all_sources.get(src), dict)
        },
    }
    # YAML may produce dates or other non-JSON scalars in custom catalogs.
    return _json.loads(_json.dumps(out, default=str))


class WorkloadAwareRouter:
    """
    Capability-aware scheduler: hard filters, then lowest total cost.

    Answers: given an agent task, which environment satisfies its security,
    latency and reliability requirements at the lowest total cost?

    1. Hard filters (never traded off against cost or a score):
       - availability: enabled, allow/deny lists, circuit breaker / health
       - security: privacy zone, untrusted-code policy, isolation floor, OS,
         GPU and resource limits, duration limit, required capabilities,
         filesystem persistence, memory-preserving resume, memory snapshots
       - latency: max_startup_latency_ms against cold start + observed queue wait.
         Latency is a hard filter ONLY when the task sets max_startup_latency_ms.
       - reliability: min_reliability against observed success rate (telemetry)
         or the declared SLA when nothing was observed. Reliability is a hard
         filter ONLY when the task sets min_reliability. Without these limits a
         slower or less reliable provider can still win on cost; observed
         startup latency is also used as a tie-break when total costs are equal.
       - budget: max_cost_usd
    2. Among providers that pass every hard filter, compute the total cost of
       the task under each provider's own billing basis (minimum billable
       duration, billing unit, per-invocation fee, CPU/RAM/GPU rates, free
       credit) and pick the lowest. Ties break on self-hosted preference
       (prefer_self_hosted), then startup latency, then priority, then
       provider id. latency_first, reliability_first and local_first rank the
       same survivors by that preference first, then by total cost.
    3. Every other provider is listed with the reason it was excluded or not
       selected.

    The previous weighted score of latency, cost, reliability and priority was
    removed: it could select a provider that missed a latency or reliability
    requirement when its combined score was higher.
    """

    def __init__(self, registry: ProviderRegistry, finops: Optional[Any] = None) -> None:
        self.registry = registry
        self.finops = finops

    # ------------------------------------------------------------------ route
    def route(self, request: SandboxRequest) -> RouteDecision:
        # Advisory routing applies the same task-type security as execution:
        # task_type=untrusted_code_eval is untrusted and held to the profile floor.
        from boxrouter.batch_optimizer import apply_untrusted_task_type_security

        request = apply_untrusted_task_type_security(request)
        candidates: List[CandidateScore] = []
        passing: List[CandidateScore] = []
        self_hosted_saturated = False
        self_hosted_rejection_reasons: List[str] = []
        duration_sec, duration_basis = self._cost_duration(request)

        for spec in self.registry.list_specs(enabled_only=False):
            score, saturated = self._evaluate_candidate(spec, request, duration_sec, duration_basis)
            candidates.append(score)
            if score.passed_hard_filters:
                passing.append(score)
            elif spec.tier == ProviderTier.SELF_HOSTED and saturated:
                self_hosted_saturated = True
                self_hosted_rejection_reasons.append(f"{spec.id}: {', '.join(score.rejection_reasons)}")

        specs = {s.id: s for s in self.registry.list_specs(enabled_only=False)}
        prefer_self_hosted = bool(request.prefer_self_hosted) or (
            request.routing_strategy == RoutingStrategy.LOCAL_FIRST
        )
        # Hard filters have already removed ineligible providers. Strategies only
        # reorder the survivors. balanced and cost_first keep lowest total cost.
        # latency_first / reliability_first / local_first rank survivors by the
        # named preference, then by total cost. They never re-admit a provider
        # that failed a hard filter.
        selection_rule = _selection_rule_for(request.routing_strategy)
        passing.sort(key=lambda c: _survivor_sort_key(c, request, specs, prefer_self_hosted))
        excluded_list = [c for c in candidates if not c.passed_hard_filters]
        ordered = passing + excluded_list

        excluded: Dict[str, List[str]] = {}
        for c in excluded_list:
            excluded[c.provider_id] = list(c.rejection_reasons)

        if not passing:
            return RouteDecision(
                selected_provider=None,
                fallback_chain=[],
                burst_triggered=False,
                burst_reason="no_eligible_provider",
                candidates=ordered,
                strategy=request.routing_strategy.value,
                selection_rule=selection_rule,
                cost_duration_basis=duration_basis,
                excluded=excluded,
                explanation=(
                    "No provider passed every hard filter (security, resources, latency, reliability, budget). "
                    + self._format_excluded(excluded)
                ).strip(),
            )

        winner = passing[0]
        for i, c in enumerate(passing):
            c.eligible = True
            if i > 0:
                c_cost = float(c.total_cost_usd or 0.0)
                w_cost = float(winner.total_cost_usd or 0.0)
                if request.routing_strategy == RoutingStrategy.LATENCY_FIRST:
                    c.not_selected_reason = "higher_startup_latency_or_lost_tiebreak(startup=%.0fms,selected=%.0fms)" % (
                        float(c.startup_latency_ms or 0.0),
                        float(winner.startup_latency_ms or 0.0),
                    )
                elif request.routing_strategy == RoutingStrategy.RELIABILITY_FIRST:
                    c.not_selected_reason = "lower_reliability_or_lost_tiebreak(reliability=%.4f,selected=%.4f)" % (
                        float(c.reliability or 0.0),
                        float(winner.reliability or 0.0),
                    )
                elif (
                    request.routing_strategy == RoutingStrategy.LOCAL_FIRST
                    and specs[winner.provider_id].tier == ProviderTier.SELF_HOSTED
                    and specs[c.provider_id].tier != ProviderTier.SELF_HOSTED
                ):
                    c.not_selected_reason = "local_first_preferred_self_hosted"
                elif c_cost > w_cost:
                    c.not_selected_reason = "higher_total_cost($%.6f>$%.6f)" % (c_cost, w_cost)
                else:
                    c.not_selected_reason = "tie_on_cost_lost_tiebreak(self_hosted_preference_startup_latency_or_priority)"
                excluded[c.provider_id] = [c.not_selected_reason]
        for c in excluded_list:
            c.eligible = False

        winner_spec = specs[winner.provider_id]
        burst_triggered = bool(request.prefer_self_hosted) and winner_spec.tier != ProviderTier.SELF_HOSTED
        burst_reason = None
        if burst_triggered:
            if self_hosted_saturated:
                burst_reason = "self_hosted_capacity_saturated: " + "; ".join(self_hosted_rejection_reasons)
            else:
                burst_reason = "self_hosted_ineligible_for_workload_constraints"

        return RouteDecision(
            selected_provider=winner.provider_id,
            fallback_chain=[c.provider_id for c in passing[1:]],
            burst_triggered=burst_triggered,
            burst_reason=burst_reason,
            candidates=ordered,
            strategy=request.routing_strategy.value,
            selection_rule=selection_rule,
            cost_duration_basis=duration_basis,
            excluded=excluded,
            explanation=self._build_explanation(winner, passing, excluded, request, duration_sec, duration_basis),
        )

    # ------------------------------------------------------------ explanation
    @staticmethod
    def _format_excluded(excluded: Dict[str, List[str]]) -> str:
        if not excluded:
            return ""
        return "Excluded: " + "; ".join(f"{pid} [{', '.join(rs)}]" for pid, rs in excluded.items()) + "."

    def _build_explanation(
        self,
        winner: CandidateScore,
        passing: List[CandidateScore],
        excluded: Dict[str, List[str]],
        request: SandboxRequest,
        duration_sec: float,
        duration_basis: str,
    ) -> str:
        reqs = ["isolation>=%s" % request.min_isolation.value]
        if request.max_startup_latency_ms is not None:
            reqs.append("startup<=%.0fms" % request.max_startup_latency_ms)
        if request.min_reliability is not None:
            reqs.append("reliability>=%.4f" % request.min_reliability)
        if request.required_regions is not None:
            reqs.append("region in %s" % request.required_regions)
        base = (
            "Selected '%s' by %s: %d provider(s) passed all hard filters (%s); "
            "%s $%.6f for %.0fs (%s), startup=%.0fms, reliability=%.4f (%s)"
            % (
                winner.provider_id,
                _selection_rule_for(request.routing_strategy),
                len(passing),
                ", ".join(reqs),
                _selection_phrase(request.routing_strategy),
                float(winner.total_cost_usd or 0.0),
                duration_sec,
                duration_basis,
                float(winner.startup_latency_ms or 0.0),
                float(winner.reliability or 0.0),
                winner.reliability_source,
            )
        )
        bd = winner.cost_breakdown or {}
        base += "; cost basis: %s (list $%.6f" % (bd.get("cost_basis", "unknown"), float(bd.get("list_cost_usd", winner.estimated_cost_usd) or 0.0))
        if bd.get("credit_note"):
            base += ", %s" % bd["credit_note"]
        base += ")"
        if winner.uses_free_tier and bd.get("cost_basis") != "self_hosted_no_usage_charge":
            base += ", free tier/credit applied"
        evidence = winner.capability_evidence
        if evidence:
            base += "; evidence: " + ", ".join("%s=%s" % (k, v) for k, v in sorted(evidence.items()))
        base += "; pricing_catalog_retrieved_at=%s (declared, not a live price scrape)" % _pricing_retrieved_at()
        base += "; telemetry_confidence=%.2f" % float(winner.telemetry_confidence or 0.0)
        if request.routing_strategy.value not in ("balanced", "cost_first"):
            base += (
                "; routing_strategy=%s reorders only providers that already passed every hard filter"
                % request.routing_strategy.value
            )
        return (base + ". " + self._format_excluded(excluded)).strip()

    # ------------------------------------------------------------------- cost
    @staticmethod
    def _cost_duration(request: SandboxRequest) -> Tuple[float, str]:
        if request.expected_duration_sec is not None:
            if float(request.expected_duration_sec) > float(request.timeout_sec):
                # The task cannot run longer than its timeout: reject, do not cap.
                return float(request.timeout_sec), (
                    "rejected(expected_duration_sec=%gs>timeout_sec=%gs)"
                    % (float(request.expected_duration_sec), float(request.timeout_sec))
                )
            return float(request.expected_duration_sec), "expected_duration_sec"
        return float(request.timeout_sec), "timeout_sec_upper_bound(expected_duration_sec not given)"

    @staticmethod
    def compute_total_cost(
        spec: ProviderSpec, request: SandboxRequest, duration_sec: float
    ) -> Tuple[float, Dict[str, Any]]:
        """Total cost of one task under the provider's billing basis."""
        pricing = spec.pricing
        profile_billing = (spec.execution_profile or {}).get("billing", {}) or {}
        # Published billing basis from provider_capabilities.yaml wins over the
        # catalog pricing when present (the catalog still feeds batch planning).
        def _rate(key: str, fallback: float) -> float:
            v = profile_billing.get(key)
            return float(fallback) if v is None else float(v)

        unit = max(1, int(_rate("billing_unit_sec", pricing.billing_unit_sec or 1)))
        minimum = max(0, int(_rate("min_billable_sec", pricing.min_billable_sec or 0)))
        vcpu_rate = _rate("vcpu_hour_usd", pricing.vcpu_hour_usd)
        ram_rate = _rate("ram_gb_hour_usd", pricing.ram_gb_hour_usd)
        invocation_rate = _rate("per_invocation_usd", pricing.per_invocation_usd)
        billed = max(float(duration_sec), float(minimum))
        billed = math.ceil(billed / unit) * unit

        vcpu = float(request.vcpu)
        ram = float(request.ram_gb)
        notes: List[str] = []
        vcpu_billed = vcpu
        min_cores = profile_billing.get("min_cpu_cores")
        if min_cores:
            # Modal bills physical cores; 1 core = 2 vCPU equivalent.
            cores = max(vcpu / 2.0, float(min_cores))
            vcpu_billed = cores * 2.0
            if vcpu_billed != vcpu:
                notes.append("cpu raised to provider minimum %s cores" % min_cores)
        min_mem = profile_billing.get("min_memory_mib")
        if min_mem and ram < float(min_mem) / 1024.0:
            ram = float(min_mem) / 1024.0
            notes.append("memory raised to provider minimum %s MiB" % min_mem)

        hours = billed / 3600.0
        cpu_cost = vcpu_billed * vcpu_rate * hours
        ram_cost = ram * ram_rate * hours
        gpu_cost = 0.0
        gpu_rate: Optional[float] = None
        gpu_rate_source = None
        if request.gpu:
            gpu_rate, gpu_rate_source = WorkloadAwareRouter._gpu_hour_rate(spec, request.gpu)
            gpu_cost = float(gpu_rate or 0.0) * hours
        invocation = invocation_rate
        total = invocation + cpu_cost + ram_cost + gpu_cost
        if profile_billing.get("storage_gb_hour_usd"):
            notes.append("storage billed separately by provider; disk size not part of the request, not included")
        breakdown: Dict[str, Any] = {
            "billing_basis": profile_billing.get("basis", "catalog_pricing"),
            "billing_evidence": "declared",
            "rate_source": "provider_capabilities.yaml" if profile_billing.get("vcpu_hour_usd") is not None or profile_billing.get("basis") == "none_self_hosted" else "providers.yaml",
            "vcpu_hour_usd": vcpu_rate,
            "ram_gb_hour_usd": ram_rate,
            "requested_duration_sec": round(float(duration_sec), 3),
            "billable_sec": billed,
            "min_billable_sec": minimum,
            "billing_unit_sec": unit,
            "billed_vcpu": vcpu_billed,
            "billed_ram_gb": ram,
            "cpu_cost_usd": round(cpu_cost, 8),
            "memory_cost_usd": round(ram_cost, 8),
            "gpu_cost_usd": round(gpu_cost, 8),
            "gpu_hour_usd": gpu_rate,
            "gpu_rate_source": gpu_rate_source,
            "per_invocation_usd": invocation,
            "notes": notes,
        }
        return round(total, 8), breakdown

    @staticmethod
    def _gpu_hour_rate(spec: ProviderSpec, gpu: str) -> Tuple[Optional[float], str]:
        """GPU hourly rate from the sourced billing rates; catalog price only as a fallback."""
        billing = (spec.execution_profile or {}).get("billing", {}) or {}
        rates = billing.get("gpu_hour_usd_by_type") or {}
        upper = {str(k).upper(): float(v) for k, v in rates.items()}
        g = gpu.upper()
        if g in upper:
            return upper[g], "provider_capabilities.yaml"
        if g == "ANY" and upper:
            supported = [x.upper() for x in spec.hardware.gpu_types if x.upper() in upper]
            if supported:
                # The GPU type is not chosen yet: price the most expensive eligible type.
                return max(upper[x] for x in supported), "provider_capabilities.yaml(max_over_supported_types)"
        if spec.tier == ProviderTier.SELF_HOSTED:
            return float(spec.pricing.gpu_hour_usd), "providers.yaml(self_hosted)"
        if float(spec.pricing.gpu_hour_usd) > 0:
            return float(spec.pricing.gpu_hour_usd), "providers.yaml(catalog_fallback_no_sourced_rate)"
        return None, "unknown"

    @staticmethod
    def _required_capability(spec: ProviderSpec, cap: str) -> Tuple[bool, str]:
        """Old capability names resolved against the capability file and the adapter."""
        name = _CAP_ALIASES.get(str(cap).strip().lower(), str(cap).strip())
        if name == "pause_resume":
            return adapter_memory_pause(spec)
        if name == "snapshot":
            return adapter_snapshot(spec)
        value = getattr(spec.capabilities, name, False)
        if isinstance(value, str):
            # e.g. snapshot_support "none" is a string and must not count as True
            return (value.strip().lower() not in ("", "none", "false", "no", "unknown")), "declared=%s" % value
        return bool(value), ""

    # -------------------------------------------------------------- candidate
    def _evaluate_candidate(
        self, spec: ProviderSpec, request: SandboxRequest, duration_sec: float, duration_basis: str
    ) -> Tuple[CandidateScore, bool]:
        reasons: List[str] = []
        saturated = False
        profile = spec.execution_profile or {}
        default_evidence = str(profile.get("evidence_default", "unknown")) if profile else "unknown"

        # availability
        if not spec.enabled:
            reasons.append("provider_disabled")
        # A cloud list price of zero means the rate was not recorded. Do not let
        # that look cheaper than a sourced price unless the caller named the provider.
        if (
            spec.tier == ProviderTier.CLOUD_MANAGED
            and float(spec.pricing.vcpu_hour_usd) == 0.0
            and float(spec.pricing.ram_gb_hour_usd) == 0.0
            and float(spec.pricing.per_invocation_usd) == 0.0
            and spec.id not in ((request.metadata or {}).get("boxrouter_named_providers") or [])
        ):
            reasons.append("list_price_not_recorded")
        if request.allow_providers is not None and spec.id not in request.allow_providers:
            reasons.append("not_in_allow_providers")
        if spec.id in request.deny_providers:
            reasons.append("in_deny_providers")
        if spec.enabled and not self.registry.is_available(spec.id):
            reasons.append("circuit_open_or_unhealthy")

        # security
        if request.privacy_zone not in spec.privacy_zones:
            reasons.append(f"privacy_zone_unsupported({request.privacy_zone.value})")
        eff_iso = spec.effective_isolation()
        if request.untrusted_code:
            if not spec.capabilities.supports_untrusted_code or spec.simulation or spec.adapter == "local":
                reasons.append("untrusted_code_policy_rejected")
        if ISOLATION_RANK[eff_iso] < ISOLATION_RANK[request.min_isolation]:
            reasons.append(f"isolation_below_min({eff_iso.value}<{request.min_isolation.value})")

        # expected duration must be consistent with the timeout (rejected, not capped)
        if request.expected_duration_sec is not None and float(request.expected_duration_sec) > float(request.timeout_sec):
            reasons.append(
                "expected_duration_exceeds_timeout(%gs>%gs,rejected)"
                % (float(request.expected_duration_sec), float(request.timeout_sec))
            )

        # OS / region / resources
        if spec.os.lower() != request.os.lower():
            reasons.append(f"os_mismatch({spec.os}!={request.os})")
        if request.required_regions is not None:
            allowed_regions = {r.strip().lower() for r in request.required_regions if str(r).strip()}
            if spec.region.strip().lower() not in allowed_regions:
                reasons.append(f"region_mismatch({spec.region} not in {request.required_regions})")
        if request.vcpu > spec.hardware.max_vcpu:
            reasons.append(f"vcpu_exceeds_max({request.vcpu}>{spec.hardware.max_vcpu})")
        if request.ram_gb > spec.hardware.max_ram_gb:
            reasons.append(f"ram_exceeds_max({request.ram_gb}>{spec.hardware.max_ram_gb})")
        # limits recorded in provider_capabilities.yaml are enforced too
        rec_limits = profile_resource_limits(spec)
        if "max_vcpu" in rec_limits and request.vcpu > rec_limits["max_vcpu"] and not (
            request.vcpu > spec.hardware.max_vcpu
        ):
            reasons.append(f"vcpu_exceeds_recorded_limit({request.vcpu}>{rec_limits['max_vcpu']:g})")
        if "max_ram_gb" in rec_limits and request.ram_gb > rec_limits["max_ram_gb"] and not (
            request.ram_gb > spec.hardware.max_ram_gb
        ):
            reasons.append(f"ram_exceeds_recorded_limit({request.ram_gb:g}>{rec_limits['max_ram_gb']:g})")
        if request.gpu:
            gpu_upper = request.gpu.upper()
            supported = [g.upper() for g in spec.hardware.gpu_types]
            if not spec.capabilities.supports_gpu or (gpu_upper not in supported and gpu_upper != "ANY"):
                reasons.append(f"gpu_unsupported({request.gpu})")
            elif gpu_upper == "ANY" and not supported:
                reasons.append("no_gpu_available")
        if request.timeout_sec > spec.limits.max_duration_sec:
            reasons.append(f"timeout_exceeds_limit({request.timeout_sec}>{spec.limits.max_duration_sec})")
        if (
            request.expected_duration_sec is not None
            and float(request.expected_duration_sec) > float(spec.limits.max_duration_sec)
            and not request.timeout_sec > spec.limits.max_duration_sec
        ):
            reasons.append(
                "expected_duration_exceeds_provider_limit(%gs>%gs)"
                % (float(request.expected_duration_sec), float(spec.limits.max_duration_sec))
            )
        for cap in request.required_capabilities:
            ok, why = self._required_capability(spec, cap)
            if not ok:
                reasons.append(f"missing_capability({cap}:{why})" if why else f"missing_capability({cap})")

        # capability semantics (differences kept visible, unknown fails closed)
        evidence: Dict[str, str] = {}
        if request.require_filesystem_persistence:
            fs = profile.get("filesystem", {}) or {}
            val = _tri(fs.get("survives_stop"))
            evidence["filesystem_persistence"] = str(fs.get("evidence", default_evidence)) if fs else "unknown"
            if val != "yes":
                reasons.append(f"filesystem_not_persistent_across_stop({val})")
        if request.require_memory_preserving_resume:
            pr = profile.get("pause_resume", {}) or {}
            mem = _tri((pr.get("on_resume", {}) or {}).get("memory"))
            evidence["pause_resume"] = default_evidence if pr else "unknown"
            ok, why = adapter_memory_pause(spec)
            if not pr.get("supported") or not _survives(mem):
                reasons.append(f"resume_does_not_preserve_memory(memory={mem})")
            elif not ok:
                reasons.append(f"adapter_cannot_pause_with_memory({why})")
        if request.require_snapshot_memory:
            sn = profile.get("snapshot", {}) or {}
            mem = _tri((sn.get("captures", {}) or {}).get("memory"))
            evidence["snapshot"] = default_evidence if sn else "unknown"
            ok, why = adapter_memory_snapshot(spec)
            if not sn.get("supported") or mem != "yes":
                reasons.append(f"snapshot_does_not_capture_memory(memory={mem})")
            elif not ok:
                # The provider offers memory snapshots, but BoxRouter cannot take one.
                reasons.append(f"snapshot_not_available_through_boxrouter({why})")
        if request.required_failure_recovery is not None:
            fr = profile.get("failure_recovery", {}) or {}
            behavior = fr.get("provider_behavior", "unknown")
            behavior = "unknown" if behavior is None else str(behavior).strip().lower()
            evidence["failure_recovery"] = str(fr.get("evidence", default_evidence)) if behavior != "unknown" else "unknown"
            if behavior == "unknown":
                reasons.append(
                    f"failure_recovery_unknown(required={request.required_failure_recovery})"
                )
            elif behavior != str(request.required_failure_recovery).strip().lower():
                reasons.append(
                    f"failure_recovery_mismatch({behavior}!={request.required_failure_recovery})"
                )
        if not evidence:
            evidence["capabilities"] = default_evidence
        if request.require_measured_capabilities and any(v != "measured" for v in evidence.values()):
            reasons.append(
                "capabilities_not_measured(" + ",".join("%s=%s" % (k, v) for k, v in sorted(evidence.items())) + ")"
            )
        if spec.simulation:
            evidence["runtime"] = "simulation"

        # capacity
        state = self.registry.get_state(spec.id)
        if state.active_sandboxes >= spec.limits.max_concurrent:
            reasons.append(f"concurrency_saturated({state.active_sandboxes}/{spec.limits.max_concurrent})")
            saturated = True

        # latency (hard filter when requested)
        task_type_key = request.task_type.value if request.task_type else request.workload.value
        telemetry = self.finops.get_telemetry(spec.id, task_type_key) if self.finops is not None else None
        sample_count = telemetry.sample_count if telemetry else 0
        confidence = telemetry.confidence if telemetry else 0.0
        prior_cold_ms = float(state.observed_cold_start_ms or spec.hardware.cold_start_ms)
        obs_queue_ms = telemetry.avg_queue_wait_ms if telemetry else 0.0
        obs_success = telemetry.success_rate if telemetry else None
        if telemetry and sample_count > 0:
            cold_ms = (1.0 - confidence) * prior_cold_ms + confidence * telemetry.avg_cold_start_ms
        else:
            cold_ms = prior_cold_ms
        startup_ms = cold_ms + obs_queue_ms
        if request.max_startup_latency_ms is not None and startup_ms > request.max_startup_latency_ms:
            reasons.append(
                "startup_latency_exceeds_max(%.0fms>%.0fms)" % (startup_ms, request.max_startup_latency_ms)
            )

        # reliability (hard filter when requested)
        if telemetry and sample_count > 0:
            reliability = (1.0 - confidence) * float(spec.sla_uptime) + confidence * float(telemetry.success_rate)
            reliability_source = "observed_blended(samples=%d,conf=%.2f)" % (sample_count, confidence)
        else:
            reliability = float(spec.sla_uptime)
            reliability_source = "declared_sla"
        if request.min_reliability is not None and reliability < request.min_reliability:
            reasons.append(
                "reliability_below_min(%.4f<%.4f,%s)" % (reliability, request.min_reliability, reliability_source)
            )

        # GPU with no known rate cannot be costed: fail closed
        if request.gpu:
            gpu_rate, _src = self._gpu_hour_rate(spec, request.gpu)
            if gpu_rate is None and not any(r.startswith("gpu_unsupported") for r in reasons):
                reasons.append(f"gpu_rate_unknown({request.gpu})")

        # cost under provider billing basis
        total_cost, breakdown = self.compute_total_cost(spec, request, duration_sec)
        breakdown["duration_basis"] = duration_basis
        avail_free = self.registry.available_free_credit_usd(spec.id)
        billing = profile.get("billing", {}) or {}
        credit_evidence = str(billing.get("free_credit_evidence", "unknown")).lower()
        credit_known = credit_evidence in ("measured", "verified", "account_balance")
        can_use_free_tier = False
        credit_note = "no_free_credit"
        if spec.free_tier.kind == "unlimited_local":
            can_use_free_tier = True
            credit_note = "self_hosted_no_usage_charge"
        elif spec.free_tier.kind in ("monthly_credit", "one_time_credit"):
            eligible_credit = (
                request.use_free_tier_first
                and state.active_sandboxes < spec.free_tier.max_free_concurrent
                and avail_free >= total_cost
            )
            if eligible_credit and credit_known:
                can_use_free_tier = True
                credit_note = f"known_credit_applied({credit_evidence})"
            elif eligible_credit:
                # Catalog credit was never checked against an account: do not let it decide.
                credit_note = f"catalog_credit_not_applied(evidence={credit_evidence})"
            elif not request.use_free_tier_first:
                credit_note = "use_free_tier_first=false"
            else:
                credit_note = "credit_exhausted_or_concurrency_reached"
        effective_cost = 0.0 if can_use_free_tier else total_cost
        breakdown["free_tier_applied"] = can_use_free_tier
        breakdown["list_cost_usd"] = total_cost
        breakdown["credited_cost_usd"] = 0.0 if (
            spec.free_tier.kind == "unlimited_local"
            or (
                request.use_free_tier_first
                and spec.free_tier.kind in ("monthly_credit", "one_time_credit")
                and state.active_sandboxes < spec.free_tier.max_free_concurrent
                and avail_free >= total_cost
            )
        ) else total_cost
        breakdown["catalog_free_credit_usd"] = (
            None if spec.free_tier.kind == "unlimited_local" else float(spec.free_tier.remaining_usd)
        )
        breakdown["free_credit_evidence"] = "self_hosted" if spec.free_tier.kind == "unlimited_local" else credit_evidence
        breakdown["credit_note"] = credit_note
        breakdown["cost_basis"] = (
            "self_hosted_no_usage_charge"
            if spec.free_tier.kind == "unlimited_local"
            else ("billing_basis_minus_known_credit" if can_use_free_tier else "provider_billing_basis_list_price")
        )
        if request.max_cost_usd is not None and effective_cost > request.max_cost_usd:
            reasons.append(f"cost_exceeds_budget({effective_cost}>{request.max_cost_usd})")

        passed = not reasons
        return (
            CandidateScore(
                provider_id=spec.id,
                eligible=passed,
                # Compatibility field: negative total cost, so higher means cheaper.
                # It never overrides a hard filter.
                total_score=round(-effective_cost, 8) if passed else 0.0,
                estimated_cost_usd=total_cost,
                effective_cost_usd=effective_cost,
                uses_free_tier=can_use_free_tier,
                is_burst=(spec.tier != ProviderTier.SELF_HOSTED),
                cold_start_ms=round(cold_ms, 2),
                telemetry_sample_count=sample_count,
                telemetry_confidence=confidence,
                observed_success_rate=obs_success,
                observed_queue_wait_ms=round(obs_queue_ms, 2),
                rejection_reasons=reasons,
                total_cost_usd=effective_cost,
                cost_breakdown=breakdown,
                startup_latency_ms=round(startup_ms, 2),
                reliability=round(reliability, 6),
                reliability_source=reliability_source,
                passed_hard_filters=passed,
                capability_evidence=evidence,
            ),
            saturated,
        )
