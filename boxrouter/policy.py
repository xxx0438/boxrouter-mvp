from __future__ import annotations

import ipaddress
import threading
from datetime import datetime, timezone
from enum import Enum
from typing import TYPE_CHECKING, Dict, List, Optional, Tuple
from pydantic import Field

from boxrouter.models import (
    NoEligibleProviderError,
    ISOLATION_RANK,
    CompatBaseModel,
    IsolationLevel,
    PrivacyZone,
    SandboxRequest,
)

if TYPE_CHECKING:
    from boxrouter.client import BoxRouter


CLOUD_METADATA_HOSTS = {
    "169.254.169.254",
    "169.254.170.2",
    "fd00:ec2::254",
    "metadata.google.internal",
    "metadata",
    "instance-data",
}

PRIVATE_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
]


class EgressMode(str, Enum):
    DENY_ALL = "deny_all"
    ALLOWLIST = "allowlist"
    UNRESTRICTED = "unrestricted"


class EgressPolicy(CompatBaseModel):
    version: str = "v1"
    mode: EgressMode = EgressMode.DENY_ALL
    allowed_domains: List[str] = Field(default_factory=list)
    allowed_cidrs: List[str] = Field(default_factory=list)
    allowed_ports: List[int] = Field(default_factory=lambda: [443])
    block_metadata_and_private: bool = True


class EgressDecision(CompatBaseModel):
    allowed: bool
    target_host: str
    target_port: int
    reason: str
    policy_version: str


def evaluate_egress(policy: EgressPolicy, target_host: str, target_port: int = 443) -> EgressDecision:
    """
    Advisory Egress / SSRF Policy Evaluator.

    Evaluates whether a target host/port would be allowed under the given policy
    (denying cloud metadata endpoints and RFC1918/link-local private networks when
    `block_metadata_and_private=True`). This evaluator is advisory only and does
    NOT intercept or block live network traffic on its own.
    """
    host = target_host.strip().lower()
    if policy.block_metadata_and_private:
        if host in CLOUD_METADATA_HOSTS or host.endswith(".internal"):
            return EgressDecision(
                allowed=False,
                target_host=host,
                target_port=target_port,
                reason="blocked_cloud_metadata_ssrf",
                policy_version=policy.version,
            )
        try:
            ip = ipaddress.ip_address(host)
            for net in PRIVATE_NETWORKS:
                if ip in net:
                    return EgressDecision(
                        allowed=False,
                        target_host=host,
                        target_port=target_port,
                        reason="blocked_private_network_ssrf",
                        policy_version=policy.version,
                    )
        except ValueError:
            pass  # Domain name, not literal IP

    if policy.mode == EgressMode.DENY_ALL:
        return EgressDecision(
            allowed=False,
            target_host=host,
            target_port=target_port,
            reason="default_deny_egress",
            policy_version=policy.version,
        )

    if policy.mode == EgressMode.ALLOWLIST:
        if policy.allowed_ports and target_port not in policy.allowed_ports:
            return EgressDecision(
                allowed=False,
                target_host=host,
                target_port=target_port,
                reason=f"port_not_in_allowlist({target_port})",
                policy_version=policy.version,
            )
        # Check domain allowlist (exact or subdomain suffix)
        for dom in policy.allowed_domains:
            d = dom.strip().lower()
            if host == d or host.endswith("." + d):
                return EgressDecision(
                    allowed=True,
                    target_host=host,
                    target_port=target_port,
                    reason=f"allowed_domain({d})",
                    policy_version=policy.version,
                )
        # Check CIDR allowlist
        try:
            ip = ipaddress.ip_address(host)
            for cidr in policy.allowed_cidrs:
                if ip in ipaddress.ip_network(cidr, strict=False):
                    return EgressDecision(
                        allowed=True,
                        target_host=host,
                        target_port=target_port,
                        reason=f"allowed_cidr({cidr})",
                        policy_version=policy.version,
                    )
        except ValueError:
            pass
        return EgressDecision(
            allowed=False,
            target_host=host,
            target_port=target_port,
            reason="host_not_in_allowlist",
            policy_version=policy.version,
        )

    return EgressDecision(
        allowed=True,
        target_host=host,
        target_port=target_port,
        reason="unrestricted_egress",
        policy_version=policy.version,
    )


class TenantPolicyRule(CompatBaseModel):
    version: str = "v1"
    max_vcpu: int = 16
    max_ram_gb: float = 64.0
    max_timeout_sec: int = 14400
    max_cost_per_request_usd: Optional[float] = None
    require_pinned_image_digest: bool = False
    default_egress: EgressPolicy = Field(default_factory=EgressPolicy)
    allowed_providers: Optional[List[str]] = None
    denied_providers: List[str] = Field(default_factory=list)


class PolicyDecision(CompatBaseModel):
    allowed: bool
    tenant_id: str
    policy_version: str
    enforced_min_isolation: IsolationLevel
    configured_egress_mode: EgressMode
    egress_enforced_on_network: bool = False
    allowed_providers: List[str] = Field(default_factory=list)
    rejected_providers: Dict[str, List[str]] = Field(default_factory=dict)
    denial_reasons: List[str] = Field(default_factory=list)
    explanation: str = ""


class PolicyViolationError(NoEligibleProviderError):
    """Raised when tenant security or governance policy rejects a request before execution."""

    def __init__(self, message: str, policy_decision: Optional[PolicyDecision] = None) -> None:
        super().__init__(message, decision=None)
        self.policy_decision = policy_decision



_EGRESS_STRICTNESS = {
    EgressMode.UNRESTRICTED: 0,
    EgressMode.ALLOWLIST: 1,
    EgressMode.DENY_ALL: 2,
}


def _egress_no_weaker_than(base: EgressPolicy, candidate: Optional[EgressPolicy]) -> EgressPolicy:
    """Apply candidate egress only when it is at least as strict as base.

    A profile or override must not relax a tenant deny_all or allowlist policy.
    """
    if candidate is None:
        return base
    if _EGRESS_STRICTNESS.get(candidate.mode, 2) >= _EGRESS_STRICTNESS.get(base.mode, 2):
        return candidate
    return base


class PolicyEngine:
    """
    Unified Versioned Security & Governance Policy Engine.

    Persists tenant policy rules in SQLite and enforces tenant quotas, image-digest
    pinning, isolation floor, untrusted-code rules, and truthful provider capability
    checks before routing and execution, with dry-run parity via `evaluate()`.
    """

    def __init__(self, router: "BoxRouter") -> None:
        self._router = router
        self._lock = threading.RLock()
        self._rules: Dict[str, TenantPolicyRule] = {}

    def set_tenant_policy(self, tenant_id: str, rule: TenantPolicyRule) -> TenantPolicyRule:
        with self._lock:
            self._rules[tenant_id] = rule
            self._router.store.save_tenant_policy(tenant_id, rule.model_dump_json())
        self._router.store.log_event(
            action="policy_updated",
            tenant_id=tenant_id,
            details={
                "version": rule.version,
                "egress_mode": rule.default_egress.mode.value,
                "allowed_providers": rule.allowed_providers,
                "denied_providers": rule.denied_providers,
            },
        )
        return rule

    def get_tenant_policy(self, tenant_id: str) -> TenantPolicyRule:
        with self._lock:
            raw = self._router.store.load_tenant_policy(tenant_id)
            if raw is not None:
                rule = TenantPolicyRule.model_validate_json(raw)
                self._rules[tenant_id] = rule
                return rule
            return self._rules.get(tenant_id, TenantPolicyRule())

    def enforce(
        self,
        tenant_id: str,
        request: SandboxRequest,
        egress_override: Optional[EgressPolicy] = None,
    ) -> PolicyDecision:
        """Evaluate tenant policy and raise PolicyViolationError if execution is denied."""
        decision = self.evaluate(tenant_id=tenant_id, request=request, egress_override=egress_override)
        if not decision.allowed:
            raise PolicyViolationError(decision.explanation, policy_decision=decision)
        return decision

    def evaluate(
        self,
        tenant_id: str,
        request: SandboxRequest,
        egress_override: Optional[EgressPolicy] = None,
    ) -> PolicyDecision:
        from boxrouter.batch_optimizer import apply_untrusted_task_type_security

        request = apply_untrusted_task_type_security(request)
        rule = self.get_tenant_policy(tenant_id)
        denials: List[str] = []

        if request.vcpu > rule.max_vcpu:
            denials.append(f"vcpu_exceeds_tenant_policy({request.vcpu}>{rule.max_vcpu})")
        if request.ram_gb > rule.max_ram_gb:
            denials.append(f"ram_exceeds_tenant_policy({request.ram_gb}>{rule.max_ram_gb})")
        if request.timeout_sec > rule.max_timeout_sec:
            denials.append(f"timeout_exceeds_tenant_policy({request.timeout_sec}>{rule.max_timeout_sec})")
        if rule.require_pinned_image_digest and "@sha256:" not in request.image:
            denials.append(f"unpinned_image_digest_rejected({request.image})")

        eff_egress = _egress_no_weaker_than(rule.default_egress, egress_override)
        meta_mode = (request.metadata or {}).get("profile_egress_mode")
        if meta_mode:
            try:
                profile_egress = EgressPolicy(mode=EgressMode(str(meta_mode)))
            except Exception:
                profile_egress = None
            if profile_egress is not None:
                eff_egress = _egress_no_weaker_than(eff_egress, profile_egress)
        # Untrusted code raises the isolation floor to at least gVisor here; task-type
        # profiles (e.g. untrusted_code_eval → microVM) raise further via apply_task_type_security.
        # Restricted egress (deny_all / allowlist) is a hard reject when the provider cannot
        # enforce it; see supports_egress_policy check below.
        enforced_min_iso = request.min_isolation
        if request.untrusted_code:
            if ISOLATION_RANK[enforced_min_iso] < ISOLATION_RANK[IsolationLevel.GVISOR]:
                enforced_min_iso = IsolationLevel.GVISOR

        allowed_pids: List[str] = []
        rejected_pids: Dict[str, List[str]] = {}

        for spec in self._router.registry.list_specs(enabled_only=True):
            reasons: List[str] = []
            if spec.id in rule.denied_providers or spec.id in request.deny_providers:
                reasons.append("provider_denied_by_policy")
            if rule.allowed_providers is not None and spec.id not in rule.allowed_providers:
                reasons.append("provider_not_in_tenant_allowlist")
            if request.allow_providers is not None and spec.id not in request.allow_providers:
                reasons.append("not_in_allow_providers")
            if request.privacy_zone not in spec.privacy_zones:
                reasons.append(f"privacy_zone_unsupported({request.privacy_zone.value})")
            if request.untrusted_code and (not spec.capabilities.supports_untrusted_code or spec.simulation or spec.adapter == "local"):
                reasons.append("untrusted_code_policy_rejected")
            if ISOLATION_RANK[spec.effective_isolation()] < ISOLATION_RANK[enforced_min_iso]:
                reasons.append(f"isolation_below_policy({spec.effective_isolation().value}<{enforced_min_iso.value})")
            # Hard reject: deny_all / allowlist egress is required for untrusted code, and
            # the provider must actually enforce it. No catalog provider currently declares
            # supports_egress_policy, so untrusted work is refused until an adapter does.
            # Unrestricted egress skips this rule. Allowlist is also a restriction the
            # provider may be unable to enforce, so it is treated like deny_all here.
            if request.untrusted_code and eff_egress.mode == EgressMode.DENY_ALL:
                if not getattr(spec.capabilities, "supports_egress_policy", False):
                    reasons.append("egress_policy_not_enforced_by_provider")
            if request.untrusted_code and eff_egress.mode == EgressMode.ALLOWLIST:
                if not getattr(spec.capabilities, "supports_egress_allowlist", False):
                    reasons.append("egress_policy_not_enforced_by_provider")

            if reasons:
                rejected_pids[spec.id] = reasons
            else:
                allowed_pids.append(spec.id)

        if not allowed_pids and not denials:
            denials.append("no_provider_satisfies_security_policy")

        allowed = len(denials) == 0 and len(allowed_pids) > 0
        egress_enforced_on_network = bool(
            allowed_pids
            and all(
                getattr(self._router.registry.get_spec(pid).capabilities, "supports_egress_policy", False)
                for pid in allowed_pids
            )
        )
        explanation = (
            f"Allowed via {allowed_pids} under policy {rule.version} "
            f"(configured_egress={eff_egress.mode.value}, network_enforced={str(egress_enforced_on_network).lower()})."
            if allowed
            else (
                f"Denied under policy {rule.version}: {'; '.join(denials)}. "
                "Untrusted code under deny_all needs a provider whose adapter enforces deny-all "
                "egress (see the README provider matrix). Set that provider's API key, or set the "
                "tenant egress policy to unrestricted only for trusted work."
            )
        )
        if not allowed:
            self._router.store.log_event(
                action="policy_denied",
                tenant_id=tenant_id,
                status="denied",
                details={"denials": denials, "rejected_providers": rejected_pids},
            )
        return PolicyDecision(
            allowed=allowed,
            tenant_id=tenant_id,
            policy_version=rule.version,
            enforced_min_isolation=enforced_min_iso,
            configured_egress_mode=eff_egress.mode,
            egress_enforced_on_network=egress_enforced_on_network,
            allowed_providers=allowed_pids,
            rejected_providers=rejected_pids,
            denial_reasons=denials,
            explanation=explanation,
        )
