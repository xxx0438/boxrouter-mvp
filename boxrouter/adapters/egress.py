"""Deny-all egress helpers.

A provider is marked ``supports_egress_policy`` only when its official API can
block outbound network and BoxRouter applies that setting, then confirms it.
If confirmation fails, the sandbox is terminated and the spawn is rejected.
"""
from __future__ import annotations

from typing import Any, Dict, Optional

from boxrouter.adapters.base import AdapterError
from boxrouter.models import SandboxRequest

EGRESS_META = "boxrouter_egress_mode"


def egress_mode(request: SandboxRequest) -> str:
    raw = (request.metadata or {}).get(EGRESS_META) or "unrestricted"
    return str(raw)


def wants_deny_all(request: SandboxRequest) -> bool:
    # Policy requires provider enforcement for untrusted work. Trusted work may
    # run with the provider default network even when the tenant mode is deny_all.
    return egress_mode(request) == "deny_all" and bool(request.untrusted_code)


def wants_allowlist(request: SandboxRequest) -> bool:
    return egress_mode(request) == "allowlist"


def reject_allowlist(provider_id: str) -> None:
    raise AdapterError(
        f"Provider '{provider_id}' cannot enforce an egress allowlist. "
        "BoxRouter refuses the sandbox. Set the tenant egress policy to deny_all "
        "on a provider that enforces deny-all, or set egress to unrestricted "
        "only for trusted work (PUT /v1/policy/tenant)."
    )


def confirm_or_destroy(adapter: Any, native_id: str, confirmed: bool, detail: str) -> None:
    if confirmed:
        return
    try:
        adapter.terminate(native_id)
    except Exception:
        pass
    raise AdapterError(
        f"Deny-all egress could not be confirmed for provider '{adapter.spec.id}' "
        f"sandbox '{native_id}': {detail}. The sandbox was terminated and the request was rejected."
    )


def truthy_block(value: Any) -> bool:
    return value is True or value == "true" or value == 1


def empty_list(value: Any) -> bool:
    return value in (None, "", [], ())


def policy_is_deny_all(policy: Optional[Dict[str, Any]]) -> bool:
    """True when a Daytona-style network policy blocks all egress and allows nothing."""
    if not isinstance(policy, dict):
        return False
    block = policy.get("block_all", policy.get("blockAll", policy.get("networkBlockAll")))
    if not truthy_block(block):
        return False
    for key in ("allow_domains", "allowDomains", "allow_cidrs", "allowCidrs", "networkAllowList", "domainAllowList"):
        if not empty_list(policy.get(key)):
            return False
    return True
