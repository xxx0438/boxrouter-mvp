from __future__ import annotations

import base64
import json
import math
import os
import sys
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple, Type, TypeVar

from boxrouter import __version__ as BOXROUTER_VERSION
from boxrouter.batch_optimizer import apply_task_type_security
from boxrouter.client import BoxRouter
from boxrouter.models import (
    BatchRequest,
    BatchTaskGroup,
    IsolationLevel,
    PrivacyZone,
    RoutingStrategy,
    SandboxRequest,
    TaskType,
    WorkloadProfile,
)
from boxrouter.router import describe_execution_differences
from boxrouter.security import APIKeyManager, AuthPrincipal, open_api_key_store

_E = TypeVar("_E", bound=Enum)

SUPPORTED_PROTOCOL_VERSIONS: Tuple[str, ...] = (
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
)
LATEST_PROTOCOL_VERSION: str = SUPPORTED_PROTOCOL_VERSIONS[0]

MAX_RETURN_FILE_BYTES: int = 1_048_576  # 1 MiB per returned file

_WORKLOAD_VALUES: List[str] = [e.value for e in WorkloadProfile]
_ISOLATION_VALUES: List[str] = [e.value for e in IsolationLevel]
_PRIVACY_ZONE_VALUES: List[str] = [e.value for e in PrivacyZone]
_TASK_TYPE_VALUES: List[str] = [e.value for e in TaskType]
_ROUTING_STRATEGY_VALUES: List[str] = [e.value for e in RoutingStrategy]

_BATCH_GROUP_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "properties": {
        "group_id": {"type": "string", "description": "Unique identifier for this task group."},
        "task_type": {
            "type": "string",
            "enum": _TASK_TYPE_VALUES,
            "default": "lightweight_script",
            "description": "Task workload category for right-sizing and security policy.",
        },
        "count": {
            "type": "integer",
            "minimum": 1,
            "maximum": 50000,
            "description": "Number of invocations in this group.",
        },
        "avg_active_sec": {
            "type": "integer",
            "minimum": 1,
            "maximum": 86400,
            "default": 5,
            "description": "Average active compute seconds per invocation.",
        },
        "avg_idle_sec": {
            "type": "integer",
            "minimum": 0,
            "maximum": 86400,
            "default": 0,
            "description": "Average idle seconds per invocation.",
        },
        "vcpu": {"type": "integer", "minimum": 1, "maximum": 64, "description": "Optional vCPU override."},
        "ram_gb": {"type": "number", "minimum": 0.5, "maximum": 256.0, "description": "Optional RAM (GB) override."},
        "gpu": {"type": "string", "description": "Optional GPU model requirement."},
        "min_isolation": {
            "type": "string",
            "enum": _ISOLATION_VALUES,
            "description": "Optional minimum isolation level for this group.",
        },
        "privacy_zone": {
            "type": "string",
            "enum": _PRIVACY_ZONE_VALUES,
            "default": "public_cloud",
            "description": "Data residency / privacy zone requirement.",
        },
        "allow_sandbox_reuse": {
            "type": "boolean",
            "description": "Whether warm sandbox reuse is permitted for this group.",
        },
        "calls_per_reused_sandbox": {
            "type": "integer",
            "minimum": 1,
            "maximum": 100,
            "default": 10,
            "description": "Target calls packed per warm sandbox when reuse is enabled.",
        },
    },
    "required": ["count"],
}

_STR_LIST = {"type": "array", "items": {"type": "string", "minLength": 1}}

# Hard routing constraints shared by explain_route and run_in_sandbox. Each one
# can only narrow the set of eligible providers; none relaxes tenant policy.
_CONSTRAINT_NUMBERS: Dict[str, str] = {
    "max_startup_latency_ms": "Hard limit on startup latency (cold start plus observed queue wait) in ms.",
    "min_reliability": "Hard minimum reliability between 0 and 1 (observed success rate, or declared SLA when unobserved).",
    "max_cost_usd": "Hard maximum estimated total cost in USD.",
    "expected_duration_sec": "Expected runtime in seconds, used for cost estimation and provider duration limits.",
}
_CONSTRAINT_BOOLS: Dict[str, str] = {
    "require_filesystem_persistence": "Require that the filesystem survives a stop.",
    "require_memory_preserving_resume": "Require pause/resume that keeps memory and processes, available through BoxRouter.",
    "require_snapshot_memory": "Require snapshots that capture memory, available through BoxRouter.",
    "require_measured_capabilities": "Reject providers whose deciding capability facts are only declared, not measured.",
}
_CONSTRAINT_STRS: Dict[str, str] = {
    "os": "Required operating system (default linux).",
    "required_failure_recovery": "Required provider-side failure recovery behavior. Providers with unknown behavior are rejected.",
}
_CONSTRAINT_LISTS: Dict[str, str] = {
    "required_regions": "Hard region constraint: only providers in one of these regions are eligible.",
    "allow_providers": "Only consider these provider IDs (still subject to tenant policy).",
    "deny_providers": "Exclude these provider IDs.",
}


def _constraint_schema() -> Dict[str, Any]:
    schema: Dict[str, Any] = {}
    bounds: Dict[str, Dict[str, Any]] = {
        "max_startup_latency_ms": {"minimum": 0},
        "min_reliability": {"minimum": 0, "maximum": 1},
        "max_cost_usd": {"minimum": 0},
        "expected_duration_sec": {"exclusiveMinimum": 0},
    }
    for k, d in _CONSTRAINT_NUMBERS.items():
        schema[k] = {"type": "number", **bounds[k], "description": d}
    for k, d in _CONSTRAINT_BOOLS.items():
        schema[k] = {"type": "boolean", "default": False, "description": d}
    for k, d in _CONSTRAINT_STRS.items():
        schema[k] = {"type": "string", "minLength": 1, "description": d}
    for k, d in _CONSTRAINT_LISTS.items():
        schema[k] = {**_STR_LIST, "description": d}
    return schema


TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "explain_route",
        "title": "Explain Sandbox Route",
        "description": "Dry-run BoxRouter workload-aware routing to inspect provider ranking, cost, security rejections, and burst logic.",
        "annotations": {
            "title": "Explain Sandbox Route",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "workload": {
                    "type": "string",
                    "enum": _WORKLOAD_VALUES,
                    "default": "interactive_agent",
                    "description": "Workload profile guiding routing weights.",
                },
                "routing_strategy": {
                    "type": "string",
                    "enum": _ROUTING_STRATEGY_VALUES,
                    "default": "balanced",
                    "description": "Routing optimization strategy.",
                },
                "vcpu": {"type": "integer", "minimum": 1, "maximum": 64, "default": 2, "description": "Requested vCPUs."},
                "ram_gb": {"type": "number", "minimum": 0.5, "maximum": 256.0, "default": 4.0, "description": "Requested RAM in GB."},
                "gpu": {"type": "string", "description": "Optional GPU model requirement."},
                "min_isolation": {
                    "type": "string",
                    "enum": _ISOLATION_VALUES,
                    "default": "process",
                    "description": "Minimum sandbox isolation tier.",
                },
                "privacy_zone": {
                    "type": "string",
                    "enum": _PRIVACY_ZONE_VALUES,
                    "default": "public_cloud",
                    "description": "Required privacy / network zone.",
                },
                "required_capabilities": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional provider capability names that must be supported.",
                },
                "task_type": {
                    "type": "string",
                    "enum": _TASK_TYPE_VALUES,
                    "description": "Optional task type (untrusted_code_eval enforces untrusted-code policy).",
                },
                "untrusted_code": {
                    "type": "boolean",
                    "default": True,
                    "description": "Whether the workload executes untrusted code (requires non-local isolation and provider-enforced egress under restricted egress policies). Defaults to true, matching run_in_sandbox; under restricted tenant egress (deny_all / allowlist) false is treated as untrusted, so the dry run matches execution.",
                },
                "tenant_id": {
                    "type": "string",
                    "description": "Optional tenant ID (non-admin API keys are restricted to their own tenant).",
                },
            },
        },
        "outputSchema": {
            "type": "object",
            "description": "RouteDecision returned by explain_route (dry-run routing explanation).",
            "properties": {
                "selected_provider": {
                    "type": ["string", "null"],
                    "description": "Provider selected for the route, or null when no provider is eligible.",
                },
                "fallback_chain": {"type": "array", "items": {"type": "string"}},
                "burst_triggered": {"type": "boolean"},
                "burst_reason": {"type": ["string", "null"]},
                "candidates": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "provider_id": {"type": "string"},
                            "eligible": {"type": "boolean"},
                            "total_score": {"type": "number"},
                            "estimated_cost_usd": {"type": "number"},
                            "effective_cost_usd": {"type": "number"},
                            "uses_free_tier": {"type": "boolean"},
                            "is_burst": {"type": "boolean"},
                            "cold_start_ms": {"type": "number"},
                            "telemetry_sample_count": {"type": "integer"},
                            "telemetry_confidence": {"type": "number"},
                            "observed_success_rate": {"type": ["number", "null"]},
                            "observed_queue_wait_ms": {"type": "number"},
                            "rejection_reasons": {"type": "array", "items": {"type": "string"}},
                            "score_breakdown": {"type": "object", "additionalProperties": {"type": "number"}},
                            "total_cost_usd": {"type": ["number", "null"]},
                            "cost_breakdown": {"type": "object"},
                            "startup_latency_ms": {"type": ["number", "null"]},
                            "reliability": {"type": ["number", "null"]},
                            "reliability_source": {"type": "string"},
                            "passed_hard_filters": {"type": "boolean"},
                            "not_selected_reason": {"type": ["string", "null"]},
                            "capability_evidence": {"type": "object", "additionalProperties": {"type": "string"}},
                        },
                        "required": ["provider_id", "eligible"],
                    },
                },
                "strategy": {"type": "string", "description": "Routing strategy used for this decision."},
                "explanation": {"type": "string", "description": "Human-readable explanation of the routing decision."},
                "selection_rule": {"type": "string"},
                "cost_duration_basis": {"type": ["string", "null"]},
                "excluded": {
                    "type": "object",
                    "description": "Provider ID to list of exclusion reasons.",
                    "additionalProperties": {"type": "array", "items": {"type": "string"}},
                },
                "decided_at": {"type": "string", "description": "ISO 8601 decision timestamp."},
            },
            "required": [
                "selected_provider",
                "fallback_chain",
                "burst_triggered",
                "burst_reason",
                "candidates",
                "strategy",
                "explanation",
                "selection_rule",
                "cost_duration_basis",
                "excluded",
                "decided_at",
            ],
        },
    },
    {
        "name": "plan_batch_optimization",
        "title": "Plan Batch Optimization",
        "description": "Split a large-volume or mixed-task batch across providers with automatic right-sizing and invocation-mode cost optimization. Pass either 'groups' for mixed-task batches or top-level 'count' and 'task_type' for a single-group batch. Under restricted tenant egress (deny_all / allowlist) the batch is treated as untrusted code.",
        "annotations": {
            "title": "Plan Batch Optimization",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "groups": {
                    "type": "array",
                    "minItems": 1,
                    "items": _BATCH_GROUP_SCHEMA,
                    "description": "List of task groups for mixed-task batch optimization. When omitted, a single group is constructed from top-level count/task_type fields.",
                },
                "task_type": {
                    "type": "string",
                    "enum": _TASK_TYPE_VALUES,
                    "default": "lightweight_script",
                    "description": "Task type for single-group shorthand (ignored when 'groups' is provided).",
                },
                "count": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 50000,
                    "default": 50,
                    "description": "Invocation count for single-group shorthand (required when 'groups' is omitted).",
                },
                "avg_active_sec": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 86400,
                    "default": 5,
                    "description": "Average active seconds per call for single-group shorthand.",
                },
                "avg_idle_sec": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": 86400,
                    "default": 0,
                    "description": "Average idle seconds per call for single-group shorthand.",
                },
                "min_isolation": {
                    "type": "string",
                    "enum": _ISOLATION_VALUES,
                    "description": "Optional minimum isolation for single-group shorthand.",
                },
                "privacy_zone": {
                    "type": "string",
                    "enum": _PRIVACY_ZONE_VALUES,
                    "default": "public_cloud",
                    "description": "Privacy zone for single-group shorthand.",
                },
                "prefer_self_hosted": {
                    "type": "boolean",
                    "default": True,
                    "description": "Prefer self-hosted providers when eligible.",
                },
                "use_free_tier_first": {
                    "type": "boolean",
                    "default": True,
                    "description": "Prioritize eligible free-tier capacity before paid tiers.",
                },
                "max_total_cost_usd": {
                    "type": "number",
                    "minimum": 0,
                    "description": "Optional maximum total batch cost ceiling in USD.",
                },
                "tenant_id": {
                    "type": "string",
                    "description": "Optional tenant ID (non-admin API keys are restricted to their own tenant).",
                },
            },
        },
        "outputSchema": {
            "type": "object",
            "description": "BatchPlan returned for both the single-group shorthand (top-level 'count') and multi-group batches ('groups').",
            "properties": {
                "shards": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "shard_id": {"type": "string"},
                            "group_id": {"type": "string"},
                            "task_type": {"type": "string", "enum": _TASK_TYPE_VALUES},
                            "provider_id": {"type": "string"},
                            "invocation_mode": {"type": "string"},
                            "call_count": {"type": "integer"},
                            "sandboxes_needed": {"type": "integer"},
                            "calls_per_reused_sandbox": {"type": "integer"},
                            "assigned_vcpu": {"type": "integer"},
                            "assigned_ram_gb": {"type": "number"},
                            "assigned_gpu": {"type": ["string", "null"]},
                            "uses_free_tier": {"type": "boolean"},
                            "raw_cost_usd": {"type": "number"},
                            "effective_cost_usd": {"type": "number"},
                            "rationale": {"type": "string"},
                        },
                        "required": ["shard_id", "group_id", "task_type", "provider_id", "call_count", "sandboxes_needed"],
                    },
                },
                "unallocated_calls": {"type": "integer"},
                "total_calls": {"type": "integer"},
                "total_sandboxes_needed": {"type": "integer"},
                "optimized_raw_cost_usd": {"type": "number"},
                "optimized_effective_cost_usd": {"type": "number"},
                "naive_single_provider_id": {"type": ["string", "null"]},
                "naive_single_provider_cost_usd": {"type": "number"},
                "estimated_savings_usd": {"type": "number"},
                "estimated_savings_pct": {"type": "number"},
                "notes": {"type": "array", "items": {"type": "string"}},
            },
            "required": [
                "shards",
                "unallocated_calls",
                "total_calls",
                "total_sandboxes_needed",
                "optimized_raw_cost_usd",
                "optimized_effective_cost_usd",
                "naive_single_provider_id",
                "naive_single_provider_cost_usd",
                "estimated_savings_usd",
                "estimated_savings_pct",
                "notes",
            ],
        },
    },
    {
        "name": "list_providers",
        "title": "List Sandbox Providers",
        "description": "List all sandbox providers in BoxRouter with live concurrency, health, isolation, capabilities, and free-tier status.",
        "annotations": {
            "title": "List Sandbox Providers",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "include_differences": {
                    "type": "boolean",
                    "default": False,
                    "description": "Include each provider's sourced execution differences (isolation, persistence, pause/resume and snapshot semantics, failure recovery, billing, limits) and what BoxRouter's adapter supports.",
                },
                "provider_id": {"type": "string", "description": "Only return this provider."},
            },
            "additionalProperties": False,
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "providers": {"type": "array", "items": {"type": "object"}},
                "count": {"type": "integer"},
            },
            "required": ["providers", "count"],
        },
    },
    {
        "name": "run_in_sandbox",
        "title": "Run Command in Sandbox",
        "description": "Spawn an ephemeral sandbox on the optimal provider, upload optional files, run a shell command, optionally read back generated files, and auto-terminate. Commands are treated as untrusted code (fail-closed) unless the tenant egress policy is unrestricted; under restricted egress (deny_all / allowlist) untrusted_code=false from the caller does not make the command trusted, and it is rejected if no provider enforces the egress policy.",
        "annotations": {
            "title": "Run Command in Sandbox",
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": False,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "command": {"type": "string", "minLength": 1, "description": "Shell command to execute inside the sandbox."},
                "untrusted_code": {
                    "type": "boolean",
                    "default": True,
                    "description": "Treat command as untrusted code (defaults to true for fail-closed MCP execution; rejected if no provider enforces required isolation and egress policy). Under restricted tenant egress (deny_all / allowlist), false is ignored and the command is still treated as untrusted; false is honored only when the tenant egress policy is unrestricted.",
                },
                "task_type": {
                    "type": "string",
                    "enum": _TASK_TYPE_VALUES,
                    "description": "Optional task type (untrusted_code_eval always enforces untrusted-code policy even if untrusted_code=false).",
                },
                "workload": {
                    "type": "string",
                    "enum": _WORKLOAD_VALUES,
                    "default": "interactive_agent",
                    "description": "Workload profile guiding routing weights.",
                },
                "routing_strategy": {
                    "type": "string",
                    "enum": _ROUTING_STRATEGY_VALUES,
                    "default": "balanced",
                    "description": "Routing optimization strategy.",
                },
                "vcpu": {"type": "integer", "minimum": 1, "maximum": 64, "default": 2, "description": "Requested vCPUs."},
                "ram_gb": {"type": "number", "minimum": 0.5, "maximum": 256.0, "default": 4.0, "description": "Requested RAM in GB."},
                "gpu": {"type": "string", "description": "Optional GPU model requirement."},
                "min_isolation": {
                    "type": "string",
                    "enum": _ISOLATION_VALUES,
                    "default": "process",
                    "description": "Minimum sandbox isolation tier.",
                },
                "privacy_zone": {
                    "type": "string",
                    "enum": _PRIVACY_ZONE_VALUES,
                    "default": "public_cloud",
                    "description": "Required privacy / network zone.",
                },
                "timeout_sec": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 86400,
                    "default": 120,
                    "description": "Command execution timeout in seconds.",
                },
                "env_vars": {
                    "type": "object",
                    "additionalProperties": {"type": "string"},
                    "description": "Optional environment variables (string key -> string value) passed to command execution.",
                },
                "files": {
                    "type": "object",
                    "additionalProperties": {"type": "string"},
                    "description": "Optional map of sandbox file paths to UTF-8 text contents uploaded before command execution.",
                },
                "return_files": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional list of sandbox file paths to read back after command execution and before auto-termination (max 1 MiB per file).",
                },
                "tenant_id": {
                    "type": "string",
                    "description": "Optional tenant ID (non-admin API keys are restricted to their own tenant).",
                },
            },
            "required": ["command"],
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "tenant_id": {"type": "string"},
                "provider_id": {"type": "string"},
                "sandbox_id": {"type": "string"},
                "exit_code": {"type": "integer"},
                "stdout": {"type": "string"},
                "stderr": {"type": "string"},
                "duration_ms": {"type": "number"},
                "untrusted_code": {"type": "boolean"},
                "routing_strategy": {"type": "string", "enum": _ROUTING_STRATEGY_VALUES},
                "task_type": {"type": ["string", "null"]},
                "returned_files": {
                    "type": "object",
                    "additionalProperties": {
                        "type": "object",
                        "properties": {
                            "content": {"type": "string"},
                            "encoding": {"type": "string", "enum": ["utf-8", "base64"]},
                            "size_bytes": {"type": "integer"},
                            "error": {"type": "string"},
                        },
                    },
                },
            },
            "required": [
                "tenant_id",
                "provider_id",
                "sandbox_id",
                "exit_code",
                "stdout",
                "stderr",
                "duration_ms",
                "untrusted_code",
                "routing_strategy",
                "returned_files",
            ],
        },
    },
]


for _tool in TOOLS_SCHEMA:
    if _tool["name"] in ("explain_route", "run_in_sandbox"):
        _props = _tool["inputSchema"]["properties"]
        _props.update(_constraint_schema())
        _props.setdefault("required_capabilities", {
            **_STR_LIST,
            "description": "Optional provider capability names that must be supported.",
        })
del _tool


def _parse_caps(v: Any) -> List[str]:
    if v is None:
        return []
    if not isinstance(v, list) or not all(isinstance(x, str) and x.strip() for x in v):
        raise ValueError("Invalid required_capabilities: expected an array of non-empty strings")
    return list(v)


def _parse_constraints(args: Dict[str, Any]) -> Dict[str, Any]:
    """Strictly parse the shared hard constraints. Malformed values are errors."""
    out: Dict[str, Any] = {}
    for k in _CONSTRAINT_NUMBERS:
        v = args.get(k)
        if v is None:
            continue
        if isinstance(v, bool) or not isinstance(v, (int, float)) or abs(v) > 1e15 or not math.isfinite(v):
            raise ValueError(f"Invalid {k}: expected a finite number")
        if v < 0:
            raise ValueError(f"Invalid {k}: must be >= 0")
        out[k] = float(v)
    for k in _CONSTRAINT_BOOLS:
        v = args.get(k)
        if v is None:
            continue
        if not isinstance(v, bool):
            raise ValueError(f"Invalid {k}: expected a boolean")
        out[k] = v
    for k in _CONSTRAINT_STRS:
        v = args.get(k)
        if v is None:
            continue
        if not isinstance(v, str) or not v.strip():
            raise ValueError(f"Invalid {k}: expected a non-empty string")
        out[k] = v.strip()
    for k in _CONSTRAINT_LISTS:
        v = args.get(k)
        if v is None:
            continue
        if not isinstance(v, list) or not all(isinstance(x, str) and x.strip() for x in v):
            raise ValueError(f"Invalid {k}: expected an array of non-empty strings")
        out[k] = [x.strip() for x in v]
    return out


def _parse_enum(enum_cls: Type[_E], value: Any, field_name: str) -> _E:
    if isinstance(value, enum_cls):
        return value
    if not isinstance(value, str):
        allowed = ", ".join(e.value for e in enum_cls)
        raise ValueError(f"Invalid {field_name}: expected string in [{allowed}]")
    try:
        return enum_cls(value)
    except ValueError:
        allowed = ", ".join(e.value for e in enum_cls)
        raise ValueError(f"Invalid {field_name} '{value}'. Allowed values: {allowed}") from None


def _parse_str_dict(value: Any, field_name: str) -> Dict[str, str]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValueError(f"Invalid {field_name}: expected an object mapping strings to strings")
    out: Dict[str, str] = {}
    for k, v in value.items():
        if not isinstance(k, str) or not isinstance(v, str):
            raise ValueError(f"Invalid {field_name}: keys and values must be strings")
        out[k] = v
    return out


class BoxRouterMCPServer:
    """Minimal zero-dependency JSON-RPC 2.0 MCP server (stdio) for coding agents."""

    def __init__(
        self,
        router: BoxRouter,
        api_keys: Optional[Dict[str, str]] = None,
        require_auth: Optional[bool] = None,
        key_manager: Optional[APIKeyManager] = None,
        default_api_key: Optional[str] = None,
    ) -> None:
        """
        api_keys maps raw API key -> tenant spec (same format as the HTTP API).
        When require_auth is true, tools/list and tools/call are rejected until the
        client authenticates. Authentication happens in initialize via params.apiKey,
        params._meta.boxrouterApiKey, or the process-level BOXROUTER_API_KEY env var
        (default_api_key), or per request via params._meta.boxrouterApiKey.
        When require_auth is None, auth is required if any API keys are configured or
        BOXROUTER_ENV is production.
        """
        self.router = router
        self.api_keys = dict(api_keys or {})
        # Keys are verified by hash through APIKeyManager, which also covers keys
        # created through the admin API and persisted in the control-plane database.
        self.key_manager = key_manager or APIKeyManager(self.api_keys)
        if require_auth is None:
            require_auth = self.key_manager.has_usable_keys() or is_production_env()
        self.require_auth = require_auth
        self._authenticated = not self.require_auth
        self.principal: Optional[AuthPrincipal] = None
        self.principal_tenant: Optional[str] = None
        if default_api_key is None:
            env_key = os.environ.get("BOXROUTER_API_KEY", "").strip()
            self._default_api_key: Optional[str] = env_key or None
        else:
            self._default_api_key = default_api_key.strip() or None

    def _session_principal(self) -> Optional[AuthPrincipal]:
        """Principal established at initialize, if its key is still usable.

        Keys are re-read from the persisted store, so a key disabled or expired by
        another process (for example the admin API) stops working without a restart.
        """
        if not self._authenticated or self.principal is None:
            return None
        if not self.key_manager.is_key_active(self.principal.key_id):
            self._authenticated = False
            self.principal = None
            self.principal_tenant = None
            return None
        return self.principal

    def _match_key(self, presented: Any) -> Optional[AuthPrincipal]:
        if not isinstance(presented, str) or not presented:
            return None
        return self.key_manager.authenticate(presented)

    @staticmethod
    def _presented_key_with_presence(params: Dict[str, Any]) -> Tuple[bool, Any]:
        if "apiKey" in params:
            return True, params.get("apiKey")
        meta = params.get("_meta")
        if isinstance(meta, dict) and "boxrouterApiKey" in meta:
            return True, meta.get("boxrouterApiKey")
        return False, None

    @staticmethod
    def _presented_key(params: Dict[str, Any]) -> Any:
        _, key = BoxRouterMCPServer._presented_key_with_presence(params)
        return key

    def _resolve_presented_or_default_key(self, params: Dict[str, Any]) -> Any:
        explicit, key = self._presented_key_with_presence(params)
        if explicit:
            return key
        return self._default_api_key

    @staticmethod
    def _negotiate_protocol_version(params: Dict[str, Any]) -> str:
        requested = params.get("protocolVersion")
        if isinstance(requested, str) and requested in SUPPORTED_PROTOCOL_VERSIONS:
            return requested
        return LATEST_PROTOCOL_VERSION

    def _auth_error(self, req_id: Any) -> Dict[str, Any]:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32001, "message": "Unauthorized: valid BoxRouter API key required"},
        }

    def handle_request(self, message: Dict[str, Any]) -> Dict[str, Any]:
        req_id = message.get("id")
        method = message.get("method", "")
        raw_params = message.get("params")
        params: Dict[str, Any] = raw_params if isinstance(raw_params, dict) else {}

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "initialize":
            if self.require_auth:
                principal = self._match_key(self._resolve_presented_or_default_key(params))
                if principal is None:
                    self._authenticated = False
                    self.principal = None
                    self.principal_tenant = None
                    return self._auth_error(req_id)
                self._authenticated = True
                self.principal = principal
                self.principal_tenant = principal.tenant_id
            negotiated_version = self._negotiate_protocol_version(params)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": negotiated_version,
                    "serverInfo": {
                        "name": "boxrouter-mcp",
                        "title": "BoxRouter",
                        "version": BOXROUTER_VERSION,
                    },
                    "capabilities": {"tools": {}},
                    "instructions": (
                        "BoxRouter sandbox control plane. explain_route, plan_batch_optimization, "
                        "and list_providers are read-only. run_in_sandbox executes shell commands "
                        "and defaults to untrusted_code=true (fail-closed under restricted egress)."
                    ),
                },
            }

        if self.require_auth:
            self._session_principal()
        elif not is_production_env() and self.key_manager.has_usable_keys():
            # Keys were added after startup (for example through the admin API in
            # another process). Stop serving unauthenticated requests.
            self.require_auth = True
            if self.principal is None:
                self._authenticated = False
        request_principal: Optional[AuthPrincipal] = self.principal
        if method in ("tools/list", "tools/call") and self.require_auth and not self._authenticated:
            per_request = self._resolve_presented_or_default_key(params)
            request_principal = self._match_key(per_request)
            if request_principal is None:
                return self._auth_error(req_id)

        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS_SCHEMA}}

        if method == "tools/call":
            name = params.get("name")
            args = params.get("arguments")
            if args is None:
                args = {}
            elif not isinstance(args, dict):
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": "Error: tool arguments must be a JSON object"}],
                        "isError": True,
                    },
                }
            try:
                output, structured = self._dispatch_tool_structured(name, args, request_principal)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(output, indent=2)}],
                        "structuredContent": structured,
                        "isError": False,
                    },
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": f"Error: {exc}"}],
                        "isError": True,
                    },
                }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }

    def _resolve_tenant(self, args: Dict[str, Any], principal: Optional[AuthPrincipal]) -> str:
        """Tenant a tool call acts as. Non-admin keys are confined to their own tenant."""
        requested = args.get("tenant_id")
        if principal is None:
            # Unauthenticated local dev mode (auth not required).
            return str(requested) if requested else "default"
        if principal.role == "admin":
            return str(requested) if requested else principal.tenant_id
        if requested is not None and str(requested) != principal.tenant_id:
            raise PermissionError("Forbidden: this API key cannot act on behalf of another tenant")
        return principal.tenant_id

    def _build_batch_groups(self, args: Dict[str, Any]) -> List[BatchTaskGroup]:
        raw_groups = args.get("groups")
        if raw_groups is not None:
            if not isinstance(raw_groups, list) or len(raw_groups) == 0:
                raise ValueError("Invalid groups: expected a non-empty array of task group objects")
            groups: List[BatchTaskGroup] = []
            for idx, item in enumerate(raw_groups):
                if not isinstance(item, dict):
                    raise ValueError(f"Invalid groups[{idx}]: expected an object")
                if "count" not in item:
                    raise ValueError(f"Invalid groups[{idx}]: 'count' is required")
                raw_min_iso = item.get("min_isolation")
                groups.append(
                    BatchTaskGroup(
                        group_id=str(item.get("group_id") or f"group_{idx + 1}"),
                        task_type=_parse_enum(TaskType, item.get("task_type", "lightweight_script"), f"groups[{idx}].task_type"),
                        count=int(item["count"]),
                        avg_active_sec=int(item.get("avg_active_sec", 5)),
                        avg_idle_sec=int(item.get("avg_idle_sec", 0)),
                        vcpu=int(item["vcpu"]) if item.get("vcpu") is not None else None,
                        ram_gb=float(item["ram_gb"]) if item.get("ram_gb") is not None else None,
                        gpu=str(item["gpu"]) if item.get("gpu") is not None else None,
                        min_isolation=_parse_enum(IsolationLevel, raw_min_iso, f"groups[{idx}].min_isolation")
                        if raw_min_iso is not None
                        else None,
                        privacy_zone=_parse_enum(PrivacyZone, item.get("privacy_zone", "public_cloud"), f"groups[{idx}].privacy_zone"),
                        allow_sandbox_reuse=bool(item["allow_sandbox_reuse"])
                        if item.get("allow_sandbox_reuse") is not None
                        else None,
                        calls_per_reused_sandbox=int(item.get("calls_per_reused_sandbox", 10)),
                    )
                )
            return groups

        if "count" not in args:
            raise ValueError("Either 'groups' or 'count' must be provided")
        raw_min_iso = args.get("min_isolation")
        return [
            BatchTaskGroup(
                group_id="mcp_batch",
                task_type=_parse_enum(TaskType, args.get("task_type", "lightweight_script"), "task_type"),
                count=int(args["count"]),
                avg_active_sec=int(args.get("avg_active_sec", 5)),
                avg_idle_sec=int(args.get("avg_idle_sec", 0)),
                min_isolation=_parse_enum(IsolationLevel, raw_min_iso, "min_isolation")
                if raw_min_iso is not None
                else None,
                privacy_zone=_parse_enum(PrivacyZone, args.get("privacy_zone", "public_cloud"), "privacy_zone"),
            )
        ]

    def _dispatch_tool_structured(
        self, name: str, args: Dict[str, Any], principal: Optional[AuthPrincipal] = None
    ) -> Tuple[Any, Dict[str, Any]]:
        output = self._dispatch_tool(name, args, principal)
        if name == "list_providers":
            return output, {"providers": output, "count": len(output)}
        return output, output

    def _mcp_treat_as_untrusted(self, tenant_id: str, caller_untrusted: bool) -> bool:
        """Effective untrusted flag for MCP tool calls.

        The MCP caller supplies untrusted_code, so a caller-supplied false is not
        evidence that the command is trusted. Under restricted tenant egress
        (deny_all / allowlist) the call is treated as untrusted whatever the
        caller sent, so it can only run on a provider that enforces the egress
        policy. Under an operator-configured unrestricted egress policy the
        caller's value is kept.
        """
        if caller_untrusted:
            return True
        from boxrouter.policy import EgressMode

        mode = self.router.policy.get_tenant_policy(tenant_id).default_egress.mode
        return mode in (EgressMode.DENY_ALL, EgressMode.ALLOWLIST)

    def _dispatch_tool(self, name: str, args: Dict[str, Any], principal: Optional[AuthPrincipal] = None) -> Any:
        tenant_id = self._resolve_tenant(args, principal)

        if name == "list_providers":
            include = args.get("include_differences", False)
            if not isinstance(include, bool):
                raise ValueError("Invalid include_differences: expected a boolean")
            only = args.get("provider_id")
            rows = self.router.registry.snapshot_status()
            if only is not None:
                if not isinstance(only, str):
                    raise ValueError("Invalid provider_id: expected a string")
                rows = [r for r in rows if r["id"] == only]
                if not rows:
                    raise ValueError(f"Unknown provider_id: {only}")
            if include:
                for r in rows:
                    r["execution_differences"] = describe_execution_differences(self.router.registry.get_spec(r["id"]))
            return rows

        if name == "explain_route":
            raw_task_type = args.get("task_type")
            req = SandboxRequest(
                workload=_parse_enum(WorkloadProfile, args.get("workload", "interactive_agent"), "workload"),
                routing_strategy=_parse_enum(
                    RoutingStrategy, args.get("routing_strategy", "balanced"), "routing_strategy"
                ),
                vcpu=int(args.get("vcpu", 2)),
                ram_gb=float(args.get("ram_gb", 4.0)),
                gpu=args.get("gpu"),
                min_isolation=_parse_enum(IsolationLevel, args.get("min_isolation", "process"), "min_isolation"),
                privacy_zone=_parse_enum(PrivacyZone, args.get("privacy_zone", "public_cloud"), "privacy_zone"),
                required_capabilities=list(args.get("required_capabilities", [])),
                task_type=_parse_enum(TaskType, raw_task_type, "task_type") if raw_task_type else None,
                untrusted_code=self._mcp_treat_as_untrusted(tenant_id, bool(args.get("untrusted_code", True))),
                **_parse_constraints(args),
            )
            return self.router.explain_route(req, tenant_id=tenant_id).model_dump(mode="json")

        if name == "plan_batch_optimization":
            groups = self._build_batch_groups(args)
            max_cost = args.get("max_total_cost_usd")
            req = BatchRequest(
                groups=groups,
                prefer_self_hosted=bool(args.get("prefer_self_hosted", True)),
                use_free_tier_first=bool(args.get("use_free_tier_first", True)),
                max_total_cost_usd=float(max_cost) if max_cost is not None else None,
            )
            if self.router.caller_egress_restricted(tenant_id):
                # Same rule as REST /v1/batch/plan: under restricted egress a
                # caller's batch is untrusted, so the plan matches execution.
                enforced = self.router.apply_tenant_policy_to_batch(req, tenant_id=tenant_id, force_untrusted=True)
                plan = self.router.plan_batch(enforced, tenant_id=tenant_id, apply_tenant_policy=False)
                plan.notes = list(plan.notes) + [
                    "Restricted tenant egress: MCP batch plans are treated as untrusted code and only use "
                    "providers that enforce the egress policy."
                ]
                return plan.model_dump(mode="json")
            return self.router.plan_batch(req, tenant_id=tenant_id).model_dump(mode="json")

        if name == "run_in_sandbox":
            command = args.get("command")
            if not isinstance(command, str) or not command.strip():
                raise ValueError("Invalid command: expected a non-empty string")

            raw_task_type = args.get("task_type")
            # Fail-closed default: MCP agent commands are treated as untrusted unless
            # the caller explicitly passes untrusted_code=False. Under restricted tenant
            # egress (deny_all / allowlist) that false is ignored, because the caller
            # chooses it (task_type untrusted_code_eval is enforced regardless by
            # apply_task_type_security).
            raw_untrusted = args.get("untrusted_code", True)
            if not isinstance(raw_untrusted, bool):
                raise ValueError("Invalid untrusted_code: expected a boolean")
            raw_untrusted = self._mcp_treat_as_untrusted(tenant_id, raw_untrusted)

            timeout_sec = int(args.get("timeout_sec", 120))
            if timeout_sec < 1 or timeout_sec > 86400:
                raise ValueError("Invalid timeout_sec: must be between 1 and 86400")

            env_vars = _parse_str_dict(args.get("env_vars"), "env_vars")
            files = _parse_str_dict(args.get("files"), "files")

            raw_return_files = args.get("return_files")
            return_files: List[str] = []
            if raw_return_files is not None:
                if not isinstance(raw_return_files, list) or not all(
                    isinstance(p, str) and p.strip() for p in raw_return_files
                ):
                    raise ValueError("Invalid return_files: expected an array of non-empty file path strings")
                return_files = list(raw_return_files)

            routing_strategy = _parse_enum(
                RoutingStrategy, args.get("routing_strategy", "balanced"), "routing_strategy"
            )
            task_type = _parse_enum(TaskType, raw_task_type, "task_type") if raw_task_type else None

            req = SandboxRequest(
                workload=_parse_enum(WorkloadProfile, args.get("workload", "interactive_agent"), "workload"),
                routing_strategy=routing_strategy,
                task_type=task_type,
                vcpu=int(args.get("vcpu", 2)),
                ram_gb=float(args.get("ram_gb", 4.0)),
                gpu=args.get("gpu"),
                min_isolation=_parse_enum(IsolationLevel, args.get("min_isolation", "process"), "min_isolation"),
                privacy_zone=_parse_enum(PrivacyZone, args.get("privacy_zone", "public_cloud"), "privacy_zone"),
                untrusted_code=raw_untrusted,
                files=files,
                required_capabilities=_parse_caps(args.get("required_capabilities")),
                # The sandbox must live at least as long as the command may run.
                timeout_sec=max(600, timeout_sec),
                **_parse_constraints(args),
            )
            effective_req = apply_task_type_security(req)
            effective_untrusted = bool(effective_req.untrusted_code)

            returned_files: Dict[str, Dict[str, Any]] = {}
            with self.router.spawn(req, tenant_id=tenant_id) as box:
                res = box.exec(command, timeout_sec=timeout_sec, env_vars=env_vars or None)
                for path in return_files:
                    try:
                        raw = box.download_file(path)
                        if len(raw) > MAX_RETURN_FILE_BYTES:
                            returned_files[path] = {
                                "error": f"File exceeds max return size ({len(raw)} > {MAX_RETURN_FILE_BYTES} bytes)",
                                "size_bytes": len(raw),
                            }
                            continue
                        try:
                            text = raw.decode("utf-8")
                            returned_files[path] = {
                                "content": text,
                                "encoding": "utf-8",
                                "size_bytes": len(raw),
                            }
                        except UnicodeDecodeError:
                            returned_files[path] = {
                                "content": base64.b64encode(raw).decode("ascii"),
                                "encoding": "base64",
                                "size_bytes": len(raw),
                            }
                    except Exception as exc:
                        returned_files[path] = {"error": str(exc)}

                return {
                    "tenant_id": tenant_id,
                    "provider_id": box.provider_id,
                    "sandbox_id": box.sandbox_id,
                    "exit_code": res.exit_code,
                    "stdout": res.stdout,
                    "stderr": res.stderr,
                    "duration_ms": res.duration_ms,
                    "untrusted_code": effective_untrusted,
                    "routing_strategy": routing_strategy.value,
                    "task_type": effective_req.task_type.value if effective_req.task_type else None,
                    "returned_files": returned_files,
                }

        raise ValueError(f"Unknown tool: {name}")


def is_production_env() -> bool:
    from boxrouter.vault import is_production_env as _is_prod

    return _is_prod()


def resolve_mcp_simulation() -> bool:
    """Cloud simulation is opt-in (BOXROUTER_SIMULATE_CLOUD=1) and never enabled in production."""
    if is_production_env():
        return False
    return os.environ.get("BOXROUTER_SIMULATE_CLOUD", "0") == "1"


def load_mcp_api_keys() -> Dict[str, str]:
    from boxrouter.server import _parse_api_keys_env

    return _parse_api_keys_env()


def persisted_key_db_path() -> Optional[str]:
    """SQLite file that holds admin-created API keys (same resolution as the serve command)."""
    path = os.environ.get("BOXROUTER_DB_PATH", "").strip() or "boxrouter_control_plane.db"
    return None if path == ":memory:" else path


def build_mcp_key_manager(api_keys: Dict[str, str]):
    km = APIKeyManager()
    store = open_api_key_store(db_path=persisted_key_db_path())
    if store is not None:
        km.attach_store(store)
    km.add_env_keys(api_keys)
    return km, store


def run_stdio_server() -> None:
    api_keys = load_mcp_api_keys()
    key_manager, key_store = build_mcp_key_manager(api_keys)
    router = None
    try:
        if is_production_env() and not key_manager.has_usable_keys():
            sys.stderr.write(
                "boxrouter mcp: BOXROUTER_API_KEYS must configure at least one API key when "
                "BOXROUTER_ENV=production (or a usable key created through the admin API must be "
                "persisted); refusing to start an unauthenticated MCP server.\n"
            )
            raise SystemExit(2)
        # Share the control-plane database with the API so operator-set tenant
        # policy, budgets, BYOK credentials and audit apply to MCP calls too.
        # With no stored policy the default stays deny_all.
        router = BoxRouter(
            db_path=persisted_key_db_path() or ":memory:",
            allow_simulated_cloud=resolve_mcp_simulation(),
            enable_ttl_reaper=False,
        )
        server = BoxRouterMCPServer(router, api_keys=api_keys, key_manager=key_manager)
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
                sys.stdout.write(json.dumps(resp) + "\n")
                sys.stdout.flush()
                continue
            if not isinstance(msg, dict):
                resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}
                sys.stdout.write(json.dumps(resp) + "\n")
                sys.stdout.flush()
                continue
            if "id" not in msg:
                continue
            resp = server.handle_request(msg)
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
    finally:
        if router is not None:
            router.close()
        if key_store is not None:
            key_store.close()
