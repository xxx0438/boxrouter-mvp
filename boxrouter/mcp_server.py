from __future__ import annotations

import hmac
import json
import os
import sys
from typing import Any, Dict, List, Optional

from boxrouter.client import BoxRouter
from boxrouter.models import (
    BatchRequest,
    BatchTaskGroup,
    IsolationLevel,
    PrivacyZone,
    SandboxRequest,
    TaskType,
    WorkloadProfile,
)


TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "explain_route",
        "description": "Dry-run BoxRouter workload-aware routing to inspect provider ranking, cost, and burst logic.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "workload": {"type": "string", "default": "interactive_agent"},
                "vcpu": {"type": "integer", "default": 2},
                "ram_gb": {"type": "number", "default": 4.0},
                "gpu": {"type": "string"},
                "min_isolation": {"type": "string", "default": "process"},
                "privacy_zone": {"type": "string", "default": "public_cloud"},
                "required_capabilities": {"type": "array", "items": {"type": "string"}},
            },
        },
    },
    {
        "name": "plan_batch_optimization",
        "description": "Split a large-volume or mixed-task batch across providers with automatic right-sizing and invocation-mode cost optimization.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "task_type": {"type": "string", "default": "lightweight_script"},
                "count": {"type": "integer", "default": 50},
                "avg_active_sec": {"type": "integer", "default": 5},
                "avg_idle_sec": {"type": "integer", "default": 0},
                "prefer_self_hosted": {"type": "boolean", "default": True},
            },
            "required": ["count"],
        },
    },
    {
        "name": "list_providers",
        "description": "List all sandbox providers in BoxRouter with live concurrency, health, and free-tier status.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "run_in_sandbox",
        "description": "Spawn an ephemeral sandbox on the optimal provider, run a shell command, and auto-terminate.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "command": {"type": "string"},
                "workload": {"type": "string", "default": "interactive_agent"},
                "min_isolation": {"type": "string", "default": "process"},
                "privacy_zone": {"type": "string", "default": "public_cloud"},
                "files": {"type": "object"},
            },
            "required": ["command"],
        },
    },
]


class BoxRouterMCPServer:
    """Minimal zero-dependency JSON-RPC 2.0 MCP server (stdio) for coding agents."""

    def __init__(
        self,
        router: BoxRouter,
        api_keys: Optional[Dict[str, str]] = None,
        require_auth: Optional[bool] = None,
    ) -> None:
        """
        api_keys maps raw API key -> tenant spec (same format as the HTTP API).
        When require_auth is true, tools/list and tools/call are rejected until the
        client authenticates. Authentication happens in initialize via params.apiKey
        (or params._meta.boxrouterApiKey), or per request via params._meta.boxrouterApiKey.
        When require_auth is None, auth is required if any API keys are configured or
        BOXROUTER_ENV is production.
        """
        self.router = router
        self.api_keys = dict(api_keys or {})
        if require_auth is None:
            require_auth = bool(self.api_keys) or is_production_env()
        self.require_auth = require_auth
        self._authenticated = not self.require_auth
        self.principal_tenant: Optional[str] = None

    def _match_key(self, presented: Any) -> Optional[str]:
        if not isinstance(presented, str) or not presented:
            return None
        matched: Optional[str] = None
        for key, spec in self.api_keys.items():
            if hmac.compare_digest(key.encode("utf-8"), presented.encode("utf-8")):
                matched = spec
        return matched

    @staticmethod
    def _presented_key(params: Dict[str, Any]) -> Any:
        if "apiKey" in params:
            return params.get("apiKey")
        meta = params.get("_meta")
        if isinstance(meta, dict):
            return meta.get("boxrouterApiKey")
        return None

    def _auth_error(self, req_id: Any) -> Dict[str, Any]:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32001, "message": "Unauthorized: valid BoxRouter API key required"},
        }

    def handle_request(self, message: Dict[str, Any]) -> Dict[str, Any]:
        req_id = message.get("id")
        method = message.get("method", "")
        params = message.get("params") or {}

        if method == "initialize":
            if self.require_auth:
                spec = self._match_key(self._presented_key(params if isinstance(params, dict) else {}))
                if spec is None:
                    self._authenticated = False
                    return self._auth_error(req_id)
                self._authenticated = True
                self.principal_tenant = spec
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "serverInfo": {"name": "boxrouter-mcp", "version": "0.2.0"},
                    "capabilities": {"tools": {}},
                },
            }

        if method in ("tools/list", "tools/call") and self.require_auth and not self._authenticated:
            per_request = self._presented_key(params if isinstance(params, dict) else {})
            if self._match_key(per_request) is None:
                return self._auth_error(req_id)

        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS_SCHEMA}}

        if method == "tools/call":
            name = params.get("name")
            args = params.get("arguments") or {}
            try:
                output = self._dispatch_tool(name, args)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(output, indent=2)}],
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

    def _dispatch_tool(self, name: str, args: Dict[str, Any]) -> Any:
        if name == "list_providers":
            return self.router.registry.snapshot_status()

        if name == "explain_route":
            req = SandboxRequest(
                workload=WorkloadProfile(args.get("workload", "interactive_agent")),
                vcpu=int(args.get("vcpu", 2)),
                ram_gb=float(args.get("ram_gb", 4.0)),
                gpu=args.get("gpu"),
                min_isolation=IsolationLevel(args.get("min_isolation", "process")),
                privacy_zone=PrivacyZone(args.get("privacy_zone", "public_cloud")),
                required_capabilities=list(args.get("required_capabilities", [])),
            )
            return self.router.explain_route(req).model_dump(mode="json")

        if name == "plan_batch_optimization":
            req = BatchRequest(
                groups=[
                    BatchTaskGroup(
                        group_id="mcp_batch",
                        task_type=TaskType(args.get("task_type", "lightweight_script")),
                        count=int(args.get("count", 50)),
                        avg_active_sec=int(args.get("avg_active_sec", 5)),
                        avg_idle_sec=int(args.get("avg_idle_sec", 0)),
                    )
                ],
                prefer_self_hosted=bool(args.get("prefer_self_hosted", True)),
            )
            return self.router.plan_batch(req).model_dump(mode="json")

        if name == "run_in_sandbox":
            req = SandboxRequest(
                workload=WorkloadProfile(args.get("workload", "interactive_agent")),
                min_isolation=IsolationLevel(args.get("min_isolation", "process")),
                privacy_zone=PrivacyZone(args.get("privacy_zone", "public_cloud")),
                files=dict(args.get("files", {})),
            )
            with self.router.spawn(req) as box:
                res = box.exec(args["command"])
                return {
                    "provider_id": box.provider_id,
                    "sandbox_id": box.sandbox_id,
                    "exit_code": res.exit_code,
                    "stdout": res.stdout,
                    "stderr": res.stderr,
                    "duration_ms": res.duration_ms,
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


def run_stdio_server() -> None:
    api_keys = load_mcp_api_keys()
    if is_production_env() and not api_keys:
        sys.stderr.write(
            "boxrouter mcp: BOXROUTER_API_KEYS must configure at least one API key when "
            "BOXROUTER_ENV=production; refusing to start an unauthenticated MCP server.\n"
        )
        raise SystemExit(2)
    router = BoxRouter(allow_simulated_cloud=resolve_mcp_simulation(), enable_ttl_reaper=False)
    server = BoxRouterMCPServer(router, api_keys=api_keys)
    try:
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
        router.close()
