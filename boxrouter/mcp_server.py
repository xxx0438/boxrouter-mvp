from __future__ import annotations

import json
import sys
from typing import Any, Dict, List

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

    def __init__(self, router: BoxRouter) -> None:
        self.router = router

    def handle_request(self, message: Dict[str, Any]) -> Dict[str, Any]:
        req_id = message.get("id")
        method = message.get("method", "")
        params = message.get("params") or {}

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "serverInfo": {"name": "boxrouter-mcp", "version": "0.2.0"},
                    "capabilities": {"tools": {}},
                },
            }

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


def run_stdio_server() -> None:
    router = BoxRouter(allow_simulated_cloud=True, enable_ttl_reaper=False)
    server = BoxRouterMCPServer(router)
    try:
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            msg = json.loads(line)
            if "id" not in msg:
                continue
            resp = server.handle_request(msg)
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
    finally:
        router.close()
