from __future__ import annotations

import json
import os
import sys
from typing import Any, Dict, List, Optional

from boxrouter.client import BoxRouter
from boxrouter.security import APIKeyManager, AuthPrincipal, SQLiteAPIKeyStore, open_api_key_store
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
                "task_type": {"type": "string"},
                "untrusted_code": {"type": "boolean", "default": False},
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
        key_manager: Optional[APIKeyManager] = None,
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
        # Keys are verified by hash through APIKeyManager, which also covers keys
        # created through the admin API and persisted in the control-plane database.
        self.key_manager = key_manager or APIKeyManager(self.api_keys)
        if require_auth is None:
            require_auth = self.key_manager.has_usable_keys() or is_production_env()
        self.require_auth = require_auth
        self._authenticated = not self.require_auth
        self.principal: Optional[AuthPrincipal] = None
        self.principal_tenant: Optional[str] = None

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
                principal = self._match_key(self._presented_key(params if isinstance(params, dict) else {}))
                if principal is None:
                    self._authenticated = False
                    self.principal = None
                    self.principal_tenant = None
                    return self._auth_error(req_id)
                self._authenticated = True
                self.principal = principal
                self.principal_tenant = principal.tenant_id
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "serverInfo": {"name": "boxrouter-mcp", "version": "0.2.0"},
                    "capabilities": {"tools": {}},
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
            per_request = self._presented_key(params if isinstance(params, dict) else {})
            request_principal = self._match_key(per_request)
            if request_principal is None:
                return self._auth_error(req_id)

        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS_SCHEMA}}

        if method == "tools/call":
            name = params.get("name")
            args = params.get("arguments") or {}
            try:
                output = self._dispatch_tool(name, args, request_principal)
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

    def _dispatch_tool(self, name: str, args: Dict[str, Any], principal: Optional[AuthPrincipal] = None) -> Any:
        tenant_id = self._resolve_tenant(args, principal)

        if name == "list_providers":
            return self.router.registry.snapshot_status()

        if name == "explain_route":
            raw_task_type = args.get("task_type")
            req = SandboxRequest(
                workload=WorkloadProfile(args.get("workload", "interactive_agent")),
                vcpu=int(args.get("vcpu", 2)),
                ram_gb=float(args.get("ram_gb", 4.0)),
                gpu=args.get("gpu"),
                min_isolation=IsolationLevel(args.get("min_isolation", "process")),
                privacy_zone=PrivacyZone(args.get("privacy_zone", "public_cloud")),
                required_capabilities=list(args.get("required_capabilities", [])),
                task_type=TaskType(raw_task_type) if raw_task_type else None,
                untrusted_code=bool(args.get("untrusted_code", False)),
            )
            return self.router.explain_route(req, tenant_id=tenant_id).model_dump(mode="json")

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
            return self.router.plan_batch(req, tenant_id=tenant_id).model_dump(mode="json")

        if name == "run_in_sandbox":
            req = SandboxRequest(
                workload=WorkloadProfile(args.get("workload", "interactive_agent")),
                min_isolation=IsolationLevel(args.get("min_isolation", "process")),
                privacy_zone=PrivacyZone(args.get("privacy_zone", "public_cloud")),
                files=dict(args.get("files", {})),
            )
            with self.router.spawn(req, tenant_id=tenant_id) as box:
                res = box.exec(args["command"])
                return {
                    "tenant_id": tenant_id,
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
        router = BoxRouter(allow_simulated_cloud=resolve_mcp_simulation(), enable_ttl_reaper=False)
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
