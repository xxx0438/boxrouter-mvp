import base64
import json
import os
import unittest
from unittest.mock import patch
from fastapi.testclient import TestClient

from boxrouter import BoxRouter
from boxrouter.mcp_server import BoxRouterMCPServer
from boxrouter.server import create_app


class TestApiAndMcp(unittest.TestCase):
    def setUp(self) -> None:
        self.router = BoxRouter(allow_simulated_cloud=True, enable_ttl_reaper=False)
        self.router.registry.apply_overrides({"docker_local": {"enabled": False}})
        # Operator-configured unrestricted egress: REST callers are otherwise
        # treated as untrusted under the default deny_all policy.
        from boxrouter.policy import EgressMode, EgressPolicy, TenantPolicyRule

        self.router.policy.set_tenant_policy(
            "tenant_a", TenantPolicyRule(default_egress=EgressPolicy(mode=EgressMode.UNRESTRICTED))
        )
        self.app = create_app(router=self.router, api_keys={"test_key_a": "tenant_a"})
        self.client = TestClient(self.app)
        self.headers = {"Authorization": "Bearer test_key_a"}

    def tearDown(self) -> None:
        self.router.close()

    def test_rest_api_full_lifecycle(self) -> None:
        r = self.client.get("/health")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["status"], "ok")

        # Dry-run route with live credentials so microVM isolation is genuinely available
        with patch.dict(os.environ, {"E2B_API_KEY": "live_k", "DAYTONA_API_KEY": "live_k"}):
            r = self.client.post(
                "/v1/route/dry-run",
                headers=self.headers,
                json={"workload": "ci_build", "min_isolation": "microvm"},
            )
            self.assertEqual(r.status_code, 200)
            self.assertIn(r.json()["selected_provider"], ("e2b", "daytona"))

        # Spawn sandbox
        r = self.client.post("/v1/sandboxes", headers=self.headers, json={"workload": "interactive_agent"})
        self.assertEqual(r.status_code, 200)
        sbx_id = r.json()["sandbox_id"]

        # Upload & Exec
        payload_b64 = base64.b64encode(b"print(6 * 7)\n").decode("ascii")
        r = self.client.post(
            f"/v1/sandboxes/{sbx_id}/files",
            headers=self.headers,
            json={"path": "/run.py", "content_b64": payload_b64},
        )
        self.assertEqual(r.status_code, 200)

        r = self.client.post(
            f"/v1/sandboxes/{sbx_id}/exec",
            headers=self.headers,
            json={"command": "python3 run.py"},
        )
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["stdout"].strip(), "42")

        # Terminate & Audit
        r = self.client.delete(f"/v1/sandboxes/{sbx_id}", headers=self.headers)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["state"], "terminated")

        r = self.client.get(f"/v1/audit?sandbox_id={sbx_id}", headers=self.headers)
        self.assertEqual(r.status_code, 200)
        self.assertGreaterEqual(len(r.json()["events"]), 3)

    def test_mcp_jsonrpc_server(self) -> None:
        mcp = BoxRouterMCPServer(self.router)

        init_resp = mcp.handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        self.assertEqual(init_resp["result"]["serverInfo"]["name"], "boxrouter-mcp")

        tools_resp = mcp.handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        tool_names = [t["name"] for t in tools_resp["result"]["tools"]]
        self.assertIn("run_in_sandbox", tool_names)

        # Under the default deny_all egress, untrusted_code=false from the MCP caller
        # is not treated as trusted, so the command is refused.
        denied_resp = mcp.handle_request({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "run_in_sandbox",
                "arguments": {"command": "echo mcp_ok", "untrusted_code": False},
            },
        })
        self.assertTrue(denied_resp["result"]["isError"])
        self.assertIn("no_provider_satisfies_security_policy", denied_resp["result"]["content"][0]["text"])
        self.assertEqual(self.router.list_sandboxes(), [])

        # With an operator-configured unrestricted egress policy, explicit
        # untrusted_code=false still runs as trusted.
        from boxrouter.policy import EgressMode, EgressPolicy, TenantPolicyRule

        self.router.policy.set_tenant_policy(
            "default", TenantPolicyRule(default_egress=EgressPolicy(mode=EgressMode.UNRESTRICTED))
        )
        call_resp = mcp.handle_request({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "run_in_sandbox",
                "arguments": {"command": "echo mcp_ok", "untrusted_code": False},
            },
        })
        self.assertFalse(call_resp["result"]["isError"])
        data = json.loads(call_resp["result"]["content"][0]["text"])
        self.assertEqual(data["stdout"].strip(), "mcp_ok")


if __name__ == "__main__":
    unittest.main()
