"""MCP callers cannot escape restricted egress by sending untrusted_code=false."""
import json
import unittest

from boxrouter import BoxRouter
from boxrouter.mcp_server import BoxRouterMCPServer
from boxrouter.policy import EgressMode, EgressPolicy, TenantPolicyRule


def _call(mcp, name, arguments):
    return mcp.handle_request({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": name, "arguments": arguments},
    })["result"]


class TestMcpDenyAllClosure(unittest.TestCase):
    def setUp(self) -> None:
        self.router = BoxRouter(allow_simulated_cloud=True, enable_ttl_reaper=False)
        self.mcp = BoxRouterMCPServer(self.router, require_auth=False)

    def tearDown(self) -> None:
        self.router.close()

    def _set(self, mode: EgressMode) -> None:
        kw = {"allowed_domains": ["example.com"]} if mode == EgressMode.ALLOWLIST else {}
        self.router.policy.set_tenant_policy(
            "default", TenantPolicyRule(default_egress=EgressPolicy(mode=mode, **kw))
        )

    def test_restricted_egress_refuses_caller_supplied_false(self) -> None:
        for mode in (EgressMode.DENY_ALL, EgressMode.ALLOWLIST):
            for extra in (
                {},
                {"untrusted_code": False},
                {"untrusted_code": False, "task_type": "untrusted_code_eval"},
                {"untrusted_code": False, "routing_strategy": "local_first"},
                {"untrusted_code": False, "allow_providers": ["local_process"]},
            ):
                with self.subTest(mode=mode.value, extra=extra):
                    self._set(mode)
                    res = _call(self.mcp, "run_in_sandbox", {"command": "echo hi", **extra})
                    self.assertTrue(res["isError"], res)
                    self.assertIn("no_provider_satisfies_security_policy", res["content"][0]["text"])
                    self.assertEqual(self.router.list_sandboxes(), [])

    def test_explain_route_matches_refused_execution_under_restricted_egress(self) -> None:
        for mode in (EgressMode.DENY_ALL, EgressMode.ALLOWLIST):
            for extra in ({}, {"untrusted_code": False}):
                with self.subTest(mode=mode.value, extra=extra):
                    self._set(mode)
                    res = _call(self.mcp, "explain_route", dict(extra))
                    self.assertFalse(res["isError"], res)
                    self.assertIsNone(res["structuredContent"]["selected_provider"])

    def test_unrestricted_egress_keeps_explicit_trusted_false(self) -> None:
        self._set(EgressMode.UNRESTRICTED)
        res = _call(self.mcp, "run_in_sandbox", {"command": "echo hi", "untrusted_code": False})
        self.assertFalse(res["isError"], res)
        out = res.get("structuredContent") or json.loads(res["content"][0]["text"])
        self.assertIs(out["untrusted_code"], False)
        # Omitted flag still defaults to untrusted.
        res = _call(self.mcp, "run_in_sandbox", {"command": "echo hi"})
        if not res["isError"]:
            out = res.get("structuredContent") or json.loads(res["content"][0]["text"])
            self.assertIs(out["untrusted_code"], True)


if __name__ == "__main__":
    unittest.main()
