import io
import json
import os
import sys
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from boxrouter import BoxRouter
from boxrouter import mcp_server
from boxrouter.mcp_server import BoxRouterMCPServer, resolve_mcp_simulation
from boxrouter.server import create_app

KEYS = {"mcp-secret-key": "tenant_a"}


def call(server, method, params=None, req_id=1):
    msg = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params is not None:
        msg["params"] = params
    return server.handle_request(msg)


class TestMcpAuth(unittest.TestCase):
    def setUp(self):
        self._env = patch.dict(os.environ, {}, clear=False)
        self._env.start()
        os.environ.pop("BOXROUTER_ENV", None)
        os.environ.pop("BOXROUTER_ENVIRONMENT", None)
        self.router = BoxRouter(enable_ttl_reaper=False)

    def tearDown(self):
        self.router.close()
        self._env.stop()

    def test_tools_rejected_before_authentication(self):
        srv = BoxRouterMCPServer(self.router, api_keys=KEYS)
        for method in ("tools/list", "tools/call"):
            resp = call(srv, method, {"name": "list_providers"})
            self.assertEqual(resp["error"]["code"], -32001, resp)
            self.assertNotIn("result", resp)

    def test_wrong_key_rejected_and_does_not_authenticate(self):
        srv = BoxRouterMCPServer(self.router, api_keys=KEYS)
        resp = call(srv, "initialize", {"apiKey": "wrong"})
        self.assertEqual(resp["error"]["code"], -32001)
        resp = call(srv, "tools/list")
        self.assertEqual(resp["error"]["code"], -32001)

    def test_initialize_with_valid_key_allows_tools(self):
        srv = BoxRouterMCPServer(self.router, api_keys=KEYS)
        resp = call(srv, "initialize", {"apiKey": "mcp-secret-key"})
        self.assertIn("result", resp)
        self.assertIn("result", call(srv, "tools/list"))
        resp = call(srv, "tools/call", {"name": "list_providers"})
        self.assertFalse(resp["result"]["isError"])

    def test_meta_key_authenticates_single_request_only(self):
        srv = BoxRouterMCPServer(self.router, api_keys=KEYS)
        ok = call(srv, "tools/call", {"name": "list_providers", "_meta": {"boxrouterApiKey": "mcp-secret-key"}})
        self.assertFalse(ok["result"]["isError"])
        denied = call(srv, "tools/list")
        self.assertEqual(denied["error"]["code"], -32001)

    def test_production_requires_auth_even_without_keys(self):
        with patch.dict(os.environ, {"BOXROUTER_ENV": "production"}):
            srv = BoxRouterMCPServer(self.router, api_keys={})
            self.assertTrue(srv.require_auth)
            self.assertEqual(call(srv, "tools/list")["error"]["code"], -32001)

    def test_dev_without_keys_keeps_local_use(self):
        srv = BoxRouterMCPServer(self.router)
        self.assertIn("result", call(srv, "tools/list"))

    def test_stdio_production_without_keys_exits(self):
        with patch.dict(os.environ, {"BOXROUTER_ENV": "production", "BOXROUTER_API_KEYS": "", "BOXROUTER_VAULT_MASTER_KEY": "unit-test-master-key"}):
            with patch.object(sys, "stdin", io.StringIO("")), patch.object(sys, "stderr", io.StringIO()):
                with self.assertRaises(SystemExit) as ctx:
                    mcp_server.run_stdio_server()
            self.assertEqual(ctx.exception.code, 2)

    def test_stdio_rejects_unauthenticated_and_bad_json(self):
        lines = "\n".join([
            "not json",
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": {"apiKey": "mcp-secret-key"}}),
            json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}),
        ]) + "\n"
        out = io.StringIO()
        with patch.dict(os.environ, {"BOXROUTER_API_KEYS": "mcp-secret-key:tenant_a"}):
            with patch.object(sys, "stdin", io.StringIO(lines)), patch.object(sys, "stdout", out):
                mcp_server.run_stdio_server()
        resps = [json.loads(l) for l in out.getvalue().splitlines()]
        self.assertEqual(resps[0]["error"]["code"], -32700)
        self.assertEqual(resps[1]["error"]["code"], -32001)
        self.assertIn("result", resps[2])
        self.assertIn("tools", resps[3]["result"])


class TestMcpSimulation(unittest.TestCase):
    def test_simulation_off_by_default(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("BOXROUTER_ENV", None)
            os.environ.pop("BOXROUTER_SIMULATE_CLOUD", None)
            self.assertFalse(resolve_mcp_simulation())

    def test_simulation_opt_in_outside_production(self):
        with patch.dict(os.environ, {"BOXROUTER_SIMULATE_CLOUD": "1"}):
            os.environ.pop("BOXROUTER_ENV", None)
            self.assertTrue(resolve_mcp_simulation())

    def test_simulation_never_on_in_production(self):
        with patch.dict(os.environ, {"BOXROUTER_ENV": "production", "BOXROUTER_SIMULATE_CLOUD": "1"}):
            self.assertFalse(resolve_mcp_simulation())


class TestGlobalEndpointsAdminOnly(unittest.TestCase):
    def test_slo_and_routing_report_require_admin(self):
        app = create_app(db_path=":memory:", api_keys={"k-user": "tenant_u", "k-admin": "ops:admin"})
        with TestClient(app) as client:
            for path in ("/v1/slo", "/v1/finops/routing-report"):
                self.assertEqual(client.get(path).status_code, 401, path)
                self.assertEqual(client.get(path, headers={"X-API-Key": "k-user"}).status_code, 403, path)
                self.assertEqual(client.get(path, headers={"X-API-Key": "k-admin"}).status_code, 200, path)


if __name__ == "__main__":
    unittest.main()
