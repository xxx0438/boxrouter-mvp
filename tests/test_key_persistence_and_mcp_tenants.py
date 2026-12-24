import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from boxrouter import BoxRouter
from boxrouter import mcp_server
from boxrouter.mcp_server import BoxRouterMCPServer
from boxrouter.server import create_app

ADMIN = {"X-API-Key": "boot-admin"}


def call(server, method, params=None, req_id=1):
    msg = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params is not None:
        msg["params"] = params
    return server.handle_request(msg)


class TempDbCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.db = str(Path(self._tmp.name) / "cp.db")
        self._env = patch.dict(os.environ, {"BOXROUTER_DB_PATH": self.db}, clear=False)
        self._env.start()
        for k in ("BOXROUTER_ENV", "BOXROUTER_ENVIRONMENT", "BOXROUTER_DATABASE_URL"):
            os.environ.pop(k, None)

    def tearDown(self):
        self._env.stop()
        self._tmp.cleanup()

    def app(self, keys=None):
        return create_app(db_path=self.db, api_keys=keys if keys is not None else {"boot-admin": "ops:admin"})


class TestPersistedApiKeys(TempDbCase):
    def test_admin_created_key_survives_restart(self):
        with TestClient(self.app()) as c:
            r = c.post("/v1/admin/keys", json={"tenant_id": "tenant_a"}, headers=ADMIN)
            self.assertEqual(r.status_code, 201, r.text)
            raw, key_id = r.json()["api_key"], r.json()["key_id"]
        with TestClient(self.app()) as c:
            self.assertEqual(c.get("/v1/metrics", headers={"X-API-Key": raw}).status_code, 200)
            ids = [k["key_id"] for k in c.get("/v1/admin/keys", headers=ADMIN).json()["keys"]]
            self.assertIn(key_id, ids)

    def test_disabled_key_stays_disabled_after_restart(self):
        with TestClient(self.app()) as c:
            body = c.post("/v1/admin/keys", json={"tenant_id": "tenant_a"}, headers=ADMIN).json()
            self.assertEqual(c.post(f"/v1/admin/keys/{body['key_id']}/disable", headers=ADMIN).status_code, 200)
        with TestClient(self.app()) as c:
            self.assertEqual(c.get("/v1/metrics", headers={"X-API-Key": body["api_key"]}).status_code, 401)

    def test_disabled_env_key_stays_disabled_after_restart(self):
        keys = {"boot-admin": "ops:admin", "env-tenant": "tenant_e"}
        with TestClient(self.app(keys)) as c:
            self.assertEqual(c.get("/v1/metrics", headers={"X-API-Key": "env-tenant"}).status_code, 200)
            kid = [k["key_id"] for k in c.get("/v1/admin/keys", headers=ADMIN).json()["keys"] if k["tenant_id"] == "tenant_e"][0]
            c.post(f"/v1/admin/keys/{kid}/disable", headers=ADMIN)
        with TestClient(self.app(keys)) as c:
            self.assertEqual(c.get("/v1/metrics", headers={"X-API-Key": "env-tenant"}).status_code, 401)

    def test_rotated_key_and_role_survive_restart(self):
        with TestClient(self.app()) as c:
            body = c.post("/v1/admin/keys", json={"tenant_id": "tenant_b", "role": "admin"}, headers=ADMIN).json()
            rot = c.post(f"/v1/admin/keys/{body['key_id']}/rotate", json={"grace_period_sec": 3600}, headers=ADMIN).json()
        with TestClient(self.app()) as c:
            self.assertEqual(c.get("/v1/admin/keys", headers={"X-API-Key": rot["api_key"]}).status_code, 200)
            self.assertEqual(c.get("/v1/metrics", headers={"X-API-Key": body["api_key"]}).status_code, 200)

    def test_raw_keys_are_not_stored(self):
        with TestClient(self.app()) as c:
            raw = c.post("/v1/admin/keys", json={"tenant_id": "tenant_a"}, headers=ADMIN).json()["api_key"]
        blob = b""
        for suffix in ("", "-wal", "-shm"):
            p = Path(self.db + suffix)
            if p.exists():
                blob += p.read_bytes()
        self.assertNotIn(raw.encode(), blob)
        self.assertNotIn(b"boot-admin", blob)
        conn = sqlite3.connect(self.db)
        hashes = [r[0] for r in conn.execute("SELECT key_hash FROM api_keys")]
        conn.close()
        self.assertEqual(len(hashes), 1)
        self.assertEqual(len(hashes[0]), 64)

    def test_production_starts_with_only_persisted_keys(self):
        with TestClient(self.app()) as c:
            raw = c.post("/v1/admin/keys", json={"tenant_id": "ops2", "role": "admin"}, headers=ADMIN).json()["api_key"]
        with patch.dict(os.environ, {"BOXROUTER_ENV": "production", "BOXROUTER_VAULT_MASTER_KEY": "unit-test-master-key-0123456789"}):
            with TestClient(self.app(keys={})) as c:
                self.assertEqual(c.get("/v1/metrics", headers={"X-API-Key": raw}).status_code, 200)
            other = str(Path(self._tmp.name) / "empty.db")
            with self.assertRaises(RuntimeError):
                create_app(db_path=other, api_keys={})

    def test_mcp_accepts_persisted_admin_created_key(self):
        with TestClient(self.app()) as c:
            raw = c.post("/v1/admin/keys", json={"tenant_id": "tenant_m"}, headers=ADMIN).json()["api_key"]
        km, store = mcp_server.build_mcp_key_manager({})
        try:
            srv_router = BoxRouter(enable_ttl_reaper=False)
            srv = BoxRouterMCPServer(srv_router, key_manager=km)
            self.assertTrue(srv.require_auth)
            self.assertIn("result", call(srv, "initialize", {"apiKey": raw}))
            self.assertEqual(srv.principal_tenant, "tenant_m")
            srv_router.close()
        finally:
            store.close()


class TestMcpTenantScope(unittest.TestCase):
    KEYS = {"key-a": "tenant_a", "key-b": "tenant_b", "key-admin": "ops:admin"}

    def setUp(self):
        self._env = patch.dict(os.environ, {}, clear=False)
        self._env.start()
        for k in ("BOXROUTER_ENV", "BOXROUTER_ENVIRONMENT"):
            os.environ.pop(k, None)
        self.router = BoxRouter(allow_simulated_cloud=True, enable_ttl_reaper=False)
        # These tests check tenant scoping of executed sandboxes. Under the default
        # deny_all egress MCP commands are refused, so the tenants use an
        # operator-configured unrestricted egress policy where explicit
        # untrusted_code=false runs as trusted.
        from boxrouter.policy import EgressMode, EgressPolicy, TenantPolicyRule

        for tenant in ("default", "tenant_a", "tenant_b", "ops"):
            self.router.policy.set_tenant_policy(
                tenant, TenantPolicyRule(default_egress=EgressPolicy(mode=EgressMode.UNRESTRICTED))
            )

    def tearDown(self):
        self.router.close()
        self._env.stop()

    def run_as(self, key, args):
        srv = BoxRouterMCPServer(self.router, api_keys=self.KEYS)
        self.assertIn("result", call(srv, "initialize", {"apiKey": key}))
        call_args = {"untrusted_code": False, **args}
        return call(srv, "tools/call", {"name": "run_in_sandbox", "arguments": call_args})

    def test_sandbox_runs_as_key_tenant(self):
        resp = self.run_as("key-a", {"command": "echo hi"})
        self.assertFalse(resp["result"]["isError"], resp)
        out = json.loads(resp["result"]["content"][0]["text"])
        self.assertEqual(out["tenant_id"], "tenant_a")
        rec = self.router.store.get_sandbox(out["sandbox_id"])
        self.assertEqual(rec.tenant_id, "tenant_a")

    def test_tenant_key_cannot_target_other_tenant(self):
        resp = self.run_as("key-a", {"command": "echo hi", "tenant_id": "tenant_b"})
        self.assertTrue(resp["result"]["isError"])
        self.assertIn("Forbidden", resp["result"]["content"][0]["text"])
        self.assertEqual(self.router.list_sandboxes(tenant_id="tenant_b"), [])

    def test_tenant_key_may_name_own_tenant(self):
        resp = self.run_as("key-b", {"command": "echo hi", "tenant_id": "tenant_b"})
        self.assertFalse(resp["result"]["isError"], resp)

    def test_admin_key_may_target_other_tenant(self):
        resp = self.run_as("key-admin", {"command": "echo hi", "tenant_id": "tenant_b"})
        self.assertFalse(resp["result"]["isError"], resp)
        out = json.loads(resp["result"]["content"][0]["text"])
        self.assertEqual(out["tenant_id"], "tenant_b")

    def test_per_request_meta_key_uses_its_own_tenant(self):
        srv = BoxRouterMCPServer(self.router, api_keys=self.KEYS)
        resp = call(srv, "tools/call", {
            "name": "run_in_sandbox",
            "arguments": {"command": "echo hi", "untrusted_code": False},
            "_meta": {"boxrouterApiKey": "key-b"},
        })
        out = json.loads(resp["result"]["content"][0]["text"])
        self.assertEqual(out["tenant_id"], "tenant_b")
        denied = call(srv, "tools/call", {
            "name": "run_in_sandbox",
            "arguments": {"command": "echo hi", "tenant_id": "tenant_a", "untrusted_code": False},
            "_meta": {"boxrouterApiKey": "key-b"},
        })
        self.assertTrue(denied["result"]["isError"])


if __name__ == "__main__":
    unittest.main()
