"""Running processes pick up API key changes made by another process, and failed
startups do not leak SQLite connections."""

import gc
import io
import json
import os
import sqlite3
import sys
import tempfile
import unittest
import warnings
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from boxrouter import mcp_server
from boxrouter.client import BoxRouter
from boxrouter.mcp_server import BoxRouterMCPServer
from boxrouter.security import APIKeyManager, SQLiteAPIKeyStore
from boxrouter.server import create_app
from boxrouter.vault import DEV_VAULT_MASTER_KEY

ADMIN = {"X-API-Key": "boot-admin"}
KEYS = {"boot-admin": "ops:admin", "env-tenant": "tenant_e"}


def call(server, method, params=None, req_id=1):
    msg = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params is not None:
        msg["params"] = params
    return server.handle_request(msg)


class TwoProcessCase(unittest.TestCase):
    """Two independently built apps on one SQLite file stand in for two API processes."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.db = str(Path(self._tmp.name) / "cp.db")
        self._env = patch.dict(os.environ, {"BOXROUTER_DB_PATH": self.db}, clear=False)
        self._env.start()
        for k in ("BOXROUTER_ENV", "BOXROUTER_ENVIRONMENT", "BOXROUTER_DATABASE_URL"):
            os.environ.pop(k, None)
        self._clients = []

    def tearDown(self):
        for c in self._clients:
            c.__exit__(None, None, None)
        self._env.stop()
        self._tmp.cleanup()

    def start(self, keys=None):
        app = create_app(db_path=self.db, api_keys=dict(KEYS if keys is None else keys))
        c = TestClient(app)
        c.__enter__()
        self._clients.append(c)
        return c


class TestKeyChangesWithoutRestart(TwoProcessCase):
    def test_key_created_in_one_process_works_in_another(self):
        a, b = self.start(), self.start()
        raw = a.post("/v1/admin/keys", json={"tenant_id": "tenant_new"}, headers=ADMIN).json()["api_key"]
        self.assertEqual(b.get("/v1/metrics", headers={"X-API-Key": raw}).status_code, 200)

    def test_key_disabled_in_one_process_is_rejected_by_another(self):
        a, b = self.start(), self.start()
        body = a.post("/v1/admin/keys", json={"tenant_id": "tenant_a"}, headers=ADMIN).json()
        h = {"X-API-Key": body["api_key"]}
        self.assertEqual(b.get("/v1/metrics", headers=h).status_code, 200)
        self.assertEqual(a.post(f"/v1/admin/keys/{body['key_id']}/disable", headers=ADMIN).status_code, 200)
        self.assertEqual(b.get("/v1/metrics", headers=h).status_code, 401)

    def test_env_key_disabled_elsewhere_is_rejected_and_listed_once(self):
        a, b = self.start(), self.start()
        self.assertEqual(b.get("/v1/metrics", headers={"X-API-Key": "env-tenant"}).status_code, 200)
        kid = [k["key_id"] for k in a.get("/v1/admin/keys", headers=ADMIN).json()["keys"] if k["tenant_id"] == "tenant_e"][0]
        a.post(f"/v1/admin/keys/{kid}/disable", headers=ADMIN)
        self.assertEqual(b.get("/v1/metrics", headers={"X-API-Key": "env-tenant"}).status_code, 401)
        listed = [k for k in b.get("/v1/admin/keys", headers=ADMIN).json()["keys"] if k["tenant_id"] == "tenant_e"]
        self.assertEqual(len(listed), 1)
        self.assertFalse(listed[0]["enabled"])

    def test_disable_env_key_by_other_processes_own_key_id(self):
        a, b = self.start(), self.start()
        # Make b persist its own record for the env key first (rotation grace), then disable from a
        # and make sure b can still disable/see the same key under its own id without a UNIQUE error.
        b_kid = [k["key_id"] for k in b.get("/v1/admin/keys", headers=ADMIN).json()["keys"] if k["tenant_id"] == "tenant_e"][0]
        a_kid = [k["key_id"] for k in a.get("/v1/admin/keys", headers=ADMIN).json()["keys"] if k["tenant_id"] == "tenant_e"][0]
        self.assertNotEqual(a_kid, b_kid)
        self.assertEqual(a.post(f"/v1/admin/keys/{a_kid}/disable", headers=ADMIN).status_code, 200)
        self.assertEqual(b.post(f"/v1/admin/keys/{b_kid}/disable", headers=ADMIN).status_code, 200)
        conn = sqlite3.connect(self.db)
        try:
            n = conn.execute("SELECT COUNT(*) FROM api_keys").fetchone()[0]
        finally:
            conn.close()
        self.assertEqual(n, 1)

    def test_rotation_in_one_process_is_visible_in_another(self):
        a, b = self.start(), self.start()
        body = a.post("/v1/admin/keys", json={"tenant_id": "tenant_r"}, headers=ADMIN).json()
        rot = a.post(f"/v1/admin/keys/{body['key_id']}/rotate", json={"grace_period_sec": 0}, headers=ADMIN).json()
        self.assertEqual(b.get("/v1/metrics", headers={"X-API-Key": rot["api_key"]}).status_code, 200)
        self.assertEqual(b.get("/v1/metrics", headers={"X-API-Key": body["api_key"]}).status_code, 401)

    def test_disable_in_other_process_by_listed_id(self):
        a, b = self.start(), self.start()
        body = a.post("/v1/admin/keys", json={"tenant_id": "tenant_d"}, headers=ADMIN).json()
        self.assertEqual(b.post(f"/v1/admin/keys/{body['key_id']}/disable", headers=ADMIN).status_code, 200)
        self.assertEqual(a.get("/v1/metrics", headers={"X-API-Key": body["api_key"]}).status_code, 401)

    def test_mcp_sees_keys_created_and_disabled_by_api(self):
        a = self.start()
        km, store = mcp_server.build_mcp_key_manager({})
        try:
            router = BoxRouter(db_path=":memory:", enable_ttl_reaper=False)
            try:
                srv = BoxRouterMCPServer(router, key_manager=km)
                raw = a.post("/v1/admin/keys", json={"tenant_id": "tenant_m"}, headers=ADMIN).json()
                ok = call(srv, "tools/list", {"_meta": {"boxrouterApiKey": raw["api_key"]}})
                self.assertIn("result", ok)
                a.post(f"/v1/admin/keys/{raw['key_id']}/disable", headers=ADMIN)
                denied = call(srv, "tools/list", {"_meta": {"boxrouterApiKey": raw["api_key"]}})
                self.assertEqual(denied["error"]["code"], -32001)
            finally:
                router.close()
        finally:
            if store is not None:
                store.close()

    def test_mcp_session_loses_access_when_its_key_is_disabled(self):
        a = self.start()
        body = a.post("/v1/admin/keys", json={"tenant_id": "tenant_s"}, headers=ADMIN).json()
        km, store = mcp_server.build_mcp_key_manager({})
        try:
            router = BoxRouter(db_path=":memory:", enable_ttl_reaper=False)
            try:
                srv = BoxRouterMCPServer(router, key_manager=km)
                init = call(srv, "initialize", {"apiKey": body["api_key"]})
                self.assertIn("result", init)
                self.assertIn("result", call(srv, "tools/list"))
                a.post(f"/v1/admin/keys/{body['key_id']}/disable", headers=ADMIN)
                self.assertEqual(call(srv, "tools/list")["error"]["code"], -32001)
            finally:
                router.close()
        finally:
            if store is not None:
                store.close()

    def test_mcp_started_before_db_exists_requires_auth_once_key_created(self):
        missing = str(Path(self._tmp.name) / "later.db")
        with patch.dict(os.environ, {"BOXROUTER_DB_PATH": missing}):
            km, store = mcp_server.build_mcp_key_manager({})
        try:
            router = BoxRouter(db_path=":memory:", enable_ttl_reaper=False)
            try:
                srv = BoxRouterMCPServer(router, key_manager=km)
                self.assertFalse(srv.require_auth)
                with TestClient(create_app(db_path=missing, api_keys={"boot-admin": "ops:admin"})) as c:
                    raw = c.post("/v1/admin/keys", json={"tenant_id": "t"}, headers=ADMIN).json()["api_key"]
                self.assertEqual(call(srv, "tools/list")["error"]["code"], -32001)
                self.assertIn("result", call(srv, "tools/list", {"apiKey": raw}))
            finally:
                router.close()
        finally:
            if store is not None:
                store.close()


class TestNoLeakedConnectionsOnFailedStartup(unittest.TestCase):
    def _resource_warnings(self, fn):
        gc.collect()
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always", ResourceWarning)
            fn()
            gc.collect()
        return [w for w in caught if issubclass(w.category, ResourceWarning) and "unclosed database" in str(w.message)]

    def test_production_vault_failure_closes_store(self):
        def run():
            with patch.dict(os.environ, {"BOXROUTER_ENV": "production"}, clear=False):
                os.environ.pop("BOXROUTER_VAULT_MASTER_KEY", None)
                os.environ.pop("BOXROUTER_DATABASE_URL", None)
                with self.assertRaises(Exception):
                    BoxRouter(enable_ttl_reaper=False)
        self.assertEqual(self._resource_warnings(run), [])

    def test_production_api_without_keys_closes_key_store(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "cp.db")

            def run():
                env = {"BOXROUTER_ENV": "production", "BOXROUTER_VAULT_MASTER_KEY": "unit-test-master-key-0123456789", "BOXROUTER_API_KEYS": ""}
                with patch.dict(os.environ, env):
                    os.environ.pop("BOXROUTER_DATABASE_URL", None)
                    with self.assertRaises(RuntimeError):
                        create_app(db_path=db, api_keys={})
            self.assertEqual(self._resource_warnings(run), [])

    def test_mcp_production_refusal_closes_key_store(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "cp.db")
            sqlite3.connect(db).close()

            def run():
                env = {"BOXROUTER_ENV": "production", "BOXROUTER_API_KEYS": "", "BOXROUTER_DB_PATH": db,
                       "BOXROUTER_VAULT_MASTER_KEY": "unit-test-master-key-0123456789"}
                with patch.dict(os.environ, env):
                    with patch.object(sys, "stdin", io.StringIO("")), patch.object(sys, "stderr", io.StringIO()):
                        with self.assertRaises(SystemExit):
                            mcp_server.run_stdio_server()
            self.assertEqual(self._resource_warnings(run), [])


if __name__ == "__main__":
    unittest.main()
