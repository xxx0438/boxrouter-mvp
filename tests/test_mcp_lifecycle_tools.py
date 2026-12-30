"""MCP lifecycle tools: submit_batch_job, get_job, cancel_job, create_session,
exec_in_session, close_session, terminate_sandbox."""
import json
import os
import time
import unittest
from unittest.mock import patch

from boxrouter.client import BoxRouter
from boxrouter.mcp_lifecycle import LIFECYCLE_TOOLS
from boxrouter.mcp_server import TOOLS_SCHEMA, BoxRouterMCPServer
from boxrouter.policy import EgressMode, EgressPolicy, TenantPolicyRule

KEYS = {"key-a": "tenant_a", "key-b": "tenant_b", "key-admin": "ops:admin"}


def call(srv, method, params=None, req_id=1):
    return srv.handle_request({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params or {}})


class LifecycleToolsTest(unittest.TestCase):
    def setUp(self):
        self._env = patch.dict(os.environ, {}, clear=False)
        self._env.start()
        for k in ("BOXROUTER_ENV", "BOXROUTER_ENVIRONMENT"):
            os.environ.pop(k, None)
        self.router = BoxRouter(allow_simulated_cloud=True, enable_ttl_reaper=False)

    def tearDown(self):
        self.router.close()
        self._env.stop()

    def unrestricted(self, *tenants):
        for tenant in tenants or ("default", "tenant_a", "tenant_b", "ops"):
            self.router.policy.set_tenant_policy(
                tenant, TenantPolicyRule(default_egress=EgressPolicy(mode=EgressMode.UNRESTRICTED))
            )

    def tool(self, key, name, args=None):
        srv = BoxRouterMCPServer(self.router, api_keys=KEYS)
        self.assertIn("result", call(srv, "initialize", {"apiKey": key}))
        return call(srv, "tools/call", {"name": name, "arguments": args or {}})["result"]

    def ok(self, key, name, args=None):
        res = self.tool(key, name, args)
        self.assertFalse(res["isError"], res)
        return json.loads(res["content"][0]["text"])

    def err(self, key, name, args=None):
        res = self.tool(key, name, args)
        self.assertTrue(res["isError"], res)
        return res["content"][0]["text"]

    def wait_job(self, key, job_id, timeout=20.0):
        deadline = time.monotonic() + timeout
        while True:
            out = self.ok(key, "get_job", {"job_id": job_id})
            if out["status"] not in ("queued", "running") or time.monotonic() > deadline:
                return out
            time.sleep(0.2)

    # --- definitions -----------------------------------------------------
    def test_definitions_annotations_and_descriptions(self):
        tools = {t["name"]: t for t in TOOLS_SCHEMA}
        self.assertEqual(len(tools), 15)
        for name in LIFECYCLE_TOOLS:
            tool = tools[name]
            ann = tool["annotations"]
            self.assertIn("title", tool)
            self.assertIn("outputSchema", tool)
            desc = tool["description"]
            self.assertIn("Use it", desc, name)
            self.assertIn("Do not use it", desc, name)
            for pname, prop in tool["inputSchema"]["properties"].items():
                self.assertTrue(prop.get("description"), f"{name}.{pname}")
                if prop.get("type") == "array" and isinstance(prop.get("items"), dict):
                    for sub, sp in (prop["items"].get("properties") or {}).items():
                        self.assertTrue(sp.get("description"), f"{name}.{pname}.{sub}")
        for name in ("cancel_job", "close_session", "terminate_sandbox"):
            self.assertTrue(tools[name]["annotations"]["destructiveHint"], name)
            self.assertTrue(tools[name]["annotations"]["idempotentHint"], name)
            self.assertFalse(tools[name]["annotations"]["readOnlyHint"], name)
        self.assertTrue(tools["get_job"]["annotations"]["readOnlyHint"])
        for name in ("submit_batch_job", "create_session", "exec_in_session"):
            self.assertFalse(tools[name]["annotations"]["readOnlyHint"], name)
        # Inspection boundaries are stated.
        self.assertIn("current state summary", tools["get_sandbox"]["description"])
        self.assertIn("owns stored outputs only", tools["get_run_artifacts"]["description"])
        self.assertIn("owns the route decision and the audit trail", tools["get_route_audit"]["description"])
        self.assertNotIn("exec_audit", tools["get_run_artifacts"]["outputSchema"]["properties"])
        self.assertNotIn("exit_info", tools["get_sandbox"]["outputSchema"]["properties"])

    def test_initialize_instructions_mention_new_tools(self):
        srv = BoxRouterMCPServer(self.router, api_keys=KEYS)
        text = call(srv, "initialize", {"apiKey": "key-a"})["result"]["instructions"]
        for name in LIFECYCLE_TOOLS:
            self.assertIn(name, text)
        self.assertIn("15 tools", text)

    # --- batch jobs ------------------------------------------------------
    def test_submit_batch_job_runs_and_is_visible_via_inspection_tools(self):
        self.unrestricted()
        sub = self.ok("key-a", "submit_batch_job", {"tasks": ["echo alpha-out", "echo beta-out"]})
        job_id = sub["job_id"]
        self.assertEqual(sub["total_tasks"], 2)
        self.assertEqual(sub["tenant_id"], "tenant_a")
        done = self.wait_job("key-a", job_id)
        self.assertEqual(done["status"], "succeeded", done)
        self.assertEqual(done["succeeded_tasks"], 2)
        self.assertEqual(len(done["tasks"]), 2)
        self.assertNotIn("stdout", done["tasks"][0])
        outputs = self.ok("key-a", "get_run_artifacts", {"job_id": job_id})
        text = json.dumps(outputs["task_outputs"])
        self.assertIn("alpha-out", text)
        self.assertIn("beta-out", text)
        audit = self.ok("key-a", "get_route_audit", {"job_id": job_id})
        self.assertEqual(audit["job_id"], job_id)
        self.assertEqual(len(audit["task_providers"]), 2)
        sbx = done["tasks"][0]["sandbox_id"]
        if sbx:
            state = self.ok("key-a", "get_sandbox", {"sandbox_id": sbx})
            self.assertEqual(state["sandbox_id"], sbx)

    def test_submit_batch_job_groups_with_commands_and_idempotency(self):
        self.unrestricted()
        args = {
            "groups": [{"group_id": "g", "count": 2, "commands": ["echo one", "echo two"]}],
            "idempotency_key": "idem-1",
        }
        first = self.ok("key-a", "submit_batch_job", args)
        again = self.ok("key-a", "submit_batch_job", args)
        self.assertEqual(first["job_id"], again["job_id"])
        self.wait_job("key-a", first["job_id"])
        cmds = sorted(t["command"] for t in self.ok("key-a", "get_run_artifacts", {"job_id": first["job_id"]})["task_outputs"])
        self.assertEqual(cmds, ["echo one", "echo two"])

    def test_submit_batch_job_validation(self):
        self.unrestricted()
        self.assertIn("Provide", self.err("key-a", "submit_batch_job", {}))
        self.assertIn("tasks", self.err("key-a", "submit_batch_job", {"tasks": []}))
        self.assertIn("only one", self.err("key-a", "submit_batch_job", {"tasks": ["echo a"], "groups": [{"count": 1}]}))

    def test_batch_and_sessions_rejected_under_default_deny_all(self):
        # Default tenant egress is deny_all and no adapter enforces it.
        before = len(self.router.list_sandboxes())
        for extra in ({}, {"untrusted_code": False}):
            text = self.err("key-a", "create_session", dict(extra))
            self.assertIn("no_provider_satisfies_security_policy", text)
        text = self.err("key-a", "submit_batch_job", {"tasks": ["echo nope"]})
        self.assertTrue("no eligible provider" in text or "policy" in text.lower(), text)
        self.assertEqual(len(self.router.list_sandboxes()), before)
        with self.router.store._lock:
            n_jobs = self.router.store._conn.execute("SELECT COUNT(*) FROM jobs").fetchone()[0]
        self.assertEqual(n_jobs, 0)

    def test_job_tenant_isolation_and_not_found(self):
        self.unrestricted()
        job_id = self.ok("key-a", "submit_batch_job", {"tasks": ["echo iso"]})["job_id"]
        for name in ("get_job", "cancel_job"):
            text = self.err("key-b", name, {"job_id": job_id})
            self.assertIn("not found", text, name)
            self.assertNotIn("tenant_a", text)
            self.assertIn("not found", self.err("key-a", name, {"job_id": "job_missing"}), name)
            self.assertIn("Forbidden", self.err("key-b", name, {"job_id": job_id, "tenant_id": "tenant_a"}), name)
        self.assertNotEqual(self.ok("key-a", "get_job", {"job_id": job_id})["status"], "cancelled")
        admin = self.ok("key-admin", "get_job", {"job_id": job_id, "tenant_id": "tenant_a"})
        self.assertEqual(admin["tenant_id"], "tenant_a")

    def test_cancel_job_and_idempotent_repeat(self):
        self.unrestricted()
        job_id = self.ok("key-a", "submit_batch_job", {"count": 3})["job_id"]
        first = self.ok("key-a", "cancel_job", {"job_id": job_id})
        self.assertEqual(first["status"], "cancelled")
        self.assertFalse(first["already_cancelled"])
        second = self.ok("key-a", "cancel_job", {"job_id": job_id})
        self.assertEqual(second["status"], "cancelled")
        self.assertTrue(second["already_cancelled"])
        self.assertEqual(self.ok("key-a", "get_job", {"job_id": job_id})["status"], "cancelled")

    # --- sessions --------------------------------------------------------
    def test_session_lifecycle(self):
        self.unrestricted()
        sess = self.ok("key-a", "create_session", {"untrusted_code": False})
        sid = sess["session_id"]
        self.assertEqual(sess["state"], "active")
        self.assertTrue(sess["workspace_created"])
        self.ok("key-a", "exec_in_session", {"session_id": sid, "command": "echo session-state > /tmp/br_mcp_sess_$$.txt; echo wrote"})
        out = self.ok("key-a", "exec_in_session", {"session_id": sid, "command": "echo hello-session"})
        self.assertEqual(out["exit_code"], 0)
        self.assertIn("hello-session", out["stdout"])
        stored = self.ok("key-a", "get_run_artifacts", {"sandbox_id": sess["sandbox_id"]})
        self.assertTrue(any("hello-session" in e["stdout"] for e in stored["session_executions"]))
        state = self.ok("key-a", "get_sandbox", {"sandbox_id": sess["sandbox_id"]})
        self.assertEqual(state["state"], "running")
        closed = self.ok("key-a", "close_session", {"session_id": sid})
        self.assertEqual(closed["state"], "closed")
        self.assertFalse(closed["already_closed"])
        again = self.ok("key-a", "close_session", {"session_id": sid})
        self.assertTrue(again["already_closed"])
        self.assertEqual(self.ok("key-a", "get_sandbox", {"sandbox_id": sess["sandbox_id"]})["state"], "terminated")
        self.assertIn("not active", self.err("key-a", "exec_in_session", {"session_id": sid, "command": "echo x"}))

    def test_session_tenant_isolation_and_not_found(self):
        self.unrestricted()
        sess = self.ok("key-a", "create_session", {"untrusted_code": False})
        sid = sess["session_id"]
        for name, args in (
            ("exec_in_session", {"session_id": sid, "command": "echo stolen"}),
            ("close_session", {"session_id": sid}),
        ):
            text = self.err("key-b", name, args)
            self.assertIn("not found", text, name)
            self.assertNotIn("Forbidden", text, name)
            self.assertIn("not found", self.err("key-a", name, {**args, "session_id": "sess_missing"}), name)
        self.assertIn("not found", self.err("key-b", "create_session", {"workspace_id": sess["workspace_id"]}))
        self.assertEqual(self.router.sessions.get_session(sid).state.value, "active")
        self.ok("key-a", "close_session", {"session_id": sid})

    def test_session_exec_validation(self):
        self.unrestricted()
        sid = self.ok("key-a", "create_session", {"untrusted_code": False})["session_id"]
        self.assertIn("command", self.err("key-a", "exec_in_session", {"session_id": sid, "command": "  "}))
        self.assertIn("required", self.err("key-a", "exec_in_session", {"command": "echo x"}))
        self.ok("key-a", "close_session", {"session_id": sid})

    # --- terminate -------------------------------------------------------
    def test_terminate_sandbox_is_idempotent_and_tenant_scoped(self):
        self.unrestricted()
        sess = self.ok("key-a", "create_session", {"untrusted_code": False})
        sbx = sess["sandbox_id"]
        text = self.err("key-b", "terminate_sandbox", {"sandbox_id": sbx})
        self.assertIn("not found", text)
        self.assertEqual(self.router.store.get_sandbox(sbx).state.value, "running")
        self.assertIn("not found", self.err("key-a", "terminate_sandbox", {"sandbox_id": "sbx_missing"}))
        self.assertIn("required", self.err("key-a", "terminate_sandbox", {}))
        first = self.ok("key-a", "terminate_sandbox", {"sandbox_id": sbx})
        self.assertEqual(first["state"], "terminated")
        self.assertFalse(first["already_terminated"])
        self.assertIn(sess["session_id"], first.get("session_ids", []))
        second = self.ok("key-a", "terminate_sandbox", {"sandbox_id": sbx})
        self.assertEqual(second["state"], "terminated")
        self.assertTrue(second["already_terminated"])
        self.assertEqual(self.ok("key-a", "get_sandbox", {"sandbox_id": sbx})["state"], "terminated")
        self.ok("key-a", "close_session", {"session_id": sess["session_id"]})

    def test_terminate_already_terminated_run_in_sandbox(self):
        self.unrestricted()
        run = self.ok("key-a", "run_in_sandbox", {"command": "echo hi", "untrusted_code": False})
        out = self.ok("key-a", "terminate_sandbox", {"sandbox_id": run["sandbox_id"]})
        self.assertTrue(out["already_terminated"])
        self.assertEqual(out["state"], "terminated")

    # --- redaction -------------------------------------------------------
    def test_session_output_is_redacted(self):
        self.unrestricted()
        sid = self.ok("key-a", "create_session", {"untrusted_code": False})["session_id"]
        secret = "sk-" + "Z9y8X7w6V5u4T3s2"
        out = self.ok("key-a", "exec_in_session", {"session_id": sid, "command": f"echo {secret}"})
        self.assertNotIn(secret, json.dumps(out))
        self.ok("key-a", "close_session", {"session_id": sid})


if __name__ == "__main__":
    unittest.main()
