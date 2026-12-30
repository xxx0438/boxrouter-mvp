"""Read-only MCP inspection tools: get_sandbox, list_sandboxes, get_run_artifacts, get_route_audit."""
import json
import os
import unittest
from unittest.mock import patch

from boxrouter.client import BoxRouter
from boxrouter.mcp_server import TOOLS_SCHEMA, BoxRouterMCPServer
from boxrouter.models import BatchRequest, BatchTaskGroup, CostSource, TaskStatus
from boxrouter.policy import EgressMode, EgressPolicy, TenantPolicyRule

KEYS = {"key-a": "tenant_a", "key-b": "tenant_b", "key-admin": "ops:admin"}
NEW_TOOLS = ("get_sandbox", "list_sandboxes", "get_run_artifacts", "get_route_audit")


def call(srv, method, params=None, req_id=1):
    return srv.handle_request({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params or {}})


class InspectionToolsTest(unittest.TestCase):
    def setUp(self):
        self._env = patch.dict(os.environ, {}, clear=False)
        self._env.start()
        for k in ("BOXROUTER_ENV", "BOXROUTER_ENVIRONMENT"):
            os.environ.pop(k, None)
        self.router = BoxRouter(allow_simulated_cloud=True, enable_ttl_reaper=False)
        # Under the default deny_all egress, MCP commands are refused, so these
        # tenants get an operator-configured unrestricted policy to create runs.
        for tenant in ("default", "tenant_a", "tenant_b", "ops"):
            self.router.policy.set_tenant_policy(
                tenant, TenantPolicyRule(default_egress=EgressPolicy(mode=EgressMode.UNRESTRICTED))
            )

    def tearDown(self):
        self.router.close()
        self._env.stop()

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

    def run_sandbox(self, key, command="echo hi"):
        out = self.ok(key, "run_in_sandbox", {"command": command, "untrusted_code": False})
        return out["sandbox_id"]

    # --- definitions -----------------------------------------------------
    def test_tool_definitions_are_read_only_and_described(self):
        tools = {t["name"]: t for t in TOOLS_SCHEMA}
        for name in NEW_TOOLS:
            tool = tools[name]
            self.assertTrue(tool["annotations"]["readOnlyHint"], name)
            self.assertFalse(tool["annotations"]["destructiveHint"], name)
            self.assertTrue(tool["annotations"]["idempotentHint"], name)
            self.assertIn("title", tool)
            self.assertIn("outputSchema", tool)
            desc = tool["description"]
            self.assertIn("Read-only", desc, name)
            self.assertTrue("run_in_sandbox" in desc or "sandbox_id" in desc, name)
            for pname, prop in tool["inputSchema"]["properties"].items():
                self.assertTrue(prop.get("description"), f"{name}.{pname}")
        self.assertIn("tenant_id", tools["get_sandbox"]["inputSchema"]["properties"])

    def test_inspection_does_not_change_state(self):
        sid = self.run_sandbox("key-a")
        before = self.router.store.get_sandbox(sid).model_dump(mode="json")
        n_events = len(self.router.store.list_audit_events(sandbox_id=sid, limit=1000))
        self.ok("key-a", "get_sandbox", {"sandbox_id": sid})
        self.ok("key-a", "list_sandboxes")
        self.ok("key-a", "get_run_artifacts", {"sandbox_id": sid})
        self.ok("key-a", "get_route_audit", {"sandbox_id": sid})
        after = self.router.store.get_sandbox(sid).model_dump(mode="json")
        self.assertEqual(before, after)
        self.assertEqual(n_events, len(self.router.store.list_audit_events(sandbox_id=sid, limit=1000)))

    # --- get_sandbox -----------------------------------------------------
    def test_get_sandbox_returns_state_summary_only(self):
        sid = self.run_sandbox("key-a", "echo hi; exit 3")
        out = self.ok("key-a", "get_sandbox", {"sandbox_id": sid})
        self.assertEqual(out["sandbox_id"], sid)
        self.assertEqual(out["tenant_id"], "tenant_a")
        self.assertEqual(out["state"], "terminated")
        self.assertIsNotNone(out["terminated_at"])
        # Route decisions and exit info derived from audit events belong to get_route_audit.
        self.assertNotIn("route_summary", out)
        self.assertNotIn("exit_info", out)
        audit = self.ok("key-a", "get_route_audit", {"sandbox_id": sid})
        self.assertEqual(audit["route_decision"]["selected_provider"], out["provider_id"])
        execs = [e for e in audit["audit_events"] if e["action"] == "exec"]
        self.assertEqual(execs[-1]["details"]["exit_code"], 3)

    def test_get_sandbox_not_found(self):
        self.assertIn("not found", self.err("key-a", "get_sandbox", {"sandbox_id": "sbx_missing"}))
        self.assertIn("required", self.err("key-a", "get_sandbox", {}))

    def test_get_sandbox_other_tenant_is_not_found(self):
        sid = self.run_sandbox("key-a")
        text = self.err("key-b", "get_sandbox", {"sandbox_id": sid})
        self.assertIn("not found", text)
        self.assertNotIn("tenant_a", text)

    def test_non_admin_cannot_request_other_tenant(self):
        sid = self.run_sandbox("key-a")
        for name, args in (
            ("get_sandbox", {"sandbox_id": sid}),
            ("list_sandboxes", {}),
            ("get_run_artifacts", {"sandbox_id": sid}),
            ("get_route_audit", {"sandbox_id": sid}),
        ):
            text = self.err("key-b", name, {**args, "tenant_id": "tenant_a"})
            self.assertIn("Forbidden", text, name)

    def test_admin_can_inspect_other_tenant(self):
        sid = self.run_sandbox("key-a")
        out = self.ok("key-admin", "get_sandbox", {"sandbox_id": sid, "tenant_id": "tenant_a"})
        self.assertEqual(out["tenant_id"], "tenant_a")
        listed = self.ok("key-admin", "list_sandboxes", {"tenant_id": "tenant_a"})
        self.assertEqual([s["sandbox_id"] for s in listed["sandboxes"]], [sid])

    def test_unauthenticated_call_is_rejected_when_keys_configured(self):
        srv = BoxRouterMCPServer(self.router, api_keys=KEYS)
        resp = call(srv, "tools/call", {"name": "list_sandboxes", "arguments": {}})
        self.assertEqual(resp["error"]["code"], -32001)

    # --- list_sandboxes --------------------------------------------------
    def test_list_sandboxes_is_tenant_scoped_and_paginates(self):
        a_ids = [self.run_sandbox("key-a") for _ in range(3)]
        b_id = self.run_sandbox("key-b")
        page1 = self.ok("key-a", "list_sandboxes", {"limit": 2})
        self.assertEqual(page1["total"], 3)
        self.assertEqual(page1["count"], 2)
        self.assertTrue(page1["has_more"])
        self.assertEqual(page1["next_offset"], 2)
        page2 = self.ok("key-a", "list_sandboxes", {"limit": 2, "offset": page1["next_offset"]})
        self.assertEqual(page2["count"], 1)
        self.assertFalse(page2["has_more"])
        self.assertIsNone(page2["next_offset"])
        seen = [s["sandbox_id"] for s in page1["sandboxes"] + page2["sandboxes"]]
        self.assertEqual(sorted(seen), sorted(a_ids))
        self.assertNotIn(b_id, seen)
        b_list = self.ok("key-b", "list_sandboxes")
        self.assertEqual([s["sandbox_id"] for s in b_list["sandboxes"]], [b_id])

    def test_list_sandboxes_status_filter_and_validation(self):
        self.run_sandbox("key-a")
        term = self.ok("key-a", "list_sandboxes", {"status": "terminated"})
        self.assertEqual(term["total"], 1)
        running = self.ok("key-a", "list_sandboxes", {"status": "running"})
        self.assertEqual(running["total"], 0)
        self.assertIn("Invalid status", self.err("key-a", "list_sandboxes", {"status": "bogus"}))
        self.assertIn("Invalid limit", self.err("key-a", "list_sandboxes", {"limit": 0}))
        self.assertIn("Invalid limit", self.err("key-a", "list_sandboxes", {"limit": True}))
        self.assertIn("Invalid offset", self.err("key-a", "list_sandboxes", {"offset": -1}))
        none = self.ok("key-a", "list_sandboxes", {"provider_id": "e2b"})
        self.assertEqual(none["total"], 0)

    # --- get_run_artifacts -----------------------------------------------
    def test_run_artifacts_for_mcp_run_reports_outputs_not_stored(self):
        sid = self.run_sandbox("key-a", "echo stored_nowhere")
        out = self.ok("key-a", "get_run_artifacts", {"sandbox_id": sid})
        self.assertFalse(out["stored_outputs_available"])
        self.assertEqual(out["task_outputs"], [])
        self.assertEqual(out["session_executions"], [])
        self.assertFalse(out["file_contents_stored"])
        # Exec audit entries belong to get_route_audit, not to stored outputs.
        self.assertNotIn("exec_audit", out)
        self.assertNotIn("stored_nowhere", json.dumps(out["task_outputs"]))
        self.assertTrue(any("does not store" in s for s in out["limitations"]))

    def test_run_artifacts_returns_persisted_job_task_output(self):
        job = self.router.submit_job(
            BatchRequest(groups=[BatchTaskGroup(group_id="g", count=1, command="echo job-out")]),
            tenant_id="tenant_a",
        )
        task = self.router.store.list_tasks(job.job_id)[0]
        self.router.store.complete_task(
            task.task_id, TaskStatus.SUCCEEDED, 0, "job-out\n", "", 1.0, 0.0, CostSource.ESTIMATED_ONLY
        )
        out = self.ok("key-a", "get_run_artifacts", {"job_id": job.job_id})
        self.assertTrue(out["stored_outputs_available"])
        self.assertEqual(len(out["task_outputs"]), 1)
        self.assertIn("job-out", out["task_outputs"][0]["stdout"])
        self.assertIn("not found", self.err("key-b", "get_run_artifacts", {"job_id": job.job_id}))

    def test_run_artifacts_requires_an_id_and_not_found(self):
        self.assertIn("Provide", self.err("key-a", "get_run_artifacts", {}))
        self.assertIn("not found", self.err("key-a", "get_run_artifacts", {"sandbox_id": "sbx_missing"}))
        sid = self.run_sandbox("key-a")
        self.assertIn("not found", self.err("key-b", "get_run_artifacts", {"sandbox_id": sid}))

    # --- get_route_audit -------------------------------------------------
    def test_route_audit_returns_decision_and_events(self):
        sid = self.run_sandbox("key-a")
        out = self.ok("key-a", "get_route_audit", {"sandbox_id": sid})
        self.assertTrue(out["route_decision_stored"])
        self.assertEqual(out["route_decision"]["selected_provider"], out["provider_id"])
        actions = [e["action"] for e in out["audit_events"]]
        self.assertIn("spawn", actions)
        self.assertIn("terminate", actions)
        self.assertEqual(out["audit_total"], len(actions))
        page = self.ok("key-a", "get_route_audit", {"sandbox_id": sid, "limit": 1})
        self.assertEqual(len(page["audit_events"]), 1)
        if page["audit_total"] > 1:
            self.assertTrue(page["has_more"])
            self.assertEqual(page["next_offset"], 1)

    def test_route_audit_job(self):
        job = self.router.submit_job(
            BatchRequest(groups=[BatchTaskGroup(group_id="g", count=2)]), tenant_id="tenant_a"
        )
        out = self.ok("key-a", "get_route_audit", {"job_id": job.job_id})
        self.assertEqual(out["job_id"], job.job_id)
        self.assertEqual(len(out["task_providers"]), 2)
        self.assertIsNotNone(out["batch_plan"])
        self.assertIn("not found", self.err("key-b", "get_route_audit", {"job_id": job.job_id}))

    def test_route_audit_validation_and_isolation(self):
        sid = self.run_sandbox("key-a")
        self.assertIn("exactly one", self.err("key-a", "get_route_audit", {}))
        self.assertIn("exactly one", self.err("key-a", "get_route_audit", {"sandbox_id": sid, "job_id": "job_x"}))
        self.assertIn("not found", self.err("key-b", "get_route_audit", {"sandbox_id": sid}))
        self.assertIn("not found", self.err("key-a", "get_route_audit", {"sandbox_id": "sbx_missing"}))

    # --- redaction -------------------------------------------------------
    def test_secret_values_are_redacted_in_inspection_output(self):
        sid = self.run_sandbox("key-a")
        secret = "sk-" + "A1b2C3d4E5f6G7h8"
        self.router.store.log_event(
            action="exec",
            sandbox_id=sid,
            tenant_id="tenant_a",
            details={"note": f"token {secret}", "api_key": "plain-value-should-hide"},
        )
        rec = self.router.store.get_sandbox(sid)
        meta = dict(rec.metadata or {})
        meta["note"] = f"leaked {secret}"
        meta["password"] = "hunter2-plain"
        rec.metadata = meta
        # Write raw JSON directly so the test covers rows that were not redacted on write.
        with self.router.store._lock:
            self.router.store._conn.execute(
                "UPDATE sandboxes SET metadata_json = ? WHERE sandbox_id = ?", (json.dumps(meta), sid)
            )
            self.router.store._conn.execute(
                "UPDATE audit_events SET details_json = ? WHERE sandbox_id = ? AND action = 'exec' AND details_json LIKE '%plain-value%'",
                (json.dumps({"note": f"token {secret}", "api_key": "plain-value-should-hide"}), sid),
            )
        for name in ("get_sandbox", "get_route_audit"):
            text = json.dumps(self.ok("key-a", name, {"sandbox_id": sid}))
            self.assertNotIn(secret, text, name)
            self.assertNotIn("hunter2-plain", text, name)
            self.assertNotIn("plain-value-should-hide", text, name)


if __name__ == "__main__":
    unittest.main()
