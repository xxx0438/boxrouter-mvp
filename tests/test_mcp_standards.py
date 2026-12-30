import base64
import json
import os
import unittest
from unittest.mock import patch

from boxrouter import BoxRouter
from boxrouter.adapters.base import ProviderAdapter
from boxrouter.mcp_server import (
    LATEST_PROTOCOL_VERSION,
    SUPPORTED_PROTOCOL_VERSIONS,
    TOOLS_SCHEMA,
    BoxRouterMCPServer,
)
from boxrouter.models import (
    CapabilitySpec,
    ExecResult,
    FreeTierSpec,
    HardwareSpec,
    IsolationLevel,
    PricingSpec,
    PrivacyZone,
    ProviderLimits,
    ProviderMaturityTier,
    ProviderSpec,
    ProviderTier,
    RoutingStrategy,
    SandboxRequest,
    TaskType,
    WorkloadProfile,
)
from boxrouter.policy import EgressMode, EgressPolicy, TenantPolicyRule


class _EgressEnforcingAdapter(ProviderAdapter):
    """Minimal test-double adapter for a microVM provider that enforces egress policy."""

    def __init__(self) -> None:
        self._files: dict[str, dict[str, bytes]] = {}
        self._counter = 0

    def spawn(self, request: SandboxRequest) -> str:
        self._counter += 1
        sid = f"egress_vm_{self._counter}"
        self._files[sid] = {
            k: v.encode("utf-8") if isinstance(v, str) else v
            for k, v in (request.files or {}).items()
        }
        return sid

    def exec(self, provider_sandbox_id: str, command: str, timeout_sec: int = 120, env_vars=None) -> ExecResult:
        return ExecResult(
            exit_code=0,
            stdout=f"ran:{command}",
            stderr="",
            duration_ms=1.0,
            command=command,
        )

    def upload_file(self, provider_sandbox_id: str, remote_path: str, content: bytes) -> None:
        self._files.setdefault(provider_sandbox_id, {})[remote_path] = content

    def download_file(self, provider_sandbox_id: str, remote_path: str) -> bytes:
        return self._files[provider_sandbox_id][remote_path]

    def terminate(self, provider_sandbox_id: str) -> None:
        self._files.pop(provider_sandbox_id, None)


def _egress_microvm_spec(supports_egress: bool = True) -> ProviderSpec:
    return ProviderSpec(
        id="secure_vm",
        name="Secure MicroVM",
        tier=ProviderTier.CLOUD_MANAGED,
        maturity_tier=ProviderMaturityTier.GA,
        adapter="e2b",
        enabled=True,
        simulation=False,
        isolation=IsolationLevel.MICROVM,
        privacy_zones=[PrivacyZone.PUBLIC_CLOUD],
        hardware=HardwareSpec(max_vcpu=8, max_ram_gb=16.0, cold_start_ms=150),
        capabilities=CapabilitySpec(
            supports_untrusted_code=True,
            supports_egress_policy=supports_egress,
        ),
        limits=ProviderLimits(max_concurrent=10),
        pricing=PricingSpec(vcpu_hour_usd=0.05, ram_gb_hour_usd=0.01),
        free_tier=FreeTierSpec(kind="none"),
    )


def _json_type_matches(value, type_name: str) -> bool:
    if type_name == "object":
        return isinstance(value, dict)
    if type_name == "array":
        return isinstance(value, list)
    if type_name == "string":
        return isinstance(value, str)
    if type_name == "boolean":
        return isinstance(value, bool)
    if type_name == "null":
        return value is None
    if type_name == "integer":
        if isinstance(value, bool):
            return False
        return isinstance(value, int) or (isinstance(value, float) and value.is_integer())
    if type_name == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    raise AssertionError(f"unsupported JSON Schema type in test validator: {type_name}")


def _schema_errors(instance, schema, path: str = "$") -> list:
    """Validate instance against the JSON Schema keywords used by BoxRouter outputSchema.

    Covers type, enum, required, properties, items and additionalProperties.
    Returns a list of human-readable errors (empty when the instance conforms).
    """
    errors: list = []
    declared = schema.get("type")
    if declared is not None:
        types = declared if isinstance(declared, list) else [declared]
        if not any(_json_type_matches(instance, t) for t in types):
            errors.append(f"{path}: {instance!r} is not of type {types}")
            return errors
    if "enum" in schema and instance not in schema["enum"]:
        errors.append(f"{path}: {instance!r} is not one of {schema['enum']}")
    if isinstance(instance, dict):
        for key in schema.get("required", []):
            if key not in instance:
                errors.append(f"{path}: {key!r} is a required property")
        props = schema.get("properties", {})
        for key, sub in props.items():
            if key in instance:
                errors.extend(_schema_errors(instance[key], sub, f"{path}.{key}"))
        extra = schema.get("additionalProperties")
        if isinstance(extra, dict):
            for key, val in instance.items():
                if key not in props:
                    errors.extend(_schema_errors(val, extra, f"{path}.{key}"))
        elif extra is False:
            for key in instance:
                if key not in props:
                    errors.append(f"{path}: additional property {key!r} is not allowed")
    if isinstance(instance, list) and isinstance(schema.get("items"), dict):
        for idx, item in enumerate(instance):
            errors.extend(_schema_errors(item, schema["items"], f"{path}[{idx}]"))
    return errors


class TestMcpStandards(unittest.TestCase):
    def setUp(self) -> None:
        self.router = BoxRouter(allow_simulated_cloud=True, enable_ttl_reaper=False)
        self.router.registry.apply_overrides({"docker_local": {"enabled": False}})
        self.mcp = BoxRouterMCPServer(self.router, require_auth=False)

    def tearDown(self) -> None:
        self.router.close()

    def test_initialize_version_negotiation_and_server_info(self) -> None:
        # Echoes supported client versions
        for ver in SUPPORTED_PROTOCOL_VERSIONS:
            resp = self.mcp.handle_request({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": ver},
            })
            self.assertEqual(resp["result"]["protocolVersion"], ver)
            self.assertEqual(resp["result"]["serverInfo"]["name"], "boxrouter-mcp")
            self.assertEqual(resp["result"]["serverInfo"]["version"], "1.0.0")
            self.assertEqual(resp["result"]["serverInfo"]["title"], "BoxRouter")
            self.assertIn("instructions", resp["result"])

        # Unsupported or omitted version falls back to latest supported
        resp_unknown = self.mcp.handle_request({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "initialize",
            "params": {"protocolVersion": "1999-01-01"},
        })
        self.assertEqual(resp_unknown["result"]["protocolVersion"], LATEST_PROTOCOL_VERSION)

        resp_omitted = self.mcp.handle_request({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "initialize",
        })
        self.assertEqual(resp_omitted["result"]["protocolVersion"], LATEST_PROTOCOL_VERSION)

    def test_ping_returns_empty_object_even_with_auth_required(self) -> None:
        authed = BoxRouterMCPServer(self.router, api_keys={"k1": "t1:tenant"}, require_auth=True)
        resp = authed.handle_request({"jsonrpc": "2.0", "id": 7, "method": "ping"})
        self.assertEqual(resp, {"jsonrpc": "2.0", "id": 7, "result": {}})

    def test_tools_list_has_annotations_enums_and_output_schemas(self) -> None:
        resp = self.mcp.handle_request({"jsonrpc": "2.0", "id": 10, "method": "tools/list"})
        tools = {t["name"]: t for t in resp["result"]["tools"]}
        self.assertEqual(set(tools.keys()), {"explain_route", "plan_batch_optimization", "list_providers", "run_in_sandbox", "get_sandbox", "list_sandboxes", "get_run_artifacts", "get_route_audit", "submit_batch_job", "get_job", "cancel_job", "create_session", "exec_in_session", "close_session", "terminate_sandbox"})

        for name, tool in tools.items():
            self.assertIn("title", tool, name)
            self.assertIn("annotations", tool, name)
            self.assertIn("outputSchema", tool, name)
            self.assertEqual(tool["outputSchema"]["type"], "object", name)

        for ro_name in ("explain_route", "plan_batch_optimization", "list_providers", "get_sandbox", "list_sandboxes", "get_run_artifacts", "get_route_audit"):
            ann = tools[ro_name]["annotations"]
            self.assertTrue(ann["readOnlyHint"], ro_name)
            self.assertFalse(ann["destructiveHint"], ro_name)
            self.assertTrue(ann["idempotentHint"], ro_name)

        run_ann = tools["run_in_sandbox"]["annotations"]
        self.assertFalse(run_ann["readOnlyHint"])
        self.assertTrue(run_ann["destructiveHint"])
        self.assertFalse(run_ann["idempotentHint"])
        self.assertTrue(run_ann["openWorldHint"])

        # Enum parity with Python models
        er_props = tools["explain_route"]["inputSchema"]["properties"]
        self.assertEqual(er_props["workload"]["enum"], [e.value for e in WorkloadProfile])
        self.assertEqual(er_props["min_isolation"]["enum"], [e.value for e in IsolationLevel])
        self.assertEqual(er_props["privacy_zone"]["enum"], [e.value for e in PrivacyZone])
        self.assertEqual(er_props["task_type"]["enum"], [e.value for e in TaskType])
        self.assertEqual(er_props["routing_strategy"]["enum"], [e.value for e in RoutingStrategy])

        # run_in_sandbox defaults untrusted_code to True
        run_props = tools["run_in_sandbox"]["inputSchema"]["properties"]
        self.assertIs(run_props["untrusted_code"]["default"], True)
        self.assertEqual(run_props["files"]["additionalProperties"], {"type": "string"})
        self.assertEqual(run_props["env_vars"]["additionalProperties"], {"type": "string"})

    def test_invalid_enum_returns_helpful_error(self) -> None:
        resp = self.mcp.handle_request({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "explain_route",
                "arguments": {"workload": "not_a_workload"},
            },
        })
        self.assertTrue(resp["result"]["isError"])
        err = resp["result"]["content"][0]["text"]
        self.assertIn("interactive_agent", err)
        self.assertIn("ci_build", err)

    def test_run_in_sandbox_defaults_to_untrusted_and_rejects_under_deny_all(self) -> None:
        # Default untrusted_code=True rejects local and simulated providers under deny_all egress
        resp = self.mcp.handle_request({
            "jsonrpc": "2.0",
            "id": 20,
            "method": "tools/call",
            "params": {
                "name": "run_in_sandbox",
                "arguments": {"command": "echo should_not_run"},
            },
        })
        self.assertTrue(resp["result"]["isError"])
        self.assertIn("no_provider_satisfies_security_policy", resp["result"]["content"][0]["text"])
        self.assertEqual(self.router.list_sandboxes(), [])

    def test_run_in_sandbox_untrusted_code_eval_cannot_be_bypassed_with_false(self) -> None:
        resp = self.mcp.handle_request({
            "jsonrpc": "2.0",
            "id": 21,
            "method": "tools/call",
            "params": {
                "name": "run_in_sandbox",
                "arguments": {
                    "command": "echo bypass_attempt",
                    "untrusted_code": False,
                    "task_type": "untrusted_code_eval",
                },
            },
        })
        self.assertTrue(resp["result"]["isError"])
        self.assertEqual(self.router.list_sandboxes(), [])

    def test_run_in_sandbox_untrusted_succeeds_only_when_provider_enforces_egress(self) -> None:
        with patch.dict(os.environ, {"E2B_API_KEY": "live_test_key"}):
            # Provider without supports_egress_policy is rejected under default deny_all
            r_no_egress = BoxRouter(providers=[_egress_microvm_spec(supports_egress=False)], enable_ttl_reaper=False)
            r_no_egress._adapters["secure_vm"] = _EgressEnforcingAdapter()
            try:
                mcp_no = BoxRouterMCPServer(r_no_egress, require_auth=False)
                resp = mcp_no.handle_request({
                    "jsonrpc": "2.0",
                    "id": 22,
                    "method": "tools/call",
                    "params": {"name": "run_in_sandbox", "arguments": {"command": "echo test"}},
                })
                self.assertTrue(resp["result"]["isError"])
                self.assertIn("no_provider_satisfies_security_policy", resp["result"]["content"][0]["text"])
            finally:
                r_no_egress.close()

            # Provider WITH supports_egress_policy=True succeeds under default untrusted_code=True
            r_ok = BoxRouter(providers=[_egress_microvm_spec(supports_egress=True)], enable_ttl_reaper=False)
            r_ok._adapters["secure_vm"] = _EgressEnforcingAdapter()
            try:
                mcp_ok = BoxRouterMCPServer(r_ok, require_auth=False)
                resp = mcp_ok.handle_request({
                    "jsonrpc": "2.0",
                    "id": 23,
                    "method": "tools/call",
                    "params": {"name": "run_in_sandbox", "arguments": {"command": "echo safe"}},
                })
                self.assertFalse(resp["result"]["isError"], resp)
                sc = resp["result"]["structuredContent"]
                self.assertIs(sc["untrusted_code"], True)
                self.assertEqual(sc["provider_id"], "secure_vm")
                self.assertEqual(sc["stdout"], "ran:echo safe")
                self.assertEqual(json.loads(resp["result"]["content"][0]["text"]), sc)
            finally:
                r_ok.close()

    def test_run_in_sandbox_env_vars_timeout_files_and_return_files(self) -> None:
        # Exercises command execution features with explicit untrusted_code=false,
        # which is honored only under an operator-configured unrestricted egress policy.
        self.router.policy.set_tenant_policy(
            "default", TenantPolicyRule(default_egress=EgressPolicy(mode=EgressMode.UNRESTRICTED))
        )
        resp = self.mcp.handle_request({
            "jsonrpc": "2.0",
            "id": 30,
            "method": "tools/call",
            "params": {
                "name": "run_in_sandbox",
                "arguments": {
                    "command": (
                        "python3 -c \"import os, pathlib; "
                        "pathlib.Path('out.txt').write_text(os.environ['GREETING'] + ':' + pathlib.Path('in.txt').read_text()); "
                        "pathlib.Path('bin.dat').write_bytes(b'\\x80\\xff\\x00')\""
                    ),
                    "untrusted_code": False,
                    "routing_strategy": "local_first",
                    "env_vars": {"GREETING": "hello_mcp"},
                    "files": {"in.txt": "payload42"},
                    "return_files": ["out.txt", "bin.dat", "missing.txt"],
                    "timeout_sec": 30,
                },
            },
        })
        self.assertFalse(resp["result"]["isError"], resp)
        sc = resp["result"]["structuredContent"]
        self.assertIs(sc["untrusted_code"], False)
        self.assertEqual(sc["routing_strategy"], "local_first")
        self.assertEqual(sc["exit_code"], 0)
        self.assertEqual(sc["returned_files"]["out.txt"]["encoding"], "utf-8")
        self.assertEqual(sc["returned_files"]["out.txt"]["content"], "hello_mcp:payload42")
        self.assertEqual(sc["returned_files"]["bin.dat"]["encoding"], "base64")
        self.assertEqual(base64.b64decode(sc["returned_files"]["bin.dat"]["content"]), b"\x80\xff\x00")
        self.assertIn("error", sc["returned_files"]["missing.txt"])

        # Timeout enforcement
        timeout_resp = self.mcp.handle_request({
            "jsonrpc": "2.0",
            "id": 31,
            "method": "tools/call",
            "params": {
                "name": "run_in_sandbox",
                "arguments": {
                    "command": "sleep 5",
                    "untrusted_code": False,
                    "timeout_sec": 1,
                },
            },
        })
        self.assertFalse(timeout_resp["result"]["isError"], timeout_resp)
        self.assertEqual(timeout_resp["result"]["structuredContent"]["exit_code"], 124)

    def test_plan_batch_optimization_multi_group_and_structured_content(self) -> None:
        # Under restricted egress MCP batch plans are untrusted (same as REST), so
        # this allocation test uses an operator-configured unrestricted policy.
        self.router.policy.set_tenant_policy(
            "default", TenantPolicyRule(default_egress=EgressPolicy(mode=EgressMode.UNRESTRICTED))
        )
        with patch.dict(os.environ, {"E2B_API_KEY": "live_test_key"}):
            resp = self.mcp.handle_request({
                "jsonrpc": "2.0",
                "id": 40,
                "method": "tools/call",
                "params": {
                    "name": "plan_batch_optimization",
                    "arguments": {
                        "groups": [
                            {"group_id": "scripts", "task_type": "lightweight_script", "count": 20, "avg_active_sec": 3},
                            {"group_id": "ci", "task_type": "ci_build_test", "count": 5, "avg_active_sec": 30},
                        ],
                        "prefer_self_hosted": True,
                    },
                },
            })
        self.assertFalse(resp["result"]["isError"], resp)
        sc = resp["result"]["structuredContent"]
        self.assertEqual(sc["total_calls"], 25)
        group_ids = {s["group_id"] for s in sc["shards"]}
        self.assertEqual(group_ids, {"scripts", "ci"})
        self.assertEqual(json.loads(resp["result"]["content"][0]["text"]), sc)

        # Missing both groups and count returns error
        bad = self.mcp.handle_request({
            "jsonrpc": "2.0",
            "id": 41,
            "method": "tools/call",
            "params": {"name": "plan_batch_optimization", "arguments": {}},
        })
        self.assertTrue(bad["result"]["isError"])

    def test_list_providers_and_explain_route_structured_content(self) -> None:
        lp = self.mcp.handle_request({
            "jsonrpc": "2.0",
            "id": 50,
            "method": "tools/call",
            "params": {"name": "list_providers", "arguments": {}},
        })
        self.assertFalse(lp["result"]["isError"])
        text_list = json.loads(lp["result"]["content"][0]["text"])
        self.assertIsInstance(text_list, list)
        sc = lp["result"]["structuredContent"]
        self.assertEqual(sc["count"], len(text_list))
        self.assertEqual(sc["providers"], text_list)

        er = self.mcp.handle_request({
            "jsonrpc": "2.0",
            "id": 51,
            "method": "tools/call",
            "params": {
                "name": "explain_route",
                "arguments": {"workload": "interactive_agent", "routing_strategy": "local_first"},
            },
        })
        self.assertFalse(er["result"]["isError"])
        # explain_route defaults to untrusted like run_in_sandbox, so under the
        # default deny_all egress it does not show local_process (execution is refused).
        self.assertIsNone(er["result"]["structuredContent"]["selected_provider"])

    def _advertised_output_schemas(self) -> dict:
        resp = self.mcp.handle_request({"jsonrpc": "2.0", "id": 70, "method": "tools/list"})
        return {t["name"]: t["outputSchema"] for t in resp["result"]["tools"]}

    def _successful_structured_content(self, req_id: int, name: str, arguments: dict) -> dict:
        resp = self.mcp.handle_request({
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        })
        self.assertIn("result", resp, resp)
        self.assertFalse(resp["result"]["isError"], resp)
        self.assertIn("structuredContent", resp["result"], resp)
        return resp["result"]["structuredContent"]

    def test_successful_structured_content_conforms_to_advertised_output_schema(self) -> None:
        schemas = self._advertised_output_schemas()
        self.assertEqual(
            set(schemas),
            {
                "explain_route", "plan_batch_optimization", "list_providers", "run_in_sandbox",
                "get_sandbox", "list_sandboxes", "get_run_artifacts", "get_route_audit",
                "submit_batch_job", "get_job", "cancel_job", "create_session",
                "exec_in_session", "close_session", "terminate_sandbox",
            },
        )
        cases = [
            ("explain_route", {"workload": "interactive_agent", "routing_strategy": "local_first"}),
            ("explain_route", {"workload": "heavy_compute", "gpu": "H100", "routing_strategy": "cost_first"}),
            ("explain_route", {"task_type": "untrusted_code_eval"}),
            ("explain_route", {"min_isolation": "microvm", "privacy_zone": "private_vpc"}),
            # Single-group shorthand (top-level count) and multi-group batches share one output shape.
            ("plan_batch_optimization", {"count": 50}),
            ("plan_batch_optimization", {"count": 10, "task_type": "ci_build_test", "avg_active_sec": 30}),
            ("plan_batch_optimization", {
                "groups": [
                    {"group_id": "scripts", "task_type": "lightweight_script", "count": 20, "avg_active_sec": 3},
                    {"group_id": "ci", "task_type": "ci_build_test", "count": 5, "avg_active_sec": 30},
                    {"group_id": "gpu", "task_type": "heavy_gpu_inference", "count": 4, "gpu": "H100"},
                ],
            }),
            ("plan_batch_optimization", {"count": 50000, "max_total_cost_usd": 0}),
            ("list_providers", {}),
            ("list_sandboxes", {}),
            ("list_sandboxes", {"status": "terminated", "limit": 5, "offset": 0}),
            ("run_in_sandbox", {"command": "echo schema-check", "untrusted_code": False}),
            ("run_in_sandbox", {
                "command": "python3 -c 'print(1)'",
                "untrusted_code": False,
                "task_type": "lightweight_script",
                "return_files": ["/tmp/pey47-missing-output.txt"],
            }),
        ]
        # Inspection tools need a sandbox_id from a successful run.
        self.router.policy.set_tenant_policy(
            "default", TenantPolicyRule(default_egress=EgressPolicy(mode=EgressMode.UNRESTRICTED))
        )
        ran = self.mcp.handle_request({
            "jsonrpc": "2.0", "id": 91, "method": "tools/call",
            "params": {"name": "run_in_sandbox", "arguments": {"command": "echo inspect", "untrusted_code": False}},
        })
        inspect_id = ran["result"]["structuredContent"]["sandbox_id"]
        cases += [
            ("get_sandbox", {"sandbox_id": inspect_id}),
            ("get_run_artifacts", {"sandbox_id": inspect_id}),
            ("get_route_audit", {"sandbox_id": inspect_id}),
            ("get_route_audit", {"sandbox_id": inspect_id, "limit": 2}),
        ]
        job = self._successful_structured_content(92, "submit_batch_job", {"tasks": ["echo job-schema"]})
        sess = self._successful_structured_content(93, "create_session", {"untrusted_code": False})
        cases += [
            ("submit_batch_job", {"count": 1}),
            ("get_job", {"job_id": job["job_id"]}),
            ("cancel_job", {"job_id": job["job_id"]}),
            ("create_session", {"untrusted_code": False}),
            ("exec_in_session", {"session_id": sess["session_id"], "command": "echo session-schema"}),
            ("close_session", {"session_id": sess["session_id"]}),
            ("terminate_sandbox", {"sandbox_id": inspect_id}),
        ]
        covered = set()
        # Successful run_in_sandbox output is produced with explicit untrusted_code=false,
        # honored only under an operator-configured unrestricted egress policy.
        self.router.policy.set_tenant_policy(
            "default", TenantPolicyRule(default_egress=EgressPolicy(mode=EgressMode.UNRESTRICTED))
        )
        with patch.dict(os.environ, {"E2B_API_KEY": "live_test_key"}):
            for idx, (name, arguments) in enumerate(cases):
                with self.subTest(tool=name, arguments=arguments):
                    structured = self._successful_structured_content(100 + idx, name, arguments)
                    errors = _schema_errors(structured, schemas[name])
                    self.assertEqual(errors, [], f"{name} structuredContent violates outputSchema: {errors}")
                    covered.add(name)
        self.assertEqual(covered, set(schemas))

    def test_output_schema_validator_detects_previous_mismatch(self) -> None:
        # Guard: the validator must reject the pre-fix schemas' required fields
        # that explain_route / plan_batch_optimization never returned.
        explain = self._successful_structured_content(200, "explain_route", {})
        old_explain_required = {"required": ["selected_provider", "fallback_chain", "workload", "reason", "candidates"]}
        self.assertTrue(_schema_errors(explain, old_explain_required))
        plan = self._successful_structured_content(201, "plan_batch_optimization", {"count": 5})
        old_plan_required = {"required": ["plan_id", "total_calls", "total_sandboxes", "shards", "optimized_cost_usd"]}
        self.assertTrue(_schema_errors(plan, old_plan_required))
        schemas = self._advertised_output_schemas()
        for stale in ("workload", "reason", "estimated_cost_usd"):
            self.assertNotIn(stale, schemas["explain_route"]["properties"])
        for stale in ("plan_id", "total_sandboxes", "optimized_cost_usd", "baseline_naive_cost_usd", "savings_pct"):
            self.assertNotIn(stale, schemas["plan_batch_optimization"]["properties"])

    def test_env_var_default_api_key_auth_and_explicit_override_precedence(self) -> None:
        keys = {"env-secret-key": "tenant_env:tenant"}
        with patch.dict(os.environ, {"BOXROUTER_API_KEY": "env-secret-key"}):
            srv = BoxRouterMCPServer(self.router, api_keys=keys)
            # Standard MCP initialize without custom apiKey succeeds via BOXROUTER_API_KEY
            init_ok = srv.handle_request({
                "jsonrpc": "2.0",
                "id": 60,
                "method": "initialize",
                "params": {"protocolVersion": "2025-11-25"},
            })
            self.assertIn("result", init_ok)
            self.assertEqual(srv.principal_tenant, "tenant_env")

            # Explicit wrong apiKey must NOT fall back to BOXROUTER_API_KEY
            srv2 = BoxRouterMCPServer(self.router, api_keys=keys)
            init_bad = srv2.handle_request({
                "jsonrpc": "2.0",
                "id": 61,
                "method": "initialize",
                "params": {"apiKey": "wrong-key"},
            })
            self.assertIn("error", init_bad)
            self.assertEqual(init_bad["error"]["code"], -32001)


if __name__ == "__main__":
    unittest.main()
