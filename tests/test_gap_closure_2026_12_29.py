"""Tests for MCP/CLI constraint parity, profile constraints, and cloud SDK dispatch.

Cloud SDK tests use in-process fakes shaped like the real SDK signatures
(e2b 2.68, daytona-sdk 0.244, modal 1.7). They do not contact any provider.
"""
from __future__ import annotations

import inspect
import json
import os
import sys
import types
import unittest
from unittest.mock import patch

from click.testing import CliRunner
from fastapi.testclient import TestClient

from boxrouter.adapters.base import AdapterError
from boxrouter.adapters.cloud import DaytonaAdapter, E2BAdapter, ModalAdapter, bind_byok_credentials
from boxrouter.cli import main as cli_main
from boxrouter.client import BoxRouter
from boxrouter.mcp_server import TOOLS_SCHEMA, BoxRouterMCPServer
from boxrouter.models import BatchRequest, BatchTaskGroup, ExecResult, SandboxRequest, TaskType
from boxrouter.policy import EgressMode, EgressPolicy, TenantPolicyRule
from boxrouter.profiles import EnvironmentProfile
from boxrouter.registry import ProviderRegistry
from boxrouter.server import create_app

NO_KEYS = {"E2B_API_KEY": "", "DAYTONA_API_KEY": "", "MODAL_TOKEN_ID": "", "MODAL_TOKEN_SECRET": "",
           "BOXROUTER_API_KEYS": "", "BOXROUTER_API_KEY": ""}


def _policy(router, tenant, mode):
    router.policy.set_tenant_policy(tenant, TenantPolicyRule(default_egress=EgressPolicy(mode=mode)))


class _Base(unittest.TestCase):
    def setUp(self):
        env = patch.dict(os.environ, NO_KEYS)
        env.start()
        self.addCleanup(env.stop)
        self.router = BoxRouter(allow_simulated_cloud=False, enable_ttl_reaper=False)
        self.router.registry.apply_overrides({"docker_local": {"enabled": False}})
        from tests.test_review_bb23abe_fixes import disable_catalog_egress_claims
        disable_catalog_egress_claims(self.router)
        self.addCleanup(self.router.close)
        self.mcp = BoxRouterMCPServer(self.router, require_auth=False)

    def call(self, name, **args):
        resp = self.mcp.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                        "params": {"name": name, "arguments": args}})
        return resp["result"]

    def ok(self, name, **args):
        res = self.call(name, **args)
        self.assertFalse(res["isError"], res)
        return res["structuredContent"]


CONSTRAINTS = [
    ({"max_startup_latency_ms": 0}, "startup_latency_exceeds_max"),
    ({"min_reliability": 1.0}, "reliability"),
    ({"expected_duration_sec": 90000}, "expected_duration_exceeds_provider_limit"),
    ({"require_filesystem_persistence": True}, "filesystem_not_persistent_across_stop"),
    ({"require_memory_preserving_resume": True}, "resume_does_not_preserve_memory"),
    ({"require_snapshot_memory": True}, "snapshot_does_not_capture_memory"),
    ({"required_failure_recovery": "restart"}, "failure_recovery_unknown"),
    ({"required_regions": ["eu-west"]}, "region_mismatch"),
    ({"os": "windows"}, "os_mismatch"),
    ({"allow_providers": []}, "not_in_allow_providers"),
    ({"deny_providers": ["local_process"]}, "deny"),
    ({"required_capabilities": ["pause_resume"]}, "missing_capability"),
]


class TestMCPConstraints(_Base):
    def setUp(self):
        super().setUp()
        _policy(self.router, "default", EgressMode.UNRESTRICTED)

    def test_both_tools_advertise_constraints(self):
        tools = {t["name"]: t["inputSchema"]["properties"] for t in TOOLS_SCHEMA}
        names = {k for c, _ in CONSTRAINTS for k in c} | {"max_cost_usd", "require_measured_capabilities"}
        for tool in ("explain_route", "run_in_sandbox"):
            self.assertTrue(names <= set(tools[tool]), names - set(tools[tool]))

    def test_constraints_are_enforced_on_explain_and_run(self):
        base = {"untrusted_code": False, "allow_providers": ["local_process"]}
        self.assertEqual(self.ok("explain_route", **base)["selected_provider"], "local_process")
        for extra, reason in CONSTRAINTS:
            with self.subTest(extra=extra):
                out = self.ok("explain_route", **{**base, **extra})
                self.assertIsNone(out["selected_provider"])
                self.assertIn(reason, " ".join(out["excluded"]["local_process"]))
                res = self.call("run_in_sandbox", command="echo hi", **{**base, **extra})
                self.assertTrue(res["isError"], res)
        self.assertEqual(self.router.list_sandboxes(), [])

    def test_satisfied_constraints_run(self):
        out = self.ok("run_in_sandbox", command="echo hi", untrusted_code=False, required_regions=["local"],
                      max_cost_usd=1, max_startup_latency_ms=60000, min_reliability=0.5)
        self.assertEqual(out["stdout"].strip(), "hi")

    def test_cost_and_measured_constraints(self):
        out = self.ok("explain_route", untrusted_code=False, allow_providers=["e2b"], max_cost_usd=0)
        self.assertIn("cost_exceeds_budget", " ".join(out["excluded"]["e2b"]))
        out = self.ok("explain_route", untrusted_code=False, allow_providers=["e2b"],
                      require_filesystem_persistence=True, require_measured_capabilities=True)
        self.assertIsNone(out["selected_provider"])

    def test_malformed_constraints_are_rejected(self):
        for bad in ({"min_reliability": "0.9"}, {"max_cost_usd": -1}, {"max_startup_latency_ms": True},
                    {"require_snapshot_memory": "yes"}, {"required_regions": "local"}, {"os": ""}):
            with self.subTest(bad=bad):
                self.assertTrue(self.call("explain_route", **bad)["isError"])

    def test_long_command_extends_sandbox_lifetime(self):
        seen = []
        orig = self.router.spawn

        def spy(req, tenant_id="default"):
            seen.append(req.timeout_sec)
            return orig(req, tenant_id=tenant_id)

        with patch.object(self.router, "spawn", spy):
            self.ok("run_in_sandbox", command="true", untrusted_code=False)
            self.ok("run_in_sandbox", command="true", untrusted_code=False, timeout_sec=1200)
        self.assertEqual(seen, [600, 1200])

    def test_list_providers_differences(self):
        plain = self.ok("list_providers")
        self.assertNotIn("execution_differences", plain["providers"][0])
        out = self.ok("list_providers", include_differences=True, provider_id="e2b")
        self.assertEqual(out["count"], 1)
        d = out["providers"][0]["execution_differences"]
        self.assertEqual(d["evidence"], "declared")
        self.assertEqual(d["provider_native"]["snapshot"]["captures"]["memory"], "yes")
        self.assertFalse(d["available_through_boxrouter"]["memory_snapshot"]["available"])
        self.assertTrue(d["available_through_boxrouter"]["memory_preserving_resume"]["available"])
        self.assertIn("e2b_pricing", d["sources"])
        self.assertNotIn("modal_pricing", d["sources"])
        self.assertTrue(self.call("list_providers", provider_id="nope")["isError"])


class TestCallerTrustParity(_Base):
    def test_constraints_cannot_bypass_deny_all(self):
        for mode in (EgressMode.DENY_ALL, EgressMode.ALLOWLIST):
            _policy(self.router, "default", mode)
            args = {"untrusted_code": False, "allow_providers": ["local_process"], "required_regions": ["local"]}
            self.assertIsNone(self.ok("explain_route", **args)["selected_provider"])
            self.assertTrue(self.call("run_in_sandbox", command="echo hi", **args)["isError"])
            plan = self.ok("plan_batch_optimization", count=5)
            self.assertEqual(plan["shards"], [])
            self.assertEqual(plan["unallocated_calls"], 5)
            self.assertTrue(any("untrusted" in n for n in plan["notes"]))
        self.assertEqual(self.router.list_sandboxes(), [])

    def test_rest_compile_matches_spawn_and_providers_view(self):
        client = TestClient(create_app(router=self.router, api_keys={"k1": "t1"}))
        h = {"X-API-Key": "k1"}
        self.router.profiles.save_profile("t1", EnvironmentProfile(profile_id="p", name="p"))
        r = client.post("/v1/profiles/p/compile", headers=h, json={"provider_ids": ["local_process"]})
        self.assertFalse(r.json()["providers"][0]["compatible"])
        self.assertEqual(client.post("/v1/profiles/p/spawn", headers=h).status_code, 403)
        self.assertFalse(self.router.profiles.get_profile("t1", "p").untrusted_code)
        _policy(self.router, "t1", EgressMode.UNRESTRICTED)
        r = client.post("/v1/profiles/p/compile", headers=h, json={"provider_ids": ["local_process"]})
        self.assertTrue(r.json()["providers"][0]["compatible"])

        view = client.get("/v1/providers", headers=h).json()["providers"]
        day = next(p for p in view if p["id"] == "daytona")["execution_differences"]
        self.assertEqual(day["effective_limits"]["max_vcpu"], 4)
        text = json.dumps(view)
        for hidden in ("DAYTONA_API_KEY", "app.daytona.io", "active_sandboxes"):
            self.assertNotIn(hidden, text)


    def test_stdio_server_uses_shared_control_plane_db(self):
        import io
        import tempfile
        from boxrouter import mcp_server

        def run(db):
            lines = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
                "name": "run_in_sandbox", "arguments": {"command": "echo shared", "untrusted_code": False}}}) + "\n"
            out = io.StringIO()
            with patch.dict(os.environ, {"BOXROUTER_DB_PATH": db, "BOXROUTER_DATABASE_URL": "", "BOXROUTER_ENV": ""}), \
                    patch.object(sys, "stdin", io.StringIO(lines)), patch.object(sys, "stdout", out):
                mcp_server.run_stdio_server()
            return json.loads(out.getvalue())["result"]

        with tempfile.TemporaryDirectory() as tmp:
            db = os.path.join(tmp, "cp.db")
            self.assertTrue(run(db)["isError"])
            shared = BoxRouter(db_path=db, enable_ttl_reaper=False)
            try:
                _policy(shared, "default", EgressMode.UNRESTRICTED)
                res = run(db)
                self.assertFalse(res["isError"], res)
                self.assertIsNotNone(shared.store.get_sandbox(res["structuredContent"]["sandbox_id"]))
                _policy(shared, "default", EgressMode.DENY_ALL)
                self.assertTrue(run(db)["isError"])
            finally:
                shared.close()
        self.assertTrue(run(":memory:")["isError"])


class TestProfileAndCLI(_Base):
    def test_profile_constraints_reach_request(self):
        prof = EnvironmentProfile(profile_id="p", name="p", require_memory_snapshot=True, min_reliability=0.9,
                                  max_startup_latency_ms=500, max_cost_usd=2, expected_duration_sec=30,
                                  required_failure_recovery="restart", require_measured_capabilities=True)
        self.router.profiles.save_profile("default", prof)
        prof = self.router.profiles.get_profile("default", "p")
        req = self.router.profiles.to_sandbox_request(prof)
        self.assertTrue(req.require_snapshot_memory)
        self.assertTrue(req.require_measured_capabilities)
        self.assertEqual((req.min_reliability, req.max_startup_latency_ms, req.max_cost_usd,
                          req.expected_duration_sec, req.required_failure_recovery), (0.9, 500, 2, 30, "restart"))
        only_snap = EnvironmentProfile(profile_id="s", name="s", require_memory_snapshot=True)
        comp = self.router.profiles.compile_for_provider(only_snap, "local_process")
        self.assertFalse(comp.compatible)
        self.assertIn("snapshot_does_not_capture_memory", " ".join(comp.incompatibility_reasons))
        plain = EnvironmentProfile(profile_id="q", name="q")
        req = self.router.profiles.to_sandbox_request(plain, overrides={"require_memory_snapshot": True})
        self.assertTrue(req.require_snapshot_memory)

    def test_cli_flags(self):
        env = {"BOXROUTER_DB_PATH": ":memory:"}
        res = CliRunner().invoke(cli_main, ["route", "--region", "eu-west", "--strategy", "latency_first"], env=env)
        self.assertEqual(res.exit_code, 0, res.output)
        out = json.loads(res.output)
        self.assertIsNone(out["selected_provider"])
        self.assertEqual(out["strategy"], "latency_first")
        res = CliRunner().invoke(cli_main, ["providers", "--differences"], env=env)
        self.assertEqual(res.exit_code, 0, res.output)
        self.assertIn("execution_differences", json.loads(res.output)[0])

    def test_batch_uses_and_redacts_byok(self):
        secret = "tenant-byok-value-123"
        self.router.vault.put_provider_credential(tenant_id="t1", provider_id="daytona", api_key=secret)
        adapter = self.router._adapters["daytona"]
        seen = []

        def fake_batch(req, commands):
            seen.append(adapter.api_key)
            return [ExecResult(exit_code=0, stdout="k=" + adapter.api_key, stderr="", duration_ms=1.0, command=c)
                    for c in commands]

        adapter.submit_batch = fake_batch
        req = BatchRequest(groups=[BatchTaskGroup(task_type=TaskType.CI_BUILD_TEST, count=2, avg_active_sec=30,
                                                  allow_sandbox_reuse=False, allow_providers=["daytona"],
                                                  commands=["echo a", "echo b"])])
        res = self.router.execute_batch(req, use_warm_pool=False, tenant_id="t1")
        self.assertEqual(res.succeeded_commands, 2, res)
        self.assertTrue(seen and set(seen) == {secret})
        self.assertNotIn(secret, res.model_dump_json())

        def boom(req, commands):
            raise AdapterError("bad " + adapter.api_key)

        adapter.submit_batch = boom
        with self.assertRaises(AdapterError) as ctx:
            self.router._submit_batch_with_credentials("t1", "daytona", adapter, SandboxRequest(), ["x"])
        self.assertNotIn(secret, str(ctx.exception))


def _spec(pid):
    return ProviderRegistry().get_spec(pid)


class CommandExitException(Exception):
    def __init__(self, exit_code, stdout, stderr):
        super().__init__("exit")
        self.exit_code, self.stdout, self.stderr = exit_code, stdout, stderr


def _fake_e2b(log):
    class Cmds:
        def run(self, cmd, background=None, envs=None, timeout=60):
            if cmd == "false":
                raise CommandExitException(1, "", "nope")
            return types.SimpleNamespace(exit_code=0, stdout="ok", stderr="")

    class Files:
        def __init__(self):
            self.d = {}

        def write(self, path, data):
            if path == "bad":
                raise RuntimeError("write failed")
            self.d[path] = data

        def read(self, path, format="text"):
            assert format == "bytes"
            return bytearray(self.d[path])

    class Sandbox:
        def __init__(self, sandbox_id):
            self.sandbox_id, self.commands, self.files = sandbox_id, Cmds(), Files()

        @classmethod
        def create(cls, template=None, timeout=None, envs=None, api_key=None):
            log.append(("create", api_key))
            return cls("sb1")

        @classmethod
        def connect(cls, sandbox_id, timeout=None, api_key=None):
            log.append(("connect", sandbox_id, api_key))
            return cls(sandbox_id)

        def pause(self, *a, **k):
            log.append(("pause",))

        def kill(self, **k):
            log.append(("kill", self if isinstance(self, str) else self.sandbox_id))

    return types.SimpleNamespace(Sandbox=Sandbox)


def _fake_daytona(log):
    class Params:
        model_fields = {k: None for k in ("env_vars", "auto_stop_interval", "image", "resources")}

        def __init__(self, **kw):
            self.kw = kw

    class Snap(Params):
        pass

    class Img(Params):
        pass

    class FS:
        def __init__(self):
            self.d = {}

        def upload_file(self, src, dst):
            assert isinstance(src, bytes) and isinstance(dst, str)
            self.d[dst] = src

        def download_file(self, remote_path):
            return self.d[remote_path]

    class Proc:
        def exec(self, command, cwd=None, env=None, timeout=None):
            log.append(("exec", env, timeout))
            return types.SimpleNamespace(exit_code=0, result="ok")

    def box():
        return types.SimpleNamespace(id="d1", fs=FS(), process=Proc())

    class Daytona:
        def __init__(self, cfg):
            log.append(("client", cfg["api_key"]))

        def create(self, params=None):
            log.append(("create", type(params).__name__, params.kw))
            return box()

        def get(self, sid):
            log.append(("get", sid))
            return box()

        def stop(self, s):
            log.append(("stop",))

        def start(self, s):
            log.append(("start",))

        def delete(self, s):
            log.append(("delete",))

    return types.SimpleNamespace(Daytona=Daytona, DaytonaConfig=dict, CreateSandboxFromSnapshotParams=Snap,
                                 CreateSandboxFromImageParams=Img, Resources=dict)


def _fake_modal(log):
    store = {}

    class FS:
        def write_bytes(self, data, remote_path):
            assert remote_path.startswith("/")
            store[remote_path] = data

        def read_bytes(self, remote_path):
            return store[remote_path]

    def proc(out):
        return types.SimpleNamespace(stdout=types.SimpleNamespace(read=lambda: out),
                                     stderr=types.SimpleNamespace(read=lambda: ""), wait=lambda: 0)

    class Sandbox:
        object_id = "m1"
        filesystem = FS()

        @staticmethod
        def create(*args, app=None, image=None, env=None, timeout=300, gpu=None, cpu=None, memory=None, client=None):
            log.append(("create", {"client": client, "env": env, "gpu": gpu, "cpu": cpu}))
            return Sandbox()

        @classmethod
        def from_id(cls, sandbox_id, client=None):
            log.append(("from_id", client))
            return cls()

        def exec(self, *args, timeout=None, env=None):
            if args == ("pwd",):
                return proc("/work\n")
            log.append(("exec", timeout, env))
            return proc("ok")

        def terminate(self):
            log.append(("terminate",))

    def lookup(name, *, client=None, create_if_missing=False):
        log.append(("lookup", client))
        return "app"

    mod = types.SimpleNamespace(
        Sandbox=Sandbox, App=types.SimpleNamespace(lookup=lookup),
        Image=types.SimpleNamespace(from_registry=lambda tag: tag),
        Client=types.SimpleNamespace(from_credentials=lambda i, s: (i, s)),
    )
    return mod, store


class TestCloudSDKDispatch(unittest.TestCase):
    def setUp(self):
        env = patch.dict(os.environ, NO_KEYS)
        env.start()
        self.addCleanup(env.stop)
        self.log = []

    def test_e2b_v2(self):
        with patch.dict(sys.modules, {"e2b": _fake_e2b(self.log)}), bind_byok_credentials("e2b", "k"):
            a = E2BAdapter(_spec("e2b"))
            sid = a.spawn(SandboxRequest(files={"f": "x"}))
            self.assertEqual(a.download_file(sid, "f"), b"x")
            res = a.exec(sid, "false")
            self.assertEqual((res.exit_code, res.stderr), (1, "nope"))
            a.pause(sid)
            a.resume(sid)
            self.assertIn(("connect", "sb1", "k"), self.log)
            other = E2BAdapter(_spec("e2b"))
            self.assertEqual(other.exec(sid, "true").stdout, "ok")
            E2BAdapter(_spec("e2b")).terminate("sb2")
            self.assertIn(("kill", "sb2"), self.log)
            self.log.clear()
            with self.assertRaises(AdapterError):
                a.spawn(SandboxRequest(files={"bad": "x"}))
            self.assertIn(("kill", "sb1"), self.log)

    def test_file_access_does_not_implicitly_resume_e2b(self):
        with patch.dict(sys.modules, {"e2b": _fake_e2b(self.log)}), patch.dict(os.environ, {"E2B_API_KEY": "k"}):
            r = BoxRouter(allow_simulated_cloud=False, enable_ttl_reaper=False)
            self.addCleanup(r.close)
            box = r.spawn(SandboxRequest(allow_providers=["e2b"]))
            box.pause()
            r.register_adapter("e2b", E2BAdapter(r.registry.get_spec("e2b")))
            with self.assertRaises(AdapterError):
                box.download_file("f")
            self.assertFalse(any(e[0] == "connect" for e in self.log))

    def test_daytona(self):
        with patch.dict(sys.modules, {"daytona_sdk": None, "daytona": _fake_daytona(self.log)}), bind_byok_credentials("daytona", "k"):
            a = DaytonaAdapter(_spec("daytona"))
            sid = a.spawn(SandboxRequest(files={"f": "x"}, env_vars={"A": "1"}, timeout_sec=90))
            self.assertIn(("create", "Snap", {"auto_stop_interval": 2, "env_vars": {"A": "1"}}), self.log)
            self.assertEqual(a.download_file(sid, "f"), b"x")
            a.exec(sid, "true", timeout_sec=7, env_vars={"B": "2"})
            self.assertIn(("exec", {"B": "2"}, 7), self.log)
            a.pause(sid)
            a.resume(sid)
            a.terminate(sid)
            self.assertIn(("delete",), self.log)
            DaytonaAdapter(_spec("daytona")).exec(sid, "true")
            self.assertIn(("get", "d1"), self.log)
            a.spawn(SandboxRequest(image="ubuntu:24.04", vcpu=2, ram_gb=1.5))
            self.assertEqual(self.log[-1][1], "Img")
            self.assertEqual(self.log[-1][2]["resources"], {"cpu": 2, "memory": 2})

    def test_modal_byok_and_filesystem(self):
        mod, store = _fake_modal(self.log)
        env = {"MODAL_TOKEN_ID": "op-id", "MODAL_TOKEN_SECRET": "op-secret"}
        with patch.dict(sys.modules, {"modal": mod}), patch.dict(os.environ, env):
            a = ModalAdapter(_spec("modal"))
            with bind_byok_credentials("modal", "t-id", "t-secret"):
                sid = a.spawn(SandboxRequest(vcpu=4, gpu="any", env_vars={"A": "1"}, files={"f": "x"}))
                self.assertIn(("lookup", ("t-id", "t-secret")), self.log)
                self.assertIn(("create", {"client": ("t-id", "t-secret"), "env": {"A": "1"}, "gpu": "T4",
                                          "cpu": 2.0}), self.log)
                self.assertEqual(store, {"/work/f": b"x"})
                self.assertEqual(a.download_file(sid, "f"), b"x")
                a.exec(sid, "true", timeout_sec=9, env_vars={"B": "2"})
                self.assertIn(("exec", 9, {"B": "2"}), self.log)
                ModalAdapter(_spec("modal")).terminate(sid)
                self.assertIn(("from_id", ("t-id", "t-secret")), self.log)
            self.log.clear()
            with bind_byok_credentials("modal", "t-id"):
                self.assertEqual(a.api_secret, "")
                with self.assertRaises(AdapterError):
                    a.spawn(SandboxRequest())
            self.assertEqual(self.log, [])


class TestInstalledSDKSignatures(unittest.TestCase):
    """Checks the calls above against real SDKs when they are installed (no network)."""

    def _mod(self, *names):
        import importlib
        import warnings
        for n in names:
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    return importlib.import_module(n)
            except ImportError:
                continue
        self.skipTest(f"{names[0]} SDK not installed")

    def test_e2b(self):
        e2b = self._mod("e2b")
        inspect.signature(e2b.Sandbox.create).bind(template="base", timeout=60, envs=None, api_key="k")
        self.assertTrue(callable(e2b.Sandbox.connect))
        self.assertTrue(callable(getattr(e2b.Sandbox, "pause", None) or e2b.Sandbox.beta_pause))
        self.assertTrue(issubclass(e2b.CommandExitException, Exception))
        from e2b.sandbox_sync.commands.command import Commands
        from e2b.sandbox_sync.filesystem.filesystem import Filesystem
        inspect.signature(Commands.run).bind(None, "true", timeout=5, envs=None)
        inspect.signature(Filesystem.read).bind(None, "f", format="bytes")
        inspect.signature(Filesystem.write).bind(None, "f", b"x")
        for name in ("connect", "kill", "pause"):
            variant = inspect.getattr_static(e2b.Sandbox, name, None)
            cls_name = getattr(variant, "class_method_name", None)
            if cls_name:
                inspect.signature(getattr(e2b.Sandbox, cls_name)).bind("id", api_key="k")

    def test_daytona(self):
        mod = self._mod("daytona_sdk", "daytona")
        a = DaytonaAdapter(_spec("daytona"))
        p = a._create_params(mod, SandboxRequest(env_vars={"A": "1"}))
        self.assertEqual(p.env_vars, {"A": "1"})
        p = a._create_params(mod, SandboxRequest(image="ubuntu:24.04", vcpu=2, ram_gb=4))
        self.assertEqual(p.resources.cpu, 2)
        self.assertTrue(callable(mod.Daytona.delete) and callable(mod.Daytona.get))
        self.assertEqual(mod.DaytonaConfig(api_key="k").api_key, "k")
        import importlib
        fs = importlib.import_module(mod.__name__ + "._sync.filesystem").FileSystem
        proc = importlib.import_module(mod.__name__ + "._sync.process").Process
        self.assertEqual(list(inspect.signature(fs.upload_file).parameters)[1:3], ["src", "dst"])
        inspect.signature(proc.exec).bind(None, "true", timeout=5, env={"A": "1"})
        for name in ("stop", "start", "delete"):
            inspect.signature(getattr(mod.Daytona, name)).bind(None, object())

    def test_modal(self):
        mod = self._mod("modal")
        a = ModalAdapter(_spec("modal"))
        with bind_byok_credentials("modal", "ak-x", "as-y"), \
                patch.object(mod.Client, "from_credentials", lambda i, s: (i, s)):
            self.assertEqual(a._client_kwargs(mod, mod.App.lookup, mod.Sandbox.create), {"client": ("ak-x", "as-y")})
        self.assertTrue(a._env_kwargs(mod, mod.Sandbox.create, {"A": "1"}))
        self.assertTrue(a._env_kwargs(mod, mod.Sandbox.exec, {"A": "1"}))
        self.assertIn("timeout", inspect.signature(mod.Sandbox.exec).parameters)
        self.assertIn("client", inspect.signature(mod.Sandbox.from_id).parameters)
        inspect.signature(mod.Sandbox.create).bind(app=None, image=None, cpu=1.0, memory=1024, gpu=None, timeout=60)
        self.assertTrue({"token_id", "token_secret"} <= set(inspect.signature(mod.Client.from_credentials).parameters))
        prop = inspect.getattr_static(mod.Sandbox, "filesystem", None)
        if isinstance(prop, property):
            classes = [o for o in vars(inspect.getmodule(prop.fget)).values()
                       if inspect.isclass(o) and hasattr(o, "write_bytes")]
            self.assertTrue(classes)
            inspect.signature(classes[0].write_bytes).bind(None, data=b"x", remote_path="/f")
            inspect.signature(classes[0].read_bytes).bind(None, remote_path="/f")
