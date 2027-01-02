"""Mocked coverage for startup sandbox adapters. No provider is contacted."""
from __future__ import annotations

import os
import sys
import types
import unittest
from unittest.mock import patch

import httpx

from boxrouter.adapters.base import AdapterError
from boxrouter.adapters.startups import (
    Agent37Adapter,
    BoxliteAdapter,
    CodapiAdapter,
    DeclawAdapter,
    FreestyleAdapter,
    HopxAdapter,
    InstaboxAdapter,
    Judge0Adapter,
    MaritimeAdapter,
    MicrosandboxAdapter,
    NovitaSandboxAdapter,
    OrgoAdapter,
    PistonAdapter,
    SuperserveAdapter,
    TensorlakeAdapter,
)
from boxrouter.models import SandboxRequest
from boxrouter.registry import ProviderRegistry


def _spec(pid: str):
    return ProviderRegistry().get_spec(pid)


def _deny() -> SandboxRequest:
    return SandboxRequest(untrusted_code=True, metadata={"boxrouter_egress_mode": "deny_all"})


class _Resp:
    def __init__(self, status=200, payload=None, content=None):
        self.status_code = status
        self._payload = payload if payload is not None else {}
        if content is not None:
            self.content = content
        elif payload is not None:
            self.content = b"{}"
        else:
            self.content = b""
        raw = content is not None and payload is None
        self.headers = {"content-type": "application/octet-stream" if raw else "application/json"}
        self.text = ""

    def json(self):
        return self._payload

    def raise_for_status(self):
        if self.status_code >= 400:
            raise httpx.HTTPStatusError(
                "err", request=httpx.Request("GET", "https://example.test"), response=self
            )


class TestStartupAdapters(unittest.TestCase):
    def test_missing_key_names_the_env_var(self):
        with patch.dict(os.environ, {"FREESTYLE_API_KEY": ""}):
            with self.assertRaises(AdapterError) as ctx:
                FreestyleAdapter(_spec("freestyle")).spawn(SandboxRequest())
        self.assertIn("FREESTYLE_API_KEY", str(ctx.exception))

    def test_freestyle_lifecycle_and_deny_all(self):
        calls = []

        def fake(method, url, **kwargs):
            calls.append((method, url, kwargs.get("json")))
            if method == "POST" and url.endswith("/v5/vms"):
                return _Resp(payload={"id": "vm_1"})
            if method == "GET" and "firewall/rules" in url:
                return _Resp(payload={"rules": []})
            if method == "POST" and url.endswith("/exec-await"):
                return _Resp(payload={"statusCode": 0, "stdout": "ok", "stderr": ""})
            if method == "PUT" and "/fs/write" in url:
                return _Resp(status=204, payload=None, content=b"")
            if method == "GET" and "/fs/read" in url:
                return _Resp(content=b"hello", payload=None)
            if method == "DELETE":
                return _Resp(payload={})
            return _Resp(status=404, payload={"error": "no"})

        adapter = FreestyleAdapter(_spec("freestyle"))
        with patch.dict(os.environ, {"FREESTYLE_API_KEY": "k"}), patch("httpx.request", side_effect=fake):
            sid = adapter.spawn(_deny())
            self.assertEqual(sid, "vm_1")
            self.assertEqual(calls[0][2]["firewall"]["rules"], [])
            self.assertEqual(adapter.exec(sid, "echo ok").stdout, "ok")
            adapter.upload_file(sid, "/tmp/a.txt", b"hello")
            self.assertEqual(adapter.download_file(sid, "/tmp/a.txt"), b"hello")
            adapter.terminate(sid)

    def test_freestyle_deny_all_fails_closed(self):
        deleted = []

        def fake(method, url, **kwargs):
            if method == "POST" and url.endswith("/v5/vms"):
                return _Resp(payload={"id": "vm_open"})
            if method == "GET" and "firewall/rules" in url:
                return _Resp(payload={"rules": [{"action": "allow"}]})
            if method == "DELETE":
                deleted.append(url)
                return _Resp(payload={})
            return _Resp(payload={})

        adapter = FreestyleAdapter(_spec("freestyle"))
        with patch.dict(os.environ, {"FREESTYLE_API_KEY": "k"}), patch("httpx.request", side_effect=fake):
            with self.assertRaises(AdapterError) as ctx:
                adapter.spawn(_deny())
        self.assertIn("terminated", str(ctx.exception))
        self.assertTrue(deleted)

    def test_hopx_deny_all_reads_internet_access(self):
        def fake(method, url, **kwargs):
            if method == "POST" and url.endswith("/v1/sandboxes"):
                self.assertIs(kwargs["json"]["internet_access"], False)
                return _Resp(payload={
                    "id": "sb_1",
                    "public_host": "https://sb_1.hopx.dev",
                    "auth_token": "jwt",
                    "internet_access": False,
                })
            if method == "GET" and url.endswith("/v1/sandboxes/sb_1"):
                return _Resp(payload={"internet_access": False, "public_host": "https://sb_1.hopx.dev", "auth_token": "jwt"})
            if method == "POST" and url.endswith("/commands/run"):
                return _Resp(payload={"stdout": "hi", "stderr": "", "exit_code": 0})
            if method == "POST" and url.endswith("/files/write"):
                return _Resp(payload={})
            if method == "GET" and "/files/download" in url:
                return _Resp(content=b"data", payload=None)
            if method == "DELETE":
                return _Resp(payload={"status": "deleted"})
            return _Resp(status=500, payload={})

        adapter = HopxAdapter(_spec("hopx"))
        with patch.dict(os.environ, {"HOPX_API_KEY": "k"}), patch("httpx.request", side_effect=fake):
            sid = adapter.spawn(_deny())
            self.assertEqual(adapter.exec(sid, "echo hi").stdout, "hi")
            adapter.upload_file(sid, "/workspace/a.txt", b"data")
            self.assertEqual(adapter.download_file(sid, "/workspace/a.txt"), b"data")
            adapter.terminate(sid)

    def test_superserve_and_agent37_and_instabox_deny(self):
        def superserve(method, url, **kwargs):
            if method == "POST" and url.endswith("/sandboxes"):
                self.assertEqual(kwargs["json"]["network"]["deny_out"], ["0.0.0.0/0"])
                return _Resp(payload={"id": "ss1", "access_token": "tok"})
            if method == "GET" and url.endswith("/sandboxes/ss1"):
                return _Resp(payload={"network": {"deny_out": ["0.0.0.0/0"], "allow_out": []}, "access_token": "tok"})
            if method == "POST" and url.endswith("/exec"):
                return _Resp(payload={"stdout": "s", "stderr": "", "exitCode": 0})
            if method == "DELETE":
                return _Resp(payload={})
            return _Resp(payload={})

        with patch.dict(os.environ, {"SUPERSERVE_API_KEY": "k"}), patch("httpx.request", side_effect=superserve):
            adapter = SuperserveAdapter(_spec("superserve"))
            sid = adapter.spawn(_deny())
            self.assertEqual(adapter.exec(sid, "true").stdout, "s")
            adapter.terminate(sid)

        def agent37(method, url, **kwargs):
            if method == "POST" and url.endswith("/v1/instances"):
                self.assertEqual(kwargs["json"]["network"], "deny-all")
                return _Resp(payload={"id": "a1", "network": "deny-all"})
            if method == "GET":
                return _Resp(payload={"id": "a1", "network": "deny-all"})
            if method == "POST" and url.endswith("/exec"):
                return _Resp(payload={"stdout": "YQ==", "stderr": "", "exit_code": 0})
            if method == "DELETE":
                return _Resp(payload={"deleted": True})
            return _Resp(payload={})

        with patch.dict(os.environ, {"AGENT37_API_KEY": "k"}), patch("httpx.request", side_effect=agent37):
            adapter = Agent37Adapter(_spec("agent37"))
            sid = adapter.spawn(_deny())
            adapter.terminate(sid)

        def instabox(method, url, **kwargs):
            if method == "POST" and url.endswith("/v1/machines"):
                policy = kwargs["json"]["networkPolicy"]
                self.assertEqual(policy["outbound"], "restricted")
                self.assertEqual(policy["allowDomains"], [])
                return _Resp(payload={"id": "op1", "machineId": "m_1", "state": "succeeded"})
            if method == "GET" and "/v1/machines/m_1" in url:
                return _Resp(payload={"networkPolicy": {"outbound": "restricted", "allowDomains": [], "allowCidrs": []}})
            if method == "POST" and url.endswith("/exec"):
                return _Resp(payload={"stdout": "i", "stderr": "", "exitCode": 0})
            if method == "DELETE":
                return _Resp(payload={"id": "op2", "state": "succeeded"})
            return _Resp(payload={})

        with patch.dict(os.environ, {"INSTABOX_API_KEY": "k"}), patch("httpx.request", side_effect=instabox):
            adapter = InstaboxAdapter(_spec("instabox"))
            sid = adapter.spawn(_deny())
            self.assertEqual(adapter.exec(sid, "true").stdout, "i")
            adapter.terminate(sid)

    def test_maritime_requires_active_none(self):
        def fake(method, url, **kwargs):
            if method == "POST" and url.endswith("/api/sandboxes/ephemeral"):
                self.assertEqual(kwargs["json"]["network"]["internet"]["mode"], "none")
                return _Resp(payload={
                    "id": "sbx-1",
                    "dataPlaneUrl": "https://plane.test/v1",
                    "secret": "sec",
                })
            if method == "GET" and "/network/workloads/sandbox/" in url:
                return _Resp(payload={"internet": {"mode": "none"}, "enforcement": "active"})
            if method == "POST" and url.endswith("/commands"):
                return _Resp(payload={"stdout": "m", "stderr": "", "exitCode": 0})
            if method == "DELETE":
                return _Resp(payload={})
            return _Resp(payload={})

        adapter = MaritimeAdapter(_spec("maritime"))
        with patch.dict(os.environ, {"MARITIME_API_KEY": "k"}), patch("httpx.request", side_effect=fake):
            sid = adapter.spawn(_deny())
            self.assertEqual(adapter.exec(sid, "true").stdout, "m")
            adapter.terminate(sid)

    def test_maritime_pending_enforcement_fails_closed(self):
        deleted = []

        def fake(method, url, **kwargs):
            if method == "POST" and url.endswith("/api/sandboxes/ephemeral"):
                return _Resp(payload={"id": "sbx-2", "dataPlaneUrl": "https://plane.test/v1", "secret": "sec"})
            if method == "GET" and "/network/workloads/" in url:
                return _Resp(payload={"internet": {"mode": "none"}, "enforcement": "pending"})
            if method == "DELETE":
                deleted.append(url)
                return _Resp(payload={})
            return _Resp(payload={})

        with patch.dict(os.environ, {"MARITIME_API_KEY": "k"}), patch("httpx.request", side_effect=fake):
            with self.assertRaises(AdapterError):
                MaritimeAdapter(_spec("maritime")).spawn(_deny())
        self.assertTrue(deleted)

    def test_tensorlake_deny_and_sse_exec(self):
        sse = (
            'data: {"handle":1,"pid":2,"started_at":1}\n'
            'data: {"line":"hello","stream":"stdout"}\n'
            'data: {"exit_code":0}\n'
        )

        def fake(method, url, **kwargs):
            if method == "POST" and url.endswith("/sandboxes"):
                self.assertIs(kwargs["json"]["network"]["allow_internet_access"], False)
                return _Resp(payload={"id": "tl1"})
            if method == "GET" and url.endswith("/sandboxes/tl1"):
                return _Resp(payload={"network_policy": {"allow_internet_access": False, "allow_out": []}})
            if method == "POST" and url.endswith("/processes/run"):
                return _Resp(content=sse.encode(), payload=None)
            if method == "DELETE":
                return _Resp(payload={})
            return _Resp(payload={})

        adapter = TensorlakeAdapter(_spec("tensorlake"))
        with patch.dict(os.environ, {"TENSORLAKE_API_KEY": "k"}), patch("httpx.request", side_effect=fake):
            sid = adapter.spawn(_deny())
            self.assertEqual(adapter.exec(sid, "echo hello").stdout, "hello")
            adapter.terminate(sid)

    def test_declaw_http2_and_deny(self):
        class Client:
            def __init__(self, *a, **k):
                self.http2 = k.get("http2")

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def request(self, method, url, **kwargs):
                if method == "POST" and url.endswith("/sandboxes"):
                    return _Resp(payload={"sandbox_id": "sbx-d"})
                if method == "GET" and url.endswith("/sandboxes/sbx-d"):
                    return _Resp(payload={"network": {"deny_out": ["0.0.0.0/0"], "allow_out": []}})
                if method == "POST" and url.endswith("/commands"):
                    return _Resp(payload={"stdout": "d", "stderr": "", "exit_code": 0})
                if method == "DELETE":
                    return _Resp(payload={"killed": True})
                return _Resp(payload={})

        with patch.dict(os.environ, {"DECLAW_API_KEY": "k"}):
            with self.assertRaises(AdapterError):
                DeclawAdapter(_spec("declaw")).spawn(_deny())
        adapter = DeclawAdapter(_spec("declaw").model_copy(deep=True))
        adapter.spec.enabled = True
        adapter.spec.capabilities.supports_egress_policy = True
        with patch.dict(os.environ, {"DECLAW_API_KEY": "k"}), patch("httpx.Client", Client):
            sid = adapter.spawn(_deny())
            self.assertEqual(adapter.exec(sid, "true").stdout, "d")
            adapter.terminate(sid)

    def test_novita_sdk_deny_all(self):
        killed = []

        class Sandbox:
            sandbox_id = "nv1"

            def get_info(self):
                return types.SimpleNamespace(allow_internet_access=False)

            def kill(self):
                killed.append("kill")

            class commands:
                @staticmethod
                def run(command, timeout=None, envs=None):
                    return types.SimpleNamespace(exit_code=0, stdout="n", stderr="")

            class files:
                @staticmethod
                def write(path, content):
                    return None

                @staticmethod
                def read(path):
                    return b"n"

        class NS:
            class sandbox:
                @staticmethod
                def create(template, **kwargs):
                    self_outer.assertIs(kwargs.get("allow_internet_access"), False)
                    return Sandbox()

        self_outer = self
        adapter = NovitaSandboxAdapter(_spec("novita"))
        with patch.dict(sys.modules, {"novita_sandbox": types.SimpleNamespace(Novita=lambda api_key=None: NS())}), patch.dict(os.environ, {"NOVITA_API_KEY": "k"}):
            sid = adapter.spawn(_deny())
            self.assertEqual(adapter.exec(sid, "true").stdout, "n")
            adapter.upload_file(sid, "/tmp/a", b"n")
            self.assertEqual(adapter.download_file(sid, "/tmp/a"), b"n")
            adapter.terminate(sid)
        self.assertEqual(killed, ["kill"])

    def test_boxlite_cloud_deny_all(self):
        def post(url, **kwargs):
            if url.endswith("/v1/boxes"):
                self.assertEqual(kwargs["json"]["network"]["outbound"]["mode"], "disabled")
                return _Resp(payload={"id": "bx1"})
            if url.endswith("/exec"):
                return _Resp(payload={"exit_code": 0, "stdout": "b", "stderr": ""})
            return _Resp(payload={})

        def get(url, **kwargs):
            return _Resp(payload={"network": {"outbound": {"mode": "disabled"}}})

        def delete(url, **kwargs):
            return _Resp(payload={})

        adapter = BoxliteAdapter(_spec("boxlite"))
        with patch.dict(os.environ, {"BOXLITE_API_KEY": "k"}), patch("httpx.post", side_effect=post), patch("httpx.get", side_effect=get), patch("httpx.delete", side_effect=delete):
            sid = adapter.spawn(_deny())
            self.assertEqual(adapter.exec(sid, "true").stdout, "b")
            adapter.terminate(sid)

    def test_orgo_rejects_allowlist_and_runs_bash(self):
        adapter = OrgoAdapter(_spec("orgo"))
        req = SandboxRequest(metadata={"boxrouter_egress_mode": "allowlist", "orgo_workspace_id": "ws"})
        with patch.dict(os.environ, {"ORGO_API_KEY": "k"}):
            with self.assertRaises(AdapterError) as ctx:
                adapter.spawn(req)
        self.assertIn("allowlist", str(ctx.exception).lower())

        def fake(method, url, **kwargs):
            if method == "POST" and url.endswith("/api/computers"):
                return _Resp(payload={"id": "c1"})
            if method == "POST" and url.endswith("/bash"):
                return _Resp(payload={"stdout": "o", "stderr": "", "exit_code": 0})
            if method == "DELETE":
                return _Resp(payload={})
            return _Resp(payload={})

        with patch.dict(os.environ, {"ORGO_API_KEY": "k", "ORGO_WORKSPACE_ID": "ws"}), patch("httpx.request", side_effect=fake):
            sid = adapter.spawn(SandboxRequest())
            self.assertEqual(adapter.exec(sid, "true").stdout, "o")
            adapter.terminate(sid)

    def test_judge0_and_piston_without_public_default_for_piston(self):
        def judge(method, url, **kwargs):
            return _Resp(payload={"stdout": "j\n", "stderr": None, "status": {"id": 3}})

        with patch("httpx.request", side_effect=judge):
            adapter = Judge0Adapter(_spec("judge0"))
            sid = adapter.spawn(SandboxRequest())
            self.assertEqual(adapter.exec(sid, "echo j").stdout, "j\n")
            adapter.terminate(sid)

        with patch.dict(os.environ, {"PISTON_URL": ""}):
            with self.assertRaises(AdapterError) as ctx:
                PistonAdapter(_spec("piston")).spawn(SandboxRequest())
        self.assertIn("PISTON_URL", str(ctx.exception))

    def test_codapi_piston_and_microsandbox_mocks(self):
        def codapi(method, url, **kwargs):
            return _Resp(payload={"ok": True, "stdout": "c\n", "stderr": ""})

        with patch("httpx.request", side_effect=codapi):
            adapter = CodapiAdapter(_spec("codapi"))
            sid = adapter.spawn(SandboxRequest())
            self.assertEqual(adapter.exec(sid, "echo c").stdout, "c\n")
            adapter.upload_file(sid, "note.txt", b"stored")
            self.assertEqual(adapter.download_file(sid, "note.txt"), b"stored")
            adapter.terminate(sid)

        def piston(method, url, **kwargs):
            return _Resp(payload={"run": {"code": 0, "stdout": "p\n", "stderr": ""}})

        with patch.dict(os.environ, {"PISTON_URL": "http://piston.test"}), patch("httpx.request", side_effect=piston):
            adapter = PistonAdapter(_spec("piston"))
            sid = adapter.spawn(SandboxRequest())
            self.assertEqual(adapter.exec(sid, "echo p").stdout, "p\n")
            adapter.terminate(sid)

        class Network:
            @staticmethod
            def none():
                return {"enabled": False}

        class Sandbox:
            id = "msb1"
            config = types.SimpleNamespace(network=types.SimpleNamespace(enabled=False))

            @classmethod
            async def create(cls, name, **kwargs):
                self_outer.assertEqual(kwargs["network"], {"enabled": False})
                return cls()

            async def exec(self, cmd, args=None, timeout=None, env=None):
                return types.SimpleNamespace(exit_code=0, stdout_text="m", stderr_text="")

            async def destroy(self):
                return None

        self_outer = self
        mod = types.SimpleNamespace(Sandbox=Sandbox, Network=Network)
        adapter = MicrosandboxAdapter(_spec("microsandbox"))
        with patch.dict(sys.modules, {"microsandbox": mod}), patch.dict(os.environ, {"MSB_BACKEND": "local"}):
            sid = adapter.spawn(_deny())
            self.assertEqual(adapter.exec(sid, "true").stdout, "m")
            adapter.terminate(sid)

    def test_http_error_maps_to_adapter_error(self):
        def fake(method, url, **kwargs):
            return _Resp(status=401, payload={"error": "no"})

        with patch.dict(os.environ, {"HOPX_API_KEY": "secret-key"}), patch("httpx.request", side_effect=fake):
            with self.assertRaises(AdapterError) as ctx:
                HopxAdapter(_spec("hopx")).spawn(SandboxRequest())
        self.assertNotIn("secret-key", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
