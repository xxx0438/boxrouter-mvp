"""Mocked adapter coverage. No provider account is contacted."""
from __future__ import annotations

import os
import sys
import types
import unittest
from unittest.mock import patch

import httpx

from boxrouter.adapters.base import AdapterError
from boxrouter.adapters.cloud import DaytonaAdapter, E2BAdapter, ModalAdapter
from boxrouter.adapters.remote import (
    BeamAdapter,
    BlaxelAdapter,
    FlySpritesAdapter,
    KoyebAdapter,
    MorphAdapter,
    RizaAdapter,
    VercelSandboxAdapter,
)
from boxrouter.models import ProviderSpec, SandboxRequest
from boxrouter.registry import ProviderRegistry


def _spec(pid: str) -> ProviderSpec:
    return ProviderRegistry().get_spec(pid)


class _Resp:
    def __init__(self, status=200, payload=None, content=None, headers=None):
        self.status_code = status
        self._payload = payload if payload is not None else {}
        self.content = content if content is not None else (b"{}" if payload is not None else b"")
        self.headers = headers or {"content-type": "application/json"}
        self.text = self.content.decode() if isinstance(self.content, (bytes, bytearray)) else str(self.content)

    def json(self):
        return self._payload

    def raise_for_status(self):
        if self.status_code >= 400:
            raise httpx.HTTPStatusError("err", request=httpx.Request("GET", "https://example.test"), response=self)


class TestDenyAllEgressMocks(unittest.TestCase):
    def test_e2b_deny_all_sets_and_reads_back(self):
        calls = []

        class Sandbox:
            sandbox_id = "sbx_e2b"

            @classmethod
            def create(cls, template=None, timeout=None, envs=None, api_key=None, allow_internet_access=None):
                calls.append(allow_internet_access)
                return cls()

            def get_info(self):
                return types.SimpleNamespace(allow_internet_access=False)

            def kill(self):
                calls.append("kill")

        req = SandboxRequest(untrusted_code=True, metadata={"boxrouter_egress_mode": "deny_all"})
        with patch.dict(sys.modules, {"e2b": types.SimpleNamespace(Sandbox=Sandbox)}), patch.dict(os.environ, {"E2B_API_KEY": "k"}):
            sid = E2BAdapter(_spec("e2b")).spawn(req)
        self.assertEqual(sid, "sbx_e2b")
        self.assertEqual(calls, [False])

    def test_e2b_deny_all_fails_closed_when_not_confirmed(self):
        killed = []

        class Sandbox:
            sandbox_id = "sbx_open"

            @classmethod
            def create(cls, **kwargs):
                return cls()

            def get_info(self):
                return types.SimpleNamespace(allow_internet_access=True)

            def kill(self):
                killed.append(True)

        req = SandboxRequest(untrusted_code=True, metadata={"boxrouter_egress_mode": "deny_all"})
        with patch.dict(sys.modules, {"e2b": types.SimpleNamespace(Sandbox=Sandbox)}), patch.dict(os.environ, {"E2B_API_KEY": "k"}):
            with self.assertRaises(AdapterError) as ctx:
                E2BAdapter(_spec("e2b")).spawn(req)
        self.assertIn("Deny-all egress could not be confirmed", str(ctx.exception))
        self.assertTrue(killed)

    def test_e2b_allowlist_is_rejected(self):
        req = SandboxRequest(metadata={"boxrouter_egress_mode": "allowlist"})
        with patch.dict(os.environ, {"E2B_API_KEY": "k"}):
            with self.assertRaises(AdapterError) as ctx:
                E2BAdapter(_spec("e2b")).spawn(req)
        self.assertIn("allowlist", str(ctx.exception))

    def test_modal_deny_all_passes_block_network(self):
        seen = {}

        class Sandbox:
            object_id = "m-deny"
            block_network = True

            @staticmethod
            def create(**kwargs):
                seen.update(kwargs)
                return Sandbox()

            def terminate(self):
                seen["terminated"] = True

        mod = types.SimpleNamespace(
            Sandbox=Sandbox,
            App=types.SimpleNamespace(lookup=lambda *a, **k: "app"),
            Image=types.SimpleNamespace(from_registry=lambda tag: tag),
        )
        req = SandboxRequest(untrusted_code=True, metadata={"boxrouter_egress_mode": "deny_all"})
        env = {"MODAL_TOKEN_ID": "id", "MODAL_TOKEN_SECRET": "sec"}
        with patch.dict(sys.modules, {"modal": mod}), patch.dict(os.environ, env):
            sid = ModalAdapter(_spec("modal")).spawn(req)
        self.assertEqual(sid, "m-deny")
        self.assertTrue(seen.get("block_network"))

    def test_missing_key_names_the_variable(self):
        with patch.dict(os.environ, {"VERCEL_TOKEN": ""}):
            with self.assertRaises(AdapterError) as ctx:
                VercelSandboxAdapter(_spec("vercel")).spawn(SandboxRequest())
        self.assertIn("VERCEL_TOKEN", str(ctx.exception))


class TestRemoteAdaptersMock(unittest.TestCase):
    def test_vercel_lifecycle_and_deny_all(self):
        def fake(method, url, **kwargs):
            if method == "POST" and url.endswith("/v2/sandboxes"):
                self.assertEqual(kwargs["json"]["networkPolicy"], "deny-all")
                return _Resp(payload={"session": {"id": "sess1", "networkPolicy": "deny-all"}})
            if method == "POST" and url.endswith("/cmd"):
                return _Resp(payload={"command": {"exitCode": 0, "stdout": "ok", "stderr": ""}})
            if method == "POST" and url.endswith("/fs/read"):
                return _Resp(content=b"file", headers={"content-type": "application/octet-stream"})
            if method == "POST" and url.endswith("/stop"):
                return _Resp(payload={})
            return _Resp(status=404, payload={})

        adapter = VercelSandboxAdapter(_spec("vercel"))
        req = SandboxRequest(untrusted_code=True, metadata={"boxrouter_egress_mode": "deny_all"})
        with patch.dict(os.environ, {"VERCEL_TOKEN": "tok"}), patch("httpx.request", side_effect=fake), patch("httpx.post", side_effect=lambda url, **k: fake("POST", url, **k)):
            sid = adapter.spawn(req)
            self.assertEqual(adapter.exec(sid, "true").stdout, "ok")
            adapter.upload_file(sid, "a.txt", b"file")
            self.assertEqual(adapter.download_file(sid, "a.txt"), b"file")
            adapter.terminate(sid)

    def test_riza_deny_all_does_not_enable_http(self):
        seen = {}

        def fake(method, url, **kwargs):
            seen["json"] = kwargs.get("json")
            return _Resp(payload={"exit_code": 0, "stdout": "hi", "stderr": ""})

        adapter = RizaAdapter(_spec("riza"))
        req = SandboxRequest(metadata={"boxrouter_egress_mode": "deny_all"}, files={"in.txt": "x"})
        with patch.dict(os.environ, {"RIZA_API_KEY": "tok"}), patch("httpx.request", side_effect=fake):
            sid = adapter.spawn(req)
            res = adapter.exec(sid, "echo hi")
            self.assertEqual(res.stdout, "hi")
            self.assertNotIn("http", seen["json"])
            adapter.terminate(sid)

    def test_blaxel_and_sprites_and_morph_errors(self):
        def boom(method, url, **kwargs):
            return _Resp(status=500, payload={"error": "no"})

        with patch.dict(os.environ, {"BL_API_KEY": "k", "SPRITES_TOKEN": "k", "MORPH_API_KEY": "k"}):
            with patch("httpx.request", side_effect=boom):
                with self.assertRaises(AdapterError):
                    BlaxelAdapter(_spec("blaxel")).spawn(SandboxRequest())
                with self.assertRaises(AdapterError):
                    FlySpritesAdapter(_spec("fly_sprites")).spawn(SandboxRequest())
                with self.assertRaises(AdapterError):
                    MorphAdapter(_spec("morph")).spawn(SandboxRequest())

    def test_beam_and_koyeb_require_sdk(self):
        with patch.dict(os.environ, {"BEAM_TOKEN": "k", "KOYEB_API_TOKEN": "k"}):
            with patch.dict(sys.modules, {"beam": None, "beta9": None, "koyeb": None}):
                with self.assertRaises(AdapterError) as beam:
                    BeamAdapter(_spec("beam")).spawn(SandboxRequest())
                with self.assertRaises(AdapterError) as koyeb:
                    KoyebAdapter(_spec("koyeb")).spawn(SandboxRequest())
        self.assertIn("Beam", str(beam.exception))
        self.assertIn("Koyeb", str(koyeb.exception))

    def test_daytona_v2_create_and_terminate_error(self):
        log = []

        class FS:
            def write_bytes(self, path, data):
                log.append(("write", path, data))

            def read_bytes(self, path):
                return b"z"

        class Sbx:
            id = "sbx_v2"
            fs = FS()

            def exec(self, command, timeout=None, env=None):
                return types.SimpleNamespace(exit_code=0, stdout="v2", stderr="")

        class V2:
            def create(self, image=None, **kw):
                log.append(("create", image, kw.get("network_policy")))
                return Sbx()

            def delete(self, sbx):
                raise RuntimeError("delete failed")

        class Root:
            def __init__(self, cfg):
                self.v2 = V2()

        mod = types.SimpleNamespace(Daytona=Root, DaytonaConfig=dict, DEFAULT_V2_API_URL="https://api.daytona.com")
        adapter = DaytonaAdapter(_spec("daytona"))
        req = SandboxRequest(untrusted_code=True, metadata={"boxrouter_egress_mode": "deny_all"})
        with patch.dict(sys.modules, {"daytona": mod, "daytona_sdk": None}), patch.dict(os.environ, {"DAYTONA_API_KEY": "k"}):
            with patch.object(adapter, "_daytona_deny_confirmed", return_value=True):
                sid = adapter.spawn(req)
            self.assertEqual(adapter.exec(sid, "true").stdout, "v2")
            adapter.upload_file(sid, "f", b"z")
            self.assertEqual(adapter.download_file(sid, "f"), b"z")
            with self.assertRaises(AdapterError) as ctx:
                adapter.terminate(sid)
        self.assertIn("terminate failed", str(ctx.exception))
        self.assertEqual(log[0][2], {"block_all": True})


class TestCatalogHonesty(unittest.TestCase):
    def test_egress_flag_only_on_enforcing_adapters(self):
        enforcing = {
            "e2b", "daytona", "modal", "vercel", "beam", "koyeb", "riza",
            "freestyle", "hopx", "superserve", "agent37", "instabox", "maritime",
            "tensorlake", "declaw", "novita", "microsandbox", "boxlite",
        }
        for spec in ProviderRegistry().list_specs(enabled_only=False):
            if spec.capabilities.supports_egress_policy:
                self.assertIn(spec.id, enforcing)
            self.assertFalse(spec.capabilities.supports_egress_allowlist)
