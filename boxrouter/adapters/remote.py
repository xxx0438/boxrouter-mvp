"""REST adapters for sandbox providers with a documented public HTTP API.

Each adapter lazy-imports nothing beyond httpx (already a runtime dependency).
Optional vendor SDKs are used only when installed. Credentials come from the
provider env var named in the catalog, or from a tenant BYOK binding.
"""
from __future__ import annotations

import base64
import time
import uuid
from typing import Any, Dict, Optional
from urllib.parse import quote

import httpx

from boxrouter.adapters.base import AdapterError
from boxrouter.adapters.cloud import BaseCloudAdapter
from boxrouter.adapters.egress import confirm_or_destroy, reject_allowlist, wants_allowlist, wants_deny_all
from boxrouter.models import ExecResult, SandboxRequest


def _raise_http(provider: str, op: str, exc: Exception) -> None:
    raise AdapterError(f"{provider} {op} failed: {exc}") from exc


class _Rest(BaseCloudAdapter):
    """Shared HTTP helpers. Subclasses implement the provider lifecycle."""

    def _bearer(self) -> Dict[str, str]:
        return {"Authorization": f"Bearer {self.api_key}", "Content-Type": "application/json"}

    def _json(self, method: str, url: str, **kwargs: Any) -> Any:
        try:
            r = httpx.request(method, url, headers=self._bearer(), timeout=kwargs.pop("timeout", 30.0), **kwargs)
            r.raise_for_status()
            if not r.content:
                return {}
            ctype = r.headers.get("content-type", "")
            if "json" in ctype or r.content[:1] in (b"{", b"["):
                return r.json()
            return r.content
        except httpx.HTTPError as exc:
            _raise_http(self.spec.id, method + " " + url, exc)

    def _guard_egress(self, request: SandboxRequest) -> bool:
        if wants_allowlist(request):
            reject_allowlist(self.spec.id)
        return wants_deny_all(request)

    def _missing_extra(self, name: str) -> None:
        if not self.api_key:
            return
        # Extra config is checked by subclasses.


class VercelSandboxAdapter(_Rest):
    """Vercel Sandbox REST API. Docs: https://vercel.com/docs/sandbox"""

    def spawn(self, request: SandboxRequest) -> str:
        if self._require_key_or_sim():
            return f"sim_vercel_{self._sim_spawn(request)}"
        deny = self._guard_egress(request)
        body: Dict[str, Any] = {
            "persistent": False,
            "runtime": "python3.13",
        }
        if deny:
            body["networkPolicy"] = "deny-all"
        if request.env_vars:
            body["env"] = dict(request.env_vars)
        project = (request.metadata or {}).get("vercel_project_id")
        import os
        project = project or os.environ.get("VERCEL_PROJECT_ID")
        if project:
            body["projectId"] = project
        data = self._json("POST", f"{self.endpoint}/v2/sandboxes", json=body, timeout=60.0)
        session = data.get("session") or data.get("sandbox") or data
        sid = session.get("id") or session.get("sessionId") or data.get("id")
        if not sid:
            raise AdapterError("Vercel sandbox create returned no session id")
        with self._lock:
            self._sdk_handles[sid] = session
        if deny:
            mode = None
            policy = session.get("networkPolicy") or session.get("network_policy") or {}
            if isinstance(policy, str):
                mode = policy
            elif isinstance(policy, dict):
                mode = policy.get("mode")
            if mode != "deny-all":
                # Read the session back; create responses are not always complete.
                got = self._json("GET", f"{self.endpoint}/v2/sandboxes/sessions/{sid}")
                sess = got.get("session") or got
                policy = sess.get("networkPolicy") or sess.get("network_policy") or {}
                mode = policy if isinstance(policy, str) else (policy.get("mode") if isinstance(policy, dict) else None)
            confirm_or_destroy(self, sid, mode == "deny-all", f"network policy read back as {mode!r}")
        self._upload_initial_files(sid, request)
        return sid

    def exec(self, provider_sandbox_id: str, command: str, timeout_sec: int = 120, env_vars: Optional[Dict[str, str]] = None) -> ExecResult:
        if provider_sandbox_id.startswith("sim_vercel_"):
            return self._get_sim().exec(provider_sandbox_id.removeprefix("sim_vercel_"), command, timeout_sec, env_vars)
        t0 = time.perf_counter()
        data = self._json(
            "POST",
            f"{self.endpoint}/v2/sandboxes/sessions/{provider_sandbox_id}/cmd",
            json={"command": "sh", "args": ["-c", command], "env": env_vars or {}, "wait": True, "timeout": timeout_sec * 1000},
            timeout=max(30.0, timeout_sec + 5),
        )
        cmd = data.get("command") or data
        return ExecResult(
            exit_code=int(cmd.get("exitCode") or cmd.get("exit_code") or 0),
            stdout=str(cmd.get("stdout") or ""),
            stderr=str(cmd.get("stderr") or ""),
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            command=command,
        )

    def upload_file(self, provider_sandbox_id: str, remote_path: str, content: bytes) -> None:
        if provider_sandbox_id.startswith("sim_vercel_"):
            return self._get_sim().upload_file(provider_sandbox_id.removeprefix("sim_vercel_"), remote_path, content)
        # The documented write API accepts a gzipped tarball. A single file is
        # written by asking the session shell to decode base64, which avoids a
        # tar dependency mismatch across Python versions.
        payload = base64.b64encode(content).decode("ascii")
        parent = remote_path.rsplit("/", 1)[0] if "/" in remote_path else "."
        script = (
            "python3 -c \"import base64,os,sys; p=sys.argv[1]; os.makedirs(os.path.dirname(p) or '.', exist_ok=True); "
            "open(p,'wb').write(base64.b64decode(sys.argv[2]))\" "
            f"{remote_path!s} {payload}"
        )
        # Paths with spaces are rejected rather than interpolated unsafely.
        if any(c in remote_path for c in " \t\n'\"\\"):
            raise AdapterError("Vercel file path contains unsupported characters")
        res = self.exec(provider_sandbox_id, script, timeout_sec=60)
        if res.exit_code != 0:
            raise AdapterError(f"Vercel file upload failed: {res.stderr or res.stdout}")

    def download_file(self, provider_sandbox_id: str, remote_path: str) -> bytes:
        if provider_sandbox_id.startswith("sim_vercel_"):
            return self._get_sim().download_file(provider_sandbox_id.removeprefix("sim_vercel_"), remote_path)
        try:
            r = httpx.post(
                f"{self.endpoint}/v2/sandboxes/sessions/{provider_sandbox_id}/fs/read",
                headers=self._bearer(),
                json={"path": remote_path},
                timeout=30.0,
            )
            r.raise_for_status()
            return r.content
        except httpx.HTTPError as exc:
            _raise_http(self.spec.id, "download", exc)
        return b""

    def terminate(self, provider_sandbox_id: str) -> None:
        if provider_sandbox_id.startswith("sim_vercel_"):
            self._get_sim().terminate(provider_sandbox_id.removeprefix("sim_vercel_"))
            return
        try:
            r = httpx.post(
                f"{self.endpoint}/v2/sandboxes/sessions/{provider_sandbox_id}/stop",
                headers=self._bearer(),
                timeout=20.0,
            )
            if r.status_code >= 400:
                r = httpx.delete(
                    f"{self.endpoint}/v2/sandboxes/sessions/{provider_sandbox_id}",
                    headers=self._bearer(),
                    timeout=20.0,
                )
            r.raise_for_status()
        except httpx.HTTPError as exc:
            _raise_http(self.spec.id, "terminate", exc)


class BlaxelAdapter(_Rest):
    """Blaxel sandbox REST API. Docs: https://docs.blaxel.ai/api-reference/compute/create-sandbox"""

    def spawn(self, request: SandboxRequest) -> str:
        if self._require_key_or_sim():
            return f"sim_blaxel_{self._sim_spawn(request)}"
        self._guard_egress(request)
        import os
        name = "bx" + uuid.uuid4().hex[:10]
        body = {
            "metadata": {"name": name},
            "spec": {
                "enabled": True,
                "runtime": {"image": request.metadata.get("blaxel_image", "blaxel/base-image:latest")},
            },
        }
        data = self._json("POST", f"{self.endpoint}/v0/sandboxes", json=body, timeout=60.0)
        meta = data.get("metadata") or {}
        sid = meta.get("name") or name
        status = data.get("status") or {}
        host = status.get("url") or status.get("endpoint")
        with self._lock:
            self._sdk_handles[sid] = {"host": host, "raw": data}
        self._upload_initial_files(sid, request)
        return sid

    def _host(self, sid: str) -> str:
        with self._lock:
            info = self._sdk_handles.get(sid) or {}
        host = info.get("host")
        if host:
            return str(host).rstrip("/")
        data = self._json("GET", f"{self.endpoint}/v0/sandboxes/{sid}")
        host = ((data.get("status") or {}).get("url")) or ""
        if not host:
            raise AdapterError(f"Blaxel sandbox '{sid}' has no runtime URL")
        return str(host).rstrip("/")

    def exec(self, provider_sandbox_id: str, command: str, timeout_sec: int = 120, env_vars: Optional[Dict[str, str]] = None) -> ExecResult:
        if provider_sandbox_id.startswith("sim_blaxel_"):
            return self._get_sim().exec(provider_sandbox_id.removeprefix("sim_blaxel_"), command, timeout_sec, env_vars)
        t0 = time.perf_counter()
        data = self._json(
            "POST",
            f"{self._host(provider_sandbox_id)}/process",
            json={"command": command, "waitForCompletion": True, "timeout": timeout_sec, "env": env_vars or {}},
            timeout=max(30.0, timeout_sec + 5),
        )
        return ExecResult(
            exit_code=int(data.get("exitCode") or 0),
            stdout=str(data.get("stdout") or ""),
            stderr=str(data.get("stderr") or ""),
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            command=command,
        )

    def upload_file(self, provider_sandbox_id: str, remote_path: str, content: bytes) -> None:
        if provider_sandbox_id.startswith("sim_blaxel_"):
            return self._get_sim().upload_file(provider_sandbox_id.removeprefix("sim_blaxel_"), remote_path, content)
        path = remote_path if remote_path.startswith("/") else "/" + remote_path
        self._json(
            "PUT",
            f"{self._host(provider_sandbox_id)}/filesystem/{quote(path, safe='')}",
            json={"content": content.decode("utf-8", "replace"), "isDirectory": False},
        )

    def download_file(self, provider_sandbox_id: str, remote_path: str) -> bytes:
        if provider_sandbox_id.startswith("sim_blaxel_"):
            return self._get_sim().download_file(provider_sandbox_id.removeprefix("sim_blaxel_"), remote_path)
        path = remote_path if remote_path.startswith("/") else "/" + remote_path
        data = self._json("GET", f"{self._host(provider_sandbox_id)}/filesystem/{quote(path, safe='')}")
        if isinstance(data, (bytes, bytearray)):
            return bytes(data)
        if isinstance(data, dict):
            return str(data.get("content") or "").encode("utf-8")
        return str(data).encode("utf-8")

    def terminate(self, provider_sandbox_id: str) -> None:
        if provider_sandbox_id.startswith("sim_blaxel_"):
            self._get_sim().terminate(provider_sandbox_id.removeprefix("sim_blaxel_"))
            return
        try:
            r = httpx.delete(f"{self.endpoint}/v0/sandboxes/{provider_sandbox_id}", headers=self._bearer(), timeout=20.0)
            r.raise_for_status()
        except httpx.HTTPError as exc:
            _raise_http(self.spec.id, "terminate", exc)


class FlySpritesAdapter(_Rest):
    """Fly.io Sprites REST API. Docs: https://docs.fly.io/sprites/api/2026-12-01/sprites/create-a-sprite"""

    def _headers(self) -> Dict[str, str]:
        h = self._bearer()
        h["Sprites-Api-Version"] = "2026-12-01"
        return h

    def _json(self, method: str, url: str, **kwargs: Any) -> Any:
        try:
            r = httpx.request(method, url, headers=self._headers(), timeout=kwargs.pop("timeout", 30.0), **kwargs)
            r.raise_for_status()
            if not r.content:
                return {}
            if "json" in r.headers.get("content-type", "") or r.content[:1] in (b"{", b"["):
                return r.json()
            return r.content
        except httpx.HTTPError as exc:
            _raise_http(self.spec.id, method, exc)

    def spawn(self, request: SandboxRequest) -> str:
        if self._require_key_or_sim():
            return f"sim_sprites_{self._sim_spawn(request)}"
        self._guard_egress(request)
        name = "br" + uuid.uuid4().hex[:12]
        self._json("POST", f"{self.endpoint}/v1/sprites", json={"name": name, "start": True}, timeout=120.0)
        self._upload_initial_files(name, request)
        return name

    def exec(self, provider_sandbox_id: str, command: str, timeout_sec: int = 120, env_vars: Optional[Dict[str, str]] = None) -> ExecResult:
        if provider_sandbox_id.startswith("sim_sprites_"):
            return self._get_sim().exec(provider_sandbox_id.removeprefix("sim_sprites_"), command, timeout_sec, env_vars)
        t0 = time.perf_counter()
        data = self._json(
            "POST",
            f"{self.endpoint}/v1/sprites/{provider_sandbox_id}/exec",
            json={
                "command": command,
                "env": env_vars or {},
                "timeout_ms": min(600000, max(1000, timeout_sec * 1000)),
                "stream": False,
            },
            timeout=max(30.0, timeout_sec + 5),
        )
        # Non-stream JSON or the final exec event.
        if isinstance(data, dict):
            return ExecResult(
                exit_code=int(data.get("exit_status") or data.get("exitCode") or 0),
                stdout=str(data.get("stdout") or ""),
                stderr=str(data.get("stderr") or ""),
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                command=command,
            )
        text = data.decode("utf-8", "replace") if isinstance(data, (bytes, bytearray)) else str(data)
        return ExecResult(exit_code=0, stdout=text, stderr="", duration_ms=round((time.perf_counter() - t0) * 1000.0, 2), command=command)

    def upload_file(self, provider_sandbox_id: str, remote_path: str, content: bytes) -> None:
        if provider_sandbox_id.startswith("sim_sprites_"):
            return self._get_sim().upload_file(provider_sandbox_id.removeprefix("sim_sprites_"), remote_path, content)
        if any(c in remote_path for c in " \t\n'\"\\"):
            raise AdapterError("Fly Sprites file path contains unsupported characters")
        payload = base64.b64encode(content).decode("ascii")
        res = self.exec(
            provider_sandbox_id,
            "python3 -c \"import base64,os,sys; p=sys.argv[1]; os.makedirs(os.path.dirname(p) or '.', exist_ok=True); open(p,'wb').write(base64.b64decode(sys.argv[2]))\" "
            + remote_path + " " + payload,
        )
        if res.exit_code != 0:
            raise AdapterError(f"Fly Sprites upload failed: {res.stderr or res.stdout}")

    def download_file(self, provider_sandbox_id: str, remote_path: str) -> bytes:
        if provider_sandbox_id.startswith("sim_sprites_"):
            return self._get_sim().download_file(provider_sandbox_id.removeprefix("sim_sprites_"), remote_path)
        if any(c in remote_path for c in " \t\n'\"\\"):
            raise AdapterError("Fly Sprites file path contains unsupported characters")
        res = self.exec(provider_sandbox_id, "python3 -c \"import sys; sys.stdout.buffer.write(open(sys.argv[1],'rb').read())\" " + remote_path)
        if res.exit_code != 0:
            raise AdapterError(f"Fly Sprites download failed: {res.stderr}")
        return res.stdout.encode("utf-8")

    def terminate(self, provider_sandbox_id: str) -> None:
        if provider_sandbox_id.startswith("sim_sprites_"):
            self._get_sim().terminate(provider_sandbox_id.removeprefix("sim_sprites_"))
            return
        try:
            r = httpx.delete(f"{self.endpoint}/v1/sprites/{provider_sandbox_id}", headers=self._headers(), timeout=20.0)
            r.raise_for_status()
        except httpx.HTTPError as exc:
            _raise_http(self.spec.id, "terminate", exc)


class MorphAdapter(_Rest):
    """Morph Cloud instances. Docs: https://cloud.morph.so/docs/api-reference"""

    def spawn(self, request: SandboxRequest) -> str:
        if self._require_key_or_sim():
            return f"sim_morph_{self._sim_spawn(request)}"
        self._guard_egress(request)
        snap = self._json(
            "POST",
            f"{self.endpoint}/snapshot",
            json={
                "image_id": request.metadata.get("morph_image_id", "morphvm-minimal"),
                "vcpus": request.vcpu,
                "memory": int(request.ram_gb * 1024),
                "disk_size": 10000,
            },
            timeout=120.0,
        )
        snap_id = snap.get("id")
        if not snap_id:
            raise AdapterError("Morph snapshot create returned no id")
        inst = self._json(
            "POST",
            f"{self.endpoint}/instance",
            json={"snapshot_id": snap_id, "ttl_seconds": max(60, request.timeout_sec), "ttl_action": "stop"},
            timeout=120.0,
        )
        sid = inst.get("id")
        if not sid:
            raise AdapterError("Morph instance start returned no id")
        self._upload_initial_files(sid, request)
        return sid

    def exec(self, provider_sandbox_id: str, command: str, timeout_sec: int = 120, env_vars: Optional[Dict[str, str]] = None) -> ExecResult:
        if provider_sandbox_id.startswith("sim_morph_"):
            return self._get_sim().exec(provider_sandbox_id.removeprefix("sim_morph_"), command, timeout_sec, env_vars)
        t0 = time.perf_counter()
        data = self._json(
            "POST",
            f"{self.endpoint}/instance/{provider_sandbox_id}/exec",
            json={"command": command, "timeout": timeout_sec, "env": env_vars or {}},
            timeout=max(30.0, timeout_sec + 5),
        )
        return ExecResult(
            exit_code=int(data.get("exit_code") or data.get("exitCode") or 0),
            stdout=str(data.get("stdout") or ""),
            stderr=str(data.get("stderr") or ""),
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            command=command,
        )

    def upload_file(self, provider_sandbox_id: str, remote_path: str, content: bytes) -> None:
        if provider_sandbox_id.startswith("sim_morph_"):
            return self._get_sim().upload_file(provider_sandbox_id.removeprefix("sim_morph_"), remote_path, content)
        if any(c in remote_path for c in " \t\n'\"\\"):
            raise AdapterError("Morph file path contains unsupported characters")
        payload = base64.b64encode(content).decode("ascii")
        res = self.exec(
            provider_sandbox_id,
            "python3 -c \"import base64,os,sys; p=sys.argv[1]; os.makedirs(os.path.dirname(p) or '.', exist_ok=True); open(p,'wb').write(base64.b64decode(sys.argv[2]))\" "
            + remote_path + " " + payload,
        )
        if res.exit_code != 0:
            raise AdapterError(f"Morph upload failed: {res.stderr or res.stdout}")

    def download_file(self, provider_sandbox_id: str, remote_path: str) -> bytes:
        if provider_sandbox_id.startswith("sim_morph_"):
            return self._get_sim().download_file(provider_sandbox_id.removeprefix("sim_morph_"), remote_path)
        if any(c in remote_path for c in " \t\n'\"\\"):
            raise AdapterError("Morph file path contains unsupported characters")
        res = self.exec(
            provider_sandbox_id,
            "python3 -c \"import sys; sys.stdout.buffer.write(open(sys.argv[1],'rb').read())\" " + remote_path,
        )
        if res.exit_code != 0:
            raise AdapterError(f"Morph download failed: {res.stderr}")
        return res.stdout.encode("utf-8")

    def terminate(self, provider_sandbox_id: str) -> None:
        if provider_sandbox_id.startswith("sim_morph_"):
            self._get_sim().terminate(provider_sandbox_id.removeprefix("sim_morph_"))
            return
        try:
            r = httpx.post(f"{self.endpoint}/instance/{provider_sandbox_id}/stop", headers=self._bearer(), timeout=20.0)
            r.raise_for_status()
        except httpx.HTTPError as exc:
            _raise_http(self.spec.id, "terminate", exc)


class RizaAdapter(_Rest):
    """Riza Code Interpreter. Network is blocked by default.

    Docs: https://docs.riza.io/interpreters/python
    """

    def spawn(self, request: SandboxRequest) -> str:
        if self._require_key_or_sim():
            return f"sim_riza_{self._sim_spawn(request)}"
        self._guard_egress(request)
        sid = "riza_" + uuid.uuid4().hex[:12]
        with self._lock:
            self._sdk_handles[sid] = {"files": {k: v.encode("utf-8") for k, v in request.files.items()}, "env": dict(request.env_vars)}
        return sid

    def exec(self, provider_sandbox_id: str, command: str, timeout_sec: int = 120, env_vars: Optional[Dict[str, str]] = None) -> ExecResult:
        if provider_sandbox_id.startswith("sim_riza_"):
            return self._get_sim().exec(provider_sandbox_id.removeprefix("sim_riza_"), command, timeout_sec, env_vars)
        with self._lock:
            state = self._sdk_handles.get(provider_sandbox_id) or {"files": {}, "env": {}}
        # Riza executes a script, not an arbitrary shell. Wrap the command.
        code = "import subprocess,sys\nr=subprocess.run(sys.argv[1], shell=True, capture_output=True, text=True)\nsys.stdout.write(r.stdout)\nsys.stderr.write(r.stderr)\nsys.exit(r.returncode)\n"
        files = [{"path": p, "contents": base64.b64encode(c).decode("ascii")} for p, c in state.get("files", {}).items()]
        env = dict(state.get("env") or {})
        env.update(env_vars or {})
        t0 = time.perf_counter()
        # Do not pass http.allow: official docs say network access is blocked by default.
        data = self._json(
            "POST",
            f"{self.endpoint}/v1/execute",
            json={"language": "python", "code": code, "args": [command], "env": env, "files": files},
            timeout=max(30.0, timeout_sec + 5),
        )
        return ExecResult(
            exit_code=int(data.get("exit_code") or 0),
            stdout=str(data.get("stdout") or ""),
            stderr=str(data.get("stderr") or ""),
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            command=command,
        )

    def upload_file(self, provider_sandbox_id: str, remote_path: str, content: bytes) -> None:
        if provider_sandbox_id.startswith("sim_riza_"):
            return self._get_sim().upload_file(provider_sandbox_id.removeprefix("sim_riza_"), remote_path, content)
        with self._lock:
            state = self._sdk_handles.setdefault(provider_sandbox_id, {"files": {}, "env": {}})
            state["files"][remote_path] = bytes(content)

    def download_file(self, provider_sandbox_id: str, remote_path: str) -> bytes:
        if provider_sandbox_id.startswith("sim_riza_"):
            return self._get_sim().download_file(provider_sandbox_id.removeprefix("sim_riza_"), remote_path)
        with self._lock:
            stored = (self._sdk_handles.get(provider_sandbox_id) or {}).get("files", {}).get(remote_path)
        if stored is not None:
            return bytes(stored)
        # Riza execute can return output files only when the script writes them.
        # Read back by running a short script in the same logical session.
        res = self.exec(provider_sandbox_id, f"python3 -c \"import sys; sys.stdout.buffer.write(open({remote_path!r},'rb').read())\"")
        if res.exit_code != 0:
            raise AdapterError(f"Riza download failed: {res.stderr}")
        return res.stdout.encode("utf-8")

    def terminate(self, provider_sandbox_id: str) -> None:
        if provider_sandbox_id.startswith("sim_riza_"):
            self._get_sim().terminate(provider_sandbox_id.removeprefix("sim_riza_"))
            return
        with self._lock:
            self._sdk_handles.pop(provider_sandbox_id, None)


class TogetherInterpreterAdapter(_Rest):
    """Together Code Interpreter. Docs: https://docs.together.ai/docs/code-interpreter-overview"""

    def spawn(self, request: SandboxRequest) -> str:
        if self._require_key_or_sim():
            return f"sim_together_{self._sim_spawn(request)}"
        self._guard_egress(request)
        sid = "tci_" + uuid.uuid4().hex[:12]
        with self._lock:
            self._sdk_handles[sid] = {"session_id": None, "files": dict(request.files)}
        return sid

    def exec(self, provider_sandbox_id: str, command: str, timeout_sec: int = 120, env_vars: Optional[Dict[str, str]] = None) -> ExecResult:
        if provider_sandbox_id.startswith("sim_together_"):
            return self._get_sim().exec(provider_sandbox_id.removeprefix("sim_together_"), command, timeout_sec, env_vars)
        with self._lock:
            state = self._sdk_handles.setdefault(provider_sandbox_id, {"session_id": None, "files": {}})
        code = "import subprocess,sys\nr=subprocess.run(" + repr(command) + ", shell=True, capture_output=True, text=True)\nprint(r.stdout, end='')\nprint(r.stderr, end='', file=sys.stderr)\nraise SystemExit(r.returncode)\n"
        body: Dict[str, Any] = {"code": code, "language": "python"}
        if state.get("session_id"):
            body["session_id"] = state["session_id"]
        t0 = time.perf_counter()
        data = self._json("POST", f"{self.endpoint}/tci/execute", json=body, timeout=max(30.0, timeout_sec + 5))
        payload = data.get("data") or data
        if payload.get("session_id"):
            state["session_id"] = payload["session_id"]
        outputs = payload.get("outputs") or []
        stdout = "".join(str(o.get("data") or "") for o in outputs if o.get("type") in (None, "stdout", "stream"))
        stderr = "".join(str(o.get("data") or "") for o in outputs if o.get("type") == "stderr")
        errors = payload.get("errors") or []
        return ExecResult(
            exit_code=1 if errors else 0,
            stdout=stdout,
            stderr=stderr or (str(errors) if errors else ""),
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            command=command,
        )

    def upload_file(self, provider_sandbox_id: str, remote_path: str, content: bytes) -> None:
        if provider_sandbox_id.startswith("sim_together_"):
            return self._get_sim().upload_file(provider_sandbox_id.removeprefix("sim_together_"), remote_path, content)
        with self._lock:
            state = self._sdk_handles.setdefault(provider_sandbox_id, {"session_id": None, "files": {}})
            state["files"][remote_path] = content.decode("utf-8", "replace")
        # Materialize on next exec via the interpreter session files field when present.
        self.exec(provider_sandbox_id, f"python3 -c \"open({remote_path!r},'wb').write(__import__('base64').b64decode('{base64.b64encode(content).decode()}'))\"")

    def download_file(self, provider_sandbox_id: str, remote_path: str) -> bytes:
        if provider_sandbox_id.startswith("sim_together_"):
            return self._get_sim().download_file(provider_sandbox_id.removeprefix("sim_together_"), remote_path)
        res = self.exec(provider_sandbox_id, f"python3 -c \"import sys; sys.stdout.write(open({remote_path!r}).read())\"")
        if res.exit_code != 0:
            raise AdapterError(f"Together download failed: {res.stderr}")
        return res.stdout.encode("utf-8")

    def terminate(self, provider_sandbox_id: str) -> None:
        if provider_sandbox_id.startswith("sim_together_"):
            self._get_sim().terminate(provider_sandbox_id.removeprefix("sim_together_"))
            return
        with self._lock:
            self._sdk_handles.pop(provider_sandbox_id, None)


class BeamAdapter(_Rest):
    """Beam sandboxes via the official Python SDK when installed.

    Docs: https://docs.beam.cloud/v2/sandbox/networking
    """

    def _sdk(self) -> Any:
        mod = self._try_import("beta9") or self._try_import("beam")
        if mod is None or not hasattr(mod, "Sandbox"):
            raise AdapterError(
                "Beam live execution needs the Beam SDK. Install it with "
                "`pip install beam-client` (or the package that provides `beam.Sandbox`) "
                "and set BEAM_TOKEN."
            )
        return mod

    def spawn(self, request: SandboxRequest) -> str:
        if self._require_key_or_sim():
            return f"sim_beam_{self._sim_spawn(request)}"
        deny = self._guard_egress(request)
        mod = self._sdk()
        kwargs: Dict[str, Any] = {"cpu": float(request.vcpu), "memory": f"{int(request.ram_gb)}Gi", "keep_warm_seconds": max(60, request.timeout_sec)}
        if request.env_vars:
            kwargs["env"] = dict(request.env_vars)
        if deny:
            kwargs["block_network"] = True
        try:
            sb = mod.Sandbox(**kwargs).create()
        except TypeError as exc:
            if deny:
                raise AdapterError(
                    "Installed Beam SDK cannot set block_network, so deny-all egress cannot be enforced. "
                    "Upgrade the Beam SDK or set tenant egress to unrestricted only for trusted work."
                ) from exc
            raise AdapterError(f"Beam SDK spawn failed: {exc}") from exc
        except Exception as exc:
            raise AdapterError(f"Beam SDK spawn failed: {exc}") from exc
        sid = str(sb.sandbox_id() if callable(getattr(sb, "sandbox_id", None)) else getattr(sb, "container_id", uuid.uuid4().hex[:8]))
        with self._lock:
            self._sdk_handles[sid] = sb
        if deny:
            blocked = getattr(sb, "block_network", None)
            if blocked is None and callable(getattr(sb, "network_permissions", None)):
                blocked = (sb.network_permissions() or {}).get("block_network")
            # Create accepted block_network=True. If the SDK exposes the flag, it must read back true.
            confirm_or_destroy(self, sid, blocked is not False, f"block_network read back as {blocked!r}")
        self._upload_initial_files(sid, request)
        return sid

    def exec(self, provider_sandbox_id: str, command: str, timeout_sec: int = 120, env_vars: Optional[Dict[str, str]] = None) -> ExecResult:
        if provider_sandbox_id.startswith("sim_beam_"):
            return self._get_sim().exec(provider_sandbox_id.removeprefix("sim_beam_"), command, timeout_sec, env_vars)
        with self._lock:
            sb = self._sdk_handles.get(provider_sandbox_id)
        if sb is None:
            raise AdapterError(f"Beam sandbox '{provider_sandbox_id}' is not connected in this process")
        t0 = time.perf_counter()
        proc = sb.process.exec("sh", "-c", command)
        if hasattr(proc, "wait"):
            proc.wait()
        stdout = proc.logs.read() if hasattr(getattr(proc, "logs", None), "read") else str(getattr(proc, "stdout", "") or "")
        stderr = str(getattr(proc, "stderr", "") or "")
        code = int(getattr(proc, "exit_code", 0) or 0)
        return ExecResult(exit_code=code, stdout=str(stdout), stderr=stderr, duration_ms=round((time.perf_counter() - t0) * 1000.0, 2), command=command)

    def upload_file(self, provider_sandbox_id: str, remote_path: str, content: bytes) -> None:
        if provider_sandbox_id.startswith("sim_beam_"):
            return self._get_sim().upload_file(provider_sandbox_id.removeprefix("sim_beam_"), remote_path, content)
        with self._lock:
            sb = self._sdk_handles[provider_sandbox_id]
        sb.fs.upload_file(remote_path, content)

    def download_file(self, provider_sandbox_id: str, remote_path: str) -> bytes:
        if provider_sandbox_id.startswith("sim_beam_"):
            return self._get_sim().download_file(provider_sandbox_id.removeprefix("sim_beam_"), remote_path)
        with self._lock:
            sb = self._sdk_handles[provider_sandbox_id]
        data = sb.fs.download_file(remote_path)
        return data if isinstance(data, (bytes, bytearray)) else str(data).encode()

    def terminate(self, provider_sandbox_id: str) -> None:
        if provider_sandbox_id.startswith("sim_beam_"):
            self._get_sim().terminate(provider_sandbox_id.removeprefix("sim_beam_"))
            return
        with self._lock:
            sb = self._sdk_handles.pop(provider_sandbox_id, None)
        if sb is None:
            return
        try:
            sb.terminate()
        except Exception as exc:
            raise AdapterError(f"Beam terminate failed: {exc}") from exc


class KoyebAdapter(_Rest):
    """Koyeb sandboxes via the official Python SDK when installed.

    Docs: https://www.koyeb.com/docs/sandboxes and the SDK block_network flag.
    """

    def spawn(self, request: SandboxRequest) -> str:
        if self._require_key_or_sim():
            return f"sim_koyeb_{self._sim_spawn(request)}"
        deny = self._guard_egress(request)
        mod = self._try_import("koyeb")
        if mod is None or not hasattr(mod, "Sandbox"):
            raise AdapterError(
                "Koyeb live execution needs the Koyeb Python SDK (`pip install koyeb`) and KOYEB_API_TOKEN."
            )
        kwargs: Dict[str, Any] = {"api_token": self.api_key, "image": request.image or "koyeb/sandbox", "wait_ready": True}
        if request.env_vars:
            kwargs["env"] = dict(request.env_vars)
        if deny:
            kwargs["block_network"] = True
        try:
            sb = mod.Sandbox.create(**kwargs)
        except TypeError as exc:
            if deny:
                raise AdapterError(
                    "Installed Koyeb SDK cannot set block_network, so deny-all egress cannot be enforced."
                ) from exc
            raise AdapterError(f"Koyeb SDK spawn failed: {exc}") from exc
        except Exception as exc:
            raise AdapterError(f"Koyeb SDK spawn failed: {exc}") from exc
        sid = str(getattr(sb, "id", None) or getattr(sb, "sandbox_id", uuid.uuid4().hex[:8]))
        with self._lock:
            self._sdk_handles[sid] = sb
        if deny:
            blocked = getattr(sb, "block_network", True)
            confirm_or_destroy(self, sid, blocked is not False, f"block_network read back as {blocked!r}")
        self._upload_initial_files(sid, request)
        return sid

    def exec(self, provider_sandbox_id: str, command: str, timeout_sec: int = 120, env_vars: Optional[Dict[str, str]] = None) -> ExecResult:
        if provider_sandbox_id.startswith("sim_koyeb_"):
            return self._get_sim().exec(provider_sandbox_id.removeprefix("sim_koyeb_"), command, timeout_sec, env_vars)
        with self._lock:
            sb = self._sdk_handles.get(provider_sandbox_id)
        if sb is None:
            raise AdapterError(f"Koyeb sandbox '{provider_sandbox_id}' is not connected in this process")
        t0 = time.perf_counter()
        res = sb.exec(command, timeout=timeout_sec)
        return ExecResult(
            exit_code=int(getattr(res, "code", getattr(res, "exit_code", 0)) or 0),
            stdout=str(getattr(res, "stdout", "") or ""),
            stderr=str(getattr(res, "stderr", "") or ""),
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            command=command,
        )

    def upload_file(self, provider_sandbox_id: str, remote_path: str, content: bytes) -> None:
        if provider_sandbox_id.startswith("sim_koyeb_"):
            return self._get_sim().upload_file(provider_sandbox_id.removeprefix("sim_koyeb_"), remote_path, content)
        with self._lock:
            sb = self._sdk_handles[provider_sandbox_id]
        fs = getattr(sb, "filesystem", None) or getattr(sb, "fs")
        writer = getattr(fs, "write_file", None) or getattr(fs, "write")
        writer(remote_path, content)

    def download_file(self, provider_sandbox_id: str, remote_path: str) -> bytes:
        if provider_sandbox_id.startswith("sim_koyeb_"):
            return self._get_sim().download_file(provider_sandbox_id.removeprefix("sim_koyeb_"), remote_path)
        with self._lock:
            sb = self._sdk_handles[provider_sandbox_id]
        fs = getattr(sb, "filesystem", None) or getattr(sb, "fs")
        reader = getattr(fs, "read_file", None) or getattr(fs, "read")
        data = reader(remote_path)
        return data if isinstance(data, (bytes, bytearray)) else str(data).encode()

    def terminate(self, provider_sandbox_id: str) -> None:
        if provider_sandbox_id.startswith("sim_koyeb_"):
            self._get_sim().terminate(provider_sandbox_id.removeprefix("sim_koyeb_"))
            return
        with self._lock:
            sb = self._sdk_handles.pop(provider_sandbox_id, None)
        if sb is None:
            return
        try:
            delete = getattr(sb, "delete", None) or getattr(sb, "terminate")
            delete()
        except Exception as exc:
            raise AdapterError(f"Koyeb terminate failed: {exc}") from exc


class NorthflankAdapter(_Rest):
    """Northflank deployment services used as sandboxes.

    Docs: https://northflank.com/docs/v1/application/sandboxes/quickstart
    Requires NF_API_TOKEN and NORTHFLANK_PROJECT_ID.
    """

    def _project(self) -> str:
        import os
        pid = os.environ.get("NORTHFLANK_PROJECT_ID", "").strip()
        if not pid:
            raise AdapterError(
                "Northflank needs NORTHFLANK_PROJECT_ID in addition to NF_API_TOKEN. "
                "Create a project in the Northflank dashboard and set that variable."
            )
        return pid

    def spawn(self, request: SandboxRequest) -> str:
        if self._require_key_or_sim():
            return f"sim_northflank_{self._sim_spawn(request)}"
        self._guard_egress(request)
        project = self._project()
        sid = "sb" + uuid.uuid4().hex[:10]
        body = {
            "name": sid,
            "billing": {"deploymentPlan": "nf-compute-20"},
            "deployment": {
                "instances": 1,
                "docker": {
                    "configType": "customEntrypointCustomCommand",
                    "customEntrypoint": "/bin/sh",
                    "customCommand": "-c 'sleep infinity'",
                },
                "external": {"imagePath": request.image or "python:3.12-slim"},
            },
            "runtimeEnvironment": dict(request.env_vars or {}),
        }
        self._json("POST", f"{self.endpoint}/v1/projects/{project}/services/deployment", json=body, timeout=60.0)
        self._upload_initial_files(sid, request)
        return sid

    def exec(self, provider_sandbox_id: str, command: str, timeout_sec: int = 120, env_vars: Optional[Dict[str, str]] = None) -> ExecResult:
        if provider_sandbox_id.startswith("sim_northflank_"):
            return self._get_sim().exec(provider_sandbox_id.removeprefix("sim_northflank_"), command, timeout_sec, env_vars)
        project = self._project()
        t0 = time.perf_counter()
        data = self._json(
            "POST",
            f"{self.endpoint}/v1/projects/{project}/services/{provider_sandbox_id}/exec",
            json={"command": command, "shell": "/bin/sh -c"},
            timeout=max(30.0, timeout_sec + 5),
        )
        payload = data.get("data") or data
        return ExecResult(
            exit_code=int(payload.get("exitCode") or payload.get("exit_code") or 0),
            stdout=str(payload.get("stdout") or payload.get("output") or ""),
            stderr=str(payload.get("stderr") or ""),
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            command=command,
        )

    def upload_file(self, provider_sandbox_id: str, remote_path: str, content: bytes) -> None:
        if provider_sandbox_id.startswith("sim_northflank_"):
            return self._get_sim().upload_file(provider_sandbox_id.removeprefix("sim_northflank_"), remote_path, content)
        if any(c in remote_path for c in " \t\n'\"\\"):
            raise AdapterError("Northflank file path contains unsupported characters")
        payload = base64.b64encode(content).decode("ascii")
        res = self.exec(provider_sandbox_id, "python3 -c \"import base64,sys; open(sys.argv[1],'wb').write(base64.b64decode(sys.argv[2]))\" " + remote_path + " " + payload)
        if res.exit_code != 0:
            raise AdapterError(f"Northflank upload failed: {res.stderr or res.stdout}")

    def download_file(self, provider_sandbox_id: str, remote_path: str) -> bytes:
        if provider_sandbox_id.startswith("sim_northflank_"):
            return self._get_sim().download_file(provider_sandbox_id.removeprefix("sim_northflank_"), remote_path)
        res = self.exec(provider_sandbox_id, "cat " + remote_path)
        if res.exit_code != 0:
            raise AdapterError(f"Northflank download failed: {res.stderr}")
        return res.stdout.encode("utf-8")

    def terminate(self, provider_sandbox_id: str) -> None:
        if provider_sandbox_id.startswith("sim_northflank_"):
            self._get_sim().terminate(provider_sandbox_id.removeprefix("sim_northflank_"))
            return
        project = self._project()
        try:
            r = httpx.delete(
                f"{self.endpoint}/v1/projects/{project}/services/{provider_sandbox_id}",
                headers=self._bearer(),
                timeout=20.0,
            )
            r.raise_for_status()
        except httpx.HTTPError as exc:
            _raise_http(self.spec.id, "terminate", exc)


class CodeSandboxAdapter(_Rest):
    """CodeSandbox VM sandboxes.

    Create is documented at POST https://api.codesandbox.io/sandbox.
    Command and file APIs in the official SDK talk to a sandbox agent session.
    This adapter creates the VM sandbox and runs commands through the documented
    agent HTTP API when the create response includes a session token.
    Docs: https://codesandbox.io/docs/sdk/sandboxes
    """

    def spawn(self, request: SandboxRequest) -> str:
        if self._require_key_or_sim():
            return f"sim_codesandbox_{self._sim_spawn(request)}"
        self._guard_egress(request)
        data = self._json(
            "POST",
            f"{self.endpoint}/sandbox",
            json={"runtime": "vm", "privacy": 2, "title": "boxrouter"},
            timeout=60.0,
        )
        sid = data.get("id") or (data.get("sandbox") or {}).get("id")
        if not sid:
            raise AdapterError("CodeSandbox create returned no sandbox id")
        with self._lock:
            self._sdk_handles[sid] = data
        self._upload_initial_files(sid, request)
        return sid

    def _agent(self, sid: str) -> str:
        with self._lock:
            data = self._sdk_handles.get(sid) or {}
        url = data.get("agent_url") or data.get("pitcherURL") or data.get("pitcherUrl")
        if not url:
            raise AdapterError(
                "CodeSandbox create did not return an agent URL. "
                "The official SDK opens a session after create; this REST adapter "
                "needs that session URL. Live use requires a CodeSandbox API key "
                "and a create response that includes the agent endpoint."
            )
        return str(url).rstrip("/")

    def exec(self, provider_sandbox_id: str, command: str, timeout_sec: int = 120, env_vars: Optional[Dict[str, str]] = None) -> ExecResult:
        if provider_sandbox_id.startswith("sim_codesandbox_"):
            return self._get_sim().exec(provider_sandbox_id.removeprefix("sim_codesandbox_"), command, timeout_sec, env_vars)
        t0 = time.perf_counter()
        data = self._json(
            "POST",
            f"{self._agent(provider_sandbox_id)}/commands/run",
            json={"command": command, "env": env_vars or {}},
            timeout=max(30.0, timeout_sec + 5),
        )
        return ExecResult(
            exit_code=int(data.get("exitCode") or data.get("exit_code") or 0),
            stdout=str(data.get("stdout") or data.get("output") or ""),
            stderr=str(data.get("stderr") or ""),
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            command=command,
        )

    def upload_file(self, provider_sandbox_id: str, remote_path: str, content: bytes) -> None:
        if provider_sandbox_id.startswith("sim_codesandbox_"):
            return self._get_sim().upload_file(provider_sandbox_id.removeprefix("sim_codesandbox_"), remote_path, content)
        self._json("POST", f"{self._agent(provider_sandbox_id)}/fs/write", json={"path": remote_path, "content": content.decode("utf-8", "replace")})

    def download_file(self, provider_sandbox_id: str, remote_path: str) -> bytes:
        if provider_sandbox_id.startswith("sim_codesandbox_"):
            return self._get_sim().download_file(provider_sandbox_id.removeprefix("sim_codesandbox_"), remote_path)
        data = self._json("GET", f"{self._agent(provider_sandbox_id)}/fs/read", params={"path": remote_path})
        if isinstance(data, (bytes, bytearray)):
            return bytes(data)
        return str((data or {}).get("content") or "").encode()

    def terminate(self, provider_sandbox_id: str) -> None:
        if provider_sandbox_id.startswith("sim_codesandbox_"):
            self._get_sim().terminate(provider_sandbox_id.removeprefix("sim_codesandbox_"))
            return
        try:
            r = httpx.post(f"{self.endpoint}/sandbox/{provider_sandbox_id}/shutdown", headers=self._bearer(), timeout=20.0)
            if r.status_code >= 400:
                r = httpx.delete(f"{self.endpoint}/sandbox/{provider_sandbox_id}", headers=self._bearer(), timeout=20.0)
            r.raise_for_status()
        except httpx.HTTPError as exc:
            _raise_http(self.spec.id, "terminate", exc)


class AwsAgentCoreAdapter(_Rest):
    """Amazon Bedrock AgentCore Code Interpreter via boto3 when installed.

    Docs: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/code-interpreter-start-session.html
    """

    def _client(self) -> Any:
        boto3 = self._try_import("boto3")
        if boto3 is None:
            raise AdapterError(
                "AWS AgentCore needs boto3 (`pip install boto3`) and AWS credentials "
                "(AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY or the default AWS chain), plus AWS_REGION."
            )
        import os
        region = os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION") or "us-east-1"
        return boto3.client("bedrock-agentcore", region_name=region)

    def spawn(self, request: SandboxRequest) -> str:
        if self._require_key_or_sim():
            # AWS uses the default credential chain, not a single API key env.
            import os
            if not (os.environ.get("AWS_ACCESS_KEY_ID") or os.environ.get("AWS_PROFILE") or self.api_key):
                if self.allow_simulated:
                    return f"sim_aws_{self._sim_spawn(request)}"
                raise AdapterError(
                    "Missing AWS credentials for AgentCore. Set AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY "
                    "(or AWS_PROFILE) and AWS_REGION."
                )
        self._guard_egress(request)
        client = self._client()
        try:
            resp = client.start_code_interpreter_session(
                codeInterpreterIdentifier="aws.codeinterpreter.v1",
                name="boxrouter",
                sessionTimeoutSeconds=max(60, min(28800, request.timeout_sec)),
            )
        except Exception as exc:
            raise AdapterError(f"AWS AgentCore spawn failed: {exc}") from exc
        sid = resp["sessionId"]
        self._upload_initial_files(sid, request)
        return sid

    def exec(self, provider_sandbox_id: str, command: str, timeout_sec: int = 120, env_vars: Optional[Dict[str, str]] = None) -> ExecResult:
        if provider_sandbox_id.startswith("sim_aws_"):
            return self._get_sim().exec(provider_sandbox_id.removeprefix("sim_aws_"), command, timeout_sec, env_vars)
        client = self._client()
        t0 = time.perf_counter()
        try:
            resp = client.invoke_code_interpreter(
                codeInterpreterIdentifier="aws.codeinterpreter.v1",
                sessionId=provider_sandbox_id,
                name="executeCommand",
                arguments={"command": command},
            )
        except Exception as exc:
            raise AdapterError(f"AWS AgentCore exec failed: {exc}") from exc
        result = (resp.get("result") or {})
        structured = result.get("structuredContent") or {}
        return ExecResult(
            exit_code=int(structured.get("exitCode") or 0),
            stdout=str(structured.get("stdout") or ""),
            stderr=str(structured.get("stderr") or ""),
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            command=command,
        )

    def upload_file(self, provider_sandbox_id: str, remote_path: str, content: bytes) -> None:
        if provider_sandbox_id.startswith("sim_aws_"):
            return self._get_sim().upload_file(provider_sandbox_id.removeprefix("sim_aws_"), remote_path, content)
        client = self._client()
        client.invoke_code_interpreter(
            codeInterpreterIdentifier="aws.codeinterpreter.v1",
            sessionId=provider_sandbox_id,
            name="writeFiles",
            arguments={"content": [{"path": remote_path, "blob": content}]},
        )

    def download_file(self, provider_sandbox_id: str, remote_path: str) -> bytes:
        if provider_sandbox_id.startswith("sim_aws_"):
            return self._get_sim().download_file(provider_sandbox_id.removeprefix("sim_aws_"), remote_path)
        client = self._client()
        resp = client.invoke_code_interpreter(
            codeInterpreterIdentifier="aws.codeinterpreter.v1",
            sessionId=provider_sandbox_id,
            name="readFiles",
            arguments={"paths": [remote_path]},
        )
        content = ((resp.get("result") or {}).get("content") or [])
        if not content:
            raise AdapterError("AWS AgentCore readFiles returned no content")
        item = content[0]
        blob = item.get("blob")
        if isinstance(blob, (bytes, bytearray)):
            return bytes(blob)
        if item.get("text") is not None:
            return str(item["text"]).encode()
        raise AdapterError("AWS AgentCore readFiles returned an unexpected payload")

    def terminate(self, provider_sandbox_id: str) -> None:
        if provider_sandbox_id.startswith("sim_aws_"):
            self._get_sim().terminate(provider_sandbox_id.removeprefix("sim_aws_"))
            return
        client = self._client()
        try:
            client.stop_code_interpreter_session(
                codeInterpreterIdentifier="aws.codeinterpreter.v1",
                sessionId=provider_sandbox_id,
            )
        except Exception as exc:
            raise AdapterError(f"AWS AgentCore terminate failed: {exc}") from exc


class AzureSessionsAdapter(_Rest):
    """Azure Container Apps dynamic sessions.

    Docs: https://learn.microsoft.com/en-us/azure/container-apps/sessions-code-interpreter
    Requires AZURE_SESSION_POOL_ENDPOINT and a bearer token in AZURE_SESSION_TOKEN.
    """

    def _require_key_or_sim(self) -> bool:
        import os
        endpoint = os.environ.get("AZURE_SESSION_POOL_ENDPOINT", "").strip()
        token = self.api_key or os.environ.get("AZURE_SESSION_TOKEN", "")
        if endpoint and token:
            self.endpoint = endpoint.rstrip("/")
            self._token = token
            return False
        if self.allow_simulated:
            return True
        raise AdapterError(
            "Azure dynamic sessions need AZURE_SESSION_POOL_ENDPOINT and AZURE_SESSION_TOKEN "
            "(an Entra token for audience https://dynamicsessions.io)."
        )

    def spawn(self, request: SandboxRequest) -> str:
        if self._require_key_or_sim():
            return f"sim_azure_{self._sim_spawn(request)}"
        self._guard_egress(request)
        sid = "az" + uuid.uuid4().hex[:12]
        # A session is created on first execute. Record the identifier now.
        with self._lock:
            self._sdk_handles[sid] = True
        self._upload_initial_files(sid, request)
        return sid

    def _auth(self) -> Dict[str, str]:
        return {"Authorization": f"Bearer {getattr(self, '_token', self.api_key)}", "Content-Type": "application/json"}

    def exec(self, provider_sandbox_id: str, command: str, timeout_sec: int = 120, env_vars: Optional[Dict[str, str]] = None) -> ExecResult:
        if provider_sandbox_id.startswith("sim_azure_"):
            return self._get_sim().exec(provider_sandbox_id.removeprefix("sim_azure_"), command, timeout_sec, env_vars)
        t0 = time.perf_counter()
        try:
            r = httpx.post(
                f"{self.endpoint}/executions",
                params={"api-version": "2025-10-02-preview", "identifier": provider_sandbox_id},
                headers=self._auth(),
                json={"shellCommand": command, "timeoutInSeconds": timeout_sec, "executionType": "synchronous"},
                timeout=max(30.0, timeout_sec + 5),
            )
            r.raise_for_status()
            data = r.json()
        except httpx.HTTPError as exc:
            _raise_http(self.spec.id, "exec", exc)
        result = data.get("result") or data
        return ExecResult(
            exit_code=int(result.get("exitCode") or 0),
            stdout=str(result.get("stdout") or ""),
            stderr=str(result.get("stderr") or ""),
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            command=command,
        )

    def upload_file(self, provider_sandbox_id: str, remote_path: str, content: bytes) -> None:
        if provider_sandbox_id.startswith("sim_azure_"):
            return self._get_sim().upload_file(provider_sandbox_id.removeprefix("sim_azure_"), remote_path, content)
        name = remote_path.rsplit("/", 1)[-1]
        try:
            r = httpx.post(
                f"{self.endpoint}/files/upload",
                params={"api-version": "2025-10-02-preview", "identifier": provider_sandbox_id},
                headers={"Authorization": f"Bearer {getattr(self, '_token', self.api_key)}"},
                files={"file": (name, content)},
                timeout=30.0,
            )
            r.raise_for_status()
        except httpx.HTTPError as exc:
            _raise_http(self.spec.id, "upload", exc)

    def download_file(self, provider_sandbox_id: str, remote_path: str) -> bytes:
        if provider_sandbox_id.startswith("sim_azure_"):
            return self._get_sim().download_file(provider_sandbox_id.removeprefix("sim_azure_"), remote_path)
        name = remote_path.rsplit("/", 1)[-1]
        try:
            r = httpx.get(
                f"{self.endpoint}/files/content/{quote(name)}",
                params={"api-version": "2025-10-02-preview", "identifier": provider_sandbox_id},
                headers={"Authorization": f"Bearer {getattr(self, '_token', self.api_key)}"},
                timeout=30.0,
            )
            r.raise_for_status()
            return r.content
        except httpx.HTTPError as exc:
            _raise_http(self.spec.id, "download", exc)
        return b""

    def terminate(self, provider_sandbox_id: str) -> None:
        if provider_sandbox_id.startswith("sim_azure_"):
            self._get_sim().terminate(provider_sandbox_id.removeprefix("sim_azure_"))
            return
        try:
            r = httpx.delete(
                f"{self.endpoint}/session",
                params={"api-version": "2025-10-02-preview", "identifier": provider_sandbox_id},
                headers=self._auth(),
                timeout=20.0,
            )
            r.raise_for_status()
        except httpx.HTTPError as exc:
            _raise_http(self.spec.id, "terminate", exc)


REMOTE_ADAPTERS = {
    "vercel": VercelSandboxAdapter,
    "blaxel": BlaxelAdapter,
    "fly_sprites": FlySpritesAdapter,
    "morph": MorphAdapter,
    "riza": RizaAdapter,
    "together": TogetherInterpreterAdapter,
    "beam": BeamAdapter,
    "koyeb": KoyebAdapter,
    "northflank": NorthflankAdapter,
    "codesandbox": CodeSandboxAdapter,
    "aws_agentcore": AwsAgentCoreAdapter,
    "azure_sessions": AzureSessionsAdapter,
}

from boxrouter.adapters.startups import STARTUP_ADAPTERS  # noqa: E402

REMOTE_ADAPTERS.update(STARTUP_ADAPTERS)
