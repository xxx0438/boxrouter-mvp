"""Adapters for startup and self-hostable sandbox providers.

Each adapter uses the provider's documented REST API or official SDK.
SDK imports are lazy. Deny-all egress is applied only where the official
API documents a block, then read back. An unconfirmed policy destroys the
sandbox and rejects the request.
"""
from __future__ import annotations

import asyncio
import base64
import json
import os
import time
import uuid
from typing import Any, Callable, Dict, Optional
from urllib.parse import quote

import httpx

from boxrouter.adapters.base import AdapterError
from boxrouter.adapters.cloud import BaseCloudAdapter
from boxrouter.adapters.egress import confirm_or_destroy, reject_allowlist, wants_allowlist, wants_deny_all
from boxrouter.adapters.remote import _Rest
from boxrouter.models import ExecResult, SandboxRequest


def _result(command: str, exit_code: Any, stdout: Any, stderr: Any, started: float) -> ExecResult:
    return ExecResult(
        exit_code=int(exit_code or 0),
        stdout="" if stdout is None else str(stdout),
        stderr="" if stderr is None else str(stderr),
        duration_ms=round((time.perf_counter() - started) * 1000.0, 2),
        command=command,
    )


def _run_async(factory: Callable[[], Any]) -> Any:
    """Run one SDK coroutine. A fresh loop keeps sync adapter calls isolated."""
    return asyncio.run(factory())


class _Startup(_Rest):
    """REST helpers that accept a custom auth header and raw bodies."""

    def _headers(self) -> Dict[str, str]:
        return self._bearer()

    def _call(
        self,
        method: str,
        url: str,
        *,
        headers: Optional[Dict[str, str]] = None,
        json_body: Any = None,
        content: Optional[bytes] = None,
        params: Optional[Dict[str, Any]] = None,
        timeout: float = 30.0,
        http2: bool = False,
    ) -> Any:
        hdrs = dict(headers or self._headers())
        try:
            if http2:
                with httpx.Client(http2=True, timeout=timeout) as client:
                    response = client.request(
                        method, url, headers=hdrs, json=json_body, content=content, params=params
                    )
            else:
                response = httpx.request(
                    method,
                    url,
                    headers=hdrs,
                    json=json_body,
                    content=content,
                    params=params,
                    timeout=timeout,
                )
            response.raise_for_status()
            if not response.content:
                return {}
            ctype = response.headers.get("content-type", "")
            if "json" in ctype or response.content[:1] in (b"{", b"["):
                return response.json()
            return response.content
        except httpx.HTTPError as exc:
            raise AdapterError(f"{self.spec.id} {method} {url} failed: {exc}") from exc

    def _shell_files(self, sid: str, path: str, content: Optional[bytes] = None) -> Optional[bytes]:
        """Write or read a file through a documented exec API using base64."""
        if any(ch in path for ch in "\n\r\0"):
            raise AdapterError(f"{self.spec.id} file path contains unsupported characters")
        if content is None:
            res = self.exec(sid, "base64 -w0 " + json.dumps(path), timeout_sec=60)
            if res.exit_code != 0:
                raise AdapterError(f"{self.spec.id} file download failed: {res.stderr or res.stdout}")
            try:
                return base64.b64decode(res.stdout.strip() or b"", validate=False)
            except Exception as exc:
                raise AdapterError(f"{self.spec.id} file download was not base64") from exc
        payload = base64.b64encode(content).decode("ascii")
        parent = path.rsplit("/", 1)[0] if "/" in path else "."
        script = (
            "python3 -c \"import base64,os,sys; p=sys.argv[1]; "
            "os.makedirs(os.path.dirname(p) or '.', exist_ok=True); "
            "open(p,'wb').write(base64.b64decode(sys.argv[2]))\" "
            + json.dumps(path)
            + " "
            + payload
        )
        res = self.exec(sid, script, timeout_sec=60)
        if res.exit_code != 0:
            # Some images ship base64 but not python3.
            fallback = (
                "mkdir -p "
                + json.dumps(parent)
                + " && printf '%s' "
                + json.dumps(payload)
                + " | base64 -d > "
                + json.dumps(path)
            )
            res = self.exec(sid, fallback, timeout_sec=60)
            if res.exit_code != 0:
                raise AdapterError(f"{self.spec.id} file upload failed: {res.stderr or res.stdout}")
        return None


class FreestyleAdapter(_Startup):
    """Freestyle VMs. Docs: https://www.freestyle.sh/docs/vms"""

    def spawn(self, request: SandboxRequest) -> str:
        if self._require_key_or_sim():
            return f"sim_freestyle_{self._sim_spawn(request)}"
        deny = self._guard_egress(request)
        rules = [] if deny else [{"action": "allow", "source": {}, "destination": {"public": True}}]
        body: Dict[str, Any] = {"firewall": {"rules": rules}}
        if request.env_vars:
            body["env"] = dict(request.env_vars)
        data = self._call("POST", f"{self.endpoint}/v5/vms", json_body=body, timeout=60.0)
        vm_id = data.get("id") or data.get("vmId") or (data.get("vm") or {}).get("id")
        if not vm_id:
            raise AdapterError("Freestyle create returned no VM id")
        if deny:
            listed = self._call("GET", f"{self.endpoint}/v5/firewall/rules", params={"vmId": vm_id})
            rules_back = listed.get("rules") if isinstance(listed, dict) else listed
            confirmed = isinstance(rules_back, list) and len(rules_back) == 0
            confirm_or_destroy(self, vm_id, confirmed, f"firewall rules read back as {rules_back!r}")
        self._upload_initial_files(vm_id, request)
        return vm_id

    def exec(self, provider_sandbox_id: str, command: str, timeout_sec: int = 120, env_vars: Optional[Dict[str, str]] = None) -> ExecResult:
        if provider_sandbox_id.startswith("sim_freestyle_"):
            return self._get_sim().exec(provider_sandbox_id.removeprefix("sim_freestyle_"), command, timeout_sec, env_vars)
        started = time.perf_counter()
        data = self._call(
            "POST",
            f"{self.endpoint}/v5/vms/{quote(provider_sandbox_id)}/exec-await",
            json_body={"command": command, "timeoutMs": timeout_sec * 1000, "env": env_vars or {}},
            timeout=max(30.0, timeout_sec + 5),
        )
        return _result(command, data.get("statusCode", data.get("exitCode")), data.get("stdout"), data.get("stderr"), started)

    def upload_file(self, provider_sandbox_id: str, remote_path: str, content: bytes) -> None:
        if provider_sandbox_id.startswith("sim_freestyle_"):
            return self._get_sim().upload_file(provider_sandbox_id.removeprefix("sim_freestyle_"), remote_path, content)
        self._call(
            "PUT",
            f"{self.endpoint}/v5/vms/{quote(provider_sandbox_id)}/fs/write",
            headers={"Authorization": f"Bearer {self.api_key}", "Content-Type": "application/octet-stream"},
            content=content,
            params={"path": remote_path},
        )

    def download_file(self, provider_sandbox_id: str, remote_path: str) -> bytes:
        if provider_sandbox_id.startswith("sim_freestyle_"):
            return self._get_sim().download_file(provider_sandbox_id.removeprefix("sim_freestyle_"), remote_path)
        data = self._call(
            "GET",
            f"{self.endpoint}/v5/vms/{quote(provider_sandbox_id)}/fs/read",
            params={"path": remote_path},
        )
        return data if isinstance(data, (bytes, bytearray)) else str(data).encode()

    def terminate(self, provider_sandbox_id: str) -> None:
        if provider_sandbox_id.startswith("sim_freestyle_"):
            self._get_sim().terminate(provider_sandbox_id.removeprefix("sim_freestyle_"))
            return
        self._call("DELETE", f"{self.endpoint}/v5/vms/{quote(provider_sandbox_id)}")


class HopxAdapter(_Startup):
    """HopX sandboxes. Docs: https://docs.hopx.ai/api/control-plane/create-sandbox"""

    def spawn(self, request: SandboxRequest) -> str:
        if self._require_key_or_sim():
            return f"sim_hopx_{self._sim_spawn(request)}"
        deny = self._guard_egress(request)
        body: Dict[str, Any] = {
            "template_name": (request.metadata or {}).get("hopx_template", "code-interpreter"),
            "timeout_seconds": request.timeout_sec,
            "internet_access": not deny,
        }
        if request.env_vars:
            body["env_vars"] = dict(request.env_vars)
        data = self._call("POST", f"{self.endpoint}/v1/sandboxes", json_body=body, timeout=60.0)
        sid = data.get("id")
        if not sid:
            raise AdapterError("HopX create returned no sandbox id")
        with self._lock:
            self._sdk_handles[sid] = {
                "host": (data.get("public_host") or data.get("direct_url") or "").rstrip("/"),
                "token": data.get("auth_token") or "",
            }
        if deny:
            got = self._call("GET", f"{self.endpoint}/v1/sandboxes/{quote(sid)}")
            flag = got.get("internet_access")
            confirm_or_destroy(self, sid, flag is False, f"internet_access read back as {flag!r}")
        self._upload_initial_files(sid, request)
        return sid

    def _agent(self, sid: str) -> Dict[str, str]:
        with self._lock:
            handle = self._sdk_handles.get(sid)
        if not handle or not handle.get("host") or not handle.get("token"):
            got = self._call("GET", f"{self.endpoint}/v1/sandboxes/{quote(sid)}")
            handle = {
                "host": (got.get("public_host") or got.get("direct_url") or "").rstrip("/"),
                "token": got.get("auth_token") or "",
            }
            with self._lock:
                self._sdk_handles[sid] = handle
        if not handle.get("host") or not handle.get("token"):
            raise AdapterError("HopX sandbox is missing its agent URL or token")
        return handle

    def exec(self, provider_sandbox_id: str, command: str, timeout_sec: int = 120, env_vars: Optional[Dict[str, str]] = None) -> ExecResult:
        if provider_sandbox_id.startswith("sim_hopx_"):
            return self._get_sim().exec(provider_sandbox_id.removeprefix("sim_hopx_"), command, timeout_sec, env_vars)
        handle = self._agent(provider_sandbox_id)
        started = time.perf_counter()
        data = self._call(
            "POST",
            f"{handle['host']}/commands/run",
            headers={"Authorization": f"Bearer {handle['token']}", "Content-Type": "application/json"},
            json_body={"command": command, "timeout": timeout_sec, "env": env_vars or {}},
            timeout=max(30.0, timeout_sec + 5),
        )
        return _result(command, data.get("exit_code"), data.get("stdout"), data.get("stderr"), started)

    def upload_file(self, provider_sandbox_id: str, remote_path: str, content: bytes) -> None:
        if provider_sandbox_id.startswith("sim_hopx_"):
            return self._get_sim().upload_file(provider_sandbox_id.removeprefix("sim_hopx_"), remote_path, content)
        handle = self._agent(provider_sandbox_id)
        self._call(
            "POST",
            f"{handle['host']}/files/write",
            headers={"Authorization": f"Bearer {handle['token']}", "Content-Type": "application/json"},
            json_body={"path": remote_path, "content": base64.b64encode(content).decode("ascii"), "encoding": "base64"},
        )

    def download_file(self, provider_sandbox_id: str, remote_path: str) -> bytes:
        if provider_sandbox_id.startswith("sim_hopx_"):
            return self._get_sim().download_file(provider_sandbox_id.removeprefix("sim_hopx_"), remote_path)
        handle = self._agent(provider_sandbox_id)
        data = self._call(
            "GET",
            f"{handle['host']}/files/download",
            headers={"Authorization": f"Bearer {handle['token']}"},
            params={"path": remote_path},
        )
        return data if isinstance(data, (bytes, bytearray)) else str(data).encode()

    def terminate(self, provider_sandbox_id: str) -> None:
        if provider_sandbox_id.startswith("sim_hopx_"):
            self._get_sim().terminate(provider_sandbox_id.removeprefix("sim_hopx_"))
            return
        self._call("DELETE", f"{self.endpoint}/v1/sandboxes/{quote(provider_sandbox_id)}")
        with self._lock:
            self._sdk_handles.pop(provider_sandbox_id, None)


class SuperserveAdapter(_Startup):
    """Superserve sandboxes. Docs: https://docs.superserve.ai/api-reference/sandboxes/create-a-new-sandbox"""

    def _headers(self) -> Dict[str, str]:
        return {"X-API-Key": self.api_key, "Content-Type": "application/json"}

    def _data_host(self) -> str:
        if self.api_key.startswith("ss_live_usw_"):
            return "https://usw-sandbox.superserve.ai"
        return "https://sandbox.superserve.ai"

    def spawn(self, request: SandboxRequest) -> str:
        if self._require_key_or_sim():
            return f"sim_superserve_{self._sim_spawn(request)}"
        deny = self._guard_egress(request)
        body: Dict[str, Any] = {"name": f"boxrouter-{uuid.uuid4().hex[:10]}", "timeout_seconds": request.timeout_sec}
        if deny:
            body["network"] = {"deny_out": ["0.0.0.0/0"], "allow_out": []}
        if request.env_vars:
            body["env_vars"] = dict(request.env_vars)
        data = self._call("POST", f"{self.endpoint}/sandboxes", json_body=body, timeout=60.0)
        sid = data.get("id")
        token = data.get("access_token")
        if not sid or not token:
            raise AdapterError("Superserve create returned no sandbox id or access token")
        with self._lock:
            self._sdk_handles[sid] = token
        if deny:
            got = self._call("GET", f"{self.endpoint}/sandboxes/{quote(sid)}")
            network = got.get("network") or {}
            deny_out = network.get("deny_out") or []
            allow_out = network.get("allow_out") or []
            confirmed = "0.0.0.0/0" in deny_out and not allow_out
            confirm_or_destroy(self, sid, confirmed, f"network read back as {network!r}")
        self._upload_initial_files(sid, request)
        return sid

    def _token(self, sid: str) -> str:
        with self._lock:
            token = self._sdk_handles.get(sid)
        if not token:
            got = self._call("GET", f"{self.endpoint}/sandboxes/{quote(sid)}")
            token = got.get("access_token")
            if token:
                with self._lock:
                    self._sdk_handles[sid] = token
        if not token:
            raise AdapterError("Superserve sandbox access token is missing")
        return str(token)

    def exec(self, provider_sandbox_id: str, command: str, timeout_sec: int = 120, env_vars: Optional[Dict[str, str]] = None) -> ExecResult:
        if provider_sandbox_id.startswith("sim_superserve_"):
            return self._get_sim().exec(provider_sandbox_id.removeprefix("sim_superserve_"), command, timeout_sec, env_vars)
        started = time.perf_counter()
        data = self._call(
            "POST",
            f"{self._data_host()}/exec",
            headers={"X-Access-Token": self._token(provider_sandbox_id), "Content-Type": "application/json"},
            json_body={"command": command, "timeout_s": timeout_sec, "env": env_vars or {}},
            timeout=max(30.0, timeout_sec + 5),
        )
        return _result(command, data.get("exitCode", data.get("exit_code")), data.get("stdout"), data.get("stderr"), started)

    def upload_file(self, provider_sandbox_id: str, remote_path: str, content: bytes) -> None:
        if provider_sandbox_id.startswith("sim_superserve_"):
            return self._get_sim().upload_file(provider_sandbox_id.removeprefix("sim_superserve_"), remote_path, content)
        self._call(
            "POST",
            f"{self._data_host()}/files",
            headers={"X-Access-Token": self._token(provider_sandbox_id), "Content-Type": "application/octet-stream"},
            content=content,
            params={"path": remote_path},
        )

    def download_file(self, provider_sandbox_id: str, remote_path: str) -> bytes:
        if provider_sandbox_id.startswith("sim_superserve_"):
            return self._get_sim().download_file(provider_sandbox_id.removeprefix("sim_superserve_"), remote_path)
        data = self._call(
            "GET",
            f"{self._data_host()}/files",
            headers={"X-Access-Token": self._token(provider_sandbox_id)},
            params={"path": remote_path},
        )
        return data if isinstance(data, (bytes, bytearray)) else str(data).encode()

    def terminate(self, provider_sandbox_id: str) -> None:
        if provider_sandbox_id.startswith("sim_superserve_"):
            self._get_sim().terminate(provider_sandbox_id.removeprefix("sim_superserve_"))
            return
        self._call("DELETE", f"{self.endpoint}/sandboxes/{quote(provider_sandbox_id)}")
        with self._lock:
            self._sdk_handles.pop(provider_sandbox_id, None)


class Agent37Adapter(_Startup):
    """Agent37 sandboxes. Docs: https://www.agent37.com/docs/agents-api/overview"""

    def spawn(self, request: SandboxRequest) -> str:
        if self._require_key_or_sim():
            return f"sim_agent37_{self._sim_spawn(request)}"
        deny = self._guard_egress(request)
        body: Dict[str, Any] = {"template": (request.metadata or {}).get("agent37_template", "agent37-base")}
        if deny:
            body["network"] = "deny-all"
        data = self._call("POST", f"{self.endpoint}/v1/instances", json_body=body, timeout=90.0)
        sid = data.get("id")
        if not sid:
            raise AdapterError("Agent37 create returned no instance id")
        if deny:
            got = self._call("GET", f"{self.endpoint}/v1/instances/{quote(sid)}")
            network = got.get("network")
            confirm_or_destroy(self, sid, network == "deny-all", f"network read back as {network!r}")
        self._upload_initial_files(sid, request)
        return sid

    def exec(self, provider_sandbox_id: str, command: str, timeout_sec: int = 120, env_vars: Optional[Dict[str, str]] = None) -> ExecResult:
        if provider_sandbox_id.startswith("sim_agent37_"):
            return self._get_sim().exec(provider_sandbox_id.removeprefix("sim_agent37_"), command, timeout_sec, env_vars)
        started = time.perf_counter()
        data = self._call(
            "POST",
            f"https://sandbox.agent37.app/v1/instances/{quote(provider_sandbox_id)}/exec",
            headers={"X-Agent37-Key": self.api_key, "Content-Type": "application/json"},
            json_body={"command": command},
            timeout=max(30.0, timeout_sec + 5),
        )
        return _result(command, data.get("exit_code"), data.get("stdout"), data.get("stderr"), started)

    def upload_file(self, provider_sandbox_id: str, remote_path: str, content: bytes) -> None:
        if provider_sandbox_id.startswith("sim_agent37_"):
            return self._get_sim().upload_file(provider_sandbox_id.removeprefix("sim_agent37_"), remote_path, content)
        self._shell_files(provider_sandbox_id, remote_path, content)

    def download_file(self, provider_sandbox_id: str, remote_path: str) -> bytes:
        if provider_sandbox_id.startswith("sim_agent37_"):
            return self._get_sim().download_file(provider_sandbox_id.removeprefix("sim_agent37_"), remote_path)
        return self._shell_files(provider_sandbox_id, remote_path) or b""

    def terminate(self, provider_sandbox_id: str) -> None:
        if provider_sandbox_id.startswith("sim_agent37_"):
            self._get_sim().terminate(provider_sandbox_id.removeprefix("sim_agent37_"))
            return
        self._call("DELETE", f"{self.endpoint}/v1/instances/{quote(provider_sandbox_id)}")


class InstaboxAdapter(_Startup):
    """InstaBox machines. Docs: https://instabox.sh/docs/api-reference/introduction"""

    def _headers(self) -> Dict[str, str]:
        return {"X-API-Key": self.api_key, "Content-Type": "application/json"}

    def _wait(self, operation: Dict[str, Any]) -> Dict[str, Any]:
        op_id = operation.get("id")
        if not op_id:
            raise AdapterError("InstaBox operation response had no id")
        deadline = time.time() + 120
        current = operation
        while current.get("state") not in ("succeeded", "failed"):
            if time.time() > deadline:
                raise AdapterError(f"InstaBox operation {op_id} did not finish")
            current = self._call("GET", f"{self.endpoint}/v1/operations/{quote(op_id)}", params={"wait": "25s"}, timeout=40.0)
        if current.get("state") != "succeeded":
            err = current.get("error") or {}
            raise AdapterError(f"InstaBox operation failed: {err.get('message') or current.get('state')}")
        return current

    def spawn(self, request: SandboxRequest) -> str:
        if self._require_key_or_sim():
            return f"sim_instabox_{self._sim_spawn(request)}"
        deny = self._guard_egress(request)
        body: Dict[str, Any] = {"templateId": (request.metadata or {}).get("instabox_template", "agent-browser")}
        if deny:
            body["networkPolicy"] = {"outbound": "restricted", "allowDomains": [], "allowCidrs": []}
        if request.env_vars:
            body["env"] = dict(request.env_vars)
        headers = self._headers()
        headers["Idempotency-Key"] = uuid.uuid4().hex
        created = self._call("POST", f"{self.endpoint}/v1/machines", headers=headers, json_body=body, timeout=60.0)
        self._wait(created)
        sid = created.get("machineId")
        if not sid:
            raise AdapterError("InstaBox create returned no machine id")
        if deny:
            got = self._call("GET", f"{self.endpoint}/v1/machines/{quote(sid)}")
            policy = got.get("networkPolicy") or {}
            confirmed = (
                policy.get("outbound") == "restricted"
                and not (policy.get("allowDomains") or [])
                and not (policy.get("allowCidrs") or [])
            )
            confirm_or_destroy(self, sid, confirmed, f"networkPolicy read back as {policy!r}")
        self._upload_initial_files(sid, request)
        return sid

    def exec(self, provider_sandbox_id: str, command: str, timeout_sec: int = 120, env_vars: Optional[Dict[str, str]] = None) -> ExecResult:
        if provider_sandbox_id.startswith("sim_instabox_"):
            return self._get_sim().exec(provider_sandbox_id.removeprefix("sim_instabox_"), command, timeout_sec, env_vars)
        started = time.perf_counter()
        data = self._call(
            "POST",
            f"{self.endpoint}/v1/machines/{quote(provider_sandbox_id)}/exec",
            json_body={"cmd": command, "timeoutSeconds": min(timeout_sec, 600), "envs": env_vars or {}},
            timeout=max(30.0, min(timeout_sec, 600) + 5),
        )
        return _result(command, data.get("exitCode"), data.get("stdout"), data.get("stderr"), started)

    def upload_file(self, provider_sandbox_id: str, remote_path: str, content: bytes) -> None:
        if provider_sandbox_id.startswith("sim_instabox_"):
            return self._get_sim().upload_file(provider_sandbox_id.removeprefix("sim_instabox_"), remote_path, content)
        self._call(
            "PUT",
            f"{self.endpoint}/v1/machines/{quote(provider_sandbox_id)}/files",
            headers={"X-API-Key": self.api_key, "Content-Type": "application/octet-stream"},
            content=content,
            params={"path": remote_path, "parents": "true"},
        )

    def download_file(self, provider_sandbox_id: str, remote_path: str) -> bytes:
        if provider_sandbox_id.startswith("sim_instabox_"):
            return self._get_sim().download_file(provider_sandbox_id.removeprefix("sim_instabox_"), remote_path)
        data = self._call(
            "GET",
            f"{self.endpoint}/v1/machines/{quote(provider_sandbox_id)}/files/content",
            params={"path": remote_path},
        )
        return data if isinstance(data, (bytes, bytearray)) else str(data).encode()

    def terminate(self, provider_sandbox_id: str) -> None:
        if provider_sandbox_id.startswith("sim_instabox_"):
            self._get_sim().terminate(provider_sandbox_id.removeprefix("sim_instabox_"))
            return
        headers = self._headers()
        headers["Idempotency-Key"] = uuid.uuid4().hex
        headers["X-Confirm-Delete"] = provider_sandbox_id
        deleted = self._call(
            "DELETE",
            f"{self.endpoint}/v1/machines/{quote(provider_sandbox_id)}",
            headers=headers,
        )
        if isinstance(deleted, dict) and deleted.get("id"):
            self._wait(deleted)


class MaritimeAdapter(_Startup):
    """Maritime virtual machines. Docs: https://maritime.sh/docs/ephemeral-sandboxes"""

    def spawn(self, request: SandboxRequest) -> str:
        if self._require_key_or_sim():
            return f"sim_maritime_{self._sim_spawn(request)}"
        deny = self._guard_egress(request)
        body: Dict[str, Any] = {"from": "base", "size": "small", "idleMinutes": 5, "timeLimitMinutes": 60}
        if deny:
            body["network"] = {"internet": {"mode": "none"}}
        if request.env_vars:
            body["env"] = dict(request.env_vars)
        data = self._call("POST", f"{self.endpoint}/api/sandboxes/ephemeral", json_body=body, timeout=90.0)
        sid = data.get("id")
        if not sid or not data.get("dataPlaneUrl") or not data.get("secret"):
            raise AdapterError("Maritime create returned no sandbox id, data plane URL, or secret")
        with self._lock:
            self._sdk_handles[sid] = {"url": str(data["dataPlaneUrl"]).rstrip("/"), "secret": data["secret"]}
        if deny:
            net = self._call("GET", f"{self.endpoint}/api/v1/network/workloads/sandbox/{quote(sid)}")
            internet = (net.get("internet") or {}) if isinstance(net, dict) else {}
            mode = internet.get("mode")
            enforcement = net.get("enforcement")
            confirmed = mode == "none" and enforcement == "active" and not net.get("access")
            # enforcement pending is not confirmation that the host applied the policy.
            if enforcement == "pending":
                confirmed = False
            confirm_or_destroy(self, sid, confirmed, f"internet mode {mode!r}, enforcement {enforcement!r}")
        self._upload_initial_files(sid, request)
        return sid

    def _plane(self, sid: str) -> Dict[str, str]:
        with self._lock:
            handle = self._sdk_handles.get(sid)
        if not handle:
            got = self._call("GET", f"{self.endpoint}/v1/sandboxes/{quote(sid)}")
            handle = {"url": str(got.get("dataPlaneUrl") or "").rstrip("/"), "secret": got.get("secret") or ""}
            with self._lock:
                self._sdk_handles[sid] = handle
        if not handle.get("url") or not handle.get("secret"):
            raise AdapterError("Maritime sandbox is missing its data plane URL or secret")
        return handle

    def exec(self, provider_sandbox_id: str, command: str, timeout_sec: int = 120, env_vars: Optional[Dict[str, str]] = None) -> ExecResult:
        if provider_sandbox_id.startswith("sim_maritime_"):
            return self._get_sim().exec(provider_sandbox_id.removeprefix("sim_maritime_"), command, timeout_sec, env_vars)
        handle = self._plane(provider_sandbox_id)
        started = time.perf_counter()
        data = self._call(
            "POST",
            f"{handle['url']}/commands",
            headers={"X-Maritime-Token": handle["secret"], "Content-Type": "application/json"},
            json_body={"cmd": command},
            timeout=max(30.0, timeout_sec + 5),
        )
        return _result(command, data.get("exitCode", data.get("exit_code")), data.get("stdout"), data.get("stderr"), started)

    def upload_file(self, provider_sandbox_id: str, remote_path: str, content: bytes) -> None:
        if provider_sandbox_id.startswith("sim_maritime_"):
            return self._get_sim().upload_file(provider_sandbox_id.removeprefix("sim_maritime_"), remote_path, content)
        self._shell_files(provider_sandbox_id, remote_path, content)

    def download_file(self, provider_sandbox_id: str, remote_path: str) -> bytes:
        if provider_sandbox_id.startswith("sim_maritime_"):
            return self._get_sim().download_file(provider_sandbox_id.removeprefix("sim_maritime_"), remote_path)
        return self._shell_files(provider_sandbox_id, remote_path) or b""

    def terminate(self, provider_sandbox_id: str) -> None:
        if provider_sandbox_id.startswith("sim_maritime_"):
            self._get_sim().terminate(provider_sandbox_id.removeprefix("sim_maritime_"))
            return
        self._call("DELETE", f"{self.endpoint}/api/sandboxes/ephemeral/{quote(provider_sandbox_id)}")
        with self._lock:
            self._sdk_handles.pop(provider_sandbox_id, None)


class TensorlakeAdapter(_Startup):
    """Tensorlake sandboxes. Docs: https://docs.tensorlake.ai/sandboxes/firewalls"""

    def spawn(self, request: SandboxRequest) -> str:
        if self._require_key_or_sim():
            return f"sim_tensorlake_{self._sim_spawn(request)}"
        deny = self._guard_egress(request)
        body: Dict[str, Any] = {"timeout_secs": request.timeout_sec}
        if deny:
            body["network"] = {"allow_internet_access": False, "allow_out": []}
        data = self._call("POST", f"{self.endpoint}/sandboxes", json_body=body, timeout=90.0)
        sid = data.get("id") or data.get("sandbox_id")
        if not sid:
            raise AdapterError("Tensorlake create returned no sandbox id")
        if deny:
            got = self._call("GET", f"{self.endpoint}/sandboxes/{quote(sid)}")
            policy = got.get("network_policy") or {}
            confirmed = policy.get("allow_internet_access") is False and not (policy.get("allow_out") or [])
            confirm_or_destroy(self, sid, confirmed, f"network_policy read back as {policy!r}")
        self._upload_initial_files(sid, request)
        return sid

    def _proxy(self, sid: str) -> str:
        return f"https://{sid}.sandbox.tensorlake.ai"

    def exec(self, provider_sandbox_id: str, command: str, timeout_sec: int = 120, env_vars: Optional[Dict[str, str]] = None) -> ExecResult:
        if provider_sandbox_id.startswith("sim_tensorlake_"):
            return self._get_sim().exec(provider_sandbox_id.removeprefix("sim_tensorlake_"), command, timeout_sec, env_vars)
        started = time.perf_counter()
        raw = self._call(
            "POST",
            f"{self._proxy(provider_sandbox_id)}/api/v1/processes/run",
            json_body={"command": "sh", "args": ["-c", command], "env": env_vars or {}, "timeout": timeout_sec},
            timeout=max(30.0, timeout_sec + 5),
        )
        text = raw.decode() if isinstance(raw, (bytes, bytearray)) else (raw if isinstance(raw, str) else json.dumps(raw))
        stdout, stderr, code = [], [], 0
        for line in text.splitlines():
            if not line.startswith("data:"):
                continue
            try:
                event = json.loads(line[5:].strip())
            except json.JSONDecodeError:
                continue
            if "exit_code" in event:
                code = event.get("exit_code") or 0
            elif event.get("stream") == "stderr":
                stderr.append(str(event.get("line") or ""))
            elif "line" in event:
                stdout.append(str(event.get("line") or ""))
        return _result(command, code, "\n".join(stdout), "\n".join(stderr), started)

    def upload_file(self, provider_sandbox_id: str, remote_path: str, content: bytes) -> None:
        if provider_sandbox_id.startswith("sim_tensorlake_"):
            return self._get_sim().upload_file(provider_sandbox_id.removeprefix("sim_tensorlake_"), remote_path, content)
        self._call(
            "PUT",
            f"{self._proxy(provider_sandbox_id)}/api/v1/files",
            headers={"Authorization": f"Bearer {self.api_key}", "Content-Type": "application/octet-stream"},
            content=content,
            params={"path": remote_path},
        )

    def download_file(self, provider_sandbox_id: str, remote_path: str) -> bytes:
        if provider_sandbox_id.startswith("sim_tensorlake_"):
            return self._get_sim().download_file(provider_sandbox_id.removeprefix("sim_tensorlake_"), remote_path)
        data = self._call(
            "GET",
            f"{self._proxy(provider_sandbox_id)}/api/v1/files",
            params={"path": remote_path},
        )
        return data if isinstance(data, (bytes, bytearray)) else str(data).encode()

    def terminate(self, provider_sandbox_id: str) -> None:
        if provider_sandbox_id.startswith("sim_tensorlake_"):
            self._get_sim().terminate(provider_sandbox_id.removeprefix("sim_tensorlake_"))
            return
        self._call("DELETE", f"{self.endpoint}/sandboxes/{quote(provider_sandbox_id)}")


class DeclawAdapter(_Startup):
    """Declaw sandboxes. Disabled: public platform closed on 2026-10-25. See https://www.npmjs.com/package/@declaw/sdk"""

    def _headers(self) -> Dict[str, str]:
        return {"X-API-Key": self.api_key, "Content-Type": "application/json"}

    def _declaw(self, method: str, url: str, **kwargs: Any) -> Any:
        try:
            return self._call(method, url, http2=True, **kwargs)
        except AdapterError as exc:
            if "h2" in str(exc).lower() or "http2" in str(exc).lower():
                raise AdapterError(
                    "Declaw Cloud requires HTTP/2. Install the h2 package (`pip install h2`) and retry."
                ) from exc
            raise

    def spawn(self, request: SandboxRequest) -> str:
        if not self.spec.enabled:
            raise AdapterError("Declaw is disabled because its public platform closed on 2026-10-25.")
        if self._require_key_or_sim():
            return f"sim_declaw_{self._sim_spawn(request)}"
        if wants_deny_all(request) and not self.spec.capabilities.supports_egress_policy:
            raise AdapterError("Declaw cannot enforce deny-all egress. BoxRouter refuses the sandbox.")
        deny = self._guard_egress(request)
        body: Dict[str, Any] = {"template": "base", "timeout": request.timeout_sec}
        if deny:
            body["network"] = {"deny_out": ["0.0.0.0/0"], "allow_out": []}
        if request.env_vars:
            body["envs"] = dict(request.env_vars)
        data = self._declaw("POST", f"{self.endpoint}/sandboxes", json_body=body, timeout=60.0)
        sid = data.get("sandbox_id")
        if not sid:
            raise AdapterError("Declaw create returned no sandbox id")
        if deny:
            got = self._declaw("GET", f"{self.endpoint}/sandboxes/{quote(sid)}")
            network = got.get("network") or {}
            deny_out = network.get("deny_out") or []
            allow_out = network.get("allow_out") or []
            confirmed = ("0.0.0.0/0" in deny_out or "*" in deny_out) and not allow_out
            confirm_or_destroy(self, sid, confirmed, f"network read back as {network!r}")
        self._upload_initial_files(sid, request)
        return sid

    def exec(self, provider_sandbox_id: str, command: str, timeout_sec: int = 120, env_vars: Optional[Dict[str, str]] = None) -> ExecResult:
        if provider_sandbox_id.startswith("sim_declaw_"):
            return self._get_sim().exec(provider_sandbox_id.removeprefix("sim_declaw_"), command, timeout_sec, env_vars)
        started = time.perf_counter()
        data = self._declaw(
            "POST",
            f"{self.endpoint}/sandboxes/{quote(provider_sandbox_id)}/commands",
            json_body={"cmd": command, "timeout": timeout_sec, "envs": env_vars or {}},
            timeout=max(30.0, timeout_sec + 5),
        )
        return _result(command, data.get("exit_code"), data.get("stdout"), data.get("stderr"), started)

    def upload_file(self, provider_sandbox_id: str, remote_path: str, content: bytes) -> None:
        if provider_sandbox_id.startswith("sim_declaw_"):
            return self._get_sim().upload_file(provider_sandbox_id.removeprefix("sim_declaw_"), remote_path, content)
        self._declaw(
            "PUT",
            f"{self.endpoint}/sandboxes/{quote(provider_sandbox_id)}/files/raw",
            headers={"X-API-Key": self.api_key, "Content-Type": "application/octet-stream"},
            content=content,
            params={"path": remote_path},
        )

    def download_file(self, provider_sandbox_id: str, remote_path: str) -> bytes:
        if provider_sandbox_id.startswith("sim_declaw_"):
            return self._get_sim().download_file(provider_sandbox_id.removeprefix("sim_declaw_"), remote_path)
        data = self._declaw(
            "GET",
            f"{self.endpoint}/sandboxes/{quote(provider_sandbox_id)}/files",
            params={"path": remote_path},
        )
        if isinstance(data, (bytes, bytearray)):
            return bytes(data)
        if isinstance(data, dict) and "data" in data:
            return str(data.get("data") or "").encode()
        return str(data).encode()

    def terminate(self, provider_sandbox_id: str) -> None:
        if provider_sandbox_id.startswith("sim_declaw_"):
            self._get_sim().terminate(provider_sandbox_id.removeprefix("sim_declaw_"))
            return
        self._declaw("DELETE", f"{self.endpoint}/sandboxes/{quote(provider_sandbox_id)}")


class NovitaSandboxAdapter(_Startup):
    """Novita Agent Sandbox. Docs: https://docs.novita.ai/guides/sandbox-internet-access"""

    def _sdk(self) -> Any:
        mod = self._try_import("novita_sandbox")
        if mod is None or not hasattr(mod, "Novita"):
            raise AdapterError(
                "Novita sandbox exec and files need the official SDK. "
                "Install it with `pip install novita-sandbox` and set NOVITA_API_KEY."
            )
        return mod.Novita(api_key=self.api_key)

    def spawn(self, request: SandboxRequest) -> str:
        if self._require_key_or_sim():
            return f"sim_novita_{self._sim_spawn(request)}"
        deny = self._guard_egress(request)
        client = self._sdk()
        kwargs: Dict[str, Any] = {"timeout": request.timeout_sec}
        if request.env_vars:
            kwargs["envs"] = dict(request.env_vars)
        if deny:
            kwargs["allow_internet_access"] = False
        sandbox = client.sandbox.create("base", **kwargs)
        sid = getattr(sandbox, "sandbox_id", None)
        if not sid:
            raise AdapterError("Novita create returned no sandbox id")
        with self._lock:
            self._sdk_handles[sid] = sandbox
        if deny:
            confirmed = False
            detail = "allow_internet_access was not read back"
            getter = getattr(sandbox, "get_info", None)
            if callable(getter):
                info = getter()
                flag = getattr(info, "allow_internet_access", None)
                confirmed = flag is False
                detail = f"allow_internet_access read back as {flag!r}"
            else:
                got = self._call(
                    "GET",
                    f"{self.endpoint}/sandboxes/{quote(sid)}",
                    headers={"X-API-Key": self.api_key},
                )
                flag = got.get("allowInternetAccess", got.get("allow_internet_access"))
                confirmed = flag is False
                detail = f"allowInternetAccess read back as {flag!r}"
            confirm_or_destroy(self, sid, confirmed, detail)
        self._upload_initial_files(sid, request)
        return sid

    def _box(self, sid: str) -> Any:
        with self._lock:
            box = self._sdk_handles.get(sid)
        if box is None:
            client = self._sdk()
            connect = getattr(client.sandbox, "connect", None)
            if not callable(connect):
                raise AdapterError("Novita SDK cannot reconnect to an existing sandbox")
            box = connect(sid)
            with self._lock:
                self._sdk_handles[sid] = box
        return box

    def exec(self, provider_sandbox_id: str, command: str, timeout_sec: int = 120, env_vars: Optional[Dict[str, str]] = None) -> ExecResult:
        if provider_sandbox_id.startswith("sim_novita_"):
            return self._get_sim().exec(provider_sandbox_id.removeprefix("sim_novita_"), command, timeout_sec, env_vars)
        started = time.perf_counter()
        result = self._box(provider_sandbox_id).commands.run(command, timeout=timeout_sec, envs=env_vars or None)
        return _result(command, getattr(result, "exit_code", 0), getattr(result, "stdout", ""), getattr(result, "stderr", ""), started)

    def upload_file(self, provider_sandbox_id: str, remote_path: str, content: bytes) -> None:
        if provider_sandbox_id.startswith("sim_novita_"):
            return self._get_sim().upload_file(provider_sandbox_id.removeprefix("sim_novita_"), remote_path, content)
        self._box(provider_sandbox_id).files.write(remote_path, content)

    def download_file(self, provider_sandbox_id: str, remote_path: str) -> bytes:
        if provider_sandbox_id.startswith("sim_novita_"):
            return self._get_sim().download_file(provider_sandbox_id.removeprefix("sim_novita_"), remote_path)
        data = self._box(provider_sandbox_id).files.read(remote_path)
        return data if isinstance(data, (bytes, bytearray)) else str(data).encode()

    def terminate(self, provider_sandbox_id: str) -> None:
        if provider_sandbox_id.startswith("sim_novita_"):
            self._get_sim().terminate(provider_sandbox_id.removeprefix("sim_novita_"))
            return
        box = self._box(provider_sandbox_id)
        killer = getattr(box, "kill", None)
        if callable(killer):
            killer()
        else:
            self._sdk().sandbox.kill(provider_sandbox_id)
        with self._lock:
            self._sdk_handles.pop(provider_sandbox_id, None)


class MicrosandboxAdapter(BaseCloudAdapter):
    """microsandbox local runtime or managed cloud. Docs: https://docs.microsandbox.dev/networking/overview"""

    def _remote(self) -> bool:
        backend = os.environ.get("MSB_BACKEND", "").strip().lower()
        return backend in ("remote", "cloud")

    def _require_ready(self) -> None:
        if self._remote():
            if not self.api_key:
                raise AdapterError("Missing API key 'MSB_API_KEY' for provider 'microsandbox' cloud mode.")
            return
        if self._try_import("microsandbox") is None:
            raise AdapterError(
                "microsandbox local mode needs the official SDK. "
                "Install it with `pip install microsandbox`, or set MSB_BACKEND=remote and MSB_API_KEY for cloud."
            )

    def spawn(self, request: SandboxRequest) -> str:
        if self.allow_simulated and not self.api_key and self._try_import("microsandbox") is None and not self._remote():
            return f"sim_microsandbox_{self._sim_spawn(request)}"
        self._require_ready()
        if wants_allowlist(request):
            reject_allowlist(self.spec.id)
        deny = wants_deny_all(request)
        mod = self._try_import("microsandbox")
        if mod is None:
            raise AdapterError("microsandbox SDK is not installed. Run `pip install microsandbox`.")

        async def _create() -> Any:
            kwargs: Dict[str, Any] = {"image": (request.metadata or {}).get("microsandbox_image", "python")}
            if deny:
                network_cls = getattr(mod, "Network", None)
                if network_cls is None or not hasattr(network_cls, "none"):
                    raise AdapterError("Installed microsandbox SDK cannot disable networking, so deny-all cannot be enforced.")
                kwargs["network"] = network_cls.none()
            name = f"boxrouter-{uuid.uuid4().hex[:10]}"
            if self._remote():
                remote = mod.RemoteContext.from_env()
                return await remote.sandboxes.create(name, **kwargs) if hasattr(remote, "sandboxes") else await mod.Sandbox.create(name, **kwargs)
            return await mod.Sandbox.create(name, **kwargs)

        sandbox = _run_async(_create)
        sid = getattr(sandbox, "id", None) or getattr(sandbox, "name", None)
        if not sid:
            raise AdapterError("microsandbox create returned no sandbox id")
        with self._lock:
            self._sdk_handles[str(sid)] = sandbox
        if deny:
            confirmed = False
            detail = "network.enabled was not read back"
            if self._remote() and self.api_key:
                got = httpx.get(
                    f"{self.endpoint}/v1/sandboxes/{quote(str(sid))}",
                    headers={"Authorization": f"Bearer {self.api_key}"},
                    timeout=30.0,
                )
                got.raise_for_status()
                spec = (got.json() or {}).get("spec") or {}
                enabled = (spec.get("network") or {}).get("enabled")
                confirmed = enabled is False
                detail = f"spec.network.enabled read back as {enabled!r}"
            else:
                info = getattr(sandbox, "config", None) or getattr(sandbox, "spec", None)
                network = getattr(info, "network", None) if info is not None else None
                enabled = getattr(network, "enabled", None) if network is not None else None
                if enabled is None and isinstance(network, dict):
                    enabled = network.get("enabled")
                confirmed = enabled is False
                detail = f"local network.enabled read back as {enabled!r}"
            confirm_or_destroy(self, str(sid), confirmed, detail)
        self._upload_initial_files(str(sid), request)
        return str(sid)

    def _box(self, sid: str) -> Any:
        with self._lock:
            box = self._sdk_handles.get(sid)
        if box is None:
            raise AdapterError("microsandbox handle is not available in this process")
        return box

    def exec(self, provider_sandbox_id: str, command: str, timeout_sec: int = 120, env_vars: Optional[Dict[str, str]] = None) -> ExecResult:
        if provider_sandbox_id.startswith("sim_microsandbox_"):
            return self._get_sim().exec(provider_sandbox_id.removeprefix("sim_microsandbox_"), command, timeout_sec, env_vars)
        started = time.perf_counter()
        box = self._box(provider_sandbox_id)

        async def _exec() -> Any:
            return await box.exec("sh", ["-c", command], timeout=float(timeout_sec), env=env_vars or None)

        out = _run_async(_exec)
        stdout = getattr(out, "stdout_text", None)
        if stdout is None:
            stdout = getattr(out, "stdout", "")
        stderr = getattr(out, "stderr_text", None)
        if stderr is None:
            stderr = getattr(out, "stderr", "")
        return _result(command, getattr(out, "exit_code", 0), stdout, stderr, started)

    def upload_file(self, provider_sandbox_id: str, remote_path: str, content: bytes) -> None:
        if provider_sandbox_id.startswith("sim_microsandbox_"):
            return self._get_sim().upload_file(provider_sandbox_id.removeprefix("sim_microsandbox_"), remote_path, content)
        box = self._box(provider_sandbox_id)
        fs = getattr(box, "fs", None) or getattr(box, "files", None)
        writer = getattr(fs, "write", None) if fs is not None else None
        if not callable(writer):
            raise AdapterError("microsandbox SDK does not expose a file write method")

        async def _write() -> None:
            result = writer(remote_path, content)
            if asyncio.iscoroutine(result):
                await result

        _run_async(_write)

    def download_file(self, provider_sandbox_id: str, remote_path: str) -> bytes:
        if provider_sandbox_id.startswith("sim_microsandbox_"):
            return self._get_sim().download_file(provider_sandbox_id.removeprefix("sim_microsandbox_"), remote_path)
        box = self._box(provider_sandbox_id)
        fs = getattr(box, "fs", None) or getattr(box, "files", None)
        reader = getattr(fs, "read", None) if fs is not None else None
        if not callable(reader):
            raise AdapterError("microsandbox SDK does not expose a file read method")

        async def _read() -> Any:
            result = reader(remote_path)
            if asyncio.iscoroutine(result):
                return await result
            return result

        data = _run_async(_read)
        return data if isinstance(data, (bytes, bytearray)) else str(data).encode()

    def terminate(self, provider_sandbox_id: str) -> None:
        if provider_sandbox_id.startswith("sim_microsandbox_"):
            self._get_sim().terminate(provider_sandbox_id.removeprefix("sim_microsandbox_"))
            return
        box = self._box(provider_sandbox_id)

        async def _stop() -> None:
            destroy = getattr(box, "destroy", None) or getattr(box, "stop", None)
            if not callable(destroy):
                raise AdapterError("microsandbox SDK cannot destroy the sandbox")
            result = destroy()
            if asyncio.iscoroutine(result):
                await result

        _run_async(_stop)
        with self._lock:
            self._sdk_handles.pop(provider_sandbox_id, None)


class BoxliteAdapter(BaseCloudAdapter):
    """BoxLite local microVM or Cloud REST. Docs: https://docs.boxlite.ai/manage-sandbox/network-access"""

    def _cloud(self) -> bool:
        return bool(self.api_key)

    def spawn(self, request: SandboxRequest) -> str:
        if wants_allowlist(request):
            reject_allowlist(self.spec.id)
        deny = wants_deny_all(request)
        if self._cloud():
            return self._spawn_cloud(request, deny)
        if self.allow_simulated and self._try_import("boxlite") is None:
            return f"sim_boxlite_{self._sim_spawn(request)}"
        return self._spawn_local(request, deny)

    def _network_disabled(self) -> Dict[str, Any]:
        return {"outbound": {"mode": "disabled"}, "inbound": {"mode": "disabled"}}

    def _spawn_cloud(self, request: SandboxRequest, deny: bool) -> str:
        body: Dict[str, Any] = {"image": (request.metadata or {}).get("boxlite_image", "python:slim")}
        if deny:
            body["network"] = self._network_disabled()
        if request.env_vars:
            body["env"] = [[k, v] for k, v in request.env_vars.items()]
        try:
            response = httpx.post(
                f"{self.endpoint}/v1/boxes",
                headers={"Authorization": f"Bearer {self.api_key}", "Content-Type": "application/json"},
                json=body,
                timeout=60.0,
            )
            response.raise_for_status()
            data = response.json()
        except httpx.HTTPError as exc:
            raise AdapterError(f"boxlite create failed: {exc}") from exc
        sid = data.get("id") or data.get("box_id")
        if not sid:
            raise AdapterError("BoxLite create returned no box id")
        if deny:
            got = httpx.get(
                f"{self.endpoint}/v1/boxes/{quote(sid)}",
                headers={"Authorization": f"Bearer {self.api_key}"},
                timeout=30.0,
            )
            got.raise_for_status()
            network = (got.json() or {}).get("network") or {}
            outbound = network.get("outbound") or {}
            mode = outbound.get("mode") or network.get("mode")
            confirm_or_destroy(self, sid, mode == "disabled", f"outbound mode read back as {mode!r}")
        self._upload_initial_files(sid, request)
        return sid

    def _spawn_local(self, request: SandboxRequest, deny: bool) -> str:
        mod = self._try_import("boxlite")
        if mod is None:
            raise AdapterError(
                "BoxLite local mode needs the official SDK. Install it with `pip install boxlite`, "
                "or set BOXLITE_API_KEY to use BoxLite Cloud."
            )
        runtime = mod.Boxlite.default()
        options_kw: Dict[str, Any] = {"image": (request.metadata or {}).get("boxlite_image", "python:slim")}
        if deny:
            options_kw["network"] = mod.NetworkSpec(outbound=mod.OutboundNetworkSpec(mode="disabled"))
        if request.env_vars:
            options_kw["env"] = list(request.env_vars.items())

        async def _create() -> Any:
            box = await runtime.create(mod.BoxOptions(**options_kw))
            start = getattr(box, "start", None)
            if callable(start):
                started = start()
                if asyncio.iscoroutine(started):
                    await started
            return box

        box = _run_async(_create)
        sid = str(getattr(box, "id", "") or "")
        if not sid:
            raise AdapterError("BoxLite local create returned no box id")
        with self._lock:
            self._sdk_handles[sid] = box
        if deny:
            async def _info() -> Any:
                info = box.info()
                if asyncio.iscoroutine(info):
                    return await info
                return info

            info = _run_async(_info)
            network = getattr(info, "network", None)
            outbound = getattr(network, "outbound", None) if network is not None else None
            mode = getattr(outbound, "mode", None) if outbound is not None else getattr(network, "mode", None)
            confirm_or_destroy(self, sid, mode == "disabled", f"local outbound mode read back as {mode!r}")
        self._upload_initial_files(sid, request)
        return sid

    def exec(self, provider_sandbox_id: str, command: str, timeout_sec: int = 120, env_vars: Optional[Dict[str, str]] = None) -> ExecResult:
        if provider_sandbox_id.startswith("sim_boxlite_"):
            return self._get_sim().exec(provider_sandbox_id.removeprefix("sim_boxlite_"), command, timeout_sec, env_vars)
        started = time.perf_counter()
        if self._cloud() and provider_sandbox_id not in self._sdk_handles:
            try:
                response = httpx.post(
                    f"{self.endpoint}/v1/boxes/{quote(provider_sandbox_id)}/exec",
                    headers={"Authorization": f"Bearer {self.api_key}", "Content-Type": "application/json"},
                    json={"command": "sh", "args": ["-c", command], "sync": True, "timeout_secs": timeout_sec},
                    timeout=max(30.0, timeout_sec + 5),
                )
                response.raise_for_status()
                data = response.json()
            except httpx.HTTPError as exc:
                raise AdapterError(f"boxlite exec failed: {exc}") from exc
            return _result(command, data.get("exit_code"), data.get("stdout"), data.get("stderr"), started)
        box = self._sdk_handles.get(provider_sandbox_id)
        if box is None:
            raise AdapterError("BoxLite local handle is not available in this process")

        async def _exec() -> Any:
            result = box.exec("sh", "-c", command, timeout=float(timeout_sec), env=env_vars or None)
            if asyncio.iscoroutine(result):
                return await result
            return result

        out = _run_async(_exec)
        return _result(command, getattr(out, "exit_code", 0), getattr(out, "stdout", ""), getattr(out, "stderr", ""), started)

    def upload_file(self, provider_sandbox_id: str, remote_path: str, content: bytes) -> None:
        if provider_sandbox_id.startswith("sim_boxlite_"):
            return self._get_sim().upload_file(provider_sandbox_id.removeprefix("sim_boxlite_"), remote_path, content)
        if self._cloud() and provider_sandbox_id not in self._sdk_handles:
            self._cloud_shell(provider_sandbox_id, remote_path, content)
            return
        self._local_copy(provider_sandbox_id, remote_path, content)

    def download_file(self, provider_sandbox_id: str, remote_path: str) -> bytes:
        if provider_sandbox_id.startswith("sim_boxlite_"):
            return self._get_sim().download_file(provider_sandbox_id.removeprefix("sim_boxlite_"), remote_path)
        if self._cloud() and provider_sandbox_id not in self._sdk_handles:
            res = self.exec(provider_sandbox_id, "base64 -w0 " + json.dumps(remote_path))
            if res.exit_code != 0:
                raise AdapterError(f"boxlite download failed: {res.stderr or res.stdout}")
            return base64.b64decode(res.stdout.strip() or b"")
        return self._local_copy(provider_sandbox_id, remote_path, None) or b""

    def _cloud_shell(self, sid: str, path: str, content: bytes) -> None:
        payload = base64.b64encode(content).decode("ascii")
        script = "printf '%s' " + json.dumps(payload) + " | base64 -d > " + json.dumps(path)
        res = self.exec(sid, script, timeout_sec=60)
        if res.exit_code != 0:
            raise AdapterError(f"boxlite upload failed: {res.stderr or res.stdout}")

    def _local_copy(self, sid: str, remote_path: str, content: Optional[bytes]) -> Optional[bytes]:
        import tempfile

        box = self._sdk_handles.get(sid)
        if box is None:
            raise AdapterError("BoxLite local handle is not available in this process")
        if content is None:
            fd, host = tempfile.mkstemp()
            os.close(fd)
            try:
                async def _out() -> None:
                    result = box.copy_out(remote_path, host)
                    if asyncio.iscoroutine(result):
                        await result

                _run_async(_out)
                with open(host, "rb") as handle:
                    return handle.read()
            finally:
                os.unlink(host)
        fd, host = tempfile.mkstemp()
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(content)

            async def _in() -> None:
                result = box.copy_in(host, remote_path)
                if asyncio.iscoroutine(result):
                    await result

            _run_async(_in)
        finally:
            os.unlink(host)
        return None

    def terminate(self, provider_sandbox_id: str) -> None:
        if provider_sandbox_id.startswith("sim_boxlite_"):
            self._get_sim().terminate(provider_sandbox_id.removeprefix("sim_boxlite_"))
            return
        if self._cloud() and provider_sandbox_id not in self._sdk_handles:
            try:
                response = httpx.delete(
                    f"{self.endpoint}/v1/boxes/{quote(provider_sandbox_id)}",
                    headers={"Authorization": f"Bearer {self.api_key}"},
                    timeout=30.0,
                )
                response.raise_for_status()
            except httpx.HTTPError as exc:
                raise AdapterError(f"boxlite terminate failed: {exc}") from exc
            return
        box = self._sdk_handles.get(provider_sandbox_id)
        if box is None:
            raise AdapterError("BoxLite local handle is not available in this process")

        async def _stop() -> None:
            result = box.stop()
            if asyncio.iscoroutine(result):
                await result

        _run_async(_stop)
        with self._lock:
            self._sdk_handles.pop(provider_sandbox_id, None)


class OrgoAdapter(_Startup):
    """Orgo computers. Docs: https://docs.orgo.ai/api-reference/computers/create"""

    def spawn(self, request: SandboxRequest) -> str:
        if self._require_key_or_sim():
            return f"sim_orgo_{self._sim_spawn(request)}"
        self._guard_egress(request)
        workspace = (request.metadata or {}).get("orgo_workspace_id") or os.environ.get("ORGO_WORKSPACE_ID")
        if not workspace:
            raise AdapterError("Orgo create needs ORGO_WORKSPACE_ID or metadata orgo_workspace_id.")
        body = {
            "workspace_id": workspace,
            "name": f"boxrouter-{uuid.uuid4().hex[:10]}",
            "os": "linux",
            "ram": 4,
            "cpu": 1,
        }
        data = self._call("POST", f"{self.endpoint}/api/computers", json_body=body, timeout=90.0)
        sid = data.get("id")
        if not sid:
            raise AdapterError("Orgo create returned no computer id")
        self._upload_initial_files(sid, request)
        return sid

    def exec(self, provider_sandbox_id: str, command: str, timeout_sec: int = 120, env_vars: Optional[Dict[str, str]] = None) -> ExecResult:
        if provider_sandbox_id.startswith("sim_orgo_"):
            return self._get_sim().exec(provider_sandbox_id.removeprefix("sim_orgo_"), command, timeout_sec, env_vars)
        started = time.perf_counter()
        data = self._call(
            "POST",
            f"{self.endpoint}/api/computers/{quote(provider_sandbox_id)}/bash",
            json_body={"command": command, "timeout": min(max(timeout_sec, 1), 300)},
            timeout=max(40.0, min(timeout_sec, 300) + 35),
        )
        stdout = data.get("stdout")
        if stdout is None:
            stdout = data.get("output") or ""
        return _result(command, data.get("exit_code"), stdout, data.get("stderr") or "", started)

    def upload_file(self, provider_sandbox_id: str, remote_path: str, content: bytes) -> None:
        if provider_sandbox_id.startswith("sim_orgo_"):
            return self._get_sim().upload_file(provider_sandbox_id.removeprefix("sim_orgo_"), remote_path, content)
        self._shell_files(provider_sandbox_id, remote_path, content)

    def download_file(self, provider_sandbox_id: str, remote_path: str) -> bytes:
        if provider_sandbox_id.startswith("sim_orgo_"):
            return self._get_sim().download_file(provider_sandbox_id.removeprefix("sim_orgo_"), remote_path)
        return self._shell_files(provider_sandbox_id, remote_path) or b""

    def terminate(self, provider_sandbox_id: str) -> None:
        if provider_sandbox_id.startswith("sim_orgo_"):
            self._get_sim().terminate(provider_sandbox_id.removeprefix("sim_orgo_"))
            return
        self._call("DELETE", f"{self.endpoint}/api/computers/{quote(provider_sandbox_id)}")


class _ExecuteSession(_Startup):
    """One-shot code runners. A sandbox id holds uploaded files until terminate."""

    language_ids = {"python": 71, "python3": 71, "bash": 46, "javascript": 63, "node": 63}

    def spawn(self, request: SandboxRequest) -> str:
        if self._needs_key() and self._require_key_or_sim():
            return f"sim_{self.spec.id}_{self._sim_spawn(request)}"
        if not self._needs_key() and not self._endpoint():
            if self.allow_simulated:
                return f"sim_{self.spec.id}_{self._sim_spawn(request)}"
            raise AdapterError(self._missing_endpoint_message())
        self._guard_egress(request)
        sid = f"{self.spec.id}_{uuid.uuid4().hex[:12]}"
        with self._lock:
            self._sdk_handles[sid] = {"files": dict(request.files), "env": dict(request.env_vars or {})}
        return sid

    def _needs_key(self) -> bool:
        return bool(self.spec.api_key_env)

    def _endpoint(self) -> str:
        return self.endpoint

    def _missing_endpoint_message(self) -> str:
        return f"Provider '{self.spec.id}' has no endpoint configured."

    def _session(self, sid: str) -> Dict[str, Any]:
        with self._lock:
            session = self._sdk_handles.get(sid)
        if session is None:
            raise AdapterError(f"{self.spec.id} session '{sid}' is not active")
        return session

    def upload_file(self, provider_sandbox_id: str, remote_path: str, content: bytes) -> None:
        if provider_sandbox_id.startswith(f"sim_{self.spec.id}_"):
            return self._get_sim().upload_file(provider_sandbox_id.removeprefix(f"sim_{self.spec.id}_"), remote_path, content)
        self._session(provider_sandbox_id)["files"][remote_path] = content.decode("utf-8", errors="replace")

    def download_file(self, provider_sandbox_id: str, remote_path: str) -> bytes:
        if provider_sandbox_id.startswith(f"sim_{self.spec.id}_"):
            return self._get_sim().download_file(provider_sandbox_id.removeprefix(f"sim_{self.spec.id}_"), remote_path)
        files = self._session(provider_sandbox_id)["files"]
        if remote_path not in files:
            raise AdapterError(f"{self.spec.id} has no stored file '{remote_path}'")
        value = files[remote_path]
        return value if isinstance(value, bytes) else str(value).encode()

    def terminate(self, provider_sandbox_id: str) -> None:
        if provider_sandbox_id.startswith(f"sim_{self.spec.id}_"):
            self._get_sim().terminate(provider_sandbox_id.removeprefix(f"sim_{self.spec.id}_"))
            return
        with self._lock:
            self._sdk_handles.pop(provider_sandbox_id, None)


class Judge0Adapter(_ExecuteSession):
    """Judge0 submissions. Docs: https://ce.judge0.com. Self-hosted URL via JUDGE0_URL."""

    def _needs_key(self) -> bool:
        return False

    def _endpoint(self) -> str:
        return (os.environ.get("JUDGE0_URL") or self.endpoint or "https://ce.judge0.com").rstrip("/")

    def exec(self, provider_sandbox_id: str, command: str, timeout_sec: int = 120, env_vars: Optional[Dict[str, str]] = None) -> ExecResult:
        if provider_sandbox_id.startswith("sim_judge0_"):
            return self._get_sim().exec(provider_sandbox_id.removeprefix("sim_judge0_"), command, timeout_sec, env_vars)
        started = time.perf_counter()
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["X-Auth-Token"] = self.api_key
        data = self._call(
            "POST",
            f"{self._endpoint()}/submissions",
            headers=headers,
            params={"wait": "true", "base64_encoded": "false"},
            json_body={"language_id": 46, "source_code": command, "cpu_time_limit": min(timeout_sec, 15)},
            timeout=max(30.0, timeout_sec + 5),
        )
        status = (data.get("status") or {}).get("id")
        code = 0 if status == 3 else int(data.get("exit_code") or 1)
        stderr = data.get("stderr") or data.get("compile_output") or data.get("message") or ""
        return _result(command, code, data.get("stdout") or "", stderr, started)


class CodapiAdapter(_ExecuteSession):
    """Codapi exec. Docs: https://github.com/nalgeon/codapi/blob/main/docs/api.md"""

    def _needs_key(self) -> bool:
        return False

    def _endpoint(self) -> str:
        return (os.environ.get("CODAPI_URL") or self.endpoint or "https://api.codapi.org").rstrip("/")

    def exec(self, provider_sandbox_id: str, command: str, timeout_sec: int = 120, env_vars: Optional[Dict[str, str]] = None) -> ExecResult:
        if provider_sandbox_id.startswith("sim_codapi_"):
            return self._get_sim().exec(provider_sandbox_id.removeprefix("sim_codapi_"), command, timeout_sec, env_vars)
        started = time.perf_counter()
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        data = self._call(
            "POST",
            f"{self._endpoint()}/v1/exec",
            headers=headers,
            json_body={"sandbox": "bash", "command": "run", "files": {"": command}},
            timeout=max(30.0, timeout_sec + 5),
        )
        code = 0 if data.get("ok") else 1
        return _result(command, code, data.get("stdout") or "", data.get("stderr") or "", started)


class PistonAdapter(_ExecuteSession):
    """Self-hosted Piston. The public emkc.org API is whitelist-only since 2026-02-15."""

    def _needs_key(self) -> bool:
        return False

    def _endpoint(self) -> str:
        return (os.environ.get("PISTON_URL") or self.endpoint or "").rstrip("/")

    def _missing_endpoint_message(self) -> str:
        return (
            "Piston has no freely usable public API. Set PISTON_URL to a self-hosted instance "
            "(the public emkc.org API has been whitelist-only since 2026-02-15)."
        )

    def exec(self, provider_sandbox_id: str, command: str, timeout_sec: int = 120, env_vars: Optional[Dict[str, str]] = None) -> ExecResult:
        if provider_sandbox_id.startswith("sim_piston_"):
            return self._get_sim().exec(provider_sandbox_id.removeprefix("sim_piston_"), command, timeout_sec, env_vars)
        started = time.perf_counter()
        data = self._call(
            "POST",
            f"{self._endpoint()}/api/v2/piston/execute",
            json_body={"language": "bash", "version": "*", "files": [{"content": command}]},
            timeout=max(30.0, timeout_sec + 5),
        )
        run = data.get("run") or {}
        return _result(command, run.get("code"), run.get("stdout") or "", run.get("stderr") or "", started)


STARTUP_ADAPTERS = {
    "freestyle": FreestyleAdapter,
    "hopx": HopxAdapter,
    "superserve": SuperserveAdapter,
    "agent37": Agent37Adapter,
    "instabox": InstaboxAdapter,
    "maritime": MaritimeAdapter,
    "tensorlake": TensorlakeAdapter,
    "declaw": DeclawAdapter,
    "novita": NovitaSandboxAdapter,
    "microsandbox": MicrosandboxAdapter,
    "boxlite": BoxliteAdapter,
    "orgo": OrgoAdapter,
    "judge0": Judge0Adapter,
    "codapi": CodapiAdapter,
    "piston": PistonAdapter,
}
