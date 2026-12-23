from __future__ import annotations

import base64
import os
import time
from typing import Dict, Optional
import httpx

from boxrouter.adapters.base import AdapterError, ProviderAdapter
from boxrouter.models import ExecResult, ProviderSpec, SandboxRequest


class EdgeDaemonAdapter(ProviderAdapter):
    """
    Adapter for self-hosted Edge Daemons (e.g., Mac Studio, DGX Spark,
    or certified Neocloud nodes) exposing a lightweight HTTP control interface.
    """

    def __init__(self, spec: ProviderSpec, timeout_sec: float = 30.0) -> None:
        super().__init__(spec)
        raw_endpoint = spec.endpoint or ""
        if raw_endpoint.startswith("${") and raw_endpoint.endswith("}"):
            env_name = raw_endpoint[2:-1]
            raw_endpoint = os.environ.get(env_name, "")
        self.endpoint = raw_endpoint.rstrip("/")
        self.api_key = os.environ.get(spec.api_key_env or "", "")
        self._timeout = timeout_sec

    def _headers(self) -> Dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        return headers

    def _require_endpoint(self) -> None:
        if not self.endpoint:
            raise AdapterError(f"Edge daemon endpoint not configured for provider '{self.spec.id}'")

    def health_check(self) -> bool:
        if not self.endpoint:
            return False
        try:
            r = httpx.get(f"{self.endpoint}/health", headers=self._headers(), timeout=5.0)
            return r.status_code == 200
        except httpx.HTTPError:
            return False

    def spawn(self, request: SandboxRequest) -> str:
        self._require_endpoint()
        payload = {
            "image": request.image,
            "vcpu": request.vcpu,
            "ram_gb": request.ram_gb,
            "gpu": request.gpu,
            "timeout_sec": request.timeout_sec,
            "env_vars": request.env_vars,
            "files": request.files,
        }
        try:
            r = httpx.post(
                f"{self.endpoint}/v1/sandboxes",
                json=payload,
                headers=self._headers(),
                timeout=self._timeout,
            )
            r.raise_for_status()
            return r.json()["sandbox_id"]
        except httpx.HTTPError as exc:
            raise AdapterError(f"Edge daemon spawn failed: {exc}") from exc

    def exec(
        self,
        provider_sandbox_id: str,
        command: str,
        timeout_sec: int = 120,
        env_vars: Optional[Dict[str, str]] = None,
    ) -> ExecResult:
        self._require_endpoint()
        t0 = time.perf_counter()
        try:
            r = httpx.post(
                f"{self.endpoint}/v1/sandboxes/{provider_sandbox_id}/exec",
                json={"command": command, "timeout_sec": timeout_sec, "env_vars": env_vars or {}},
                headers=self._headers(),
                timeout=max(self._timeout, timeout_sec + 5),
            )
            r.raise_for_status()
            data = r.json()
            elapsed = round((time.perf_counter() - t0) * 1000.0, 2)
            return ExecResult(
                exit_code=int(data.get("exit_code", 0)),
                stdout=data.get("stdout", ""),
                stderr=data.get("stderr", ""),
                duration_ms=float(data.get("duration_ms", elapsed)),
                command=command,
            )
        except httpx.HTTPError as exc:
            raise AdapterError(f"Edge daemon exec failed: {exc}") from exc

    def upload_file(self, provider_sandbox_id: str, remote_path: str, content: bytes) -> None:
        self._require_endpoint()
        try:
            r = httpx.post(
                f"{self.endpoint}/v1/sandboxes/{provider_sandbox_id}/files",
                json={"path": remote_path, "content_b64": base64.b64encode(content).decode("ascii")},
                headers=self._headers(),
                timeout=self._timeout,
            )
            r.raise_for_status()
        except httpx.HTTPError as exc:
            raise AdapterError(f"Edge daemon upload failed: {exc}") from exc

    def download_file(self, provider_sandbox_id: str, remote_path: str) -> bytes:
        self._require_endpoint()
        try:
            r = httpx.get(
                f"{self.endpoint}/v1/sandboxes/{provider_sandbox_id}/files",
                params={"path": remote_path},
                headers=self._headers(),
                timeout=self._timeout,
            )
            r.raise_for_status()
            return base64.b64decode(r.json()["content_b64"])
        except httpx.HTTPError as exc:
            raise AdapterError(f"Edge daemon download failed: {exc}") from exc

    def terminate(self, provider_sandbox_id: str) -> None:
        if not self.endpoint:
            return
        try:
            httpx.delete(
                f"{self.endpoint}/v1/sandboxes/{provider_sandbox_id}",
                headers=self._headers(),
                timeout=10.0,
            )
        except httpx.HTTPError:
            pass
