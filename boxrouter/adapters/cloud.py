from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
import importlib
import os
import threading
import time
import uuid
from typing import Any, Dict, Iterator, List, Optional
import httpx

from boxrouter.adapters.base import AdapterError, ProviderAdapter
from boxrouter.adapters.local import LocalProcessAdapter
from boxrouter.models import ExecResult, IsolationLevel, ProviderSpec, SandboxRequest


# Per-request tenant BYOK credentials bound via contextvars so keys never leak
# across tenants or mutate process-global os.environ.
_BYOK_CREDENTIALS: ContextVar[Optional[Dict[str, Dict[str, str]]]] = ContextVar(
    "boxrouter_byok_credentials", default=None
)


@contextmanager
def bind_byok_credentials(
    provider_id: str, api_key: str, api_secret: Optional[str] = None
) -> Iterator[None]:
    """Temporarily bind a tenant's BYOK credential for a single provider call."""
    current = dict(_BYOK_CREDENTIALS.get() or {})
    entry: Dict[str, str] = {"api_key": api_key}
    if api_secret:
        entry["api_secret"] = api_secret
    current[provider_id] = entry
    token = _BYOK_CREDENTIALS.set(current)
    try:
        yield
    finally:
        _BYOK_CREDENTIALS.reset(token)


class BaseCloudAdapter(ProviderAdapter):
    """
    Base class for managed cloud sandbox providers (E2B, Daytona, Modal).

    Resolution order:
    1. Official Python SDK (lazy-imported when installed AND API key is set)
    2. Direct HTTP REST fallback (when API key is set)
    3. Local isolated simulation (ONLY when `allow_simulated=True` AND API key unset;
       in this case, provider is explicitly flagged `simulation=True` and downgraded
       to PROCESS isolation so it can never claim microVM/gVisor security).
    """

    def __init__(self, spec: ProviderSpec, allow_simulated: bool = False) -> None:
        super().__init__(spec)
        self.allow_simulated = allow_simulated
        self.endpoint = (spec.endpoint or "").rstrip("/")
        self._sim_delegate: Optional[LocalProcessAdapter] = None
        self._sdk_handles: Dict[str, Any] = {}
        self._lock = threading.RLock()

    @property
    def api_key(self) -> str:
        byok = _BYOK_CREDENTIALS.get()
        if byok and self.spec.id in byok and byok[self.spec.id].get("api_key"):
            return byok[self.spec.id]["api_key"]
        return os.environ.get(self.spec.api_key_env or "", "")

    @property
    def api_secret(self) -> str:
        byok = _BYOK_CREDENTIALS.get()
        if byok and self.spec.id in byok and byok[self.spec.id].get("api_secret"):
            return byok[self.spec.id]["api_secret"]
        if self.spec.id == "modal":
            return os.environ.get("MODAL_TOKEN_SECRET", "")
        return ""

    @property
    def is_simulated_runtime(self) -> bool:
        return (not bool(self.api_key)) and self.allow_simulated

    def _get_sim(self) -> LocalProcessAdapter:
        with self._lock:
            if self._sim_delegate is None:
                sim_spec = self.spec.model_copy(deep=True)
                sim_spec.simulation = True
                sim_spec.isolation = IsolationLevel.PROCESS
                self._sim_delegate = LocalProcessAdapter(sim_spec)
            return self._sim_delegate

    def _try_import(self, module_name: str) -> Optional[Any]:
        try:
            return importlib.import_module(module_name)
        except ImportError:
            return None

    def _require_key_or_sim(self) -> bool:
        if self.api_key:
            return False
        if self.allow_simulated:
            return True
        raise AdapterError(
            f"Missing API key '{self.spec.api_key_env}' for provider '{self.spec.id}'. "
            "Simulation is disabled by default; set the API key or explicitly opt into simulation."
        )

    def _sim_spawn(self, request: SandboxRequest) -> str:
        # Downgrade simulated request safely when explicitly running in simulation mode
        sim_req = request.model_copy(deep=True)
        sim_req.untrusted_code = False
        sim_req.min_isolation = IsolationLevel.PROCESS
        return self._get_sim().spawn(sim_req)


class E2BAdapter(BaseCloudAdapter):
    """E2B Cloud MicroVM Adapter (supports_pause_resume=True, supports_batch_jobs=False)."""

    def _headers(self) -> Dict[str, str]:
        return {"X-API-Key": self.api_key, "Content-Type": "application/json"}

    def spawn(self, request: SandboxRequest) -> str:
        if self._require_key_or_sim():
            return f"sim_e2b_{self._sim_spawn(request)}"

        e2b_mod = self._try_import("e2b")
        if e2b_mod is not None and hasattr(e2b_mod, "Sandbox"):
            try:
                sbx = e2b_mod.Sandbox(
                    template=request.metadata.get("e2b_template", "base"),
                    timeout=request.timeout_sec,
                    envs=request.env_vars or None,
                    api_key=self.api_key,
                )
                native_id = getattr(sbx, "sandbox_id", f"e2b_sdk_{uuid.uuid4().hex[:8]}")
                with self._lock:
                    self._sdk_handles[native_id] = sbx
                for path, content in request.files.items():
                    self.upload_file(native_id, path, content.encode("utf-8"))
                return native_id
            except Exception as exc:
                raise AdapterError(f"E2B SDK spawn failed: {exc}") from exc

        try:
            r = httpx.post(
                f"{self.endpoint}/sandboxes",
                headers=self._headers(),
                json={
                    "templateID": request.metadata.get("e2b_template", "base"),
                    "timeout": request.timeout_sec,
                    "envVars": request.env_vars,
                },
                timeout=30.0,
            )
            r.raise_for_status()
            return r.json()["sandboxID"]
        except httpx.HTTPError as exc:
            raise AdapterError(f"E2B REST spawn failed: {exc}") from exc

    def exec(
        self,
        provider_sandbox_id: str,
        command: str,
        timeout_sec: int = 120,
        env_vars: Optional[Dict[str, str]] = None,
    ) -> ExecResult:
        if provider_sandbox_id.startswith("sim_e2b_"):
            return self._get_sim().exec(provider_sandbox_id.removeprefix("sim_e2b_"), command, timeout_sec, env_vars)

        with self._lock:
            sbx = self._sdk_handles.get(provider_sandbox_id)
        if sbx is not None:
            t0 = time.perf_counter()
            try:
                res = sbx.commands.run(command, timeout=timeout_sec, envs=env_vars or None)
                return ExecResult(
                    exit_code=int(getattr(res, "exit_code", 0)),
                    stdout=str(getattr(res, "stdout", "")),
                    stderr=str(getattr(res, "stderr", "")),
                    duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                    command=command,
                )
            except Exception as exc:
                raise AdapterError(f"E2B SDK exec failed: {exc}") from exc

        t0 = time.perf_counter()
        try:
            r = httpx.post(
                f"{self.endpoint}/sandboxes/{provider_sandbox_id}/commands",
                headers=self._headers(),
                json={"cmd": command, "timeout": timeout_sec, "envs": env_vars or {}},
                timeout=max(30.0, timeout_sec + 5),
            )
            r.raise_for_status()
            data = r.json()
            return ExecResult(
                exit_code=int(data.get("exitCode", 0)),
                stdout=data.get("stdout", ""),
                stderr=data.get("stderr", ""),
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                command=command,
            )
        except httpx.HTTPError as exc:
            raise AdapterError(f"E2B REST exec failed: {exc}") from exc

    def upload_file(self, provider_sandbox_id: str, remote_path: str, content: bytes) -> None:
        if provider_sandbox_id.startswith("sim_e2b_"):
            return self._get_sim().upload_file(provider_sandbox_id.removeprefix("sim_e2b_"), remote_path, content)
        with self._lock:
            sbx = self._sdk_handles.get(provider_sandbox_id)
        if sbx is not None:
            sbx.files.write(remote_path, content)
            return
        r = httpx.post(
            f"{self.endpoint}/sandboxes/{provider_sandbox_id}/files",
            headers={"X-API-Key": self.api_key},
            params={"path": remote_path},
            content=content,
            timeout=30.0,
        )
        r.raise_for_status()

    def download_file(self, provider_sandbox_id: str, remote_path: str) -> bytes:
        if provider_sandbox_id.startswith("sim_e2b_"):
            return self._get_sim().download_file(provider_sandbox_id.removeprefix("sim_e2b_"), remote_path)
        with self._lock:
            sbx = self._sdk_handles.get(provider_sandbox_id)
        if sbx is not None:
            data = sbx.files.read(remote_path)
            return data.encode("utf-8") if isinstance(data, str) else bytes(data)
        r = httpx.get(
            f"{self.endpoint}/sandboxes/{provider_sandbox_id}/files",
            headers={"X-API-Key": self.api_key},
            params={"path": remote_path},
            timeout=30.0,
        )
        r.raise_for_status()
        return r.content

    def pause(self, provider_sandbox_id: str) -> None:
        if provider_sandbox_id.startswith("sim_e2b_"):
            return
        with self._lock:
            sbx = self._sdk_handles.get(provider_sandbox_id)
        if sbx is not None and hasattr(sbx, "pause"):
            sbx.pause()
            return
        httpx.post(f"{self.endpoint}/sandboxes/{provider_sandbox_id}/pause", headers=self._headers(), timeout=20.0).raise_for_status()

    def resume(self, provider_sandbox_id: str) -> None:
        if provider_sandbox_id.startswith("sim_e2b_"):
            return
        with self._lock:
            sbx = self._sdk_handles.get(provider_sandbox_id)
        if sbx is not None and hasattr(sbx, "resume"):
            sbx.resume()
            return
        httpx.post(f"{self.endpoint}/sandboxes/{provider_sandbox_id}/resume", headers=self._headers(), timeout=20.0).raise_for_status()

    def snapshot(self, provider_sandbox_id: str, name: Optional[str] = None) -> str:
        if provider_sandbox_id.startswith("sim_e2b_"):
            return self._get_sim().snapshot(provider_sandbox_id.removeprefix("sim_e2b_"), name)
        raise NotImplementedError("E2B native snapshot API is not yet enabled; snapshot_support=none")

    def terminate(self, provider_sandbox_id: str) -> None:
        if provider_sandbox_id.startswith("sim_e2b_"):
            self._get_sim().terminate(provider_sandbox_id.removeprefix("sim_e2b_"))
            return
        with self._lock:
            sbx = self._sdk_handles.pop(provider_sandbox_id, None)
        if sbx is not None and hasattr(sbx, "kill"):
            try:
                sbx.kill()
            except Exception:
                pass
            return
        try:
            httpx.delete(f"{self.endpoint}/sandboxes/{provider_sandbox_id}", headers=self._headers(), timeout=15.0)
        except httpx.HTTPError:
            pass


class DaytonaAdapter(BaseCloudAdapter):
    """Daytona Agent Sandbox Adapter (supports_pause_resume=True, supports_batch_jobs=True)."""

    def _headers(self) -> Dict[str, str]:
        return {"Authorization": f"Bearer {self.api_key}", "Content-Type": "application/json"}

    def spawn(self, request: SandboxRequest) -> str:
        if self._require_key_or_sim():
            return f"sim_daytona_{self._sim_spawn(request)}"

        daytona_mod = self._try_import("daytona_sdk")
        if daytona_mod is not None and hasattr(daytona_mod, "Daytona"):
            try:
                cfg_cls = getattr(daytona_mod, "DaytonaConfig", None)
                client = daytona_mod.Daytona(cfg_cls(api_key=self.api_key)) if cfg_cls else daytona_mod.Daytona()
                sbx = client.create()
                native_id = getattr(sbx, "id", f"daytona_sdk_{uuid.uuid4().hex[:8]}")
                with self._lock:
                    self._sdk_handles[native_id] = (client, sbx)
                for path, content in request.files.items():
                    self.upload_file(native_id, path, content.encode("utf-8"))
                return native_id
            except Exception as exc:
                raise AdapterError(f"Daytona SDK spawn failed: {exc}") from exc

        try:
            r = httpx.post(
                f"{self.endpoint}/sandbox",
                headers=self._headers(),
                json={
                    "image": request.image,
                    "cpu": request.vcpu,
                    "memory": int(request.ram_gb),
                    "env": request.env_vars,
                    "autoStopInterval": max(1, request.timeout_sec // 60),
                },
                timeout=30.0,
            )
            r.raise_for_status()
            return r.json()["id"]
        except httpx.HTTPError as exc:
            raise AdapterError(f"Daytona REST spawn failed: {exc}") from exc

    def exec(
        self,
        provider_sandbox_id: str,
        command: str,
        timeout_sec: int = 120,
        env_vars: Optional[Dict[str, str]] = None,
    ) -> ExecResult:
        if provider_sandbox_id.startswith("sim_daytona_"):
            return self._get_sim().exec(provider_sandbox_id.removeprefix("sim_daytona_"), command, timeout_sec, env_vars)

        with self._lock:
            pair = self._sdk_handles.get(provider_sandbox_id)
        if pair is not None:
            _, sbx = pair
            t0 = time.perf_counter()
            try:
                res = sbx.process.exec(command, timeout=timeout_sec)
                return ExecResult(
                    exit_code=int(getattr(res, "exit_code", 0)),
                    stdout=str(getattr(res, "result", "")),
                    stderr=str(getattr(res, "stderr", "")),
                    duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                    command=command,
                )
            except Exception as exc:
                raise AdapterError(f"Daytona SDK exec failed: {exc}") from exc

        t0 = time.perf_counter()
        r = httpx.post(
            f"{self.endpoint}/sandbox/{provider_sandbox_id}/process/execute",
            headers=self._headers(),
            json={"command": command, "timeout": timeout_sec},
            timeout=max(30.0, timeout_sec + 5),
        )
        r.raise_for_status()
        data = r.json()
        return ExecResult(
            exit_code=int(data.get("exitCode", 0)),
            stdout=data.get("result", ""),
            stderr=data.get("stderr", ""),
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            command=command,
        )

    def submit_batch(self, request: SandboxRequest, commands: List[str]) -> List[ExecResult]:
        """Execute a batch of commands inside a dedicated batch-scoped Daytona sandbox."""
        native_id = self.spawn(request)
        results: List[ExecResult] = []
        try:
            for cmd in commands:
                results.append(self.exec(native_id, cmd, timeout_sec=request.timeout_sec))
        finally:
            self.terminate(native_id)
        return results

    def upload_file(self, provider_sandbox_id: str, remote_path: str, content: bytes) -> None:
        if provider_sandbox_id.startswith("sim_daytona_"):
            return self._get_sim().upload_file(provider_sandbox_id.removeprefix("sim_daytona_"), remote_path, content)
        with self._lock:
            pair = self._sdk_handles.get(provider_sandbox_id)
        if pair is not None:
            _, sbx = pair
            sbx.fs.upload_file(remote_path, content)
            return
        r = httpx.post(
            f"{self.endpoint}/sandbox/{provider_sandbox_id}/files/upload",
            headers={"Authorization": f"Bearer {self.api_key}"},
            params={"path": remote_path},
            files={"file": content},
            timeout=30.0,
        )
        r.raise_for_status()

    def download_file(self, provider_sandbox_id: str, remote_path: str) -> bytes:
        if provider_sandbox_id.startswith("sim_daytona_"):
            return self._get_sim().download_file(provider_sandbox_id.removeprefix("sim_daytona_"), remote_path)
        with self._lock:
            pair = self._sdk_handles.get(provider_sandbox_id)
        if pair is not None:
            _, sbx = pair
            return bytes(sbx.fs.download_file(remote_path))
        r = httpx.get(
            f"{self.endpoint}/sandbox/{provider_sandbox_id}/files/download",
            headers={"Authorization": f"Bearer {self.api_key}"},
            params={"path": remote_path},
            timeout=30.0,
        )
        r.raise_for_status()
        return r.content

    def pause(self, provider_sandbox_id: str) -> None:
        if provider_sandbox_id.startswith("sim_daytona_"):
            return
        with self._lock:
            pair = self._sdk_handles.get(provider_sandbox_id)
        if pair is not None:
            client, sbx = pair
            client.stop(sbx)
            return
        httpx.post(f"{self.endpoint}/sandbox/{provider_sandbox_id}/stop", headers=self._headers(), timeout=20.0).raise_for_status()

    def resume(self, provider_sandbox_id: str) -> None:
        if provider_sandbox_id.startswith("sim_daytona_"):
            return
        with self._lock:
            pair = self._sdk_handles.get(provider_sandbox_id)
        if pair is not None:
            client, sbx = pair
            client.start(sbx)
            return
        httpx.post(f"{self.endpoint}/sandbox/{provider_sandbox_id}/start", headers=self._headers(), timeout=20.0).raise_for_status()

    def snapshot(self, provider_sandbox_id: str, name: Optional[str] = None) -> str:
        if provider_sandbox_id.startswith("sim_daytona_"):
            return self._get_sim().snapshot(provider_sandbox_id.removeprefix("sim_daytona_"), name)
        raise NotImplementedError("Daytona native snapshot API is not yet enabled; snapshot_support=none")

    def terminate(self, provider_sandbox_id: str) -> None:
        if provider_sandbox_id.startswith("sim_daytona_"):
            self._get_sim().terminate(provider_sandbox_id.removeprefix("sim_daytona_"))
            return
        with self._lock:
            pair = self._sdk_handles.pop(provider_sandbox_id, None)
        if pair is not None:
            client, sbx = pair
            try:
                client.remove(sbx)
            except Exception:
                pass
            return
        try:
            httpx.delete(f"{self.endpoint}/sandbox/{provider_sandbox_id}", headers=self._headers(), timeout=15.0)
        except httpx.HTTPError:
            pass


class ModalAdapter(BaseCloudAdapter):
    """Modal Serverless Compute / GPU Adapter (supports_pause_resume=False, supports_batch_jobs=True)."""

    def spawn(self, request: SandboxRequest) -> str:
        if self._require_key_or_sim():
            return f"sim_modal_{self._sim_spawn(request)}"

        modal_mod = self._try_import("modal")
        if modal_mod is not None and hasattr(modal_mod, "Sandbox"):
            try:
                app = modal_mod.App.lookup("boxrouter-pool", create_if_missing=True)
                img = modal_mod.Image.from_registry(request.image)
                sbx = modal_mod.Sandbox.create(
                    app=app,
                    image=img,
                    cpu=request.vcpu,
                    memory=int(request.ram_gb * 1024),
                    gpu=request.gpu,
                    timeout=request.timeout_sec,
                )
                native_id = getattr(sbx, "object_id", f"modal_sdk_{uuid.uuid4().hex[:8]}")
                with self._lock:
                    self._sdk_handles[native_id] = sbx
                return native_id
            except Exception as exc:
                raise AdapterError(f"Modal SDK spawn failed: {exc}") from exc

        raise AdapterError(
            "Live Modal execution requires `modal` Python SDK (`pip install 'boxrouter[modal]'`)."
        )

    def exec(
        self,
        provider_sandbox_id: str,
        command: str,
        timeout_sec: int = 120,
        env_vars: Optional[Dict[str, str]] = None,
    ) -> ExecResult:
        if provider_sandbox_id.startswith("sim_modal_"):
            return self._get_sim().exec(provider_sandbox_id.removeprefix("sim_modal_"), command, timeout_sec, env_vars)
        with self._lock:
            sbx = self._sdk_handles.get(provider_sandbox_id)
        if sbx is not None:
            t0 = time.perf_counter()
            proc = sbx.exec("sh", "-c", command)
            stdout = proc.stdout.read()
            stderr = proc.stderr.read()
            exit_code = int(proc.wait())
            return ExecResult(
                exit_code=exit_code,
                stdout=stdout,
                stderr=stderr,
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                command=command,
            )
        raise AdapterError(f"Modal sandbox handle '{provider_sandbox_id}' not found")

    def submit_batch(self, request: SandboxRequest, commands: List[str]) -> List[ExecResult]:
        """Execute a batch of commands inside a Modal batch sandbox."""
        native_id = self.spawn(request)
        results: List[ExecResult] = []
        try:
            for cmd in commands:
                results.append(self.exec(native_id, cmd, timeout_sec=request.timeout_sec))
        finally:
            self.terminate(native_id)
        return results

    def upload_file(self, provider_sandbox_id: str, remote_path: str, content: bytes) -> None:
        if provider_sandbox_id.startswith("sim_modal_"):
            return self._get_sim().upload_file(provider_sandbox_id.removeprefix("sim_modal_"), remote_path, content)
        with self._lock:
            sbx = self._sdk_handles.get(provider_sandbox_id)
        if sbx is not None:
            with sbx.open(remote_path, "wb") as f:
                f.write(content)
            return
        raise AdapterError(f"Modal sandbox handle '{provider_sandbox_id}' not found")

    def download_file(self, provider_sandbox_id: str, remote_path: str) -> bytes:
        if provider_sandbox_id.startswith("sim_modal_"):
            return self._get_sim().download_file(provider_sandbox_id.removeprefix("sim_modal_"), remote_path)
        with self._lock:
            sbx = self._sdk_handles.get(provider_sandbox_id)
        if sbx is not None:
            with sbx.open(remote_path, "rb") as f:
                return f.read()
        raise AdapterError(f"Modal sandbox handle '{provider_sandbox_id}' not found")

    def snapshot(self, provider_sandbox_id: str, name: Optional[str] = None) -> str:
        if provider_sandbox_id.startswith("sim_modal_"):
            return self._get_sim().snapshot(provider_sandbox_id.removeprefix("sim_modal_"), name)
        raise NotImplementedError("Modal native snapshot API is not yet enabled; snapshot_support=none")

    def terminate(self, provider_sandbox_id: str) -> None:
        if provider_sandbox_id.startswith("sim_modal_"):
            self._get_sim().terminate(provider_sandbox_id.removeprefix("sim_modal_"))
            return
        with self._lock:
            sbx = self._sdk_handles.pop(provider_sandbox_id, None)
        if sbx is not None and hasattr(sbx, "terminate"):
            try:
                sbx.terminate()
            except Exception:
                pass
