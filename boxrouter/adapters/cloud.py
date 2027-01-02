from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
import hashlib
import importlib
import inspect
import math
import posixpath
import os
import threading
import time
import uuid
from typing import Any, Dict, Iterator, List, Optional
import httpx

from boxrouter.adapters.base import AdapterError, ProviderAdapter
from boxrouter.adapters.egress import (
    confirm_or_destroy,
    policy_is_deny_all,
    reject_allowlist,
    wants_allowlist,
    wants_deny_all,
)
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


def _accepts(fn: Any, name: str) -> bool:
    """True when a callable declares parameter ``name`` (SDK versions differ)."""
    try:
        params = inspect.signature(fn).parameters
        if name in params:
            return True
        return any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
    except (TypeError, ValueError):
        return False


def _model_fields(cls: Any) -> set:
    fields = getattr(cls, "model_fields", None) or getattr(cls, "__fields__", None) or {}
    return set(fields)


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

    def _byok_bound(self) -> bool:
        byok = _BYOK_CREDENTIALS.get()
        return bool(byok and self.spec.id in byok and byok[self.spec.id].get("api_key"))

    @property
    def api_secret(self) -> str:
        byok = _BYOK_CREDENTIALS.get()
        if self._byok_bound():
            # Never pair a tenant's key with the operator's secret.
            return byok[self.spec.id].get("api_secret", "")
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

    def _upload_initial_files(self, native_id: str, request: SandboxRequest) -> None:
        """Upload request files; destroy the new sandbox if an upload fails."""
        try:
            for path, content in request.files.items():
                self.upload_file(native_id, path, content.encode("utf-8"))
        except BaseException:
            self.terminate(native_id)
            raise

    def _sim_spawn(self, request: SandboxRequest) -> str:
        # Downgrade simulated request safely when explicitly running in simulation mode
        sim_req = request.model_copy(deep=True)
        sim_req.untrusted_code = False
        sim_req.min_isolation = IsolationLevel.PROCESS
        return self._get_sim().spawn(sim_req)


class E2BAdapter(BaseCloudAdapter):
    """E2B Cloud MicroVM Adapter (supports_pause_resume=True, supports_batch_jobs=False)."""

    def _sdk_class(self) -> Optional[Any]:
        """The e2b Sandbox class when the installed SDK has the create/connect API."""
        if not self.api_key:
            return None
        mod = self._try_import("e2b")
        cls = getattr(mod, "Sandbox", None) if mod is not None else None
        return cls if cls is not None and callable(getattr(cls, "create", None)) else None

    def _handle(self, provider_sandbox_id: str) -> Optional[Any]:
        with self._lock:
            sbx = self._sdk_handles.get(provider_sandbox_id)
        if sbx is None:
            cls = self._sdk_class()
            if cls is not None and callable(getattr(cls, "connect", None)):
                # Created by another process (API vs worker) or before a restart.
                sbx = cls.connect(provider_sandbox_id, api_key=self.api_key)
                with self._lock:
                    self._sdk_handles[provider_sandbox_id] = sbx
        return sbx

    def _headers(self) -> Dict[str, str]:
        return {"X-API-Key": self.api_key, "Content-Type": "application/json"}

    def spawn(self, request: SandboxRequest) -> str:
        if self._require_key_or_sim():
            return f"sim_e2b_{self._sim_spawn(request)}"

        e2b_mod = self._try_import("e2b")
        if e2b_mod is not None and hasattr(e2b_mod, "Sandbox"):
            try:
                # e2b >= 2 creates sandboxes with Sandbox.create(); its constructor
                # does not accept these arguments.
                if wants_allowlist(request):
                    reject_allowlist(self.spec.id)
                factory = getattr(e2b_mod.Sandbox, "create", None) or e2b_mod.Sandbox
                create_kw: Dict[str, Any] = {
                    "template": request.metadata.get("e2b_template", "base"),
                    "timeout": request.timeout_sec,
                    "envs": request.env_vars or None,
                    "api_key": self.api_key,
                }
                deny = wants_deny_all(request)
                if deny:
                    if not _accepts(factory, "allow_internet_access"):
                        raise AdapterError(
                            "Installed E2B SDK cannot set allow_internet_access, so deny-all egress "
                            "cannot be enforced. Upgrade e2b (`pip install 'boxrouter-oss[e2b]'`) "
                            "or use a provider that enforces deny-all."
                        )
                    create_kw["allow_internet_access"] = False
                sbx = factory(**create_kw)
                native_id = getattr(sbx, "sandbox_id", f"e2b_sdk_{uuid.uuid4().hex[:8]}")
                with self._lock:
                    self._sdk_handles[native_id] = sbx
                if deny:
                    confirmed = False
                    detail = "allow_internet_access was not read back"
                    getter = getattr(sbx, "get_info", None)
                    if callable(getter):
                        info = getter()
                        flag = getattr(info, "allow_internet_access", None)
                        confirmed = flag is False
                        detail = f"allow_internet_access read back as {flag!r}"
                    else:
                        confirmed = self._e2b_internet_disabled(native_id)
                        detail = "GET sandbox did not report allowInternetAccess=false"
                    confirm_or_destroy(self, native_id, confirmed, detail)
                self._upload_initial_files(native_id, request)
                return native_id
            except Exception as exc:
                raise AdapterError(f"E2B SDK spawn failed: {exc}") from exc

        if wants_allowlist(request):
            reject_allowlist(self.spec.id)
        deny = wants_deny_all(request)
        body: Dict[str, Any] = {
            "templateID": request.metadata.get("e2b_template", "base"),
            "timeout": request.timeout_sec,
            "envVars": request.env_vars,
        }
        if deny:
            body["allow_internet_access"] = False
        try:
            r = httpx.post(
                f"{self.endpoint}/v2/sandboxes" if deny else f"{self.endpoint}/sandboxes",
                headers=self._headers(),
                json=body,
                timeout=30.0,
            )
            if deny and r.status_code == 404:
                r = httpx.post(f"{self.endpoint}/sandboxes", headers=self._headers(), json=body, timeout=30.0)
            r.raise_for_status()
            native_id = r.json()["sandboxID"]
        except httpx.HTTPError as exc:
            raise AdapterError(f"E2B REST spawn failed: {exc}") from exc
        if deny:
            confirm_or_destroy(
                self,
                native_id,
                self._e2b_internet_disabled(native_id),
                "GET sandbox did not report allowInternetAccess=false",
            )
        return native_id

    def _e2b_internet_disabled(self, sandbox_id: str) -> bool:
        try:
            r = httpx.get(f"{self.endpoint}/sandboxes/{sandbox_id}", headers=self._headers(), timeout=20.0)
            r.raise_for_status()
            data = r.json()
        except httpx.HTTPError:
            return False
        flag = data.get("allowInternetAccess", data.get("allow_internet_access"))
        return flag is False

    def exec(
        self,
        provider_sandbox_id: str,
        command: str,
        timeout_sec: int = 120,
        env_vars: Optional[Dict[str, str]] = None,
    ) -> ExecResult:
        if provider_sandbox_id.startswith("sim_e2b_"):
            return self._get_sim().exec(provider_sandbox_id.removeprefix("sim_e2b_"), command, timeout_sec, env_vars)

        try:
            sbx = self._handle(provider_sandbox_id)
        except Exception as exc:
            raise AdapterError(f"E2B SDK connect failed: {exc}") from exc
        if sbx is not None:
            t0 = time.perf_counter()
            try:
                try:
                    res = sbx.commands.run(command, timeout=timeout_sec, envs=env_vars or None)
                except Exception as exc:
                    # The e2b SDK raises CommandExitException (a CommandResult) on a
                    # non-zero exit. That is a command result, not a provider failure.
                    if type(exc).__name__ != "CommandExitException" or not isinstance(
                        getattr(exc, "exit_code", None), int
                    ):
                        raise
                    res = exc
                return ExecResult(
                    exit_code=int(getattr(res, "exit_code", 0)),
                    stdout=str(getattr(res, "stdout", "") or ""),
                    stderr=str(getattr(res, "stderr", "") or ""),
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
        sbx = self._handle(provider_sandbox_id)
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
        sbx = self._handle(provider_sandbox_id)
        if sbx is not None:
            if _accepts(sbx.files.read, "format"):
                data = sbx.files.read(remote_path, format="bytes")
            else:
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
        if sbx is not None:
            # Older e2b 2.x releases named it beta_pause.
            pause = getattr(sbx, "pause", None) or getattr(sbx, "beta_pause", None)
            if callable(pause):
                pause()
                return
        else:
            cls = self._sdk_class()
            pause = (getattr(cls, "pause", None) or getattr(cls, "beta_pause", None)) if cls is not None else None
            if callable(pause):
                pause(provider_sandbox_id, api_key=self.api_key)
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
        cls = self._sdk_class()
        if cls is not None and callable(getattr(cls, "connect", None)):
            # e2b has no resume(): connecting to a paused sandbox resumes it.
            resumed = cls.connect(provider_sandbox_id, api_key=self.api_key)
            with self._lock:
                self._sdk_handles[provider_sandbox_id] = resumed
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
        cls = self._sdk_class()
        if cls is not None and callable(getattr(cls, "kill", None)):
            try:
                cls.kill(provider_sandbox_id, api_key=self.api_key)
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

    _DEFAULT_IMAGE = "python:3.12-slim"

    def _sdk_module(self) -> Optional[Any]:
        # Daytona SDK 2.x (package "daytona") exposes the current v2 API through
        # Daytona().v2 (default https://api.daytona.com). daytona-sdk 0.x and
        # daytona 0.x talk to the legacy v0 API (https://app.daytona.io/api).
        mod = self._try_import("daytona")
        if mod is not None and hasattr(mod, "DEFAULT_V2_API_URL") and hasattr(mod, "Daytona"):
            return mod
        for name in ("daytona_sdk", "daytona"):
            mod = self._try_import(name)
            if mod is not None and hasattr(mod, "Daytona"):
                return mod
        return None

    @staticmethod
    def _is_v2(mod: Any) -> bool:
        return hasattr(mod, "DEFAULT_V2_API_URL")

    def _sdk_client(self, mod: Any) -> Any:
        cfg_cls = getattr(mod, "DaytonaConfig", None)
        if cfg_cls is None:
            if self._byok_bound():
                raise AdapterError("Daytona SDK cannot take an explicit API key; refusing to use operator credentials")
            root = mod.Daytona()
        else:
            root = mod.Daytona(cfg_cls(api_key=self.api_key))
        return root.v2 if self._is_v2(mod) else root

    def _create_kwargs_v2(self, mod: Any, request: SandboxRequest) -> Dict[str, Any]:
        kwargs: Dict[str, Any] = {"wait_seconds": 120}
        # BoxRouter's default "python:3.12-slim" is a Docker reference; the v2
        # platform image with that content is registered as "python-3.12-slim".
        if request.image == self._DEFAULT_IMAGE:
            kwargs["image"] = "python-3.12-slim"
        elif request.image:
            kwargs["image"] = request.image
        if request.env_vars:
            kwargs["env"] = dict(request.env_vars)
        res_cls = getattr(getattr(mod, "v2", None), "Resources", None)
        if res_cls is not None:
            # v2 CPU is in cores (1 core = 2 vCPUs); memory in GiB.
            cores = max(0.5, request.vcpu / 2.0)
            kwargs["resources"] = res_cls(cpu=cores, memory=max(1.0, float(request.ram_gb)))
        kwargs["lifecycle_policy"] = {
            "timeout_seconds": max(60, int(request.timeout_sec)),
            "on_timeout": "delete",
        }
        if wants_deny_all(request):
            kwargs["network_policy"] = {"block_all": True}
        return kwargs

    def _create_params(self, mod: Any, request: SandboxRequest) -> Optional[Any]:
        common: Dict[str, Any] = {"auto_stop_interval": max(1, math.ceil(request.timeout_sec / 60))}
        if request.env_vars:
            common["env_vars"] = dict(request.env_vars)
        image_cls = getattr(mod, "CreateSandboxFromImageParams", None)
        custom_image = request.image != self._DEFAULT_IMAGE and image_cls is not None
        cls = image_cls if custom_image else getattr(mod, "CreateSandboxFromSnapshotParams", None)
        fields = _model_fields(cls) if cls is not None else set()
        if request.env_vars and "env_vars" not in fields:
            raise AdapterError("Installed Daytona SDK cannot pass environment variables at create")
        if cls is None:
            return None
        kwargs = {k: v for k, v in common.items() if k in fields}
        if custom_image:
            kwargs["image"] = request.image
            res_cls = getattr(mod, "Resources", None)
            if res_cls is not None and "resources" in fields:
                kwargs["resources"] = res_cls(cpu=request.vcpu, memory=max(1, math.ceil(request.ram_gb)))
        return cls(**kwargs)

    def _handle(self, provider_sandbox_id: str) -> Optional[Any]:
        with self._lock:
            pair = self._sdk_handles.get(provider_sandbox_id)
        if pair is None and self.api_key:
            mod = self._sdk_module()
            if mod is not None and callable(getattr(mod.Daytona, "get", None)):
                client = self._sdk_client(mod)
                pair = (client, client.get(provider_sandbox_id))
                with self._lock:
                    self._sdk_handles[provider_sandbox_id] = pair
        return pair

    def spawn(self, request: SandboxRequest) -> str:
        if self._require_key_or_sim():
            return f"sim_daytona_{self._sim_spawn(request)}"

        if wants_allowlist(request):
            reject_allowlist(self.spec.id)
        deny = wants_deny_all(request)
        daytona_mod = self._sdk_module()
        if daytona_mod is not None:
            try:
                client = self._sdk_client(daytona_mod)
                if self._is_v2(daytona_mod):
                    kw = self._create_kwargs_v2(daytona_mod, request)
                    sbx = client.create(kw.pop("image", None), **kw)
                else:
                    if deny:
                        raise AdapterError(
                            "Deny-all egress needs Daytona SDK 2.x (`pip install 'boxrouter-oss[daytona]'`). "
                            "The legacy daytona-sdk 0.x client cannot confirm a v2 network policy."
                        )
                    params = self._create_params(daytona_mod, request)
                    sbx = client.create(params) if params is not None else client.create()
                native_id = getattr(sbx, "id", f"daytona_sdk_{uuid.uuid4().hex[:8]}")
                with self._lock:
                    self._sdk_handles[native_id] = (client, sbx)
                if deny:
                    confirm_or_destroy(self, native_id, self._daytona_deny_confirmed(native_id, sbx), "network policy was not block_all")
                self._upload_initial_files(native_id, request)
                return native_id
            except AdapterError:
                raise
            except Exception as exc:
                raise AdapterError(f"Daytona SDK spawn failed: {exc}") from exc

        # REST fallback speaks Daytona API v2 (https://api.daytona.com/sandboxes).
        body: Dict[str, Any] = {
            "image": "python-3.12-slim" if request.image == self._DEFAULT_IMAGE else request.image,
            "env": request.env_vars or {},
        }
        if deny:
            body["network_policy"] = {"block_all": True}
        try:
            r = httpx.post(f"{self.endpoint}/sandboxes", headers=self._headers(), json=body, timeout=120.0)
            r.raise_for_status()
            data = r.json()
            native_id = data.get("id")
            if not native_id:
                raise AdapterError("Daytona REST spawn returned no sandbox id")
            with self._lock:
                self._sdk_handles[native_id] = ("rest", data)
        except AdapterError:
            raise
        except httpx.HTTPError as exc:
            raise AdapterError(f"Daytona REST spawn failed: {exc}") from exc
        if deny:
            confirm_or_destroy(self, native_id, self._daytona_deny_confirmed(native_id, None), "network policy was not block_all")
        self._upload_initial_files(native_id, request)
        return native_id

    def _daytona_deny_confirmed(self, sandbox_id: str, sbx: Any) -> bool:
        policy = getattr(sbx, "network_policy", None) if sbx is not None else None
        if isinstance(policy, dict) and policy_is_deny_all(policy):
            return True
        try:
            r = httpx.get(
                f"{self.endpoint}/sandboxes/{sandbox_id}/network-policy",
                headers=self._headers(),
                timeout=20.0,
            )
            r.raise_for_status()
            data = r.json()
        except httpx.HTTPError:
            return False
        applied = data.get("applied") if isinstance(data, dict) else None
        desired = data.get("desired") if isinstance(data, dict) else None
        return policy_is_deny_all(applied) or policy_is_deny_all(desired) or policy_is_deny_all(data)

    def exec(
        self,
        provider_sandbox_id: str,
        command: str,
        timeout_sec: int = 120,
        env_vars: Optional[Dict[str, str]] = None,
    ) -> ExecResult:
        if provider_sandbox_id.startswith("sim_daytona_"):
            return self._get_sim().exec(provider_sandbox_id.removeprefix("sim_daytona_"), command, timeout_sec, env_vars)

        try:
            pair = self._handle(provider_sandbox_id)
        except Exception as exc:
            raise AdapterError(f"Daytona SDK lookup failed: {exc}") from exc
        if pair is not None:
            _, sbx = pair
            t0 = time.perf_counter()
            try:
                kwargs: Dict[str, Any] = {"timeout": timeout_sec}
                v2_exec = not callable(getattr(getattr(sbx, "process", None), "exec", None)) and callable(getattr(sbx, "exec", None))
                run = sbx.exec if v2_exec else sbx.process.exec
                if env_vars:
                    if not _accepts(run, "env"):
                        raise AdapterError("Installed Daytona SDK cannot pass environment variables to exec")
                    kwargs["env"] = dict(env_vars)
                res = run(command, **kwargs)
                if v2_exec:
                    stdout = str(getattr(res, "stdout", "") or "")
                    stderr = str(getattr(res, "stderr", "") or "")
                else:
                    stdout = str(getattr(res, "result", ""))
                    stderr = str(getattr(res, "stderr", ""))
                return ExecResult(
                    exit_code=int(getattr(res, "exit_code", 0)),
                    stdout=stdout,
                    stderr=stderr,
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
        pair = self._handle(provider_sandbox_id)
        if pair is not None:
            _, sbx = pair
            if callable(getattr(sbx.fs, "write_bytes", None)) and not callable(getattr(getattr(sbx, "process", None), "exec", None)):
                sbx.fs.write_bytes(remote_path, bytes(content))
                return
            # Daytona 0.x signature is upload_file(src, dst).
            sbx.fs.upload_file(bytes(content), remote_path)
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
        pair = self._handle(provider_sandbox_id)
        if pair is not None:
            _, sbx = pair
            if callable(getattr(sbx.fs, "read_bytes", None)) and not callable(getattr(getattr(sbx, "process", None), "exec", None)):
                return bytes(sbx.fs.read_bytes(remote_path))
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
        pair = self._handle(provider_sandbox_id)
        if pair is not None:
            client, sbx = pair
            if callable(getattr(sbx, "pause", None)) and not callable(getattr(getattr(sbx, "process", None), "exec", None)):
                sbx.pause()
            else:
                client.stop(sbx)
            return
        httpx.post(f"{self.endpoint}/sandbox/{provider_sandbox_id}/stop", headers=self._headers(), timeout=20.0).raise_for_status()

    def resume(self, provider_sandbox_id: str) -> None:
        if provider_sandbox_id.startswith("sim_daytona_"):
            return
        pair = self._handle(provider_sandbox_id)
        if pair is not None:
            client, sbx = pair
            if callable(getattr(sbx, "resume", None)) and not callable(getattr(getattr(sbx, "process", None), "exec", None)):
                sbx.resume()
            else:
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
        try:
            self._handle(provider_sandbox_id)
        except Exception:
            pass
        with self._lock:
            pair = self._sdk_handles.pop(provider_sandbox_id, None)
        if pair is not None:
            client, sbx = pair
            try:
                if client == "rest":
                    r = httpx.delete(f"{self.endpoint}/sandboxes/{provider_sandbox_id}", headers=self._headers(), timeout=20.0)
                    r.raise_for_status()
                else:
                    # Current SDKs call it delete(); very old ones called it remove().
                    destroy = getattr(client, "delete", None) or getattr(client, "remove")
                    destroy(sbx)
            except Exception as exc:
                raise AdapterError(f"Daytona terminate failed for '{provider_sandbox_id}': {exc}") from exc
            return
        try:
            path = "/sandboxes/" if "api.daytona.com" in self.endpoint else "/sandbox/"
            r = httpx.delete(f"{self.endpoint}{path}{provider_sandbox_id}", headers=self._headers(), timeout=15.0)
            r.raise_for_status()
        except httpx.HTTPError as exc:
            raise AdapterError(f"Daytona terminate failed for '{provider_sandbox_id}': {exc}") from exc


class ModalAdapter(BaseCloudAdapter):
    """Modal Serverless Compute / GPU Adapter (supports_pause_resume=False, supports_batch_jobs=True)."""

    def _abs(self, native_id: str, sbx: Any, path: str) -> str:
        """Modal's filesystem API needs absolute paths; resolve against the command cwd."""
        if path.startswith("/"):
            return path
        with self._lock:
            cwd = getattr(self, "_cwds", {}).get(native_id)
        if cwd is None:
            proc = sbx.exec("pwd")
            cwd = str(proc.stdout.read()).strip()
            if int(proc.wait()) != 0 or not cwd.startswith("/"):
                raise AdapterError("Could not determine the Modal sandbox working directory")
            with self._lock:
                self.__dict__.setdefault("_cwds", {})[native_id] = cwd
        return posixpath.normpath(posixpath.join(cwd, path))

    def _client_kwargs(self, mod: Any, *fns: Any) -> Dict[str, Any]:
        """Explicit Modal client for the resolved token pair.

        Without it the SDK silently uses the process environment, so a tenant's
        BYOK token would be ignored and the work billed to the operator.
        """
        factory = getattr(getattr(mod, "Client", None), "from_credentials", None)
        supported = callable(factory) and all(_accepts(fn, "client") for fn in fns)
        if self.api_key and self.api_secret and supported:
            # One client per credential pair, so tenants never share a client.
            key = hashlib.sha256(f"{self.api_key}\0{self.api_secret}".encode()).digest()
            with self._lock:
                cache = self.__dict__.setdefault("_clients", {})
                client = cache.get(key)
            if client is None:
                client = factory(self.api_key, self.api_secret)
                with self._lock:
                    if len(cache) >= 64:
                        cache.clear()
                    cache[key] = client
            return {"client": client}
        if self._byok_bound():
            if not self.api_secret:
                raise AdapterError("Modal BYOK requires both api_key (token id) and api_secret (token secret)")
            raise AdapterError("Installed Modal SDK cannot take explicit credentials; refusing to use operator credentials")
        return {}

    def _env_kwargs(self, mod: Any, fn: Any, env_vars: Optional[Dict[str, str]]) -> Dict[str, Any]:
        if not env_vars:
            return {}
        if _accepts(fn, "env"):
            return {"env": dict(env_vars)}
        secret = getattr(mod, "Secret", None)
        if secret is not None and _accepts(fn, "secrets"):
            return {"secrets": [secret.from_dict(dict(env_vars))]}
        raise AdapterError("Installed Modal SDK cannot pass environment variables")

    def _gpu(self, gpu: Optional[str]) -> Optional[str]:
        if not gpu:
            return None
        g = gpu.upper()
        if g == "ANY":
            billing = (self.spec.execution_profile or {}).get("billing", {}) or {}
            rates = {str(k).upper(): float(v) for k, v in (billing.get("gpu_hour_usd_by_type") or {}).items()}
            types_ = [x.upper() for x in self.spec.hardware.gpu_types]
            if not types_:
                raise AdapterError("No GPU type configured for Modal")
            # Cheapest known type; the router priced the most expensive one.
            g = min(types_, key=lambda x: rates.get(x, float("inf")))
        return g

    def _handle(self, provider_sandbox_id: str) -> Optional[Any]:
        with self._lock:
            sbx = self._sdk_handles.get(provider_sandbox_id)
        if sbx is None and self.api_key:
            mod = self._try_import("modal")
            from_id = getattr(getattr(mod, "Sandbox", None), "from_id", None)
            if callable(from_id):
                sbx = from_id(provider_sandbox_id, **self._client_kwargs(mod, from_id))
                with self._lock:
                    self._sdk_handles[provider_sandbox_id] = sbx
        return sbx

    @staticmethod
    def _uses_filesystem_api(cls_or_obj: Any) -> bool:
        return hasattr(cls_or_obj, "filesystem")

    def spawn(self, request: SandboxRequest) -> str:
        if self._require_key_or_sim():
            return f"sim_modal_{self._sim_spawn(request)}"

        modal_mod = self._try_import("modal")
        if modal_mod is not None and hasattr(modal_mod, "Sandbox"):
            try:
                create = modal_mod.Sandbox.create
                client_kw = self._client_kwargs(modal_mod, modal_mod.App.lookup, create)
                extra = self._env_kwargs(modal_mod, create, request.env_vars)
                gpu = self._gpu(request.gpu)
                app = modal_mod.App.lookup("boxrouter-pool", create_if_missing=True, **client_kw)
                img = modal_mod.Image.from_registry(request.image)
                if wants_allowlist(request):
                    reject_allowlist(self.spec.id)
                deny = wants_deny_all(request)
                if deny and not _accepts(create, "block_network"):
                    raise AdapterError(
                        "Installed Modal SDK cannot set block_network, so deny-all egress cannot be enforced. "
                        "Upgrade modal (`pip install 'boxrouter-oss[modal]'`)."
                    )
                create_kw = dict(
                    app=app,
                    image=img,
                    # Modal counts physical cores; one core is 2 vCPU, which is
                    # also how the sourced billing rates are derived.
                    cpu=request.vcpu / 2.0,
                    memory=int(request.ram_gb * 1024),
                    gpu=gpu,
                    timeout=request.timeout_sec,
                    **client_kw,
                    **extra,
                )
                if deny:
                    create_kw["block_network"] = True
                sbx = create(**create_kw)
                native_id = getattr(sbx, "object_id", f"modal_sdk_{uuid.uuid4().hex[:8]}")
                with self._lock:
                    self._sdk_handles[native_id] = sbx
                if deny:
                    # Modal documents block_network as irrevocable for the sandbox lifetime.
                    # Confirm when the sandbox object exposes the flag; otherwise a successful
                    # create that accepted block_network=True is the confirmation the API allows.
                    flag = getattr(sbx, "block_network", True)
                    confirm_or_destroy(self, native_id, flag is not False, f"block_network read back as {flag!r}")
                self._upload_initial_files(native_id, request)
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
        sbx = self._handle(provider_sandbox_id)
        if sbx is not None:
            t0 = time.perf_counter()
            kwargs: Dict[str, Any] = {}
            if _accepts(sbx.exec, "timeout"):
                kwargs["timeout"] = timeout_sec
            if env_vars:
                kwargs.update(self._env_kwargs(self._try_import("modal"), sbx.exec, env_vars))
            proc = sbx.exec("sh", "-c", command, **kwargs)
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
        sbx = self._handle(provider_sandbox_id)
        if sbx is not None:
            if self._uses_filesystem_api(sbx):
                # Current Modal SDKs removed Sandbox.open().
                sbx.filesystem.write_bytes(bytes(content), self._abs(provider_sandbox_id, sbx, remote_path))
                return
            with sbx.open(remote_path, "wb") as f:
                f.write(content)
            return
        raise AdapterError(f"Modal sandbox handle '{provider_sandbox_id}' not found")

    def download_file(self, provider_sandbox_id: str, remote_path: str) -> bytes:
        if provider_sandbox_id.startswith("sim_modal_"):
            return self._get_sim().download_file(provider_sandbox_id.removeprefix("sim_modal_"), remote_path)
        sbx = self._handle(provider_sandbox_id)
        if sbx is not None:
            if self._uses_filesystem_api(sbx):
                return bytes(sbx.filesystem.read_bytes(self._abs(provider_sandbox_id, sbx, remote_path)))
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
        try:
            self._handle(provider_sandbox_id)
        except Exception:
            pass
        with self._lock:
            sbx = self._sdk_handles.pop(provider_sandbox_id, None)
        if sbx is not None and hasattr(sbx, "terminate"):
            try:
                sbx.terminate()
            except Exception:
                pass
