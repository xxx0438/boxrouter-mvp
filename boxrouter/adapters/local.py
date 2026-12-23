from __future__ import annotations

import os
import shutil
import subprocess
import tarfile
import tempfile
import time
import uuid
from pathlib import Path
from typing import Dict, Optional

from boxrouter.adapters.base import AdapterError, ProviderAdapter
from boxrouter.models import ExecResult, IsolationLevel, ProviderSpec, SandboxRequest


class LocalProcessAdapter(ProviderAdapter):
    """
    Zero-dependency local workspace adapter (PROCESS-ONLY isolation, v0.6).

    Supports real BoxRouter-managed tar.gz workspace snapshots AND safe
    canonical-path snapshot restore so stateless providers can support
    `snapshot_rebuild` session pause/resume without faking native pause.
    """

    def __init__(self, spec: ProviderSpec, base_dir: Optional[Path] = None) -> None:
        super().__init__(spec)
        self._base_dir = (base_dir or (Path(tempfile.gettempdir()) / "boxrouter_local_sandboxes")).resolve()
        self._base_dir.mkdir(parents=True, exist_ok=True)
        self._workspaces: Dict[str, Path] = {}
        self._env_store: Dict[str, Dict[str, str]] = {}

    def _resolve_safe_path(self, provider_sandbox_id: str, remote_path: str, for_write: bool = False) -> Path:
        root = self._workspaces.get(provider_sandbox_id)
        if not root or not root.exists():
            raise AdapterError(f"Local sandbox '{provider_sandbox_id}' not found")
        root_resolved = root.resolve()

        if "\x00" in remote_path:
            raise AdapterError("Null byte in path blocked")

        clean_rel = remote_path.lstrip("/")
        raw_candidate = root_resolved / clean_rel

        check_parts = list(raw_candidate.parents)
        check_parts.reverse()
        check_parts.append(raw_candidate)
        for p in check_parts:
            if not p.is_relative_to(root_resolved):
                continue
            if p.is_symlink():
                resolved_link = p.resolve()
                if not resolved_link.is_relative_to(root_resolved):
                    raise AdapterError(f"Symlink escape blocked: {remote_path}")

        target_resolved = raw_candidate.resolve()
        if not target_resolved.is_relative_to(root_resolved):
            raise AdapterError(f"Path traversal blocked: {remote_path}")

        if not for_write and raw_candidate.is_symlink():
            if not raw_candidate.resolve().is_relative_to(root_resolved):
                raise AdapterError(f"Symlink escape blocked on read: {remote_path}")

        return target_resolved

    def spawn(self, request: SandboxRequest) -> str:
        if request.untrusted_code:
            raise AdapterError("Security policy violation: local_process cannot run untrusted_code workloads")
        if request.min_isolation != IsolationLevel.PROCESS:
            raise AdapterError(
                f"Isolation policy violation: local_process provides PROCESS isolation, "
                f"cannot satisfy min_isolation={request.min_isolation.value}"
            )

        native_id = f"local_{uuid.uuid4().hex[:10]}"
        ws = (self._base_dir / native_id).resolve()
        ws.mkdir(parents=True, exist_ok=True)
        self._workspaces[native_id] = ws
        self._env_store[native_id] = dict(request.env_vars)

        for path, content in request.files.items():
            self.upload_file(native_id, path, content.encode("utf-8"))
        return native_id

    def exec(
        self,
        provider_sandbox_id: str,
        command: str,
        timeout_sec: int = 120,
        env_vars: Optional[Dict[str, str]] = None,
    ) -> ExecResult:
        root = self._workspaces.get(provider_sandbox_id)
        if not root or not root.exists():
            raise AdapterError(f"Local sandbox '{provider_sandbox_id}' not found")

        env = os.environ.copy()
        env.update(self._env_store.get(provider_sandbox_id, {}))
        if env_vars:
            env.update(env_vars)
        env["BOXROUTER_WORKSPACE"] = str(root)

        t0 = time.perf_counter()
        try:
            proc = subprocess.run(
                ["/bin/sh", "-c", command],
                cwd=str(root),
                env=env,
                capture_output=True,
                text=True,
                timeout=timeout_sec,
            )
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            return ExecResult(
                exit_code=proc.returncode,
                stdout=proc.stdout,
                stderr=proc.stderr,
                duration_ms=elapsed_ms,
                command=command,
            )
        except subprocess.TimeoutExpired as exc:
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            return ExecResult(
                exit_code=124,
                stdout=(exc.stdout or "") if isinstance(exc.stdout, str) else "",
                stderr=f"Command timed out after {timeout_sec}s",
                duration_ms=elapsed_ms,
                command=command,
            )

    def upload_file(self, provider_sandbox_id: str, remote_path: str, content: bytes) -> None:
        target = self._resolve_safe_path(provider_sandbox_id, remote_path, for_write=True)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)

    def download_file(self, provider_sandbox_id: str, remote_path: str) -> bytes:
        target = self._resolve_safe_path(provider_sandbox_id, remote_path, for_write=False)
        if not target.exists():
            raise AdapterError(f"File not found in sandbox: {remote_path}")
        return target.read_bytes()

    def snapshot(self, provider_sandbox_id: str, name: Optional[str] = None) -> str:
        root = self._workspaces.get(provider_sandbox_id)
        if not root or not root.exists():
            raise AdapterError(f"Local sandbox '{provider_sandbox_id}' not found")
        snap_id = name or f"snap_{provider_sandbox_id}_{uuid.uuid4().hex[:6]}"
        snap_dir = self._base_dir / "_snapshots"
        snap_dir.mkdir(parents=True, exist_ok=True)
        archive = snap_dir / f"{snap_id}.tar.gz"
        with tarfile.open(archive, "w:gz") as tar:
            tar.add(root, arcname=".")
        return snap_id

    def restore_snapshot(self, provider_sandbox_id: str, snapshot_id: str) -> None:
        root = self._workspaces.get(provider_sandbox_id)
        if not root or not root.exists():
            raise AdapterError(f"Local sandbox '{provider_sandbox_id}' not found")
        archive = self._base_dir / "_snapshots" / f"{snapshot_id}.tar.gz"
        if not archive.exists():
            raise AdapterError(f"Snapshot '{snapshot_id}' not found")
        root_resolved = root.resolve()
        with tarfile.open(archive, "r:gz") as tar:
            for member in tar.getmembers():
                dest = (root_resolved / member.name).resolve()
                if not dest.is_relative_to(root_resolved):
                    raise AdapterError(f"Unsafe tar member blocked: {member.name}")
                if member.issym() or member.islnk():
                    raise AdapterError(f"Symlink in snapshot archive blocked: {member.name}")
            if hasattr(tarfile, "data_filter"):
                # Python 3.12+ (and backports): use the safe 'data' extraction filter.
                tar.extractall(path=root_resolved, filter="data")
            else:
                tar.extractall(path=root_resolved)

    def reconnect(self, provider_sandbox_id: str) -> bool:
        ws = (self._base_dir / provider_sandbox_id).resolve()
        if ws.exists() and ws.is_dir() and ws.is_relative_to(self._base_dir):
            self._workspaces[provider_sandbox_id] = ws
            self._env_store.setdefault(provider_sandbox_id, {})
            return True
        return False

    def terminate(self, provider_sandbox_id: str) -> None:
        root = self._workspaces.pop(provider_sandbox_id, None)
        self._env_store.pop(provider_sandbox_id, None)
        if root and root.exists():
            shutil.rmtree(root, ignore_errors=True)
