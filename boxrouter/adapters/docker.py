from __future__ import annotations

import shutil
import subprocess
import tempfile
import time
import uuid
from pathlib import Path
from typing import Dict, List, Optional

from boxrouter.adapters.base import AdapterError, ProviderAdapter
from boxrouter.models import ExecResult, IsolationLevel, ProviderSpec, SandboxRequest


class DockerAdapter(ProviderAdapter):
    """
    Hardened Self-Hosted Docker Container Pool Adapter (v0.5).

    Security hardening applied by default:
    - Non-root user (`--user 65532:65532`)
    - Read-only root filesystem (`--read-only`) with bounded writable `/tmp` and `/workspace`
    - Drop all Linux capabilities (`--cap-drop=ALL`)
    - Prevent privilege escalation (`--security-opt=no-new-privileges:true`)
    - PID limit (`--pids-limit=128`) + CPU/RAM caps
    - Default network isolation (`--network=none`)
    - Truthful CONTAINER isolation (refuses `min_isolation > CONTAINER` and `untrusted_code=True`)
    """

    def __init__(self, spec: ProviderSpec, network_mode: str = "none") -> None:
        super().__init__(spec)
        self.network_mode = network_mode

    def build_run_command(self, request: SandboxRequest, container_name: str) -> List[str]:
        """Construct hardened `docker run` CLI arguments (exposed for security auditing/tests)."""
        cmd = [
            "docker", "run", "-d",
            "--name", container_name,
            "--user", "65532:65532",
            "--read-only",
            "--tmpfs", "/tmp:rw,noexec,nosuid,size=256m",
            "--tmpfs", "/workspace:rw,nosuid,size=512m",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "--pids-limit=128",
            "--cpus", str(request.vcpu),
            "--memory", f"{int(request.ram_gb * 1024)}m",
            "--network", self.network_mode,
        ]
        for k, v in request.env_vars.items():
            cmd.extend(["-e", f"{k}={v}"])
        cmd.extend([request.image, "sleep", str(request.timeout_sec)])
        return cmd

    def health_check(self) -> bool:
        if not shutil.which("docker"):
            return False
        proc = subprocess.run(["docker", "info"], capture_output=True, text=True, timeout=5)
        return proc.returncode == 0

    def spawn(self, request: SandboxRequest) -> str:
        if request.untrusted_code:
            raise AdapterError("Security policy violation: docker_local is not approved for untrusted_code workloads")
        if request.min_isolation in (IsolationLevel.GVISOR, IsolationLevel.MICROVM):
            raise AdapterError(
                f"Isolation policy violation: docker_local provides CONTAINER isolation, "
                f"cannot satisfy min_isolation={request.min_isolation.value}"
            )
        if not shutil.which("docker"):
            raise AdapterError("Docker CLI not installed or daemon unavailable")

        cname = f"boxrouter-{uuid.uuid4().hex[:10]}"
        cmd = self.build_run_command(request, cname)
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        if proc.returncode != 0:
            raise AdapterError(f"Docker spawn failed: {proc.stderr.strip()}")

        container_id = proc.stdout.strip()
        for path, content in request.files.items():
            self.upload_file(container_id, path, content.encode("utf-8"))
        return container_id

    def exec(
        self,
        provider_sandbox_id: str,
        command: str,
        timeout_sec: int = 120,
        env_vars: Optional[Dict[str, str]] = None,
    ) -> ExecResult:
        cmd = ["docker", "exec"]
        if env_vars:
            for k, v in env_vars.items():
                cmd.extend(["-e", f"{k}={v}"])
        cmd.extend([provider_sandbox_id, "/bin/sh", "-c", command])

        t0 = time.perf_counter()
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_sec)
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            return ExecResult(
                exit_code=proc.returncode,
                stdout=proc.stdout,
                stderr=proc.stderr,
                duration_ms=elapsed_ms,
                command=command,
            )
        except subprocess.TimeoutExpired:
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            return ExecResult(
                exit_code=124,
                stdout="",
                stderr=f"Docker exec timed out after {timeout_sec}s",
                duration_ms=elapsed_ms,
                command=command,
            )

    def upload_file(self, provider_sandbox_id: str, remote_path: str, content: bytes) -> None:
        with tempfile.NamedTemporaryFile(delete=False) as tmp:
            tmp.write(content)
            tmp_path = Path(tmp.name)
        try:
            parent = str(Path(remote_path).parent)
            if parent and parent != ".":
                subprocess.run(
                    ["docker", "exec", provider_sandbox_id, "mkdir", "-p", parent],
                    capture_output=True,
                    check=False,
                )
            proc = subprocess.run(
                ["docker", "cp", str(tmp_path), f"{provider_sandbox_id}:{remote_path}"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            if proc.returncode != 0:
                raise AdapterError(f"Docker upload_file failed: {proc.stderr.strip()}")
        finally:
            tmp_path.unlink(missing_ok=True)

    def download_file(self, provider_sandbox_id: str, remote_path: str) -> bytes:
        with tempfile.TemporaryDirectory() as tmpdir:
            dest = Path(tmpdir) / "downloaded"
            proc = subprocess.run(
                ["docker", "cp", f"{provider_sandbox_id}:{remote_path}", str(dest)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            if proc.returncode != 0:
                raise AdapterError(f"Docker download_file failed: {proc.stderr.strip()}")
            return dest.read_bytes()

    def pause(self, provider_sandbox_id: str) -> None:
        proc = subprocess.run(["docker", "pause", provider_sandbox_id], capture_output=True, text=True)
        if proc.returncode != 0:
            raise AdapterError(f"Docker pause failed: {proc.stderr.strip()}")

    def resume(self, provider_sandbox_id: str) -> None:
        proc = subprocess.run(["docker", "unpause", provider_sandbox_id], capture_output=True, text=True)
        if proc.returncode != 0:
            raise AdapterError(f"Docker resume failed: {proc.stderr.strip()}")

    def snapshot(self, provider_sandbox_id: str, name: Optional[str] = None) -> str:
        tag = name or f"boxrouter-snap-{uuid.uuid4().hex[:8]}"
        proc = subprocess.run(["docker", "commit", provider_sandbox_id, tag], capture_output=True, text=True, timeout=60)
        if proc.returncode != 0:
            raise AdapterError(f"Docker snapshot failed: {proc.stderr.strip()}")
        return tag

    def terminate(self, provider_sandbox_id: str) -> None:
        subprocess.run(["docker", "rm", "-f", provider_sandbox_id], capture_output=True, text=True)
