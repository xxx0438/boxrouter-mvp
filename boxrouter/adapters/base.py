from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Dict, List, Optional

from boxrouter.models import ExecResult, ProviderSpec, SandboxRequest


class AdapterError(RuntimeError):
    """Raised when an upstream sandbox provider fails an operation."""


class ProviderAdapter(ABC):
    """
    Unified Provider Adapter Interface (Execution Plane, v0.6).

    Explicit optional capabilities: pause, resume, snapshot, restore_snapshot,
    submit_batch. Unimplemented capabilities MUST raise NotImplementedError
    rather than returning fake IDs.
    """

    def __init__(self, spec: ProviderSpec) -> None:
        self.spec = spec

    @abstractmethod
    def spawn(self, request: SandboxRequest) -> str:
        """Provision a sandbox and return the provider's native sandbox ID."""

    @abstractmethod
    def exec(
        self,
        provider_sandbox_id: str,
        command: str,
        timeout_sec: int = 120,
        env_vars: Optional[Dict[str, str]] = None,
    ) -> ExecResult:
        """Execute a shell command inside the running sandbox."""

    @abstractmethod
    def upload_file(self, provider_sandbox_id: str, remote_path: str, content: bytes) -> None:
        """Write bytes to a path inside the sandbox."""

    @abstractmethod
    def download_file(self, provider_sandbox_id: str, remote_path: str) -> bytes:
        """Read bytes from a path inside the sandbox."""

    def pause(self, provider_sandbox_id: str) -> None:
        raise NotImplementedError(f"Provider '{self.spec.id}' does not support native pause")

    def resume(self, provider_sandbox_id: str) -> None:
        raise NotImplementedError(f"Provider '{self.spec.id}' does not support native resume")

    def snapshot(self, provider_sandbox_id: str, name: Optional[str] = None) -> str:
        raise NotImplementedError(f"Provider '{self.spec.id}' does not support snapshot creation")

    def restore_snapshot(self, provider_sandbox_id: str, snapshot_id: str) -> None:
        raise NotImplementedError(f"Provider '{self.spec.id}' does not support snapshot restore")

    def submit_batch(self, request: SandboxRequest, commands: List[str]) -> List[ExecResult]:
        raise NotImplementedError(f"Provider '{self.spec.id}' does not support native batch jobs")

    @abstractmethod
    def terminate(self, provider_sandbox_id: str) -> None:
        """Destroy the sandbox and free underlying resources."""

    def reconnect(self, provider_sandbox_id: str) -> bool:
        """Re-attach to an existing live sandbox from another worker process using its native ID."""
        return False

    def health_check(self) -> bool:
        return True
