from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

from boxrouter.models import (
    AuditEvent,
    CostSource,
    JobRecord,
    PoolState,
    SandboxRecord,
    SandboxState,
    TaskRecord,
    TaskStatus,
)


class CoordinationRepository(ABC):
    """
    Backend-agnostic Coordination & Persistence Contract (v0.7).

    Implemented by:
    - `GovernanceStore` (SQLite WAL — local dev & single-node multi-process)
    - `PostgresCoordinationStore` (PostgreSQL with `FOR UPDATE SKIP LOCKED` — multi-node production)
    """

    @abstractmethod
    def acquire_provider_lease(
        self,
        provider_id: str,
        owner_id: str,
        max_concurrent: int,
        estimated_cost_usd: float,
        use_free_tier: bool,
        free_credit_total_usd: float,
        max_free_concurrent: int,
        ttl_sec: int = 300,
    ) -> Optional[str]: ...

    @abstractmethod
    def release_provider_lease(
        self,
        lease_id: Optional[str] = None,
        sandbox_id: Optional[str] = None,
        provider_id: Optional[str] = None,
        actual_cost_usd: float = 0.0,
        used_free_tier: bool = False,
    ) -> None: ...

    @abstractmethod
    def count_active_leases(self, provider_id: str) -> int: ...

    @abstractmethod
    def pool_atomic_checkout(
        self,
        pool_key: str,
        lease_owner: str,
        tenant_id: str = "default",
        workspace_id: str = "default",
        lease_ttl_sec: int = 120,
    ) -> Optional[Dict[str, Any]]: ...

    @abstractmethod
    def claim_next_task(
        self,
        worker_id: str,
        lease_ttl_sec: int = 120,
        job_id: Optional[str] = None,
        allowed_providers: Optional[List[str]] = None,
        fair_tenant: bool = True,
    ) -> Optional[TaskRecord]: ...

    @abstractmethod
    def upsert_worker_heartbeat(
        self,
        worker_id: str,
        active_tasks: int = 0,
        status: str = "running",
        provider_tags: Optional[List[str]] = None,
    ) -> None: ...

    @abstractmethod
    def readiness_snapshot(self, worker_max_age_sec: int = 30) -> Dict[str, Any]: ...

    @abstractmethod
    def close(self) -> None: ...
