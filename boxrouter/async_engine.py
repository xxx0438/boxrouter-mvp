from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING

from boxrouter.models import BatchExecutionResult, BatchRequest
from boxrouter.pool import WarmSandboxPool

if TYPE_CHECKING:
    from boxrouter.client import BoxRouter


class AsyncConcurrencyEngine:
    """
    Bounded-Worker Async Bridge (v0.4).

    Delegates batch execution to `DurableScheduler` so no unbounded per-command
    `asyncio.gather()` coroutines are ever created.
    """

    def __init__(self, router: "BoxRouter", max_global_concurrency: int = 16) -> None:
        self._router = router
        self._max_global_concurrency = max_global_concurrency

    async def execute_batch_async(
        self,
        request: BatchRequest,
        use_warm_pool: bool = True,
        tenant_id: str = "default",
        caller_controlled: bool = False,
    ) -> BatchExecutionResult:
        def _run() -> BatchExecutionResult:
            job = self._router.submit_job(request, tenant_id=tenant_id, caller_controlled=caller_controlled)
            return self._router.scheduler.run_job_to_completion(job.job_id, use_warm_pool=use_warm_pool)

        return await asyncio.to_thread(_run)


__all__ = ["AsyncConcurrencyEngine", "WarmSandboxPool"]
