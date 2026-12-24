"""Daily task count must not transiently include both a new cost record and the reservation it replaces.

Reproduced on 950f137 under parallel load:
tests/test_challenge_95dd19b_regressions.py::test_r1_concurrent_three_task_job_at_daily_limit_succeeds[True]
failed with 'Budget exceeded (reject): max_daily_tasks_exceeded(3+1>3)'.
"""
from __future__ import annotations

import sqlite3
import threading
from pathlib import Path

from boxrouter.client import BoxRouter
from boxrouter.models import BatchRequest, BatchTaskGroup


def _one_task_job() -> BatchRequest:
    return BatchRequest(groups=[BatchTaskGroup(group_id="g1", count=1, commands=["echo hi"])])
from boxrouter.finops import OverBudgetAction


class _ObservingLock:
    """RLock wrapper. When the recording thread releases the store lock, records whether the
    reservation being replaced still exists at that moment (checked on a separate connection)."""

    def __init__(self, lock, db_path: str, reservation_id: str, owner: dict) -> None:
        self._lock = lock
        self._db_path = db_path
        self._reservation_id = reservation_id
        self._owner = owner
        self.released_while_reservation_present: list[bool] = []

    def __enter__(self):
        return self._lock.__enter__()

    def __exit__(self, *exc):
        if threading.get_ident() == self._owner.get("tid") and self._owner.get("inserted"):
            conn = sqlite3.connect(self._db_path, timeout=15.0)
            try:
                n = conn.execute(
                    "SELECT COUNT(*) FROM finops_budget_reservations WHERE reservation_id = ?",
                    (self._reservation_id,),
                ).fetchone()[0]
                costs = conn.execute("SELECT COUNT(*) FROM finops_cost_records").fetchone()[0]
            finally:
                conn.close()
            if costs:
                self.released_while_reservation_present.append(n > 0)
        return self._lock.__exit__(*exc)

    def __getattr__(self, name):
        return getattr(self._lock, name)


class _InsertFlagConn:
    def __init__(self, conn, owner: dict) -> None:
        self._conn = conn
        self._owner = owner

    def execute(self, sql, *args):
        cur = self._conn.execute(sql, *args)
        if "INSERT INTO finops_cost_records" in sql:
            self._owner["inserted"] = True
        return cur

    def __getattr__(self, name):
        return getattr(self._conn, name)


def test_reservation_is_released_before_store_lock_is_released_after_cost_insert(tmp_path: Path) -> None:
    db = str(tmp_path / "atomic.db")
    router = BoxRouter(db_path=db, allow_simulated_cloud=True, enable_ttl_reaper=False)
    try:
        tenant = "t_atomic"
        router.finops.set_budget(tenant_id=tenant, max_daily_tasks=2, over_budget_action=OverBudgetAction.REJECT)
        ok, res_id = router.finops.reserve_budget(tenant_id=tenant, estimated_cost_usd=0.0, task_count=1)
        assert ok.allowed and res_id

        owner: dict = {}
        real_lock = router.store._lock
        real_conn = router.store._conn
        observing = _ObservingLock(real_lock, db, res_id, owner)
        router.store._lock = observing
        router.store._conn = _InsertFlagConn(real_conn, owner)
        owner["tid"] = threading.get_ident()
        router.finops.record_execution_cost(
            tenant_id=tenant,
            provider_id="local_process",
            estimated_cost_usd=0.0,
            runtime_calculated_cost_usd=0.0,
            release_reservation_ids=[res_id],
        )
        router.store._lock = real_lock
        router.store._conn = real_conn
        assert observing.released_while_reservation_present, "cost insert was not observed"
        assert not any(observing.released_while_reservation_present), (
            "store lock was released while both the new cost record and the reservation it replaces existed"
        )
    finally:
        router.store._lock = real_lock
        router.close()
