import multiprocessing
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from boxrouter import (
    BatchRequest,
    BatchTaskGroup,
    BoxRouter,
    JobStatus,
    TaskStatus,
    TaskType,
)


def _multiprocess_worker_fn(db_path: str, owner_id: str, max_cap: int, peak_queue: multiprocessing.Queue) -> None:
    """Runs in a separate OS process sharing the same SQLite DB file."""
    router = BoxRouter(db_path=db_path, allow_simulated_cloud=False, enable_ttl_reaper=False, owner_id=owner_id)
    router.registry.apply_overrides({
        "docker_local": {"enabled": False},
        "local_process": {"limits": {"max_concurrent": max_cap}},
    })
    local_peak = 0
    try:
        for _ in range(12):
            lease_id = router.registry.reserve_capacity("local_process", 0.0, True, ttl_sec=30)
            if lease_id:
                active = router.store.count_active_leases("local_process")
                if active > local_peak:
                    local_peak = active
                time.sleep(0.03)
                router.registry.release_capacity("local_process", 0.0, 0.0, True, lease_id=lease_id)
            else:
                time.sleep(0.01)
    finally:
        router.close()
    peak_queue.put(local_peak)


class TestV04GateBDurableScheduler(unittest.TestCase):
    def test_20k_logical_tasks_queued_durably_without_20k_sandboxes(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = str(Path(tmpdir) / "jobs_20k.db")
            router = BoxRouter(db_path=db_path, allow_simulated_cloud=False, enable_ttl_reaper=False)
            router.registry.apply_overrides({"docker_local": {"enabled": False}})
            try:
                t0 = time.perf_counter()
                req = BatchRequest(
                    idempotency_key="idem_20k_run",
                    groups=[
                        BatchTaskGroup(
                            group_id="bulk_20k",
                            task_type=TaskType.LIGHTWEIGHT_SCRIPT,
                            count=20000,
                            avg_active_sec=2,
                            allow_providers=["local_process"],
                        )
                    ],
                )
                job = router.submit_job(req, tenant_id="tenant_scale")
                elapsed = time.perf_counter() - t0

                self.assertEqual(job.total_tasks, 20000)
                self.assertEqual(job.queued_tasks, 20000)
                self.assertEqual(job.status, JobStatus.QUEUED)
                # Bounded: zero live sandboxes spawned during durable queue ingestion
                self.assertEqual(router.store.count_active_leases("local_process"), 0)
                self.assertLess(elapsed, 5.0)

                # Idempotency: re-submitting with same key returns same job_id without duplicating 20k tasks
                dup = router.submit_job(req, tenant_id="tenant_scale")
                self.assertEqual(dup.job_id, job.job_id)

                # Simulate restart: close and reopen DB, verify all 20,000 queued records survive
                job_id = job.job_id
                router.close()

                router2 = BoxRouter(db_path=db_path, allow_simulated_cloud=False, enable_ttl_reaper=False)
                reloaded = router2.get_job(job_id, tenant_id="tenant_scale")
                self.assertIsNotNone(reloaded)
                self.assertEqual(reloaded.total_tasks, 20000)
                self.assertEqual(reloaded.queued_tasks, 20000)

                # Cancel 20k job cleanly -> 0 orphaned sandboxes
                cancelled = router2.cancel_job(job_id, tenant_id="tenant_scale")
                self.assertEqual(cancelled.status, JobStatus.CANCELLED)
                self.assertEqual(cancelled.cancelled_tasks, 20000)
                self.assertEqual(router2.store.count_active_leases("local_process"), 0)
                router2.close()
            except Exception:
                router.close()
                raise

    def test_two_worker_processes_never_exceed_provider_cap(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = str(Path(tmpdir) / "shared_quota.db")
            # Initialize schema once
            init_r = BoxRouter(db_path=db_path, allow_simulated_cloud=False, enable_ttl_reaper=False)
            init_r.close()

            max_cap = 2
            q: multiprocessing.Queue = multiprocessing.Queue()
            p1 = multiprocessing.Process(target=_multiprocess_worker_fn, args=(db_path, "proc_1", max_cap, q))
            p2 = multiprocessing.Process(target=_multiprocess_worker_fn, args=(db_path, "proc_2", max_cap, q))
            p1.start()
            p2.start()
            p1.join(timeout=15)
            p2.join(timeout=15)

            self.assertEqual(p1.exitcode, 0)
            self.assertEqual(p2.exitcode, 0)
            peak1 = q.get(timeout=5)
            peak2 = q.get(timeout=5)
            self.assertLessEqual(peak1, max_cap, f"Process 1 observed oversubscription: {peak1} > {max_cap}")
            self.assertLessEqual(peak2, max_cap, f"Process 2 observed oversubscription: {peak2} > {max_cap}")

    def test_stale_lease_recovery_after_worker_crash(self) -> None:
        router = BoxRouter(allow_simulated_cloud=False, enable_ttl_reaper=False)
        router.registry.apply_overrides({"docker_local": {"enabled": False}})
        try:
            job = router.submit_job(
                BatchRequest(
                    groups=[
                        BatchTaskGroup(
                            group_id="crash_rec",
                            task_type=TaskType.LIGHTWEIGHT_SCRIPT,
                            count=2,
                            allow_providers=["local_process"],
                        )
                    ]
                )
            )
            claimed = router.store.claim_next_task(worker_id="dead_worker", lease_ttl_sec=1, job_id=job.job_id)
            self.assertIsNotNone(claimed)
            # Backdate lease_expires_at to simulate dead worker
            past = (datetime.now(timezone.utc) - timedelta(seconds=10)).isoformat()
            router.store._conn.execute(
                "UPDATE tasks SET lease_expires_at = ? WHERE task_id = ?", (past, claimed.task_id)
            )
            rec = router.scheduler.recover_on_startup()
            self.assertEqual(rec["requeued_tasks"], 1)
            reloaded = router.store.list_tasks(job.job_id)
            by_id = {t.task_id: t for t in reloaded}
            self.assertEqual(by_id[claimed.task_id].status, TaskStatus.QUEUED)
        finally:
            router.close()


if __name__ == "__main__":
    unittest.main()
