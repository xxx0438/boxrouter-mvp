from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

from boxrouter import (
    BatchRequest,
    BatchTaskGroup,
    BoxRouter,
    IsolationLevel,
    SandboxRequest,
    TaskType,
)
from boxrouter.adapters.local import LocalProcessAdapter


class TestDockerRuntimeAvailability(unittest.TestCase):
    def test_docker_provider_ineligible_when_docker_runtime_missing(self) -> None:
        router = BoxRouter(allow_simulated_cloud=False, enable_ttl_reaper=False)
        try:
            with patch.object(router.registry, "docker_runtime_available", return_value=False):
                self.assertFalse(router.registry.is_available("docker_local"))
                decision = router.explain_route(SandboxRequest(min_isolation=IsolationLevel.CONTAINER))
                self.assertNotEqual(decision.selected_provider, "docker_local")
                self.assertNotIn("docker_local", decision.fallback_chain)
                docker = next(c for c in decision.candidates if c.provider_id == "docker_local")
                self.assertFalse(docker.eligible)
                status = {p["id"]: p for p in router.registry.snapshot_status()}
                self.assertFalse(status["docker_local"]["healthy"])
        finally:
            router.close()

    def test_docker_provider_available_when_runtime_present(self) -> None:
        router = BoxRouter(allow_simulated_cloud=False, enable_ttl_reaper=False)
        try:
            with patch.object(router.registry, "docker_runtime_available", return_value=True):
                self.assertTrue(router.registry.is_available("docker_local"))
                decision = router.explain_route(SandboxRequest(min_isolation=IsolationLevel.CONTAINER))
                self.assertEqual(decision.selected_provider, "docker_local")
        finally:
            router.close()

    def test_docker_probe_reports_missing_cli(self) -> None:
        router = BoxRouter(enable_ttl_reaper=False)
        try:
            with patch("boxrouter.registry.shutil.which", return_value=None):
                self.assertFalse(router.registry.docker_runtime_available())
        finally:
            router.close()


class TestBatchCapacityBackpressure(unittest.TestCase):
    def test_parallel_tasks_beyond_provider_concurrency_all_complete(self) -> None:
        # local_process allows 4 concurrent sandboxes; 12 parallel 0.25s tasks must
        # queue for capacity instead of exhausting retries (previously 8/12 succeeded).
        router = BoxRouter(allow_simulated_cloud=True, enable_ttl_reaper=False, num_workers=8)
        router.registry.apply_overrides({"docker_local": {"enabled": False}})
        try:
            res = router.execute_batch(
                BatchRequest(
                    groups=[
                        BatchTaskGroup(
                            group_id="fanout",
                            task_type=TaskType.LIGHTWEIGHT_SCRIPT,
                            count=12,
                            avg_active_sec=5,
                            commands=[f"sleep 0.25 && echo task_{i}" for i in range(12)],
                        )
                    ]
                )
            )
            self.assertEqual(res.executed_commands, 12)
            self.assertEqual(res.succeeded_commands, 12)
            self.assertEqual(res.failed_commands, 0)
        finally:
            router.close()

    def test_permanently_ineligible_request_fails_without_capacity_wait(self) -> None:
        from boxrouter.scheduler import DurableScheduler

        router = BoxRouter(allow_simulated_cloud=False, enable_ttl_reaper=False)
        try:
            try:
                router.spawn(SandboxRequest(gpu="NONEXISTENT_GPU_MODEL"))
                self.fail("expected routing failure")
            except Exception as exc:  # NoEligibleProviderError
                self.assertFalse(DurableScheduler._is_capacity_wait(exc, str(exc)))
        finally:
            router.close()


class TestLocalSnapshotRestore(unittest.TestCase):
    def test_snapshot_restore_roundtrip(self) -> None:
        router = BoxRouter(allow_simulated_cloud=False, enable_ttl_reaper=False)
        tmp = tempfile.mkdtemp()
        try:
            spec = router.registry.get_spec("local_process")
            adapter = LocalProcessAdapter(spec, base_dir=Path(tmp)) if "base_dir" in LocalProcessAdapter.__init__.__code__.co_varnames else LocalProcessAdapter(spec)
            sid = adapter.spawn(SandboxRequest())
            adapter.upload_file(sid, "hello.txt", b"hello snapshot")
            snap = adapter.snapshot(sid, "regress_snap")
            adapter.upload_file(sid, "hello.txt", b"changed")
            adapter.restore_snapshot(sid, snap)
            self.assertEqual(adapter.download_file(sid, "hello.txt"), b"hello snapshot")
            adapter.terminate(sid)
        finally:
            router.close()
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
