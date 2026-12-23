import unittest
from datetime import datetime, timedelta, timezone

from boxrouter import BoxRouter, SandboxRequest, SandboxState


class TestLifecycleAndAudit(unittest.TestCase):
    def setUp(self) -> None:
        self.router = BoxRouter(allow_simulated_cloud=True, enable_ttl_reaper=False)
        self.router.registry.apply_overrides({"docker_local": {"enabled": False}})

    def tearDown(self) -> None:
        self.router.close()

    def test_exec_file_ops_snapshot_and_audit(self) -> None:
        with self.router.spawn(
            SandboxRequest(
                files={"/work/input.txt": "hello boxrouter"},
                env_vars={"MY_TAG": "mvp-v1"},
            )
        ) as box:
            res = box.exec("cat work/input.txt && echo -n -$MY_TAG")
            self.assertEqual(res.exit_code, 0)
            self.assertEqual(res.stdout.strip(), "hello boxrouter-mvp-v1")

            box.upload_file("/work/out.json", '{"ok": true}')
            downloaded = box.download_file("/work/out.json")
            self.assertEqual(downloaded.decode("utf-8"), '{"ok": true}')

            snap_id = box.snapshot("unit_test_snap")
            self.assertEqual(snap_id, "unit_test_snap")

        # After context exit, sandbox must be terminated and capacity released
        rec = self.router.store.get_sandbox(box.sandbox_id)
        self.assertIsNotNone(rec)
        self.assertEqual(rec.state, SandboxState.TERMINATED)
        self.assertEqual(self.router.registry.get_state("local_process").active_sandboxes, 0)

        events = self.router.list_audit_events(sandbox_id=box.sandbox_id)
        actions = {e.action for e in events}
        self.assertTrue({"spawn", "exec", "upload_file", "download_file", "snapshot", "terminate"}.issubset(actions))

    def test_ttl_reaper_terminates_expired_sandbox(self) -> None:
        sess = self.router.spawn(SandboxRequest(timeout_sec=30))
        rec = self.router.store.get_sandbox(sess.sandbox_id)
        # Backdate expires_at to simulate TTL expiry
        rec.expires_at = datetime.now(timezone.utc) - timedelta(seconds=5)
        self.router.store.save_sandbox(rec)

        reaped = self.router.reaper.reap_once()
        self.assertIn(sess.sandbox_id, reaped)

        updated = self.router.store.get_sandbox(sess.sandbox_id)
        self.assertEqual(updated.state, SandboxState.TERMINATED)


if __name__ == "__main__":
    unittest.main()
