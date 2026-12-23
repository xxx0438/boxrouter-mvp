from __future__ import annotations

import json
import unittest
from pathlib import Path

from click.testing import CliRunner
from fastapi.testclient import TestClient

from boxrouter.adapters.local import LocalProcessAdapter
from boxrouter.cli import main as cli_main
from boxrouter.client import BoxRouter
from boxrouter.diagnostics import check_config, check_credentials, check_migrations, run_doctor
from boxrouter.models import ProviderMaturityTier, SandboxRequest
from boxrouter.server import create_app


class TestV10AdapterContractAndRelease(unittest.TestCase):
    def test_unified_adapter_contract_local_process(self) -> None:
        """Unified v1.0 Adapter Contract Test for GA local_process adapter."""
        br = BoxRouter(db_path=":memory:", allow_simulated_cloud=False, enable_ttl_reaper=False)
        try:
            spec = br.registry.get_spec("local_process")
            self.assertEqual(spec.maturity_tier, ProviderMaturityTier.GA)
            adapter = LocalProcessAdapter(spec)
            req = SandboxRequest(vcpu=1, ram_gb=1.0, timeout_sec=30)

            # 1. Spawn -> Exec -> Upload -> Download
            native_id = adapter.spawn(req)
            r = adapter.exec(native_id, "echo contract_ok", timeout_sec=10)
            self.assertEqual(r.exit_code, 0)
            self.assertIn("contract_ok", r.stdout)

            adapter.upload_file(native_id, "hello.txt", b"boxrouter-v1.0")
            data = adapter.download_file(native_id, "hello.txt")
            self.assertEqual(data, b"boxrouter-v1.0")

            # 2. Timeout handling
            t_res = adapter.exec(native_id, "sleep 3", timeout_sec=1)
            self.assertEqual(t_res.exit_code, 124)

            # 3. Snapshot Create & Restore
            snap_id = adapter.snapshot(native_id, name="v10-snap")
            adapter.upload_file(native_id, "hello.txt", b"mutated")
            adapter.restore_snapshot(native_id, snap_id)
            self.assertEqual(adapter.download_file(native_id, "hello.txt"), b"boxrouter-v1.0")

            # 4. Truthful Batch Execution contract (only allowed when supports_batch_jobs=True)
            if spec.capabilities.supports_batch_jobs:
                batch_res = adapter.submit_batch(req, ["echo b1", "exit 7", "echo b3"])
                self.assertEqual(len(batch_res), 3)
            else:
                with self.assertRaises(NotImplementedError):
                    adapter.submit_batch(req, ["echo b1"])

            # 5. Cross-process Reconnect & Terminate
            self.assertTrue(adapter.reconnect(native_id))
            adapter.terminate(native_id)
        finally:
            br.close()

    def test_provider_maturity_tiers_and_diagnostics(self) -> None:
        br = BoxRouter(db_path=":memory:", allow_simulated_cloud=False, enable_ttl_reaper=False)
        try:
            tiers = {s.id: s.maturity_tier for s in br.registry.list_specs(enabled_only=False)}
            self.assertEqual(tiers["local_process"], ProviderMaturityTier.GA)
            self.assertEqual(tiers["docker_local"], ProviderMaturityTier.GA)
            self.assertEqual(tiers["e2b"], ProviderMaturityTier.PREVIEW)
            self.assertEqual(tiers["daytona"], ProviderMaturityTier.PREVIEW)
            self.assertEqual(tiers["modal"], ProviderMaturityTier.EXPERIMENTAL)

            cfg = check_config(br)
            self.assertTrue(cfg["ok"])
            mig = check_migrations(br)
            self.assertTrue(mig["ok"])
            self.assertEqual(mig["missing_tables"], [])
            creds = check_credentials(br)
            self.assertGreaterEqual(len(creds["providers"]), 5)
            doc = run_doctor(br)
            self.assertTrue(doc["healthy"])
            self.assertEqual(doc["version"], "1.0.0")
        finally:
            br.close()

    def test_v10_openapi_request_id_slo_and_doctor_api(self) -> None:
        app = create_app(
            db_path=":memory:",
            allow_simulated_cloud=False,
            api_keys={"k-user": "tenant_u", "k-admin": "admin"},
            run_mode="all-in-one",
        )
        schema = app.openapi()
        self.assertEqual(schema["info"]["version"], "1.0.0")
        self.assertIn("/v1/jobs", schema["paths"])
        self.assertIn("/v1/finops/dashboard", schema["paths"])
        self.assertIn("/v1/slo", schema["paths"])

        with TestClient(app) as client:
            r = client.get("/v1/slo", headers={"X-API-Key": "k-admin", "X-Request-Id": "req_trace_123"})
            self.assertEqual(r.status_code, 200)
            self.assertEqual(r.headers.get("X-Request-Id"), "req_trace_123")
            self.assertEqual(r.headers.get("X-BoxRouter-Version"), "1.0.0")
            body = r.json()
            self.assertEqual(body["version"], "1.0.0")
            self.assertTrue(body["live_sli_state"]["db_ok"])

            # Non-admin blocked from /v1/admin/doctor; admin allowed
            r_deny = client.get("/v1/admin/doctor", headers={"X-API-Key": "k-user"})
            self.assertEqual(r_deny.status_code, 403)
            r_ok = client.get("/v1/admin/doctor", headers={"X-API-Key": "k-admin"})
            self.assertEqual(r_ok.status_code, 200)
            self.assertTrue(r_ok.json()["healthy"])

    def test_cli_diagnostics_and_deployment_artifacts_exist(self) -> None:
        runner = CliRunner()
        res = runner.invoke(cli_main, ["doctor"])
        self.assertEqual(res.exit_code, 0, res.output)
        payload = json.loads(res.output)
        self.assertTrue(payload["healthy"])

        res_cfg = runner.invoke(cli_main, ["check-config"])
        self.assertEqual(res_cfg.exit_code, 0, res_cfg.output)

        res_creds = runner.invoke(cli_main, ["check-credentials"])
        self.assertEqual(res_creds.exit_code, 0, res_creds.output)

        root = Path(__file__).resolve().parent.parent
        self.assertTrue((root / "Dockerfile").is_file())
        self.assertTrue((root / "docker-compose.yml").is_file())
        self.assertTrue((root / "deploy" / "k8s" / "boxrouter.yaml").is_file())
        self.assertTrue((root / "docs" / "PRODUCTION_RUNBOOK_v1.0.md").is_file())


if __name__ == "__main__":
    unittest.main()
