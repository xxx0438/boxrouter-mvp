import os
import unittest
import warnings
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from boxrouter import BoxRouter
from boxrouter.server import create_app
from boxrouter.vault import DEV_VAULT_MASTER_KEY, VaultConfigurationError

ROOT = Path(__file__).resolve().parent.parent
PROD_KEY = "unit-test-production-master-key-not-real"


class TestVaultProductionKey(unittest.TestCase):
    def test_dev_default_allowed_outside_production(self) -> None:
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("BOXROUTER_ENV", None)
            os.environ.pop("BOXROUTER_ENVIRONMENT", None)
            os.environ.pop("BOXROUTER_VAULT_MASTER_KEY", None)
            router = BoxRouter(enable_ttl_reaper=False)
            try:
                meta = router.vault.put_secret("t1", "name", "value")
                self.assertTrue(meta.secret_id)
            finally:
                router.close()

    def test_production_without_master_key_fails_closed(self) -> None:
        with patch.dict(os.environ, {"BOXROUTER_ENV": "production"}, clear=False):
            os.environ.pop("BOXROUTER_VAULT_MASTER_KEY", None)
            with self.assertRaises(VaultConfigurationError):
                BoxRouter(enable_ttl_reaper=False)

    def test_production_with_development_key_fails_closed(self) -> None:
        with patch.dict(os.environ, {"BOXROUTER_ENV": "production", "BOXROUTER_VAULT_MASTER_KEY": DEV_VAULT_MASTER_KEY}):
            with self.assertRaises(VaultConfigurationError):
                BoxRouter(enable_ttl_reaper=False)

    def test_production_with_real_master_key_starts_and_roundtrips(self) -> None:
        with patch.dict(os.environ, {"BOXROUTER_ENV": "prod", "BOXROUTER_VAULT_MASTER_KEY": PROD_KEY}):
            router = BoxRouter(enable_ttl_reaper=False)
            try:
                meta = router.vault.put_secret("t1", "api", "secret-value")
                self.assertEqual(meta.name, "api")
            finally:
                router.close()


class TestProductionApiKeys(unittest.TestCase):
    def test_production_without_api_keys_refuses_to_start(self) -> None:
        env = {"BOXROUTER_ENV": "production", "BOXROUTER_VAULT_MASTER_KEY": PROD_KEY, "BOXROUTER_API_KEYS": ""}
        with patch.dict(os.environ, env):
            with self.assertRaises(RuntimeError):
                create_app(db_path=":memory:")

    def test_production_with_api_keys_starts(self) -> None:
        env = {"BOXROUTER_ENV": "production", "BOXROUTER_VAULT_MASTER_KEY": PROD_KEY, "BOXROUTER_API_KEYS": "k1:t1"}
        with patch.dict(os.environ, env):
            app = create_app(db_path=":memory:")
            client = TestClient(app)
            self.assertEqual(client.get("/v1/providers").status_code, 401)
            self.assertEqual(client.get("/v1/providers", headers={"X-API-Key": "k1"}).status_code, 200)

    def test_dev_without_api_keys_still_starts_but_rejects_requests(self) -> None:
        with patch.dict(os.environ, {"BOXROUTER_API_KEYS": ""}, clear=False):
            os.environ.pop("BOXROUTER_ENV", None)
            app = create_app(db_path=":memory:")
            self.assertEqual(TestClient(app).get("/v1/providers").status_code, 401)


class TestDatabaseUrlHonesty(unittest.TestCase):
    def test_database_url_is_rejected_instead_of_silently_using_sqlite(self) -> None:
        with patch.dict(os.environ, {"BOXROUTER_DATABASE_URL": "postgresql://u:p@localhost/db"}):
            with self.assertRaises(RuntimeError) as ctx:
                BoxRouter(enable_ttl_reaper=False)
            self.assertIn("SQLite", str(ctx.exception))

    def test_deployment_files_do_not_configure_postgres_url(self) -> None:
        for rel in ("docker-compose.yml", "deploy/k8s/boxrouter.yaml"):
            text = (ROOT / rel).read_text(encoding="utf-8")
            self.assertNotIn("BOXROUTER_DATABASE_URL:", text, rel)
            self.assertIn("BOXROUTER_ENV", text, rel)


class TestServerLifecycleAndErrors(unittest.TestCase):
    def test_no_on_event_deprecation_warning(self) -> None:
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            app = create_app(db_path=":memory:", api_keys={"k1": "t1"})
            with TestClient(app) as client:
                self.assertEqual(client.get("/health").json()["version"], "1.0.0")
        messages = [str(w.message) for w in caught if issubclass(w.category, DeprecationWarning)]
        self.assertFalse([m for m in messages if "on_event" in m], messages)

    def test_invalid_base64_upload_returns_400(self) -> None:
        app = create_app(db_path=":memory:", api_keys={"k1": "t1"}, allow_simulated_cloud=True)
        from boxrouter.policy import EgressMode, EgressPolicy, TenantPolicyRule

        app.state.router.policy.set_tenant_policy(
            "t1", TenantPolicyRule(default_egress=EgressPolicy(mode=EgressMode.UNRESTRICTED))
        )
        client = TestClient(app, raise_server_exceptions=False)
        headers = {"X-API-Key": "k1"}
        spawned = client.post("/v1/sandboxes", json={"allow_providers": ["local_process"]}, headers=headers)
        self.assertEqual(spawned.status_code, 200)
        sid = spawned.json()["sandbox_id"]
        bad = client.post(f"/v1/sandboxes/{sid}/files", json={"path": "a.txt", "content_b64": "!!!notb64"}, headers=headers)
        self.assertEqual(bad.status_code, 400)
        good = client.post(f"/v1/sandboxes/{sid}/files", json={"path": "a.txt", "content_b64": "aGk="}, headers=headers)
        self.assertEqual(good.status_code, 200)
        got = client.get(f"/v1/sandboxes/{sid}/files", params={"path": "a.txt"}, headers=headers)
        self.assertEqual(got.json()["content_b64"], "aGk=")
        client.delete(f"/v1/sandboxes/{sid}", headers=headers)


if __name__ == "__main__":
    unittest.main()


class TestPackagedProviderCatalog(unittest.TestCase):
    def test_package_ships_provider_catalog(self) -> None:
        import boxrouter

        packaged = Path(boxrouter.__file__).resolve().parent / "providers.yaml"
        self.assertTrue(packaged.is_file())
        self.assertEqual(packaged.read_text(encoding="utf-8"), (ROOT / "config" / "providers.yaml").read_text(encoding="utf-8"))

    def test_missing_catalog_path_raises_instead_of_empty_registry(self) -> None:
        from boxrouter.registry import ProviderRegistry

        with self.assertRaises(FileNotFoundError):
            ProviderRegistry(catalog_path=ROOT / "config" / "does_not_exist.yaml")


class TestApiInputValidation(unittest.TestCase):
    def setUp(self) -> None:
        self.app = create_app(
            db_path=":memory:",
            api_keys={"k1": "t1", "adm": "t0:admin"},
            allow_simulated_cloud=True,
        )
        self.client = TestClient(self.app, raise_server_exceptions=False)
        self.tenant = {"X-API-Key": "k1"}
        self.admin = {"X-API-Key": "adm"}

    def test_empty_secret_name_rejected(self) -> None:
        r = self.client.post("/v1/secrets", json={"name": "  ", "value": "v"}, headers=self.tenant)
        self.assertEqual(r.status_code, 400)

    def test_negative_budget_rejected(self) -> None:
        r = self.client.post("/v1/finops/budgets", json={"daily_limit_usd": -5}, headers=self.tenant)
        self.assertEqual(r.status_code, 400)
        ok = self.client.post("/v1/finops/budgets", json={"daily_limit_usd": 5}, headers=self.tenant)
        self.assertEqual(ok.status_code, 201)

    def test_unknown_key_role_rejected(self) -> None:
        r = self.client.post("/v1/admin/keys", json={"tenant_id": "t", "role": "root"}, headers=self.admin)
        self.assertEqual(r.status_code, 400)
        ok = self.client.post("/v1/admin/keys", json={"tenant_id": "t", "role": "tenant"}, headers=self.admin)
        self.assertEqual(ok.status_code, 201)

    def test_usage_import_requires_admin_and_known_format(self) -> None:
        body = {"adapter_format": "e2b", "payload": {"usage": []}}
        self.assertEqual(self.client.post("/v1/finops/usage/import", json=body, headers=self.tenant).status_code, 403)
        self.assertEqual(self.client.post("/v1/finops/usage/import", json=body, headers=self.admin).status_code, 200)
        bad = {"adapter_format": "nope", "payload": "x"}
        self.assertEqual(self.client.post("/v1/finops/usage/import", json=bad, headers=self.admin).status_code, 400)
