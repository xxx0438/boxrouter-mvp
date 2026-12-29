# BoxRouter v1.0 Single-Node Operations, Backup, Rollback & SLO Runbook

## 1. Deployment Modes

- **Single-node / Dev (`all-in-one`)**: `boxrouter serve --mode all-in-one --db-path /data/boxrouter.db` runs FastAPI plus embedded bounded workers.
- **Single-Host Split (`api` + `worker`)**: Run `boxrouter-api` (`--mode api`) alongside a `boxrouter-worker` process (`boxrouter worker --workers 8`) backed by a shared WAL SQLite database on one host. SQLite is the default. Setting `BOXROUTER_DATABASE_URL` to a PostgreSQL URL stores control-plane state in PostgreSQL (see below).
- **Readiness Semantics**: `GET /ready` returns HTTP `200` only when the database is reachable and at least one worker heartbeat is fresh (`<= 30s`); otherwise returns HTTP `503`.

## 2. Pre-Flight & Pre-Upgrade Diagnostics

Before deploying or upgrading:

```bash
boxrouter doctor
boxrouter check-config
boxrouter check-credentials
boxrouter export-openapi --output openapi_v1.json
```

Verify `doctor.healthy == true`, zero missing schema tables, and expected provider maturity tiers (`ga`, `preview`, `experimental`).

## 3. Backup, Restore & Migration

### SQLite WAL Online Backup
```bash
sqlite3 /data/boxrouter_control_plane.db ".backup '/backups/boxrouter_$(date +%Y%m%d_%H%M%S).db'"
```

### PostgreSQL Status
When `BOXROUTER_DATABASE_URL` is a `postgresql://` or `postgres://` URL and the driver is installed (`pip install '.[postgres]'`), the runtime stores control-plane state in PostgreSQL. An unsupported scheme, missing driver, or unreachable server fails startup; there is no fallback to SQLite. The bundled `Dockerfile` does not include the driver. This does not make multi-host or commercial production use supported.

### SQLite to PostgreSQL Migration
`boxrouter.storage.migrator.export_sqlite_snapshot(sqlite_path, output_json_path)` exports tables with row counts, and `verify_migration_counts` compares manifests. There is no automated import into PostgreSQL.

## 4. Rollback Procedure

1. Drain workers gracefully (`SIGTERM`); wait for in-flight task leases to complete or expire.
2. Restore the previous container image tag (`boxrouter:0.9.0` or prior snapshot).
3. Restore the pre-upgrade database backup if a destructive schema change was applied (v0.4 -> v1.0 migrations are strictly additive/idempotent).
4. Verify `GET /health`, `GET /ready`, and `GET /v1/slo`.

## 5. SLI / SLO Framework

Monitor via `GET /v1/slo` and `GET /v1/admin/metrics`:
- **API Availability**: Non-5xx control-plane responses excluding upstream cloud provider outages.
- **Job Durability**: 100% durable persistence prior to `202 Accepted`.
- **Provider Concurrency Cap**: Zero oversubscription enforced via transactional leases/advisory locks.
- **Tenant Isolation**: Zero cross-tenant leakage across jobs, sandboxes, pool, sessions, secrets, audit, and FinOps ledgers.
- **Cost Traceability**: 5-tier cost separation (`estimated`, `runtime_calculated`, `provider_reported`, `invoiced`, `self_hosted_tco`) with non-destructive discrepancy queuing.

> BoxRouter is currently a personal-use, noncommercial single-node SQLite control plane and is **not** commercial or multi-host production-ready.

## 6. Known Limitations & Provider Maturity Tiers

- **Local (`local_process`, `docker_local`)**: Tagged `ga` in `providers.yaml` for local/single-node contract testing (`docker_local` still requires a live local Docker daemon, not exercised in mocked unit tests).
- **Preview (`e2b`, `daytona`)**: Official SDK dispatch and billing export reconciliation verified via contract mocks only; no live cloud integration tests are run in CI. Install the SDK extra (`pip install '.[e2b]'` or `'.[daytona]'`). The REST fallback used without an SDK has not been verified against the live APIs.
- **Experimental (`modal`, `edge_dgx_spark`)**: GPU/edge paths validated via contract mocks and local hardware profiles only.
- **Audit log integrity**: SQLite append-only triggers on `audit_events` are checked by `run_doctor()` (live and on-open), and offline trigger deletion is persisted in `audit_integrity_incidents` so subsequent opens/restarts continue reporting `healthy: false` until explicitly acknowledged. Neither triggers nor incident rows are tamper-proof if a local filesystem owner edits the SQLite file directly offline.
- **Cross-process secret redaction**: Injected sandbox secrets are persisted in encrypted form (`sandbox_secret_redactions`, encrypted with `BOXROUTER_VAULT_MASTER_KEY`, never plaintext) so other processes/restarts can redact `exec` output and exceptions. If `BOXROUTER_VAULT_MASTER_KEY` is rotated or lost while a secret-bearing sandbox is still alive, cross-process `exec` fails closed (replacing stdout/stderr/error text with a redaction-unavailable marker and emitting a `redaction_key_unavailable` audit event) instead of leaking unredacted output or crashing normal sandboxes.
- **Egress policy**: `/v1/policy/egress/check` is advisory-only (`enforced_on_network: false`), and `/v1/policy/evaluate` reports `configured_egress_mode` with `egress_enforced_on_network: false` for built-in providers.

## 7. Strict-Mode Configuration Checks

- **Environment**: `BOXROUTER_ENV=production` enables strict startup validation (refuses default `BOXROUTER_VAULT_MASTER_KEY` and empty `BOXROUTER_API_KEYS`). Setting this variable enables strict key/vault checks and does **not** imply commercial or multi-host production readiness.
- **Database**: by default state is stored in the SQLite file given by `BOXROUTER_DB_PATH` (PostgreSQL when `BOXROUTER_DATABASE_URL` is set). `boxrouter run`, `serve`, `worker`, `route`, `batch-plan`, and `providers` read `BOXROUTER_DB_PATH` when `--db-path` is omitted. Keep the API and worker on the same SQLite file and host.
- **API keys**: format BOXROUTER_API_KEYS=key1:tenantA,key2:tenantB:admin. Without configured keys every /v1/* request returns 401.
