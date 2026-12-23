# BoxRouter v1.0 Single-Node Operations, Backup, Rollback & SLO Runbook

## 1. Deployment Modes

- **Single-node / Dev (`all-in-one`)**: `boxrouter serve --mode all-in-one --db-path /data/boxrouter.db` runs FastAPI plus embedded bounded workers.
- **Single-Host Split (`api` + `worker`)**: Run `boxrouter-api` (`--mode api`) alongside a `boxrouter-worker` process (`boxrouter worker --workers 8`) backed by a shared WAL SQLite database on one host. The runtime is single-node SQLite only; `PostgresCoordinationStore` is an unwired library module, and setting `BOXROUTER_DATABASE_URL` fails startup rather than silently using SQLite.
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
PostgreSQL is **not** wired into the runtime control plane yet, and `BOXROUTER_DATABASE_URL` refuses startup. Do not deploy multi-host PostgreSQL until full `GovernanceStore` persistence is implemented and tested against a real PostgreSQL instance.

### SQLite to PostgreSQL Migration
`boxrouter.storage.migrator.export_sqlite_snapshot(sqlite_path, output_json_path)` exports tables with row counts, and `verify_migration_counts` compares manifests. There is no automated import into PostgreSQL, and the runtime does not serve traffic from PostgreSQL.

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

> Percentage SLO targets should be calibrated against observed production Beta traffic and upstream Provider SLAs rather than set arbitrarily pre-launch.

## 6. Known Limitations & Provider Maturity Tiers

- **GA (`local_process`, `docker_local`)**: Fully verified in local/container environments with contract tests.
- **Preview (`e2b`, `daytona`)**: Official SDK dispatch and billing export reconciliation verified via contract mocks; live cloud integration requires valid API keys and outbound network access.
- **Experimental (`modal`, `edge_dgx_spark`)**: GPU/edge paths validated via contract mocks and local hardware profiles; requires target hardware validation before production SLA commitments.

## 7. Production Configuration Checks

- **Environment**: set BOXROUTER_ENV=production (deployment manifests do this). In production the process refuses to start if BOXROUTER_VAULT_MASTER_KEY is unset or equal to the built-in development key, and the API refuses to start if BOXROUTER_API_KEYS is empty. Outside production, the development vault key is still used when none is configured, which is only suitable for local work.
- **Database**: state is stored in the SQLite file given by BOXROUTER_DB_PATH. boxrouter serve and boxrouter worker read BOXROUTER_DB_PATH when --db-path is omitted. Keep the API and worker on the same SQLite file and host.
- **API keys**: format BOXROUTER_API_KEYS=key1:tenantA,key2:tenantB:admin. Without configured keys every /v1/* request returns 401.
