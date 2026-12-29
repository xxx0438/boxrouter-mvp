# BoxRouter v0.4 — Operations, Security, Migration & Rollback Runbook

## 1. Security Baseline (Safe by Default)

- **Simulation Disabled by Default**: `BOXROUTER_SIMULATE_CLOUD` defaults to `0`. Production deployments never fall back to simulated local execution unless explicitly opted in.
- **Truthful Isolation Enforcement**: Any adapter running in simulation mode or backed by `LocalProcessAdapter` automatically reports `effective_isolation = process` and is rejected for `untrusted_code=True` or `min_isolation > process` (`container` / `gvisor` / `microvm`).
- **Control-Plane Auth & Tenant Isolation**: Every `/v1/*` route requires `Authorization: Bearer <key>` or `X-API-Key: <key>` mapped via `BOXROUTER_API_KEYS="key1:tenantA,key2:tenantB"`. Missing/invalid keys return `401`; cross-tenant resource access returns `403`; oversized batches return `413`; rate bursts return `429`.
- **Canonical Path Containment**: `LocalProcessAdapter` resolves canonical paths with `Path.resolve().is_relative_to(root)` and blocks symlinks escaping the workspace boundary.

## 2. Deployment & Scaling Topology

- **Local / Single-Node Multi-Process**: Share a persistent SQLite file (`BOXROUTER_DB_PATH=/var/lib/boxrouter/state.db`) with `PRAGMA journal_mode=WAL` and `BEGIN IMMEDIATE` atomic lease transactions. Multiple worker processes share exact provider concurrency caps via `provider_leases`.
- **PostgreSQL**:
  - SQLite is the default. A `postgresql://` `BOXROUTER_DATABASE_URL` makes `GovernanceStore` persist control-plane state in PostgreSQL; startup fails rather than falling back to SQLite. Multi-host production use is not supported.
  - `boxrouter.storage.PostgresCoordinationStore` implements only the coordination subset and is not instantiated by the server or worker runtime. `boxrouter.storage.migrator` exports SQLite snapshots to JSON and compares row-count manifests; there is no automated PostgreSQL importer yet.

## 3. Rollback & Recovery Procedure

1. **Graceful Drain**: Call `router.scheduler.stop_workers()` then `router.warm_pool.drain()` before stopping a worker pod so active leases are released cleanly.
2. **Crash Recovery**: On restart, `scheduler.recover_on_startup()` automatically transitions stale `claimed`/`running` tasks back to `queued` (within `max_retries`) and terminates expired `pool_entries`.
3. **Version Rollback**: v0.4 schema additions (`jobs`, `tasks`, `provider_leases`, `pool_entries`, `cost_ledger`) are additive tables; rolling back to v0.3 requires only draining active jobs and reverting the application container image.
