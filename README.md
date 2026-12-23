# BoxRouter v0.8 — Security & Runtime Governance

BoxRouter v0.8 introduces team-grade runtime security governance: an encrypted **Secret Vault** with zero-leak runtime injection, a deterministic **Network Egress & SSRF Policy** evaluator blocking cloud metadata & private networks, a unified versioned **Policy Engine** with Dry-Run/Explain parity, image-digest pinning, and immutable tenant-scoped audit export.

## What's New in v0.8

- **Secret Vault & Runtime Injection (`boxrouter/vault.py`, `/v1/secrets`)**:
  - Encrypts secret values at rest with HMAC-SHA256 authenticated keystream; `jobs`, `tasks`, `sandboxes`, and `audit_events` store only `secret_refs` — never plaintext credentials.
  - Supports tenant/project/workspace scoping, version rotation, expiration, and immediate revocation (`/v1/secrets/{id}/revoke`).
- **Network Egress & SSRF Policy (`boxrouter/policy.py`, `/v1/policy/egress/check`)**:
  - Defaults to `deny_all` for untrusted/sensitive tasks; supports domain, CIDR, and port allowlists.
  - Explicitly blocks cloud metadata endpoints (`169.254.169.254`, `metadata.google.internal`, `fd00:ec2::254`) and RFC1918/loopback private ranges against SSRF.
  - Truthfully checks `supports_egress_policy` on provider specs before claiming egress enforcement.
- **Unified Policy Engine & Audit Export (`boxrouter/policy.py`, `/v1/policy/evaluate`, `/v1/audit/export`)**:
  - Evaluates tenant resource ceilings, `@sha256:` image-digest pinning, isolation floors, untrusted-code policy, and egress rules in one explainable `PolicyDecision`.
  - Append-only security audit trail covering secret creation/resolution/revocation, policy updates/denials, and egress blocks.

## Quickstart

Requires Python 3.11 or newer. Runtime dependencies (`pydantic`, `pyyaml`, `httpx`,
`fastapi`, `uvicorn`, `click`) are declared in `pyproject.toml` and installed by `pip install -e .`.
The test suite imports FastAPI's `TestClient`, so it will fail with import errors if the
package has not been installed.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
python3 -m unittest discover -s tests -v
```

Optional provider SDKs and PostgreSQL support are extras: `pip install -e ".[all]"`.
If the Docker CLI or daemon is unavailable, `docker_local` is reported unhealthy and
is not selected by the router. Cloud providers without API keys only run locally when
simulation is explicitly enabled (`--simulate-cloud` / `allow_simulated_cloud=True`).

## v0.9 — FinOps & Intelligent Routing

- **5-Tier Cost Separation**: Explicitly separates `estimated_cost`, `runtime_calculated_cost`, `provider_reported_cost`, `invoiced_cost`, and `self_hosted_tco` (with documented hardware depreciation/power/utilization assumptions).
- **Provider Usage & Invoice Reconciliation**: Built-in `E2BUsageAdapter`, `DaytonaUsageAdapter`, and `GenericCSVUsageAdapter` map provider resource IDs and invoice line items without overwriting runtime-calculated records; out-of-tolerance variances enter the `finops_discrepancies` queue traceable to `provider_resource_id`, `job_id`, `task_id`, and `invoice_line_id`.
- **Budgets, Quotas & Credit Alerts**: Tenant/Project/Agent/Provider daily & monthly limits with configurable over-budget actions (`reject`, `downgrade`, `switch_cheaper_provider`, `manual_approval`) plus credit expiry and low-balance alerts.
- **Data-Driven Per-Task-Type Routing**: Blends observed per-`(provider_id, task_type)` cold-start, queue wait, success rate, and cost using Empirical-Bayes confidence weighting + low-sample exploration protection, user-configurable strategies (`balanced`, `cost_first`, `latency_first`, `reliability_first`, `local_first`), and human-readable `RouteDecision.explanation`.
- **FinOps Dashboard & API**: `GET /v1/finops/dashboard`, `POST /v1/finops/usage/import`, `GET /v1/finops/discrepancies`, `POST /v1/finops/budgets`, `POST /v1/finops/budgets/check`, and `GET /v1/finops/routing-report`.

## v1.0 — Production Release

- **Stable `/v1` API & OpenAPI**: Version `1.0.0` OpenAPI export (`boxrouter export-openapi`), `X-Request-Id` & `X-BoxRouter-Version` headers, and `/v1/slo` + `/v1/admin/doctor` operational endpoints.
- **Standard Deployment Packaging**: Production multi-role `Dockerfile` (`api` / `worker` / `all-in-one`), `docker-compose.yml` (API + Worker sharing one SQLite volume; PostgreSQL is not used by the runtime), Kubernetes manifest (`deploy/k8s/boxrouter.yaml`), and `docs/PRODUCTION_RUNBOOK_v1.0.md`.
- **Pre-Flight Diagnostic CLI**: `boxrouter doctor`, `boxrouter check-config`, and `boxrouter check-credentials`.
- **Provider Maturity Tiering & Unified Adapter Contract Tests**: Explicit `ga` / `preview` / `experimental` tiers in `config/providers.yaml` and unified contract test suite covering spawn/exec/file/batch/snapshot/error classification.

## Access control and MCP notes

- `GET /v1/slo` and `GET /v1/finops/routing-report` return global operational data and require an admin API key (tenant keys receive 403).
- The stdio MCP server (`boxrouter mcp`) authenticates against `BOXROUTER_API_KEYS`. When keys are configured, or when `BOXROUTER_ENV=production`, `tools/list` and `tools/call` are rejected until the client sends the key in `initialize` (`params.apiKey` or `params._meta.boxrouterApiKey`), or on an individual request via `params._meta.boxrouterApiKey`. In production the MCP server refuses to start if no API keys are configured. With no keys outside production it stays usable for local work.
- The MCP server no longer enables cloud simulation by default. Simulation is opt-in with `BOXROUTER_SIMULATE_CLOUD=1` outside production and is never enabled in production.
- API keys created, rotated, or disabled through `/v1/admin/keys` are persisted (SHA-256 hashes only, never raw keys) in the control-plane SQLite file (`BOXROUTER_DB_PATH`) and survive a restart. A key disabled or rotated through the admin API stays that way after restart even if it is also listed in `BOXROUTER_API_KEYS`. Running API and MCP processes re-read the persisted keys on every authentication and admin key operation, so a key created, rotated, or disabled in one process takes effect in other processes that share the same SQLite file without a restart (an MCP session established with a key loses access once that key is disabled). With `db_path=":memory:"` keys are not persisted. In production the API and MCP server may start without `BOXROUTER_API_KEYS` if a usable persisted key exists.
- `boxrouter mcp` reads persisted keys from the same file (`BOXROUTER_DB_PATH`, default `boxrouter_control_plane.db` in the working directory). After authentication, MCP tool calls run as the key's tenant: `run_in_sandbox` records the sandbox under that tenant, and a non-admin key that passes another `tenant_id` is rejected. Admin keys may pass `tenant_id` to act for another tenant.
- PostgreSQL: `boxrouter.storage.PostgresCoordinationStore` implements only the coordination subset (provider leases, pool checkout, task claiming, worker heartbeats). The runtime store (`GovernanceStore`) is used directly, including its SQLite connection, for jobs, sandboxes, sessions, vault, policy and FinOps, so PostgreSQL is not wired into the runtime. Setting `BOXROUTER_DATABASE_URL` fails startup instead of pretending PostgreSQL is in use.
- CI (`.github/workflows/ci.yml`) installs the package and runs the test suite on Python 3.11, 3.12 and 3.13.
