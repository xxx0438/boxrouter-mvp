# BoxRouter

BoxRouter is not affiliated with boxrouter.ai. The PyPI distribution is `boxrouter-oss` because the name `boxrouter` on PyPI belongs to that unrelated project. The import package and CLI remain `boxrouter`.

## Provider support

Status is **mock-tested** unless a row says otherwise. No cloud provider in this change was live-verified here. `deny-all` means the adapter applies the provider's documented block-all setting and rejects the sandbox if that setting cannot be confirmed. Allowlists are not claimed.

| Provider | Adapter | Create / exec / files | Snapshot / pause | Egress enforcement | Status |
| --- | --- | --- | --- | --- | --- |
| Local process | local | yes / yes / yes | snapshot / no | no | mock-tested (local) |
| Docker | docker | yes / yes / yes | snapshot / pause | container `--network=none`, not accepted for untrusted code | mock-tested (local) |
| E2B | e2b | yes / yes / yes | no / pause | deny-all via `allow_internet_access=false` | mock-tested |
| Daytona | daytona | yes / yes / yes | no / stop-start | deny-all via v2 `network_policy.block_all` | mock-tested |
| Modal | modal | yes / yes / yes | no / no | deny-all via `block_network=True` | mock-tested |
| Vercel Sandbox | vercel | yes / yes / yes | no / no | deny-all via `networkPolicy: deny-all` | mock-tested |
| Fly.io Sprites | fly_sprites | yes / yes / yes | no / no | no documented deny-all confirmation | mock-tested |
| Blaxel | blaxel | yes / yes / yes | no / no | domain filters are preview and proxy-based | mock-tested |
| Beam | beam | yes / yes / yes | no / no | deny-all via SDK `block_network` | mock-tested |
| Koyeb | koyeb | yes / yes / yes | no / no | deny-all via SDK `block_network` | mock-tested |
| Morph Cloud | morph | yes / yes / yes | no / no | no documented deny-all control | mock-tested |
| Riza | riza | yes / yes / yes | no / no | network blocked by default | mock-tested |
| Together Code Interpreter | together | yes / yes / yes | no / no | no documented deny-all control | mock-tested |
| Northflank | northflank | yes / yes / yes | no / no | no documented deny-all control | mock-tested |
| CodeSandbox | codesandbox | yes / yes / yes | no / no | no documented deny-all control | mock-tested |
| AWS AgentCore Code Interpreter | aws_agentcore | yes / yes / yes | no / no | no documented deny-all control | mock-tested |
| Azure dynamic sessions | azure_sessions | yes / yes / yes | no / no | no documented deny-all control | mock-tested |
| Freestyle (YC S24) | freestyle | yes / yes / yes | no / no | deny-all via empty firewall rules, read back | mock-tested |
| HopX | hopx | yes / yes / yes | no / no | deny-all via `internet_access=false`, read back | mock-tested |
| Superserve (YC F26) | superserve | yes / yes / yes | no / no | deny-all via `deny_out: 0.0.0.0/0`, read back | mock-tested |
| Agent37 (YC F26) | agent37 | yes / yes / yes | no / no | deny-all via `network: deny-all`, read back | mock-tested |
| InstaBox (YC P26) | instabox | yes / yes / yes | no / no | deny-all via restricted network policy with empty allow lists, read back | mock-tested |
| Maritime (YC F26) | maritime | yes / yes / yes | no / no | deny-all via internet mode `none`, read back | mock-tested |
| Tensorlake | tensorlake | yes / yes / yes | no / no | deny-all via `allow_internet_access=false`, read back | mock-tested |
| Declaw | — | — | — | — | not supported: Declaw public platform closed on 2026-10-25; adapter disabled |
| Novita Agent Sandbox | novita | yes / yes / yes | no / no | deny-all via `allow_internet_access=false`, read back | mock-tested |
| microsandbox (YC P27) | microsandbox | yes / yes / yes | no / no | deny-all by disabling the network, read back | mock-tested |
| BoxLite | boxlite | yes / yes / yes | no / no | deny-all via outbound mode `disabled`, read back | mock-tested |
| Orgo (YC F26) | orgo | yes / yes / yes | no / no | no documented deny-all guarantee | mock-tested |
| Judge0 | judge0 | yes / yes / stored files | no / no | no documented deny-all control | mock-tested |
| Codapi | codapi | yes / yes / stored files | no / no | no documented deny-all control | mock-tested |
| Piston | piston | yes / yes / stored files | no / no | no documented deny-all control | mock-tested, self-hosted `PISTON_URL` only |
| Runloop | — | — | — | — | not supported: official docs say the service wound down and transition support ended 2026-11-13 |
| Cloudflare Sandbox | — | — | — | — | not supported: requires a deployed Worker, not a standalone API-key sandbox |
| Replit | — | — | — | — | not supported: no public sandbox exec API confirmed for this router |
| Fly Machines | — | — | — | — | not supported: general VM API; Sprites is the agent-sandbox product |
| Google Agent Engine code execution | — | — | — | — | not supported in this change: requires a Gemini platform instance and Google credentials, not a single API key |
| Alibaba FC Agent Sandbox | — | — | — | — | not supported as a separate adapter: E2B-compatible, but deny-all compatibility was not confirmed |
| Tencent Agent Runtime | — | — | — | — | not supported as a separate adapter: E2B-compatible, but deny-all compatibility was not confirmed |
| Volcano Engine AgentKit | — | — | — | — | not supported: signed OpenAPI, not a single sandbox API key |
| Self-hosted Firecracker / gVisor / Kata | — | — | — | — | not supported: no bundled runtime; use the Docker adapter for local containers |
| Scrapybara | — | — | — | — | not supported: scrapybara.com says the company now builds Capy, and the computers-for-agents product is historical |
| Capy | — | — | — | — | not supported: the public API creates agent threads, not a standalone sandbox lifecycle |
| Cua Cloud | — | — | — | — | not supported: Cua docs say Cua Cloud ended on 2026-10-18 |
| Val Town | — | — | — | — | not supported: the Run API is disabled for new vals, and HTTP vals are not a sandbox create API |
| Unikraft Cloud sandbox plugin | — | — | — | — | not supported: Unikraft docs say plugins are part of enterprise plans |
| OpenHands Cloud | — | — | — | — | not supported: managed-cloud deny-all egress is not documented |
| Replicas | — | — | — | — | not supported: the API creates coding-agent workspaces, not a general sandbox |
| Reason Machines | — | — | — | — | not supported: sandbox targets are experimental and tied to approved workers |
| Arrakis | — | — | — | — | not supported: self-hosted daemon with no hosted public API |

The catalog now lists 31 runnable adapters. Sources and YC batches are in `docs/PROVIDER_CAPABILITY_SOURCES.md`.

## Quickstart

No cloud account is required.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install boxrouter-oss
python3 - << 'PY'
from boxrouter import BoxRouter, EgressMode, EgressPolicy, SandboxRequest, TenantPolicyRule
router = BoxRouter(db_path=":memory:", enable_ttl_reaper=False)
router.policy.set_tenant_policy(
    "default",
    TenantPolicyRule(default_egress=EgressPolicy(mode=EgressMode.UNRESTRICTED)),
)
with router.spawn(SandboxRequest(allow_providers=["local_process"], timeout_sec=30)) as box:
    print(box.provider_id, box.exec("echo boxrouter-ok").stdout.strip())
router.close()
PY
```

Default tenant egress is deny-all. Untrusted code runs only on a provider whose adapter enforces deny-all. To use a cloud provider, set its key, for example `export E2B_API_KEY=...` and optionally `pip install 'boxrouter-oss[e2b]'`. A missing key fails with the environment variable name. If a provider cannot enforce deny-all, BoxRouter rejects the untrusted request and says so.

Install from a local wheel:

```bash
pip install dist/boxrouter_oss-1.1.0-py3-none-any.whl
```

# BoxRouter v1.1.0 — Security & Runtime Governance

[![Listed on mcpservers.org](https://mcpservers.org/badge.svg)](https://mcpservers.org/servers/xxx0438/boxrouter-oss)

BoxRouter includes runtime security governance, persisted by default in single-node SQLite and optionally in PostgreSQL when `BOXROUTER_DATABASE_URL` is set: an encrypted **Secret Vault** that redacts exact injected secret values from command output and audit logs, an **advisory Network Egress & SSRF Policy** evaluator (does not intercept live traffic), a persistent **Policy Engine** enforced before execution with Dry-Run/Explain parity, image-digest pinning, and append-only trigger-protected audit export.

## Security and governance features (introduced in v0.8)

- **Secret Vault & Runtime Injection (`boxrouter/vault.py`, `/v1/secrets`)**:
  - Encrypts secret values at rest with HMAC-SHA256 authenticated keystream; `jobs`, `tasks`, `sandboxes`, and `audit_events` store only `secret_refs` — never plaintext credentials.
  - Supports tenant/project/workspace scoping, version rotation, expiration, and immediate revocation (`/v1/secrets/{id}/revoke`).
- **Advisory Network Egress & SSRF Policy (`boxrouter/policy.py`, `/v1/policy/egress/check`)**:
  - Evaluates `deny_all`, `allowlist`, and `unrestricted` rules and flags cloud metadata endpoints (`169.254.169.254`, `metadata.google.internal`, `fd00:ec2::254`) and RFC1918/loopback private ranges.
  - Advisory only: `/v1/policy/egress/check` returns policy decisions (`advisory_only: true, enforced_on_network: false`) and does **not** intercept or block live network traffic.
  - A provider reports `supports_egress_policy: true` only when its adapter enforces deny-all egress; see the provider support table above.
- **Persistent Policy Engine & Audit Export (`boxrouter/policy.py`, `/v1/policy/tenant`, `/v1/policy/evaluate`, `/v1/audit/export`)**:
  - Persists tenant rules in the control-plane database (SQLite by default, or PostgreSQL when `BOXROUTER_DATABASE_URL` is set) and enforces resource ceilings, `@sha256:` image-digest pinning, isolation floors, untrusted-code rules, and denied providers before real execution (sandboxes, jobs, batch execute, sessions, and MCP `run_in_sandbox`).
  - On SQLite, `BEFORE UPDATE` / `BEFORE DELETE` / `BEFORE INSERT` triggers guard `audit_events` against in-database modification, deletion, or replacement. On PostgreSQL, equivalent append-only triggers guard the same table. `boxrouter doctor` checks that required triggers exist (and persists any offline trigger-deletion detection in `audit_integrity_incidents` across subsequent opens/restarts until explicitly acknowledged). **Honest limit**: neither SQLite triggers nor persisted incident rows are tamper-proof against a local filesystem owner who can edit the `.db` file directly offline.
  - Exact injected secret values are redacted from `exec` stdout/stderr, `exec`/`spawn` failure errors (including `provider_health.last_error` and HTTP error responses), and audit logs. For cross-process / post-restart `exec` redaction, redaction material is persisted in the control-plane database encrypted with `BOXROUTER_VAULT_MASTER_KEY` (never plaintext) and deleted on sandbox termination. **Honest limit**: if `BOXROUTER_VAULT_MASTER_KEY` is rotated or lost while a secret-bearing sandbox is still active, cross-process `exec` cannot decrypt the older redaction blob and therefore **fails closed** by replacing stdout/stderr/error text with a redaction-unavailable marker and logging `redaction_key_unavailable` (sandboxes without secrets continue unaffected).

## Docker images

- `Dockerfile` (default): REST API (`boxrouter serve`) or worker, selected by `BOXROUTER_ROLE`.

  ```bash
  docker build -t boxrouter .
  docker run --rm -p 8080:8080 boxrouter
  ```

- `Dockerfile.mcp`: stdio MCP server (`boxrouter mcp`) for MCP clients and directory
  introspection. It speaks newline-delimited JSON-RPC 2.0 on stdin/stdout, so run it
  with stdin attached (`-i`). The default REST image is not affected.

  ```bash
  docker build -f Dockerfile.mcp -t boxrouter-mcp .
  docker run -i --rm boxrouter-mcp
  ```

  MCP client configuration example:

  ```json
  {
    "mcpServers": {
      "boxrouter": {
        "command": "docker",
        "args": ["run", "-i", "--rm", "boxrouter-mcp"]
      }
    }
  }
  ```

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

Optional provider SDKs and PostgreSQL driver extras: `pip install -e ".[all]"`. Runtime persistence defaults to SQLite. Set `BOXROUTER_DATABASE_URL` to a `postgresql://` or `postgres://` URL, and install the PostgreSQL driver (`pip install -e ".[postgres]"` or `".[all]"`), to store control-plane state in PostgreSQL. An unsupported URL scheme, a missing driver, or an unreachable PostgreSQL server fails startup and does not fall back to SQLite.
If the Docker CLI or daemon is unavailable, `docker_local` is reported unhealthy and
is not selected by the router. Cloud providers without API keys only run locally when
simulation is explicitly enabled (`--simulate-cloud` / `allow_simulated_cloud=True`).

## Capability-aware routing

BoxRouter keeps provider differences visible: isolation, filesystem persistence, what
survives pause/resume and snapshots, GPU, OS and resource limits, billing basis, and
failure recovery. Facts and their sources are in `boxrouter/provider_capabilities.yaml`
and `docs/PROVIDER_CAPABILITY_SOURCES.md`. Cloud facts are declared by those sources, not
measured by BoxRouter.

The router first removes every provider that misses a hard requirement, then picks the
lowest estimated total cost (`latency_first`, `reliability_first` and `local_first`
reorder only the providers that passed). Requirements include `max_startup_latency_ms`,
`min_reliability`, `max_cost_usd`, `expected_duration_sec`, `required_regions`, `os`,
`require_filesystem_persistence`, `require_memory_preserving_resume`,
`require_snapshot_memory`, `require_measured_capabilities` and
`required_failure_recovery`. They are accepted by the REST API, environment profiles,
the MCP tools `explain_route` and `run_in_sandbox`, and `boxrouter route`
(see `boxrouter route --help`).

To inspect the differences, call MCP `list_providers` with `include_differences: true`,
run `boxrouter providers --differences`, or read `execution_differences` in
`GET /v1/providers`. What a provider offers natively is reported separately from what
BoxRouter's adapter supports.

- Environment profiles: `/v1/profiles` (compile, spawn, conformance).
- Shadow routing: `POST /v1/route/shadow` compares estimates and runs nothing.
- Tenant-supplied provider credentials: `/v1/byok/credentials`.
- Under restricted egress (`deny_all`, the default, or `allowlist`), REST and MCP
  callers are treated as untrusted code, including batch plans and profile compile.
  No bundled adapter enforces egress, so execution is rejected and plans or compile reports find no eligible provider. For local
  experiments an operator can set a tenant's egress policy to `unrestricted`
  (`PUT /v1/policy/tenant` with an admin key). `boxrouter mcp` uses the same
  control-plane database as the API (`BOXROUTER_DB_PATH`, default
  `boxrouter_control_plane.db`, or `BOXROUTER_DATABASE_URL`), so that policy, budgets
  and audit records are shared. `BOXROUTER_DB_PATH=:memory:` keeps MCP state in memory.
- Live cloud execution needs provider credentials and the matching SDK extra. The
  adapters' SDK calls were checked against the signatures of e2b 2.68, daytona-sdk 0.244
  and modal 1.7, but have not been run against live provider accounts.

## v0.9 — FinOps & Intelligent Routing

- **5-Tier Cost Separation**: Explicitly separates `estimated_cost`, `runtime_calculated_cost`, `provider_reported_cost`, `invoiced_cost`, and `self_hosted_tco` (with documented hardware depreciation/power/utilization assumptions).
- **Provider Usage & Invoice Reconciliation**: Built-in `E2BUsageAdapter`, `DaytonaUsageAdapter`, and `GenericCSVUsageAdapter` map provider resource IDs and invoice line items without overwriting runtime-calculated records; out-of-tolerance variances enter the `finops_discrepancies` queue traceable to `provider_resource_id`, `job_id`, `task_id`, and `invoice_line_id`.
- **Budgets, Quotas & Credit Alerts**: Tenant/Project/Agent/Provider daily & monthly limits with configurable over-budget actions (`reject`, `downgrade`, `switch_cheaper_provider`, `manual_approval`) plus credit expiry and low-balance alerts.
- **Data-Driven Per-Task-Type Routing**: Blends observed per-`(provider_id, task_type)` cold-start, queue wait, success rate, and cost using Empirical-Bayes confidence weighting + low-sample exploration protection, user-configurable strategies (`balanced`, `cost_first`, `latency_first`, `reliability_first`, `local_first`), and human-readable `RouteDecision.explanation`.
- **FinOps Dashboard & API**: `GET /v1/finops/dashboard`, `POST /v1/finops/usage/import`, `GET /v1/finops/discrepancies`, `POST /v1/finops/budgets`, `POST /v1/finops/budgets/check`, and `GET /v1/finops/routing-report`.

## v1.0 — Control Plane

- **Stable `/v1` API & OpenAPI**: Version `1.1.0` OpenAPI export (`boxrouter export-openapi`), `X-Request-Id` & `X-BoxRouter-Version` headers, and `/v1/slo` + `/v1/admin/doctor` operational endpoints.
- **Single-Node Deployment Packaging**: Multi-role `Dockerfile` (`api` / `worker` / `all-in-one`), `docker-compose.yml` (API + Worker sharing one SQLite volume by default; the runtime can instead use PostgreSQL when `BOXROUTER_DATABASE_URL` is set), single-replica Kubernetes manifest (`deploy/k8s/boxrouter.yaml`), and `docs/PRODUCTION_RUNBOOK_v1.0.md`. Not ready for multi-host or commercial production deployment.
- **Pre-Flight Diagnostic CLI**: `boxrouter doctor`, `boxrouter check-config`, and `boxrouter check-credentials`.
- **Provider Maturity Tiering & Unified Adapter Contract Tests**: Explicit `ga` / `preview` / `experimental` tiers in `config/providers.yaml` and unified contract test suite covering spawn/exec/file/batch/snapshot/error classification.

## Access control and MCP notes

- `GET /v1/slo` and `GET /v1/finops/routing-report` return global operational data and require an admin API key (tenant keys receive 403).
- The stdio MCP server (`boxrouter mcp`) authenticates against `BOXROUTER_API_KEYS`. When keys are configured, or when `BOXROUTER_ENV=production`, `tools/list` and `tools/call` are rejected until the client sends the key in `initialize` (`params.apiKey` or `params._meta.boxrouterApiKey`), or on an individual request via `params._meta.boxrouterApiKey`. In production the MCP server refuses to start if no API keys are configured. With no keys outside production it stays usable for local work.
- The MCP server no longer enables cloud simulation by default. Simulation is opt-in with `BOXROUTER_SIMULATE_CLOUD=1` outside production and is never enabled in production.
- API keys created, rotated, or disabled through `/v1/admin/keys` are persisted (SHA-256 hashes only, never raw keys) in the control-plane database and survive a restart: the SQLite file (`BOXROUTER_DB_PATH`) by default, or PostgreSQL when `BOXROUTER_DATABASE_URL` is set. A key disabled or rotated through the admin API stays that way after restart even if it is also listed in `BOXROUTER_API_KEYS`. Running API and MCP processes re-read the persisted keys on every authentication and admin key operation, so a key created, rotated, or disabled in one process takes effect in other processes that share the same control-plane database without a restart (an MCP session established with a key loses access once that key is disabled). With SQLite `db_path=":memory:"` and no PostgreSQL URL, keys are not persisted. In production the API and MCP server may start without `BOXROUTER_API_KEYS` if a usable persisted key exists.
- `boxrouter mcp` reads persisted keys from the same control-plane database: PostgreSQL when `BOXROUTER_DATABASE_URL` is set, otherwise the SQLite file (`BOXROUTER_DB_PATH`, default `boxrouter_control_plane.db` in the working directory). After authentication, MCP tool calls run as the key's tenant: `run_in_sandbox` records the sandbox under that tenant, and a non-admin key that passes another `tenant_id` is rejected. Admin keys may pass `tenant_id` to act for another tenant.
- MCP tools (15 in total), all scoped to the API key's tenant. Read-only: `explain_route`, `plan_batch_optimization`, `list_providers`, and four inspection tools that read the shared control-plane database: `get_sandbox` (the current state summary of one sandbox: provider, state, resources, timestamps, and cost), `list_sandboxes` (the tenant's recent sandboxes, with status/provider filters and offset pagination), `get_run_artifacts` (stored outputs only: batch job task stdout/stderr, session executions, and session artifact metadata), and `get_route_audit` (the stored route decision and audit trail for a sandbox or job, including exec and terminate events and their exit codes), plus `get_job` (status and task progress of a durable batch job). Execution and lifecycle: `run_in_sandbox` (one command in a fresh sandbox), `submit_batch_job` (run a batch as a durable job and return its job_id), `cancel_job` (cancel a durable batch job), `create_session` (start a stateful session whose sandbox stays alive), `exec_in_session` (run a command in that session's sandbox), `close_session` (close a session and terminate its sandbox), and `terminate_sandbox` (terminate a sandbox by id; idempotent). The executing tools use the same tenant policy, policy engine, budgets, and egress enforcement as the REST API, and default to untrusted code. `run_in_sandbox` does not store its stdout, stderr, or returned files, and it terminates the sandbox when the call ends, so `get_run_artifacts` cannot recover them; it reports that limit instead. Session artifacts store metadata only, not file contents. No MCP tool changes provider configuration.
- PostgreSQL: when `BOXROUTER_DATABASE_URL` is a `postgresql://` or `postgres://` URL, `GovernanceStore` opens PostgreSQL for jobs, sandboxes, sessions, vault, policy, FinOps, and audit data, and persisted API keys use the same PostgreSQL database. SQLite remains the default when `BOXROUTER_DATABASE_URL` is unset. A valid PostgreSQL URL does not create the SQLite control-plane file. `boxrouter.storage.PostgresCoordinationStore` is a separate coordination-subset implementation (provider leases, pool checkout, task claiming, worker heartbeats) and is not what the runtime opens. An unsupported URL scheme, a missing `psycopg` driver, or a failed PostgreSQL connection fails startup and refuses to fall back to SQLite. The bundled `Dockerfile` and `Dockerfile.mcp` install the package without the PostgreSQL driver extra. PostgreSQL support does not make the deployment ready for multi-host or commercial production use.
- FinOps project budgets: usage for daily/monthly spend, daily tasks, and daily GPU hours is counted within each matching rule's `(project_id, agent_id, provider_id)` scope so projects are isolated from each other while tenant-wide (`project_id="*"`) rules aggregate across all projects. However, API keys (`AuthPrincipal`) currently bind only `tenant_id` and not `project_id`, so a caller holding a tenant key can still submit requests under `default` or another `project_id` unless a tenant-wide (`project_id="*"`) budget rule is also configured; project-only budgets are therefore accounting/soft scoping rather than a hard security boundary.
- CI (`.github/workflows/ci.yml`) installs the package and runs the test suite on Python 3.11, 3.12 and 3.13.

## License

Copyright (C) 2026 Yizhi Liu. Licensed under the GNU Affero General Public License v3.0 only. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

Earlier versions remain under the license they were released with: versions published under MIT stay under MIT, and versions released under the Personal Use, Noncommercial license stay under that license. From this change onward, the license is AGPL-3.0-only.
