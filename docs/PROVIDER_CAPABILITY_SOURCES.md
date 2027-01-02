# Provider capability sources (capability scheduler, 2026-12-24)

## Startup and small sandbox providers added in 1.1.0

Facts below were read from the provider's own docs or pricing page on 2027-01-02. A YC batch is recorded only when `ycombinator.com/companies` lists that company. Prices are list rates, not measured invoices. Providers with no recorded list price stay at 0 and are excluded from automatic cost routing unless named.

| Provider | YC batch | Docs | Pricing used | Deny-all |
| --- | --- | --- | --- | --- |
| Freestyle | Summer 2024, https://www.ycombinator.com/companies/freestyle | https://www.freestyle.sh/docs/vms and https://www.freestyle.sh/docs/vms/network/firewall | https://www.freestyle.sh/pricing : $0.04032/vCPU-hour, $0.0129/GiB-hour | empty `firewall.rules`, read back from `GET /v5/firewall/rules` |
| HopX | not listed on ycombinator.com | https://docs.hopx.ai/api/control-plane/create-sandbox | https://www.hopx.ai/pricing/ : $0.000014/vCPU-second, $0.0000045/GiB-second | `internet_access: false`, read back from `GET /v1/sandboxes/{id}` |
| Superserve | Fall 2026, https://www.ycombinator.com/companies/superserve | https://docs.superserve.ai/sandbox/networking | https://www.superserve.ai/pricing/ : $0.0504/vCPU-hour, $0.0162/GiB-hour | `deny_out: ["0.0.0.0/0"]` with empty `allow_out`, read back from `GET /sandboxes/{id}` |
| Agent37 | Fall 2026, https://www.ycombinator.com/companies/agent-37 | https://www.agent37.com/docs/agents-api/instance-network | https://www.agent37.com/pricing : $0.0011/vCPU-hour, $0.00096/GB-hour | `network: "deny-all"`, read back from the instance object |
| InstaBox | Spring 2026, https://www.ycombinator.com/companies/instabox | https://instabox.sh/docs/security/network-policy | https://instabox.sh/docs/account/pricing : $0.004/vCPU-hour, $0.00225/GiB-hour | `networkPolicy.outbound: restricted` with empty allow lists, read back from `GET /v1/machines/{id}` |
| Maritime | Fall 2026, https://www.ycombinator.com/companies/maritime | https://maritime.sh/docs/networks | no per-hour list rate recorded | `network.internet.mode: none`, confirmed only when read-back mode is `none`, enforcement is `active`, and no private access is allowed |
| Tensorlake | not listed on ycombinator.com | https://docs.tensorlake.ai/sandboxes/firewalls | no list rate recorded | `allow_internet_access: false` with empty `allow_out`, read back from `network_policy` |
| Declaw | not listed on ycombinator.com | https://www.npmjs.com/package/@declaw/sdk : official SDK notice says the public platform closed on 2026-10-25 | no list rate recorded | not claimed: adapter disabled |
| Novita Agent Sandbox | not listed on ycombinator.com | https://docs.novita.ai/guides/sandbox-internet-access | https://docs.novita.ai/guides/sandbox-pricing : $0.03528/vCPU-hour, $0.01152/GiB-hour | `allow_internet_access=false`, read back from sandbox info |
| microsandbox | Spring 2027, https://www.ycombinator.com/companies/microsandbox | https://docs.microsandbox.dev/networking/overview | https://microsandbox.dev/pricing shared rates: $0.007/vCPU-hour, $0.000375/GiB-hour | network disabled, read back from `spec.network.enabled` or the local sandbox config |
| BoxLite | not listed on ycombinator.com | https://docs.boxlite.ai/manage-sandbox/network-access and https://docs.boxlite.ai/cloud/rest-api | no list rate recorded | outbound `mode: disabled`, read back from box details or local `info()` |
| Orgo | Fall 2026, https://www.ycombinator.com/companies/orgo | https://docs.orgo.ai/api-reference/computers/create | no list rate recorded | not claimed: documented egress policy does not guarantee deny-all |
| Judge0 | not a YC sandbox company | https://ce.judge0.com and https://github.com/judge0/judge0 | no list rate recorded | not claimed |
| Codapi | not a YC sandbox company | https://github.com/nalgeon/codapi/blob/main/docs/api.md | no list rate recorded | not claimed |
| Piston | not a YC sandbox company | https://github.com/engineer-man/piston | self-hosted only | not claimed |

Not supported, with the reason recorded from the cited page:

- Scrapybara: https://scrapybara.com says the company now builds Capy, and the old computers-for-agents product is historical. Capy's API creates agent threads, not a standalone sandbox lifecycle.
- Cua Cloud: https://cua.ai/docs/cua-sdk/guides/cua-cloud-ended says Cua Cloud ended on 18 October 2026. Local and bring-your-own-cloud modes are not a hosted API-key sandbox.
- Val Town: https://blog.val.town/deprecating-the-run-api says the Run API is disabled for new vals. HTTP vals are user-published endpoints, not a sandbox create API.
- Piston public API: https://github.com/engineer-man/piston says the public API has been whitelist-only since 15 February 2026. The adapter works only with `PISTON_URL` for a self-hosted instance.
- Unikraft Cloud sandbox plugin: https://unikraft.com/docs/plugins/sandbox says plugins are part of enterprise plans.
- OpenHands Cloud: https://docs.openhands.dev/cookbook/start-sandbox documents sandbox create and bash, but managed-cloud deny-all egress is not documented. Enterprise Kubernetes NetworkPolicy is a cluster install, not the hosted API.
- Replicas: https://docs.replicas.dev/features/api creates coding-agent workspaces from an environment and a message, not a general sandbox.
- Reason Machines: https://docs.reason.bot documents experimental sandbox targets for approved workers, not a general code sandbox.
- Arrakis: https://github.com/abshkbh/arrakis is a self-hosted daemon. No hosted public API was found.
- Capy: https://docs.capy.ai/api-reference/overview is an agent-thread API.
- Runloop, Cloudflare Sandbox, and Replit remain unsupported for the reasons already listed in the README.

The execution differences used by the scheduler live in
`boxrouter/provider_capabilities.yaml`. This note records where each fact came
from, the license of that source, and whether it is declared or measured.

No source code was copied from any project. Facts were paraphrased and attributed.
Boxyard is a proprietary website with no stated license; it is cited only as a
cross-check.

## Sources

| id | source | version / commit | license | used for |
| --- | --- | --- | --- | --- |
| sandbox_sdk_capabilities | Sandbox SDK capability matrix and provider pages, https://sandbox-sdk.app/docs/reference/capabilities , repo https://github.com/opencoredev/sandbox-sdk | commit 432656d8d4d1f5b7fc7e4a1ac1857b0e205e8e0f (2026-12-23) | MIT | pause/resume and snapshot semantics per provider, Docker pause behaviour, Modal runtime and sandbox billing note |
| computesdk_providers | ComputeSDK provider docs, https://github.com/computesdk/computesdk/tree/main/docs/providers | commit 5434098aee693e9ead6fb2248d9252efbf9f0e14 (2026-12-24) | MIT | lifecycle semantics: E2B pause keeps memory and processes; Daytona pause is stop/start; snapshots keep rootfs without memory |
| boxyard | https://boxyard.dev/ | site updated 2026-12-17 | not stated | cross-check of isolation (E2B Firecracker, Daytona Container, Modal gVisor) and list prices |
| e2b_docs_persistence | https://e2b.dev/docs/sandbox/persistence | retrieved 2026-12-24 | documentation, cited only | pause keeps filesystem and memory |
| e2b_docs_snapshots | https://docs.e2b.dev/sandbox/snapshots | retrieved 2026-12-24 | documentation, cited only | snapshots capture filesystem and memory; filesystem-only option |
| e2b_pricing | https://e2b.dev/pricing | retrieved 2026-12-24 | documentation, cited only | per-second rates, session and concurrency limits |
| daytona_docs_persistence | https://www.daytona.io/docs/en/persistence.md | retrieved 2026-12-24 | documentation, cited only | filesystem vs memory persistence by sandbox class |
| daytona_docs_isolation | https://www.daytona.io/docs/en/isolation.md | retrieved 2026-12-24 | documentation, cited only | container vs VM vs GPU runtime boundary |
| daytona_docs_sandboxes | https://www.daytona.io/docs/en/sandboxes.md | retrieved 2026-12-24 | documentation, cited only | default class is Linux container; default sizes; auto-stop |
| daytona_pricing | https://www.daytona.io/pricing | retrieved 2026-12-24 | documentation, cited only | per-second vCPU, memory, storage prices |
| modal_docs_persistence | https://modal.com/docs/guide/sandbox-persistence | retrieved 2026-12-24 | documentation, cited only | ephemeral by default; persistent sandbox option |
| modal_docs_snapshots | https://modal.com/docs/guide/sandbox-snapshots | retrieved 2026-12-24 | documentation, cited only | filesystem, directory and memory snapshots and retention |
| modal_pricing | https://modal.com/pricing | retrieved 2026-12-24 | documentation, cited only | sandbox CPU and memory rates |
| boxrouter_local | BoxRouter adapters | this repository | repository license | local process and Docker behaviour |

openbot-hub/openbot (PolyForm Noncommercial) was not used.

## Deny-all egress sources (2027-01-02)

These pages were read for network controls. A provider is marked `supports_egress_policy` only when the adapter applies the documented block and can confirm it. None of these controls was live-verified in this change.

| Provider | Control | Source |
| --- | --- | --- |
| E2B | `allow_internet_access=false` equals deny all; GET sandbox returns `allowInternetAccess` | https://docs.e2b.dev/network/internet-access and https://docs.e2b.dev/api-reference/sandboxes/get-sandbox |
| Daytona | v2 `network_policy.block_all`; GET `/sandboxes/{id}/network-policy` | https://www.daytona.com/docs/network-limits |
| Modal | `block_network=True` blocks outbound connections | https://modal.com/docs/guide/sandbox-networking |
| Vercel Sandbox | `deny-all` blocks outbound traffic including DNS | https://vercel.com/docs/sandbox/concepts/firewall |
| Beam | `block_network=True` | https://docs.beam.cloud/v2/sandbox/networking |
| Koyeb | SDK `block_network=True` | https://github.com/koyeb/koyeb-python-sdk/blob/main/docs/sandbox.md |
| Riza | network access blocked by default unless `http.allow` is set | https://docs.riza.io/interpreters/python |
| Blaxel | domain filtering is public preview and depends on proxy enforcement | https://docs.blaxel.ai/Sandboxes/Proxy-domains |
| Fly Sprites | network policy API documents allow rules; deny-all confirmation was not established | https://docs.fly.io/sprites/api/network-policy/set-network-policy |
| Morph Cloud | no deny-all control found in the start-instance API | https://cloud.morph.so/docs/api-reference/start-instance-instance-post |

## Declared vs measured

- Every cloud fact in the catalog is **declared**. No E2B, Daytona or Modal
  credential exists on this machine (checked names: `E2B_API_KEY`,
  `DAYTONA_API_KEY`, `MODAL_TOKEN_ID`, `MODAL_TOKEN_SECRET`; plus
  `~/.modal.toml`, `~/.e2b`, `~/.daytona`, none present). No cloud provider
  was contacted. See `docs/provider_probe_measured_2026-12-24.json`.
- The only measurement is the local process adapter:
  `docs/local_process_measured_2026-12-24.json`. It is stored separately and is
  not written back into the declared catalog.
- Docker is not installed on this machine, so docker_local was not measured.

## Real provider probe

`python -m boxrouter.provider_probe [--out FILE]` reports credential presence by
variable name and, only if the credential exists, makes one read-only list call
(E2B `GET /sandboxes`, Daytona `GET /sandbox`, Modal client hello). It never
creates sandboxes and never simulates.

## Scheduling rules after the 234ff0a review fixes (2026-12-24)

- **Adapter capability.** A task that needs a snapshot or pause/resume is only
  placed where BoxRouter's own adapter can do it. Cloud adapters raise
  NotImplementedError for snapshots, so no cloud provider satisfies
  `require_snapshot_memory` or `required_capabilities` of `snapshot_support`,
  `supports_snapshot` or `snapshot`. Legacy `pause_resume` /
  `supports_pause_resume` require a pause that keeps memory in both the adapter
  and the capability file; the Daytona adapter's pause calls stop, so Daytona
  is rejected. The table is `ADAPTER_OPERATIONS` in `boxrouter/router.py`.
- **Latency and reliability** are hard filters only when the task sets
  `max_startup_latency_ms` or `min_reliability`. Without those limits they do
  not exclude a provider. When total costs are equal, the tie-break uses
  observed startup latency (cold start plus queue wait), so telemetry can change
  the winner between equal-cost providers.
- **Free credit.** Catalog cloud credits (E2B $100, Daytona $200, Modal $30)
  were never checked against an account (`billing.free_credit_evidence:
  unknown`), so they are not applied. Cost is the provider billing-basis list
  price. The decision explanation names the cost basis, and each candidate's
  breakdown keeps `list_cost_usd`, `credited_cost_usd` and `credit_note`.
  Credit is applied only if its evidence is measured, verified or
  account_balance. Self-hosted providers have no usage charge.
- **GPU.** Modal GPU cost uses the published modal.com/pricing GPU rates
  (T4 $0.000150/s = $0.54/h, L4 $0.7416/h, A10 $0.99/h, A100 40 GB $2.1888/h,
  H100 SXM5 $4.2912/h). A100 is priced at the 40 GB rate and A10G at the A10
  rate. `gpu="ANY"` is priced at the most expensive supported type. A cloud GPU
  with no known rate is rejected (`gpu_rate_unknown`).
- **Recorded limits.** Daytona organization maximum 4 vCPU and 8 GiB is enforced
  in single-task routing and batch planning.
- **Daytona variants** (Linux VM with memory pause, GPU class) are recorded but
  not selectable: the Daytona adapter creates the default class only, KVM
  sandboxes must be enabled per organization, and no GPU-class rate is recorded.
- **Expected duration.** `expected_duration_sec` above `timeout_sec` is
  rejected (not capped) for every provider; a provider whose duration limit is
  below the expected duration is excluded.
- **Failure recovery** stays unknown for every provider. A task that sets
  `required_failure_recovery` is rejected everywhere while the behaviour is
  unknown (fail closed).
- **Batch planning** prices modes with the scheduler's billing basis (published
  CPU/RAM/GPU rates, billing unit, minimums, Modal minimums) and does not apply
  catalog volume tiers or unverified credits.
