# Provider capability sources (capability scheduler, 2026-12-24)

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
