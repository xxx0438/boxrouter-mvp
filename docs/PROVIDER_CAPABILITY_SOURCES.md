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
