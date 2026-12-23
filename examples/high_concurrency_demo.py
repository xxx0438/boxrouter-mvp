"""
BoxRouter v0.3 High-Concurrency Multi-Box Fan-Out & Warm Pool Demo.

Runs 12 concurrent tasks (each sleeping 0.25s) across multiple parallel boxes
and providers, proving real wall-clock speedup vs. single-box serial execution,
plus persistent warm-pool hit reuse on a second wave.
"""

import time
from boxrouter import BatchRequest, BatchTaskGroup, BoxRouter, TaskType


def main() -> None:
    router = BoxRouter(allow_simulated_cloud=True, enable_ttl_reaper=False)
    router.registry.apply_overrides({"docker_local": {"enabled": False}})
    try:
        # 12 tasks x 0.25s = 3.0s if run serially on 1 box
        req = BatchRequest(
            groups=[
                BatchTaskGroup(
                    group_id="parallel_wave",
                    task_type=TaskType.UNTRUSTED_CODE_EVAL,
                    count=12,
                    avg_active_sec=5,
                    commands=[f"sleep 0.25 && echo task_{i}_done" for i in range(12)],
                )
            ]
        )

        t0 = time.perf_counter()
        res = router.execute_batch(req)
        wall_sec = time.perf_counter() - t0
        providers = {
            item["provider_id"]
            for outs in res.shard_outputs.values()
            for item in outs
        }
        print(
            f"[Wave 1 - Multi-Box Parallel Fan-Out] "
            f"tasks={res.succeeded_commands}/{res.executed_commands} "
            f"providers={sorted(providers)} "
            f"wall_time={wall_sec:.2f}s (serial equivalent: ~3.00s)"
        )

        # Wave 2 & 3: Warm Pool Reuse across consecutive batches
        warm_req = BatchRequest(
            groups=[
                BatchTaskGroup(
                    group_id="warm_wave",
                    task_type=TaskType.LIGHTWEIGHT_SCRIPT,
                    count=8,
                    avg_active_sec=2,
                    calls_per_reused_sandbox=4,
                    commands=[f"echo warm_{i}" for i in range(8)],
                )
            ]
        )
        router.execute_batch(warm_req, use_warm_pool=True)
        router.execute_batch(warm_req, use_warm_pool=True)
        print("[Wave 2+3 - Warm Pool Stats]", router.warm_pool.stats())
    finally:
        router.close()


if __name__ == "__main__":
    main()
