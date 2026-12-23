"""
BoxRouter v0.2 Batch Cost Optimization Demo.

Demonstrates:
1. Task-type right-sizing (1vCPU/1GB for lightweight scripts, 1vCPU/2GB microVM for untrusted code,
   2vCPU/4GB pause/resume for interactive agents, 4vCPU/16GB GPU for heavy inference).
2. Invocation-mode optimization (warm-pool reuse to amortize per-invocation & min_billable_sec fees,
   pause/resume standby RAM pricing during LLM think-time idle gaps, batch discounts).
3. Multi-provider volume splitting across self-hosted baseline, multiple cloud free tiers, and paid
   volume-discounted overflow.
"""

from boxrouter import BatchRequest, BatchTaskGroup, BoxRouter, TaskType


def main() -> None:
    router = BoxRouter(allow_simulated_cloud=True, enable_ttl_reaper=False)
    router.registry.apply_overrides({"docker_local": {"enabled": False}})
    try:
        req = BatchRequest(
            groups=[
                # 120 short lightweight scripts (5s each) -> right-sized to 1vCPU/1GB + warm-pool reuse
                BatchTaskGroup(
                    group_id="lint_and_parse",
                    task_type=TaskType.LIGHTWEIGHT_SCRIPT,
                    count=120,
                    avg_active_sec=5,
                    calls_per_reused_sandbox=10,
                ),
                # 12 untrusted user code evals -> strict microVM, no sandbox sharing, split across E2B & Daytona free tiers + paid overflow
                BatchTaskGroup(
                    group_id="untrusted_eval",
                    task_type=TaskType.UNTRUSTED_CODE_EVAL,
                    count=12,
                    avg_active_sec=20,
                ),
                # 6 multi-turn interactive agents with 60s active + 540s LLM think-time idle -> pause/resume
                BatchTaskGroup(
                    group_id="coding_agents",
                    task_type=TaskType.INTERACTIVE_AGENT,
                    count=6,
                    avg_active_sec=60,
                    avg_idle_sec=540,
                ),
                # 2 heavy GPU inference jobs -> Modal GPU
                BatchTaskGroup(
                    group_id="gpu_eval",
                    task_type=TaskType.HEAVY_GPU_INFERENCE,
                    count=2,
                    avg_active_sec=120,
                ),
            ]
        )

        plan = router.plan_batch(req)
        print(f"Total calls: {plan.total_calls} | Physical sandboxes needed: {plan.total_sandboxes_needed}")
        print(f"Naive single-provider cost ({plan.naive_single_provider_id}): ${plan.naive_single_provider_cost_usd:.4f}")
        print(f"BoxRouter optimized raw cost:       ${plan.optimized_raw_cost_usd:.4f}")
        print(f"BoxRouter optimized effective cost: ${plan.optimized_effective_cost_usd:.4f}")
        print(f"Estimated savings: ${plan.estimated_savings_usd:.4f} ({plan.estimated_savings_pct:.1f}%)\n")

        for s in plan.shards:
            print(
                f"  [{s.shard_id}] {s.group_id:<15} -> {s.provider_id:<13} "
                f"mode={s.invocation_mode.value:<20} calls={s.call_count:<3} boxes={s.sandboxes_needed:<2} "
                f"spec={s.assigned_vcpu}c/{s.assigned_ram_gb}G"
                f"{('/' + s.assigned_gpu) if s.assigned_gpu else '':<5} "
                f"free={str(s.uses_free_tier):<5} eff=${s.effective_cost_usd:.4f} ({s.rationale})"
            )
    finally:
        router.close()


if __name__ == "__main__":
    main()
