"""
Hybrid Baseline -> Cloud Burst Demo.

Demonstrates how BoxRouter keeps predictable baseline traffic on self-hosted
hardware ($0 marginal cost) until concurrency saturates, then seamlessly bursts
overflow traffic into cloud free-tier / credit pools.
"""

from boxrouter import BoxRouter, SandboxRequest, WorkloadProfile


def main() -> None:
    router = BoxRouter(allow_simulated_cloud=True, enable_ttl_reaper=False)
    # Disable docker_local in this demo so local_process (cap=2) saturates quickly
    router.registry.apply_overrides({
        "docker_local": {"enabled": False},
        "local_process": {"limits": {"max_concurrent": 2}},
    })

    sessions = []
    try:
        for i in range(1, 5):
            req = SandboxRequest(workload=WorkloadProfile.INTERACTIVE_AGENT)
            sess = router.spawn(req)
            sessions.append(sess)
            dec = sess.record.route_decision
            print(
                f"Agent #{i} -> provider={sess.provider_id:<14} "
                f"burst={str(dec.burst_triggered):<5} "
                f"free_tier={sess.record.uses_free_tier} "
                f"reason={dec.burst_reason or 'local_baseline'}"
            )
    finally:
        for s in sessions:
            s.terminate()
        router.close()


if __name__ == "__main__":
    main()
