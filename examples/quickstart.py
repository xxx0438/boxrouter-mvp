"""BoxRouter MVP Quickstart: routing, execution, file transfer, snapshots & audit."""

from boxrouter import BoxRouter, IsolationLevel, PrivacyZone, SandboxRequest, WorkloadProfile


def main() -> None:
    router = BoxRouter(allow_simulated_cloud=True, enable_ttl_reaper=False)
    try:
        # 1. Standard interactive agent task -> routed to self-hosted baseline
        with router.spawn(
            workload=WorkloadProfile.INTERACTIVE_AGENT,
            files={"/app/calc.py": "print(sum([10, 20, 30]))\n"},
        ) as box:
            print(f"[1] Routed to: {box.provider_id} (sandbox={box.sandbox_id})")
            res = box.exec("python3 app/calc.py")
            print(f"    stdout: {res.stdout.strip()} ({res.duration_ms}ms)")
            snap = box.snapshot("after_calc")
            print(f"    snapshot: {snap}")

        # 2. Strict microVM + pause_resume requirement -> bursts to cloud free-tier
        req = SandboxRequest(
            workload=WorkloadProfile.CI_BUILD,
            min_isolation=IsolationLevel.MICROVM,
            required_capabilities=["pause_resume"],
        )
        decision = router.explain_route(req)
        print(
            f"[2] Dry-run microVM+pause_resume -> selected={decision.selected_provider} "
            f"burst={decision.burst_triggered} fallbacks={decision.fallback_chain}"
        )

        # 3. Local-only privacy pinning -> blocks all public cloud providers
        priv_req = SandboxRequest(
            privacy_zone=PrivacyZone.LOCAL_ONLY,
            min_isolation=IsolationLevel.PROCESS,
        )
        priv_decision = router.explain_route(priv_req)
        print(f"[3] Privacy LOCAL_ONLY -> selected={priv_decision.selected_provider}")

        # 4. Governance & cost ledger
        print("[4] Audit Summary:", router.store.cost_summary())
    finally:
        router.close()


if __name__ == "__main__":
    main()
