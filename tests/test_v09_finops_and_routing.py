from __future__ import annotations

import unittest
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from boxrouter.client import BoxRouter
from boxrouter.finops import OverBudgetAction, SelfHostedTCOConfig
from boxrouter.models import (
    IsolationLevel,
    PricingSpec,
    ProviderSpec,
    ProviderTier,
    RoutingStrategy,
    SandboxRequest,
    TaskType,
    WorkloadProfile,
)
from boxrouter.server import create_app


class TestV09FinOpsAndRouting(unittest.TestCase):
    def test_tiered_cost_separation_e2b_daytona_reconciliation_and_discrepancies(self) -> None:
        br = BoxRouter(db_path=":memory:", allow_simulated_cloud=True, enable_ttl_reaper=False)
        try:
            # Register versioned price table
            pt = br.finops.register_price_table(
                provider_id="e2b_cloud",
                region="us-east-1",
                sku="sandbox-2vcpu",
                pricing=PricingSpec(vcpu_hour_usd=0.05, ram_gb_hour_usd=0.015),
                discount_rules={"volume_10k": 0.78},
            )
            self.assertEqual(br.finops.get_active_price_table("e2b_cloud").version_id, pt.version_id)

            # Record two cloud executions + one self-hosted execution with TCO
            br.finops.record_execution_cost(
                tenant_id="tenant_a",
                project_id="proj_alpha",
                agent_id="agent_coder",
                provider_id="e2b_cloud",
                task_type=TaskType.INTERACTIVE_AGENT.value,
                estimated_cost_usd=0.040,
                runtime_calculated_cost_usd=0.050,
                provider_resource_id="e2b_sbx_1001",
                job_id="job_01",
                task_id="task_01",
            )
            br.finops.record_execution_cost(
                tenant_id="tenant_a",
                project_id="proj_alpha",
                agent_id="agent_ci",
                provider_id="daytona_cloud",
                task_type=TaskType.CI_BUILD_TEST.value,
                estimated_cost_usd=0.030,
                runtime_calculated_cost_usd=0.035,
                provider_resource_id="day_ws_2002",
                job_id="job_02",
                task_id="task_02",
            )
            br.finops.record_execution_cost(
                tenant_id="tenant_a",
                project_id="proj_alpha",
                agent_id="agent_local",
                provider_id="local_process",
                task_type=TaskType.LIGHTWEIGHT_SCRIPT.value,
                estimated_cost_usd=0.0,
                runtime_calculated_cost_usd=0.0,
                provider_resource_id="local_proc_3003",
                duration_sec=360.0,
                vcpu=2,
            )

            # Import E2B usage JSON (one matched, one discrepant invoice line)
            e2b_res = br.finops.import_provider_usage(
                adapter_format="e2b",
                record_kind="provider_reported",
                payload={
                    "usage": [
                        {
                            "sandbox_id": "e2b_sbx_1001",
                            "cost_usd": 0.051,
                            "storage_usd": 0.0,
                            "invoice_line_id": "e2b_inv_901",
                        }
                    ]
                },
            )
            self.assertEqual(e2b_res["matched_count"], 1)
            self.assertEqual(e2b_res["discrepancy_count"], 0)

            # Import Daytona invoice CSV with billing discrepancy (0.080 vs 0.035 runtime calculated)
            daytona_csv = (
                "workspace_id,compute_usd,snapshot_usd,line_item_id\n"
                "day_ws_2002,0.060,0.020,day_inv_line_77\n"
            )
            day_res = br.finops.import_provider_usage(
                adapter_format="daytona",
                record_kind="invoiced",
                payload=daytona_csv,
            )
            self.assertEqual(day_res["discrepancy_count"], 1)

            # Discrepancy must trace directly to job_id, task_id, provider_resource_id, invoice_line_id
            discs = br.finops.list_discrepancies(tenant_id="tenant_a", status="open")
            self.assertEqual(len(discs), 1)
            d = discs[0]
            self.assertEqual(d["provider_resource_id"], "day_ws_2002")
            self.assertEqual(d["job_id"], "job_02")
            self.assertEqual(d["task_id"], "task_02")
            self.assertEqual(d["invoice_line_id"], "day_inv_line_77")
            self.assertAlmostEqual(d["runtime_calculated_cost_usd"], 0.035, places=6)
            self.assertAlmostEqual(d["external_cost_usd"], 0.080, places=6)

            # Dashboard keeps all 5 cost tiers strictly separated (runtime_calculated NOT overwritten)
            dash = br.finops.dashboard(tenant_id="tenant_a")
            totals = dash["cost_totals"]
            self.assertAlmostEqual(totals["estimated_cost_usd"], 0.070, places=6)
            self.assertAlmostEqual(totals["runtime_calculated_cost_usd"], 0.085, places=6)
            self.assertAlmostEqual(totals["provider_reported_cost_usd"], 0.051, places=6)
            self.assertAlmostEqual(totals["invoiced_cost_usd"], 0.080, places=6)
            self.assertGreater(totals["self_hosted_tco_usd"], 0.0)
        finally:
            br.close()

    def test_budgets_over_budget_actions_and_credit_expiry_alerts(self) -> None:
        br = BoxRouter(db_path=":memory:", allow_simulated_cloud=True, enable_ttl_reaper=False)
        try:
            # Configure tenant budget with switch_cheaper_provider action
            br.finops.set_budget(
                tenant_id="team_fin",
                project_id="proj_x",
                daily_limit_usd=0.10,
                monthly_limit_usd=2.00,
                over_budget_action=OverBudgetAction.SWITCH_CHEAPER_PROVIDER,
            )
            br.finops.record_execution_cost(
                tenant_id="team_fin",
                project_id="proj_x",
                provider_id="e2b_cloud",
                estimated_cost_usd=0.085,
                runtime_calculated_cost_usd=0.085,
            )

            # Under budget but >80% triggers alert
            ok_chk = br.finops.check_budget("team_fin", estimated_cost_usd=0.01, project_id="proj_x")
            self.assertTrue(ok_chk.allowed)
            self.assertTrue(any("above_80pct" in a for a in ok_chk.alerts))

            # Exceeding daily budget triggers configured over_budget_action
            over_chk = br.finops.check_budget("team_fin", estimated_cost_usd=0.05, project_id="proj_x")
            self.assertFalse(over_chk.allowed)
            self.assertEqual(over_chk.action, "switch_cheaper_provider")

            # Register credit grant expiring in 3 days with 10% remaining
            br.finops.register_credit_grant(
                provider_id="e2b_cloud",
                initial_usd=100.0,
                remaining_usd=10.0,
                expires_at=datetime.now(timezone.utc) + timedelta(days=3),
            )
            alerts = br.finops.get_credit_alerts(warn_days=7, low_balance_pct=0.20)
            alert_types = {a["type"] for a in alerts}
            self.assertIn("credit_low_balance", alert_types)
            self.assertIn("credit_expiring_soon", alert_types)
        finally:
            br.close()

    def test_data_driven_per_task_type_routing_confidence_and_explanation(self) -> None:
        br = BoxRouter(db_path=":memory:", allow_simulated_cloud=True, enable_ttl_reaper=False)
        try:
            # Compare two cloud providers (e2b_cloud vs daytona_cloud) with free tier disabled
            req_agent = SandboxRequest(
                workload=WorkloadProfile.INTERACTIVE_AGENT,
                task_type=TaskType.INTERACTIVE_AGENT,
                routing_strategy=RoutingStrategy.RELIABILITY_FIRST,
                prefer_self_hosted=False,
                use_free_tier_first=False,
                allow_providers=["e2b", "daytona"],
            )
            baseline = br.explain_route(req_agent)
            self.assertIsNotNone(baseline.selected_provider)
            self.assertIn("Selected", baseline.explanation)
            # reliability_first reorders only providers that already passed hard filters.
            self.assertIn("hard_filters_then_highest_reliability", baseline.explanation)
            self.assertEqual(baseline.selection_rule, "hard_filters_then_highest_reliability")

            winner = baseline.selected_provider
            other = "daytona" if winner == "e2b" else "e2b"

            # Low-sample confidence protection: 1 single failure on winner should NOT immediately flip routing
            br.finops.record_telemetry(
                provider_id=winner,
                task_type=TaskType.INTERACTIVE_AGENT.value,
                cold_start_ms=250.0,
                cost_usd=0.01,
                succeeded=False,
            )
            after_one_fail = br.explain_route(req_agent)
            w_cand = next(c for c in after_one_fail.candidates if c.provider_id == winner)
            self.assertLess(w_cand.telemetry_confidence, 0.2)

            # High-sample degradation: 30 failures on winner for INTERACTIVE_AGENT shifts routing to `other`
            for _ in range(30):
                br.finops.record_telemetry(
                    provider_id=winner,
                    task_type=TaskType.INTERACTIVE_AGENT.value,
                    cold_start_ms=1500.0,
                    queue_wait_ms=800.0,
                    cost_usd=0.02,
                    succeeded=False,
                )
                br.finops.record_telemetry(
                    provider_id=other,
                    task_type=TaskType.INTERACTIVE_AGENT.value,
                    cold_start_ms=180.0,
                    queue_wait_ms=20.0,
                    cost_usd=0.01,
                    succeeded=True,
                )

            # Updated 2026-12-24 (fix): latency and reliability are hard filters
            # only when the task sets max_startup_latency_ms or min_reliability.
            # Observed failures lower the reliability estimate, but without
            # min_reliability they do not exclude a provider. In this scenario the
            # winner can still change without min_reliability, because E2B and
            # Daytona cost the same and the tie-break uses observed startup
            # latency, which the failure records raised for the winner
            # (cold_start_ms=1500, queue_wait_ms=800).
            degraded = br.explain_route(req_agent)
            self.assertEqual(degraded.selected_provider, other)
            deg_w = next(c for c in degraded.candidates if c.provider_id == winner)
            deg_o = next(c for c in degraded.candidates if c.provider_id == other)
            self.assertEqual(deg_w.total_cost_usd, deg_o.total_cost_usd)
            self.assertGreater(deg_w.startup_latency_ms, deg_o.startup_latency_ms)
            self.assertTrue(any(r.startswith("lower_reliability_or_lost_tiebreak") for r in degraded.excluded[winner]))
            self.assertFalse(any(r.startswith("reliability_below_min") for r in degraded.excluded[winner]))
            w_cand = next(c for c in degraded.candidates if c.provider_id == winner)
            o_cand = next(c for c in degraded.candidates if c.provider_id == other)
            self.assertLess(w_cand.reliability, o_cand.reliability)
            req_rel = req_agent.model_copy(deep=True)
            req_rel.min_reliability = round((w_cand.reliability + o_cand.reliability) / 2.0, 6)
            shifted = br.explain_route(req_rel)
            self.assertEqual(shifted.selected_provider, other)
            self.assertTrue(any(r.startswith("reliability_below_min") for r in shifted.excluded[winner]))
            self.assertIn(other, shifted.explanation)
            self.assertIn(winner, shifted.explanation)

            # Per-task-type isolation: CI_BUILD_TEST is NOT polluted by INTERACTIVE_AGENT failures
            req_ci = SandboxRequest(
                workload=WorkloadProfile.CI_BUILD,
                task_type=TaskType.CI_BUILD_TEST,
                routing_strategy=RoutingStrategy.RELIABILITY_FIRST,
                prefer_self_hosted=False,
                use_free_tier_first=False,
                allow_providers=["e2b", "daytona"],
            )
            ci_dec = br.explain_route(req_ci)
            ci_winner_cand = next(c for c in ci_dec.candidates if c.provider_id == winner)
            self.assertEqual(ci_winner_cand.telemetry_sample_count, 0)
        finally:
            br.close()

    def test_finops_rest_api_endpoints_and_tenant_isolation(self) -> None:
        app = create_app(
            db_path=":memory:",
            allow_simulated_cloud=True,
            api_keys={"k-alpha": "tenant_alpha", "k-beta": "tenant_beta", "k-admin": "admin"},
            run_mode="all-in-one",
        )
        with TestClient(app) as client:
            h_alpha = {"X-API-Key": "k-alpha"}
            h_beta = {"X-API-Key": "k-beta"}

            # Set budget for tenant_alpha
            r = client.post(
                "/v1/finops/budgets",
                headers=h_alpha,
                json={"daily_limit_usd": 1.0, "over_budget_action": "downgrade"},
            )
            self.assertEqual(r.status_code, 201)

            # Check budget
            r = client.post(
                "/v1/finops/budgets/check",
                headers=h_alpha,
                json={"estimated_cost_usd": 2.5},
            )
            self.assertEqual(r.status_code, 200)
            self.assertFalse(r.json()["allowed"])
            self.assertEqual(r.json()["action"], "downgrade")

            # Spawn a sandbox as tenant_alpha -> populates cost record & telemetry
            # (operator-configured unrestricted egress so the trusted spawn runs)
            from boxrouter.policy import EgressMode, EgressPolicy, TenantPolicyRule

            app.state.router.policy.set_tenant_policy(
                "tenant_alpha", TenantPolicyRule(default_egress=EgressPolicy(mode=EgressMode.UNRESTRICTED))
            )
            r = client.post(
                "/v1/sandboxes",
                headers=h_alpha,
                json={"workload": "interactive_agent", "project_id": "p1", "agent_id": "a1"},
            )
            self.assertEqual(r.status_code, 200)

            # Dashboard for alpha sees its record; beta sees 0 records (tenant isolation)
            d_alpha = client.get("/v1/finops/dashboard", headers=h_alpha).json()
            d_beta = client.get("/v1/finops/dashboard", headers=h_beta).json()
            self.assertEqual(d_alpha["cost_totals"]["record_count"], 1)
            self.assertEqual(d_beta["cost_totals"]["record_count"], 0)

            # Routing optimization report reflects observed telemetry
            rep = client.get("/v1/finops/routing-report", headers={"X-API-Key": "k-admin"}).json()
            self.assertEqual(rep["data_source"], "observed_runtime_telemetry")
            self.assertTrue(len(rep["by_task_type"]) >= 1)


if __name__ == "__main__":
    unittest.main()
