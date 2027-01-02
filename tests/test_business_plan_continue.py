from fastapi.testclient import TestClient

from boxrouter.client import BoxRouter
from boxrouter.models import IsolationLevel, RoutingStrategy, SandboxRequest
from boxrouter.policy import EgressMode
from boxrouter.profiles import EnvironmentProfile, apply_selected_provider_template
from boxrouter.server import create_app


def test_strategy_reorders_only_hard_filter_survivors():
    br = BoxRouter(db_path=":memory:", enable_ttl_reaper=False)
    try:
        base = br.router.route(
            SandboxRequest(prefer_self_hosted=False, use_free_tier_first=False)
        )
        assert base.selection_rule == "hard_filters_then_lowest_total_cost"
        rel = br.router.route(
            SandboxRequest(
                routing_strategy=RoutingStrategy.RELIABILITY_FIRST,
                prefer_self_hosted=False,
                use_free_tier_first=False,
            )
        )
        assert rel.selection_rule == "hard_filters_then_highest_reliability"
        assert rel.selected_provider == "modal"
        lat = br.router.route(
            SandboxRequest(
                routing_strategy=RoutingStrategy.LATENCY_FIRST,
                prefer_self_hosted=False,
                use_free_tier_first=False,
                min_isolation=IsolationLevel.GVISOR,
                max_startup_latency_ms=200,
            )
        )
        assert lat.selected_provider == "e2b"
        assert "modal" not in lat.fallback_chain
        assert "pricing_catalog_retrieved_at=2026-12-24" in base.explanation
        assert "telemetry_confidence=" in base.explanation
    finally:
        br.close()


def test_profile_template_is_provider_specific():
    br = BoxRouter(db_path=":memory:", enable_ttl_reaper=False)
    try:
        prof = EnvironmentProfile(
            profile_id="p",
            name="n",
            base_image="python:3.12-slim",
            provider_templates={
                "daytona": {"image": "daytona-custom:1"},
                "modal": {"image": "modal-custom:1"},
                "e2b": {"e2b_template": "e2b-custom"},
            },
        )
        req = br.profiles.to_sandbox_request(prof)
        assert req.image == "python:3.12-slim"
        assert "image" not in req.metadata
        daytona = apply_selected_provider_template(req, "daytona", "daytona")
        modal = apply_selected_provider_template(req, "modal", "modal")
        e2b = apply_selected_provider_template(req, "e2b", "e2b")
        local = apply_selected_provider_template(req, "local_process", "local")
        assert daytona.image == "daytona-custom:1"
        assert modal.image == "modal-custom:1"
        assert e2b.metadata["e2b_template"] == "e2b-custom"
        assert local.image == "python:3.12-slim"
    finally:
        br.close()


def test_profile_cannot_relax_tenant_deny_all():
    br = BoxRouter(db_path=":memory:", enable_ttl_reaper=False)
    from tests.test_review_bb23abe_fixes import disable_catalog_egress_claims
    disable_catalog_egress_claims(br)
    try:
        assert br.policy.get_tenant_policy("default").default_egress.mode == EgressMode.DENY_ALL
        prof = EnvironmentProfile(
            profile_id="p",
            name="n",
            untrusted_code=True,
            egress_mode=EgressMode.UNRESTRICTED,
        )
        compiled = br.profiles.compile_for_provider(prof, "e2b", tenant_id="default")
        assert compiled.compatible is False
        assert any("egress_policy_not_enforced_by_provider" in r for r in compiled.incompatibility_reasons)
    finally:
        br.close()


def test_shadow_route_does_not_execute_and_labels_estimates():
    br = BoxRouter(db_path=":memory:", enable_ttl_reaper=False)
    try:
        before = len(br.list_sandboxes()) if hasattr(br, "list_sandboxes") else None
        result = br.shadow_route(
            SandboxRequest(prefer_self_hosted=False, use_free_tier_first=False),
            "daytona",
        )
        assert result["mode"] == "shadow"
        assert result["executed"] is False
        assert result["measured"] is False
        assert result["cost_evidence"] == "estimated_declared"
        assert result["actual_provider_id"] == "daytona"
        assert result["recommended_provider_id"] is not None
        if before is not None:
            assert len(br.list_sandboxes()) == before
    finally:
        br.close()


def test_shadow_and_conformance_rest_keep_deny_all():
    app = create_app(
        db_path=":memory:",
        api_keys={"k": "default"},
        run_mode="all-in-one",
    )
    from tests.test_review_bb23abe_fixes import disable_catalog_egress_claims
    disable_catalog_egress_claims(app.state.router)
    with TestClient(app) as client:
        headers = {"X-API-Key": "k"}
        shadow = client.post(
            "/v1/route/shadow",
            headers=headers,
            json={
                "actual_provider_id": "e2b",
                "request": {"untrusted_code": False},
            },
        )
        assert shadow.status_code == 200, shadow.text
        body = shadow.json()
        assert body["executed"] is False
        assert body["measured"] is False
        assert body["recommended_provider_id"] is None

        saved = client.post(
            "/v1/profiles",
            headers=headers,
            json={"profile_id": "conf", "name": "conf", "untrusted_code": False},
        )
        assert saved.status_code == 201, saved.text
        conf = client.post(
            "/v1/profiles/conf/conformance",
            headers=headers,
            json={"provider_id": "local_process"},
        )
        assert conf.status_code == 200, conf.text
        payload = conf.json()
        assert payload["passed"] is False
        assert payload["status"] in ("incompatible", "error")
