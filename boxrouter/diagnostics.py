from __future__ import annotations

import importlib.util
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any, Dict, List, Optional

if TYPE_CHECKING:
    from boxrouter.client import BoxRouter


SDK_PACKAGE_MAP = {
    "e2b": "e2b",
    "daytona": "daytona_sdk",
    "modal": "modal",
    "docker": "docker",
}


def check_config(router: "BoxRouter") -> Dict[str, Any]:
    """Validate provider catalog, isolation claims, and runtime configuration."""
    issues: List[str] = []
    warnings: List[str] = []
    providers = router.registry.list_specs(enabled_only=False)
    if not providers:
        issues.append("No providers loaded in catalog.")

    for spec in providers:
        if spec.limits.max_concurrent <= 0:
            issues.append(f"Provider '{spec.id}' has invalid max_concurrent={spec.limits.max_concurrent}.")
        if spec.limits.max_duration_sec <= 0:
            issues.append(f"Provider '{spec.id}' has invalid max_duration_sec={spec.limits.max_duration_sec}.")
        if spec.simulation and spec.capabilities.supports_untrusted_code:
            warnings.append(f"Provider '{spec.id}' is simulated; untrusted_code will be rejected at runtime.")
        if spec.adapter == "local" and spec.capabilities.supports_untrusted_code:
            issues.append(f"Provider '{spec.id}' is local process adapter and must not declare supports_untrusted_code=true.")
        if spec.maturity_tier.value == "experimental" and spec.enabled:
            warnings.append(f"Provider '{spec.id}' is enabled at maturity_tier=experimental.")

    return {
        "ok": len(issues) == 0,
        "provider_count": len(providers),
        "enabled_count": sum(1 for p in providers if p.enabled),
        "issues": issues,
        "warnings": warnings,
    }


def check_credentials(router: "BoxRouter") -> Dict[str, Any]:
    """Check presence of required environment variables and optional SDK packages without exposing secret values."""
    results: List[Dict[str, Any]] = []
    for spec in router.registry.list_specs(enabled_only=False):
        env_var = spec.api_key_env
        env_present = True if not env_var else bool(os.getenv(env_var, "").strip())
        sdk_pkg = SDK_PACKAGE_MAP.get(spec.adapter)
        sdk_installed = True if not sdk_pkg else (importlib.util.find_spec(sdk_pkg) is not None)
        ready = env_present and (sdk_installed or spec.adapter in ("local", "edge_daemon") or spec.simulation)
        results.append(
            {
                "provider_id": spec.id,
                "adapter": spec.adapter,
                "maturity_tier": spec.maturity_tier.value,
                "enabled": spec.enabled,
                "api_key_env": env_var,
                "credential_configured": env_present,
                "sdk_package": sdk_pkg,
                "sdk_installed": sdk_installed,
                "ready_for_live_calls": bool(ready and not spec.simulation),
            }
        )
    return {
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "providers": results,
    }


def check_migrations(router: "BoxRouter") -> Dict[str, Any]:
    """Verify required control-plane SQLite tables exist and are queryable."""
    required_tables = [
        "sandboxes",
        "provider_leases",
        "pool_entries",
        "worker_heartbeats",
        "jobs",
        "tasks",
        "cost_ledger",
        "audit_events",
        "provider_health",
        "workspaces",
        "agent_sessions",
        "secrets",
        "finops_cost_records",
        "finops_discrepancies",
        "finops_budgets",
        "finops_telemetry",
        "tenant_policies",
    ]
    with router.store._lock:
        existing = {
            r[0]
            for r in router.store._conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
    missing = [t for t in required_tables if t not in existing]
    return {
        "ok": len(missing) == 0,
        "required_tables": len(required_tables),
        "present_tables": len(required_tables) - len(missing),
        "missing_tables": missing,
    }


def slo_snapshot(router: "BoxRouter") -> Dict[str, Any]:
    """
    Return v1.0 SLI/SLO observability snapshot.
    Note: Concrete percentage SLO targets should be finalized from real production beta traffic.
    """
    ready = router.store.readiness_snapshot()
    finops_dash = router.finops.dashboard(tenant_id=None)
    return {
        "version": "1.0.0",
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "sli_definitions": {
            "api_availability": "Percentage of non-5xx control-plane API responses excluding upstream provider outages.",
            "job_durability": "100% of accepted jobs persisted durably in single-node SQLite WAL before 202 response.",
            "duplicate_execution_prevention": "Atomic task claim/lease fencing prevents parallel duplicate execution on the same lease.",
            "provider_concurrency_cap": "Transactional SQLite provider_leases bound concurrent sandboxes on a single node.",
            "tenant_isolation": "SQL-level tenant_id filtering across jobs, tasks, sandboxes, pool, sessions, secrets, audit & FinOps.",
            "cost_traceability": "Every cost record tracks price_table_version, provider_resource_id, and separated cost tiers.",
        },
        "live_sli_state": {
            "db_ok": ready["db_ok"],
            "active_workers": ready["active_workers"],
            "queue_depth": ready["queue_depth"],
            "oldest_queued_age_sec": ready["oldest_queued_age_sec"],
            "active_leases": ready["active_leases"],
            "open_billing_discrepancies": len(finops_dash["open_discrepancies"]),
            "tracked_cost_records": finops_dash["cost_totals"]["record_count"],
        },
    }


def check_audit_integrity(router: "BoxRouter") -> Dict[str, Any]:
    """Verify append-only triggers on audit_events exist and were not dropped."""
    return router.store.check_audit_integrity()


def run_doctor(router: "BoxRouter") -> Dict[str, Any]:
    """Run all pre-flight & pre-upgrade diagnostics."""
    cfg = check_config(router)
    mig = check_migrations(router)
    creds = check_credentials(router)
    audit = check_audit_integrity(router)
    slo = slo_snapshot(router)
    return {
        "version": "1.0.0",
        "healthy": bool(cfg["ok"] and mig["ok"] and audit["ok"] and slo["live_sli_state"]["db_ok"]),
        "config": cfg,
        "migrations": mig,
        "credentials": creds,
        "audit_integrity": audit,
        "slo": slo,
    }
