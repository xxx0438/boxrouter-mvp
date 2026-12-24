from __future__ import annotations

import csv
import io
import json
import math
import uuid
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import TYPE_CHECKING, Any, Dict, Iterable, List, Optional, Tuple

from pydantic import Field

from boxrouter.task_transfer import RESUME_COST_TAG_PREFIX, current_resume_cost_tag, current_resume_reservation_job_id
from boxrouter.models import CompatBaseModel, PricingSpec, ProviderTier, TaskType

if TYPE_CHECKING:
    from boxrouter.client import BoxRouter


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class CostTier(str, Enum):
    ESTIMATED_COST = "estimated_cost"
    RUNTIME_CALCULATED_COST = "runtime_calculated_cost"
    PROVIDER_REPORTED_COST = "provider_reported_cost"
    INVOICED_COST = "invoiced_cost"
    SELF_HOSTED_TCO = "self_hosted_tco"


class OverBudgetAction(str, Enum):
    REJECT = "reject"
    DOWNGRADE = "downgrade"
    SWITCH_CHEAPER_PROVIDER = "switch_cheaper_provider"
    MANUAL_APPROVAL = "manual_approval"


class BudgetExceededError(PermissionError):
    """Raised when a FinOps budget or quota guardrail blocks execution."""

    def __init__(
        self,
        message: str,
        result: Optional["BudgetCheckResult"] = None,
        action: str = "reject",
    ) -> None:
        super().__init__(message)
        self.result = result
        self.action = action


class PriceTableVersion(CompatBaseModel):
    version_id: str
    provider_id: str
    region: str = "us-east"
    sku: str = "standard"
    gpu_type: Optional[str] = None
    billing_unit_sec: int = 1
    effective_from: datetime = Field(default_factory=_utc_now)
    pricing: PricingSpec = Field(default_factory=PricingSpec)
    discount_rules: Dict[str, Any] = Field(default_factory=dict)


class SelfHostedTCOConfig(CompatBaseModel):
    provider_id: str = "local_docker"
    hardware_capex_usd: float = 3600.0
    depreciation_months: int = 36
    power_watts: float = 180.0
    electricity_kwh_usd: float = 0.15
    monthly_network_ops_usd: float = 45.0
    expected_utilization: float = Field(default=0.45, gt=0.01, le=1.0)
    concurrent_slots: int = Field(default=4, ge=1)
    error_margin_pct: float = 0.15

    def hourly_node_tco_usd(self) -> float:
        monthly_depreciation = self.hardware_capex_usd / max(1, self.depreciation_months)
        monthly_power = (self.power_watts / 1000.0) * 730.0 * self.electricity_kwh_usd
        total_monthly = monthly_depreciation + monthly_power + self.monthly_network_ops_usd
        effective_hours = 730.0 * self.expected_utilization
        return round(total_monthly / max(1.0, effective_hours), 6)

    def estimate_task_tco_usd(self, duration_sec: float, vcpu_share: float = 0.25) -> float:
        slot_hourly = self.hourly_node_tco_usd() / max(1, self.concurrent_slots)
        share_factor = max(0.1, min(1.0, vcpu_share * self.concurrent_slots))
        return round(slot_hourly * share_factor * (max(1.0, duration_sec) / 3600.0), 6)

    def assumptions_summary(self) -> Dict[str, Any]:
        return {
            "provider_id": self.provider_id,
            "hourly_node_tco_usd": self.hourly_node_tco_usd(),
            "hourly_slot_tco_usd": round(self.hourly_node_tco_usd() / max(1, self.concurrent_slots), 6),
            "depreciation_months": self.depreciation_months,
            "expected_utilization": self.expected_utilization,
            "error_margin_pct": self.error_margin_pct,
        }


class UsageImportRecord(CompatBaseModel):
    provider_id: str
    provider_resource_id: str
    cost_usd: float
    record_kind: str = "provider_reported"  # provider_reported | invoiced
    invoice_line_id: Optional[str] = None
    window_start: Optional[str] = None
    window_end: Optional[str] = None
    extra_fees_usd: float = 0.0
    raw_metadata: Dict[str, Any] = Field(default_factory=dict)


class E2BUsageAdapter:
    """Parses E2B Usage API JSON or CSV billing export into normalized UsageImportRecords."""

    provider_id = "e2b_cloud"

    @classmethod
    def parse(cls, payload: Any, record_kind: str = "provider_reported") -> List[UsageImportRecord]:
        items: List[Dict[str, Any]] = []
        if isinstance(payload, str):
            reader = csv.DictReader(io.StringIO(payload.strip()))
            items = list(reader)
        elif isinstance(payload, dict):
            items = payload.get("usage", payload.get("items", payload.get("line_items", [])))
        elif isinstance(payload, list):
            items = payload

        out: List[UsageImportRecord] = []
        for row in items:
            res_id = str(row.get("sandbox_id") or row.get("provider_resource_id") or row.get("resource_id") or "")
            if not res_id:
                continue
            base_cost = float(row.get("cost_usd") or row.get("amount_usd") or row.get("total_usd") or 0.0)
            storage_fee = float(row.get("storage_usd") or 0.0)
            egress_fee = float(row.get("egress_usd") or 0.0)
            out.append(
                UsageImportRecord(
                    provider_id=str(row.get("provider_id") or cls.provider_id),
                    provider_resource_id=res_id,
                    cost_usd=round(base_cost + storage_fee + egress_fee, 6),
                    record_kind=str(row.get("record_kind") or record_kind),
                    invoice_line_id=row.get("invoice_line_id") or row.get("invoice_id"),
                    window_start=row.get("started_at") or row.get("window_start"),
                    window_end=row.get("ended_at") or row.get("window_end"),
                    extra_fees_usd=round(storage_fee + egress_fee, 6),
                    raw_metadata=dict(row),
                )
            )
        return out


class DaytonaUsageAdapter:
    """Parses Daytona Usage/Invoice JSON or CSV export into normalized UsageImportRecords."""

    provider_id = "daytona_cloud"

    @classmethod
    def parse(cls, payload: Any, record_kind: str = "provider_reported") -> List[UsageImportRecord]:
        items: List[Dict[str, Any]] = []
        if isinstance(payload, str):
            reader = csv.DictReader(io.StringIO(payload.strip()))
            items = list(reader)
        elif isinstance(payload, dict):
            items = payload.get("records", payload.get("billing_items", payload.get("items", [])))
        elif isinstance(payload, list):
            items = payload

        out: List[UsageImportRecord] = []
        for row in items:
            res_id = str(
                row.get("workspace_id")
                or row.get("sandbox_id")
                or row.get("provider_resource_id")
                or row.get("resource_id")
                or ""
            )
            if not res_id:
                continue
            compute_usd = float(row.get("compute_usd") or row.get("total_usd") or row.get("amount_usd") or 0.0)
            snapshot_usd = float(row.get("snapshot_usd") or 0.0)
            pause_usd = float(row.get("pause_storage_usd") or 0.0)
            out.append(
                UsageImportRecord(
                    provider_id=str(row.get("provider_id") or cls.provider_id),
                    provider_resource_id=res_id,
                    cost_usd=round(compute_usd + snapshot_usd + pause_usd, 6),
                    record_kind=str(row.get("record_kind") or record_kind),
                    invoice_line_id=row.get("line_item_id") or row.get("invoice_line_id") or row.get("invoice_id"),
                    window_start=row.get("period_start") or row.get("window_start"),
                    window_end=row.get("period_end") or row.get("window_end"),
                    extra_fees_usd=round(snapshot_usd + pause_usd, 6),
                    raw_metadata=dict(row),
                )
            )
        return out


class GenericCSVUsageAdapter:
    """Parses generic CSV/JSON provider billing exports."""

    @classmethod
    def parse(cls, payload: Any, record_kind: str = "provider_reported") -> List[UsageImportRecord]:
        items: List[Dict[str, Any]] = []
        if isinstance(payload, str):
            reader = csv.DictReader(io.StringIO(payload.strip()))
            items = list(reader)
        elif isinstance(payload, list):
            items = payload
        elif isinstance(payload, dict):
            items = payload.get("items", [])

        out: List[UsageImportRecord] = []
        for row in items:
            res_id = str(row.get("provider_resource_id") or row.get("resource_id") or "")
            pid = str(row.get("provider_id") or "unknown")
            if not res_id:
                continue
            out.append(
                UsageImportRecord(
                    provider_id=pid,
                    provider_resource_id=res_id,
                    cost_usd=round(float(row.get("cost_usd") or 0.0), 6),
                    record_kind=str(row.get("record_kind") or record_kind),
                    invoice_line_id=row.get("invoice_line_id"),
                    window_start=row.get("window_start"),
                    window_end=row.get("window_end"),
                    raw_metadata=dict(row),
                )
            )
        return out


class BudgetRule(CompatBaseModel):
    budget_id: str
    tenant_id: str
    project_id: str = "*"
    agent_id: str = "*"
    provider_id: str = "*"
    daily_limit_usd: Optional[float] = None
    monthly_limit_usd: Optional[float] = None
    max_concurrent: Optional[int] = None
    max_duration_sec: Optional[int] = None
    max_gpu_hours_daily: Optional[float] = None
    max_daily_tasks: Optional[int] = None
    over_budget_action: OverBudgetAction = OverBudgetAction.REJECT
    updated_at: datetime = Field(default_factory=_utc_now)


class BudgetCheckResult(CompatBaseModel):
    allowed: bool
    action: str = "allow"  # allow | reject | downgrade | switch_cheaper_provider | manual_approval
    tenant_id: str
    estimated_cost_usd: float
    daily_spend_usd: float = 0.0
    monthly_spend_usd: float = 0.0
    remaining_daily_usd: Optional[float] = None
    remaining_monthly_usd: Optional[float] = None
    reasons: List[str] = Field(default_factory=list)
    alerts: List[str] = Field(default_factory=list)


class ProviderTaskTelemetry(CompatBaseModel):
    provider_id: str
    task_type: str
    sample_count: int = 0
    success_count: int = 0
    failure_count: int = 0
    success_rate: float = 1.0
    avg_cold_start_ms: float = 0.0
    avg_queue_wait_ms: float = 0.0
    avg_exec_latency_ms: float = 0.0
    avg_cost_usd: float = 0.0
    confidence: float = 0.0


class FinOpsEngine:
    """
    BoxRouter v0.9 — FinOps & Data-Driven Routing Engine.

    Implements:
    - 5-tier cost separation: estimated_cost, runtime_calculated_cost,
      provider_reported_cost, invoiced_cost, self_hosted_tco.
    - Versioned price tables & multi-provider usage/invoice reconciliation
      with non-destructive discrepancy queuing.
    - Credit balance & expiration monitoring.
    - Tenant / Project / Agent / Provider budgets, quotas & over-budget actions.
    - Per-(provider, task_type) observed telemetry with Empirical-Bayes confidence
      protection for data-driven routing.
    - FinOps Dashboard & routing optimization report.
    """

    def __init__(self, router: "BoxRouter", prior_strength: float = 10.0) -> None:
        self.router = router
        self.store = router.store
        self.prior_strength = prior_strength
        self.tco_configs: Dict[str, SelfHostedTCOConfig] = {
            "local_docker": SelfHostedTCOConfig(provider_id="local_docker"),
            "local_process": SelfHostedTCOConfig(
                provider_id="local_process", hardware_capex_usd=2400.0, power_watts=120.0, concurrent_slots=4
            ),
        }
        self._init_schema()
        self._seed_default_price_tables()

    def _init_schema(self) -> None:
        with self.store._lock, self.store._conn.schema_guard():
            self.store._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS finops_price_tables (
                    version_id TEXT PRIMARY KEY,
                    provider_id TEXT NOT NULL,
                    region TEXT NOT NULL DEFAULT 'us-east',
                    sku TEXT NOT NULL DEFAULT 'standard',
                    gpu_type TEXT,
                    billing_unit_sec INTEGER NOT NULL DEFAULT 1,
                    effective_from TEXT NOT NULL,
                    pricing_json TEXT NOT NULL,
                    discount_rules_json TEXT NOT NULL DEFAULT '{}'
                );
                CREATE INDEX IF NOT EXISTS idx_finops_price_prov
                    ON finops_price_tables(provider_id, effective_from DESC);

                CREATE TABLE IF NOT EXISTS finops_cost_records (
                    record_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    project_id TEXT NOT NULL DEFAULT 'default',
                    agent_id TEXT NOT NULL DEFAULT 'default',
                    provider_id TEXT NOT NULL,
                    task_type TEXT NOT NULL DEFAULT 'general',
                    sandbox_id TEXT,
                    provider_resource_id TEXT,
                    job_id TEXT,
                    task_id TEXT,
                    price_table_version TEXT NOT NULL DEFAULT 'v1',
                    estimated_cost_usd REAL NOT NULL DEFAULT 0.0,
                    runtime_calculated_cost_usd REAL NOT NULL DEFAULT 0.0,
                    provider_reported_cost_usd REAL,
                    invoiced_cost_usd REAL,
                    self_hosted_tco_usd REAL NOT NULL DEFAULT 0.0,
                    gpu_hours REAL NOT NULL DEFAULT 0.0,
                    invoice_line_id TEXT,
                    window_start TEXT,
                    window_end TEXT,
                    reconciliation_status TEXT NOT NULL DEFAULT 'unreconciled',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_finops_cost_res ON finops_cost_records(provider_id, provider_resource_id);
                CREATE INDEX IF NOT EXISTS idx_finops_cost_tenant ON finops_cost_records(tenant_id, created_at);

                CREATE TABLE IF NOT EXISTS finops_discrepancies (
                    discrepancy_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL DEFAULT 'unknown',
                    provider_id TEXT NOT NULL,
                    provider_resource_id TEXT NOT NULL,
                    cost_record_id TEXT,
                    job_id TEXT,
                    task_id TEXT,
                    invoice_line_id TEXT,
                    record_kind TEXT NOT NULL,
                    runtime_calculated_cost_usd REAL NOT NULL DEFAULT 0.0,
                    external_cost_usd REAL NOT NULL DEFAULT 0.0,
                    delta_usd REAL NOT NULL DEFAULT 0.0,
                    delta_pct REAL NOT NULL DEFAULT 0.0,
                    reason TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'open',
                    resolution_note TEXT,
                    created_at TEXT NOT NULL,
                    resolved_at TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_finops_disc_status ON finops_discrepancies(status, provider_id);

                CREATE TABLE IF NOT EXISTS finops_credits (
                    grant_id TEXT PRIMARY KEY,
                    provider_id TEXT NOT NULL,
                    initial_usd REAL NOT NULL,
                    remaining_usd REAL NOT NULL,
                    max_free_concurrent INTEGER NOT NULL DEFAULT 2,
                    deduction_rule TEXT NOT NULL DEFAULT 'compute_only',
                    expires_at TEXT,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS finops_budgets (
                    budget_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    project_id TEXT NOT NULL DEFAULT '*',
                    agent_id TEXT NOT NULL DEFAULT '*',
                    provider_id TEXT NOT NULL DEFAULT '*',
                    daily_limit_usd REAL,
                    monthly_limit_usd REAL,
                    max_concurrent INTEGER,
                    max_duration_sec INTEGER,
                    max_gpu_hours_daily REAL,
                    max_daily_tasks INTEGER,
                    over_budget_action TEXT NOT NULL DEFAULT 'reject',
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_finops_budget_tenant ON finops_budgets(tenant_id);

                CREATE TABLE IF NOT EXISTS finops_budget_reservations (
                    reservation_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    project_id TEXT NOT NULL DEFAULT 'default',
                    agent_id TEXT NOT NULL DEFAULT 'default',
                    provider_id TEXT NOT NULL DEFAULT '*',
                    estimated_cost_usd REAL NOT NULL DEFAULT 0.0,
                    task_count INTEGER NOT NULL DEFAULT 1,
                    gpu_hours REAL NOT NULL DEFAULT 0.0,
                    concurrent_count INTEGER NOT NULL DEFAULT 1,
                    job_id TEXT,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_finops_res_tenant
                    ON finops_budget_reservations(tenant_id, expires_at);

                CREATE TABLE IF NOT EXISTS finops_telemetry (
                    provider_id TEXT NOT NULL,
                    task_type TEXT NOT NULL,
                    sample_count INTEGER NOT NULL DEFAULT 0,
                    success_count INTEGER NOT NULL DEFAULT 0,
                    failure_count INTEGER NOT NULL DEFAULT 0,
                    total_cold_start_ms REAL NOT NULL DEFAULT 0.0,
                    total_queue_wait_ms REAL NOT NULL DEFAULT 0.0,
                    total_exec_latency_ms REAL NOT NULL DEFAULT 0.0,
                    total_cost_usd REAL NOT NULL DEFAULT 0.0,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (provider_id, task_type)
                );
                """
            )
            cols = self.store._conn.columns("finops_cost_records")
            if "gpu_hours" not in cols:
                gpu_type = "DOUBLE PRECISION" if self.store._conn.dialect == "postgresql" else "REAL"
                self.store._conn.add_column_if_missing(
                    "finops_cost_records", "gpu_hours", f"{gpu_type} NOT NULL DEFAULT 0.0"
                )
            res_cols = self.store._conn.columns("finops_budget_reservations")
            if "concurrent_count" not in res_cols:
                self.store._conn.add_column_if_missing(
                    "finops_budget_reservations", "concurrent_count", "INTEGER NOT NULL DEFAULT 1"
                )
            if "job_id" not in res_cols:
                self.store._conn.add_column_if_missing("finops_budget_reservations", "job_id", "TEXT")

    def _seed_default_price_tables(self) -> None:
        now_iso = _utc_now().isoformat()
        with self.store._lock:
            for spec in self.router.registry.list_specs(enabled_only=False):
                ver_id = f"pt_{spec.id}_v1"
                self.store._conn.execute(
                    """
                    INSERT INTO finops_price_tables (
                        version_id, provider_id, region, sku, gpu_type,
                        billing_unit_sec, effective_from, pricing_json, discount_rules_json
                    ) VALUES (?, ?, ?, 'standard', ?, ?, ?, ?, '{}')
                    ON CONFLICT(version_id) DO NOTHING
                    """,
                    (
                        ver_id,
                        spec.id,
                        spec.region,
                        spec.hardware.gpu_types[0] if spec.hardware.gpu_types else None,
                        spec.pricing.billing_unit_sec,
                        now_iso,
                        spec.pricing.model_dump_json(),
                    ),
                )

    # --- Versioned Price Tables ---

    def register_price_table(
        self,
        provider_id: str,
        pricing: PricingSpec,
        region: str = "us-east",
        sku: str = "standard",
        gpu_type: Optional[str] = None,
        discount_rules: Optional[Dict[str, Any]] = None,
        effective_from: Optional[datetime] = None,
        version_id: Optional[str] = None,
    ) -> PriceTableVersion:
        eff = effective_from or _utc_now()
        ver = PriceTableVersion(
            version_id=version_id or f"pt_{provider_id}_{uuid.uuid4().hex[:8]}",
            provider_id=provider_id,
            region=region,
            sku=sku,
            gpu_type=gpu_type,
            billing_unit_sec=pricing.billing_unit_sec,
            effective_from=eff,
            pricing=pricing,
            discount_rules=discount_rules or {},
        )
        with self.store._lock:
            self.store._conn.execute(
                """
                INSERT INTO finops_price_tables (
                    version_id, provider_id, region, sku, gpu_type,
                    billing_unit_sec, effective_from, pricing_json, discount_rules_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(version_id) DO UPDATE SET
                    provider_id = excluded.provider_id,
                    region = excluded.region,
                    sku = excluded.sku,
                    gpu_type = excluded.gpu_type,
                    billing_unit_sec = excluded.billing_unit_sec,
                    effective_from = excluded.effective_from,
                    pricing_json = excluded.pricing_json,
                    discount_rules_json = excluded.discount_rules_json
                """,
                (
                    ver.version_id,
                    ver.provider_id,
                    ver.region,
                    ver.sku,
                    ver.gpu_type,
                    ver.billing_unit_sec,
                    ver.effective_from.isoformat(),
                    ver.pricing.model_dump_json(),
                    json.dumps(ver.discount_rules),
                ),
            )
        return ver

    def get_active_price_table(self, provider_id: str) -> Optional[PriceTableVersion]:
        with self.store._lock:
            row = self.store._conn.execute(
                """
                SELECT * FROM finops_price_tables
                WHERE provider_id = ?
                ORDER BY effective_from DESC LIMIT 1
                """,
                (provider_id,),
            ).fetchone()
            if not row:
                return None
            return PriceTableVersion(
                version_id=row["version_id"],
                provider_id=row["provider_id"],
                region=row["region"],
                sku=row["sku"],
                gpu_type=row["gpu_type"],
                billing_unit_sec=row["billing_unit_sec"],
                effective_from=datetime.fromisoformat(row["effective_from"]),
                pricing=PricingSpec.model_validate_json(row["pricing_json"]),
                discount_rules=json.loads(row["discount_rules_json"] or "{}"),
            )

    # --- Tiered Cost Ledger ---

    def record_execution_cost(
        self,
        tenant_id: str,
        provider_id: str,
        estimated_cost_usd: float,
        runtime_calculated_cost_usd: float,
        provider_resource_id: Optional[str] = None,
        sandbox_id: Optional[str] = None,
        job_id: Optional[str] = None,
        task_id: Optional[str] = None,
        project_id: str = "default",
        agent_id: str = "default",
        task_type: str = "general",
        duration_sec: float = 1.0,
        vcpu: int = 1,
        gpu_hours: float = 0.0,
        window_start: Optional[str] = None,
        window_end: Optional[str] = None,
        release_reservation_ids: Optional[Iterable[Optional[str]]] = None,
    ) -> str:
        """Record a cost.

        ``release_reservation_ids``: budget reservations that this cost replaces. They are
        deleted while still holding the store lock right after the cost row is inserted, so a
        concurrent budget check can never count both the new cost record and the reservation
        it replaces (which would transiently over-count daily tasks and wrongly reject a
        task of a job that is exactly at its daily task limit).
        """
        if task_id is None:
            task_id = current_resume_cost_tag()
        release_ids = [r for r in (release_reservation_ids or []) if r]

        def _release_locked() -> None:
            for rid in dict.fromkeys(release_ids):
                self.store._conn.execute(
                    "DELETE FROM finops_budget_reservations WHERE reservation_id = ?", (rid,)
                )
        rec_id = f"cost_{uuid.uuid4().hex[:12]}"
        pt = self.get_active_price_table(provider_id)
        pt_ver = pt.version_id if pt else f"pt_{provider_id}_v1"

        tco_usd = 0.0
        if provider_id in self.tco_configs:
            tco_cfg = self.tco_configs[provider_id]
            tco_usd = tco_cfg.estimate_task_tco_usd(duration_sec=duration_sec, vcpu_share=vcpu / 4.0)

        now_iso = _utc_now().isoformat()
        with self.store._lock:
            if (
                task_id
                and task_id.startswith(RESUME_COST_TAG_PREFIX)
                and self.store._conn.execute(
                    "SELECT 1 FROM finops_cost_records WHERE task_id = ? AND tenant_id = ? LIMIT 1",
                    (task_id, tenant_id),
                ).fetchone()
            ):
                # T-1: this session-resume attempt was already charged before a crash;
                # the retried resume must not write a second cost record.
                existing = self.store._conn.execute(
                    "SELECT record_id FROM finops_cost_records WHERE task_id = ? AND tenant_id = ? LIMIT 1",
                    (task_id, tenant_id),
                ).fetchone()
                _release_locked()
                return str(existing["record_id"])
            self.store._conn.execute(
                """
                INSERT INTO finops_cost_records (
                    record_id, tenant_id, project_id, agent_id, provider_id, task_type,
                    sandbox_id, provider_resource_id, job_id, task_id, price_table_version,
                    estimated_cost_usd, runtime_calculated_cost_usd,
                    provider_reported_cost_usd, invoiced_cost_usd, self_hosted_tco_usd,
                    gpu_hours, invoice_line_id, window_start, window_end, reconciliation_status,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?, ?, NULL, ?, ?, 'unreconciled', ?, ?)
                """,
                (
                    rec_id,
                    tenant_id,
                    project_id,
                    agent_id,
                    provider_id,
                    task_type,
                    sandbox_id,
                    provider_resource_id,
                    job_id,
                    task_id,
                    pt_ver,
                    round(estimated_cost_usd, 6),
                    round(runtime_calculated_cost_usd, 6),
                    round(tco_usd, 6),
                    round(max(0.0, float(gpu_hours)), 6),
                    window_start or now_iso,
                    window_end or now_iso,
                    now_iso,
                    now_iso,
                ),
            )
            _release_locked()
        return rec_id

    def delete_resume_cost_record(
        self,
        tenant_id: str,
        resume_token: str,
        sandbox_id: Optional[str] = None,
    ) -> int:
        """Delete a cost record for an incomplete session resume attempt (O-2)."""
        if not resume_token:
            return 0
        tag = f"{RESUME_COST_TAG_PREFIX}{resume_token}"
        with self.store._lock:
            if sandbox_id:
                cur = self.store._conn.execute(
                    "DELETE FROM finops_cost_records WHERE task_id = ? AND tenant_id = ? AND sandbox_id = ?",
                    (tag, tenant_id, sandbox_id),
                )
            else:
                cur = self.store._conn.execute(
                    "DELETE FROM finops_cost_records WHERE task_id = ? AND tenant_id = ?",
                    (tag, tenant_id),
                )
            return int(cur.rowcount or 0)

    def _active_charged_resume_tag_locked(self, tenant_id: str) -> Optional[str]:
        """Return the current sresume:<token> tag if this context is retrying an already-charged resume.

        Verified against SQLite so a caller cannot spoof or reuse a token outside an active
        RESUMING session that already wrote its cost record.
        """
        tag = current_resume_cost_tag()
        if not tag or not tag.startswith(RESUME_COST_TAG_PREFIX):
            return None
        token = tag[len(RESUME_COST_TAG_PREFIX):]
        if not token:
            return None
        sess_row = self.store._conn.execute(
            "SELECT 1 FROM agent_sessions WHERE tenant_id = ? AND state = 'resuming' AND resume_token = ? LIMIT 1",
            (tenant_id, token),
        ).fetchone()
        if sess_row is None:
            return None
        cost_row = self.store._conn.execute(
            "SELECT 1 FROM finops_cost_records WHERE task_id = ? AND tenant_id = ? LIMIT 1",
            (tag, tenant_id),
        ).fetchone()
        if cost_row is None:
            return None
        return tag

    # --- Provider Usage & Invoice Reconciliation ---

    def import_provider_usage(
        self,
        adapter_format: str,
        payload: Any,
        record_kind: str = "provider_reported",
        tolerance_usd: float = 0.005,
        tolerance_pct: float = 0.05,
    ) -> Dict[str, Any]:
        fmt = adapter_format.lower()
        if fmt in ("e2b", "e2b_cloud"):
            records = E2BUsageAdapter.parse(payload, record_kind=record_kind)
        elif fmt in ("daytona", "daytona_cloud"):
            records = DaytonaUsageAdapter.parse(payload, record_kind=record_kind)
        else:
            records = GenericCSVUsageAdapter.parse(payload, record_kind=record_kind)

        matched = 0
        discrepancies_created = 0
        unmatched = 0
        now_iso = _utc_now().isoformat()

        with self.store._lock:
            for item in records:
                row = self.store._conn.execute(
                    """
                    SELECT * FROM finops_cost_records
                    WHERE provider_id = ? AND provider_resource_id = ?
                    ORDER BY created_at DESC LIMIT 1
                    """,
                    (item.provider_id, item.provider_resource_id),
                ).fetchone()

                if not row:
                    unmatched += 1
                    discrepancies_created += 1
                    self.store._conn.execute(
                        """
                        INSERT INTO finops_discrepancies (
                            discrepancy_id, tenant_id, provider_id, provider_resource_id,
                            cost_record_id, job_id, task_id, invoice_line_id, record_kind,
                            runtime_calculated_cost_usd, external_cost_usd, delta_usd, delta_pct,
                            reason, status, created_at
                        ) VALUES (?, 'unknown', ?, ?, NULL, NULL, NULL, ?, ?, 0.0, ?, ?, 1.0, ?, 'open', ?)
                        """,
                        (
                            f"disc_{uuid.uuid4().hex[:10]}",
                            item.provider_id,
                            item.provider_resource_id,
                            item.invoice_line_id,
                            item.record_kind,
                            item.cost_usd,
                            item.cost_usd,
                            "unmatched_provider_resource_on_bill",
                            now_iso,
                        ),
                    )
                    continue

                runtime_calc = float(row["runtime_calculated_cost_usd"])
                delta_usd = round(item.cost_usd - runtime_calc, 6)
                delta_pct = round(abs(delta_usd) / max(1e-6, runtime_calc), 4) if runtime_calc > 0 else (1.0 if abs(delta_usd) > 0 else 0.0)
                threshold = max(tolerance_usd, runtime_calc * tolerance_pct)
                is_discrepancy = abs(delta_usd) > threshold

                # Never overwrite runtime_calculated_cost_usd; only populate the distinct external tier column.
                col = "invoiced_cost_usd" if item.record_kind == "invoiced" else "provider_reported_cost_usd"
                status = "discrepancy" if is_discrepancy else "matched"
                self.store._conn.execute(
                    f"""
                    UPDATE finops_cost_records
                    SET {col} = ?,
                        invoice_line_id = COALESCE(?, invoice_line_id),
                        reconciliation_status = ?,
                        updated_at = ?
                    WHERE record_id = ?
                    """,
                    (item.cost_usd, item.invoice_line_id, status, now_iso, row["record_id"]),
                )

                if is_discrepancy:
                    discrepancies_created += 1
                    self.store._conn.execute(
                        """
                        INSERT INTO finops_discrepancies (
                            discrepancy_id, tenant_id, provider_id, provider_resource_id,
                            cost_record_id, job_id, task_id, invoice_line_id, record_kind,
                            runtime_calculated_cost_usd, external_cost_usd, delta_usd, delta_pct,
                            reason, status, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?)
                        """,
                        (
                            f"disc_{uuid.uuid4().hex[:10]}",
                            row["tenant_id"],
                            item.provider_id,
                            item.provider_resource_id,
                            row["record_id"],
                            row["job_id"],
                            row["task_id"],
                            item.invoice_line_id,
                            item.record_kind,
                            runtime_calc,
                            item.cost_usd,
                            delta_usd,
                            delta_pct,
                            f"{item.record_kind}_exceeds_tolerance(delta={delta_usd:+.6f} USD, pct={delta_pct*100:.1f}%)",
                            now_iso,
                        ),
                    )
                else:
                    matched += 1

        return {
            "adapter": adapter_format,
            "record_kind": record_kind,
            "imported_count": len(records),
            "matched_count": matched,
            "discrepancy_count": discrepancies_created,
            "unmatched_count": unmatched,
        }

    def list_discrepancies(
        self, tenant_id: Optional[str] = None, status: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        clauses: List[str] = []
        params: List[Any] = []
        if tenant_id is not None:
            clauses.append("tenant_id = ?")
            params.append(tenant_id)
        if status is not None:
            clauses.append("status = ?")
            params.append(status)
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        with self.store._lock:
            rows = self.store._conn.execute(
                f"SELECT * FROM finops_discrepancies{where} ORDER BY created_at DESC", params
            ).fetchall()
            return [dict(r) for r in rows]

    def resolve_discrepancy(self, discrepancy_id: str, resolution_note: str) -> bool:
        with self.store._lock:
            cur = self.store._conn.execute(
                """
                UPDATE finops_discrepancies
                SET status = 'resolved', resolution_note = ?, resolved_at = ?
                WHERE discrepancy_id = ?
                """,
                (resolution_note, _utc_now().isoformat(), discrepancy_id),
            )
            return cur.rowcount > 0

    # --- Credit Management & Alerts ---

    def register_credit_grant(
        self,
        provider_id: str,
        initial_usd: float,
        remaining_usd: Optional[float] = None,
        max_free_concurrent: int = 2,
        deduction_rule: str = "compute_only",
        expires_at: Optional[datetime] = None,
    ) -> str:
        gid = f"cred_{uuid.uuid4().hex[:10]}"
        rem = initial_usd if remaining_usd is None else remaining_usd
        with self.store._lock:
            self.store._conn.execute(
                """
                INSERT INTO finops_credits (
                    grant_id, provider_id, initial_usd, remaining_usd,
                    max_free_concurrent, deduction_rule, expires_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    gid,
                    provider_id,
                    round(initial_usd, 6),
                    round(rem, 6),
                    max_free_concurrent,
                    deduction_rule,
                    expires_at.isoformat() if expires_at else None,
                    _utc_now().isoformat(),
                ),
            )
        return gid

    def get_credit_alerts(self, warn_days: int = 7, low_balance_pct: float = 0.20) -> List[Dict[str, Any]]:
        now = _utc_now()
        alerts: List[Dict[str, Any]] = []
        with self.store._lock:
            rows = self.store._conn.execute("SELECT * FROM finops_credits").fetchall()
            for r in rows:
                initial = float(r["initial_usd"])
                rem = float(r["remaining_usd"])
                pct = rem / max(1e-6, initial)
                if pct <= low_balance_pct:
                    alerts.append(
                        {
                            "type": "credit_low_balance",
                            "grant_id": r["grant_id"],
                            "provider_id": r["provider_id"],
                            "remaining_usd": rem,
                            "remaining_pct": round(pct * 100.0, 1),
                        }
                    )
                if r["expires_at"]:
                    exp = datetime.fromisoformat(r["expires_at"])
                    days_left = (exp - now).total_seconds() / 86400.0
                    if days_left <= warn_days:
                        alerts.append(
                            {
                                "type": "credit_expiring_soon" if days_left > 0 else "credit_expired",
                                "grant_id": r["grant_id"],
                                "provider_id": r["provider_id"],
                                "days_left": round(days_left, 1),
                                "remaining_usd": rem,
                            }
                        )
        return alerts

    # --- Tenant / Project / Agent Budgets & Quotas ---

    def set_budget(
        self,
        tenant_id: str,
        project_id: str = "*",
        agent_id: str = "*",
        provider_id: str = "*",
        daily_limit_usd: Optional[float] = None,
        monthly_limit_usd: Optional[float] = None,
        max_concurrent: Optional[int] = None,
        max_duration_sec: Optional[int] = None,
        max_gpu_hours_daily: Optional[float] = None,
        max_daily_tasks: Optional[int] = None,
        over_budget_action: OverBudgetAction = OverBudgetAction.REJECT,
    ) -> BudgetRule:
        bid = f"bdg_{tenant_id}_{project_id}_{agent_id}_{provider_id}"
        rule = BudgetRule(
            budget_id=bid,
            tenant_id=tenant_id,
            project_id=project_id,
            agent_id=agent_id,
            provider_id=provider_id,
            daily_limit_usd=daily_limit_usd,
            monthly_limit_usd=monthly_limit_usd,
            max_concurrent=max_concurrent,
            max_duration_sec=max_duration_sec,
            max_gpu_hours_daily=max_gpu_hours_daily,
            max_daily_tasks=max_daily_tasks,
            over_budget_action=over_budget_action,
        )
        with self.store._lock:
            self.store._conn.execute(
                """
                INSERT INTO finops_budgets (
                    budget_id, tenant_id, project_id, agent_id, provider_id,
                    daily_limit_usd, monthly_limit_usd, max_concurrent, max_duration_sec,
                    max_gpu_hours_daily, max_daily_tasks, over_budget_action, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(budget_id) DO UPDATE SET
                    tenant_id = excluded.tenant_id,
                    project_id = excluded.project_id,
                    agent_id = excluded.agent_id,
                    provider_id = excluded.provider_id,
                    daily_limit_usd = excluded.daily_limit_usd,
                    monthly_limit_usd = excluded.monthly_limit_usd,
                    max_concurrent = excluded.max_concurrent,
                    max_duration_sec = excluded.max_duration_sec,
                    max_gpu_hours_daily = excluded.max_gpu_hours_daily,
                    max_daily_tasks = excluded.max_daily_tasks,
                    over_budget_action = excluded.over_budget_action,
                    updated_at = excluded.updated_at
                """,
                (
                    rule.budget_id,
                    rule.tenant_id,
                    rule.project_id,
                    rule.agent_id,
                    rule.provider_id,
                    rule.daily_limit_usd,
                    rule.monthly_limit_usd,
                    rule.max_concurrent,
                    rule.max_duration_sec,
                    rule.max_gpu_hours_daily,
                    rule.max_daily_tasks,
                    rule.over_budget_action.value,
                    rule.updated_at.isoformat(),
                ),
            )
        return rule

    def _evaluate_budget_locked(
        self,
        tenant_id: str,
        estimated_cost_usd: float,
        project_id: str = "default",
        agent_id: str = "default",
        provider_id: Optional[str] = None,
        duration_sec: int = 0,
        task_count: int = 1,
        gpu_hours: float = 0.0,
        concurrent_increment: int = 1,
        exclude_reservation_id: Optional[str] = None,
    ) -> BudgetCheckResult:
        now = _utc_now()
        now_iso = now.isoformat()
        day_start = now.replace(hour=0, minute=0, second=0, microsecond=0).isoformat()
        month_start = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0).isoformat()
        inc_tasks = max(1, int(task_count))
        inc_conc = max(0, int(concurrent_increment))
        req_gpu_hours = max(0.0, float(gpu_hours))

        rules = self.store._conn.execute(
            """
            SELECT * FROM finops_budgets
            WHERE tenant_id = ?
              AND project_id IN ('*', ?)
              AND agent_id IN ('*', ?)
              AND provider_id IN ('*', ?)
            """,
            (tenant_id, project_id, agent_id, provider_id or "*"),
        ).fetchall()

        # Usage is counted inside the scope (project_id, agent_id, provider_id) of each
        # matching rule so project/agent/provider-scoped budgets are isolated while
        # tenant-wide ('*') budgets still aggregate across the whole tenant.
        # Note: AuthPrincipal currently binds only tenant_id, not project_id, so a caller
        # holding a tenant key can still submit under another project_id unless a tenant-wide
        # ('*') budget rule is also configured.
        # T-1 tight budget edge: if this is an in-flight retry of a previously charged
        # session resume (same sresume:<token>), exclude that already-paid cost record so
        # the retry is not rejected for its own prior charge (record_execution_cost will
        # deduplicate on the same task_id and will not write a second record).
        exclude_cost_task_id = self._active_charged_resume_tag_locked(tenant_id)
        scope_cache: Dict[Tuple[str, str, str], Tuple[float, int, float, float, int]] = {}

        def _usage_for_scope(
            scope_project: str, scope_agent: str, scope_provider: str
        ) -> Tuple[float, int, float, float, int]:
            key = (scope_project, scope_agent, scope_provider)
            cached = scope_cache.get(key)
            if cached is not None:
                return cached

            cost_clauses = ["tenant_id = ?", "created_at >= ?"]
            cost_params_day: List[Any] = [tenant_id, day_start]
            cost_params_month: List[Any] = [tenant_id, month_start]
            res_clauses = ["tenant_id = ?", "expires_at > ?"]
            res_params: List[Any] = [tenant_id, now_iso]
            conc_clauses = ["tenant_id = ?", "state IN ('running', 'paused')"]
            conc_params: List[Any] = [tenant_id]

            if exclude_cost_task_id:
                cost_clauses.append("COALESCE(task_id, '') != ?")
                cost_params_day.append(exclude_cost_task_id)
                cost_params_month.append(exclude_cost_task_id)
            if exclude_reservation_id:
                res_clauses.append("reservation_id != ?")
                res_params.append(exclude_reservation_id)
            if scope_project != "*":
                cost_clauses.append("project_id = ?")
                cost_params_day.append(scope_project)
                cost_params_month.append(scope_project)
                res_clauses.append("project_id = ?")
                res_params.append(scope_project)
            if scope_agent != "*":
                cost_clauses.append("agent_id = ?")
                cost_params_day.append(scope_agent)
                cost_params_month.append(scope_agent)
                res_clauses.append("agent_id = ?")
                res_params.append(scope_agent)
            if scope_provider != "*":
                cost_clauses.append("provider_id = ?")
                cost_params_day.append(scope_provider)
                cost_params_month.append(scope_provider)
                res_clauses.append("provider_id = ?")
                res_params.append(scope_provider)
                conc_clauses.append("provider_id = ?")
                conc_params.append(scope_provider)

            cost_where = " AND ".join(cost_clauses)
            res_where = " AND ".join(res_clauses)
            conc_where = " AND ".join(conc_clauses)

            day_row = self.store._conn.execute(
                f"""
                SELECT COALESCE(SUM(COALESCE(invoiced_cost_usd, provider_reported_cost_usd, runtime_calculated_cost_usd)), 0.0) AS spend,
                       COUNT(*) AS cnt,
                       COALESCE(SUM(gpu_hours), 0.0) AS gpu_hrs
                FROM finops_cost_records
                WHERE {cost_where}
                """,
                cost_params_day,
            ).fetchone()
            month_row = self.store._conn.execute(
                f"""
                SELECT COALESCE(SUM(COALESCE(invoiced_cost_usd, provider_reported_cost_usd, runtime_calculated_cost_usd)), 0.0) AS spend
                FROM finops_cost_records
                WHERE {cost_where}
                """,
                cost_params_month,
            ).fetchone()
            conc_row = self.store._conn.execute(
                f"""
                SELECT COUNT(*) AS cnt
                FROM sandboxes
                WHERE {conc_where}
                """,
                conc_params,
            ).fetchone()
            res_row = self.store._conn.execute(
                f"""
                SELECT COALESCE(SUM(estimated_cost_usd), 0.0) AS spend,
                       COALESCE(SUM(task_count), 0) AS cnt,
                       COALESCE(SUM(gpu_hours), 0.0) AS gpu_hrs,
                       COALESCE(SUM(concurrent_count), 0) AS conc_cnt
                FROM finops_budget_reservations
                WHERE {res_where}
                """,
                res_params,
            ).fetchone()

            res_spend = float(res_row["spend"] or 0.0)
            res_cnt = int(res_row["cnt"] or 0)
            res_gpu_hrs = float(res_row["gpu_hrs"] or 0.0)
            res_conc_cnt = int(res_row["conc_cnt"] or 0)

            usage = (
                round(float(day_row["spend"] or 0.0) + res_spend, 6),
                int(day_row["cnt"] or 0) + res_cnt,
                round(float(day_row["gpu_hrs"] or 0.0) + res_gpu_hrs, 6),
                round(float(month_row["spend"] or 0.0) + res_spend, 6),
                int(conc_row["cnt"] or 0) + res_conc_cnt,
            )
            scope_cache[key] = usage
            return usage

        daily_spend, _, _, monthly_spend, _ = _usage_for_scope("*", "*", "*")

        reasons: List[str] = []
        alerts: List[str] = []
        chosen_action = "allow"
        min_rem_daily: Optional[float] = None
        min_rem_monthly: Optional[float] = None

        for r in rules:
            action = str(r["over_budget_action"])
            r_daily_spend, r_daily_tasks, r_daily_gpu_hours, r_monthly_spend, r_active_concurrent = _usage_for_scope(
                str(r["project_id"]),
                str(r["agent_id"]),
                str(r["provider_id"]),
            )
            if r["daily_limit_usd"] is not None:
                lim = float(r["daily_limit_usd"])
                rem = round(lim - r_daily_spend, 6)
                min_rem_daily = rem if min_rem_daily is None else min(min_rem_daily, rem)
                if r_daily_spend + estimated_cost_usd > lim:
                    reasons.append(f"daily_budget_exceeded({r_daily_spend + estimated_cost_usd:.4f}>{lim:.4f})")
                    chosen_action = action
                elif r_daily_spend >= lim * 0.8:
                    alerts.append(f"daily_budget_above_80pct({r_daily_spend:.4f}/{lim:.4f})")

            if r["monthly_limit_usd"] is not None:
                lim = float(r["monthly_limit_usd"])
                rem = round(lim - r_monthly_spend, 6)
                min_rem_monthly = rem if min_rem_monthly is None else min(min_rem_monthly, rem)
                if r_monthly_spend + estimated_cost_usd > lim:
                    reasons.append(f"monthly_budget_exceeded({r_monthly_spend + estimated_cost_usd:.4f}>{lim:.4f})")
                    chosen_action = action
                elif r_monthly_spend >= lim * 0.8:
                    alerts.append(f"monthly_budget_above_80pct({r_monthly_spend:.4f}/{lim:.4f})")

            if r["max_daily_tasks"] is not None and (r_daily_tasks + inc_tasks) > int(r["max_daily_tasks"]):
                reasons.append(
                    f"max_daily_tasks_exceeded({r_daily_tasks}+{inc_tasks}>{r['max_daily_tasks']})"
                )
                chosen_action = action

            if r["max_concurrent"] is not None and (r_active_concurrent + inc_conc) > int(r["max_concurrent"]):
                reasons.append(
                    f"max_concurrent_exceeded({r_active_concurrent}+{inc_conc}>{r['max_concurrent']})"
                )
                chosen_action = action

            if r["max_duration_sec"] is not None and duration_sec > int(r["max_duration_sec"]):
                reasons.append(f"max_duration_exceeded({duration_sec}>{r['max_duration_sec']})")
                chosen_action = action

            if r["max_gpu_hours_daily"] is not None:
                gpu_lim = float(r["max_gpu_hours_daily"])
                if (req_gpu_hours > 0.0 and (r_daily_gpu_hours + req_gpu_hours) > gpu_lim) or (
                    r_daily_gpu_hours > gpu_lim
                ):
                    reasons.append(
                        f"max_gpu_hours_daily_exceeded({r_daily_gpu_hours + req_gpu_hours:.4f}>{gpu_lim:.4f})"
                    )
                    chosen_action = action

        return BudgetCheckResult(
            allowed=(len(reasons) == 0),
            action=chosen_action if reasons else "allow",
            tenant_id=tenant_id,
            estimated_cost_usd=round(estimated_cost_usd, 6),
            daily_spend_usd=daily_spend,
            monthly_spend_usd=monthly_spend,
            remaining_daily_usd=min_rem_daily,
            remaining_monthly_usd=min_rem_monthly,
            reasons=reasons,
            alerts=alerts,
        )

    def check_budget(
        self,
        tenant_id: str,
        estimated_cost_usd: float,
        project_id: str = "default",
        agent_id: str = "default",
        provider_id: Optional[str] = None,
        duration_sec: int = 0,
        task_count: int = 1,
        gpu_hours: float = 0.0,
        concurrent_increment: int = 1,
        exclude_reservation_id: Optional[str] = None,
    ) -> BudgetCheckResult:
        with self.store._lock:
            return self._evaluate_budget_locked(
                tenant_id=tenant_id,
                estimated_cost_usd=estimated_cost_usd,
                project_id=project_id,
                agent_id=agent_id,
                provider_id=provider_id,
                duration_sec=duration_sec,
                task_count=task_count,
                gpu_hours=gpu_hours,
                concurrent_increment=concurrent_increment,
                exclude_reservation_id=exclude_reservation_id,
            )

    def _transfer_matches_claimed_task_locked(
        self, reservation_id: str, tenant_id: str, job_id: str
    ) -> bool:
        """True if ``reservation_id`` is ``bres_tsk_{task_id}`` of a claimed/running task of ``job_id``."""
        prefix = "bres_tsk_"
        if not reservation_id.startswith(prefix):
            return False
        task_id = reservation_id[len(prefix):]
        try:
            row = self.store._conn.execute(
                """
                SELECT 1 FROM tasks
                WHERE task_id = ? AND job_id = ? AND tenant_id = ?
                  AND status IN ('claimed', 'running')
                """,
                (task_id, job_id, tenant_id),
            ).fetchone()
        except Exception:
            return False
        return row is not None

    def reserve_budget(
        self,
        tenant_id: str,
        estimated_cost_usd: float,
        project_id: str = "default",
        agent_id: str = "default",
        provider_id: Optional[str] = None,
        duration_sec: int = 0,
        task_count: int = 1,
        gpu_hours: float = 0.0,
        concurrent_increment: int = 1,
        ttl_sec: int = 120,
        exclude_reservation_id: Optional[str] = None,
        concurrent_count: Optional[int] = None,
        job_id: Optional[str] = None,
        transfer_reservation_id: Optional[str] = None,
        transfer_job_id: Optional[str] = None,
    ) -> Tuple[BudgetCheckResult, Optional[str]]:
        """Atomically check FinOps budget and reserve capacity in SQLite (prevents TOCTOU races).

        When ``transfer_reservation_id`` names a live reservation owned by ``tenant_id``
        (e.g. the per-task reservation ``bres_tsk_{task_id}`` created by ``submit_job``),
        the check excludes that reservation and, if allowed, the reservation is updated in
        place and its id returned instead of inserting a second row. The executing task
        therefore keeps holding exactly one slot while it runs.
        """
        if job_id is None:
            # N-1: tag reservations made inside a session resume so recovery can release them.
            job_id = current_resume_reservation_job_id()
        now = _utc_now()
        now_iso = now.isoformat()
        exp_iso = (now + timedelta(seconds=max(10, ttl_sec))).isoformat()
        stored_conc = max(0, int(concurrent_increment if concurrent_count is None else concurrent_count))
        with self.store._lock:
            self.store._conn.begin_write("boxrouter:finops")
            try:
                self.store._conn.execute(
                    "DELETE FROM finops_budget_reservations WHERE expires_at <= ?",
                    (now_iso,),
                )
                transfer_row = None
                # T-3: a transfer is honoured only for the reservation of a task that is
                # currently claimed/running (bres_tsk_{task_id}) and belongs to the given job.
                # A queued task's reservation can never be transferred.
                if transfer_reservation_id and transfer_job_id is not None and self._transfer_matches_claimed_task_locked(
                    transfer_reservation_id, tenant_id, transfer_job_id
                ):
                    if transfer_job_id is not None:
                        transfer_row = self.store._conn.execute(
                            """
                            SELECT reservation_id, expires_at FROM finops_budget_reservations
                            WHERE reservation_id = ? AND tenant_id = ? AND job_id = ? AND expires_at > ?
                            """,
                            (transfer_reservation_id, tenant_id, transfer_job_id, now_iso),
                        ).fetchone()
                    else:
                        transfer_row = self.store._conn.execute(
                            """
                            SELECT reservation_id, expires_at FROM finops_budget_reservations
                            WHERE reservation_id = ? AND tenant_id = ? AND expires_at > ?
                            """,
                            (transfer_reservation_id, tenant_id, now_iso),
                        ).fetchone()
                effective_exclude = exclude_reservation_id
                if transfer_row is not None:
                    effective_exclude = transfer_reservation_id
                result = self._evaluate_budget_locked(
                    tenant_id=tenant_id,
                    estimated_cost_usd=estimated_cost_usd,
                    project_id=project_id,
                    agent_id=agent_id,
                    provider_id=provider_id,
                    duration_sec=duration_sec,
                    task_count=task_count,
                    gpu_hours=gpu_hours,
                    concurrent_increment=concurrent_increment,
                    exclude_reservation_id=effective_exclude,
                )
                if not result.allowed:
                    self.store._conn.commit()
                    return result, None
                if transfer_row is not None:
                    # Transfer: reuse the caller's existing slot instead of double-reserving.
                    kept_exp = str(transfer_row["expires_at"])
                    self.store._conn.execute(
                        """
                        UPDATE finops_budget_reservations
                        SET provider_id = ?, estimated_cost_usd = ?, task_count = ?, gpu_hours = ?,
                            concurrent_count = ?, expires_at = ?
                        WHERE reservation_id = ?
                        """,
                        (
                            provider_id or "*",
                            round(estimated_cost_usd, 6),
                            max(1, int(task_count)),
                            round(max(0.0, float(gpu_hours)), 6),
                            stored_conc,
                            max(kept_exp, exp_iso),
                            transfer_reservation_id,
                        ),
                    )
                    self.store._conn.commit()
                    return result, str(transfer_reservation_id)
                res_id = f"bres_{uuid.uuid4().hex[:14]}"
                self.store._conn.execute(
                    """
                    INSERT INTO finops_budget_reservations (
                        reservation_id, tenant_id, project_id, agent_id, provider_id,
                        estimated_cost_usd, task_count, gpu_hours, concurrent_count, job_id,
                        created_at, expires_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        res_id,
                        tenant_id,
                        project_id,
                        agent_id,
                        provider_id or "*",
                        round(estimated_cost_usd, 6),
                        max(1, int(task_count)),
                        round(max(0.0, float(gpu_hours)), 6),
                        stored_conc,
                        job_id,
                        now_iso,
                        exp_iso,
                    ),
                )
                self.store._conn.commit()
                return result, res_id
            except BaseException:
                try:
                    self.store._conn.rollback()
                except Exception:
                    pass
                raise

    def reserve_job_budget(
        self,
        tenant_id: str,
        project_id: str,
        agent_id: str,
        total_cost_usd: float,
        total_tasks: int,
        total_gpu_hours: float,
        max_duration_sec: int,
        per_provider: Dict[str, Dict[str, Any]],
        task_reservations: List[Dict[str, Any]],
        job_id: str,
        ttl_sec: int = 3600,
    ) -> Tuple[BudgetCheckResult, List[str], List[str]]:
        """Atomically evaluate overall + per-provider budget for a batch job and insert per-task reservations."""
        now = _utc_now()
        now_iso = now.isoformat()
        exp_iso = (now + timedelta(seconds=max(60, ttl_sec))).isoformat()
        with self.store._lock:
            self.store._conn.begin_write("boxrouter:finops")
            try:
                self.store._conn.execute(
                    "DELETE FROM finops_budget_reservations WHERE expires_at <= ?",
                    (now_iso,),
                )
                overall = self._evaluate_budget_locked(
                    tenant_id=tenant_id,
                    estimated_cost_usd=total_cost_usd,
                    project_id=project_id,
                    agent_id=agent_id,
                    provider_id=None,
                    duration_sec=max_duration_sec,
                    task_count=total_tasks,
                    gpu_hours=total_gpu_hours,
                    concurrent_increment=1 if total_tasks > 0 else 0,
                )
                offending: List[str] = []
                first_fail = None if overall.allowed else overall
                for pid, info in per_provider.items():
                    p_res = self._evaluate_budget_locked(
                        tenant_id=tenant_id,
                        estimated_cost_usd=float(info["cost"]),
                        project_id=project_id,
                        agent_id=agent_id,
                        provider_id=pid,
                        duration_sec=int(info["max_dur"]),
                        task_count=int(info["tasks"]),
                        gpu_hours=float(info["gpu_hours"]),
                        concurrent_increment=1 if int(info["tasks"]) > 0 else 0,
                    )
                    if not p_res.allowed:
                        offending.append(pid)
                        if first_fail is None:
                            first_fail = p_res
                if first_fail is not None:
                    self.store._conn.commit()
                    return first_fail, offending, []

                inserted_ids: List[str] = []
                for item in task_reservations:
                    res_id = str(item["reservation_id"])
                    self.store._conn.execute(
                        """
                        INSERT INTO finops_budget_reservations (
                            reservation_id, tenant_id, project_id, agent_id, provider_id,
                            estimated_cost_usd, task_count, gpu_hours, concurrent_count, job_id,
                            created_at, expires_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)
                        """,
                        (
                            res_id,
                            tenant_id,
                            project_id,
                            agent_id,
                            str(item.get("provider_id") or "*"),
                            round(float(item.get("cost", 0.0)), 6),
                            1,
                            round(max(0.0, float(item.get("gpu_hours", 0.0))), 6),
                            job_id,
                            now_iso,
                            exp_iso,
                        ),
                    )
                    inserted_ids.append(res_id)
                self.store._conn.commit()
                return overall, [], inserted_ids
            except BaseException:
                try:
                    self.store._conn.rollback()
                except Exception:
                    pass
                raise

    def mark_reservation_not_executing(self, reservation_id: Optional[str]) -> None:
        """Reset a transferred task reservation's concurrency slot after an execution attempt fails.

        The reservation itself is kept (the queued task still owns its daily-task slot for a
        retry), but it no longer counts as an in-flight concurrent execution.
        """
        if not reservation_id:
            return
        with self.store._lock:
            self.store._conn.execute(
                "UPDATE finops_budget_reservations SET concurrent_count = 0 WHERE reservation_id = ?",
                (reservation_id,),
            )

    def release_budget_reservation(self, reservation_id: Optional[str]) -> None:
        if not reservation_id:
            return
        with self.store._lock:
            self.store._conn.execute(
                "DELETE FROM finops_budget_reservations WHERE reservation_id = ?",
                (reservation_id,),
            )

    def release_job_budget_reservations(self, job_id: Optional[str]) -> None:
        if not job_id:
            return
        with self.store._lock:
            self.store._conn.execute(
                "DELETE FROM finops_budget_reservations WHERE job_id = ?",
                (job_id,),
            )

    # --- Per-(Provider, TaskType) Telemetry for Data-Driven Routing ---

    def record_telemetry(
        self,
        provider_id: str,
        task_type: str,
        cold_start_ms: float = 0.0,
        queue_wait_ms: float = 0.0,
        exec_latency_ms: float = 0.0,
        cost_usd: float = 0.0,
        succeeded: bool = True,
    ) -> None:
        now_iso = _utc_now().isoformat()
        with self.store._lock:
            self.store._conn.execute(
                """
                INSERT INTO finops_telemetry (
                    provider_id, task_type, sample_count, success_count, failure_count,
                    total_cold_start_ms, total_queue_wait_ms, total_exec_latency_ms,
                    total_cost_usd, updated_at
                ) VALUES (?, ?, 1, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(provider_id, task_type) DO UPDATE SET
                    sample_count = finops_telemetry.sample_count + 1,
                    success_count = finops_telemetry.success_count + excluded.success_count,
                    failure_count = finops_telemetry.failure_count + excluded.failure_count,
                    total_cold_start_ms = finops_telemetry.total_cold_start_ms + excluded.total_cold_start_ms,
                    total_queue_wait_ms = finops_telemetry.total_queue_wait_ms + excluded.total_queue_wait_ms,
                    total_exec_latency_ms = finops_telemetry.total_exec_latency_ms + excluded.total_exec_latency_ms,
                    total_cost_usd = finops_telemetry.total_cost_usd + excluded.total_cost_usd,
                    updated_at = excluded.updated_at
                """,
                (
                    provider_id,
                    task_type,
                    1 if succeeded else 0,
                    0 if succeeded else 1,
                    float(cold_start_ms),
                    float(queue_wait_ms),
                    float(exec_latency_ms),
                    float(cost_usd),
                    now_iso,
                ),
            )

    def get_telemetry(self, provider_id: str, task_type: str) -> Optional[ProviderTaskTelemetry]:
        with self.store._lock:
            row = self.store._conn.execute(
                "SELECT * FROM finops_telemetry WHERE provider_id = ? AND task_type = ?",
                (provider_id, task_type),
            ).fetchone()
            if not row or row["sample_count"] == 0:
                return None
            n = int(row["sample_count"])
            conf = round(n / (n + self.prior_strength), 4)
            return ProviderTaskTelemetry(
                provider_id=provider_id,
                task_type=task_type,
                sample_count=n,
                success_count=int(row["success_count"]),
                failure_count=int(row["failure_count"]),
                success_rate=round(int(row["success_count"]) / n, 4),
                avg_cold_start_ms=round(float(row["total_cold_start_ms"]) / n, 2),
                avg_queue_wait_ms=round(float(row["total_queue_wait_ms"]) / n, 2),
                avg_exec_latency_ms=round(float(row["total_exec_latency_ms"]) / n, 2),
                avg_cost_usd=round(float(row["total_cost_usd"]) / n, 6),
                confidence=conf,
            )

    def routing_optimization_report(self) -> Dict[str, Any]:
        with self.store._lock:
            rows = self.store._conn.execute(
                "SELECT * FROM finops_telemetry ORDER BY task_type, provider_id"
            ).fetchall()
        by_task_type: Dict[str, List[Dict[str, Any]]] = {}
        for r in rows:
            n = int(r["sample_count"])
            if n <= 0:
                continue
            tt = r["task_type"]
            entry = {
                "provider_id": r["provider_id"],
                "sample_count": n,
                "confidence": round(n / (n + self.prior_strength), 4),
                "success_rate": round(int(r["success_count"]) / n, 4),
                "failure_rate": round(int(r["failure_count"]) / n, 4),
                "avg_cold_start_ms": round(float(r["total_cold_start_ms"]) / n, 2),
                "avg_queue_wait_ms": round(float(r["total_queue_wait_ms"]) / n, 2),
                "avg_exec_latency_ms": round(float(r["total_exec_latency_ms"]) / n, 2),
                "avg_cost_usd": round(float(r["total_cost_usd"]) / n, 6),
            }
            by_task_type.setdefault(tt, []).append(entry)
        return {
            "data_source": "observed_runtime_telemetry",
            "prior_strength": self.prior_strength,
            "by_task_type": by_task_type,
        }

    # --- FinOps Dashboard ---

    def dashboard(self, tenant_id: Optional[str] = None) -> Dict[str, Any]:
        where = " WHERE tenant_id = ?" if tenant_id is not None else ""
        params: Tuple[Any, ...] = (tenant_id,) if tenant_id is not None else ()

        with self.store._lock:
            totals_row = self.store._conn.execute(
                f"""
                SELECT
                    COUNT(*) AS record_count,
                    COALESCE(SUM(estimated_cost_usd), 0.0) AS estimated_cost_usd,
                    COALESCE(SUM(runtime_calculated_cost_usd), 0.0) AS runtime_calculated_cost_usd,
                    COALESCE(SUM(provider_reported_cost_usd), 0.0) AS provider_reported_cost_usd,
                    COALESCE(SUM(invoiced_cost_usd), 0.0) AS invoiced_cost_usd,
                    COALESCE(SUM(self_hosted_tco_usd), 0.0) AS self_hosted_tco_usd
                FROM finops_cost_records{where}
                """,
                params,
            ).fetchone()

            attr_rows = self.store._conn.execute(
                f"""
                SELECT tenant_id, project_id, agent_id,
                       COUNT(*) AS runs,
                       COALESCE(SUM(estimated_cost_usd), 0.0) AS estimated_cost_usd,
                       COALESCE(SUM(runtime_calculated_cost_usd), 0.0) AS runtime_calculated_cost_usd,
                       COALESCE(SUM(provider_reported_cost_usd), 0.0) AS provider_reported_cost_usd,
                       COALESCE(SUM(invoiced_cost_usd), 0.0) AS invoiced_cost_usd
                FROM finops_cost_records{where}
                GROUP BY tenant_id, project_id, agent_id
                """,
                params,
            ).fetchall()

            credits_rows = self.store._conn.execute("SELECT * FROM finops_credits").fetchall()

        now = _utc_now()
        day_of_month = max(1, now.day)
        runtime_total = round(float(totals_row["runtime_calculated_cost_usd"] or 0.0), 6)
        projected_month_end = round((runtime_total / day_of_month) * 30.0, 6)

        pool_stats = self.router.warm_pool.stats(tenant_id=tenant_id)
        pool_hits = int(pool_stats.get("hits", 0))
        pool_misses = int(pool_stats.get("misses", 0))
        hit_rate = round(pool_hits / max(1, pool_hits + pool_misses), 4) if (pool_hits + pool_misses) else 0.0

        return {
            "scope": f"tenant:{tenant_id}" if tenant_id is not None else "global_admin",
            "cost_totals": {
                "record_count": int(totals_row["record_count"] or 0),
                "estimated_cost_usd": round(float(totals_row["estimated_cost_usd"] or 0.0), 6),
                "runtime_calculated_cost_usd": runtime_total,
                "provider_reported_cost_usd": round(float(totals_row["provider_reported_cost_usd"] or 0.0), 6),
                "invoiced_cost_usd": round(float(totals_row["invoiced_cost_usd"] or 0.0), 6),
                "self_hosted_tco_usd": round(float(totals_row["self_hosted_tco_usd"] or 0.0), 6),
                "projected_month_end_usd": projected_month_end,
            },
            "attribution": [dict(r) for r in attr_rows],
            "provider_telemetry": self.routing_optimization_report()["by_task_type"],
            "warm_pool": {
                **pool_stats,
                "hit_rate": hit_rate,
                "estimated_reuse_savings_usd": round(pool_hits * 0.0008, 6),
            },
            "self_hosted_tco_models": {
                pid: cfg.assumptions_summary() for pid, cfg in self.tco_configs.items()
            },
            "credits": [dict(r) for r in credits_rows],
            "credit_alerts": self.get_credit_alerts(),
            "open_discrepancies": self.list_discrepancies(tenant_id=tenant_id, status="open"),
        }
