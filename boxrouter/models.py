from __future__ import annotations

import json
import math
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Type, TypeVar
from pydantic import BaseModel, Field

T = TypeVar("T", bound="CompatBaseModel")


class CompatBaseModel(BaseModel):
    """Pydantic v1 / v2 compatible BaseModel."""

    def model_dump(self, mode: str = "python", **kwargs: Any) -> Dict[str, Any]:
        if hasattr(super(), "model_dump"):
            return super().model_dump(mode=mode, **kwargs)  # type: ignore[misc]
        if mode == "json":
            return json.loads(self.json(**kwargs))
        return self.dict(**kwargs)

    def model_dump_json(self, **kwargs: Any) -> str:
        if hasattr(super(), "model_dump_json"):
            return super().model_dump_json(**kwargs)  # type: ignore[misc]
        return self.json(**kwargs)

    def model_copy(self: T, *, deep: bool = False, **kwargs: Any) -> T:
        if hasattr(super(), "model_copy"):
            return super().model_copy(deep=deep, **kwargs)  # type: ignore[misc]
        return self.copy(deep=deep, **kwargs)

    @classmethod
    def model_validate_json(cls: Type[T], json_data: str) -> T:
        if hasattr(super(), "model_validate_json"):
            return super().model_validate_json(json_data)  # type: ignore[misc]
        return cls.parse_raw(json_data)


class IsolationLevel(str, Enum):
    PROCESS = "process"
    CONTAINER = "container"
    GVISOR = "gvisor"
    MICROVM = "microvm"


ISOLATION_RANK: Dict[IsolationLevel, int] = {
    IsolationLevel.PROCESS: 1,
    IsolationLevel.CONTAINER: 2,
    IsolationLevel.GVISOR: 3,
    IsolationLevel.MICROVM: 4,
}


class ProviderMaturityTier(str, Enum):
    GA = "ga"
    PREVIEW = "preview"
    EXPERIMENTAL = "experimental"


class ProviderTier(str, Enum):
    SELF_HOSTED = "self_hosted"
    CLOUD_CREDITS = "cloud_credits"
    CLOUD_MANAGED = "cloud_managed"


class PrivacyZone(str, Enum):
    LOCAL_ONLY = "local_only"
    PRIVATE_VPC = "private_vpc"
    PUBLIC_CLOUD = "public_cloud"


class RoutingStrategy(str, Enum):
    BALANCED = "balanced"
    COST_FIRST = "cost_first"
    LATENCY_FIRST = "latency_first"
    RELIABILITY_FIRST = "reliability_first"
    LOCAL_FIRST = "local_first"


class WorkloadProfile(str, Enum):
    INTERACTIVE_AGENT = "interactive_agent"
    CI_BUILD = "ci_build"
    HEAVY_COMPUTE = "heavy_compute"
    COST_OPTIMIZED = "cost_optimized"


class InvocationMode(str, Enum):
    EPHEMERAL_PER_CALL = "ephemeral_per_call"
    WARM_POOL_REUSE = "warm_pool_reuse"
    PAUSE_RESUME_SESSION = "pause_resume_session"
    BATCH_JOB = "batch_job"


class TaskType(str, Enum):
    LIGHTWEIGHT_SCRIPT = "lightweight_script"
    INTERACTIVE_AGENT = "interactive_agent"
    CI_BUILD_TEST = "ci_build_test"
    HEAVY_GPU_INFERENCE = "heavy_gpu_inference"
    UNTRUSTED_CODE_EVAL = "untrusted_code_eval"


class SandboxState(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    PAUSED = "paused"
    TERMINATED = "terminated"
    FAILED = "failed"


class PoolState(str, Enum):
    CREATING = "creating"
    IDLE = "idle"
    LEASED = "leased"
    UNHEALTHY = "unhealthy"
    EXPIRED = "expired"
    TERMINATING = "terminating"
    TERMINATED = "terminated"


class JobStatus(str, Enum):
    QUEUED = "queued"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    PARTIAL = "partial"
    CANCELLED = "cancelled"


class TaskStatus(str, Enum):
    QUEUED = "queued"
    CLAIMED = "claimed"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"
    TIMED_OUT = "timed_out"
    RETRY_EXHAUSTED = "retry_exhausted"
    RETRY_WAIT = "retry_wait"


class CostSource(str, Enum):
    PROVIDER_MEASURED = "provider_measured"
    RUNTIME_MEASURED = "runtime_measured"
    ESTIMATED_ONLY = "estimated_only"


class HardwareSpec(CompatBaseModel):
    max_vcpu: int = 2
    max_ram_gb: float = 4.0
    gpu_types: List[str] = Field(default_factory=list)
    cold_start_ms: int = 200


class CapabilitySpec(CompatBaseModel):
    supports_pause_resume: bool = False
    supports_batch_jobs: bool = False
    supports_native_ttl: bool = True
    supports_gpu: bool = False
    supports_snapshot: bool = False
    snapshot_support: str = "none"  # native | boxrouter_managed | none
    supports_public_ports: bool = False
    supports_warm_reuse: bool = True
    supports_untrusted_code: bool = False
    supports_egress_policy: bool = False
    # Allowlist enforcement is separate. deny_all support does not imply allowlist support.
    supports_egress_allowlist: bool = False

    @property
    def pause_resume(self) -> bool:
        return self.supports_pause_resume

    @property
    def snapshot(self) -> bool:
        return self.supports_snapshot

    @property
    def public_ports(self) -> bool:
        return self.supports_public_ports

    @property
    def enforces_timeout(self) -> bool:
        return self.supports_native_ttl


class ProviderLimits(CompatBaseModel):
    max_concurrent: int = 5
    max_duration_sec: int = 3600


class VolumeTier(CompatBaseModel):
    min_calls: int = 0
    discount_multiplier: float = 1.0


class PricingSpec(CompatBaseModel):
    vcpu_hour_usd: float = 0.0
    ram_gb_hour_usd: float = 0.0
    gpu_hour_usd: float = 0.0
    per_invocation_usd: float = 0.0
    min_billable_sec: int = 1
    pause_ram_gb_hour_usd: float = 0.0
    batch_discount_multiplier: float = 1.0
    billing_unit_sec: int = 1
    volume_tiers: List[VolumeTier] = Field(default_factory=list)

    def volume_multiplier(self, call_count: int) -> float:
        mult = 1.0
        for tier in sorted(self.volume_tiers, key=lambda t: t.min_calls):
            if call_count >= tier.min_calls:
                mult = tier.discount_multiplier
        return mult

    def estimate_cost_usd(
        self,
        vcpu: int,
        ram_gb: float,
        duration_sec: float,
        gpu: Optional[str] = None,
    ) -> float:
        billable_sec = max(duration_sec, float(self.min_billable_sec), float(self.billing_unit_sec))
        hours = billable_sec / 3600.0
        hourly = (vcpu * self.vcpu_hour_usd) + (ram_gb * self.ram_gb_hour_usd)
        if gpu:
            hourly += self.gpu_hour_usd
        return round(self.per_invocation_usd + (hourly * hours), 6)

    def estimate_mode_cost_usd(
        self,
        vcpu: int,
        ram_gb: float,
        active_sec_per_call: int,
        call_count: int,
        mode: InvocationMode,
        idle_sec_per_call: int = 0,
        gpu: Optional[str] = None,
        calls_per_reused_sandbox: int = 10,
    ) -> tuple[float, int]:
        if call_count <= 0:
            return 0.0, 0

        hourly_active = (vcpu * self.vcpu_hour_usd) + (ram_gb * self.ram_gb_hour_usd)
        if gpu:
            hourly_active += self.gpu_hour_usd
        vol_mult = self.volume_multiplier(call_count)

        if mode == InvocationMode.EPHEMERAL_PER_CALL:
            sandboxes = call_count
            billable_sec = max(active_sec_per_call + idle_sec_per_call, self.min_billable_sec, self.billing_unit_sec)
            per_box = self.per_invocation_usd + hourly_active * (billable_sec / 3600.0)
            return round(sandboxes * per_box * vol_mult, 6), sandboxes

        if mode == InvocationMode.WARM_POOL_REUSE:
            pack = max(1, calls_per_reused_sandbox)
            sandboxes = math.ceil(call_count / pack)
            avg_calls_in_box = call_count / sandboxes
            # Idle time is billed like ephemeral unless a sourced flag says a warm
            # sandbox is not billed while idle (handled by callers that zero idle).
            # Do not invent a +1 s overhead: that had no billing source.
            total_box_sec = max(
                int(math.ceil(avg_calls_in_box * (active_sec_per_call + idle_sec_per_call))),
                self.min_billable_sec,
                self.billing_unit_sec,
            )
            per_box = self.per_invocation_usd + hourly_active * (total_box_sec / 3600.0)
            return round(sandboxes * per_box * vol_mult, 6), sandboxes

        if mode == InvocationMode.PAUSE_RESUME_SESSION:
            sandboxes = call_count
            active_billable = max(active_sec_per_call, self.min_billable_sec, self.billing_unit_sec)
            active_cost = hourly_active * (active_billable / 3600.0)
            idle_cost = (ram_gb * self.pause_ram_gb_hour_usd) * (max(0, idle_sec_per_call) / 3600.0)
            per_box = self.per_invocation_usd + active_cost + idle_cost
            return round(sandboxes * per_box * vol_mult, 6), sandboxes

        if mode == InvocationMode.BATCH_JOB:
            sandboxes = call_count
            billable_sec = max(active_sec_per_call, self.min_billable_sec, self.billing_unit_sec)
            per_box = self.per_invocation_usd + hourly_active * (billable_sec / 3600.0)
            return round(sandboxes * per_box * self.batch_discount_multiplier * vol_mult, 6), sandboxes

        raise ValueError(f"Unsupported invocation mode: {mode}")


class FreeTierSpec(CompatBaseModel):
    kind: str = "none"
    remaining_usd: float = 0.0
    max_free_concurrent: int = 0


class ProviderSpec(CompatBaseModel):
    id: str
    name: str
    adapter: str
    tier: ProviderTier = ProviderTier.CLOUD_MANAGED
    maturity_tier: ProviderMaturityTier = ProviderMaturityTier.PREVIEW
    enabled: bool = True
    simulation: bool = False
    priority: int = 50
    endpoint: Optional[str] = None
    api_key_env: Optional[str] = None
    os: str = "linux"
    isolation: IsolationLevel = IsolationLevel.CONTAINER
    region: str = "us-east"
    hardware: HardwareSpec = Field(default_factory=HardwareSpec)
    capabilities: CapabilitySpec = Field(default_factory=CapabilitySpec)
    limits: ProviderLimits = Field(default_factory=ProviderLimits)
    pricing: PricingSpec = Field(default_factory=PricingSpec)
    free_tier: FreeTierSpec = Field(default_factory=FreeTierSpec)
    privacy_zones: List[PrivacyZone] = Field(default_factory=lambda: [PrivacyZone.PUBLIC_CLOUD])
    sla_uptime: float = 0.99
    # Detailed, sourced execution differences (isolation detail, pause/resume and
    # snapshot survival, filesystem persistence, billing basis, failure recovery).
    # Loaded from provider_capabilities.yaml by ProviderRegistry. Empty when a
    # custom provider has no entry; unknown facts are then treated conservatively.
    execution_profile: Dict[str, Any] = Field(default_factory=dict)

    def effective_isolation(self) -> IsolationLevel:
        if self.simulation or self.adapter == "local":
            return IsolationLevel.PROCESS
        return self.isolation


class ProviderRuntimeState(CompatBaseModel):
    provider_id: str
    healthy: bool = True
    active_sandboxes: int = 0
    reserved_credit_usd: float = 0.0
    spent_credit_usd: float = 0.0
    consecutive_failures: int = 0
    circuit_open_until: Optional[datetime] = None
    observed_cold_start_ms: Optional[float] = None
    last_error: Optional[str] = None


class SandboxRequest(CompatBaseModel):
    workload: WorkloadProfile = WorkloadProfile.INTERACTIVE_AGENT
    routing_strategy: RoutingStrategy = RoutingStrategy.BALANCED
    task_type: Optional[TaskType] = None
    project_id: str = "default"
    agent_id: str = "default"
    vcpu: int = Field(default=2, ge=1, le=64)
    ram_gb: float = Field(default=4.0, ge=0.5, le=256.0)
    gpu: Optional[str] = None
    image: str = "python:3.12-slim"
    os: str = "linux"
    timeout_sec: int = Field(default=600, ge=10, le=86400)
    min_isolation: IsolationLevel = IsolationLevel.PROCESS
    privacy_zone: PrivacyZone = PrivacyZone.PUBLIC_CLOUD
    untrusted_code: bool = False
    workspace_id: str = "default"
    template_version: str = "v1"
    network_policy_version: str = "default"
    required_capabilities: List[str] = Field(default_factory=list)
    prefer_self_hosted: bool = True
    use_free_tier_first: bool = True
    max_cost_usd: Optional[float] = None
    allow_providers: Optional[List[str]] = None
    deny_providers: List[str] = Field(default_factory=list)
    env_vars: Dict[str, str] = Field(default_factory=dict)
    secret_refs: List[str] = Field(default_factory=list)
    files: Dict[str, str] = Field(default_factory=dict)
    metadata: Dict[str, Any] = Field(default_factory=dict)
    # Capability-scheduler requirements (hard filters). None = not required.
    max_startup_latency_ms: Optional[float] = Field(default=None, ge=0)
    min_reliability: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    # Expected billable runtime of the task. When unset, timeout_sec is used as an
    # upper-bound estimate and the decision says so.
    expected_duration_sec: Optional[float] = Field(default=None, gt=0)
    require_filesystem_persistence: bool = False
    require_memory_preserving_resume: bool = False
    require_snapshot_memory: bool = False
    # When True, providers whose deciding facts are only declared (not measured)
    # are rejected.
    require_measured_capabilities: bool = False
    # Required provider-side failure recovery behaviour (e.g. "restart").
    # Providers whose recovery behaviour is unknown are rejected (fail closed).
    required_failure_recovery: Optional[str] = None
    # Hard region constraint: when set, only providers whose region matches one
    # of the listed regions are eligible.
    required_regions: Optional[List[str]] = None


class BatchTaskGroup(CompatBaseModel):
    group_id: str = "group_1"
    task_type: TaskType = TaskType.LIGHTWEIGHT_SCRIPT
    count: int = Field(default=1, ge=1, le=50000)
    avg_active_sec: int = Field(default=10, ge=1, le=86400)
    avg_idle_sec: int = Field(default=0, ge=0, le=86400)
    vcpu: Optional[int] = None
    ram_gb: Optional[float] = None
    gpu: Optional[str] = None
    image: str = "python:3.12-slim"
    workspace_id: str = "default"
    template_version: str = "v1"
    network_policy_version: str = "default"
    min_isolation: Optional[IsolationLevel] = None
    privacy_zone: PrivacyZone = PrivacyZone.PUBLIC_CLOUD
    allow_sandbox_reuse: Optional[bool] = None
    calls_per_reused_sandbox: int = Field(default=10, ge=1, le=100)
    commands: List[str] = Field(default_factory=list)
    allow_providers: Optional[List[str]] = None
    deny_providers: List[str] = Field(default_factory=list)


class BatchRequest(CompatBaseModel):
    groups: List[BatchTaskGroup]
    project_id: str = "default"
    agent_id: str = "default"
    prefer_self_hosted: bool = True
    use_free_tier_first: bool = True
    max_total_cost_usd: Optional[float] = None
    idempotency_key: Optional[str] = None
    deadline_sec: Optional[int] = Field(default=None, ge=1, le=86400)
    max_retries: int = Field(default=2, ge=0, le=10)


class BatchSplitShard(CompatBaseModel):
    shard_id: str
    group_id: str
    task_type: TaskType
    provider_id: str
    invocation_mode: InvocationMode
    call_count: int
    sandboxes_needed: int
    # Packing used for warm_pool_reuse cost. Stored separately from
    # sandboxes_needed, which is capped by max_concurrent for capacity.
    calls_per_reused_sandbox: int = 1
    assigned_vcpu: int
    assigned_ram_gb: float
    assigned_gpu: Optional[str] = None
    uses_free_tier: bool = False
    raw_cost_usd: float = 0.0
    effective_cost_usd: float = 0.0
    rationale: str = ""


class BatchPlan(CompatBaseModel):
    shards: List[BatchSplitShard] = Field(default_factory=list)
    unallocated_calls: int = 0
    total_calls: int = 0
    total_sandboxes_needed: int = 0
    optimized_raw_cost_usd: float = 0.0
    optimized_effective_cost_usd: float = 0.0
    naive_single_provider_id: Optional[str] = None
    naive_single_provider_cost_usd: float = 0.0
    estimated_savings_usd: float = 0.0
    estimated_savings_pct: float = 0.0
    notes: List[str] = Field(default_factory=list)


class BatchExecutionResult(CompatBaseModel):
    job_id: Optional[str] = None
    plan: BatchPlan
    unallocated_calls: int = 0
    executed_commands: int = 0
    succeeded_commands: int = 0
    failed_commands: int = 0
    cancelled_commands: int = 0
    estimated_total_cost_usd: float = 0.0
    measured_total_cost_usd: float = 0.0
    shard_outputs: Dict[str, List[Dict[str, Any]]] = Field(default_factory=dict)


class JobRecord(CompatBaseModel):
    job_id: str
    tenant_id: str = "default"
    project_id: str = "default"
    agent_id: str = "default"
    trace_id: str = ""
    idempotency_key: Optional[str] = None
    delivery_semantics: str = "at_least_once"
    status: JobStatus = JobStatus.QUEUED
    total_tasks: int = 0
    queued_tasks: int = 0
    running_tasks: int = 0
    succeeded_tasks: int = 0
    failed_tasks: int = 0
    cancelled_tasks: int = 0
    estimated_cost_usd: float = 0.0
    measured_cost_usd: float = 0.0
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    deadline_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    plan: Optional[BatchPlan] = None


class TaskRecord(CompatBaseModel):
    task_id: str
    job_id: str
    tenant_id: str = "default"
    project_id: str = "default"
    agent_id: str = "default"
    workspace_id: str = "default"
    template_version: str = "v1"
    network_policy_version: str = "default"
    shard_id: str
    provider_id: str
    invocation_mode: InvocationMode
    command: str
    vcpu: int
    ram_gb: float
    gpu: Optional[str] = None
    image: str = "python:3.12-slim"
    avg_idle_sec: int = 0
    status: TaskStatus = TaskStatus.QUEUED
    attempt: int = 0
    max_retries: int = 2
    next_retry_at: Optional[datetime] = None
    lease_owner: Optional[str] = None
    lease_expires_at: Optional[datetime] = None
    sandbox_id: Optional[str] = None
    estimated_cost_usd: float = 0.0
    measured_cost_usd: Optional[float] = None
    cost_source: CostSource = CostSource.ESTIMATED_ONLY
    exit_code: Optional[int] = None
    failure_category: Optional[str] = None
    final_error: Optional[str] = None
    stdout: str = ""
    stderr: str = ""
    queue_wait_ms: Optional[float] = None
    startup_latency_ms: Optional[float] = None
    exec_latency_ms: Optional[float] = None
    # Persisted so execution can re-check current tenant egress for untrusted work.
    # None/missing on legacy rows: recover from job.plan shard task_type when possible.
    task_type: Optional[TaskType] = None
    untrusted_code: Optional[bool] = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class CandidateScore(CompatBaseModel):
    provider_id: str
    eligible: bool
    total_score: float = 0.0
    estimated_cost_usd: float = 0.0
    effective_cost_usd: float = 0.0
    uses_free_tier: bool = False
    is_burst: bool = False
    cold_start_ms: float = 0.0
    telemetry_sample_count: int = 0
    telemetry_confidence: float = 0.0
    observed_success_rate: Optional[float] = None
    observed_queue_wait_ms: float = 0.0
    rejection_reasons: List[str] = Field(default_factory=list)
    score_breakdown: Dict[str, float] = Field(default_factory=dict)
    # Capability scheduler: total cost for this task under the provider's billing
    # basis, the billing breakdown, startup latency and reliability used by the
    # hard filters, and which deciding facts are declared vs measured.
    total_cost_usd: Optional[float] = None
    cost_breakdown: Dict[str, Any] = Field(default_factory=dict)
    startup_latency_ms: Optional[float] = None
    reliability: Optional[float] = None
    reliability_source: str = "declared_sla"
    passed_hard_filters: bool = False
    not_selected_reason: Optional[str] = None
    capability_evidence: Dict[str, str] = Field(default_factory=dict)


class RouteDecision(CompatBaseModel):
    selected_provider: Optional[str] = None
    fallback_chain: List[str] = Field(default_factory=list)
    burst_triggered: bool = False
    burst_reason: Optional[str] = None
    candidates: List[CandidateScore] = Field(default_factory=list)
    strategy: str = "balanced"
    explanation: str = ""
    selection_rule: str = "hard_filters_then_lowest_total_cost"
    cost_duration_basis: Optional[str] = None
    excluded: Dict[str, List[str]] = Field(default_factory=dict)
    decided_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class ExecResult(CompatBaseModel):
    exit_code: int
    stdout: str
    stderr: str
    duration_ms: float
    command: str


class SandboxRecord(CompatBaseModel):
    sandbox_id: str
    tenant_id: str = "default"
    workspace_id: str = "default"
    provider_id: str
    provider_sandbox_id: str
    state: SandboxState = SandboxState.PENDING
    workload: WorkloadProfile
    vcpu: int
    ram_gb: float
    gpu: Optional[str] = None
    image: str
    isolation: IsolationLevel
    privacy_zone: PrivacyZone
    timeout_sec: int
    enforces_timeout: bool = True
    reserved_cost_usd: float = 0.0
    actual_cost_usd: float = 0.0
    cost_source: CostSource = CostSource.ESTIMATED_ONLY
    uses_free_tier: bool = False
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    expires_at: Optional[datetime] = None
    terminated_at: Optional[datetime] = None
    route_decision: Optional[RouteDecision] = None
    metadata: Dict[str, Any] = Field(default_factory=dict)


class AuditEvent(CompatBaseModel):
    event_id: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    trace_id: Optional[str] = None
    tenant_id: Optional[str] = None
    sandbox_id: Optional[str] = None
    job_id: Optional[str] = None
    provider_id: Optional[str] = None
    action: str
    status: str = "ok"
    latency_ms: Optional[float] = None
    cost_usd: Optional[float] = None
    details: Dict[str, Any] = Field(default_factory=dict)


class WorkspaceState(str, Enum):
    ACTIVE = "active"
    ARCHIVED = "archived"
    DELETED = "deleted"


class SessionState(str, Enum):
    ACTIVE = "active"
    PAUSED = "paused"
    RESUMING = "resuming"
    CLOSED = "closed"
    EXPIRED = "expired"


class PauseStrategy(str, Enum):
    NATIVE_PAUSE = "native_pause"
    SNAPSHOT_REBUILD = "snapshot_rebuild"
    KEEP_WARM = "keep_warm"


class WorkspaceRecord(CompatBaseModel):
    workspace_id: str
    tenant_id: str
    project_id: str = "default"
    name: str
    template_version: str = "v1"
    git_repo: Optional[str] = None
    git_branch: Optional[str] = None
    state: WorkspaceState = WorkspaceState.ACTIVE
    last_snapshot_id: Optional[str] = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class AgentSessionRecord(CompatBaseModel):
    session_id: str
    tenant_id: str
    project_id: str = "default"
    agent_id: str = "default"
    workspace_id: str
    provider_id: str
    sandbox_id: Optional[str] = None
    state: SessionState = SessionState.ACTIVE
    pause_strategy: Optional[PauseStrategy] = None
    vcpu: int = 2
    ram_gb: float = 4.0
    gpu: Optional[str] = None
    image: str = "python:3.12-slim"
    template_version: str = "v1"
    max_idle_sec: int = 1800
    max_duration_sec: int = 14400
    last_snapshot_id: Optional[str] = None
    # Persisted so resume/exec re-check current tenant egress. None = legacy unknown.
    task_type: Optional[TaskType] = None
    untrusted_code: Optional[bool] = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    last_activity_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    closed_at: Optional[datetime] = None


class SessionExecutionRecord(CompatBaseModel):
    execution_id: str
    session_id: str
    tenant_id: str
    command: str
    exit_code: int
    stdout: str = ""
    stderr: str = ""
    duration_ms: float = 0.0
    cost_usd: float = 0.0
    trace_id: Optional[str] = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class SnapshotRecord(CompatBaseModel):
    snapshot_id: str
    tenant_id: str
    workspace_id: str
    session_id: Optional[str] = None
    provider_id: str
    provider_snapshot_id: str
    support_level: str = "boxrouter_managed"  # native | boxrouter_managed | simulated
    region: str = "local"
    image: str = "python:3.12-slim"
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class ArtifactRecord(CompatBaseModel):
    artifact_id: str
    tenant_id: str
    workspace_id: str
    session_id: str
    name: str
    remote_path: str
    size_bytes: int
    sha256: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class NoEligibleProviderError(RuntimeError):
    """Raised when no provider satisfies the workload constraints or all failovers fail."""

    def __init__(self, message: str, decision: Optional[RouteDecision] = None) -> None:
        super().__init__(message)
        self.decision = decision
