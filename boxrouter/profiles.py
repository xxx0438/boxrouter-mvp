from __future__ import annotations

from datetime import datetime, timezone
import json
from typing import Any, Dict, List, Optional, TYPE_CHECKING

from pydantic import Field

from boxrouter.models import (
    CompatBaseModel,
    IsolationLevel,
    PrivacyZone,
    ProviderSpec,
    SandboxRequest,
)
from boxrouter.policy import EgressMode, EgressPolicy

if TYPE_CHECKING:
    from boxrouter.client import BoxRouter


class EnvironmentProfile(CompatBaseModel):
    """Declarative Environment Contract (OS + image + runtime + tools + hardware + network + persistence + security)."""

    profile_id: str
    name: str
    version: str = "v1"
    tenant_id: str = "default"
    description: str = ""
    os: str = "linux"
    base_image: str = "python:3.12-slim"
    runtime: str = "python:3.12"
    tools: List[str] = Field(default_factory=list)
    vcpu: int = Field(default=2, ge=1, le=64)
    ram_gb: float = Field(default=4.0, ge=0.5, le=256.0)
    gpu: Optional[str] = None
    timeout_sec: int = Field(default=600, ge=10, le=86400)
    min_isolation: IsolationLevel = IsolationLevel.PROCESS
    untrusted_code: bool = False
    privacy_zone: PrivacyZone = PrivacyZone.PUBLIC_CLOUD
    required_regions: Optional[List[str]] = None
    required_capabilities: List[str] = Field(default_factory=list)
    require_filesystem_persistence: bool = False
    require_memory_preserving_resume: bool = False
    require_memory_snapshot: bool = False
    require_measured_capabilities: bool = False
    required_failure_recovery: Optional[str] = None
    max_startup_latency_ms: Optional[float] = Field(default=None, ge=0)
    min_reliability: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    max_cost_usd: Optional[float] = Field(default=None, ge=0)
    expected_duration_sec: Optional[float] = Field(default=None, gt=0)
    egress_mode: Optional[EgressMode] = None
    env_vars: Dict[str, str] = Field(default_factory=dict)
    secret_refs: List[str] = Field(default_factory=list)
    provider_templates: Dict[str, Dict[str, Any]] = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class CompiledProviderConfig(CompatBaseModel):
    """Result of compiling an EnvironmentProfile against a specific provider."""

    profile_id: str
    profile_version: str
    provider_id: str
    adapter: str
    compatible: bool
    incompatibility_reasons: List[str] = Field(default_factory=list)
    native_config: Dict[str, Any] = Field(default_factory=dict)
    evidence: Dict[str, str] = Field(default_factory=dict)


class EnvironmentProfileManager:
    """Persists Environment Contracts, compiles provider-native configs, and runs conformance checks."""

    def __init__(self, router: "BoxRouter") -> None:
        self._router = router
        self._init_table()

    def _init_table(self) -> None:
        with self._router.store._lock, self._router.store._conn.schema_guard():
            self._router.store._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS environment_profiles (
                    tenant_id TEXT NOT NULL,
                    profile_id TEXT NOT NULL,
                    version TEXT NOT NULL,
                    profile_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, profile_id)
                )
                """
            )

    def save_profile(self, tenant_id: str, profile: EnvironmentProfile) -> EnvironmentProfile:
        now = datetime.now(timezone.utc)
        existing = self.get_profile(tenant_id, profile.profile_id)
        saved = profile.model_copy(
            update={
                "tenant_id": tenant_id,
                "created_at": existing.created_at if existing else now,
                "updated_at": now,
            }
        )
        with self._router.store._lock:
            self._router.store._conn.execute(
                """
                INSERT INTO environment_profiles (tenant_id, profile_id, version, profile_json, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(tenant_id, profile_id) DO UPDATE SET
                    version = excluded.version,
                    profile_json = excluded.profile_json,
                    updated_at = excluded.updated_at
                """,
                (tenant_id, saved.profile_id, saved.version, saved.model_dump_json(), now.isoformat()),
            )
        self._router.store.log_event(
            action="profile_saved",
            tenant_id=tenant_id,
            details={
                "profile_id": saved.profile_id,
                "version": saved.version,
                "os": saved.os,
                "base_image": saved.base_image,
                "min_isolation": saved.min_isolation.value,
                "untrusted_code": saved.untrusted_code,
            },
        )
        return saved

    def get_profile(self, tenant_id: str, profile_id: str) -> Optional[EnvironmentProfile]:
        with self._router.store._lock:
            row = self._router.store._conn.execute(
                "SELECT profile_json FROM environment_profiles WHERE tenant_id = ? AND profile_id = ?",
                (tenant_id, profile_id),
            ).fetchone()
        if not row:
            return None
        return EnvironmentProfile.model_validate_json(row["profile_json"])

    def list_profiles(self, tenant_id: str) -> List[EnvironmentProfile]:
        with self._router.store._lock:
            rows = self._router.store._conn.execute(
                "SELECT profile_json FROM environment_profiles WHERE tenant_id = ? ORDER BY profile_id ASC",
                (tenant_id,),
            ).fetchall()
        return [EnvironmentProfile.model_validate_json(r["profile_json"]) for r in rows]

    def delete_profile(self, tenant_id: str, profile_id: str) -> bool:
        with self._router.store._lock:
            cur = self._router.store._conn.execute(
                "DELETE FROM environment_profiles WHERE tenant_id = ? AND profile_id = ?",
                (tenant_id, profile_id),
            )
        if cur.rowcount > 0:
            self._router.store.log_event(
                action="profile_deleted",
                tenant_id=tenant_id,
                details={"profile_id": profile_id},
            )
            return True
        return False

    def to_sandbox_request(
        self,
        profile: EnvironmentProfile,
        overrides: Optional[Dict[str, Any]] = None,
    ) -> SandboxRequest:
        """Translate an EnvironmentProfile into a SandboxRequest, optionally applying overrides."""
        meta = {
            "profile_id": profile.profile_id,
            "profile_version": profile.version,
            "runtime": profile.runtime,
            "tools": list(profile.tools),
        }
        if profile.provider_templates:
            # Keep templates namespaced by provider. Flattening them let one
            # provider's image overwrite another's, and spawn never applied the
            # compiled image. The selected provider's template is applied at spawn.
            meta["profile_provider_templates"] = {
                str(pid): dict(tmpl) for pid, tmpl in profile.provider_templates.items() if isinstance(tmpl, dict)
            }
            # Backward-compatible E2B template key only when that provider declared it.
            e2b_tmpl = meta["profile_provider_templates"].get("e2b") or {}
            if isinstance(e2b_tmpl, dict) and isinstance(e2b_tmpl.get("e2b_template"), str):
                meta["e2b_template"] = e2b_tmpl["e2b_template"]
        if profile.egress_mode is not None:
            meta["profile_egress_mode"] = profile.egress_mode.value
        payload: Dict[str, Any] = {
            "os": profile.os,
            "image": profile.base_image,
            "vcpu": profile.vcpu,
            "ram_gb": profile.ram_gb,
            "gpu": profile.gpu,
            "timeout_sec": profile.timeout_sec,
            "min_isolation": profile.min_isolation,
            "untrusted_code": profile.untrusted_code,
            "privacy_zone": profile.privacy_zone,
            "required_regions": list(profile.required_regions) if profile.required_regions is not None else None,
            "required_capabilities": list(profile.required_capabilities),
            "require_filesystem_persistence": profile.require_filesystem_persistence,
            "require_memory_preserving_resume": profile.require_memory_preserving_resume,
            # SandboxRequest names this require_snapshot_memory; the profile's own
            # name was silently ignored by pydantic before.
            "require_snapshot_memory": profile.require_memory_snapshot,
            "require_measured_capabilities": profile.require_measured_capabilities,
            "required_failure_recovery": profile.required_failure_recovery,
            "max_startup_latency_ms": profile.max_startup_latency_ms,
            "min_reliability": profile.min_reliability,
            "max_cost_usd": profile.max_cost_usd,
            "expected_duration_sec": profile.expected_duration_sec,
            "env_vars": dict(profile.env_vars),
            "secret_refs": list(profile.secret_refs),
            "template_version": profile.version,
            "metadata": meta,
        }
        if overrides:
            extra_meta = overrides.get("metadata")
            merged_overrides = dict(overrides)
            if "require_memory_snapshot" in merged_overrides:
                alias = merged_overrides.pop("require_memory_snapshot")
                merged_overrides.setdefault("require_snapshot_memory", alias)
            if isinstance(extra_meta, dict):
                merged_overrides["metadata"] = {**meta, **extra_meta}
            payload.update(merged_overrides)
        return SandboxRequest(**payload)

    @staticmethod
    def _build_native_config(profile: EnvironmentProfile, spec: ProviderSpec) -> Dict[str, Any]:
        """Compile an EnvironmentProfile into provider-native configuration fields."""
        provider_override = dict(profile.provider_templates.get(spec.id, {}) or {})
        base: Dict[str, Any] = {
            "provider_id": spec.id,
            "adapter": spec.adapter,
            "os": profile.os,
            "runtime": profile.runtime,
            "tools": list(profile.tools),
            "vcpu": profile.vcpu,
            "ram_gb": profile.ram_gb,
            "timeout_sec": profile.timeout_sec,
            "isolation": spec.effective_isolation().value,
            "region": spec.region,
        }
        if profile.gpu:
            base["gpu"] = profile.gpu
        if spec.adapter == "e2b":
            base["e2b_template"] = provider_override.get("e2b_template", "base")
            base["envs"] = dict(profile.env_vars)
        elif spec.adapter == "daytona":
            base["image"] = provider_override.get("image", profile.base_image)
            base["language"] = provider_override.get("language", profile.runtime.split(":")[0])
            base["env_vars"] = dict(profile.env_vars)
        elif spec.adapter == "modal":
            base["image"] = provider_override.get("image", profile.base_image)
            base["cpu"] = profile.vcpu / 2.0  # Modal physical cores (2 vCPU each)
            base["memory_mb"] = int(profile.ram_gb * 1024)
            base["env_vars"] = dict(profile.env_vars)
        elif spec.adapter == "docker":
            base["docker_image"] = provider_override.get("image", profile.base_image)
            base["cpus"] = str(profile.vcpu)
            base["memory"] = f"{int(profile.ram_gb * 1024)}m"
            base["env_vars"] = dict(profile.env_vars)
        else:
            base["image"] = profile.base_image
            base["env_vars"] = dict(profile.env_vars)
        if provider_override:
            base["provider_overrides"] = provider_override
        return base

    def compile_for_provider(
        self,
        profile: EnvironmentProfile,
        provider_id: str,
        tenant_id: str = "default",
    ) -> CompiledProviderConfig:
        """Compile profile against one provider, checking both router hard filters and tenant/egress policy."""
        spec = self._router.registry.get_spec(provider_id)
        req = self.to_sandbox_request(profile)
        # Profile egress is carried on the request and may only tighten tenant egress.
        egress_override = None

        # Check tenant policy & deny-all egress first
        pol_decision = self._router.policy.evaluate(
            tenant_id=tenant_id, request=req, egress_override=egress_override
        )
        reasons: List[str] = list(pol_decision.denial_reasons)
        if provider_id in pol_decision.rejected_providers:
            for r in pol_decision.rejected_providers[provider_id]:
                if r not in reasons:
                    reasons.append(r)

        # Check WorkloadAwareRouter hard filters for this specific provider
        duration_sec, duration_basis = self._router.router._cost_duration(req)
        cand, _ = self._router.router._evaluate_candidate(spec, req, duration_sec, duration_basis)
        for r in cand.rejection_reasons:
            if r not in reasons:
                reasons.append(r)

        compatible = len(reasons) == 0
        return CompiledProviderConfig(
            profile_id=profile.profile_id,
            profile_version=profile.version,
            provider_id=provider_id,
            adapter=spec.adapter,
            compatible=compatible,
            incompatibility_reasons=reasons,
            native_config=self._build_native_config(profile, spec),
            evidence=dict(cand.capability_evidence),
        )

    def compile_all(
        self,
        profile: EnvironmentProfile,
        tenant_id: str = "default",
        provider_ids: Optional[List[str]] = None,
    ) -> List[CompiledProviderConfig]:
        specs = self._router.registry.list_specs(enabled_only=False)
        target_ids = provider_ids if provider_ids is not None else [s.id for s in specs]
        return [self.compile_for_provider(profile, pid, tenant_id=tenant_id) for pid in target_ids]

    def check_conformance(
        self,
        profile: EnvironmentProfile,
        provider_id: str,
        tenant_id: str = "default",
    ) -> Dict[str, Any]:
        """Run a truthful conformance check for (profile, provider_id).

        - If the provider fails hard/policy constraints: returns status='incompatible'.
        - If the provider is a cloud adapter without live credentials (neither tenant BYOK nor env var):
          returns status='skipped_unconfigured' (never simulates or fakes cloud conformance).
        - Otherwise provisions a short-lived sandbox, verifies command execution and requested tools,
          and terminates the sandbox cleanly.
        """
        compiled = self.compile_for_provider(profile, provider_id, tenant_id=tenant_id)
        if not compiled.compatible:
            return {
                "profile_id": profile.profile_id,
                "provider_id": provider_id,
                "status": "incompatible",
                "passed": False,
                "reasons": compiled.incompatibility_reasons,
                "checks": {},
            }

        adapter = self._router._adapters.get(provider_id)
        spec = self._router.registry.get_spec(provider_id)
        if adapter is None:
            return {
                "profile_id": profile.profile_id,
                "provider_id": provider_id,
                "status": "skipped_unconfigured",
                "passed": False,
                "reasons": ["adapter_not_registered"],
                "checks": {},
            }

        # Honest gate for cloud adapters: do not run simulated conformance
        from boxrouter.adapters.cloud import BaseCloudAdapter

        if isinstance(adapter, BaseCloudAdapter):
            has_byok = self._router.vault.resolve_provider_credentials(tenant_id, provider_id) is not None
            has_env = bool(adapter.api_key)
            if not (has_byok or has_env):
                return {
                    "profile_id": profile.profile_id,
                    "provider_id": provider_id,
                    "status": "skipped_unconfigured",
                    "passed": False,
                    "reasons": [f"missing_live_credentials({spec.api_key_env or provider_id})"],
                    "checks": {},
                }

        req = self.to_sandbox_request(profile, overrides={"allow_providers": [provider_id], "timeout_sec": min(profile.timeout_sec, 60)})
        checks: Dict[str, Any] = {}
        sbx = None
        try:
            sbx = self._router.spawn(req, tenant_id=tenant_id)
            echo_res = sbx.exec("echo boxrouter_conformance_ok", timeout_sec=15)
            checks["exec_echo"] = echo_res.exit_code == 0 and "boxrouter_conformance_ok" in echo_res.stdout
            if profile.tools:
                tool_results: Dict[str, bool] = {}
                for tool in profile.tools:
                    # Only check safe alphanumeric/dash/underscore binary names
                    safe_tool = "".join(ch for ch in tool if ch.isalnum() or ch in ("-", "_", "."))
                    if not safe_tool:
                        tool_results[tool] = False
                        continue
                    r = sbx.exec(f"command -v {safe_tool} >/dev/null 2>&1", timeout_sec=10)
                    tool_results[tool] = r.exit_code == 0
                checks["tools"] = tool_results
            passed = bool(checks.get("exec_echo")) and all(checks.get("tools", {}).values())
            return {
                "profile_id": profile.profile_id,
                "provider_id": provider_id,
                "status": "passed" if passed else "failed",
                "passed": passed,
                "reasons": [] if passed else ["conformance_check_failed"],
                "checks": checks,
            }
        except Exception as exc:
            return {
                "profile_id": profile.profile_id,
                "provider_id": provider_id,
                "status": "error",
                "passed": False,
                "reasons": [str(exc)],
                "checks": checks,
            }
        finally:
            if sbx is not None:
                try:
                    sbx.terminate(reason="conformance_check_done")
                except Exception:
                    pass

def apply_selected_provider_template(request: SandboxRequest, provider_id: str, adapter: str) -> SandboxRequest:
    """Apply only the selected provider's environment-contract template.

    Does not copy another provider's image or template onto this provider.
    """
    templates = (request.metadata or {}).get("profile_provider_templates")
    if not isinstance(templates, dict):
        return request
    tmpl = templates.get(provider_id)
    if not isinstance(tmpl, dict):
        tmpl = templates.get(adapter)
    if not isinstance(tmpl, dict):
        return request
    out = request.model_copy(deep=True)
    image = tmpl.get("image") or tmpl.get("docker_image")
    if isinstance(image, str) and image.strip():
        out.image = image.strip()
    template = tmpl.get("e2b_template")
    if adapter == "e2b" and not isinstance(template, str):
        template = tmpl.get("template")
    if adapter == "e2b" and isinstance(template, str) and template.strip():
        meta = dict(out.metadata or {})
        meta["e2b_template"] = template.strip()
        out.metadata = meta
    return out

