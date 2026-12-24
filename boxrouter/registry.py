from __future__ import annotations

import os
import shutil
import subprocess
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
import yaml

from boxrouter.governance import GovernanceStore
from boxrouter.models import IsolationLevel, ProviderRuntimeState, ProviderSpec

# Source checkout / container layout keeps the editable catalog in <repo>/config/.
# Installed wheels ship a copy inside the package (boxrouter/providers.yaml).
_REPO_CATALOG_PATH = Path(__file__).resolve().parent.parent / "config" / "providers.yaml"
_PACKAGED_CATALOG_PATH = Path(__file__).resolve().parent / "providers.yaml"
_PACKAGED_CAPABILITIES_PATH = Path(__file__).resolve().parent / "provider_capabilities.yaml"
DEFAULT_CATALOG_PATH = _REPO_CATALOG_PATH if _REPO_CATALOG_PATH.exists() else _PACKAGED_CATALOG_PATH


def load_capability_profiles(catalog_path: Optional[Path] = None) -> Dict[str, Dict[str, Any]]:
    """Load sourced execution-difference profiles keyed by provider id.

    Looks for provider_capabilities.yaml next to the provider catalog first, then
    the copy shipped inside the package. Returns {} when neither exists.
    """
    candidates = []
    if catalog_path is not None:
        candidates.append(Path(catalog_path).resolve().parent / "provider_capabilities.yaml")
    candidates.append(_PACKAGED_CAPABILITIES_PATH)
    for cand in candidates:
        if cand.exists():
            raw = yaml.safe_load(cand.read_text(encoding="utf-8")) or {}
            profiles = dict(raw.get("providers", {}) or {})
            sources = raw.get("sources", {}) or {}
            for prof in profiles.values():
                if isinstance(prof, dict):
                    prof.setdefault("_sources", sources)
            return profiles
    return {}


class ProviderRegistry:
    """
    Capability & Environment Registry (v0.4).

    Keeps static provider metadata while delegating live capacity reservations
    and free-credit accounting to the shared transactional GovernanceStore.
    Enforces truthful isolation (simulated/local adapters never claim microVM).
    """

    def __init__(
        self,
        catalog_path: Optional[Path] = None,
        providers: Optional[List[ProviderSpec]] = None,
        store: Optional[GovernanceStore] = None,
        owner_id: str = "worker-main",
        allow_simulated_cloud: bool = False,
        circuit_breaker_threshold: int = 3,
        circuit_breaker_cooldown_sec: int = 60,
    ) -> None:
        self._lock = threading.RLock()
        self._specs: Dict[str, ProviderSpec] = {}
        self._states: Dict[str, ProviderRuntimeState] = {}
        self._store = store
        self._owner_id = owner_id
        self._allow_simulated_cloud = allow_simulated_cloud
        self._cb_threshold = circuit_breaker_threshold
        # Cached runtime probe for docker adapters: (checked_at_monotonic, available)
        self._docker_probe: Optional[tuple[float, bool]] = None
        self._docker_probe_ttl_sec = 30.0
        self._cb_cooldown_sec = circuit_breaker_cooldown_sec

        if providers is not None:
            for spec in providers:
                self.register(spec)
        else:
            path = catalog_path or DEFAULT_CATALOG_PATH
            if not path.exists():
                raise FileNotFoundError(f"Provider catalog not found: {path}")
            self.load_yaml(path)

    def attach_store(self, store: GovernanceStore) -> None:
        with self._lock:
            self._store = store

    def load_yaml(self, path: Path) -> None:
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        profiles = load_capability_profiles(path)
        for item in raw.get("providers", []):
            spec = ProviderSpec(**item)
            if spec.id in profiles and not spec.execution_profile:
                spec.execution_profile = profiles[spec.id]
            self.register(spec)

    def apply_overrides(self, overrides: Dict[str, Dict[str, Any]]) -> None:
        with self._lock:
            for provider_id, patch in overrides.items():
                if provider_id not in self._specs:
                    continue
                current = self._specs[provider_id].model_dump()
                self._deep_merge(current, patch)
                self._specs[provider_id] = ProviderSpec(**current)

    @staticmethod
    def _deep_merge(base: Dict[str, Any], patch: Dict[str, Any]) -> None:
        for k, v in patch.items():
            if isinstance(v, dict) and isinstance(base.get(k), dict):
                ProviderRegistry._deep_merge(base[k], v)
            else:
                base[k] = v

    def register(self, spec: ProviderSpec) -> None:
        with self._lock:
            # Truthful simulation marking: cloud provider without key in simulation mode is flagged simulation=True
            if spec.api_key_env and not os.environ.get(spec.api_key_env) and self._allow_simulated_cloud:
                spec = spec.model_copy(deep=True)
                spec.simulation = True
            self._specs[spec.id] = spec
            if spec.id not in self._states:
                self._states[spec.id] = ProviderRuntimeState(provider_id=spec.id)

    def get_spec(self, provider_id: str) -> ProviderSpec:
        with self._lock:
            spec = self._specs[provider_id]
            # Dynamically reflect whether credentials exist when simulation is enabled
            if spec.api_key_env and not os.environ.get(spec.api_key_env) and self._allow_simulated_cloud:
                if not spec.simulation:
                    spec = spec.model_copy(deep=True)
                    spec.simulation = True
            elif spec.api_key_env and os.environ.get(spec.api_key_env):
                if spec.simulation:
                    spec = spec.model_copy(deep=True)
                    spec.simulation = False
            return spec

    def get_state(self, provider_id: str) -> ProviderRuntimeState:
        with self._lock:
            st = self._states[provider_id].model_copy(deep=True)
            if self._store is not None:
                st.active_sandboxes = self._store.count_active_leases(provider_id)
                res, spent = self._store.get_reserved_and_spent_credit(provider_id)
                st.reserved_credit_usd = res
                st.spent_credit_usd = spent
            return st

    def list_specs(self, enabled_only: bool = False) -> List[ProviderSpec]:
        with self._lock:
            ids = list(self._specs.keys())
            specs = [self.get_spec(pid) for pid in ids]
            if enabled_only:
                specs = [s for s in specs if s.enabled]
            return specs

    def docker_runtime_available(self) -> bool:
        """Return whether the local Docker CLI and daemon are usable (cached briefly).

        docker_local is enabled in the default catalog, but on hosts without a
        working Docker daemon every spawn fails. Reporting it unavailable keeps the
        router from selecting it (or listing it as a fallback) when it cannot run.
        """
        now = time.monotonic()
        with self._lock:
            cached = self._docker_probe
            if cached is not None and now - cached[0] < self._docker_probe_ttl_sec:
                return cached[1]
        ok = False
        if shutil.which("docker"):
            try:
                proc = subprocess.run(["docker", "info"], capture_output=True, text=True, timeout=5)
                ok = proc.returncode == 0
            except (OSError, subprocess.SubprocessError):
                ok = False
        with self._lock:
            self._docker_probe = (now, ok)
        return ok

    def is_available(self, provider_id: str) -> bool:
        with self._lock:
            spec = self._specs.get(provider_id)
            state = self._states.get(provider_id)
            if not spec or not spec.enabled or not state:
                return False
            needs_docker_probe = spec.adapter == "docker"
        if needs_docker_probe and not self.docker_runtime_available():
            return False
        with self._lock:
            spec = self._specs.get(provider_id)
            state = self._states.get(provider_id)
            if not spec or not spec.enabled or not state:
                return False
            if self._store is not None:
                shared = self._store.get_provider_health(provider_id)
                if shared is not None:
                    open_until = (
                        datetime.fromisoformat(shared["circuit_open_until"])
                        if shared["circuit_open_until"]
                        else None
                    )
                    if open_until is not None:
                        if datetime.now(timezone.utc) < open_until:
                            return False
                        self._store.set_provider_health(provider_id, True, 0, None, None)
                        return True
                    return bool(shared["healthy"])
            if state.circuit_open_until is not None:
                if datetime.now(timezone.utc) < state.circuit_open_until:
                    return False
                state.circuit_open_until = None
                state.consecutive_failures = 0
                state.healthy = True
            return state.healthy

    def has_credentials(self, provider_id: str) -> bool:
        spec = self.get_spec(provider_id)
        if not spec.api_key_env:
            return True
        return bool(os.environ.get(spec.api_key_env))

    def available_free_credit_usd(self, provider_id: str) -> float:
        spec = self.get_spec(provider_id)
        if spec.free_tier.kind == "unlimited_local":
            return float("inf")
        if spec.free_tier.kind in ("monthly_credit", "one_time_credit"):
            st = self.get_state(provider_id)
            avail = spec.free_tier.remaining_usd - st.reserved_credit_usd - st.spent_credit_usd
            return max(0.0, round(avail, 6))
        return 0.0

    def reserve_capacity(
        self,
        provider_id: str,
        estimated_cost_usd: float,
        use_free_tier: bool,
        ttl_sec: int = 300,
    ) -> Optional[str]:
        """Atomically acquire a capacity lease via shared store (returns lease_id or None)."""
        spec = self.get_spec(provider_id)
        if self._store is not None:
            free_total = (
                float("inf")
                if spec.free_tier.kind == "unlimited_local"
                else spec.free_tier.remaining_usd
            )
            return self._store.acquire_provider_lease(
                provider_id=provider_id,
                owner_id=self._owner_id,
                max_concurrent=spec.limits.max_concurrent,
                estimated_cost_usd=estimated_cost_usd,
                use_free_tier=use_free_tier,
                free_credit_total_usd=free_total,
                max_free_concurrent=spec.free_tier.max_free_concurrent,
                ttl_sec=ttl_sec,
            )

        # Fallback if no store attached
        with self._lock:
            state = self._states[provider_id]
            if state.active_sandboxes >= spec.limits.max_concurrent:
                return None
            state.active_sandboxes += 1
            return f"mem_lease_{provider_id}_{state.active_sandboxes}"

    def release_capacity(
        self,
        provider_id: str,
        reserved_cost_usd: float,
        actual_cost_usd: float,
        used_free_tier: bool,
        lease_id: Optional[str] = None,
        sandbox_id: Optional[str] = None,
    ) -> None:
        if self._store is not None:
            self._store.release_provider_lease(
                lease_id=lease_id,
                sandbox_id=sandbox_id,
                provider_id=provider_id,
                actual_cost_usd=actual_cost_usd,
                used_free_tier=used_free_tier,
            )
            return
        with self._lock:
            state = self._states.get(provider_id)
            if state:
                state.active_sandboxes = max(0, state.active_sandboxes - 1)

    def record_success(self, provider_id: str, cold_start_ms: Optional[float] = None) -> None:
        with self._lock:
            state = self._states.get(provider_id)
            if not state:
                return
            state.consecutive_failures = 0
            state.healthy = True
            state.circuit_open_until = None
            state.last_error = None
            if self._store is not None:
                self._store.set_provider_health(provider_id, True, 0, None, None)
            if cold_start_ms is not None:
                if state.observed_cold_start_ms is None:
                    state.observed_cold_start_ms = cold_start_ms
                else:
                    state.observed_cold_start_ms = round(0.7 * state.observed_cold_start_ms + 0.3 * cold_start_ms, 2)

    def record_failure(self, provider_id: str, error: str) -> None:
        with self._lock:
            state = self._states.get(provider_id)
            if not state:
                return
            if self._store is not None:
                shared = self._store.get_provider_health(provider_id)
                fails = (int(shared["consecutive_failures"]) if shared else 0) + 1
                healthy = fails < self._cb_threshold
                open_until = (
                    datetime.now(timezone.utc) + timedelta(seconds=self._cb_cooldown_sec)
                    if not healthy
                    else None
                )
                self._store.set_provider_health(provider_id, healthy, fails, open_until, error)
                state.consecutive_failures = fails
                state.healthy = healthy
                state.circuit_open_until = open_until
                state.last_error = error
                return
            state.consecutive_failures += 1
            state.last_error = error
            if state.consecutive_failures >= self._cb_threshold:
                state.healthy = False
                state.circuit_open_until = datetime.now(timezone.utc) + timedelta(seconds=self._cb_cooldown_sec)

    def snapshot_status(self) -> List[Dict[str, Any]]:
        out = []
        for spec in self.list_specs():
            st = self.get_state(spec.id)
            out.append({
                "id": spec.id,
                "name": spec.name,
                "tier": spec.tier.value,
                    "maturity_tier": spec.maturity_tier.value,
                "adapter": spec.adapter,
                "enabled": spec.enabled,
                "simulation": spec.simulation,
                "healthy": self.is_available(spec.id),
                "declared_isolation": spec.isolation.value,
                "effective_isolation": spec.effective_isolation().value,
                "active_sandboxes": st.active_sandboxes,
                "max_concurrent": spec.limits.max_concurrent,
                "cold_start_ms": st.observed_cold_start_ms or spec.hardware.cold_start_ms,
                "capabilities": spec.capabilities.model_dump(),
                "free_tier_kind": spec.free_tier.kind,
                "free_credit_available_usd": (
                    "unlimited" if spec.free_tier.kind == "unlimited_local"
                    else self.available_free_credit_usd(spec.id)
                ),
                "credentials_configured": self.has_credentials(spec.id),
            })
        return out
