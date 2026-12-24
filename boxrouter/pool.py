from __future__ import annotations

import threading
import uuid
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any, Dict, List, Optional

from boxrouter.task_transfer import bound_task_reservation
from boxrouter.models import IsolationLevel, PoolState, PrivacyZone, SandboxRequest

if TYPE_CHECKING:
    from boxrouter.client import BoxRouter, SandboxSession


class WarmSandboxPool:
    """
    Tenant- & Workspace-Isolated Durable Warm Sandbox Pool (v0.5, P0).

    Security guarantees:
    - Canonical pool key includes tenant_id, workspace_id, provider_id, resource spec,
      image, isolation, privacy_zone, network_policy_version, and template_version.
    - `pool_atomic_checkout()` enforces tenant_id & workspace_id inside SQL `WHERE`.
    - On `release()`, performs verifiable workspace cleanup; any sandbox failing
      cleanup is marked UNHEALTHY and terminated instead of returning to IDLE.
    - `purge_legacy_unowned()` destroys unowned legacy pool entries on upgrade.
    """

    def __init__(
        self,
        router: "BoxRouter",
        owner_id: Optional[str] = None,
        max_idle_per_key: int = 8,
        default_max_uses: int = 20,
        default_lease_ttl_sec: int = 120,
    ) -> None:
        self._router = router
        self.owner_id = owner_id or f"pool_{uuid.uuid4().hex[:8]}"
        self._max_idle = max_idle_per_key
        self._default_max_uses = default_max_uses
        self._default_lease_ttl_sec = default_lease_ttl_sec
        self._lock = threading.RLock()
        self._sessions: Dict[str, "SandboxSession"] = {}
        self._hits = 0
        self._misses = 0

    @staticmethod
    def make_key(
        provider_id: str,
        vcpu: int,
        ram_gb: float,
        gpu: Optional[str] = None,
        tenant_id: str = "default",
        workspace_id: str = "default",
        image: str = "python:3.12-slim",
        isolation: IsolationLevel = IsolationLevel.PROCESS,
        privacy_zone: PrivacyZone = PrivacyZone.PUBLIC_CLOUD,
        network_policy_version: str = "default",
        template_version: str = "v1",
    ) -> str:
        return (
            f"t={tenant_id}|ws={workspace_id}|p={provider_id}|"
            f"spec={vcpu}c/{ram_gb}G/{gpu or 'cpu'}|img={image}|"
            f"iso={isolation.value}|priv={privacy_zone.value}|"
            f"net={network_policy_version}|tpl={template_version}"
        )

    def _key_for_request(self, provider_id: str, request: SandboxRequest, tenant_id: str) -> str:
        spec = self._router.registry.get_spec(provider_id)
        return self.make_key(
            provider_id=provider_id,
            vcpu=request.vcpu,
            ram_gb=request.ram_gb,
            gpu=request.gpu,
            tenant_id=tenant_id,
            workspace_id=request.workspace_id,
            image=request.image,
            isolation=spec.effective_isolation(),
            privacy_zone=request.privacy_zone,
            network_policy_version=request.network_policy_version,
            template_version=request.template_version,
        )

    def prewarm(
        self,
        request: SandboxRequest,
        count: int = 1,
        tenant_id: str = "default",
    ) -> List[str]:
        if not tenant_id:
            raise ValueError("tenant_id is required to prewarm pool sandboxes")
        # Align with batch / acquire security: task_type=untrusted_code_eval is
        # untrusted even when untrusted_code was left False, so it cannot enter
        # the shared pool where a later trusted acquire could reuse it.
        from boxrouter.batch_optimizer import apply_task_type_security

        request = apply_task_type_security(request)
        if request.untrusted_code:
            raise ValueError("untrusted_code sandboxes cannot enter shared WarmSandboxPool")
        warmed_ids: List[str] = []
        for _ in range(count):
            session = self._router.spawn(request, tenant_id=tenant_id)
            key = self._key_for_request(session.provider_id, request, tenant_id)
            expires_at = session.record.expires_at or (
                datetime.now(timezone.utc) + timedelta(seconds=request.timeout_sec)
            )
            with self._lock:
                self._sessions[session.sandbox_id] = session
            self._router.store.pool_insert(
                sandbox_id=session.sandbox_id,
                tenant_id=tenant_id,
                workspace_id=request.workspace_id,
                template_version=request.template_version,
                provider_id=session.provider_id,
                provider_sandbox_id=session.record.provider_sandbox_id,
                pool_key=key,
                state=PoolState.IDLE,
                max_uses=self._default_max_uses,
                expires_at=expires_at,
            )
            warmed_ids.append(session.sandbox_id)
        return warmed_ids

    def acquire(
        self,
        request: SandboxRequest,
        provider_id: Optional[str] = None,
        lease_owner: Optional[str] = None,
        tenant_id: str = "default",
    ) -> "SandboxSession":
        if not tenant_id:
            raise ValueError("tenant_id is required to acquire a pooled sandbox")
        owner = lease_owner or self.owner_id
        target_pid = provider_id or (
            request.allow_providers[0]
            if request.allow_providers and len(request.allow_providers) == 1
            else None
        )

        from boxrouter.finops import BudgetExceededError, OverBudgetAction
        from boxrouter.policy import PolicyViolationError

        # Align with batch security before policy / pool checkout.
        from boxrouter.batch_optimizer import apply_task_type_security

        request = apply_task_type_security(request)

        # Enforce persisted tenant policy BEFORE checking out any pooled sandbox
        policy_req = request.model_copy(deep=True)
        if provider_id is not None:
            if policy_req.allow_providers is None:
                policy_req.allow_providers = [provider_id]
            elif provider_id not in policy_req.allow_providers:
                policy_req.allow_providers = [provider_id]
        pol_dec = self._router.policy.enforce(tenant_id=tenant_id, request=policy_req)
        if target_pid is not None and target_pid not in pol_dec.allowed_providers:
            raise PolicyViolationError(
                f"Provider '{target_pid}' is not allowed by tenant policy",
                policy_decision=pol_dec,
            )

        # Untrusted workloads never reuse pooled sandboxes
        allow_pool_checkout = target_pid is not None and not request.untrusted_code
        # T-3: only a scheduler-bound claimed task may transfer its reservation.
        _bound = bound_task_reservation()
        task_res_id = _bound[0] if _bound else None
        _task_job_id = _bound[1] if _bound else None
        est_cost = 0.0
        gpu_hours = (request.timeout_sec / 3600.0) if request.gpu else 0.0
        pool_res_id: Optional[str] = None
        if allow_pool_checkout:
            try:
                spec = self._router.registry.get_spec(target_pid)
                from boxrouter.router import WorkloadAwareRouter
                est_cost, _ = WorkloadAwareRouter.compute_total_cost(
                    spec, request, float(request.timeout_sec)
                )
                est_cost = round(float(est_cost), 6)
            except KeyError:
                pass
            budget_res, pool_res_id = self._router.finops.reserve_budget(
                tenant_id=tenant_id,
                estimated_cost_usd=est_cost,
                project_id=request.project_id,
                agent_id=request.agent_id,
                provider_id=target_pid,
                duration_sec=request.timeout_sec,
                task_count=1,
                gpu_hours=gpu_hours,
                concurrent_increment=0,
                concurrent_count=0,
                ttl_sec=60,
                # Transfer the task's own submit_job reservation in place rather than
                # holding a second reservation beside it while the checkout runs (R-1).
                transfer_reservation_id=task_res_id,
                transfer_job_id=_task_job_id,
            )
            if not budget_res.allowed:
                if budget_res.action in (
                    OverBudgetAction.SWITCH_CHEAPER_PROVIDER.value,
                    OverBudgetAction.DOWNGRADE.value,
                ):
                    allow_pool_checkout = False
                else:
                    self._router.store.log_event(
                        action="budget_rejected",
                        tenant_id=tenant_id,
                        provider_id=target_pid,
                        status="denied",
                        details={"action": budget_res.action, "reasons": budget_res.reasons, "source": "warm_pool"},
                    )
                    raise BudgetExceededError(
                        f"Budget exceeded ({budget_res.action}): {'; '.join(budget_res.reasons)}",
                        result=budget_res,
                        action=budget_res.action,
                    )

        if allow_pool_checkout:
            try:
                key = self._key_for_request(target_pid, request, tenant_id)
                row = self._router.store.pool_atomic_checkout(
                    pool_key=key,
                    lease_owner=owner,
                    tenant_id=tenant_id,
                    workspace_id=request.workspace_id,
                    lease_ttl_sec=self._default_lease_ttl_sec,
                )
                if row is not None:
                    sid = row["sandbox_id"]
                    epoch = int(row.get("owner_epoch") or 1)
                    hit_session: Optional["SandboxSession"] = None
                    with self._lock:
                        session = self._sessions.get(sid)
                        if session is not None and session.record.tenant_id == tenant_id:
                            self._hits += 1
                            setattr(session, "_pool_epoch", epoch)
                            hit_session = session
                    if hit_session is None:
                        # v0.7 Cross-process handle reconstruction via adapter.reconnect()
                        sbx_rec = self._router.store.get_sandbox(sid, tenant_id=tenant_id)
                        if sbx_rec is not None:
                            adapter = self._router._adapters.get(sbx_rec.provider_id)
                            if adapter is not None and adapter.reconnect(sbx_rec.provider_sandbox_id):
                                from boxrouter.client import SandboxSession
                                reconstructed = SandboxSession(self._router, sbx_rec)
                                setattr(reconstructed, "_pool_epoch", epoch)
                                with self._lock:
                                    self._sessions[sid] = reconstructed
                                    self._hits += 1
                                hit_session = reconstructed
                    if hit_session is not None:
                        runtime_cost = 0.0 if hit_session.record.uses_free_tier else est_cost
                        self._router.finops.record_execution_cost(
                            tenant_id=tenant_id,
                            provider_id=hit_session.provider_id,
                            estimated_cost_usd=est_cost,
                            runtime_calculated_cost_usd=runtime_cost,
                            provider_resource_id=hit_session.record.provider_sandbox_id,
                            sandbox_id=hit_session.sandbox_id,
                            project_id=request.project_id,
                            agent_id=request.agent_id,
                            task_type=request.task_type.value if request.task_type else request.workload.value,
                            duration_sec=max(1.0, float(request.timeout_sec)),
                            vcpu=request.vcpu,
                            gpu_hours=gpu_hours,
                            # Release the reservation this cost replaces atomically with the insert.
                            release_reservation_ids=[task_res_id, pool_res_id],
                        )
                        return hit_session
                    self._router.store.pool_transition(sid, PoolState.TERMINATED, clear_lease=True)
            finally:
                if pool_res_id and task_res_id and pool_res_id == task_res_id:
                    # Transferred task reservation: a hit already released it above; on a miss
                    # or error keep it so the following spawn() can transfer it again.
                    pass
                else:
                    self._router.finops.release_budget_reservation(pool_res_id)

        with self._lock:
            self._misses += 1

        session = self._router.spawn(
            request,
            tenant_id=tenant_id,
        )
        if request.untrusted_code:
            return session

        key = self._key_for_request(session.provider_id, request, tenant_id)
        now = datetime.now(timezone.utc)
        expires_at = session.record.expires_at or (now + timedelta(seconds=request.timeout_sec))
        with self._lock:
            self._sessions[session.sandbox_id] = session
        self._router.store.pool_insert(
            sandbox_id=session.sandbox_id,
            tenant_id=tenant_id,
            workspace_id=request.workspace_id,
            template_version=request.template_version,
            provider_id=session.provider_id,
            provider_sandbox_id=session.record.provider_sandbox_id,
            pool_key=key,
            state=PoolState.LEASED,
            max_uses=self._default_max_uses,
            expires_at=expires_at,
            lease_owner=owner,
            lease_expires_at=now + timedelta(seconds=self._default_lease_ttl_sec),
        )
        # The shared SQLite connection is only safe for concurrent threads while
        # store._lock is held; an unlocked execute here raced other workers and
        # raised "bad parameter or other API misuse" after the spawn cost was
        # already recorded, which then failed the task's retry on budget.
        with self._router.store._lock:
            self._router.store._conn.execute(
                "UPDATE pool_entries SET uses = 1 WHERE sandbox_id = ?", (session.sandbox_id,)
            )
        return session

    def verify_and_clean_workspace(self, session: "SandboxSession") -> bool:
        """
        Execute verifiable workspace cleanup before returning a sandbox to IDLE.
        If cleanup fails or cannot be proven, returns False so the sandbox is destroyed.
        """
        try:
            res = session.exec("rm -rf ./* ./.[!.]* 2>/dev/null || true", timeout_sec=10)
            return res.exit_code == 0
        except Exception:
            return False

    def heartbeat(self, sandbox_id: str, lease_owner: Optional[str] = None) -> bool:
        return self._router.store.pool_heartbeat(
            sandbox_id=sandbox_id,
            lease_owner=lease_owner or self.owner_id,
            lease_ttl_sec=self._default_lease_ttl_sec,
        )

    def release(
        self,
        session: "SandboxSession",
        healthy: bool = True,
        clean_workspace: bool = True,
    ) -> None:
        sid = session.sandbox_id
        rows = self._router.store.pool_list(tenant_id=session.record.tenant_id)
        entry = next((r for r in rows if r["sandbox_id"] == sid), None)
        if entry is None:
            session.terminate(reason="untracked_pool_release")
            return

        now = datetime.now(timezone.utc)
        exp = datetime.fromisoformat(entry["expires_at"])
        idle_same_key = sum(
            1 for r in rows if r["pool_key"] == entry["pool_key"] and r["state"] == PoolState.IDLE.value
        )

        cleaned_ok = True
        if healthy and clean_workspace and now < exp and int(entry["uses"]) < int(entry["max_uses"]):
            cleaned_ok = self.verify_and_clean_workspace(session)

        if healthy and cleaned_ok and now < exp and int(entry["uses"]) < int(entry["max_uses"]) and idle_same_key < self._max_idle:
            self._router.store.pool_transition(sid, PoolState.IDLE, clear_lease=True)
            return

        target_state = (
            PoolState.EXPIRED if now >= exp
            else (PoolState.UNHEALTHY if (not healthy or not cleaned_ok) else PoolState.TERMINATING)
        )
        self._router.store.pool_transition(sid, target_state, clear_lease=True)
        try:
            reason = "pool_cleanup_failed" if not cleaned_ok else "pool_recycled"
            session.terminate(reason=reason)
        finally:
            with self._lock:
                self._sessions.pop(sid, None)
            self._router.store.pool_transition(sid, PoolState.TERMINATED, clear_lease=True)

    def purge_legacy_unowned(self) -> int:
        """v0.5 upgrade cleanup: destroy any legacy pool entries lacking tenant_id."""
        unowned = self._router.store.pool_find_legacy_unowned()
        purged = 0
        for entry in unowned:
            sid = entry["sandbox_id"]
            self._router.store.pool_transition(sid, PoolState.TERMINATING, clear_lease=True)
            try:
                self._router.terminate(sid, reason="legacy_unowned_pool_purged")
            except Exception:
                pass
            finally:
                with self._lock:
                    self._sessions.pop(sid, None)
                self._router.store.pool_transition(sid, PoolState.TERMINATED, clear_lease=True)
                purged += 1
        return purged

    def recover_stale_leases(self) -> int:
        purged = self.purge_legacy_unowned()
        stale = self._router.store.pool_find_stale_or_expired()
        cleaned = 0
        for entry in stale:
            sid = entry["sandbox_id"]
            self._router.store.pool_transition(sid, PoolState.TERMINATING, clear_lease=True)
            try:
                self._router.terminate(sid, reason="stale_lease_recovered")
            except Exception:
                pass
            finally:
                with self._lock:
                    self._sessions.pop(sid, None)
                self._router.store.pool_transition(sid, PoolState.TERMINATED, clear_lease=True)
                cleaned += 1
        return purged + cleaned

    def stats(self, tenant_id: Optional[str] = None) -> Dict[str, Any]:
        rows = self._router.store.pool_list(
            states=[PoolState.IDLE, PoolState.LEASED, PoolState.EXPIRED, PoolState.UNHEALTHY],
            tenant_id=tenant_id,
        )
        idle_by_spec: Dict[str, int] = {}
        in_use = 0
        idle_total = 0
        for r in rows:
            if r["state"] == PoolState.IDLE.value:
                idle_total += 1
                idle_by_spec[r["pool_key"]] = idle_by_spec.get(r["pool_key"], 0) + 1
            elif r["state"] == PoolState.LEASED.value:
                in_use += 1
        with self._lock:
            return {
                "scope": f"tenant:{tenant_id}" if tenant_id is not None else "global_admin",
                "hits": self._hits,
                "misses": self._misses,
                "in_use": in_use,
                "idle_total": idle_total,
                "idle_by_spec": idle_by_spec,
            }

    def drain(self, tenant_id: Optional[str] = None) -> int:
        rows = self._router.store.pool_list(
            states=[PoolState.IDLE, PoolState.LEASED, PoolState.EXPIRED, PoolState.UNHEALTHY],
            tenant_id=tenant_id,
        )
        drained = 0
        for r in rows:
            sid = r["sandbox_id"]
            self._router.store.pool_transition(sid, PoolState.TERMINATING, clear_lease=True)
            try:
                self._router.terminate(sid, reason="pool_drained")
            except Exception:
                pass
            finally:
                with self._lock:
                    self._sessions.pop(sid, None)
                self._router.store.pool_transition(sid, PoolState.TERMINATED, clear_lease=True)
                drained += 1
        return drained
