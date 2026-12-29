from __future__ import annotations

import os
from pathlib import Path

import json
import signal
import sys
import time
import click

from boxrouter.client import BoxRouter
from boxrouter.models import (
    BatchRequest,
    BatchTaskGroup,
    IsolationLevel,
    PrivacyZone,
    RoutingStrategy,
    SandboxRequest,
    TaskType,
    WorkloadProfile,
)


@click.group()
def main() -> None:
    """BoxRouter CLI — Provider-neutral Agent Sandbox Control Plane (v1.0)."""


@main.command()
@click.argument("command")
@click.option("--workload", type=click.Choice([w.value for w in WorkloadProfile]), default="interactive_agent")
@click.option("--vcpu", type=int, default=2)
@click.option("--ram-gb", type=float, default=4.0)
@click.option("--gpu", type=str, default=None)
@click.option("--min-isolation", type=click.Choice([i.value for i in IsolationLevel]), default="process")
@click.option("--privacy", type=click.Choice([p.value for p in PrivacyZone]), default="public_cloud")
@click.option("--simulate-cloud/--live-cloud", default=False, help="Opt-in to simulated cloud adapters.")
@click.option("--db-path", default=None, help="SQLite path (defaults to $BOXROUTER_DB_PATH or boxrouter_control_plane.db).")
@click.option("--tenant-id", default="default", help="Tenant ID for policy and budget enforcement.")
def run(
    command: str,
    workload: str,
    vcpu: int,
    ram_gb: float,
    gpu: str | None,
    min_isolation: str,
    privacy: str,
    simulate_cloud: bool,
    db_path: str | None,
    tenant_id: str,
) -> None:
    """Spawn a routed sandbox, run COMMAND, and always destroy the sandbox."""
    resolved_db = db_path or os.environ.get("BOXROUTER_DB_PATH") or "boxrouter_control_plane.db"
    router = BoxRouter(db_path=resolved_db, allow_simulated_cloud=simulate_cloud, enable_ttl_reaper=False)
    req = SandboxRequest(
        workload=WorkloadProfile(workload),
        vcpu=vcpu,
        ram_gb=ram_gb,
        gpu=gpu,
        min_isolation=IsolationLevel(min_isolation),
        privacy_zone=PrivacyZone(privacy),
    )
    try:
        with router.spawn(req, tenant_id=tenant_id) as box:
            click.echo(f"[boxrouter] provider={box.provider_id} sandbox_id={box.sandbox_id}", err=True)
            res = box.exec(command)
            if res.stdout:
                click.echo(res.stdout, nl=False)
            if res.stderr:
                click.echo(res.stderr, err=True, nl=False)
            sys.exit(res.exit_code)
    finally:
        router.close()


@main.command()
@click.option("--workload", type=click.Choice([w.value for w in WorkloadProfile]), default="interactive_agent")
@click.option("--vcpu", type=int, default=2)
@click.option("--ram-gb", type=float, default=4.0)
@click.option("--gpu", type=str, default=None)
@click.option("--min-isolation", type=click.Choice([i.value for i in IsolationLevel]), default="process")
@click.option("--privacy", type=click.Choice([p.value for p in PrivacyZone]), default="public_cloud")
@click.option("--cap", "caps", multiple=True, help="Required capability (e.g. pause_resume, snapshot).")
@click.option("--task-type", type=click.Choice([t.value for t in TaskType]), default=None, help="Optional task type (e.g. untrusted_code_eval).")
@click.option("--untrusted-code", is_flag=True, default=False, help="Treat workload as untrusted code.")
@click.option("--tenant-id", default="default", help="Tenant ID for policy (including egress) evaluation.")
@click.option("--strategy", type=click.Choice([s.value for s in RoutingStrategy]), default="balanced")
@click.option("--os", "os_name", default="linux")
@click.option("--max-startup-ms", type=click.FloatRange(min=0), default=None, help="Hard startup latency limit.")
@click.option("--min-reliability", type=click.FloatRange(min=0, max=1), default=None)
@click.option("--max-cost", type=click.FloatRange(min=0), default=None, help="Hard cost limit in USD.")
@click.option("--expected-sec", type=click.FloatRange(min=0, min_open=True), default=None)
@click.option("--region", "regions", multiple=True, help="Allowed region (repeatable).")
@click.option("--require-persistence", is_flag=True)
@click.option("--require-memory-resume", is_flag=True)
@click.option("--require-memory-snapshot", is_flag=True)
@click.option("--require-measured", is_flag=True)
@click.option("--failure-recovery", default=None)
def route(
    workload: str,
    vcpu: int,
    ram_gb: float,
    gpu: str | None,
    min_isolation: str,
    privacy: str,
    caps: tuple[str, ...],
    task_type: str | None,
    untrusted_code: bool,
    tenant_id: str,
    strategy: str,
    os_name: str,
    max_startup_ms: float | None,
    min_reliability: float | None,
    max_cost: float | None,
    expected_sec: float | None,
    regions: tuple[str, ...],
    require_persistence: bool,
    require_memory_resume: bool,
    require_memory_snapshot: bool,
    require_measured: bool,
    failure_recovery: str | None,
) -> None:
    """Dry-run single-sandbox routing decision and print candidate score breakdown."""
    resolved_db = os.environ.get("BOXROUTER_DB_PATH") or "boxrouter_control_plane.db"
    router = BoxRouter(db_path=resolved_db, allow_simulated_cloud=False, enable_ttl_reaper=False)
    try:
        req = SandboxRequest(
            workload=WorkloadProfile(workload),
            vcpu=vcpu,
            ram_gb=ram_gb,
            gpu=gpu,
            min_isolation=IsolationLevel(min_isolation),
            privacy_zone=PrivacyZone(privacy),
            required_capabilities=list(caps),
            task_type=TaskType(task_type) if task_type else None,
            untrusted_code=untrusted_code,
            routing_strategy=RoutingStrategy(strategy),
            os=os_name,
            max_startup_latency_ms=max_startup_ms,
            min_reliability=min_reliability,
            max_cost_usd=max_cost,
            expected_duration_sec=expected_sec,
            required_regions=list(regions) or None,
            require_filesystem_persistence=require_persistence,
            require_memory_preserving_resume=require_memory_resume,
            require_snapshot_memory=require_memory_snapshot,
            require_measured_capabilities=require_measured,
            required_failure_recovery=failure_recovery,
        )
        decision = router.explain_route(req, tenant_id=tenant_id)
        click.echo(json.dumps(decision.model_dump(mode="json"), indent=2))
    finally:
        router.close()


@main.command("batch-plan")
@click.option("--task-type", type=click.Choice([t.value for t in TaskType]), default="lightweight_script")
@click.option("--count", type=int, default=50)
@click.option("--active-sec", type=int, default=5)
@click.option("--idle-sec", type=int, default=0)
@click.option("--no-self-hosted", is_flag=True)
@click.option("--tenant-id", default="default", help="Tenant ID for policy (including egress) evaluation.")
def batch_plan(
    task_type: str,
    count: int,
    active_sec: int,
    idle_sec: int,
    no_self_hosted: bool,
    tenant_id: str,
) -> None:
    """Compute a cost-optimal multi-provider split & invocation-mode plan for large batches."""
    resolved_db = os.environ.get("BOXROUTER_DB_PATH") or "boxrouter_control_plane.db"
    router = BoxRouter(db_path=resolved_db, allow_simulated_cloud=False, enable_ttl_reaper=False)
    try:
        req = BatchRequest(
            groups=[
                BatchTaskGroup(
                    group_id="cli_batch",
                    task_type=TaskType(task_type),
                    count=count,
                    avg_active_sec=active_sec,
                    avg_idle_sec=idle_sec,
                )
            ],
            prefer_self_hosted=not no_self_hosted,
        )
        plan = router.plan_batch(req, tenant_id=tenant_id)
        click.echo(json.dumps(plan.model_dump(mode="json"), indent=2))
    finally:
        router.close()


@main.command()
@click.option("--differences", is_flag=True, help="Include sourced execution differences per provider.")
def providers(differences: bool) -> None:
    """List configured providers, capabilities, isolation, and free-tier status."""
    resolved_db = os.environ.get("BOXROUTER_DB_PATH") or "boxrouter_control_plane.db"
    router = BoxRouter(db_path=resolved_db, allow_simulated_cloud=False, enable_ttl_reaper=False)
    try:
        rows = router.registry.snapshot_status()
        if differences:
            from boxrouter.router import describe_execution_differences

            for row in rows:
                row["execution_differences"] = describe_execution_differences(router.registry.get_spec(row["id"]))
        click.echo(json.dumps(rows, indent=2))
    finally:
        router.close()


@main.command()
@click.option("--host", default="127.0.0.1")
@click.option("--port", type=int, default=8080)
@click.option("--mode", type=click.Choice(["all-in-one", "api"]), default="all-in-one")
@click.option("--db-path", default=None, help="SQLite path (defaults to $BOXROUTER_DB_PATH or boxrouter_control_plane.db).")
def serve(host: str, port: int, mode: str, db_path: str) -> None:
    """Start the BoxRouter Control Plane server (`all-in-one` starts embedded workers; `api` expects separate `boxrouter worker`)."""
    import uvicorn
    from boxrouter.server import create_app

    uvicorn.run(
        create_app(db_path=db_path or os.environ.get("BOXROUTER_DB_PATH"), run_mode=mode),
        host=host,
        port=port,
    )


@main.command()
@click.option("--db-path", default=None, help="SQLite path (defaults to $BOXROUTER_DB_PATH or boxrouter_control_plane.db).")
@click.option("--workers", type=int, default=4, help="Number of bounded worker threads.")
@click.option("--poll-interval", type=float, default=0.05, help="Queue poll interval in seconds.")
@click.option("--providers", default="", help="Comma-separated provider tags this worker handles (empty=all).")
@click.option("--simulate-cloud/--live-cloud", default=False)
def worker(db_path: str, workers: int, poll_interval: float, providers: str, simulate_cloud: bool) -> None:
    """Start a standalone BoxRouter Worker process consuming durable `/v1/jobs`."""
    db_path = db_path or os.environ.get("BOXROUTER_DB_PATH", "boxrouter_control_plane.db")
    router = BoxRouter(
        db_path=db_path,
        allow_simulated_cloud=simulate_cloud,
        num_workers=workers,
        enable_ttl_reaper=True,
    )
    router.scheduler.poll_interval_sec = poll_interval
    if providers.strip():
        router.scheduler.allowed_providers = [p.strip() for p in providers.split(',') if p.strip()]
    rec = router.scheduler.recover_on_startup()
    click.echo(f"[boxrouter-worker] startup recovery: {rec}", err=True)
    router.scheduler.start_workers()
    click.echo(f"[boxrouter-worker] running with {workers} bounded workers on db={db_path}", err=True)

    stop_flag = False

    def _handle_sig(signum, frame):
        nonlocal stop_flag
        stop_flag = True

    signal.signal(signal.SIGINT, _handle_sig)
    signal.signal(signal.SIGTERM, _handle_sig)
    try:
        while not stop_flag:
            time.sleep(0.5)
    finally:
        click.echo("[boxrouter-worker] draining gracefully...", err=True)
        router.close()


@main.command()
def mcp() -> None:
    """Start the stdio JSON-RPC 2.0 MCP server for coding agents."""
    from boxrouter.mcp_server import run_stdio_server

    run_stdio_server()


@main.command()
@click.option("--db-path", default=":memory:")
def doctor(db_path: str) -> None:
    """Run pre-flight configuration, schema migration, credential, and SLO diagnostics."""
    from boxrouter.diagnostics import run_doctor

    router = BoxRouter(db_path=db_path, allow_simulated_cloud=False, enable_ttl_reaper=False)
    try:
        report = run_doctor(router)
        click.echo(json.dumps(report, indent=2))
        if not report["healthy"]:
            sys.exit(1)
    finally:
        router.close()


@main.command("check-config")
def check_config_cmd() -> None:
    """Validate declarative provider catalog and isolation rules."""
    from boxrouter.diagnostics import check_config

    router = BoxRouter(allow_simulated_cloud=False, enable_ttl_reaper=False)
    try:
        res = check_config(router)
        click.echo(json.dumps(res, indent=2))
        if not res["ok"]:
            sys.exit(1)
    finally:
        router.close()


@main.command("check-credentials")
def check_credentials_cmd() -> None:
    """Inspect configured provider API keys and SDK package readiness."""
    from boxrouter.diagnostics import check_credentials

    router = BoxRouter(allow_simulated_cloud=False, enable_ttl_reaper=False)
    try:
        click.echo(json.dumps(check_credentials(router), indent=2))
    finally:
        router.close()


@main.command("export-openapi")
@click.option("--output", default="", help="Optional output file path (defaults to stdout).")
def export_openapi_cmd(output: str) -> None:
    """Export the stable BoxRouter v1.0 OpenAPI JSON schema."""
    from boxrouter.server import create_app

    app = create_app(db_path=":memory:")
    schema = json.dumps(app.openapi(), indent=2)
    if output:
        Path(output).write_text(schema)
        click.echo(f"Wrote OpenAPI schema to {output}")
    else:
        click.echo(schema)


if __name__ == "__main__":
    main()
