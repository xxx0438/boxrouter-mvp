"""Read-only connectivity probe for real cloud sandbox providers.

Checks whether credentials for E2B, Daytona and Modal exist (environment
variable NAMES only; values are never printed or written) and, only when a
credential exists, performs a small read-only API call. It never creates a
sandbox, never creates accounts, and never falls back to simulation.

Usage:
    python -m boxrouter.provider_probe [--out measured_results.json]
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import sys
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

PROVIDER_CREDENTIALS: Dict[str, List[str]] = {
    "e2b": ["E2B_API_KEY"],
    "daytona": ["DAYTONA_API_KEY"],
    "modal": ["MODAL_TOKEN_ID", "MODAL_TOKEN_SECRET"],
}

PROVIDER_SDK: Dict[str, str] = {"e2b": "e2b", "daytona": "daytona_sdk", "modal": "modal"}


def credential_status() -> Dict[str, Dict[str, Any]]:
    out: Dict[str, Dict[str, Any]] = {}
    for pid, names in PROVIDER_CREDENTIALS.items():
        present = {n: bool(os.environ.get(n)) for n in names}
        sdk = PROVIDER_SDK[pid]
        out[pid] = {
            "credential_env_vars": names,
            "present": present,
            "all_present": all(present.values()),
            "sdk_installed": importlib.util.find_spec(sdk) is not None,
            "sdk_module": sdk,
        }
    return out


def _probe_e2b() -> Dict[str, Any]:
    import httpx

    t0 = time.monotonic()
    r = httpx.get(
        "https://api.e2b.dev/sandboxes",
        headers={"X-API-Key": os.environ["E2B_API_KEY"]},
        timeout=15.0,
    )
    return {"http_status": r.status_code, "latency_ms": round((time.monotonic() - t0) * 1000, 1), "operation": "GET /sandboxes (list, read-only)"}


def _probe_daytona() -> Dict[str, Any]:
    import httpx

    base = os.environ.get("DAYTONA_API_URL", "https://app.daytona.io/api").rstrip("/")
    t0 = time.monotonic()
    r = httpx.get(
        base + "/sandbox",
        headers={"Authorization": "Bearer " + os.environ["DAYTONA_API_KEY"]},
        timeout=15.0,
    )
    return {"http_status": r.status_code, "latency_ms": round((time.monotonic() - t0) * 1000, 1), "operation": "GET /sandbox (list, read-only)"}


def _probe_modal() -> Dict[str, Any]:
    if importlib.util.find_spec("modal") is None:
        return {"skipped": "modal SDK not installed (pip install 'boxrouter[modal]')"}
    import modal  # type: ignore

    t0 = time.monotonic()
    client = modal.Client.from_credentials(os.environ["MODAL_TOKEN_ID"], os.environ["MODAL_TOKEN_SECRET"])
    client.hello()  # type: ignore[attr-defined]
    return {"latency_ms": round((time.monotonic() - t0) * 1000, 1), "operation": "client.hello (read-only)"}


PROBES = {"e2b": _probe_e2b, "daytona": _probe_daytona, "modal": _probe_modal}


def run(providers: Optional[List[str]] = None) -> Dict[str, Any]:
    status = credential_status()
    results: Dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "evidence": "measured",
        "note": "Read-only probes. A provider without credentials is recorded as not contacted.",
        "providers": {},
    }
    for pid, st in status.items():
        if providers and pid not in providers:
            continue
        entry: Dict[str, Any] = dict(st)
        if not st["all_present"]:
            missing = [n for n, ok in st["present"].items() if not ok]
            entry.update({"contacted": False, "measured": None, "missing_credentials": missing})
        else:
            try:
                entry.update({"contacted": True, "measured": PROBES[pid]()})
            except Exception as exc:  # never include secrets; exception text may include URLs only
                entry.update({"contacted": True, "measured": None, "error": type(exc).__name__ + ": " + str(exc)[:200]})
        results["providers"][pid] = entry
    return results


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", default=None)
    ap.add_argument("--provider", action="append", default=None)
    args = ap.parse_args(argv)
    res = run(args.provider)
    text = json.dumps(res, indent=2)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(text + "\n")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
