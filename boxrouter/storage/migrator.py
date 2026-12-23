from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any, Dict, List


EXPORT_TABLES = [
    "jobs",
    "tasks",
    "sandboxes",
    "pool_entries",
    "provider_leases",
    "provider_spend",
    "cost_ledger",
    "audit_events",
    "tenant_policies",
]


def export_sqlite_snapshot(sqlite_path: str, output_json_path: str) -> Dict[str, int]:
    """
    Export all BoxRouter SQLite tables to a portable JSON bundle with row-count
    manifest for verified SQLite -> PostgreSQL migration.
    """
    conn = sqlite3.connect(sqlite_path)
    conn.row_factory = sqlite3.Row
    bundle: Dict[str, Any] = {"tables": {}, "row_counts": {}}
    try:
        existing_tables = {
            r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        for tbl in EXPORT_TABLES:
            if tbl not in existing_tables:
                bundle["tables"][tbl] = []
                bundle["row_counts"][tbl] = 0
                continue
            rows = [dict(r) for r in conn.execute(f"SELECT * FROM {tbl}").fetchall()]
            bundle["tables"][tbl] = rows
            bundle["row_counts"][tbl] = len(rows)
    finally:
        conn.close()

    out = Path(output_json_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(bundle, indent=2), encoding="utf-8")
    return bundle["row_counts"]


def verify_migration_counts(source_counts: Dict[str, int], target_counts: Dict[str, int]) -> List[str]:
    """Compare source SQLite and target PostgreSQL row counts; returns list of mismatches."""
    mismatches: List[str] = []
    for tbl, src_n in source_counts.items():
        tgt_n = target_counts.get(tbl, -1)
        if src_n != tgt_n:
            mismatches.append(f"Table '{tbl}': source={src_n} != target={tgt_n}")
    return mismatches
