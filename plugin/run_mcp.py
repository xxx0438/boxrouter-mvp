#!/usr/bin/env python3
"""Launch the BoxRouter stdio MCP server (the same server as the boxrouter mcp command).

Adds the repository root to sys.path so the server runs without installing the
package first (its runtime dependencies must still be importable). If
BOXROUTER_DB_PATH is not set, the control-plane SQLite file that stores persisted
API keys is placed in a writable per-user directory instead of the current
working directory, which may be a read-only plugin folder.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def _default_db_path() -> str:
    data_dir = os.environ.get("PLUGIN_DATA", "").strip()
    if data_dir:
        base = Path(data_dir)
    else:
        base = Path(os.environ.get("XDG_DATA_HOME", "").strip() or (Path.home() / ".local" / "share")) / "boxrouter"
    base.mkdir(parents=True, exist_ok=True)
    return str(base / "boxrouter_control_plane.db")


def main() -> None:
    if not os.environ.get("BOXROUTER_DB_PATH", "").strip():
        os.environ["BOXROUTER_DB_PATH"] = _default_db_path()
    from boxrouter.mcp_server import run_stdio_server

    run_stdio_server()


if __name__ == "__main__":
    main()
