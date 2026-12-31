"""Local operational health and structured observability snapshots."""

from __future__ import annotations

import platform
import sqlite3
import time
from pathlib import Path
from typing import Any


def verify_runtime_environment(required: dict[str, str] | None = None) -> dict[str, Any]:
    """Verify declared runtime dependencies import cleanly on this interpreter.

    Returns a report; broken native wheels (e.g., wrong-CPython-tag installs)
    are surfaced explicitly instead of crashing at first use.
    """
    import importlib

    checks = required or {
        "python-dotenv": "dotenv",
        "pyyaml": "yaml",
        "streamlit": "streamlit",
    }
    results: dict[str, dict[str, Any]] = {}
    ok = True
    for package, module_name in checks.items():
        try:
            importlib.import_module(module_name)
            results[package] = {"status": "OK"}
        except Exception as exc:  # noqa: BLE001
            ok = False
            results[package] = {"status": "ERROR", "error": f"{type(exc).__name__}: {exc}"}
    return {"python": platform.python_version(), "valid": ok, "dependencies": results}


def database_health(db_path: Path | str) -> dict[str, Any]:
    path = Path(db_path)
    if not path.exists():
        return {"status": "UNINITIALIZED", "path": str(path)}
    try:
        with sqlite3.connect(path, timeout=2) as db:
            db.execute("SELECT 1").fetchone()
        return {"status": "AVAILABLE", "path": str(path)}
    except sqlite3.Error as exc:
        return {"status": "ERROR", "path": str(path), "error": str(exc)}


def operational_snapshot(
    *,
    providers: list[dict[str, Any]],
    db_path: Path | str,
    mission_count: int,
) -> dict[str, Any]:
    """Build a structured health snapshot for CLI/UI/telemetry exports."""
    return {
        "timestamp_epoch": time.time(),
        "deterministic_governance": "AVAILABLE",
        "database": database_health(db_path),
        "providers": providers,
        "mission_count": mission_count,
    }
