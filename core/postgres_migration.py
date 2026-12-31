"""Transaction-safe PostgreSQL import contract helpers for OpsForge exports."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any


def import_sqlite_snapshot(dsn: str | None, snapshot_path: Path | str) -> dict[str, Any]:
    """Validate an export, then import known tables in one PostgreSQL transaction."""
    effective_dsn = dsn or os.getenv("OPSFORGE_DATABASE_URL", "")
    if not effective_dsn:
        return {"valid": False, "imported": False, "reason": "OPSFORGE_DATABASE_URL is required"}
    path = Path(snapshot_path)
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return {"valid": False, "imported": False, "reason": "malformed snapshot"}
    if document.get("format") != "opsforge-sqlite-export-v1":
        return {"valid": False, "imported": False, "reason": "unsupported snapshot format"}

    try:
        import sqlalchemy
    except ImportError:
        return {"valid": False, "imported": False, "reason": "PostgreSQL extras not installed"}

    allowed = {"mission_queue", "approval_requests", "projects", "repository_nodes"}
    tables = document.get("tables")
    if not isinstance(tables, dict):
        return {"valid": False, "imported": False, "reason": "missing tables"}

    engine = sqlalchemy.create_engine(effective_dsn)
    imported: dict[str, int] = {}
    try:
        with engine.begin() as connection:
            for table_name, rows in tables.items():
                if table_name not in allowed or not isinstance(rows, list):
                    continue
                if not rows:
                    imported[table_name] = 0
                    continue
                columns = sorted({key for row in rows if isinstance(row, dict) for key in row})
                if not columns:
                    imported[table_name] = 0
                    continue
                safe_table = sqlalchemy.table(table_name, *[sqlalchemy.column(column) for column in columns])
                connection.execute(sqlalchemy.insert(safe_table), [{column: row.get(column) for column in columns} for row in rows])
                imported[table_name] = len(rows)
    except Exception as exc:
        return {"valid": False, "imported": False, "reason": f"PostgreSQL import rolled back: {type(exc).__name__}"}
    finally:
        engine.dispose()
    return {"valid": True, "imported": True, "counts": imported}
