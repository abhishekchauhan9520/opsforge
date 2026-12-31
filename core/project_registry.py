"""Backend-selected project registry and GitHub webhook delivery store."""

from __future__ import annotations

import os
from typing import Any

from core.persistence import persistence_profile


def get_project_registry(db_path: str | None = None) -> Any:
    """Return the configured tenant project registry implementation."""
    profile = persistence_profile()
    if profile.backend == "postgresql":
        if db_path is not None:
            raise ValueError("db_path cannot be supplied when PostgreSQL is selected")
        from core.postgres_stores import PostgresProjectStore

        return PostgresProjectStore()

    from core.sqlite_memory import SQLiteMemory

    return SQLiteMemory(db_path or os.getenv("OPSFORGE_DB", "opsforge.db"))
