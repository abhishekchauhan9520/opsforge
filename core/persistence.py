"""Environment-selected persistence backend contract for OpsForge."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

BackendName = Literal["sqlite", "postgresql"]


def normalize_postgresql_dsn(dsn: str) -> str:
    """Use the installed psycopg v3 driver for plain PostgreSQL URLs."""
    value = (dsn or "").strip()
    if value.startswith("postgres://"):
        return "postgresql+psycopg://" + value.removeprefix("postgres://")
    if value.startswith("postgresql://"):
        return "postgresql+psycopg://" + value.removeprefix("postgresql://")
    if value.startswith("postgresql+psycopg2://"):
        return "postgresql+psycopg://" + value.removeprefix("postgresql+psycopg2://")
    return value


@dataclass(frozen=True)
class PersistenceProfile:
    backend: BackendName
    location: str
    migrations: str


def persistence_profile() -> PersistenceProfile:
    """Resolve SQLite by default; PostgreSQL requires an explicit DSN opt-in."""
    backend = os.getenv("OPSFORGE_DB_BACKEND", "sqlite").strip().lower()
    if backend not in {"sqlite", "postgresql"}:
        raise ValueError("OPSFORGE_DB_BACKEND must be sqlite or postgresql")
    if backend == "postgresql":
        dsn = os.getenv("OPSFORGE_DATABASE_URL", "").strip()
        if not dsn:
            raise ValueError("OPSFORGE_DATABASE_URL is required for PostgreSQL")
        return PersistenceProfile("postgresql", "configured-dsn", "alembic")
    location = os.getenv("OPSFORGE_DB", "opsforge.db").strip() or "opsforge.db"
    return PersistenceProfile("sqlite", str(Path(location).resolve()), "sqlite-direct")


def persistence_status() -> dict[str, object]:
    try:
        profile = persistence_profile()
        return {"backend": profile.backend, "location": "***" if profile.backend == "postgresql" else profile.location, "migrations": profile.migrations, "valid": True}
    except ValueError as exc:
        return {"backend": "invalid", "location": "", "migrations": "none", "valid": False, "error": str(exc)}
