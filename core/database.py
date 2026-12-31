"""SQLAlchemy database engine and session factory for OpsForge.

Supports SQLite (default, for local development and tests) and PostgreSQL
(via ``OPSFORGE_DATABASE_URL`` and ``OPSFORGE_DB_BACKEND=postgresql``).
"""

from __future__ import annotations

import os
from collections.abc import Generator

from sqlalchemy import create_engine
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, declarative_base, sessionmaker

from core.persistence import normalize_postgresql_dsn, persistence_profile

Base = declarative_base()


def _database_url() -> str:
    profile = persistence_profile()
    if profile.backend == "postgresql":
        dsn = os.getenv("OPSFORGE_DATABASE_URL", "").strip()
        if not dsn:
            raise RuntimeError("OPSFORGE_DATABASE_URL is required for postgresql backend")
        return normalize_postgresql_dsn(dsn)
    return f"sqlite:///{profile.location}"


def _connect_args() -> dict[str, object]:
    profile = persistence_profile()
    if profile.backend == "postgresql":
        return {}
    return {"check_same_thread": False}


_engine: Engine | None = None
_session_factory: sessionmaker[Session] | None = None


def engine() -> Engine:
    global _engine
    if _engine is None:
        _engine = create_engine(
            _database_url(),
            connect_args=_connect_args(),
            pool_pre_ping=True,
            pool_recycle=1800,
            echo=os.getenv("OPSFORGE_DB_ECHO", "").lower() in {"1", "true", "yes"},
        )
    return _engine


def session_factory() -> sessionmaker[Session]:
    global _session_factory
    if _session_factory is None:
        _session_factory = sessionmaker(bind=engine(), autoflush=False, expire_on_commit=False)
    return _session_factory


def get_session() -> Generator[Session, None, None]:
    session = session_factory()()
    try:
        yield session
    finally:
        session.close()


def create_all() -> None:
    Base.metadata.create_all(engine())


def dispose() -> None:
    global _engine, _session_factory
    if _engine is not None:
        _engine.dispose()
        _engine = None
    _session_factory = None
