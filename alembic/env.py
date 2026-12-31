"""Alembic environment for OpsForge migrations.

Resolves the database URL from the persistence profile (``OPSFORGE_DB_BACKEND``
/ ``OPSFORGE_DATABASE_URL`` / ``OPSFORGE_DB``) at runtime so migrations run
against SQLite by default and PostgreSQL only when explicitly configured.
"""

from __future__ import annotations

import os
from logging.config import fileConfig

from alembic import context
from sqlalchemy import engine_from_config, pool

from core.database import Base

# this is the Alembic Config object, which provides
# access to the values within the .ini file in use.
config = context.config

# Interpret the config file for Python logging.
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata


def _resolve_url() -> str:
    backend = os.getenv("OPSFORGE_DB_BACKEND", "sqlite").strip().lower()
    if backend == "postgresql":
        dsn = os.getenv("OPSFORGE_DATABASE_URL", "").strip()
        if not dsn:
            raise RuntimeError("OPSFORGE_DATABASE_URL is required for postgresql backend")
        return dsn
    location = os.getenv("OPSFORGE_DB", "opsforge.db").strip() or "opsforge.db"
    return f"sqlite:///{location}"


def _include_object(object, name, type_, reflected, compare_to):
    # Only manage tables known to our metadata; leave alembic_version alone.
    if type_ == "table" and name == "alembic_version":
        return False
    return True


def run_migrations_offline() -> None:
    url = config.get_main_option("sqlalchemy.url") or _resolve_url()
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
        include_object=_include_object,
        version_table_schema=None,
    )

    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    configuration = config.get_section(config.config_ini_section, {})
    configuration["sqlalchemy.url"] = _resolve_url()
    connectable = engine_from_config(
        configuration,
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
        connect_args=({"check_same_thread": False} if configuration["sqlalchemy.url"].startswith("sqlite") else {}),
    )

    with connectable.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            compare_type=True,
            include_object=_include_object,
            version_table_schema=None,
        )

        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
