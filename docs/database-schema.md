# OpsForge database schema boundaries

OpsForge uses one configured database file, but the tables owned by authentication
and the tables owned by the SQLAlchemy/Alembic durable-data layer have separate
namespaces.

## Authentication-owned tables

The API identity store owns:

- `auth_organizations`
- `auth_users`
- `auth_memberships`
- `auth_sessions`

These tables contain login identities, password hashes, memberships, and hashed
session tokens. They are managed by `core.identity.IdentityStore`, not by Alembic.

## Durable-data tables

SQLAlchemy/Alembic own the unprefixed platform tables, including:

- `organizations`
- `users`
- `organization_members`
- `projects`
- `missions`
- `mission_events`
- `approvals`
- `audit_events`

The unprefixed tables keep the schema defined in `core.models` and the Alembic
migration. They no longer overlap with authentication storage.

## Upgrade behavior

On startup, `IdentityStore` detects the old authentication schema by its
legacy primary-key columns (`org_id`, `user_id`, and `token_hash`). It renames
the old tables in place to the `auth_*` names inside a SQLite transaction.
SQLite updates the foreign-key references as part of table renaming, preserving
account identifiers, password hashes, memberships, hashed sessions, and indexes.

The migration is idempotent: after the rename, future startups use the namespaced
tables directly. If both a legacy table and its corresponding new authentication
table exist, startup stops with an actionable error rather than choosing one,
overwriting, or deleting data. Back up the database and reconcile that state
before restarting.

A database that already contains the SQLAlchemy/Alembic `organizations` and
`users` tables is supported: the identity store creates its separate
`auth_*` tables and does not modify the durable-data schema.

When the SQLAlchemy/Alembic tables are present in the same SQLite database,
`IdentityStore` mirrors organization IDs, user IDs, and memberships into
`organizations`, `users`, and `organization_members`. The `auth_*` tables
remain authoritative for credentials, sessions, and membership resolution;
the durable rows reuse their exact IDs so project, mission, audit, and other
tenant foreign keys can reference them. Bootstrap, provisioning, member
creation, and development-principal creation run their targeted mirror inside
the same SQLite transaction as the authentication mutation.

The current mirror is deliberately SQLite-specific. A PostgreSQL deployment
uses the separately configured SQLAlchemy database while the legacy identity
store remains SQLite-backed; do not assume cross-database identity mirroring.
A PostgreSQL-native identity adapter and transactional cross-store migration
are still required before treating PostgreSQL as a fully unified identity and
durable-data backend.

The online Alembic runner performs this identity-store initialization before
executing schema revisions against SQLite. This ordering is required so an
existing legacy `organizations`/`users` authentication schema is moved out of
the way before the initial durable-data migration creates its own tables with
those names. PostgreSQL migrations skip this SQLite-specific preflight.

## Operational requirements

1. Back up the SQLite database before an application upgrade.
2. Stop API and worker processes while changing database schema versions.
3. Let the identity-store startup migration complete before enabling traffic.
4. Run the migration and authentication regression tests before deployment.
5. Do not manually rename, drop, or merge account/session tables without a
   verified backup and a documented rollback plan.
