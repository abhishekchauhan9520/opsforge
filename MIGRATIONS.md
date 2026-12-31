# OpsForge PostgreSQL Migration Contract

## Default
OpsForge remains SQLite-first unless `OPSFORGE_DB_BACKEND=postgresql` is explicitly configured.

## PostgreSQL opt-in
Set:

- `OPSFORGE_DB_BACKEND=postgresql`
- `OPSFORGE_DATABASE_URL=postgresql+psycopg://USER:PASSWORD@HOST:5432/opsforge`
- Install `opsforge[postgresql]`

Never log or expose the DSN. Keep credentials in the deployment secret manager.

## Migration workflow
1. Back up `runs/`, `opsforge.db`, audit JSONL, and provider configuration.
2. Stop writers and workers.
3. Provision PostgreSQL and initialize the Alembic environment.
4. Run Alembic migrations once.
5. Import mission/project/approval records through the versioned migration tool.
6. Run integrity, recall, and approval replay checks.
7. Start workers only after the SQLite rollback backup is verified.

## CLI snapshot

Export and validate a credential-free SQLite migration snapshot:

```powershell
python cli.py --migration-export migration-export.json
python cli.py --migration-verify migration-export.json
```

This snapshot validates table structure and counts; PostgreSQL import still requires the explicit database backend and transaction-checked import run.

## Release manifest

```powershell
python cli.py --release-manifest release-manifest.json --release-files README.md,opsforge.db,Dockerfile
python cli.py --release-verify release-manifest.json
python cli.py --release-sign release-manifest.json
```

Set `OPSFORGE_GPG_KEY` to select a specific secret key. Never log database DSNs or provider credentials.

## Rollback
Stop writers/workers, restore SQLite and `runs/`, restore audit JSONL, and restart with `OPSFORGE_DB_BACKEND=sqlite`.
