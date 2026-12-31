# OpsForge Deployment Profiles

## Verified Environment

- Python 3.14.11 (Windows/Linux); requires-python >= 3.11
- `pip check`: no broken requirements
- Runtime dependencies verified importable: `python-dotenv`, `pyyaml`, `streamlit`
  (with `numpy`, `pandas`, `pyarrow<27`, `pillow`, `websockets` as working transitive deps)
- Run `python verify_environment.py` any time to re-verify wheel/interpreter compatibility
- CI installs `.[dev,hosted]` to verify the full optional SDK import set, including `jiter`.
  The hosted extra installs SDKs only; it does not enable hosted inference or require an API key.

> **Note:** If `pip check` reports packages "not supported on this platform", or imports fail
> with `No module named 'numpy._core._multiarray_umath'`-style errors, the venv has wheels
> built for a different CPython tag. Fix with:
> `python -m pip install --force-reinstall --no-cache-dir <package>`.

## Local

- Python 3.14 virtual environment
- SQLite mission/project/incident database
- Optional Ollama at `OLLAMA_BASE_URL`
- No hosted provider required
- Voice and Sarvam capabilities require `SARVAM_API_KEY`

## Docker / Single Host

```powershell
docker compose up --build
```

The legacy Streamlit UI is exposed at `http://localhost:8501`. Mission state is mounted in `./runs`.

## Complete Docker Stack

```powershell
docker compose up --build -d
```

Services:

- Next UI: `http://localhost:3000` (open this; `/api/*` is proxied to FastAPI with same-origin session cookies)
- Streamlit (legacy): `http://localhost:8501`
- FastAPI: `http://localhost:8000` (API docs at `/docs`)
- Prometheus: `http://localhost:9090`
- Grafana: `http://localhost:3001` (initial admin/admin; change immediately)

On first visit, create the organization and owner account at `/login`.
Authentication defaults to `OPSFORGE_AUTH_MODE=session`. Set
`OPSFORGE_ALLOW_BOOTSTRAP=0` after setup, and set `OPSFORGE_COOKIE_SECURE=1`
behind HTTPS. Use `OPSFORGE_AUTH_MODE=oidc` with
`OPSFORGE_OIDC_USERINFO_URL` and (optionally)
`OPSFORGE_OIDC_DEFAULT_ORG` for SSO. Never use `OPSFORGE_AUTH_MODE=dev`
outside a local single-user environment.

The stack remains SQLite-first. PostgreSQL is enabled only through explicit environment overrides and secrets.

## PostgreSQL migration

```powershell
python cli.py --migration-export migration-export.json
python cli.py --migration-verify migration-export.json
$env:OPSFORGE_DB_BACKEND="postgresql"
$env:OPSFORGE_DATABASE_URL="postgresql+psycopg://..."
python cli.py --postgres-import migration-export.json
```

The import is transactional; failure rolls back all inserted rows. PostgreSQL credentials must not be written to logs or manifests.

## Backup

- Back up `runs/`, `opsforge.db`, and provider configuration separately.
- Preserve `runs/_daily_budget.sqlite3` with `runs/_daily_budget.json`; SQLite is now the authoritative spend and reservation ledger.
- Preserve `memory_index.json` until SQLite migration verification succeeds.
- Restore mission JSON and SQLite database before restarting workers.

## Upgrade

1. Back up the database and runs directory.
2. Stop writers and workers.
3. Install the target release.
4. Replay migrations explicitly.
5. Verify mission recall and project isolation.
6. Start the UI and workers only after backup verification.

## Hosted Inference

Set `SARVAM_API_KEY` only when hosted Sarvam capabilities are explicitly enabled. No hosted fallback is performed.
