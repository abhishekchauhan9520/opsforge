"""SQLite-backed local project/incident memory, isolated from ORM tables."""

from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path
from typing import Any

_GITHUB_REPOSITORY_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


class SQLiteMemory:
    """Small transactional memory store with project and mission isolation."""

    def __init__(self, db_path: Path | str = "opsforge.db") -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.db_path, timeout=30)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA busy_timeout=30000")
        return connection

    @staticmethod
    def _table_columns(db: sqlite3.Connection, table_name: str) -> set[str]:
        return {
            str(row[1])
            for row in db.execute(f"PRAGMA table_info({table_name})").fetchall()
        }

    @classmethod
    def _rename_legacy_memory_tables(cls, db: sqlite3.Connection) -> None:
        """Move the old local-memory schema out of Alembic's ORM table names."""
        legacy_tables = (
            ("projects", "memory_projects", {"project_id", "metadata_json"}),
            ("missions", "memory_missions", {"mission_id", "state_json"}),
            ("incidents", "memory_incidents", {"incident_id", "fix_commands_json"}),
            (
                "github_webhook_deliveries",
                "memory_github_webhook_deliveries",
                {"delivery_id", "repository", "org_id", "project_id", "mission_id", "status", "created_utc"},
            ),
        )
        for old_name, new_name, required_columns in legacy_tables:
            columns = cls._table_columns(db, old_name)
            if not columns or not required_columns.issubset(columns):
                continue
            new_columns = cls._table_columns(db, new_name)
            if new_columns:
                if old_name == "github_webhook_deliveries":
                    # The durable ORM delivery table has tenant foreign keys;
                    # the legacy memory ledger deliberately does not. Keep
                    # both when the durable table is already installed.
                    foreign_keys = db.execute(
                        "PRAGMA foreign_key_list(github_webhook_deliveries)"
                    ).fetchall()
                    if foreign_keys:
                        continue
                raise RuntimeError(
                    f"Both legacy {old_name} and namespaced {new_name} tables exist; "
                    "back up the database and reconcile them before starting OpsForge."
                )
            db.execute(f"ALTER TABLE {old_name} RENAME TO {new_name}")

    def _initialize(self) -> None:
        with self._connect() as db:
            db.execute("PRAGMA journal_mode=WAL")
            self._rename_legacy_memory_tables(db)
            db.execute("PRAGMA foreign_keys=ON")
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS memory_projects (
                    project_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    metadata_json TEXT NOT NULL DEFAULT '{}',
                    created_utc TEXT NOT NULL
                )
                """
            )
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS memory_missions (
                    mission_id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL,
                    objective TEXT NOT NULL,
                    lifecycle_state TEXT NOT NULL,
                    state_json TEXT NOT NULL,
                    created_utc TEXT NOT NULL,
                    FOREIGN KEY(project_id) REFERENCES memory_projects(project_id)
                )
                """
            )
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS memory_incidents (
                    incident_id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL,
                    mission_id TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    root_cause TEXT NOT NULL,
                    affected_resource TEXT NOT NULL,
                    fix_commands_json TEXT NOT NULL,
                    provider_model TEXT NOT NULL DEFAULT '',
                    embedding_model TEXT NOT NULL DEFAULT '',
                    embedding_dimension INTEGER NOT NULL DEFAULT 0,
                    embedding_json TEXT NOT NULL DEFAULT '[]',
                    redacted INTEGER NOT NULL DEFAULT 1,
                    FOREIGN KEY(project_id) REFERENCES memory_projects(project_id),
                    FOREIGN KEY(mission_id) REFERENCES memory_missions(mission_id)
                )
                """
            )
            db.execute("CREATE INDEX IF NOT EXISTS idx_memory_incidents_project ON memory_incidents(project_id)")
            project_columns = {
                row[1] for row in db.execute("PRAGMA table_info(memory_projects)").fetchall()
            }
            if "org_id" not in project_columns:
                db.execute("ALTER TABLE memory_projects ADD COLUMN org_id TEXT NOT NULL DEFAULT 'default'")
            if "github_repository" not in project_columns:
                db.execute("ALTER TABLE memory_projects ADD COLUMN github_repository TEXT")
            db.execute(
                "CREATE INDEX IF NOT EXISTS idx_memory_projects_org "
                "ON memory_projects(org_id, created_utc)"
            )
            db.execute(
                """
                CREATE UNIQUE INDEX IF NOT EXISTS idx_memory_projects_github_repository
                ON memory_projects(github_repository)
                WHERE github_repository IS NOT NULL
                """
            )
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS memory_github_webhook_deliveries (
                    delivery_id TEXT PRIMARY KEY,
                    repository TEXT NOT NULL,
                    org_id TEXT NOT NULL,
                    project_id TEXT NOT NULL,
                    mission_id TEXT NOT NULL,
                    event_fingerprint TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'queued',
                    created_utc TEXT NOT NULL
                )
                """
            )
            delivery_columns = {
                row[1]
                for row in db.execute(
                    "PRAGMA table_info(memory_github_webhook_deliveries)"
                ).fetchall()
            }
            if "event_fingerprint" not in delivery_columns:
                db.execute(
                    "ALTER TABLE memory_github_webhook_deliveries "
                    "ADD COLUMN event_fingerprint TEXT NOT NULL DEFAULT ''"
                )
            db.execute(
                "CREATE INDEX IF NOT EXISTS idx_github_deliveries_project "
                "ON memory_github_webhook_deliveries(org_id, project_id, created_utc)"
            )
            durable_project_columns = self._table_columns(db, "projects")
            durable_project_required = {
                "id",
                "org_id",
                "name",
                "repository_scope",
                "created_at",
                "updated_at",
            }
            if durable_project_required.issubset(durable_project_columns):
                from core.state import utc_now_iso

                for row in db.execute(
                    """
                    SELECT project_id, name, metadata_json, org_id
                    FROM memory_projects
                    """
                ).fetchall():
                    try:
                        metadata = json.loads(row["metadata_json"])
                    except json.JSONDecodeError:
                        metadata = {}
                    self._sync_durable_project(
                        db,
                        project_id=str(row["project_id"]),
                        name=str(row["name"]),
                        metadata=metadata if isinstance(metadata, dict) else {},
                        org_id=str(row["org_id"]),
                        now=utc_now_iso(),
                    )

    @staticmethod
    def normalize_github_repository(repository: str | None) -> str | None:
        """Normalize an explicitly configured GitHub repository to owner/repo."""
        value = (repository or "").strip()
        if not value:
            return None
        value = value.removeprefix("https://github.com/").removesuffix(".git").strip("/")
        if not _GITHUB_REPOSITORY_RE.fullmatch(value):
            raise ValueError("github_repository must be a GitHub owner/repository or HTTPS repository URL")
        owner, name = value.split("/", 1)
        return f"{owner.lower()}/{name.lower()}"

    @staticmethod
    def _sync_durable_project(
        db: sqlite3.Connection,
        *,
        project_id: str,
        name: str,
        metadata: dict[str, Any],
        org_id: str,
        now: str,
    ) -> None:
        """Mirror a local project into ORM projects when Alembic has installed it."""
        columns = SQLiteMemory._table_columns(db, "projects")
        required = {"id", "org_id", "name", "repository_scope", "created_at", "updated_at"}
        if not required.issubset(columns) or len(project_id) > 64:
            return
        organization_columns = SQLiteMemory._table_columns(db, "organizations")
        if "id" not in organization_columns:
            return
        organization = db.execute(
            "SELECT 1 FROM organizations WHERE id=?",
            (org_id,),
        ).fetchone()
        if organization is None:
            return

        existing = db.execute(
            "SELECT org_id FROM projects WHERE id=?",
            (project_id,),
        ).fetchone()
        if existing is not None and str(existing["org_id"]) != org_id:
            raise ValueError("durable project_id is already in use by another organization")

        repository_scope = metadata.get("repository_scope", ".")
        scope_payload = (
            repository_scope
            if isinstance(repository_scope, dict)
            else {"scope": str(repository_scope)}
        )
        db.execute(
            """
            INSERT INTO projects(
                id, org_id, name, repository_scope, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                name=excluded.name,
                repository_scope=excluded.repository_scope,
                updated_at=excluded.updated_at
            WHERE projects.org_id=excluded.org_id
            """,
            (
                project_id,
                org_id,
                name,
                json.dumps(scope_payload, ensure_ascii=False),
                now,
                now,
            ),
        )

    def upsert_project(
        self,
        project_id: str,
        name: str,
        metadata: dict[str, Any] | None = None,
        *,
        org_id: str = "default",
    ) -> None:
        from core.state import utc_now_iso

        if not project_id or len(project_id) > 64:
            raise ValueError("project_id must contain between 1 and 64 characters")
        clean_metadata = dict(metadata or {})
        github_repository = self.normalize_github_repository(
            str(clean_metadata.get("github_repository", "") or "")
        )
        if github_repository:
            clean_metadata["github_repository"] = github_repository
        else:
            clean_metadata.pop("github_repository", None)

        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            existing = db.execute(
                "SELECT org_id, github_repository FROM memory_projects WHERE project_id=?",
                (project_id,),
            ).fetchone()
            if existing is not None and str(existing["org_id"]) != org_id:
                db.rollback()
                raise ValueError("project_id is already in use")
            if existing is not None and github_repository is None:
                github_repository = str(existing["github_repository"] or "") or None
                if github_repository:
                    clean_metadata["github_repository"] = github_repository
            try:
                if existing is None:
                    db.execute(
                        """
                        INSERT INTO memory_projects(
                            project_id, name, metadata_json, created_utc, org_id, github_repository
                        ) VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (
                            project_id,
                            name,
                            json.dumps(clean_metadata, ensure_ascii=False),
                            utc_now_iso(),
                            org_id,
                            github_repository,
                        ),
                    )
                else:
                    db.execute(
                        """
                        UPDATE memory_projects
                        SET name=?, metadata_json=?, github_repository=?
                        WHERE project_id=? AND org_id=?
                        """,
                        (
                            name,
                            json.dumps(clean_metadata, ensure_ascii=False),
                            github_repository,
                            project_id,
                            org_id,
                        ),
                    )
                self._sync_durable_project(
                    db,
                    project_id=project_id,
                    name=name,
                    metadata=clean_metadata,
                    org_id=org_id,
                    now=utc_now_iso(),
                )
                db.commit()
            except sqlite3.IntegrityError as exc:
                db.rollback()
                raise ValueError(
                    "GitHub repository is already connected to another OpsForge project"
                ) from exc

    def list_projects(self, *, org_id: str | None = None) -> list[dict[str, Any]]:
        with self._connect() as db:
            if org_id is None:
                rows = db.execute(
                    "SELECT project_id, name, metadata_json, created_utc FROM memory_projects ORDER BY created_utc DESC"
                ).fetchall()
            else:
                rows = db.execute(
                    "SELECT project_id, name, metadata_json, created_utc FROM memory_projects WHERE org_id=? ORDER BY created_utc DESC",
                    (org_id,),
                ).fetchall()
        projects: list[dict[str, Any]] = []
        for row in rows:
            try:
                metadata = json.loads(row["metadata_json"])
            except json.JSONDecodeError:
                metadata = {}
            projects.append({
                "project_id": row["project_id"],
                "name": row["name"],
                "metadata": metadata,
                "created_utc": row["created_utc"],
            })
        return projects

    def find_project_by_github_repository(
        self,
        repository: str,
    ) -> dict[str, Any] | None:
        """Find the one tenant/project bound to a canonical GitHub owner/repo."""
        normalized = self.normalize_github_repository(repository)
        if normalized is None:
            return None
        with self._connect() as db:
            row = db.execute(
                """
                SELECT project_id, name, metadata_json, created_utc, org_id
                FROM memory_projects WHERE github_repository=?
                """,
                (normalized,),
            ).fetchone()
        if row is None:
            return None
        try:
            metadata = json.loads(row["metadata_json"])
        except json.JSONDecodeError:
            metadata = {}
        return {
            "project_id": str(row["project_id"]),
            "name": str(row["name"]),
            "metadata": metadata if isinstance(metadata, dict) else {},
            "created_utc": str(row["created_utc"]),
            "org_id": str(row["org_id"]),
            "github_repository": normalized,
        }

    def register_github_delivery(
        self,
        *,
        delivery_id: str,
        repository: str,
        org_id: str,
        project_id: str,
        mission_id: str,
        event_fingerprint: str = "",
    ) -> tuple[bool, dict[str, Any]]:
        """Record a signed webhook delivery once and reject key/content collisions."""
        delivery = (delivery_id or "").strip()
        if not delivery or len(delivery) > 128:
            raise ValueError("GitHub delivery identifier is missing or invalid")
        normalized = self.normalize_github_repository(repository)
        if normalized is None:
            raise ValueError("GitHub repository is missing or invalid")

        from core.state import utc_now_iso

        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            existing = db.execute(
                "SELECT * FROM memory_github_webhook_deliveries WHERE delivery_id=?",
                (delivery,),
            ).fetchone()
            if existing is not None:
                record = dict(existing)
                expected = (
                    normalized,
                    org_id,
                    project_id,
                    mission_id,
                    event_fingerprint,
                )
                actual = (
                    str(record["repository"]),
                    str(record["org_id"]),
                    str(record["project_id"]),
                    str(record["mission_id"]),
                    str(record["event_fingerprint"]),
                )
                if actual != expected:
                    db.rollback()
                    raise ValueError("GitHub delivery identifier was reused with different event data")
                db.commit()
                return False, record

            db.execute(
                """
                INSERT INTO memory_github_webhook_deliveries(
                    delivery_id, repository, org_id, project_id, mission_id,
                    event_fingerprint, status, created_utc
                ) VALUES (?, ?, ?, ?, ?, ?, 'queued', ?)
                """,
                (
                    delivery,
                    normalized,
                    org_id,
                    project_id,
                    mission_id,
                    event_fingerprint,
                    utc_now_iso(),
                ),
            )
            row = db.execute(
                "SELECT * FROM memory_github_webhook_deliveries WHERE delivery_id=?",
                (delivery,),
            ).fetchone()
            db.commit()
            return True, dict(row) if row is not None else {}

    def delete_project(self, project_id: str, *, org_id: str | None = None) -> bool:
        """Delete unreferenced memory and durable project rows without crossing tenants."""
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            if org_id is None:
                exists = db.execute(
                    "SELECT 1 FROM memory_projects WHERE project_id=?",
                    (project_id,),
                ).fetchone()
            else:
                exists = db.execute(
                    "SELECT 1 FROM memory_projects WHERE project_id=? AND org_id=?",
                    (project_id, org_id),
                ).fetchone()
            if exists is None:
                db.rollback()
                return False

            mission_count = db.execute(
                "SELECT COUNT(*) FROM memory_missions WHERE project_id=?",
                (project_id,),
            ).fetchone()[0]
            incident_count = db.execute(
                "SELECT COUNT(*) FROM memory_incidents WHERE project_id=?",
                (project_id,),
            ).fetchone()[0]
            delivery_count = db.execute(
                "SELECT COUNT(*) FROM memory_github_webhook_deliveries WHERE project_id=?",
                (project_id,),
            ).fetchone()[0]
            if mission_count or incident_count or delivery_count:
                db.rollback()
                return False

            durable_project_columns = self._table_columns(db, "projects")
            durable_mission_columns = self._table_columns(db, "missions")
            if {"id", "org_id"} <= durable_project_columns:
                if "project_id" in durable_mission_columns:
                    if org_id is None:
                        durable_count = db.execute(
                            "SELECT COUNT(*) FROM missions WHERE project_id=?",
                            (project_id,),
                        ).fetchone()[0]
                    else:
                        durable_count = db.execute(
                            "SELECT COUNT(*) FROM missions WHERE project_id=? AND org_id=?",
                            (project_id, org_id),
                        ).fetchone()[0]
                    if durable_count:
                        db.rollback()
                        return False
                if org_id is None:
                    db.execute("DELETE FROM projects WHERE id=?", (project_id,))
                else:
                    db.execute(
                        "DELETE FROM projects WHERE id=? AND org_id=?",
                        (project_id, org_id),
                    )

            cursor = db.execute(
                "DELETE FROM memory_projects WHERE project_id=?",
                (project_id,),
            )
            db.commit()
            return cursor.rowcount == 1

    def save_mission(self, project_id: str, mission_id: str, objective: str, lifecycle_state: str, state: dict[str, Any]) -> None:
        from core.state import utc_now_iso

        with self._connect() as db:
            db.execute(
                "INSERT OR IGNORE INTO memory_projects(project_id, name, metadata_json, created_utc) VALUES (?, ?, '{}', ?)",
                (project_id, project_id, utc_now_iso()),
            )
            db.execute(
                """
                INSERT INTO memory_missions(mission_id, project_id, objective, lifecycle_state, state_json, created_utc)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(mission_id) DO UPDATE SET
                    project_id=excluded.project_id,
                    objective=excluded.objective,
                    lifecycle_state=excluded.lifecycle_state,
                    state_json=excluded.state_json
                """,
                (
                    mission_id,
                    project_id,
                    objective,
                    lifecycle_state,
                    json.dumps(state, ensure_ascii=False),
                    utc_now_iso(),
                ),
            )

    def recall_incidents(self, project_id: str, query: str, limit: int = 5) -> list[dict[str, Any]]:
        terms = [term.lower() for term in query.split() if len(term) >= 3][:8]
        where = "project_id = ?"
        params: list[Any] = [project_id]
        if terms:
            clauses = " OR ".join("(LOWER(summary) LIKE ? OR LOWER(root_cause) LIKE ?)" for _ in terms)
            where += f" AND ({clauses})"
            for term in terms:
                params.extend([f"%{term}%", f"%{term}%"])

        params.append(limit)
        with self._connect() as db:
            rows = db.execute(
                f"""
                SELECT incident_id, mission_id, summary, root_cause,
                       affected_resource, fix_commands_json, provider_model,
                       embedding_model, embedding_dimension, embedding_json
                FROM memory_incidents
                WHERE {where}
                ORDER BY incident_id DESC
                LIMIT ?
                """,
                params,
            ).fetchall()

        results: list[dict[str, Any]] = []
        for row in rows:
            fix_commands = json.loads(row["fix_commands_json"])
            results.append({
                "incident_id": row["incident_id"],
                "mission_id": row["mission_id"],
                "summary": row["summary"],
                "root_cause": row["root_cause"],
                "affected_resource": row["affected_resource"],
                "fix_commands": fix_commands,
                "provider_model": row["provider_model"],
                "embedding_model": row["embedding_model"],
                "embedding_dimension": row["embedding_dimension"],
                "embedding": json.loads(row["embedding_json"]),
            })
        return results

    def save_incident(
        self,
        project_id: str,
        mission_id: str,
        root_cause: str,
        affected_resource: str,
        fix_commands: list[str],
        summary: str | None = None,
        provider_model: str = "",
        embedding_model: str = "",
        embedding: list[float] | None = None,
    ) -> str:
        incident_id = f"incident_{project_id}_{mission_id}"
        clean_summary = summary or f"{affected_resource}: {root_cause}"
        with self._connect() as db:
            db.execute(
                "INSERT OR IGNORE INTO memory_projects(project_id, name, metadata_json, created_utc) VALUES (?, ?, '{}', datetime('now'))",
                (project_id, project_id),
            )
            db.execute(
                "INSERT OR IGNORE INTO memory_missions(mission_id, project_id, objective, lifecycle_state, state_json, created_utc) VALUES (?, ?, '', 'UNKNOWN', '{}', datetime('now'))",
                (mission_id, project_id),
            )
            db.execute(
                """
                INSERT INTO memory_incidents(
                    incident_id, project_id, mission_id, summary, root_cause,
                    affected_resource, fix_commands_json, provider_model,
                    embedding_model, embedding_dimension, embedding_json, redacted
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
                ON CONFLICT(incident_id) DO UPDATE SET
                    summary=excluded.summary,
                    root_cause=excluded.root_cause,
                    affected_resource=excluded.affected_resource,
                    fix_commands_json=excluded.fix_commands_json,
                    provider_model=excluded.provider_model,
                    embedding_model=excluded.embedding_model,
                    embedding_dimension=excluded.embedding_dimension,
                    embedding_json=excluded.embedding_json
                """,
                (
                    incident_id,
                    project_id,
                    mission_id,
                    clean_summary,
                    root_cause,
                    affected_resource,
                    json.dumps(fix_commands, ensure_ascii=False),
                    provider_model,
                    embedding_model,
                    len(embedding or []),
                    json.dumps(embedding or [], ensure_ascii=False),
                ),
            )
        return incident_id

    def backup(self, destination: Path | str) -> Path:
        destination_path = Path(destination)
        destination_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as source, sqlite3.connect(destination_path) as target:
            source.backup(target)
        return destination_path

    def migrate_json_runs(self, runs_dir: Path | str, project_id: str = "legacy") -> dict[str, int]:
        """Best-effort migration of existing run JSON and memory index files."""
        import shutil

        from core.memory import _extract_mission_records

        runs = Path(runs_dir)
        original_index = runs / "memory_index.json"
        backup_index: Path | None = None
        if original_index.exists():
            backup_index = runs / "memory_index.json.pre_sqlite_backup"
            shutil.copy2(original_index, backup_index)

        migrated = 0
        skipped = 0
        if not runs.exists():
            return {"migrated": migrated, "skipped": skipped}

        for path in sorted(runs.glob("*.json")):
            if path.name == "memory_index.json" or path.name.endswith(".pre_sqlite_backup"):
                continue
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                skipped += 1
                continue

            records = _extract_mission_records(data)
            for record in records:
                mission_id = str(record.get("mission_id", ""))
                if not mission_id:
                    skipped += 1
                    continue
                self.save_incident(
                    project_id=project_id,
                    mission_id=mission_id,
                    root_cause=str(record.get("root_cause", "")),
                    affected_resource=str(record.get("affected_resource", "")),
                    fix_commands=[str(value) for value in record.get("fix_commands", [])],
                    summary=str(record.get("summary_text", "")),
                )
                migrated += 1
        return {"migrated": migrated, "skipped": skipped}

    def integrity_check(self) -> dict[str, Any]:
        """Run SQLite integrity and foreign-key checks."""
        with self._connect() as db:
            integrity_rows = db.execute("PRAGMA integrity_check").fetchall()
            foreign_key_rows = db.execute("PRAGMA foreign_key_check").fetchall()
        integrity = [str(row[0]) for row in integrity_rows]
        foreign_keys = [dict(row) for row in foreign_key_rows]
        return {
            "valid": integrity == ["ok"] and not foreign_keys,
            "integrity": integrity,
            "foreign_key_errors": foreign_keys,
        }

    def restore(self, source: Path | str) -> None:
        source_path = Path(source)
        if not source_path.exists():
            raise FileNotFoundError(source_path)
        with sqlite3.connect(source_path, timeout=30) as source_db:
            source_db.execute("PRAGMA query_only=ON")
            source_integrity = [str(row[0]) for row in source_db.execute("PRAGMA integrity_check")]
            if source_integrity != ["ok"]:
                raise RuntimeError(f"backup failed integrity check: {source_integrity}")

        with sqlite3.connect(source_path, timeout=30) as source_db, self._connect() as target_db:
            target_db.execute("PRAGMA foreign_keys=OFF")
            source_db.backup(target_db)
            target_db.execute("PRAGMA foreign_keys=ON")

        report = self.integrity_check()
        if not report["valid"]:
            raise RuntimeError("restored database failed integrity verification")
