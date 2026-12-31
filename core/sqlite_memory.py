"""SQLite-backed project and incident memory for local OpsForge deployments."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any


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

    def _initialize(self) -> None:
        with self._connect() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA foreign_keys=ON")
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS projects (
                    project_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    metadata_json TEXT NOT NULL DEFAULT '{}',
                    created_utc TEXT NOT NULL
                )
                """
            )
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS missions (
                    mission_id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL,
                    objective TEXT NOT NULL,
                    lifecycle_state TEXT NOT NULL,
                    state_json TEXT NOT NULL,
                    created_utc TEXT NOT NULL,
                    FOREIGN KEY(project_id) REFERENCES projects(project_id)
                )
                """
            )
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS incidents (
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
                    FOREIGN KEY(project_id) REFERENCES projects(project_id),
                    FOREIGN KEY(mission_id) REFERENCES missions(mission_id)
                )
                """
            )
            db.execute("CREATE INDEX IF NOT EXISTS idx_incidents_project ON incidents(project_id)")
            project_columns = {
                row[1] for row in db.execute("PRAGMA table_info(projects)").fetchall()
            }
            if "org_id" not in project_columns:
                db.execute("ALTER TABLE projects ADD COLUMN org_id TEXT NOT NULL DEFAULT 'default'")
            db.execute("CREATE INDEX IF NOT EXISTS idx_projects_org ON projects(org_id, created_utc)")

    def upsert_project(
        self,
        project_id: str,
        name: str,
        metadata: dict[str, Any] | None = None,
        *,
        org_id: str = "default",
    ) -> None:
        from core.state import utc_now_iso

        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            existing = db.execute(
                "SELECT org_id FROM projects WHERE project_id=?", (project_id,)
            ).fetchone()
            if existing is not None and str(existing["org_id"]) != org_id:
                db.rollback()
                raise ValueError("project_id is already in use")
            if existing is None:
                db.execute(
                    """
                    INSERT INTO projects(project_id, name, metadata_json, created_utc, org_id)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (project_id, name, json.dumps(metadata or {}, ensure_ascii=False), utc_now_iso(), org_id),
                )
            else:
                db.execute(
                    "UPDATE projects SET name=?, metadata_json=? WHERE project_id=? AND org_id=?",
                    (name, json.dumps(metadata or {}, ensure_ascii=False), project_id, org_id),
                )
            db.commit()

    def list_projects(self, *, org_id: str | None = None) -> list[dict[str, Any]]:
        with self._connect() as db:
            if org_id is None:
                rows = db.execute(
                    "SELECT project_id, name, metadata_json, created_utc FROM projects ORDER BY created_utc DESC"
                ).fetchall()
            else:
                rows = db.execute(
                    "SELECT project_id, name, metadata_json, created_utc FROM projects WHERE org_id=? ORDER BY created_utc DESC",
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

    def delete_project(self, project_id: str, *, org_id: str | None = None) -> bool:
        """Delete a project only if no mission or incident rows reference it."""
        with self._connect() as db:
            if org_id is None:
                exists = db.execute(
                    "SELECT 1 FROM projects WHERE project_id=?", (project_id,)
                ).fetchone()
            else:
                exists = db.execute(
                    "SELECT 1 FROM projects WHERE project_id=? AND org_id=?", (project_id, org_id)
                ).fetchone()
            if exists is None:
                return False
            mission_count = db.execute(
                "SELECT COUNT(*) FROM missions WHERE project_id=?", (project_id,)
            ).fetchone()[0]
            incident_count = db.execute(
                "SELECT COUNT(*) FROM incidents WHERE project_id=?", (project_id,)
            ).fetchone()[0]
            if mission_count or incident_count:
                return False
            cursor = db.execute("DELETE FROM projects WHERE project_id=?", (project_id,))
            return cursor.rowcount == 1

    def save_mission(self, project_id: str, mission_id: str, objective: str, lifecycle_state: str, state: dict[str, Any]) -> None:
        from core.state import utc_now_iso

        with self._connect() as db:
            db.execute(
                "INSERT OR IGNORE INTO projects(project_id, name, metadata_json, created_utc) VALUES (?, ?, '{}', ?)",
                (project_id, project_id, utc_now_iso()),
            )
            db.execute(
                """
                INSERT INTO missions(mission_id, project_id, objective, lifecycle_state, state_json, created_utc)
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
                FROM incidents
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
                "INSERT OR IGNORE INTO projects(project_id, name, metadata_json, created_utc) VALUES (?, ?, '{}', datetime('now'))",
                (project_id, project_id),
            )
            db.execute(
                "INSERT OR IGNORE INTO missions(mission_id, project_id, objective, lifecycle_state, state_json, created_utc) VALUES (?, ?, '', 'UNKNOWN', '{}', datetime('now'))",
                (mission_id, project_id),
            )
            db.execute(
                """
                INSERT INTO incidents(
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
