"""SQLite project memory, isolation, backup, and migration tests."""

import json
import sqlite3

from core.sqlite_memory import SQLiteMemory


def test_project_isolation_and_backup_restore(tmp_path) -> None:
    db_path = tmp_path / "opsforge.db"
    store = SQLiteMemory(db_path)

    store.save_mission("project-a", "mission-a", "OOM incident", "COMPLETED", {"mission_id": "mission-a"})
    store.save_incident(
        "project-a",
        "mission-a",
        "OOMKilled Exit Code 137",
        "deployment/payments-worker",
        ["kubectl set resources deployment/payments-worker --limits=memory=1Gi"],
    )
    store.save_incident(
        "project-b",
        "mission-b",
        "DNS NXDOMAIN",
        "service/coredns",
        ["kubectl rollout restart deployment/coredns"],
    )

    project_a = store.recall_incidents("project-a", "OOMKilled payments", limit=5)
    project_b = store.recall_incidents("project-b", "DNS NXDOMAIN", limit=5)

    assert len(project_a) == 1
    assert project_a[0]["affected_resource"] == "deployment/payments-worker"
    assert len(project_b) == 1
    assert project_b[0]["affected_resource"] == "service/coredns"

    backup = store.backup(tmp_path / "backup.db")
    assert backup.exists()

    integrity = store.integrity_check()
    assert integrity["valid"] is True

    restored = SQLiteMemory(tmp_path / "restored.db")
    restored.restore(backup)
    assert restored.integrity_check()["valid"] is True


def test_project_crud_and_reference_guard(tmp_path) -> None:
    store = SQLiteMemory(tmp_path / "opsforge.db")
    store.upsert_project("payments", "Payments", {"repository_scope": "payments/"})

    projects = store.list_projects()
    assert len(projects) == 1
    assert projects[0]["name"] == "Payments"
    assert projects[0]["metadata"]["repository_scope"] == "payments/"

    store.save_mission("payments", "mission-1", "Diagnose", "COMPLETED", {"mission_id": "mission-1"})
    assert store.delete_project("payments") is False

    with store._connect() as db:
        db.execute("DELETE FROM memory_missions WHERE project_id=?", ("payments",))
    assert store.delete_project("payments") is True
    assert store.list_projects() == []


def test_migration_preserves_backup_and_imports_records(tmp_path) -> None:
    run_dir = tmp_path / "runs"
    run_dir.mkdir()
    mission_file = run_dir / "mission_oom.json"
    mission_file.write_text(
        json.dumps({
            "mission_id": "mission_oom",
            "rca": {
                "root_cause": "payments-worker OOMKilled Exit Code 137",
                "affected_resource": "deployment/payments-worker",
                "fix_commands": ["kubectl set resources deployment/payments-worker --limits=memory=1Gi"],
            },
        }),
        encoding="utf-8",
    )
    (run_dir / "memory_index.json").write_text('{"mission_oom":[1.0,0.0]}', encoding="utf-8")

    store = SQLiteMemory(tmp_path / "opsforge.db")
    result = store.migrate_json_runs(run_dir, project_id="legacy-project")

    assert result["migrated"] == 1
    assert (run_dir / "memory_index.json.pre_sqlite_backup").exists()
    recalled = store.recall_incidents("legacy-project", "OOMKilled payments", limit=5)
    assert len(recalled) == 1


def test_github_repository_binding_is_unique_and_tenant_mapped(tmp_path) -> None:
    store = SQLiteMemory(tmp_path / "opsforge.db")
    store.upsert_project(
        "payments",
        "Payments",
        {
            "repository_scope": "payments/",
            "github_repository": "https://github.com/Acme/Payments.git",
        },
        org_id="org_acme",
    )

    project = store.find_project_by_github_repository("acme/payments")
    assert project is not None
    assert project["project_id"] == "payments"
    assert project["org_id"] == "org_acme"
    assert project["github_repository"] == "acme/payments"

    listed = store.list_projects(org_id="org_acme")
    assert listed[0]["metadata"]["github_repository"] == "acme/payments"

    # Updating only the project name/scope must not silently disconnect GitHub.
    store.upsert_project(
        "payments",
        "Payments Platform",
        {"repository_scope": "services/payments/"},
        org_id="org_acme",
    )
    still_connected = store.find_project_by_github_repository("acme/payments")
    assert still_connected is not None
    assert still_connected["name"] == "Payments Platform"

    try:
        store.upsert_project(
            "payments-copy",
            "Payments copy",
            {"github_repository": "ACME/PAYMENTS"},
            org_id="org_other",
        )
    except ValueError as exc:
        assert "already connected" in str(exc)
    else:
        raise AssertionError("one GitHub repository must not be bound to two tenant projects")


def test_github_delivery_ledger_is_idempotent_and_rejects_key_reuse(tmp_path) -> None:
    store = SQLiteMemory(tmp_path / "opsforge.db")
    store.upsert_project(
        "payments",
        "Payments",
        {"github_repository": "acme/payments"},
        org_id="org_acme",
    )

    fields = {
        "delivery_id": "12345678-1234-1234-1234-123456789012",
        "repository": "Acme/Payments",
        "org_id": "org_acme",
        "project_id": "payments",
        "mission_id": "mission_github_1",
        "event_fingerprint": "a" * 64,
    }
    created, first = store.register_github_delivery(**fields)
    duplicate, second = store.register_github_delivery(**fields)

    assert created is True
    assert duplicate is False
    assert first["mission_id"] == second["mission_id"]
    assert second["status"] == "queued"

    try:
        store.register_github_delivery(
            **(fields | {"repository": "acme/other-repo"})
        )
    except ValueError as exc:
        assert "reused with different event data" in str(exc)
    else:
        raise AssertionError("delivery identifiers must not be reusable for another repository")

    try:
        store.register_github_delivery(
            **(fields | {"event_fingerprint": "b" * 64})
        )
    except ValueError as exc:
        assert "reused with different event data" in str(exc)
    else:
        raise AssertionError("same delivery id must not be reused for another workflow payload")


def test_legacy_memory_tables_are_namespaced_before_alembic_schema(
    tmp_path,
    monkeypatch,
) -> None:
    db_path = tmp_path / "opsforge.db"
    with sqlite3.connect(db_path) as db:
        db.execute("PRAGMA foreign_keys=ON")
        db.executescript(
            """
            CREATE TABLE projects (
                project_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                metadata_json TEXT NOT NULL DEFAULT '{}',
                created_utc TEXT NOT NULL
            );
            CREATE TABLE missions (
                mission_id TEXT PRIMARY KEY,
                project_id TEXT NOT NULL,
                objective TEXT NOT NULL,
                lifecycle_state TEXT NOT NULL,
                state_json TEXT NOT NULL,
                created_utc TEXT NOT NULL,
                FOREIGN KEY(project_id) REFERENCES projects(project_id)
            );
            CREATE TABLE incidents (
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
            );
            CREATE INDEX idx_incidents_project ON incidents(project_id);
            CREATE TABLE github_webhook_deliveries (
                delivery_id TEXT PRIMARY KEY,
                repository TEXT NOT NULL,
                org_id TEXT NOT NULL,
                project_id TEXT NOT NULL,
                mission_id TEXT NOT NULL,
                event_fingerprint TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'queued',
                created_utc TEXT NOT NULL
            );
            INSERT INTO github_webhook_deliveries(
                delivery_id, repository, org_id, project_id, mission_id,
                event_fingerprint, status, created_utc
            ) VALUES (
                '12345678-1234-1234-1234-123456789012',
                'acme/payments',
                'default',
                'legacy',
                'legacy_mission',
                'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
                'queued',
                '2025-01-01T00:00:00+00:00'
            );
            INSERT INTO projects(project_id, name, metadata_json, created_utc)
            VALUES ('legacy', 'Legacy project', '{"repository_scope":"."}', '2025-01-01T00:00:00+00:00');
            INSERT INTO missions(
                mission_id, project_id, objective, lifecycle_state, state_json, created_utc
            ) VALUES (
                'legacy_mission', 'legacy', 'old mission', 'COMPLETED', '{}',
                '2025-01-01T00:00:00+00:00'
            );
            INSERT INTO incidents(
                incident_id, project_id, mission_id, summary, root_cause,
                affected_resource, fix_commands_json
            ) VALUES (
                'legacy_incident', 'legacy', 'legacy_mission', 'OOM incident',
                'OOMKilled', 'deployment/payments', '[]'
            );
            """
        )

    # The local-memory initializer migrates old table names without losing data.
    store = SQLiteMemory(db_path)
    assert store.list_projects()[0]["project_id"] == "legacy"
    assert store.recall_incidents("legacy", "OOM", limit=5)[0]["root_cause"] == "OOMKilled"
    assert store.integrity_check()["valid"] is True

    with sqlite3.connect(db_path) as db:
        table_names = {
            row[0]
            for row in db.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        assert {
            "memory_projects",
            "memory_missions",
            "memory_incidents",
            "memory_github_webhook_deliveries",
        } <= table_names
        assert "github_webhook_deliveries" not in table_names
        saved_delivery = db.execute(
            """
            SELECT delivery_id, repository, project_id, mission_id, event_fingerprint
            FROM memory_github_webhook_deliveries
            """
        ).fetchone()
        assert saved_delivery == (
            "12345678-1234-1234-1234-123456789012",
            "acme/payments",
            "legacy",
            "legacy_mission",
            "a" * 64,
        )
        assert "projects" not in table_names
        assert "missions" not in table_names
        assert "incidents" not in table_names
        assert db.execute("PRAGMA foreign_key_check").fetchall() == []

    # Alembic's ORM tables can now be installed without colliding with the
    # existing local-memory tables. Project identity is mirrored for FK use.
    from core.database import Base, dispose, engine, session_factory
    from core.models import Mission, Organization, Project

    dispose()
    monkeypatch.setenv("OPSFORGE_DB_BACKEND", "sqlite")
    monkeypatch.setenv("OPSFORGE_DB", str(db_path))
    try:
        Base.metadata.create_all(engine())
        with session_factory()() as session:
            session.add_all(
                [
                    Organization(
                        id="default",
                        slug="default",
                        name="Default",
                    ),
                    Organization(
                        id="org_acme",
                        slug="acme",
                        name="Acme",
                    ),
                ]
            )
            session.commit()

        # Reopening the memory store after Alembic creates the ORM tables
        # mirrors projects migrated from the legacy memory namespace.
        store = SQLiteMemory(db_path)
        with session_factory()() as session:
            legacy_durable_project = session.get(Project, "legacy")
            assert legacy_durable_project is not None
            assert legacy_durable_project.org_id == "default"

        store.upsert_project(
            "payments",
            "Payments",
            {"repository_scope": "payments/", "github_repository": "acme/payments"},
            org_id="org_acme",
        )

        from core.mission_events import create_mission_record

        record = create_mission_record(
            mission_id="mission_github_durable",
            org_id="org_acme",
            project_id="payments",
            user_goal="Investigate failed CI",
        )
        assert record is not None
        with session_factory()() as session:
            durable_project = session.get(Project, "payments")
            durable_mission = session.get(Mission, "mission_github_durable")
            assert durable_project is not None
            assert durable_project.org_id == "org_acme"
            assert durable_mission is not None
            assert durable_mission.project_id == "payments"

        assert store.find_project_by_github_repository("acme/payments") is not None
        assert store.integrity_check()["valid"] is True
    finally:
        dispose()
