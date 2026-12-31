"""FastAPI contract tests for signed, tenant-mapped GitHub Actions failures."""

from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any

import pytest
from fastapi.testclient import TestClient

import api
from core.mission_queue import MissionQueue
from core.sqlite_memory import SQLiteMemory


@pytest.fixture
def webhook_client(tmp_path, monkeypatch: pytest.MonkeyPatch) -> tuple[TestClient, MissionQueue, SQLiteMemory]:
    database_path = tmp_path / "github-webhook.db"
    monkeypatch.setenv("OPSFORGE_DB_BACKEND", "sqlite")
    monkeypatch.setenv("OPSFORGE_DB", str(database_path))
    monkeypatch.setenv("OPSFORGE_GITHUB_WEBHOOK_SECRET", "webhook-test-secret")
    queue = MissionQueue(database_path)
    store = SQLiteMemory(database_path)
    store.upsert_project(
        "payments",
        "Payments",
        {
            "repository_scope": "payments/",
            "github_repository": "acme/payments",
        },
        org_id="org_acme",
    )
    monkeypatch.setattr(api, "_queue", queue)
    monkeypatch.setattr(api, "create_mission_record", lambda **_kwargs: None)
    return TestClient(api.app), queue, store


def _payload(repository: str = "Acme/Payments") -> dict[str, Any]:
    return {
        "action": "completed",
        "repository": {"full_name": repository, "private": False},
        "workflow_run": {
            "id": 54321,
            "run_number": 9,
            "run_attempt": 1,
            "status": "completed",
            "conclusion": "failure",
            "name": "CI",
            "event": "push",
            "head_branch": "main",
            "head_sha": "b" * 40,
            "actor": {"login": "ci-bot"},
        },
    }


def _post_event(
    client: TestClient,
    payload: dict[str, Any],
    *,
    delivery: str = "12345678-1234-1234-1234-123456789012",
    secret: str = "webhook-test-secret",
) -> Any:
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    digest = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return client.post(
        "/api/webhooks/github",
        content=body,
        headers={
            "Content-Type": "application/json",
            "X-GitHub-Event": "workflow_run",
            "X-GitHub-Delivery": delivery,
            "X-Hub-Signature-256": f"sha256={digest}",
        },
    )


def test_signed_failure_is_tenant_mapped_and_idempotent(webhook_client) -> None:
    client, queue, _store = webhook_client
    payload = _payload()

    first = _post_event(client, payload)
    second = _post_event(client, payload)

    assert first.status_code == 202
    assert first.json()["accepted"] is True
    assert first.json()["ignored"] is False
    assert first.json()["duplicate"] is False

    assert second.status_code == 202
    assert second.json()["duplicate"] is True
    assert second.json()["mission_id"] == first.json()["mission_id"]

    jobs = queue.list(org_id="org_acme")
    assert len(jobs) == 1
    assert jobs[0]["payload"]["project_id"] == "payments"
    assert jobs[0]["payload"]["github_actions"]["repository"] == "acme/payments"
    assert jobs[0]["payload"]["github_actions"]["head_sha"] == "b" * 40


def test_invalid_signature_cannot_enqueue_a_mission(webhook_client) -> None:
    client, queue, _store = webhook_client
    response = _post_event(client, _payload(), secret="wrong-secret")

    assert response.status_code == 401
    assert queue.list(org_id="org_acme") == []


def test_delivery_id_reuse_with_a_different_commit_is_rejected(webhook_client) -> None:
    client, queue, _store = webhook_client
    delivery = "12345678-1234-1234-1234-123456789012"

    first = _post_event(client, _payload(), delivery=delivery)
    assert first.status_code == 202
    assert first.json()["duplicate"] is False

    changed = _payload()
    changed["workflow_run"]["head_sha"] = "d" * 40
    conflict = _post_event(client, changed, delivery=delivery)

    assert conflict.status_code == 409
    jobs = queue.list(org_id="org_acme")
    assert len(jobs) == 1
    assert jobs[0]["payload"]["github_actions"]["head_sha"] == "b" * 40


def test_oversized_webhook_body_is_rejected(webhook_client) -> None:
    client, queue, _store = webhook_client
    response = client.post(
        "/api/webhooks/github",
        content=b"x" * (1024 * 1024 + 1),
        headers={
            "Content-Type": "application/json",
            "X-GitHub-Event": "workflow_run",
            "Content-Length": str(1024 * 1024 + 1),
        },
    )

    assert response.status_code == 413
    assert queue.list() == []


def test_unregistered_repository_is_ignored_without_creating_a_job(webhook_client) -> None:
    client, queue, _store = webhook_client
    response = _post_event(client, _payload("other-org/unknown"))

    assert response.status_code == 202
    assert response.json()["ignored"] is True
    assert response.json()["reason"] == "repository_not_registered"
    assert queue.list() == []


def test_successful_workflow_event_is_ignored(webhook_client) -> None:
    client, queue, _store = webhook_client
    payload = _payload()
    payload["workflow_run"]["conclusion"] = "success"

    response = _post_event(client, payload)

    assert response.status_code == 202
    assert response.json()["ignored"] is True
    assert response.json()["reason"] == "not_a_completed_workflow_failure"
    assert queue.list() == []


def test_signed_webhook_enqueues_postgresql_project_mission(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import core.project_registry as project_registry

    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session

    from core.mission_queue_postgres import PostgresMissionQueue
    from core.models import Base, Organization
    from core.postgres_stores import PostgresProjectStore

    engine = create_engine(
        f"sqlite:///{tmp_path / 'postgres-webhook-contract.db'}",
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(engine)
    with Session(engine) as session:
        session.add(Organization(id="org_acme", slug="acme", name="Acme"))
        session.commit()

    projects = PostgresProjectStore(engine_override=engine)
    projects.upsert_project(
        "payments",
        "Payments",
        {"repository_scope": "services/payments/", "github_repository": "acme/payments"},
        org_id="org_acme",
    )
    queue = PostgresMissionQueue(engine_override=engine)

    monkeypatch.setenv("OPSFORGE_DB_BACKEND", "postgresql")
    monkeypatch.setenv("OPSFORGE_GITHUB_WEBHOOK_SECRET", "webhook-test-secret")
    monkeypatch.setattr(project_registry, "get_project_registry", lambda: projects)
    monkeypatch.setattr(api, "_queue", queue)
    monkeypatch.setattr(api, "create_mission_record", lambda **_kwargs: None)

    response = _post_event(
        TestClient(api.app),
        _payload(),
        delivery="98765432-1234-1234-1234-123456789012",
    )

    assert response.status_code == 202
    assert response.json()["accepted"] is True
    assert response.json()["duplicate"] is False
    mission_id = response.json()["mission_id"]

    queued = queue.get(mission_id, org_id="org_acme")
    assert queued is not None
    assert queued["payload"]["project_id"] == "payments"
    assert queued["payload"]["github_actions"]["repository"] == "acme/payments"

    with Session(engine) as session:
        from core.models import Mission

        mission = session.get(Mission, mission_id)
        assert mission is not None
        assert mission.org_id == "org_acme"
        assert mission.project_id == "payments"
        assert mission.status == "queued"

    duplicate = _post_event(
        TestClient(api.app),
        _payload(),
        delivery="98765432-1234-1234-1234-123456789012",
    )
    assert duplicate.status_code == 202
    assert duplicate.json()["duplicate"] is True
    engine.dispose()


def test_webhook_fails_closed_when_secret_is_not_configured(
    webhook_client,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client, queue, _store = webhook_client
    monkeypatch.delenv("OPSFORGE_GITHUB_WEBHOOK_SECRET")

    body = json.dumps(_payload()).encode("utf-8")
    response = client.post(
        "/api/webhooks/github",
        content=body,
        headers={"X-GitHub-Event": "workflow_run"},
    )

    assert response.status_code == 503
    assert queue.list() == []


def test_mission_enqueue_is_idempotent_across_queue_instances(tmp_path) -> None:
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    database_path = tmp_path / "concurrent-webhook.db"
    barrier = Barrier(6)
    queues = [MissionQueue(database_path) for _ in range(6)]

    def submit(index: int) -> dict[str, Any]:
        barrier.wait(timeout=10)
        return queues[index].submit(
            "mission_github_concurrent",
            {"user_goal": "Investigate the same GitHub Actions delivery"},
            org_id="org_acme",
        )

    with ThreadPoolExecutor(max_workers=6) as pool:
        jobs = list(pool.map(submit, range(6)))

    assert {job["mission_id"] for job in jobs} == {"mission_github_concurrent"}
    assert len(MissionQueue(database_path).list(org_id="org_acme")) == 1
