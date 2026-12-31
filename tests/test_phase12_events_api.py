"""Phase 12 typed events, replay, queue, and API contract tests."""

import json

import pytest
from fastapi.testclient import TestClient

from core.events import replay_saved_mission
from core.mission_queue import MissionQueue
from core.state import OpsState, TraceEvent


@pytest.fixture(autouse=True)
def _dev_auth(monkeypatch) -> None:
    monkeypatch.setenv("OPSFORGE_AUTH_MODE", "dev")
    monkeypatch.setenv("OPSFORGE_DEV_ROLE", "admin")


def test_mission_queue_is_idempotent_and_cancellable(tmp_path) -> None:
    queue = MissionQueue(tmp_path / "queue.db")
    first = queue.submit("mission-1", {"user_goal": "Audit Dockerfile"})
    second = queue.submit("mission-1", {"user_goal": "Different goal"})

    assert first["mission_id"] == "mission-1"
    assert second["payload"]["user_goal"] == "Audit Dockerfile"
    assert second["status"] == "queued"

    cancelled = queue.cancel("mission-1")
    assert cancelled["status"] == "cancelled"
    assert cancelled["lifecycle_state"] == "CANCELLED"


def test_replay_saved_mission_from_jsonl(tmp_path) -> None:
    mission_id = "mission_replay"
    jsonl = tmp_path / f"{mission_id}.jsonl"
    jsonl.write_text(
        json.dumps({"step": 1, "agent": "supervisor", "action": "route", "status": "ok"}) + "\n",
        encoding="utf-8",
    )

    events = replay_saved_mission(tmp_path, mission_id)
    assert len(events) == 1
    assert events[0].event_type == "trace_step"
    assert events[0].payload["replay"] is True


def test_api_health_and_mission_contract(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("OPSFORGE_DB", str(tmp_path / "api.db"))
    monkeypatch.delenv("OPSFORGE_ACCESS_CODE", raising=False)

    import api

    api._queue = MissionQueue(tmp_path / "api.db")
    client = TestClient(api.app)

    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    created = client.post(
        "/api/missions",
        json={"mission_id": "mission-api", "user_goal": "Audit deployment", "max_inr": 5.0},
    )
    assert created.status_code == 202
    assert created.json()["mission_id"] == "mission-api"

    cancelled = client.post("/api/missions/mission-api/cancel", json={"reason": "test"})
    assert cancelled.status_code == 200
    assert cancelled.json()["status"] == "cancelled"


def test_worker_bridge_executes_queued_noop_mission(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("OPSFORGE_DB", str(tmp_path / "worker.db"))
    monkeypatch.delenv("SARVAM_API_KEY", raising=False)

    from core.mission_queue import MissionQueue
    from core.worker import execute_queued_job

    queue = MissionQueue(tmp_path / "worker.db")
    job = queue.submit("mission-worker", {"user_goal": "Diagnose", "max_inr": 1.0})
    state = execute_queued_job(job, runs_dir=str(tmp_path / "runs"))

    assert state["mission_id"] == "mission-worker"
    assert state["lifecycle_state"] in {"COMPLETED", "FAILED", "CANCELLED", "BUDGET_EXHAUSTED"}
    updated = queue.get("mission-worker")
    assert updated["status"] in {"completed", "failed", "cancelled", "running"}


def test_api_approval_and_artifact_contract(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("OPSFORGE_DB", str(tmp_path / "api.db"))
    monkeypatch.delenv("OPSFORGE_ACCESS_CODE", raising=False)

    from core.approvals import ApprovalQueue, ApprovalRequest

    queue = ApprovalQueue(tmp_path / "api.db")
    created = queue.create(ApprovalRequest(
        request_id="approval-phase13",
        mission_id="mission-phase13",
        task_id="task-remediator",
        operation="remediate:Dockerfile",
        scope=["Dockerfile"],
        autonomy_level="L3",
        risk_class="high",
        impact="Dockerfile update",
        validation_evidence=["scanner passed"],
    ))

    from fastapi.testclient import TestClient

    import api
    import core.approvals

    monkeypatch.setattr(core.approvals, "shared_approval_queue", lambda: queue)
    client = TestClient(api.app)
    listed = client.get("/api/approvals")
    assert listed.status_code == 200
    assert any(item["request_id"] == created.request_id for item in listed.json()["pending"])

    decided = client.post(
        "/api/approvals/approval-phase13/decide",
        json={"decision": "approved", "reason": "verified scope"},
    )
    assert decided.status_code == 200
    assert decided.json()["status"] == "approved"


def test_phase15_health_metrics_rbac_and_multi_repo_api(tmp_path, monkeypatch) -> None:
    monkeypatch.delenv("OPSFORGE_ACCESS_CODE", raising=False)
    monkeypatch.setenv("OPSFORGE_DB_BACKEND", "sqlite")
    monkeypatch.setenv("OPSFORGE_DB", str(tmp_path / "phase15.db"))

    from fastapi.testclient import TestClient

    import api

    api._queue = __import__("core.mission_queue", fromlist=["MissionQueue"]).MissionQueue(tmp_path / "phase15_jobs.db")
    client = TestClient(api.app)

    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json()["persistence"]["backend"] == "sqlite"

    metrics = client.get("/api/metrics")
    assert metrics.status_code == 200
    assert "opsforge_missions_saved" in metrics.json()["metrics"]

    # A client-supplied role header is never trusted. Only the server-side
    # membership role (dev principal here) may grant a permission.
    monkeypatch.setenv("OPSFORGE_DEV_ROLE", "viewer")
    denied = client.post(
        "/api/missions",
        headers={"X-OpsForge-Role": "admin"},
        json={"mission_id":"viewer-denied", "user_goal":"Audit", "max_inr":1.0},
    )
    assert denied.status_code == 403

    multi = tmp_path / "multi"
    multi.mkdir()
    monkeypatch.setenv("OPSFORGE_DEV_ROLE", "operator")
    submitted = client.post(
        "/api/missions",
        headers={"X-OpsForge-Role": "viewer"},
        json={"mission_id":"multi-ok", "user_goal":"Audit", "repository_roots":[str(multi)], "max_inr":1.0},
    )
    assert submitted.status_code in {202, 400}


def test_projects_and_provider_api_contract(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("OPSFORGE_DB", str(tmp_path / "phase14.db"))
    monkeypatch.delenv("OPSFORGE_ACCESS_CODE", raising=False)

    from fastapi.testclient import TestClient

    import api

    client = TestClient(api.app)
    saved = client.post("/api/projects", json={"project_id":"payments", "name":"Payments", "repository_scope":"services/payments"})
    assert saved.status_code == 200
    assert saved.json()["status"] == "saved"

    listed = client.get("/api/projects")
    assert listed.status_code == 200
    assert any(item["project_id"] == "payments" for item in listed.json()["projects"])

    providers = client.get("/api/providers")
    assert providers.status_code == 200
    assert isinstance(providers.json()["providers"], list)

    for provider in providers.json()["providers"]:
        ping = client.post(f"/api/providers/{provider['name']}/ping")
        assert ping.status_code in {200, 404}


def test_golden_set_offline_harness_is_available() -> None:
    from pathlib import Path

    source = Path("bench/run_eval.py").read_text(encoding="utf-8")
    assert "100% deterministic & offline" in source
    assert "evaluate()" in source


def test_history_budget_audit_and_memory_contract(tmp_path, monkeypatch) -> None:
    monkeypatch.delenv("OPSFORGE_ACCESS_CODE", raising=False)

    runs = tmp_path / "runs"
    runs.mkdir()
    snapshot = {
        "mission_id": "mission-history",
        "lifecycle_state": "COMPLETED",
        "done": True,
        "ledger": [{"estimated_inr": 1.25}],
        "trace": [{"step": 1}],
        "static_findings": [{"rule_id": "OF-DOC-001"}],
        "rca": {"root_cause": "OOMKilled exit 137", "affected_resource": "pod/payments", "fix_commands": []},
    }
    (runs / "mission_history.json").write_text(__import__("json").dumps(snapshot), encoding="utf-8")

    monkeypatch.chdir(tmp_path)
    from fastapi.testclient import TestClient

    import api

    api._queue = __import__("core.mission_queue", fromlist=["MissionQueue"]).MissionQueue(tmp_path / "jobs.db")
    client = TestClient(api.app)

    missions = client.get("/api/missions")
    assert missions.status_code == 200
    assert any(item["mission_id"] == "mission-history" for item in missions.json()["missions"])

    budget = client.get("/api/budget")
    assert budget.status_code == 200
    assert budget.json()["historical_mission_count"] >= 1
    assert budget.json()["historical_mission_spend_inr"] >= 1.25

    audit = client.get("/api/audit")
    assert audit.status_code == 200
    assert "verification" in audit.json()

    memory = client.get("/api/memory/search", params={"query": "OOMKilled", "limit": 5})
    assert memory.status_code == 200
    assert isinstance(memory.json()["results"], list)


def test_approval_resume_contract(tmp_path, monkeypatch) -> None:
    monkeypatch.delenv("OPSFORGE_ACCESS_CODE", raising=False)

    from core.approvals import ApprovalQueue, ApprovalRequest

    queue = ApprovalQueue(tmp_path / "resume.db")
    queue.create(ApprovalRequest(
        request_id="mission-resume:Dockerfile",
        mission_id="mission-resume",
        task_id="remediate:Dockerfile",
        operation="remediate:Dockerfile",
        scope=["Dockerfile"],
        autonomy_level="L3",
        risk_class="high",
        impact="Dockerfile mutation",
        validation_evidence=["isolated patch"],
    ))

    import core.approvals

    monkeypatch.setattr(core.approvals, "shared_approval_queue", lambda: queue)

    from fastapi.testclient import TestClient

    import api

    api._queue = __import__("core.mission_queue", fromlist=["MissionQueue"]).MissionQueue(tmp_path / "jobs.db")
    api._queue.submit("mission-resume", {"user_goal": "Harden Dockerfile"})

    runs = tmp_path / "runs"
    runs.mkdir()
    from core.state import OpsState

    state = OpsState(mission_id="mission-resume", lifecycle_state="WAITING_FOR_APPROVAL")
    state.pending_approvals = [{"request_id": "mission-resume:Dockerfile", "path": "Dockerfile"}]
    (runs / "mission-resume.json").write_text(state.to_json(), encoding="utf-8")

    monkeypatch.chdir(tmp_path)
    client = TestClient(api.app)
    response = client.post(
        "/api/approvals/mission-resume:Dockerfile/decide",
        json={"decision": "approved", "reason": "verified"},
    )

    assert response.status_code == 200
    assert response.json()["status"] == "approved"
    job = api._queue.get("mission-resume")
    assert job is not None


def test_typed_mission_event_from_trace() -> None:
    from core.events import event_from_trace, mission_state_event

    state = OpsState(mission_id="mission-event", lifecycle_state="RUNNING")
    event = event_from_trace(
        "mission-event",
        1,
        TraceEvent(step=1, agent="supervisor", action="route", status="ok"),
    )
    state_event = mission_state_event("mission-event", 2, state)

    assert event.event_type == "trace_step"
    assert event.payload["agent"] == "supervisor"
    assert state_event.event_type == "mission_state"
    assert state_event.payload["lifecycle_state"] == "RUNNING"


def test_budget_policy_api_crud_and_tenant_scoped_usage(tmp_path, monkeypatch) -> None:
    from core.database import Base, dispose, engine

    database_path = tmp_path / "budget-policy-api.db"
    monkeypatch.setenv("OPSFORGE_DB_BACKEND", "sqlite")
    monkeypatch.setenv("OPSFORGE_DB", str(database_path))
    monkeypatch.delenv("OPSFORGE_ACCESS_CODE", raising=False)
    dispose()
    Base.metadata.create_all(engine())

    import api

    api._queue = MissionQueue(database_path)
    client = TestClient(api.app)

    missing = client.get("/api/budget/policies")
    assert missing.status_code == 200
    assert missing.json()["migration_required"] is False
    assert missing.json()["policies"] == []

    created = client.post(
        "/api/budget/policies",
        json={
            "name": "default guardrails",
            "daily_cap_inr": 3.0,
            "per_mission_cap_inr": 1.25,
            "worker_step_cap": 4,
            "is_active": True,
        },
    )
    assert created.status_code == 201
    policy_id = created.json()["policy"]["id"]

    listing = client.get("/api/budget/policies")
    assert listing.status_code == 200
    assert listing.json()["effective"] == {
        "daily_cap_inr": 3.0,
        "per_mission_cap_inr": 1.25,
        "worker_step_cap": 4,
        "policy_count": 1,
    }

    budget = client.get("/api/budget")
    assert budget.status_code == 200
    assert budget.json()["budget_scope"] == "organization"
    assert budget.json()["daily_cap_inr"] == 3.0
    assert budget.json()["per_mission_cap_inr"] == 1.25

    updated = client.put(
        f"/api/budget/policies/{policy_id}",
        json={
            "name": "restricted guardrails",
            "daily_cap_inr": 2.0,
            "per_mission_cap_inr": 0.75,
            "worker_step_cap": 2,
            "is_active": True,
        },
    )
    assert updated.status_code == 200
    assert updated.json()["policy"]["daily_cap_inr"] == 2.0

    deactivated = client.delete(f"/api/budget/policies/{policy_id}")
    assert deactivated.status_code == 200
    assert deactivated.json()["policy"]["is_active"] is False
    assert client.get("/api/budget/policies").json()["effective"] is None

    dispose()
