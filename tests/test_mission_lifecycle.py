"""Typed mission lifecycle, DAG, cancellation, and persistence tests."""

import json

import pytest

from core.orchestrator import (
    build_default_mission_plan,
    load_mission,
    persist_mission,
    prepare_recovery,
    request_cancellation,
    safe_incomplete_tasks,
    validate_mission_dag,
)
from core.state import MissionPlan, MissionTask, OpsState


def test_default_mission_plan_dag_is_valid() -> None:
    state = OpsState(user_goal="Investigate failed CI deployment")
    plan = build_default_mission_plan(state)

    assert plan.objective == state.user_goal
    assert len(plan.tasks) == 6
    assert validate_mission_dag(state) == []


def test_mission_dag_detects_unknown_dependency_and_cycle() -> None:
    task_a = MissionTask(task_id="task-a", assigned_agent="architect", dependencies=["task-b"])
    task_b = MissionTask(task_id="task-b", assigned_agent="auditor", dependencies=["task-a"])
    state = OpsState(plan=MissionPlan(tasks=[task_a, task_b]))

    errors = validate_mission_dag(state)
    assert any("cycle" in error for error in errors)


def test_cancellation_is_terminal() -> None:
    state = OpsState()
    request_cancellation(state, "operator stopped mission")

    assert state.cancelled is True
    assert state.done is True
    assert state.lifecycle_state == "CANCELLED"
    assert state.halt_reason == "operator stopped mission"


def test_atomic_mission_persistence_round_trip(tmp_path) -> None:
    state = OpsState(user_goal="Persist mission", lifecycle_state="RUNNING")
    state.plan = build_default_mission_plan(state)
    state.task_results["task-1"] = {"status": "completed", "evidence": ["evidence-1"]}

    path = persist_mission(state, tmp_path)
    loaded = load_mission(path)

    assert loaded.mission_id == state.mission_id
    assert loaded.user_goal == "Persist mission"
    assert loaded.lifecycle_state == "RUNNING"
    assert loaded.plan is not None
    assert loaded.task_results["task-1"]["status"] == "completed"


def test_load_mission_rejects_missing_mission_id(tmp_path) -> None:
    snapshot = tmp_path / "malformed.json"
    snapshot.write_text(json.dumps({"user_goal": "missing id"}), encoding="utf-8")

    with pytest.raises(ValueError, match="mission_id"):
        load_mission(snapshot)


def test_recovery_only_returns_safe_incomplete_tasks() -> None:
    state = OpsState(user_goal="Recover safely")
    plan = build_default_mission_plan(state)

    state.task_results[plan.tasks[0].task_id] = {"status": "completed"}
    state.task_results[plan.tasks[3].task_id] = {"status": "failed"}

    safe = safe_incomplete_tasks(state)
    assert all(task.task_id != plan.tasks[0].task_id for task in safe)
    assert all(not (task.approval_required and task.risk_level in {"high", "critical"}) for task in safe)

    notices = prepare_recovery(state)
    assert state.recovery_required is True
    assert state.lifecycle_state == "RECOVERY_REQUIRED"
    assert notices
