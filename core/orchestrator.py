"""Pure-Python OpsForge mission orchestrator (zero LangGraph/CrewAI/Streamlit)."""

from __future__ import annotations

import json
from collections.abc import Callable, Generator
from dataclasses import asdict
from pathlib import Path
from typing import Any

from agents import architect, auditor, comms, debugger, judge, remediator, supervisor
from core.state import MissionPlan, MissionTask, OpsState, TraceEvent

WORKER_DISPATCH: dict[str, Callable[[OpsState, Any], TraceEvent]] = {
    "architect": architect.run,
    "auditor": auditor.run,
    "remediator": remediator.run,
    "debugger": debugger.run,
    "comms": comms.run,
}


def persist_mission(state: OpsState, runs_dir: Path | str = "runs") -> Path:
    """Atomically persist mission state for recovery and restart support."""
    directory = Path(runs_dir)
    directory.mkdir(parents=True, exist_ok=True)
    target = directory / f"{state.mission_id}.json"
    temporary = directory / f"{state.mission_id}.json.tmp"
    payload = state.to_json()
    try:
        with temporary.open("w", encoding="utf-8") as handle:
            handle.write(payload)
            handle.flush()
            import os

            os.fsync(handle.fileno())
        temporary.replace(target)
    except Exception:
        temporary.unlink(missing_ok=True)
        raise
    return target


def load_mission(path: Path | str) -> OpsState:
    """Load an existing OpsState JSON snapshot with structural validation."""
    source = Path(path)
    data = json.loads(source.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("mission snapshot must contain a JSON object")
    mission_id = str(data.get("mission_id", "")).strip()
    if not mission_id:
        raise ValueError("mission snapshot missing mission_id")

    state = OpsState()
    for key, value in data.items():
        if hasattr(state, key):
            if key == "messages":
                from core.state import AgentMessage

                value = [AgentMessage(**item) if isinstance(item, dict) else item for item in value]
            elif key == "trace":
                from core.state import TraceEvent

                value = [TraceEvent(**item) if isinstance(item, dict) else item for item in value]
            elif key == "ledger":
                from core.state import LedgerEntry

                value = [LedgerEntry(**item) if isinstance(item, dict) else item for item in value]
            elif key == "plan" and isinstance(value, dict):
                raw_tasks = value.get("tasks", [])
                tasks = [
                    MissionTask(**task) if isinstance(task, dict) else task
                    for task in raw_tasks
                ]
                value["tasks"] = tasks
                value = MissionPlan(**value)
            setattr(state, key, value)
    return state


def _append_jsonl(path: Path, event: TraceEvent) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(asdict(event), ensure_ascii=False) + "\n")


def build_default_mission_plan(state: OpsState) -> MissionPlan:
    """Build a deterministic baseline plan for the existing seven-agent architecture."""
    tasks = [
        MissionTask(assigned_agent="architect", responsibility="Validate objective and map repository scope", risk_level="low"),
        MissionTask(assigned_agent="debugger", responsibility="Classify failures and produce RCA", risk_level="medium"),
        MissionTask(assigned_agent="auditor", responsibility="Run deterministic scanners and policy gate", risk_level="high", approval_required=True),
        MissionTask(assigned_agent="remediator", responsibility="Patch only approved in-scope files in an isolated worktree", risk_level="high", approval_required=True),
        MissionTask(assigned_agent="comms", responsibility="Prepare report and runbook", risk_level="low"),
        MissionTask(assigned_agent="judge", responsibility="Evaluate evidence quality and mission success", risk_level="low"),
    ]
    for index, task in enumerate(tasks):
        task.dependencies = [tasks[index - 1].task_id] if index > 0 else []
        task.idempotency_key = f"{state.mission_id}:{task.task_id}"
    plan = MissionPlan(
        objective=state.user_goal,
        project_id=state.mission_id,
        supported_task_types=["engineering", "audit", "remediation", "incident"],
        tasks=tasks,
        completion_criteria=["validation completed", "deterministic gate resolved", "evidence linked"],
        recovery_strategy="Resume only safe incomplete tasks and never duplicate completed mutation",
    )
    state.plan = plan
    return plan


def validate_mission_dag(state: OpsState) -> list[str]:
    """Validate task dependencies and detect cycles before dispatch."""
    if state.plan is None:
        return []

    task_ids = {task.task_id for task in state.plan.tasks}
    errors: list[str] = []
    visiting: set[str] = set()
    visited: set[str] = set()

    def visit(task_id: str) -> None:
        if task_id in visiting:
            errors.append(f"dependency cycle detected at {task_id}")
            return
        if task_id in visited:
            return
        visiting.add(task_id)
        task = next((item for item in state.plan.tasks if item.task_id == task_id), None)
        if task is None:
            errors.append(f"unknown task {task_id}")
            visiting.remove(task_id)
            return
        for dependency in task.dependencies:
            if dependency not in task_ids:
                errors.append(f"task {task_id} depends on unknown task {dependency}")
            else:
                visit(dependency)
        visiting.remove(task_id)
        visited.add(task_id)

    for task in state.plan.tasks:
        visit(task.task_id)
    return list(dict.fromkeys(errors))


def safe_incomplete_tasks(state: OpsState) -> list[MissionTask]:
    """Return only unresolved tasks that do not represent completed mutations."""
    if state.plan is None:
        return []

    safe: list[MissionTask] = []
    for task in state.plan.tasks:
        result = state.task_results.get(task.task_id)
        status = str(result.get("status", "pending")) if isinstance(result, dict) else "pending"
        if status not in {"completed", "cancelled", "halted"}:
            if not task.approval_required or task.risk_level not in {"high", "critical"}:
                safe.append(task)
    return safe


def _task_status(state: OpsState, task: MissionTask) -> str:
    result = state.task_results.get(task.task_id)
    return str(result.get("status", "pending")) if isinstance(result, dict) else "pending"


def prepare_recovery(state: OpsState) -> list[str]:
    """Prepare a mission for safe recovery after restart or provider failure.

    A mission is COMPLETED only when every planned task reached a terminal
    state. Incomplete high-risk/approval tasks are never silently ignored:
    they force RECOVERY_REQUIRED with explicit operator-action notices.
    """
    if state.cancelled:
        state.lifecycle_state = "CANCELLED"
        return ["Mission is cancelled; recovery is not allowed"]
    if state.plan is None:
        state.recovery_required = False
        state.lifecycle_state = "COMPLETED"
        return []

    safe = safe_incomplete_tasks(state)
    all_incomplete = [task for task in state.plan.tasks if _task_status(state, task) not in {"completed", "cancelled", "halted"}]
    duplicate_ids = {
        task.task_id
        for task in state.plan.tasks
        if _task_status(state, task) == "completed"
    }

    if not all_incomplete:
        state.recovery_required = False
        state.lifecycle_state = "COMPLETED"
        return []

    state.recovery_required = True
    state.lifecycle_state = "RECOVERY_REQUIRED"
    notices = [
        f"recovery task {task.task_id} is incomplete; duplicate completed IDs: {sorted(duplicate_ids)}"
        for task in safe
    ]
    unsafe = [task for task in all_incomplete if task not in safe]
    notices.extend(
        f"task {task.task_id} is incomplete but requires explicit operator approval/re-run "
        f"(risk={task.risk_level}); never auto-recovered"
        for task in unsafe
    )
    return notices


def request_cancellation(state: OpsState, reason: str = "cancelled by operator") -> None:
    """Mark a mission cancelled before any subsequent task dispatch or mutation."""
    state.cancelled = True
    state.done = True
    state.lifecycle_state = "CANCELLED"
    state.halt_reason = reason


def _classify_failure(exc: BaseException) -> str:
    """Map worker/route exceptions to honest lifecycle states."""
    from core.budget import DailyBudgetExceededError
    from core.providers.base import ProviderUnavailableError, ToolUnavailableError

    if isinstance(exc, DailyBudgetExceededError):
        return "BUDGET_EXHAUSTED"
    if isinstance(exc, ProviderUnavailableError):
        return "WAITING_FOR_MODEL"
    if isinstance(exc, ToolUnavailableError):
        return "WAITING_FOR_TOOL"
    return "FAILED"


_PARKED_STATES = {"WAITING_FOR_MODEL", "WAITING_FOR_TOOL"}


def _safe_error_note(where: str, exc: BaseException) -> str:
    from core.client import mask_secrets

    return f"{where} error: {type(exc).__name__}: {mask_secrets(str(exc))}"


def _plan_task_for(state: OpsState, agent_name: str) -> MissionTask | None:
    """Return the first non-terminal plan task assigned to this agent."""
    if state.plan is None:
        return None
    return next(
        (
            task
            for task in state.plan.tasks
            if task.assigned_agent == agent_name
            and _task_status(state, task) not in {"completed", "cancelled", "halted", "skipped"}
        ),
        None,
    )


def _record_task_completion(state: OpsState, task: MissionTask, ev: TraceEvent) -> None:
    """Record plan-task completion with evidence and its idempotency key."""
    state.task_results[task.task_id] = {
        "status": "completed",
        "agent": task.assigned_agent,
        "idempotency_key": task.idempotency_key,
        "evidence": [f"step {ev.step}: {ev.action}"],
        "latency_ms": ev.latency_ms,
    }


def _skip_remaining_tasks(state: OpsState, reason: str) -> None:
    """Explicitly skip every pending plan task (mission goal already reached)."""
    if state.plan is None:
        return
    for task in state.plan.tasks:
        if _task_status(state, task) not in {"completed", "cancelled", "halted", "skipped"}:
            state.task_results[task.task_id] = {
                "status": "skipped",
                "agent": task.assigned_agent,
                "idempotency_key": task.idempotency_key,
                "reason": reason,
            }


def resume_mission(state: OpsState) -> OpsState:
    """Prepare a parked mission for safe re-dispatch.

    Resume is idempotent: tasks already recorded with status completed/skipped
    are never re-executed. CALL_BLOCKED approval tasks remain pending.
    """
    if state.cancelled:
        state.lifecycle_state = "CANCELLED"
        return state
    if state.lifecycle_state not in _PARKED_STATES | {"WAITING_FOR_APPROVAL", "RECOVERY_REQUIRED"}:
        return state
    if state.pending_approvals:
        if any(str(r.get("status", "pending")) == "pending" for r in state.pending_approvals):
            state.lifecycle_state = "WAITING_FOR_APPROVAL"
            return state
    state.recovery_required = False
    state.lifecycle_state = "RUNNING"
    state.done = False
    return state


def iter_mission(
    state: OpsState,
    gateway: Any,
    *,
    write_jsonl: bool = True,
    runs_dir: Path | str = "runs",
    on_event: Callable[[TraceEvent], None] | None = None,
) -> Generator[TraceEvent, None, OpsState]:
    """Yield every TraceEvent from Supervisor -> Worker -> termination -> Meta-Judge.

    ``on_event`` is invoked for every emitted event so callers (e.g. the worker)
    can mirror TraceEvents into the durable mission event store.
    """
    from core.budget_policy import apply_budget_policy_to_state

    apply_budget_policy_to_state(state)
    jsonl_path = Path(runs_dir) / f"{state.mission_id}.jsonl" if write_jsonl else None

    def _emit(event: TraceEvent) -> None:
        if on_event is not None:
            on_event(event)

    dag_errors = validate_mission_dag(state)
    persist_mission(state, runs_dir)

    if dag_errors:
        state.lifecycle_state = "FAILED"
        state.done = True
        state.halt_reason = "; ".join(dag_errors)
        judge_ev = TraceEvent(
            step=len(state.trace) + 1,
            agent="supervisor",
            action="dag_validation_failed",
            status="halted",
            note=state.halt_reason,
        )
        state.trace.append(judge_ev)
        if jsonl_path is not None:
            _append_jsonl(jsonl_path, judge_ev)
        persist_mission(state, runs_dir)
        _emit(judge_ev)
        yield judge_ev
        return state

    if state.cancelled:
        state.lifecycle_state = "CANCELLED"
        return state

    if state.max_steps <= 0:
        state.lifecycle_state = "BUDGET_EXHAUSTED"
        state.done = True
        state.halt_reason = "organization worker-step policy disables worker execution"
        policy_event = TraceEvent(
            step=len(state.trace) + 1,
            agent="supervisor",
            action="worker_step_policy_halt",
            status="halted",
            note=state.halt_reason,
        )
        state.trace.append(policy_event)
        if jsonl_path is not None:
            _append_jsonl(jsonl_path, policy_event)
        persist_mission(state, runs_dir)
        _emit(policy_event)
        yield policy_event
        return state

    if state.lifecycle_state == "CREATED":
        state.lifecycle_state = "VALIDATING_INPUT"
    if state.lifecycle_state == "VALIDATING_INPUT":
        state.lifecycle_state = "PLANNING"
    if state.lifecycle_state == "PLANNING":
        state.lifecycle_state = "RUNNING"

    # Allow enough supervisor decisions for max_steps workers + 1 final route->finish
    max_loop_iters = max(2, state.max_steps * 2 + 4)

    for _ in range(max_loop_iters):
        if state.cancelled:
            state.lifecycle_state = "CANCELLED"
            break
        if state.total_inr() >= state.max_inr:
            state.lifecycle_state = "BUDGET_EXHAUSTED"
            state.done = True
            state.halt_reason = f"max_inr ({state.max_inr:.2f}) reached"
            break

        try:
            next_agent, sup_ev = supervisor.route(state, gateway)
        except Exception as exc:
            state.done = True
            state.lifecycle_state = _classify_failure(exc)
            state.halt_reason = _safe_error_note("supervisor", exc)
            route_error = TraceEvent(
                step=len(state.trace) + 1,
                agent="supervisor",
                action="route_error",
                status="halted",
                note=state.halt_reason,
            )
            state.trace.append(route_error)
            if jsonl_path is not None:
                _append_jsonl(jsonl_path, route_error)
            persist_mission(state, runs_dir)
            _emit(route_error)
            yield route_error
            return state

        if jsonl_path is not None:
            _append_jsonl(jsonl_path, sup_ev)
        persist_mission(state, runs_dir)
        _emit(sup_ev)
        yield sup_ev

        # Cancellation arriving during routing must halt before any dispatch.
        if state.cancelled:
            state.lifecycle_state = "CANCELLED"
            break

        if next_agent == "finish":
            state.done = True
            if state.total_inr() >= state.max_inr:
                state.lifecycle_state = "BUDGET_EXHAUSTED"
                state.halt_reason = f"max_inr ({state.max_inr:.2f}) reached"
            elif state.worker_steps >= state.max_steps:
                state.lifecycle_state = "FAILED"
                state.halt_reason = (
                    f"worker step cap reached ({state.worker_steps}/{state.max_steps}) "
                    "without completing the mission"
                )
            elif state.runbook:
                state.lifecycle_state = "COMPLETED"
                state.halt_reason = sup_ev.note or "finish"
                _skip_remaining_tasks(state, "mission runbook completed; no remaining worker activity required")
            else:
                state.lifecycle_state = "FAILED"
                state.halt_reason = "mission finished without a runbook (no verifiable deliverable)"
            break

        if state.worker_steps >= state.max_steps:
            state.done = True
            state.lifecycle_state = "BUDGET_EXHAUSTED"
            state.halt_reason = (
                f"organization worker-step cap reached ({state.worker_steps}/{state.max_steps})"
            )
            cap_event = TraceEvent(
                step=len(state.trace) + 1,
                agent="supervisor",
                action="worker_step_cap_reached",
                status="halted",
                note=state.halt_reason,
            )
            state.trace.append(cap_event)
            if jsonl_path is not None:
                _append_jsonl(jsonl_path, cap_event)
            persist_mission(state, runs_dir)
            _emit(cap_event)
            yield cap_event
            break

        worker_fn = WORKER_DISPATCH.get(next_agent)
        if worker_fn is None:
            state.done = True
            state.lifecycle_state = "FAILED"
            state.halt_reason = f"unknown agent {next_agent!r}"
            break

        try:
            worker_ev = worker_fn(state, gateway)
        except Exception as exc:
            state.done = True
            state.lifecycle_state = _classify_failure(exc)
            state.halt_reason = _safe_error_note(f"worker {next_agent}", exc)
            worker_error = TraceEvent(
                step=len(state.trace) + 1,
                agent=next_agent,
                action="worker_error",
                status="halted",
                note=state.halt_reason,
            )
            state.trace.append(worker_error)
            if jsonl_path is not None:
                _append_jsonl(jsonl_path, worker_error)
            persist_mission(state, runs_dir)
            _emit(worker_error)
            yield worker_error
            return state

        if jsonl_path is not None:
            _append_jsonl(jsonl_path, worker_ev)
        task = _plan_task_for(state, next_agent)
        if task is not None:
            _record_task_completion(state, task, worker_ev)
        persist_mission(state, runs_dir)
        _emit(worker_ev)
        yield worker_ev

        # Pending scoped approvals flip the mission into WAITING_FOR_APPROVAL
        # so the operator sees the real blocked state in Mission Control.
        if state.pending_approvals:
            state.lifecycle_state = "WAITING_FOR_APPROVAL"

        if state.total_inr() >= state.max_inr:
            state.done = True
            state.lifecycle_state = "BUDGET_EXHAUSTED"
            state.halt_reason = f"max_inr ({state.max_inr:.2f}) reached"
            break
    else:
        state.done = True
        state.lifecycle_state = "FAILED"
        state.halt_reason = "orchestrator loop safety cap reached"

    # Post-loop Meta-Judge (excluded from worker_steps; skipped on budget cap or cancellation)
    if state.cancelled:
        judge_ev = TraceEvent(
            step=len(state.trace) + 1,
            agent="judge",
            action="meta_judge_skipped",
            status="skipped",
            latency_ms=0.0,
            estimated_inr=0.0,
            note="skipped Meta-Judge: mission cancelled by operator",
        )
        state.trace.append(judge_ev)
    elif state.total_inr() >= state.max_inr:
        judge_ev = TraceEvent(
            step=len(state.trace) + 1,
            agent="judge",
            action="meta_judge_skipped",
            status="skipped",
            latency_ms=0.0,
            estimated_inr=0.0,
            note=f"skipped Meta-Judge to honor max_inr cap (₹{state.total_inr():.4f} >= ₹{state.max_inr:.2f})",
        )
        state.trace.append(judge_ev)
    else:
        judge_ev = judge.run(state, gateway)
    if jsonl_path is not None:
        _append_jsonl(jsonl_path, judge_ev)
    persist_mission(state, runs_dir)
    _emit(judge_ev)
    yield judge_ev

    return state


def run_mission(
    state: OpsState,
    gateway: Any,
    on_event: Callable[[TraceEvent], None] | None = None,
    *,
    write_jsonl: bool = True,
    runs_dir: Path | str = "runs",
) -> OpsState:
    """Run a full OpsForge mission to completion, optionally streaming each TraceEvent."""
    for _event in iter_mission(
        state,
        gateway,
        write_jsonl=write_jsonl,
        runs_dir=runs_dir,
        on_event=on_event,
    ):
        pass
    return state
