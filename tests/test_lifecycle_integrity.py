"""Lifecycle integrity regression tests.

The acceptance audit found four defects:
1. Step-cap/budget-cap halts were labeled COMPLETED.
2. Worker/supervisor exceptions crashed the run with no FAILED transition
   and a mid-flight persisted snapshot.
3. prepare_recovery marked all-high-risk-incomplete missions COMPLETED.
4. The post-loop Meta-Judge ran (spending tokens) after cancellation.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from core.budget import DailyBudgetExceededError
from core.orchestrator import build_default_mission_plan, iter_mission, prepare_recovery
from core.providers import NoopProvider, ProviderGatewayAdapter
from core.state import OpsState
from samples import build_state_from_preset


class ExplodingProvider(NoopProvider):
    async def generate(self, messages, cancellation=None):  # type: ignore[no-untyped-def]
        raise RuntimeError("provider exploded")


class BudgetBlownProvider(NoopProvider):
    async def decide(self, state, questions):  # type: ignore[no-untyped-def]
        raise DailyBudgetExceededError("global daily budget cap reached")


def test_step_cap_finish_is_failed_not_completed(tmp_path: Path) -> None:
    state = build_state_from_preset("a")
    state.max_steps = 1
    state.worker_steps = 1  # pre-guard will route finish on the step cap

    gateway = ProviderGatewayAdapter(NoopProvider())
    list(iter_mission(state, gateway, write_jsonl=False, runs_dir=tmp_path))

    assert state.lifecycle_state == "FAILED"
    assert "step cap" in state.halt_reason
    assert state.done is True


def test_finish_without_runbook_is_failed(tmp_path: Path) -> None:
    state = build_state_from_preset("a")

    class CommsTwiceNoRunbookProvider(NoopProvider):
        pass

    gateway = ProviderGatewayAdapter(CommsTwiceNoRunbookProvider())
    list(iter_mission(state, gateway, write_jsonl=False, runs_dir=tmp_path))

    # The offline provider never produces a runbook; the mission must not
    # claim COMPLETED without a verifiable deliverable.
    assert state.lifecycle_state == "FAILED"
    assert "runbook" in state.halt_reason


def test_worker_exception_halts_with_failed_lifecycle(tmp_path: Path) -> None:
    state = build_state_from_preset("a")
    gateway = ProviderGatewayAdapter(ExplodingProvider())

    # Must not raise: the orchestrator converts worker crashes into FAILED.
    events = list(iter_mission(state, gateway, write_jsonl=False, runs_dir=tmp_path))

    assert state.lifecycle_state == "FAILED"
    assert "provider exploded" in state.halt_reason
    assert any(ev.action == "worker_error" and ev.status == "halted" for ev in events)
    assert state.done is True


def test_supervisor_budget_error_maps_to_budget_exhausted(tmp_path: Path) -> None:
    state = build_state_from_preset("a")
    gateway = ProviderGatewayAdapter(BudgetBlownProvider())

    events = list(iter_mission(state, gateway, write_jsonl=False, runs_dir=tmp_path))

    assert state.lifecycle_state == "BUDGET_EXHAUSTED"
    assert any(ev.action == "route_error" for ev in events)
    assert "daily budget" in state.halt_reason


def test_prepare_recovery_all_high_risk_incomplete_never_completed() -> None:
    state = OpsState(user_goal="Recover safely")
    plan = build_default_mission_plan(state)
    # Complete only the low/medium-risk tasks; auditor+remediator stay incomplete.
    for index in (0, 1, 4, 5):
        state.task_results[plan.tasks[index].task_id] = {"status": "completed"}

    notices = prepare_recovery(state)

    assert state.lifecycle_state == "RECOVERY_REQUIRED"
    assert state.recovery_required is True
    assert any("never auto-recovered" in notice for notice in notices)
    assert any("approval/re-run" in notice for notice in notices)


def test_prepare_recovery_genuinely_complete_mission_stays_completed() -> None:
    state = OpsState(user_goal="Done mission")
    plan = build_default_mission_plan(state)
    for task in plan.tasks:
        state.task_results[task.task_id] = {"status": "completed"}

    notices = prepare_recovery(state)

    assert notices == []
    assert state.lifecycle_state == "COMPLETED"
    assert state.recovery_required is False


def test_cancelled_mission_skips_meta_judge(tmp_path: Path) -> None:
    class CancellingGateway:
        """Agent-facing gateway that cancels the mission during routing."""

        def decide(self, *, state_payload, questions, model="sarvam-prism",
                   agent="supervisor", ops_state=None, images=None):
            if ops_state is not None:
                ops_state.cancelled = True  # operator cancels mid-route
            return SimpleNamespace(
                answers={
                    qid: SimpleNamespace(
                        type="noul", choice=None, noul=0.0, score=None,
                        probabilities={}, legend={}, confidence=0.0,
                    )
                    for qid in questions
                },
                usage=SimpleNamespace(input_tokens=0, output_tokens=0),
            )

        def chat_v2(self, **kwargs):  # type: ignore[no-untyped-def]
            return SimpleNamespace(
                id="",
                choices=[SimpleNamespace(message=SimpleNamespace(content="", tool_calls=None))],
                usage=SimpleNamespace(prompt_tokens=0, completion_tokens=0),
            )

        def embed(self, **kwargs):  # type: ignore[no-untyped-def]
            return None

    state = build_state_from_preset("a")
    judge_run = MagicMock()
    with patch("agents.judge.run", judge_run):
        events = list(iter_mission(state, CancellingGateway(), write_jsonl=False, runs_dir=tmp_path))

    judge_run.assert_not_called()
    assert state.lifecycle_state == "CANCELLED"
    skipped = [ev for ev in events if ev.action == "meta_judge_skipped"]
    assert skipped and "cancelled" in skipped[0].note
