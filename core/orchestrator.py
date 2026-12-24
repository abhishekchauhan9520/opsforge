"""Pure-Python OpsForge mission orchestrator (zero LangGraph/CrewAI/Streamlit)."""

from __future__ import annotations

import json
from collections.abc import Callable, Generator
from dataclasses import asdict
from pathlib import Path

from agents import architect, auditor, comms, debugger, judge, remediator, supervisor
from core.client import SarvamGateway
from core.state import OpsState, TraceEvent

WORKER_DISPATCH: dict[str, Callable[[OpsState, SarvamGateway], TraceEvent]] = {
    "architect": architect.run,
    "auditor": auditor.run,
    "remediator": remediator.run,
    "debugger": debugger.run,
    "comms": comms.run,
}


def _append_jsonl(path: Path, event: TraceEvent) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(asdict(event), ensure_ascii=False) + "\n")


def iter_mission(
    state: OpsState,
    gateway: SarvamGateway,
    *,
    write_jsonl: bool = True,
    runs_dir: Path | str = "runs",
) -> Generator[TraceEvent, None, OpsState]:
    """Yield every TraceEvent from Supervisor -> Worker -> termination -> Meta-Judge."""
    jsonl_path = Path(runs_dir) / f"{state.mission_id}.jsonl" if write_jsonl else None

    # Allow enough supervisor decisions for max_steps workers + 1 final route->finish
    max_loop_iters = max(2, state.max_steps * 2 + 4)

    for _ in range(max_loop_iters):
        next_agent, sup_ev = supervisor.route(state, gateway)
        if jsonl_path is not None:
            _append_jsonl(jsonl_path, sup_ev)
        yield sup_ev

        if next_agent == "finish":
            state.done = True
            state.halt_reason = sup_ev.note or "finish"
            break

        worker_fn = WORKER_DISPATCH.get(next_agent)
        if worker_fn is None:
            state.done = True
            state.halt_reason = f"unknown agent {next_agent!r}"
            break

        worker_ev = worker_fn(state, gateway)
        if jsonl_path is not None:
            _append_jsonl(jsonl_path, worker_ev)
        yield worker_ev

        if state.total_inr() >= state.max_inr:
            state.done = True
            state.halt_reason = f"max_inr ({state.max_inr:.2f}) reached"
            break
    else:
        state.done = True
        state.halt_reason = "orchestrator loop safety cap reached"

    # Post-loop Meta-Judge (excluded from worker_steps)
    judge_ev = judge.run(state, gateway)
    if jsonl_path is not None:
        _append_jsonl(jsonl_path, judge_ev)
    yield judge_ev

    return state


def run_mission(
    state: OpsState,
    gateway: SarvamGateway,
    on_event: Callable[[TraceEvent], None] | None = None,
    *,
    write_jsonl: bool = True,
    runs_dir: Path | str = "runs",
) -> OpsState:
    """Run a full OpsForge mission to completion, optionally streaming each TraceEvent."""
    for event in iter_mission(state, gateway, write_jsonl=write_jsonl, runs_dir=runs_dir):
        if on_event is not None:
            on_event(event)
    return state
