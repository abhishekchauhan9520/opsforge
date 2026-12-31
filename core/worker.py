"""Async/worker execution bridge for queued OpsForge missions."""

from __future__ import annotations

import os
from typing import Any

from core.budget import shared_budget_tracker
from core.mission_events import append_event
from core.mission_queue import MissionQueue
from core.orchestrator import iter_mission
from core.providers import ProviderGatewayAdapter, ProviderRegistry
from core.state import OpsState, TraceEvent


def _emit_durable_event(mission_id: str, org_id: str, event: TraceEvent) -> None:
    """Mirror a TraceEvent into the durable mission event store.

    Best-effort: if the alembic tables are not yet available (legacy DB), the
    JSONL trace remains authoritative and execution continues unaffected.
    """
    try:
        append_event(
            mission_id=mission_id,
            org_id=org_id,
            event_type="trace_step",
            payload={
                "step": event.step,
                "agent": event.agent,
                "action": event.action,
                "status": event.status,
                "note": event.note,
                "latency_ms": event.latency_ms,
                "estimated_inr": event.estimated_inr,
                "redactions_applied": event.redactions_applied,
                "tool_calls": event.tool_calls,
            },
        )
    except Exception:
        # Durable tables not migrated yet; JSONL remains authoritative.
        pass


def execute_queued_job(job: dict[str, Any], runs_dir: str = "runs") -> dict[str, Any]:
    """Execute one queued mission synchronously inside a worker process.

    The public API remains the submission/cancel boundary; this function is
    deliberately kept separate so hosted execution can be run by a supervised
    worker with no silent fallback.
    """
    queue = MissionQueue(os.getenv("OPSFORGE_DB", "opsforge.db"))
    mission_id = str(job["mission_id"])
    org_id = str(job.get("org_id", "default") or "default")
    payload = job.get("payload", {})
    queue.update(mission_id, status="running", lifecycle_state="VALIDATING_INPUT", org_id=org_id)

    state = OpsState(
        mission_id=mission_id,
        org_id=org_id,
        user_goal=str(payload.get("user_goal", "")).strip(),
        language=str(payload.get("language", "English")),
        cloud_target=str(payload.get("cloud_target", "AWS")),
        raw_input=str(payload.get("raw_input", "")),
        max_inr=float(payload.get("max_inr", 5.0)),
        autonomy_level=str(payload.get("autonomy_level", "L2")),
    )

    try:
        api_key = os.getenv("SARVAM_API_KEY", "").strip()
        registry = ProviderRegistry.create_default(include_sarvam=bool(api_key))
        gateway = ProviderGatewayAdapter(
            registry.select_for_execution(),
            budget_tracker=shared_budget_tracker(),
        )

        for _event in iter_mission(
            state,
            gateway,
            write_jsonl=True,
            runs_dir=runs_dir,
            on_event=lambda event: _emit_durable_event(mission_id, org_id, event),
        ):
            if state.cancelled:
                break
        queue.update(
            mission_id,
            status="cancelled" if state.cancelled else ("completed" if state.done else "running"),
            lifecycle_state=state.lifecycle_state,
            error=state.halt_reason,
            org_id=org_id,
        )
    except Exception as exc:
        queue.update(mission_id, status="failed", lifecycle_state="FAILED", error=type(exc).__name__, org_id=org_id)
        state.lifecycle_state = "FAILED"
        state.done = True
        state.halt_reason = type(exc).__name__

    return state.to_dict()
