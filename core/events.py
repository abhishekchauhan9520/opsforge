"""Typed mission event schema shared by Streamlit, API, SSE, and replay."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


def utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


EventType = Literal[
    "trace_step",
    "gate_verdict",
    "redaction",
    "artifact_ready",
    "cost_tick",
    "approval_required",
    "mission_state",
]


class MissionEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_id: str
    mission_id: str
    event_type: EventType
    timestamp: str = Field(default_factory=utc_now_iso)
    sequence: int = 1
    payload: dict[str, Any] = Field(default_factory=dict)


class EventEnvelope(BaseModel):
    mission_id: str
    events: list[MissionEvent] = Field(default_factory=list)


class MissionSnapshot(BaseModel):
    """Canonical API projection for mission status and evidence."""

    model_config = ConfigDict(extra="allow")

    mission_id: str
    lifecycle_state: str = "UNKNOWN"
    status: str = "unknown"
    done: bool = False
    cancelled: bool = False
    halt_reason: str = ""
    worker_steps: int = 0
    spend_inr: float = 0.0
    trace_events: int = 0
    findings: int = 0
    diff_files: int = 0


def event_from_trace(mission_id: str, sequence: int, trace_event: Any) -> MissionEvent:
    payload = {
        "step": getattr(trace_event, "step", sequence),
        "agent": getattr(trace_event, "agent", "unknown"),
        "action": getattr(trace_event, "action", "unknown"),
        "status": getattr(trace_event, "status", "unknown"),
        "note": getattr(trace_event, "note", ""),
        "latency_ms": getattr(trace_event, "latency_ms", 0.0),
        "estimated_inr": getattr(trace_event, "estimated_inr", 0.0),
        "redactions_applied": getattr(trace_event, "redactions_applied", 0),
        "tool_calls": list(getattr(trace_event, "tool_calls", []) or []),
    }
    return MissionEvent(
        event_id=f"{mission_id}:{sequence}",
        mission_id=mission_id,
        event_type="trace_step",
        sequence=sequence,
        payload=payload,
    )


def mission_state_event(mission_id: str, sequence: int, state: Any) -> MissionEvent:
    return MissionEvent(
        event_id=f"{mission_id}:state:{sequence}",
        mission_id=mission_id,
        event_type="mission_state",
        sequence=sequence,
        payload={
            "lifecycle_state": getattr(state, "lifecycle_state", "UNKNOWN"),
            "worker_steps": getattr(state, "worker_steps", 0),
            "done": getattr(state, "done", False),
            "cancelled": getattr(state, "cancelled", False),
            "halt_reason": getattr(state, "halt_reason", ""),
            "spend_inr": float(state.total_inr()) if hasattr(state, "total_inr") else 0.0,
        },
    )


def replay_saved_mission(runs_dir: Path | str, mission_id: str) -> list[MissionEvent]:
    """Replay a saved mission's JSONL trace deterministically at no provider cost."""
    directory = Path(runs_dir)
    jsonl_path = directory / f"{mission_id}.jsonl"
    events: list[MissionEvent] = []
    if jsonl_path.exists():
        for index, line in enumerate(jsonl_path.read_text(encoding="utf-8").splitlines(), start=1):
            if not line.strip():
                continue
            try:
                payload = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(payload, dict):
                continue
            events.append(MissionEvent(
                event_id=f"{mission_id}:replay:{index}",
                mission_id=mission_id,
                event_type="trace_step",
                sequence=index,
                payload={"replay": True, **payload},
            ))
    else:
        json_path = directory / f"{mission_id}.json"
        if json_path.exists():
            try:
                snapshot = json.loads(json_path.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                snapshot = {}
            for index, trace in enumerate(snapshot.get("trace", []) or [], start=1):
                if isinstance(trace, dict):
                    events.append(MissionEvent(
                        event_id=f"{mission_id}:replay:{index}",
                        mission_id=mission_id,
                        event_type="trace_step",
                        sequence=index,
                        payload={"replay": True, **trace},
                    ))
    return events
