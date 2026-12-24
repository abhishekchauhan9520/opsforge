"""OpsForge state dataclasses and JSON serialization (stdlib only)."""

from __future__ import annotations

import json
import uuid
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(UTC).isoformat()


def new_id(prefix: str = "id") -> str:
    """Return a short unique identifier."""
    return f"{prefix}_{uuid.uuid4().hex[:10]}"


@dataclass
class AgentMessage:
    """Structured inter-agent message."""

    id: str = field(default_factory=lambda: new_id("msg"))
    sender: str = ""
    recipient: str = ""
    intent: str = ""
    summary: str = ""
    payload: dict[str, Any] = field(default_factory=dict)
    timestamp_utc: str = field(default_factory=utc_now_iso)


@dataclass
class TraceEvent:
    """Single step trace event emitted during mission execution."""

    step: int
    agent: str
    action: str
    status: str = "ok"
    tool_calls: list[str] = field(default_factory=list)
    decision_probs: dict[str, Any] = field(default_factory=dict)
    latency_ms: float = 0.0
    estimated_inr: float = 0.0
    redactions_applied: int = 0
    note: str = ""


@dataclass
class LedgerEntry:
    """Single model API call usage and cost entry."""

    mission_id: str
    agent: str
    model: str
    input_tokens: int = 0
    cached_tokens: int = 0
    output_tokens: int = 0
    reasoning_tokens: int = 0
    latency_ms: float = 0.0
    estimated_inr: float = 0.0
    request_id: str = ""


@dataclass
class OpsState:
    """Mutable shared state for a single OpsForge mission."""

    mission_id: str = field(default_factory=lambda: new_id("mission"))
    user_goal: str = ""
    language: str = "English"
    cloud_target: str = "AWS"
    raw_input: str = ""
    artifacts: dict[str, str] = field(default_factory=dict)
    static_findings: list[dict[str, Any]] = field(default_factory=list)
    gate_history: list[dict[str, Any]] = field(default_factory=list)
    diffs: list[dict[str, Any]] = field(default_factory=list)
    rca: dict[str, Any] = field(default_factory=dict)
    runbook: str = ""
    judge_report: dict[str, Any] = field(default_factory=dict)
    messages: list[AgentMessage] = field(default_factory=list)
    trace: list[TraceEvent] = field(default_factory=list)
    ledger: list[LedgerEntry] = field(default_factory=list)
    worker_steps: int = 0
    remediation_round: int = 0
    max_remediation_rounds: int = 3
    max_steps: int = 10  # Counts WORKER agent executions only (excludes Supervisor & Meta-Judge).
    max_inr: float = 5.00
    done: bool = False
    halt_reason: str = ""

    def total_inr(self) -> float:
        """Return total estimated INR spend across all ledger entries."""
        return sum(entry.estimated_inr for entry in self.ledger)

    def total_redactions(self) -> int:
        """Return total redactions applied across trace events."""
        return sum(event.redactions_applied for event in self.trace)

    def to_dict(self) -> dict[str, Any]:
        """Serialize mission state to a plain JSON-compatible dict."""
        return asdict(self)

    def to_json(self, indent: int = 2) -> str:
        """Serialize mission state to UTF-8 JSON with ensure_ascii=False."""
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False)
