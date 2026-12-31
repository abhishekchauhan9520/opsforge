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
class MissionTask:
    """Typed executable unit within a mission DAG."""

    task_id: str = field(default_factory=lambda: new_id("task"))
    assigned_agent: str = ""
    responsibility: str = ""
    input_refs: list[str] = field(default_factory=list)
    output_refs: list[str] = field(default_factory=list)
    dependencies: list[str] = field(default_factory=list)
    required_capabilities: list[str] = field(default_factory=list)
    tool_requirements: list[str] = field(default_factory=list)
    risk_level: str = "low"
    approval_required: bool = False
    timeout_seconds: int = 300
    retry_limit: int = 0
    idempotency_key: str = ""
    completion_criteria: list[str] = field(default_factory=list)
    result_status: str = "pending"
    evidence_refs: list[str] = field(default_factory=list)


@dataclass
class MissionPlan:
    """Typed plan that describes mission scope and task dependencies."""

    plan_id: str = field(default_factory=lambda: new_id("plan"))
    objective: str = ""
    project_id: str = ""
    repository_scope: list[str] = field(default_factory=list)
    supported_task_types: list[str] = field(default_factory=list)
    assumptions: list[str] = field(default_factory=list)
    missing_information: list[str] = field(default_factory=list)
    tasks: list[MissionTask] = field(default_factory=list)
    estimated_complexity: str = "medium"
    risk_classification: str = "low"
    approval_requirements: list[str] = field(default_factory=list)
    completion_criteria: list[str] = field(default_factory=list)
    resource_budget_estimate: dict[str, float] = field(default_factory=dict)
    recovery_strategy: str = ""
    human_review_status: str = "not_required"


MISSION_LIFECYCLE_STATES = {
    "CREATED",
    "VALIDATING_INPUT",
    "PLANNING",
    "RUNNING",
    "WAITING_FOR_APPROVAL",
    "WAITING_FOR_MODEL",
    "WAITING_FOR_TOOL",
    "VALIDATING",
    "COMPLETED",
    "FAILED",
    "CANCELLED",
    "BUDGET_EXHAUSTED",
    "RECOVERY_REQUIRED",
}


@dataclass
class OpsState:
    """Mutable shared state for a single OpsForge mission."""

    mission_id: str = field(default_factory=lambda: new_id("mission"))
    org_id: str = "default"
    project_id: str = ""
    github_actions: dict[str, Any] = field(default_factory=dict)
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
    reviewer_decisions: list[dict[str, Any]] = field(default_factory=list)
    messages: list[AgentMessage] = field(default_factory=list)
    trace: list[TraceEvent] = field(default_factory=list)
    ledger: list[LedgerEntry] = field(default_factory=list)
    worker_steps: int = 0
    remediation_round: int = 0
    max_remediation_rounds: int = 3
    max_steps: int = 10  # Counts WORKER agent executions only (excludes Supervisor & Meta-Judge).
    max_inr: float = 5.00
    lifecycle_state: str = "CREATED"
    cancelled: bool = False
    recovery_required: bool = False
    plan: MissionPlan | None = None
    evidence_refs: list[str] = field(default_factory=list)
    task_results: dict[str, dict[str, Any]] = field(default_factory=dict)
    done: bool = False
    halt_reason: str = ""
    autonomy_level: str = "L2"
    pending_approvals: list[dict[str, Any]] = field(default_factory=list)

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
