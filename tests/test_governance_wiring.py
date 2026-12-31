"""Governance wiring tests: PolicyKernel + ApprovalQueue enforced at execution layer.

The acceptance audit found the policy kernel and approval queue were test-only
scaffolding. These tests pin the live wiring: the remediator consults the
kernel at the mutation point, L0/L1 mutations are blocked, L3 mutations wait
for a real operator decision in the SQLite queue, and approved scopes proceed.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from agents.remediator import run as remediator_run
from core.approvals import shared_approval_queue
from core.policy import PolicyKernel
from core.state import OpsState

PATCHED_DOCKERFILE = (
    "FROM node:20-alpine\n"
    "WORKDIR /app\n"
    "COPY . .\n"
    "USER node\n"
    "EXPOSE 3000\n"
    "HEALTHCHECK CMD wget -qO- http://localhost:3000/health || exit 1\n"
)


def _make_state(autonomy: str) -> OpsState:
    return OpsState(
        user_goal="Harden Dockerfile",
        autonomy_level=autonomy,
        artifacts={"Dockerfile": "FROM node:latest\nWORKDIR /app\nCOPY . .\nEXPOSE 22\n"},
        static_findings=[
            {"rule_id": "OF-DOC-001", "severity": "HIGH", "file": "Dockerfile",
             "message": "unpinned base image", "confidence": "deterministic"},
            {"rule_id": "OF-DOC-002", "severity": "HIGH", "file": "Dockerfile",
             "message": "runs as root", "confidence": "deterministic"},
        ],
    )


class StubGateway:
    """Agent-facing gateway returning one valid remediator patch."""

    def chat_v2(self, **kwargs):  # type: ignore[no-untyped-def]
        content = (
            '{"summary": "harden", "justification": "pin base image, add USER and HEALTHCHECK", '
            '"patched_files": {"Dockerfile": '
            + repr(PATCHED_DOCKERFILE).replace("'", '"')
            + "}}"
        )
        return SimpleNamespace(
            id="",
            choices=[
                SimpleNamespace(
                    message=SimpleNamespace(content=content, tool_calls=None),
                    finish_reason="stop",
                )
            ],
        )

    def decide(self, **kwargs):  # type: ignore[no-untyped-def]
        raise AssertionError("remediator must not call decide")

    def embed(self, **kwargs):  # type: ignore[no-untyped-def]
        return None


@pytest.fixture(autouse=True)
def isolated_queue(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OPSFORGE_DB", str(tmp_path / "approvals.db"))
    monkeypatch.setattr("core.approvals._SHARED_QUEUE", None)


def test_policy_kernel_l2_scope_l3_approval() -> None:
    kernel = PolicyKernel("L2")

    l2_scoped = kernel.evaluate(operation="patch", mutating=True, autonomy_level="L2",
                                scope_paths=["Dockerfile"])
    assert l2_scoped.decision == "ALLOW"

    l2_unscoped = kernel.evaluate(operation="patch", mutating=True, autonomy_level="L2")
    assert l2_unscoped.decision == "HUMAN_REVIEW"
    assert l2_unscoped.required_approval is True

    l3_unapproved = kernel.evaluate(operation="patch", mutating=True, autonomy_level="L3",
                                    scope_paths=["Dockerfile"])
    assert l3_unapproved.decision == "HUMAN_REVIEW"
    assert l3_unapproved.required_approval is True

    l3_approved = kernel.evaluate(operation="patch", mutating=True, autonomy_level="L3",
                                  scope_paths=["Dockerfile"], approval_granted=True)
    assert l3_approved.decision == "ALLOW"


def test_l2_scoped_mutation_is_applied() -> None:
    state = _make_state("L2")
    remediator_run(state, StubGateway())

    assert state.diffs, "L2 scoped mutation must be permitted"
    assert "USER node" in state.artifacts["Dockerfile"]
    assert state.pending_approvals == []


def test_l1_mutation_is_policy_blocked() -> None:
    state = _make_state("L1")
    ev = remediator_run(state, StubGateway())

    assert state.diffs == []
    assert "policy blocked" in ev.note
    assert "does not permit mutating" in ev.note


def test_l3_mutation_waits_for_real_approval_then_applies() -> None:
    state = _make_state("L3")
    ev = remediator_run(state, StubGateway())

    # Not applied, no crash, and a real scoped request exists in the queue.
    assert state.diffs == []
    assert ev.status == "approval_required"
    queue = shared_approval_queue()
    pending = queue.pending(state.mission_id)
    assert len(pending) == 1
    assert pending[0]["operation"] == "remediate:Dockerfile"
    assert state.pending_approvals[0]["path"] == "Dockerfile"

    # A rejected approval keeps the mutation blocked.
    queue.decide(pending[0]["request_id"], "rejected", "not acceptable")
    state.remediation_round += 1
    ev2 = remediator_run(state, StubGateway())
    assert state.diffs == []
    assert "policy blocked" in ev2.note or ev2.status == "approval_required"

    # A new mission round creates a fresh request; approving it unlocks the mutation.
    state2 = _make_state("L3")
    remediator_run(state2, StubGateway())
    pending2 = shared_approval_queue().pending(state2.mission_id)
    assert len(pending2) == 1
    shared_approval_queue().decide(pending2[0]["request_id"], "approved", "operator approved scope")
    remediator_run(state2, StubGateway())

    assert state2.diffs, "approved L3 scope must proceed"
    assert "USER node" in state2.artifacts["Dockerfile"]
    assert state2.pending_approvals == []


def test_approval_queue_is_shared_singleton() -> None:
    first = shared_approval_queue()
    second = shared_approval_queue()
    assert first is second
