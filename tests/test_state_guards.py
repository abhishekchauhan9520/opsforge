"""Offline unit tests for ledger INR math, supervisor guards, and auditor hybrid release gate."""

from __future__ import annotations

from agents.auditor import compute_hybrid_gate
from agents.supervisor import _apply_post_guards, _apply_pre_guards
from core.client import estimate_inr
from core.state import LedgerEntry, OpsState, TraceEvent


def test_estimate_inr_exact_pricing() -> None:
    # glm5.3-flash: (13.5, 2.5, 45.0)
    cost = estimate_inr("glm5.3-flash", input_tokens=1_000_000, cached_tokens=200_000, output_tokens=500_000)
    expected = (800_000 * 13.5 + 200_000 * 2.5 + 500_000 * 45.0) / 1_000_000.0
    assert abs(cost - expected) < 1e-8

    # sarvam-prism: (4.0, 0.0, 0.0)
    assert estimate_inr("sarvam-prism", input_tokens=250_000, output_tokens=0) == 1.0


def test_supervisor_pre_guards() -> None:
    # worker_steps cap
    s1 = OpsState(worker_steps=10, max_steps=10)
    choice, reason = _apply_pre_guards(s1)
    assert choice == "finish"
    assert "worker_steps" in reason

    # max_inr cap
    s2 = OpsState(max_inr=1.0)
    s2.ledger.append(LedgerEntry(mission_id=s2.mission_id, agent="a", model="glm5.3-flash", estimated_inr=1.5))
    choice2, reason2 = _apply_pre_guards(s2)
    assert choice2 == "finish"
    assert "total_inr" in reason2

    # remediation_round cap while blocking -> comms
    s3 = OpsState(
        remediation_round=3,
        max_remediation_rounds=3,
        artifacts={"Dockerfile": "FROM node:latest\n"},
        gate_history=[{"decision": "BLOCK", "critical_count": 1, "high_count": 1, "artifact_hash": "abc"}],
    )
    choice3, _ = _apply_pre_guards(s3)
    assert choice3 == "comms"

    # SHA-256 unchanged after remediation -> comms
    s4 = OpsState(
        remediation_round=1,
        artifacts={"Dockerfile": "FROM node:latest\n"},
        gate_history=[
            {"decision": "BLOCK", "critical_count": 1, "high_count": 1, "artifact_hash": "samehash"},
            {"decision": "BLOCK", "critical_count": 1, "high_count": 1, "artifact_hash": "samehash"},
        ],
        trace=[TraceEvent(step=1, agent="auditor", action="audit->BLOCK")],
    )
    choice4, _ = _apply_pre_guards(s4)
    assert choice4 == "comms"


def test_supervisor_post_guards_preconditions() -> None:
    empty_state = OpsState(user_goal="build infra")
    assert _apply_post_guards(empty_state, "auditor")[0] == "architect"
    assert _apply_post_guards(empty_state, "remediator")[0] == "architect"

    with_comms_last = OpsState(trace=[TraceEvent(step=1, agent="comms", action="write_runbook")])
    assert _apply_post_guards(with_comms_last, "comms")[0] == "finish"


def test_auditor_hybrid_gate_critical_floor_and_raw_probs() -> None:
    # CRITICAL finding always forces BLOCK even if Prism says AUTO_APPROVE with 0.99
    decision, reasons = compute_hybrid_gate(
        findings=[{"rule_id": "OF-SEC-001", "severity": "CRITICAL", "confidence": "deterministic"}],
        language="English",
        release_choice="AUTO_APPROVE",
        release_probs={"AUTO_APPROVE": 0.99, "HUMAN_REVIEW": 0.01, "BLOCK": 0.0},
        secret_or_iam_risk=0.05,
        cost_waste_risk=0.05,
        security_severity=0.2,
    )
    assert decision == "BLOCK"
    assert any("CRITICAL" in r for r in reasons)

    # Low raw prob[AUTO_APPROVE] triggers HUMAN_REVIEW (never rescaled confidence)
    decision2, _ = compute_hybrid_gate(
        findings=[],
        language="English",
        release_choice="AUTO_APPROVE",
        release_probs={"AUTO_APPROVE": 0.78, "HUMAN_REVIEW": 0.20, "BLOCK": 0.02},
        secret_or_iam_risk=0.10,
        cost_waste_risk=0.10,
        security_severity=0.5,
    )
    assert decision2 == "HUMAN_REVIEW"

    # Strict AUTO_APPROVE
    decision3, _ = compute_hybrid_gate(
        findings=[],
        language="English",
        release_choice="AUTO_APPROVE",
        release_probs={"AUTO_APPROVE": 0.95, "HUMAN_REVIEW": 0.04, "BLOCK": 0.01},
        secret_or_iam_risk=0.05,
        cost_waste_risk=0.10,
        security_severity=0.2,
    )
    assert decision3 == "AUTO_APPROVE"
