"""Authoritative deterministic policy kernel and L0-L3 autonomy enforcement."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

AUTONOMY_LEVELS = {"L0", "L1", "L2", "L3"}


@dataclass(frozen=True)
class PolicyDecision:
    decision: str
    reasons: list[str] = field(default_factory=list)
    required_approval: bool = False
    scope: list[str] = field(default_factory=list)


class PolicyKernel:
    """Deterministically decide allow, review, block, or halt."""

    def __init__(self, default_autonomy: str = "L2") -> None:
        if default_autonomy not in AUTONOMY_LEVELS:
            raise ValueError("autonomy must be L0, L1, L2, or L3")
        self.default_autonomy = default_autonomy

    def evaluate(
        self,
        *,
        operation: str,
        mutating: bool,
        autonomy_level: str | None = None,
        scope_paths: list[str] | None = None,
        findings: list[dict[str, Any]] | None = None,
        production: bool = False,
        destructive: bool = False,
        budget_exhausted: bool = False,
        cancelled: bool = False,
        approval_granted: bool = False,
        tool_available: bool = True,
        validation_complete: bool = True,
    ) -> PolicyDecision:
        level = autonomy_level or self.default_autonomy
        if level not in AUTONOMY_LEVELS:
            return PolicyDecision("BLOCK", ["invalid autonomy level"])

        reasons: list[str] = []
        scope = list(scope_paths or [])

        if cancelled:
            return PolicyDecision("BLOCK", ["mission cancelled"])
        if budget_exhausted:
            return PolicyDecision("BUDGET_EXHAUSTED", ["budget exhausted"], scope=scope)
        if not tool_available:
            return PolicyDecision("HUMAN_REVIEW", ["required tool unavailable"], required_approval=True, scope=scope)

        normalized = findings or []
        critical = [finding for finding in normalized if str(finding.get("severity", "")).upper() == "CRITICAL"]
        secret = [finding for finding in normalized if str(finding.get("rule_id", "")).startswith("OF-SEC-")]
        injection = [finding for finding in normalized if str(finding.get("rule_id", "")).startswith("OF-INJ-")]

        if secret:
            reasons.append("hardcoded secret finding")
        if injection:
            reasons.append("prompt-injection finding")
        if critical:
            reasons.append(f"{len(critical)} CRITICAL finding(s)")
        if reasons:
            return PolicyDecision("BLOCK", reasons, scope=scope)

        if destructive or production or level == "L3":
            if not approval_granted:
                return PolicyDecision(
                    "HUMAN_REVIEW",
                    ["production or destructive operation requires approval"],
                    required_approval=True,
                    scope=scope,
                )

        if mutating and level in {"L0", "L1"}:
            return PolicyDecision(
                "BLOCK",
                [f"{level} does not permit mutating operation"],
                scope=scope,
            )

        if mutating and level in {"L2", "L3"} and not scope:
            return PolicyDecision(
                "HUMAN_REVIEW",
                ["isolated mutation requires explicit scope"],
                required_approval=True,
            )

        # L2 (isolated workspace changes with explicit scope) is permitted without
        # a per-operation approval; isolation is the safeguard. L3, production,
        # and destructive operations always require explicit human approval.
        if mutating and level == "L3" and not approval_granted:
            return PolicyDecision(
                "HUMAN_REVIEW",
                ["L3 operation requires explicit approval"],
                required_approval=True,
                scope=scope,
            )

        if not validation_complete:
            return PolicyDecision(
                "HUMAN_REVIEW",
                ["validation evidence incomplete"],
                required_approval=True,
                scope=scope,
            )

        return PolicyDecision("ALLOW", [f"operation permitted at {level}"], scope=scope)
