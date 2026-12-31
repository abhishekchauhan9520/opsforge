"""Deterministic remediation revalidation loop."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from core.tools import scan_all_artifacts


@dataclass
class RevalidationResult:
    status: str
    approved: bool
    pre_findings: list[dict[str, Any]]
    post_findings: list[dict[str, Any]]
    critical_count_before: int = 0
    critical_count_after: int = 0
    high_count_before: int = 0
    high_count_after: int = 0
    evidence: list[str] = field(default_factory=list)


def revalidate_remediation(
    before_artifacts: dict[str, str],
    after_artifacts: dict[str, str],
    approved: bool,
) -> RevalidationResult:
    """Scan before/after artifacts and require approval plus post-remediation evidence."""
    pre = scan_all_artifacts(before_artifacts)
    post = scan_all_artifacts(after_artifacts)

    crit_before = sum(1 for finding in pre if finding.get("severity") == "CRITICAL")
    crit_after = sum(1 for finding in post if finding.get("severity") == "CRITICAL")
    high_before = sum(1 for finding in pre if finding.get("severity") == "HIGH")
    high_after = sum(1 for finding in post if finding.get("severity") == "HIGH")

    evidence = [
        f"pre_findings={len(pre)}",
        f"post_findings={len(post)}",
        f"critical={crit_before}->{crit_after}",
        f"high={high_before}->{high_after}",
    ]

    if not approved:
        status = "WAITING_FOR_APPROVAL"
    elif crit_after > 0:
        status = "BLOCK"
    elif high_after > 0:
        status = "HUMAN_REVIEW"
    else:
        status = "AUTO_APPROVE"

    return RevalidationResult(
        status=status,
        approved=approved,
        pre_findings=pre,
        post_findings=post,
        critical_count_before=crit_before,
        critical_count_after=crit_after,
        high_count_before=high_before,
        high_count_after=high_after,
        evidence=evidence,
    )
