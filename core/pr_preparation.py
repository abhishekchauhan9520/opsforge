"""Approval-controlled pull/merge request preparation."""

from __future__ import annotations

from dataclasses import dataclass

from core.bundle import build_git_patch, build_pr_description_md
from core.state import OpsState


@dataclass(frozen=True)
class PRPreparation:
    platform: str
    title: str
    body: str
    head_branch: str
    base_branch: str
    patch: str
    status: str
    reason: str


def prepare_pr(
    state: OpsState,
    *,
    platform: str = "github",
    head_branch: str | None = None,
    base_branch: str = "main",
    approved: bool = False,
) -> PRPreparation:
    """Prepare PR metadata and patch without performing remote API mutation."""
    if platform not in {"github", "gitlab"}:
        raise ValueError("platform must be github or gitlab")
    if not approved:
        return PRPreparation(
            platform=platform,
            title="",
            body="",
            head_branch=head_branch or "",
            base_branch=base_branch,
            patch="",
            status="WAITING_FOR_APPROVAL",
            reason="remote PR creation requires explicit approval",
        )

    title = f"OpsForge remediation — {state.mission_id}"
    body = build_pr_description_md(state)
    return PRPreparation(
        platform=platform,
        title=title,
        body=body,
        head_branch=head_branch or f"opsforge/{state.mission_id}",
        base_branch=base_branch,
        patch=build_git_patch(state),
        status="READY",
        reason="local PR metadata prepared; remote API mutation not executed",
    )
