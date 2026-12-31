"""Approval-controlled PR preparation tests."""

from core.pr_preparation import prepare_pr
from core.state import OpsState


def test_pr_preparation_requires_approval() -> None:
    state = OpsState(mission_id="mission_pr_test", user_goal="Fix Dockerfile")

    pending = prepare_pr(state, approved=False)
    assert pending.status == "WAITING_FOR_APPROVAL"
    assert pending.patch == ""

    ready = prepare_pr(state, platform="gitlab", approved=True)
    assert ready.status == "READY"
    assert ready.platform == "gitlab"
    assert ready.head_branch == "opsforge/mission_pr_test"
