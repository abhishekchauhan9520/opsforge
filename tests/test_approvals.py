"""Approval queue and scoped decision tests."""

from core.approvals import ApprovalQueue, ApprovalRequest


def test_approval_queue_scoped_decision(tmp_path) -> None:
    queue = ApprovalQueue(tmp_path / "opsforge.db")
    request = queue.create(ApprovalRequest(
        request_id="approval-1",
        mission_id="mission-1",
        task_id="task-remediator",
        operation="apply isolated patch",
        scope=["Dockerfile", "deployment.yaml"],
        autonomy_level="L2",
        risk_class="high",
        impact="in-scope remediation",
        validation_evidence=["critical=2->0", "deterministic revalidation"],
    ))

    assert request.status == "pending"
    assert len(queue.pending("mission-1")) == 1

    decision = queue.decide("approval-1", "approved", "reviewed exact diff")
    assert decision["status"] == "approved"
    assert queue.pending("mission-1") == []
