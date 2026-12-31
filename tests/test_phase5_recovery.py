"""Phase 5 recovery, rollback, and audit tests."""

from core.policy import PolicyKernel
from core.recovery import RecoveryManager


def test_recovery_record_and_validation_stale_policy(tmp_path) -> None:
    manager = RecoveryManager(tmp_path / "opsforge.db")
    record = manager.record(
        recovery_id="recovery-1",
        mission_id="mission-1",
        task_id="task-remediator",
        status="validation_stale",
        rollback_artifact="remediation.patch",
        evidence=["provider timeout", "validation not completed"],
    )

    assert record["status"] == "validation_stale"
    assert manager.list_for_mission("mission-1")[0]["recovery_id"] == "recovery-1"

    decision = PolicyKernel().evaluate(
        operation="continue remediation",
        mutating=True,
        autonomy_level="L2",
        scope_paths=["Dockerfile"],
        approval_granted=True,
        validation_complete=False,
    )
    assert decision.decision == "HUMAN_REVIEW"
    assert "validation evidence incomplete" in decision.reasons
