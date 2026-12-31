"""Tamper-evident audit-chain tests."""

from pathlib import Path

from core.audit import AuditLog


def test_audit_chain_verifies_and_detects_tampering(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "audit.jsonl")
    first = log.append("approval_request_created", actor="opsforge", request_id="req-1")
    second = log.append("approval_decided", actor="operator", request_id="req-1", decision="approved")

    assert first["record_hash"] != second["record_hash"]
    assert second["previous_hash"] == first["record_hash"]
    assert log.verify() == {"valid": True, "records": 2, "first_bad_line": None, "reason": None}

    lines = log.path.read_text(encoding="utf-8").splitlines()
    lines[0] = lines[0].replace('"actor": "opsforge"', '"actor": "attacker"')
    log.path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    result = log.verify()
    assert result["valid"] is False
    assert result["first_bad_line"] == 1
    assert result["reason"] in {"record hash mismatch", "broken previous_hash"}


def test_audit_records_sequence_and_empty_log(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "audit.jsonl")
    assert log.verify()["valid"] is True
    assert log.records() == []

    log.append("mission_cancelled", actor="operator", mission_id="mission-1")
    record = log.records(limit=1)[0]
    assert record["sequence"] == 1
    assert record["event"] == "mission_cancelled"
