import json
from pathlib import Path


def test_mission_snapshot_has_canonical_fields(tmp_path: Path, monkeypatch) -> None:
    import api
    from api import mission_snapshot
    from core.identity import Principal
    from core.mission_queue import MissionQueue

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(api, "_queue", MissionQueue(tmp_path / "jobs.db"))
    runs = tmp_path / "runs"
    runs.mkdir()
    snapshot = {
        "mission_id": "mission_contract",
        "lifecycle_state": "COMPLETED",
        "done": True,
        "trace": [{"agent": "Auditor"}],
        "static_findings": [{"rule_id": "OF-SEC-001"}],
        "diffs": [{"file": "Dockerfile"}],
        "ledger": [{"estimated_inr": 1.25}],
    }
    (runs / "mission_contract.json").write_text(json.dumps(snapshot), encoding="utf-8")

    principal = Principal(
        user_id="usr_test",
        email="test@opsforge.local",
        display_name="Test",
        org_id="default",
        org_slug="local",
        role="admin",
        auth_method="test",
    )
    result = mission_snapshot("mission_contract", principal)
    assert result["mission_id"] == "mission_contract"
    assert result["lifecycle_state"] == "COMPLETED"
    assert result["trace_events"] == 1
    assert result["findings"] == 1
    assert result["diff_files"] == 1
    assert result["spend_inr"] == 1.25


def test_replay_events_have_monotonic_sequences(tmp_path: Path) -> None:
    from core.events import replay_saved_mission

    runs = tmp_path
    (runs / "mission_1.json").write_text(json.dumps({"trace": [{"agent": "A"}, {"agent": "B"}]}), encoding="utf-8")
    events = replay_saved_mission(runs, "mission_1")
    assert [event.sequence for event in events] == [1, 2]
    assert len({event.event_id for event in events}) == 2
