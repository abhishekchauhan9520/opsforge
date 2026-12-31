"""P2 UI wiring tests: mission loader, memory view, and navigation integrity.

The acceptance audit found: the Missions selectbox never loaded state, the
Memory view was placeholder text, and the "AI Engineer" nav item was dead.
These tests pin the fixes at the source level.
"""

from __future__ import annotations

import json
from pathlib import Path

from core.memory import IncidentMemory
from core.orchestrator import load_mission
from core.state import OpsState
from core.ui_state import PRIMARY_VIEWS

REPO_ROOT = Path(__file__).resolve().parent.parent


def _app_source() -> str:
    return (REPO_ROOT / "app.py").read_text(encoding="utf-8")


def test_missions_view_actually_loads_persisted_missions() -> None:
    source = _app_source()
    assert 'Path("runs").glob("mission_*.json")' in source
    assert "load_mission(selected_path)" in source
    assert "Load Mission into Workspace" in source
    # The registry must not offer non-mission files (memory_index.json, smoke runs).
    assert 'Path("runs").glob("*.json")' not in source


def test_memory_view_is_backed_by_incident_memory() -> None:
    source = _app_source()
    assert "IncidentMemory(runs_dir=\"runs\")" in source
    assert "memory.find_similar(recall_query, gateway=None" in source
    assert "memory.load_records()" in source
    assert "SQLite incident memory and repository graph are available in the local core." not in source


def test_every_primary_view_has_a_render_branch() -> None:
    """No primary view may be listed without a matching render branch (dead views)."""
    source = _app_source()
    for view in PRIMARY_VIEWS:
        assert f'active_view == "{view}"' in source, f"view {view!r} has no render branch"


def test_load_mission_round_trip_restores_pending_approvals(tmp_path: Path) -> None:
    state = OpsState(user_goal="persist governance fields", autonomy_level="L3")
    state.pending_approvals = [{"request_id": f"{state.mission_id}:Dockerfile", "path": "Dockerfile"}]
    snapshot = tmp_path / f"{state.mission_id}.json"
    snapshot.write_text(state.to_json(), encoding="utf-8")

    loaded = load_mission(snapshot)

    assert loaded.mission_id == state.mission_id
    assert loaded.autonomy_level == "L3"
    assert loaded.pending_approvals[0]["path"] == "Dockerfile"


def test_incident_memory_recall_offline_keyword_fallback(tmp_path: Path) -> None:
    runs = tmp_path / "runs"
    runs.mkdir()
    mission = OpsState(user_goal="incident")
    mission.rca = {
        "root_cause": "payments worker OOMKilled Exit Code 137",
        "affected_resource": "deployment/payments-worker",
        "fix_commands": ["kubectl set resources deployment/payments-worker --limits=memory=1Gi"],
    }
    (runs / f"{mission.mission_id}.json").write_text(
        json.dumps(mission.to_dict(), ensure_ascii=False), encoding="utf-8"
    )

    memory = IncidentMemory(runs_dir=runs)
    records = memory.load_records()
    assert len(records) == 1
    assert "OOMKilled" in records[0]["root_cause"]

    recalled = memory.find_similar("OOMKilled payments worker", gateway=None, top_k=5, min_score=0.55)
    assert recalled
    assert "OOMKilled" in str(recalled[0].get("root_cause", ""))
