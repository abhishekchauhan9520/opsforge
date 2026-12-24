"""Offline unit tests for 4-layer JSON parser, single-repair flow, length truncation, and >80% deletion block."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock

from agents import architect
from agents._json_utils import parse_json_4layer
from agents.remediator import check_patch_safety
from core.state import OpsState


def test_parse_json_4layer_variants() -> None:
    # Plain JSON
    assert parse_json_4layer('{"summary": "ok", "files": {}}') == {"summary": "ok", "files": {}}
    # Markdown fenced JSON
    fenced = 'Here is the bundle:\n```json\n{"summary": "fenced", "files": {"a.tf": "x"}}\n```\nDone.'
    assert parse_json_4layer(fenced) == {"summary": "fenced", "files": {"a.tf": "x"}}
    # Prose + trailing comma
    messy = 'Note: output below {"summary": "clean", "files": {"Dockerfile": "FROM alpine:3.19",},}'
    assert parse_json_4layer(messy) == {"summary": "clean", "files": {"Dockerfile": "FROM alpine:3.19"}}
    # Unparseable
    assert parse_json_4layer("no json here at all") is None


def test_architect_single_repair_on_broken_or_truncated_json() -> None:
    broken_resp = SimpleNamespace(
        choices=[
            SimpleNamespace(
                message=SimpleNamespace(content='{"summary": "half', reasoning_content="thinking..."),
                finish_reason="length",
            )
        ]
    )
    valid_resp = SimpleNamespace(
        choices=[
            SimpleNamespace(
                message=SimpleNamespace(
                    content='{"summary": "ok", "files": {"Dockerfile": "FROM node:20-alpine\\n"}}',
                    reasoning_content="ignored reasoning",
                ),
                finish_reason="stop",
            )
        ]
    )
    gw = MagicMock()
    gw.chat_v2.side_effect = [broken_resp, valid_resp]

    state = OpsState(user_goal="Create a hardened Node Dockerfile")
    ev = architect.run(state, gw)
    assert gw.chat_v2.call_count == 2
    assert ev.status == "ok"
    assert "repaired" in ev.note
    assert "Dockerfile" in state.artifacts


def test_remediator_blocks_over_80_percent_deletion_without_justification() -> None:
    old = "\n".join([f"line {i}" for i in range(10)])
    new = "line 1\n"
    safe, reason = check_patch_safety("Dockerfile", old, new, justification="")
    assert safe is False
    assert "80%" in reason

    safe_justified, _ = check_patch_safety("Dockerfile", old, new, justification="Consolidated multi-stage file")
    assert safe_justified is True

    # Invalid YAML blocked
    bad_yaml_ok, yaml_reason = check_patch_safety("k8s/deploy.yaml", "a: 1\n", "a: [\nbroken", justification="")
    assert bad_yaml_ok is False
    assert "YAML" in yaml_reason
