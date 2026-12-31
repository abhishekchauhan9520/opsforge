"""Regression tests: registry providers must satisfy the agent-facing gateway interface.

The acceptance audit found that app.py/cli.py passed registry providers directly
to iter_mission while agents call the SarvamGateway-style interface, crashing
every UI/CLI mission at the first supervisor route. ProviderGatewayAdapter is
the bridge; these tests pin the contract.
"""

from __future__ import annotations

from pathlib import Path

from core.orchestrator import iter_mission
from core.providers import (
    MockProvider,
    NoopProvider,
    ProviderGatewayAdapter,
    ProviderRegistry,
)
from core.state import OpsState
from samples import build_state_from_preset


def test_offline_mission_runs_through_exact_app_gateway_selection(
    tmp_path: Path, monkeypatch
) -> None:
    """Regression: replicate app.py's provider selection end-to-end (offline)."""
    monkeypatch.delenv("OPSFORGE_PROVIDER", raising=False)
    monkeypatch.delenv("OLLAMA_ENABLED", raising=False)
    monkeypatch.delenv("OPSFORGE_MOCK_PROVIDER", raising=False)
    registry = ProviderRegistry.create_default(include_sarvam=False)
    gateway = ProviderGatewayAdapter(registry.select_for_execution())

    state = build_state_from_preset("a")
    events = list(iter_mission(state, gateway, write_jsonl=False, runs_dir=tmp_path))

    assert events, "mission produced no trace events"
    assert state.lifecycle_state in {"COMPLETED", "FAILED", "BUDGET_EXHAUSTED", "CANCELLED"}
    # Preset A contains CRITICAL deterministic findings; the gate must BLOCK
    # regardless of the offline provider's empty answers.
    assert state.gate_history, "security gate never ran"
    assert all(g.get("decision") == "BLOCK" for g in state.gate_history)
    # Free provider must not accrue hosted INR.
    assert state.total_inr() == 0.0


def test_decide_normalizes_provider_answers_with_ledger() -> None:
    class FakeProvider(NoopProvider):
        async def decide(self, state, questions):  # type: ignore[no-untyped-def]
            return [
                {
                    "id": "next_agent",
                    "choice": "auditor",
                    "probabilities": {"auditor": 0.91, "finish": 0.09},
                }
            ]

    state = OpsState(mission_id="mission_adapter")
    gateway = ProviderGatewayAdapter(FakeProvider())

    resp = gateway.decide(
        state_payload="digest",
        questions={
            "next_agent": {"type": "choice", "criteria": {"auditor": "x"}},
            "risk": {"type": "noul", "instructions": "?"},
            "severity": {"type": "score", "criteria": ["a", "b", "c", "d", "e"]},
        },
        model="sarvam-prism",
        agent="supervisor",
        ops_state=state,
    )

    assert resp.answers["next_agent"].choice == "auditor"
    assert resp.answers["next_agent"].confidence == 0.91
    assert resp.answers["next_agent"].probabilities == {"auditor": 0.91, "finish": 0.09}
    # Missing answers degrade to zero-confidence, never KeyError/None.
    assert resp.answers["risk"].noul == 0.0
    assert resp.answers["severity"].score == 2.0
    # Ledger accounting keeps per-mission budget caps enforceable.
    assert state.ledger and state.ledger[0].agent == "supervisor"


def test_decide_enforces_image_capability_and_uri_guards() -> None:
    import pytest

    gateway = ProviderGatewayAdapter(NoopProvider())

    # A provider without image capability rejects image inputs regardless of model name.
    with pytest.raises(ValueError, match="does not support image inputs"):
        gateway.decide(
            state_payload="x",
            questions={"q": {"type": "noul"}},
            model="sarvam-prism",
            images=["data:image/png;base64,abc"],
        )

    # Image inputs must always be base64 data URIs, never remote URLs.
    with pytest.raises(ValueError, match="base64 data URIs"):
        gateway.decide(
            state_payload="x",
            questions={"q": {"type": "noul"}},
            model="clef",
            images=["https://example.com/img.png"],
        )


def test_chat_v2_wraps_provider_content_tools_and_structured() -> None:
    state = OpsState(mission_id="mission_adapter_chat")
    gateway = ProviderGatewayAdapter(MockProvider())

    plain = gateway.chat_v2(model="sarvam-105b", messages=[{"role": "user", "content": "hi"}],
                            agent="comms", state=state)
    assert plain.choices[0].message.content == "mock response"

    tool_resp = gateway.chat_v2(
        model="deepseekv4.1-flash-1214",
        messages=[{"role": "user", "content": "hi"}],
        agent="debugger",
        state=state,
        tools=[{"type": "function", "function": {"name": "noop", "parameters": {}}}],
    )
    assert tool_resp.choices[0].message.tool_calls == []

    structured = gateway.chat_v2(
        model="glm5.3-flash",
        messages=[{"role": "user", "content": "hi"}],
        agent="remediator",
        state=state,
        response_format={"type": "json_object", "schema": {"properties": {"approved": {"type": "boolean"}}}},
    )
    assert structured.choices[0].message.content == '{"approved": false}'

    # Mock is a free provider: no hosted INR may accrue.
    assert state.total_inr() == 0.0
    assert all(entry.agent in {"comms", "debugger", "remediator"} for entry in state.ledger)


def test_embed_returns_none_for_free_provider_keyword_fallback() -> None:
    state = OpsState(mission_id="mission_adapter_embed")
    gateway = ProviderGatewayAdapter(NoopProvider())

    assert gateway.embed(texts=[], state=state) == []
    assert gateway.embed(texts=["query"], state=state) is None
    assert state.ledger == []


def test_hosted_provider_cost_is_estimated_not_free(tmp_path) -> None:
    class HostedLikeProvider(MockProvider):
        def __init__(self) -> None:
            super().__init__()
            self._info = type(self._info)(
                name="hosted-like",
                model="sarvam-105b",
                capabilities=self._info.capabilities,
                health_status="available",
                cost_category="per_request",
            )

    from core.budget import DailyBudgetTracker

    tracker = DailyBudgetTracker(cap_inr=50.0, state_file=tmp_path / "budget.json")
    state = OpsState(mission_id="mission_adapter_hosted")
    gateway = ProviderGatewayAdapter(HostedLikeProvider(), budget_tracker=tracker)
    gateway.chat_v2(model="sarvam-105b", messages=[{"role": "user", "content": "hello world"}],
                    agent="comms", state=state)

    assert state.ledger, "hosted-like provider must record ledger entries"
    assert state.total_inr() > 0.0
    # Daily-cap accounting: the estimated spend must reach the shared daily tracker.
    assert tracker.spent_today() >= state.total_inr()


def test_local_compute_is_not_charged_or_blocked_by_hosted_budget(tmp_path) -> None:
    class LocalComputeProvider(MockProvider):
        def __init__(self) -> None:
            super().__init__()
            self._info = type(self._info)(
                name="local-compute",
                model="local-model",
                capabilities=self._info.capabilities,
                health_status="available",
                privacy_classification="local",
                cost_category="local_compute",
            )

    from core.budget import DailyBudgetTracker

    tracker = DailyBudgetTracker(cap_inr=1.0, state_file=tmp_path / "budget.json")
    tracker.record_spend(1.0)  # Hosted spend cap is already exhausted.
    state = OpsState(mission_id="mission_adapter_local")
    gateway = ProviderGatewayAdapter(LocalComputeProvider(), budget_tracker=tracker)

    response = gateway.chat_v2(
        model="local-model",
        messages=[{"role": "user", "content": "run locally"}],
        agent="supervisor",
        state=state,
    )

    assert response.choices[0].message.content == "mock response"
    assert state.total_inr() == 0.0
    assert tracker.spent_today() == 1.0
