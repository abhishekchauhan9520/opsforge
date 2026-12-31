"""Daily budget cap wiring tests.

The acceptance audit found DailyBudgetTracker was implemented but never
instantiated, leaving the global daily INR cap dormant. These tests pin the
wiring: every hosted gateway construction site attaches the shared tracker,
and the adapter enforces the cap before hosted calls.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from core.budget import DailyBudgetExceededError, DailyBudgetTracker, shared_budget_tracker
from core.providers import ProviderGatewayAdapter
from core.providers.mock import MockProvider
from core.state import OpsState

REPO_ROOT = Path(__file__).resolve().parent.parent


class _HostedLikeProvider(MockProvider):
    """Mock provider reclassified as hosted/per-request for budget tests."""

    def __init__(self) -> None:
        super().__init__()
        self._info = type(self._info)(
            name="hosted-like",
            model="sarvam-105b",
            capabilities=self._info.capabilities,
            health_status="available",
            cost_category="per_request",
        )


def test_shared_budget_tracker_is_cached_and_env_configured(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("core.budget._SHARED_TRACKER", None)
    monkeypatch.setenv("OPSFORGE_DAILY_INR_CAP", "12.5")

    first = shared_budget_tracker()
    second = shared_budget_tracker()
    assert first is second
    assert first.cap_inr == 12.5


def test_adapter_blocks_hosted_call_when_daily_cap_exhausted(tmp_path: Path) -> None:
    tracker = DailyBudgetTracker(cap_inr=1.0, state_file=tmp_path / "budget.json")
    tracker.record_spend(1.0)  # cap reached

    gateway = ProviderGatewayAdapter(_HostedLikeProvider(), budget_tracker=tracker)
    state = OpsState(mission_id="mission_budget")

    with pytest.raises(DailyBudgetExceededError):
        gateway.chat_v2(
            model="sarvam-105b",
            messages=[{"role": "user", "content": "hello"}],
            agent="comms",
            state=state,
        )
    with pytest.raises(DailyBudgetExceededError):
        gateway.decide(
            state_payload="digest",
            questions={"q": {"type": "noul"}},
            agent="supervisor",
            ops_state=state,
        )


def test_free_provider_never_blocked_by_hosted_daily_cap(tmp_path: Path) -> None:
    tracker = DailyBudgetTracker(cap_inr=1.0, state_file=tmp_path / "budget.json")
    tracker.record_spend(1.0)  # hosted cap exhausted

    gateway = ProviderGatewayAdapter(MockProvider(), budget_tracker=tracker)
    state = OpsState(mission_id="mission_budget_free")

    # Local/free compute proceeds and accrues no hosted spend.
    resp = gateway.chat_v2(
        model="sarvam-105b",
        messages=[{"role": "user", "content": "hello"}],
        agent="comms",
        state=state,
    )
    assert resp.choices[0].message.content == "mock response"
    assert state.total_inr() == 0.0
    assert tracker.spent_today() == 1.0  # unchanged


def test_adapter_records_hosted_spend_into_daily_tracker(tmp_path: Path) -> None:
    tracker = DailyBudgetTracker(cap_inr=50.0, state_file=tmp_path / "budget.json")
    gateway = ProviderGatewayAdapter(_HostedLikeProvider(), budget_tracker=tracker)

    state = OpsState(mission_id="mission_budget_spend")
    gateway.chat_v2(
        model="sarvam-105b",
        messages=[{"role": "user", "content": "hello world"}],
        agent="comms",
        state=state,
    )

    assert tracker.spent_today() >= state.total_inr() > 0.0
    # Spend persists across tracker instances (day-scoped state file).
    reloaded = DailyBudgetTracker(cap_inr=50.0, state_file=tmp_path / "budget.json")
    assert reloaded.spent_today() == tracker.spent_today()


def test_hosted_gateway_construction_sites_attach_shared_tracker() -> None:
    """Wiring regression guard: no hosted gateway may be built without the tracker."""
    app_source = (REPO_ROOT / "app.py").read_text(encoding="utf-8")
    cli_source = (REPO_ROOT / "cli.py").read_text(encoding="utf-8")
    smoke_source = (REPO_ROOT / "smoke_test.py").read_text(encoding="utf-8")

    assert app_source.count("SarvamGateway(api_key=api_key, budget_tracker=shared_budget_tracker())") == 2
    assert "budget_tracker=shared_budget_tracker()" in cli_source
    assert "budget_tracker=shared_budget_tracker()" in smoke_source
    # No bare hosted-gateway construction may remain.
    assert "SarvamGateway(api_key=api_key)" not in app_source
    assert "SarvamGateway()" not in cli_source
    assert "SarvamGateway()" not in smoke_source


def test_optional_adapters_have_real_ui_call_sites() -> None:
    """Wiring regression guard: Mayura/DocAI must be reachable from the UI."""
    app_source = (REPO_ROOT / "app.py").read_text(encoding="utf-8")

    assert app_source.count("build_optional_adapters(api_key)") >= 2
    assert "mayura_adapter.translate(" in app_source
    assert "docai_adapter.parse(" in app_source
    assert "docai_adapter.fetch_output_text(" in app_source
    # Key-gated: both panels warn without SARVAM_API_KEY.
    assert "Document AI requires SARVAM_API_KEY" in app_source


def test_cli_loads_env_before_provider_construction() -> None:
    """Regression: the CLI must load .env before building the provider registry.

    A live run revealed CLI missions silently used the noop provider because
    SARVAM_API_KEY from .env was never loaded into the environment.
    """
    cli_source = (REPO_ROOT / "cli.py").read_text(encoding="utf-8")
    main_body = cli_source.split("def main", 1)[1]

    assert "load_dotenv(" in cli_source
    assert main_body.index("load_dotenv(") < main_body.index("ProviderRegistry.create_default")
