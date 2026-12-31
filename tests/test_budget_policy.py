"""Organization budget-policy enforcement tests."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from core.budget import DailyBudgetExceededError, DailyBudgetTracker
from core.budget_policy import apply_budget_policy_to_state, get_active_budget_policy
from core.providers import ProviderGatewayAdapter
from core.providers.mock import MockProvider
from core.state import OpsState


@pytest.fixture
def policy_database(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> str:
    """Create an isolated durable SQLite schema with one organization."""
    from core.database import Base, dispose, engine, session_factory
    from core.models import BudgetPolicy, Organization

    dispose()
    database_path = tmp_path / "policy.db"
    monkeypatch.setenv("OPSFORGE_DB_BACKEND", "sqlite")
    monkeypatch.setenv("OPSFORGE_DB", str(database_path))
    Base.metadata.create_all(engine())

    with session_factory()() as session:
        session.add(
            Organization(
                id="org_policy",
                slug="policy-org",
                name="Policy Organization",
            )
        )
        session.add_all(
            [
                BudgetPolicy(
                    org_id="org_policy",
                    name="permissive",
                    daily_cap_inr=10.0,
                    per_mission_cap_inr=3.0,
                    worker_step_cap=8,
                    is_active=True,
                ),
                BudgetPolicy(
                    org_id="org_policy",
                    name="restrictive",
                    daily_cap_inr=4.0,
                    per_mission_cap_inr=1.5,
                    worker_step_cap=3,
                    is_active=True,
                ),
                BudgetPolicy(
                    org_id="org_policy",
                    name="inactive",
                    daily_cap_inr=0.01,
                    per_mission_cap_inr=0.01,
                    worker_step_cap=1,
                    is_active=False,
                ),
            ]
        )
        session.commit()

    yield str(database_path)
    dispose()


def test_effective_policy_uses_strictest_active_caps(policy_database: str) -> None:
    policy = get_active_budget_policy("org_policy")

    assert policy is not None
    assert policy.policy_count == 2
    assert policy.daily_cap_inr == pytest.approx(4.0)
    assert policy.per_mission_cap_inr == pytest.approx(1.5)
    assert policy.worker_step_cap == 3
    assert get_active_budget_policy("missing-org") is None


def test_policy_clamps_mission_budget_and_worker_steps(policy_database: str) -> None:
    state = OpsState(
        org_id="org_policy",
        mission_id="mission_policy",
        max_inr=5.0,
        max_steps=10,
    )

    policy = apply_budget_policy_to_state(state)

    assert policy is not None
    assert state.max_inr == pytest.approx(1.5)
    assert state.max_steps == 3


def test_organization_cap_is_atomic_across_reservations(tmp_path: Path) -> None:
    tracker_a = DailyBudgetTracker(cap_inr=100.0, state_file=tmp_path / "org.json")
    tracker_b = DailyBudgetTracker(cap_inr=100.0, state_file=tmp_path / "org.json")

    first = tracker_a.reserve(
        0.70,
        org_id="org_one",
        org_daily_cap_inr=1.0,
        mission_id="mission_one",
        mission_cap_inr=5.0,
    )

    with pytest.raises(DailyBudgetExceededError, match="Organization daily budget cap"):
        tracker_b.reserve(
            0.40,
            org_id="org_one",
            org_daily_cap_inr=1.0,
            mission_id="mission_two",
            mission_cap_inr=5.0,
        )

    # A second organization has independent organization-level headroom while
    # remaining subject to the shared installation-wide ceiling.
    second = tracker_b.reserve(
        0.40,
        org_id="org_two",
        org_daily_cap_inr=1.0,
        mission_id="mission_three",
        mission_cap_inr=5.0,
    )
    assert tracker_a.organization_reserved_today("org_one") == pytest.approx(0.70)
    assert tracker_a.organization_reserved_today("org_two") == pytest.approx(0.40)
    assert tracker_a.organization_remaining_today("org_one", 1.0) == pytest.approx(0.30)

    tracker_a.release_reservation(first)
    tracker_b.release_reservation(second)


def test_zero_organization_cap_blocks_hosted_provider_before_call(
    policy_database: str,
    tmp_path: Path,
) -> None:
    from core.database import session_factory
    from core.models import BudgetPolicy

    with session_factory()() as session:
        session.add(
            BudgetPolicy(
                org_id="org_policy",
                name="pause-hosted",
                daily_cap_inr=0.0,
                per_mission_cap_inr=1.5,
                worker_step_cap=3,
                is_active=True,
            )
        )
        session.commit()

    class HostedProvider(MockProvider):
        def __init__(self) -> None:
            super().__init__()
            self._info = type(self._info)(
                name="hosted",
                model="sarvam-105b",
                capabilities=self._info.capabilities,
                health_status="available",
                privacy_classification="hosted",
                cost_category="per_request",
            )
            self.calls = 0
            original = self.generate

            async def counted(
                messages: list[dict[str, Any]],
                cancellation: Any = None,
            ) -> str:
                self.calls += 1
                return await original(messages, cancellation)

            self.generate = counted  # type: ignore[method-assign]

    provider = HostedProvider()
    tracker = DailyBudgetTracker(cap_inr=100.0, state_file=tmp_path / "policy-budget.json")
    gateway = ProviderGatewayAdapter(provider, budget_tracker=tracker)

    with pytest.raises(DailyBudgetExceededError, match="Organization daily budget cap is zero"):
        gateway.chat_v2(
            model="sarvam-105b",
            messages=[{"role": "user", "content": "must not call provider"}],
            state=OpsState(
                org_id="org_policy",
                mission_id="mission_policy_zero",
                max_inr=5.0,
            ),
        )

    assert provider.calls == 0
    assert tracker.organization_spent_today("org_policy") == pytest.approx(0.0)
    assert tracker.organization_reserved_today("org_policy") == pytest.approx(0.0)
