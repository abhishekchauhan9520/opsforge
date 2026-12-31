"""Organization-scoped budget policy lookup and mission guardrails."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from sqlalchemy import inspect, select

if TYPE_CHECKING:
    from core.state import OpsState


@dataclass(frozen=True)
class EffectiveBudgetPolicy:
    """Most restrictive limits across an organization's active policies."""

    daily_cap_inr: float
    per_mission_cap_inr: float
    worker_step_cap: int
    policy_count: int


def budget_policy_table_exists() -> bool:
    """Return whether the durable database has applied the budget-policy schema."""
    from core.database import engine
    from core.models import BudgetPolicy

    return inspect(engine()).has_table(BudgetPolicy.__tablename__)


def list_budget_policies(org_id: str) -> list[dict[str, object]] | None:
    """List all policies for one organization; None means schema not migrated."""
    normalized_org_id = (org_id or "").strip()
    if not normalized_org_id or not budget_policy_table_exists():
        return None

    from core.database import session_factory
    from core.models import BudgetPolicy

    with session_factory()() as session:
        policies = session.execute(
            select(BudgetPolicy)
            .where(BudgetPolicy.org_id == normalized_org_id)
            .order_by(BudgetPolicy.created_at, BudgetPolicy.id)
        ).scalars().all()
        return [
            {
                "id": policy.id,
                "name": policy.name,
                "daily_cap_inr": float(policy.daily_cap_inr),
                "per_mission_cap_inr": float(policy.per_mission_cap_inr),
                "worker_step_cap": int(policy.worker_step_cap),
                "is_active": bool(policy.is_active),
                "created_at": policy.created_at.isoformat(),
            }
            for policy in policies
        ]


def get_active_budget_policy(org_id: str) -> EffectiveBudgetPolicy | None:
    """Return effective active policy limits for an organization.

    The schema permits multiple named policies but does not yet include policy
    assignment/scope fields. Until that model exists, every active policy acts
    as an organization guardrail and the minimum of each cap wins. A database
    that has not applied the durable-state migration has no policy table and
    retains the legacy global/mission budget behavior.
    """
    normalized_org_id = (org_id or "").strip()
    if not normalized_org_id:
        return None

    from core.database import session_factory
    from core.models import BudgetPolicy

    if not budget_policy_table_exists():
        return None

    with session_factory()() as session:
        rows = session.execute(
            select(
                BudgetPolicy.daily_cap_inr,
                BudgetPolicy.per_mission_cap_inr,
                BudgetPolicy.worker_step_cap,
            ).where(
                BudgetPolicy.org_id == normalized_org_id,
                BudgetPolicy.is_active.is_(True),
            )
        ).all()

    if not rows:
        return None

    return EffectiveBudgetPolicy(
        daily_cap_inr=min(max(0.0, float(row.daily_cap_inr)) for row in rows),
        per_mission_cap_inr=min(
            max(0.0, float(row.per_mission_cap_inr)) for row in rows
        ),
        worker_step_cap=min(max(0, int(row.worker_step_cap)) for row in rows),
        policy_count=len(rows),
    )


def apply_budget_policy_to_state(state: OpsState) -> EffectiveBudgetPolicy | None:
    """Clamp mission spend and worker-step limits to active organization policy."""
    policy = get_active_budget_policy(state.org_id)
    if policy is None:
        return None

    state.max_inr = min(max(0.0, float(state.max_inr)), policy.per_mission_cap_inr)
    state.max_steps = min(max(0, int(state.max_steps)), policy.worker_step_cap)
    return policy
