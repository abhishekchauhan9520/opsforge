"""Atomic budget reservation and provider authorization regression tests."""

from __future__ import annotations

import json
import multiprocessing
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from threading import Barrier
from typing import Any

import pytest

from core.budget import DailyBudgetExceededError, DailyBudgetTracker
from core.providers import ProviderGatewayAdapter
from core.providers.mock import MockProvider
from core.state import OpsState


class HostedMockProvider(MockProvider):
    """Deterministic provider classified as billable hosted compute."""

    def __init__(self, *, fail: str | None = None) -> None:
        super().__init__(fail=fail)
        self._info = type(self._info)(
            name="hosted-mock",
            model="sarvam-105b",
            capabilities=self._info.capabilities,
            health_status="available",
            privacy_classification="hosted",
            cost_category="per_request",
        )


def test_reservations_are_atomic_across_tracker_instances(tmp_path: Path) -> None:
    state_file = tmp_path / "daily-budget.json"
    first = DailyBudgetTracker(cap_inr=1.0, state_file=state_file)
    second = DailyBudgetTracker(cap_inr=1.0, state_file=state_file)
    barrier = Barrier(2)

    def reserve(tracker: DailyBudgetTracker) -> tuple[str | None, bool]:
        barrier.wait(timeout=5)
        try:
            return tracker.reserve(0.75), True
        except DailyBudgetExceededError:
            return None, False

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(reserve, (first, second)))

    accepted = [reservation for reservation, ok in results if ok and reservation]
    denied = [ok for _, ok in results if not ok]
    assert len(accepted) == 1
    assert len(denied) == 1
    assert first.reserved_today() == pytest.approx(0.75)
    assert second.remaining_today() == pytest.approx(0.25)

    first.commit_reservation(accepted[0], 0.40)
    assert second.spent_today() == pytest.approx(0.40)
    assert second.reserved_today() == pytest.approx(0.0)
    assert second.remaining_today() == pytest.approx(0.60)

    with pytest.raises(DailyBudgetExceededError):
        second.reserve(0.61)




def _reserve_in_process(
    state_file: str,
    barrier: Any,
    result_queue: Any,
) -> None:
    """Child-process helper for the SQLite cross-process contention test."""
    try:
        tracker = DailyBudgetTracker(cap_inr=1.0, state_file=state_file)
        barrier.wait(timeout=15)
        try:
            result_queue.put(("accepted", tracker.reserve(0.75)))
        except DailyBudgetExceededError:
            result_queue.put(("denied", ""))
    except BaseException as exc:  # pragma: no cover - surfaced in parent process
        result_queue.put(("error", f"{type(exc).__name__}: {exc}"))


def test_reservations_are_atomic_across_processes(tmp_path: Path) -> None:
    state_file = tmp_path / "process-budget.json"
    # Initialize schema in the parent so child processes contend on the same
    # already-created SQLite ledger rather than racing initial table creation.
    DailyBudgetTracker(cap_inr=1.0, state_file=state_file)

    context = multiprocessing.get_context("spawn")
    barrier = context.Barrier(2)
    result_queue = context.Queue()
    processes = [
        context.Process(
            target=_reserve_in_process,
            args=(str(state_file), barrier, result_queue),
        )
        for _ in range(2)
    ]
    for process in processes:
        process.start()

    results = [result_queue.get(timeout=30) for _ in processes]
    for process in processes:
        process.join(timeout=30)
        assert process.exitcode == 0

    assert sorted(result[0] for result in results) == ["accepted", "denied"]
    tracker = DailyBudgetTracker(cap_inr=1.0, state_file=state_file)
    assert tracker.reserved_today() == pytest.approx(0.75)


def test_legacy_json_spend_is_imported_once(tmp_path: Path) -> None:
    state_file = tmp_path / "daily-budget.json"
    today = datetime.now(UTC).strftime("%Y-%m-%d")
    state_file.write_text(
        json.dumps({"day": today, "spent_inr": 0.42}),
        encoding="utf-8",
    )

    first = DailyBudgetTracker(cap_inr=10.0, state_file=state_file)
    assert first.spent_today() == pytest.approx(0.42)

    # The old mirror may be stale or edited after the SQLite import. It must
    # not replace the authoritative row or be added a second time.
    state_file.write_text(
        json.dumps({"day": today, "spent_inr": 0.90}),
        encoding="utf-8",
    )
    second = DailyBudgetTracker(cap_inr=10.0, state_file=state_file)
    assert second.spent_today() == pytest.approx(0.42)


def test_commit_is_idempotent_and_reconciles_a_conservative_expiry(tmp_path: Path) -> None:
    state_file = tmp_path / "daily-budget.json"
    tracker = DailyBudgetTracker(cap_inr=1.0, state_file=state_file)
    reservation = tracker.reserve(0.50, org_id="org_a", mission_id="mission_a")

    database = state_file.with_suffix(".sqlite3")
    with sqlite3.connect(database) as db:
        db.execute(
            "UPDATE budget_reservations SET expires_utc=? WHERE reservation_id=?",
            ("2000-01-01T00:00:00+00:00", reservation),
        )

    # The next reservation pass finalizes the abandoned hold conservatively.
    next_reservation = tracker.reserve(0.10)
    assert tracker.spent_today() == pytest.approx(0.50)
    assert tracker.reserved_today() == pytest.approx(0.10)

    # A late provider result reconciles the conservative amount, not double
    # charging it. A duplicate callback remains idempotent.
    tracker.commit_reservation(reservation, 0.30)
    tracker.commit_reservation(reservation, 0.30)
    assert tracker.spent_today() == pytest.approx(0.30)
    assert tracker.reserved_today() == pytest.approx(0.10)
    assert tracker.release_reservation(next_reservation) is True
    assert tracker.reserved_today() == pytest.approx(0.0)


def test_hosted_call_is_blocked_before_provider_when_budget_is_insufficient(
    tmp_path: Path,
) -> None:
    provider = HostedMockProvider()
    calls = {"count": 0}
    original = provider.generate

    async def counted_generate(messages: list[dict[str, Any]], cancellation: Any = None) -> str:
        calls["count"] += 1
        return await original(messages, cancellation)

    provider.generate = counted_generate  # type: ignore[method-assign]
    tracker = DailyBudgetTracker(cap_inr=0.00001, state_file=tmp_path / "budget.json")
    gateway = ProviderGatewayAdapter(provider, budget_tracker=tracker)

    with pytest.raises(DailyBudgetExceededError):
        gateway.chat_v2(
            model="sarvam-105b",
            messages=[{"role": "user", "content": "hello"}],
            state=OpsState(mission_id="mission_budget_preflight"),
        )

    assert calls["count"] == 0
    assert tracker.spent_today() == pytest.approx(0.0)
    assert tracker.reserved_today() == pytest.approx(0.0)


def test_definitive_provider_failure_releases_reservation(tmp_path: Path) -> None:
    tracker = DailyBudgetTracker(cap_inr=10.0, state_file=tmp_path / "budget.json")
    gateway = ProviderGatewayAdapter(
        HostedMockProvider(fail="invalid request"),
        budget_tracker=tracker,
    )

    with pytest.raises(RuntimeError, match="invalid request"):
        gateway.chat_v2(
            model="sarvam-105b",
            messages=[{"role": "user", "content": "hello"}],
            state=OpsState(mission_id="mission_budget_failure"),
        )

    assert tracker.reserved_today() == pytest.approx(0.0)
    assert tracker.spent_today() == pytest.approx(0.0)


def test_successful_hosted_call_commits_actual_cost_and_releases_hold(tmp_path: Path) -> None:
    tracker = DailyBudgetTracker(cap_inr=10.0, state_file=tmp_path / "budget.json")
    state = OpsState(mission_id="mission_budget_commit")
    gateway = ProviderGatewayAdapter(HostedMockProvider(), budget_tracker=tracker)

    gateway.chat_v2(
        model="sarvam-105b",
        messages=[{"role": "user", "content": "hello"}],
        max_tokens=32,
        state=state,
    )

    assert state.total_inr() > 0.0
    assert tracker.spent_today() == pytest.approx(state.total_inr())
    assert tracker.reserved_today() == pytest.approx(0.0)
    assert tracker.mission_spent_today(state.org_id, state.mission_id) == pytest.approx(
        state.total_inr()
    )


def test_zero_mission_budget_blocks_hosted_calls(tmp_path: Path) -> None:
    tracker = DailyBudgetTracker(cap_inr=10.0, state_file=tmp_path / "budget.json")
    provider = HostedMockProvider()
    calls = {"count": 0}
    original = provider.generate

    async def counted_generate(messages: list[dict[str, Any]], cancellation: Any = None) -> str:
        calls["count"] += 1
        return await original(messages, cancellation)

    provider.generate = counted_generate  # type: ignore[method-assign]
    state = OpsState(mission_id="mission_zero_budget", max_inr=0.0)
    gateway = ProviderGatewayAdapter(provider, budget_tracker=tracker)

    with pytest.raises(DailyBudgetExceededError, match="budget cap is zero"):
        gateway.chat_v2(
            model="sarvam-105b",
            messages=[{"role": "user", "content": "do not call"}],
            state=state,
        )

    assert calls["count"] == 0
    assert tracker.reserved_today() == pytest.approx(0.0)
