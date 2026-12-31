"""Offline unit tests for SarvamGateway typed retry rules and secret masking."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from core.budget import DailyBudgetExceededError, DailyBudgetTracker
from core.client import SarvamGateway, is_retryable_error, mask_secrets
from core.state import OpsState


class _FakeHTTPError(Exception):
    def __init__(self, status_code: int, code: str = "", message: str = "error", retry_after: str | None = None):
        super().__init__(message)
        self.status_code = status_code
        self.body = {"error": {"code": code, "message": message}}
        headers = {"Retry-After": retry_after} if retry_after is not None else {}
        self.response = SimpleNamespace(status_code=status_code, headers=headers)


@pytest.mark.parametrize(
    ("status", "code"),
    [
        (429, "rate_limit_exceeded_error"),
        (429, "model_rate_limit_exceeded_error"),
        (429, "audio_duration_busy_error"),
        (500, "internal_error"),
        (502, "bad_gateway"),
        (503, "service_unavailable"),
    ],
)
def test_retryable_errors_retry_and_succeed(status: int, code: str) -> None:
    err = _FakeHTTPError(status, code=code, message=f"{status} {code}")
    assert is_retryable_error(err) is True

    fake_openai = MagicMock()
    ok_resp = SimpleNamespace(
        id="req_1",
        choices=[SimpleNamespace(message=SimpleNamespace(content="ok"), finish_reason="stop")],
        usage=SimpleNamespace(prompt_tokens=100, completion_tokens=50),
    )
    fake_openai.chat.completions.create.side_effect = [err, ok_resp]

    sleeps: list[float] = []
    gw = SarvamGateway(
        api_key="test-key",
        openai_client=fake_openai,
        sarvam_client=MagicMock(),
        max_retries=4,
        base_backoff=0.01,
        sleep_fn=sleeps.append,
    )
    res = gw.chat_v2(model="glm5.3-flash", messages=[{"role": "user", "content": "hi"}], agent="test")
    assert res is ok_resp
    assert fake_openai.chat.completions.create.call_count == 2
    assert len(sleeps) == 1


@pytest.mark.parametrize(
    ("status", "code"),
    [
        (400, "bad_request"),
        (402, "insufficient_quota_error"),
        (403, "invalid_api_key_error"),
        (413, "payload_too_large"),
        (422, "unprocessable_entity"),
        (429, "seat_budget_exhausted_error"),
    ],
)
def test_non_retryable_errors_never_retry(status: int, code: str) -> None:
    err = _FakeHTTPError(status, code=code, message=f"{status} {code}")
    assert is_retryable_error(err) is False

    fake_openai = MagicMock()
    fake_openai.chat.completions.create.side_effect = err

    sleeps: list[float] = []
    gw = SarvamGateway(
        api_key="test-key",
        openai_client=fake_openai,
        sarvam_client=MagicMock(),
        max_retries=4,
        sleep_fn=sleeps.append,
    )
    with pytest.raises(_FakeHTTPError):
        gw.chat_v2(model="glm5.3-flash", messages=[{"role": "user", "content": "hi"}], agent="test")
    assert fake_openai.chat.completions.create.call_count == 1
    assert sleeps == []


def test_mask_secrets_in_exception_strings() -> None:
    dummy_sk = "sk_" + "live_abcdefghij123456"
    dummy_akia = "AKIA" + "IOSFODNN7EXAMPLE"
    masked = mask_secrets(f"Request failed with {dummy_sk} and {dummy_akia}")
    assert dummy_sk not in masked
    assert dummy_akia not in masked
    assert "[REDACTED_SECRET]" in masked


def test_sarvam_gateway_reserves_before_provider_call(tmp_path) -> None:
    fake_openai = MagicMock()
    tracker = DailyBudgetTracker(cap_inr=0.00001, state_file=tmp_path / "budget.json")
    gateway = SarvamGateway(
        api_key="test-key",
        openai_client=fake_openai,
        sarvam_client=MagicMock(),
        budget_tracker=tracker,
    )

    with pytest.raises(DailyBudgetExceededError):
        gateway.chat_v2(
            model="sarvam-105b",
            messages=[{"role": "user", "content": "hello"}],
            max_tokens=4096,
            state=OpsState(org_id="org_client", mission_id="mission_client"),
        )

    assert fake_openai.chat.completions.create.call_count == 0
    assert tracker.organization_reserved_today("org_client") == pytest.approx(0.0)
    assert tracker.spent_today() == pytest.approx(0.0)


def test_sarvam_gateway_settles_successful_call_to_organization(tmp_path) -> None:
    fake_openai = MagicMock()
    response = SimpleNamespace(
        id="req_budget_1",
        choices=[SimpleNamespace(message=SimpleNamespace(content="ok"), finish_reason="stop")],
        usage=SimpleNamespace(prompt_tokens=100, completion_tokens=50),
    )
    fake_openai.chat.completions.create.return_value = response
    tracker = DailyBudgetTracker(cap_inr=10.0, state_file=tmp_path / "budget.json")
    state = OpsState(org_id="org_client", mission_id="mission_client")
    gateway = SarvamGateway(
        api_key="test-key",
        openai_client=fake_openai,
        sarvam_client=MagicMock(),
        budget_tracker=tracker,
    )

    assert gateway.chat_v2(
        model="sarvam-105b",
        messages=[{"role": "user", "content": "hello"}],
        state=state,
    ) is response

    assert state.total_inr() > 0
    assert tracker.organization_spent_today("org_client") == pytest.approx(state.total_inr())
    assert tracker.organization_reserved_today("org_client") == pytest.approx(0.0)


def test_sarvam_gateway_releases_reservation_on_definitive_failure(tmp_path) -> None:
    fake_openai = MagicMock()
    fake_openai.chat.completions.create.side_effect = _FakeHTTPError(
        400,
        code="bad_request",
        message="invalid payload",
    )
    tracker = DailyBudgetTracker(cap_inr=10.0, state_file=tmp_path / "budget.json")
    gateway = SarvamGateway(
        api_key="test-key",
        openai_client=fake_openai,
        sarvam_client=MagicMock(),
        budget_tracker=tracker,
    )

    with pytest.raises(_FakeHTTPError):
        gateway.chat_v2(
            model="sarvam-105b",
            messages=[{"role": "user", "content": "hello"}],
            state=OpsState(org_id="org_client", mission_id="mission_client"),
        )

    assert tracker.reserved_today() == pytest.approx(0.0)
    assert tracker.spent_today() == pytest.approx(0.0)
