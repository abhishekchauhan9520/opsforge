"""Optional Sarvam AI /v2 adapter and shared ledger helpers.

This module is safe to import without Sarvam credentials.
SarvamGateway and SarvamProvider are initialized only when explicitly configured.
"""
from __future__ import annotations

import logging
import os
import random
import re
import threading
import time
from collections.abc import Callable
from typing import Any

from dotenv import load_dotenv

from core.budget import DailyBudgetTracker
from core.state import LedgerEntry, OpsState

logger = logging.getLogger(__name__)

# Exact INR per 1M tokens: (input, cached_input, output)
PRICING_INR_PER_1M: dict[str, tuple[float, float, float]] = {
    "glm5.3-flash": (13.5, 2.5, 45.0),
    "deepseekv4.1-flash-1214": (14.0, 0.25, 55.0),
    "deepseekv4.1-flash-1017": (14.0, 0.25, 55.0),
    "sarvam-prism": (4.0, 0.0, 0.0),
    "clef": (20.0, 0.0, 0.0),
    "sarvam-105b": (10.0, 0.25, 25.0),
    "embeddinggemma-2": (2.0, 0.0, 0.0),
}

RETRYABLE_HTTP_STATUSES = {429, 500, 502, 503}
NON_RETRYABLE_HTTP_STATUSES = {400, 402, 403, 413, 422}

RETRYABLE_429_CODES = {
    "rate_limit_exceeded_error",
    "model_rate_limit_exceeded_error",
    "audio_duration_busy_error",
}
NON_RETRYABLE_ERROR_CODES = {
    "insufficient_quota_error",
    "invalid_api_key_error",
    "seat_budget_exhausted_error",
}

_SECRET_MASK_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"sk[-_][A-Za-z0-9_-]{8,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"ghp_[A-Za-z0-9]{10,}"),
    re.compile(r"xoxb-[A-Za-z0-9-]{10,}"),
    re.compile(r"Bearer\s+[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE),
    re.compile(r"(api[_-]?key|subscription[_-]?key|password|token)\s*[:=]\s*['\"]?[^\s'\",;]+", re.IGNORECASE),
]


def mask_secrets(text: str) -> str:
    """Mask any secret-like strings before logging exceptions."""
    masked = text
    for pat in _SECRET_MASK_PATTERNS:
        masked = pat.sub("[REDACTED_SECRET]", masked)
    return masked


def estimate_inr(
    model: str,
    input_tokens: int,
    cached_tokens: int = 0,
    output_tokens: int = 0,
) -> float:
    """Compute exact estimated INR cost for a single call."""
    in_rate, cached_rate, out_rate = PRICING_INR_PER_1M.get(model, (15.0, 0.0, 50.0))
    uncached_in = max(0, int(input_tokens) - int(cached_tokens))
    cost = (
        (uncached_in * in_rate)
        + (max(0, int(cached_tokens)) * cached_rate)
        + (max(0, int(output_tokens)) * out_rate)
    ) / 1_000_000.0
    return round(cost, 8)


def _extract_status_code(exc: BaseException) -> int | None:
    status = getattr(exc, "status_code", None)
    if isinstance(status, int):
        return status
    resp = getattr(exc, "response", None)
    if resp is not None:
        code = getattr(resp, "status_code", None)
        if isinstance(code, int):
            return code
    return None


def _extract_error_code(exc: BaseException) -> str:
    body = getattr(exc, "body", None)
    if isinstance(body, dict):
        err = body.get("error")
        if isinstance(err, dict):
            code = err.get("code") or err.get("type") or ""
            if isinstance(code, str):
                return code.lower()
        code = body.get("code") or body.get("type") or ""
        if isinstance(code, str):
            return code.lower()
    code_attr = getattr(exc, "code", None)
    if isinstance(code_attr, str):
        return code_attr.lower()
    msg = str(exc).lower()
    for candidate in RETRYABLE_429_CODES | NON_RETRYABLE_ERROR_CODES:
        if candidate in msg:
            return candidate
    return ""


def _extract_retry_after(exc: BaseException) -> float | None:
    resp = getattr(exc, "response", None)
    headers = getattr(resp, "headers", None) if resp is not None else None
    if headers:
        raw = headers.get("retry-after") or headers.get("Retry-After")
        if raw is not None:
            try:
                return max(0.0, float(raw))
            except (TypeError, ValueError):
                return None
    return None


def is_retryable_error(exc: BaseException) -> bool:
    """Return True strictly for retryable Sarvam HTTP status/error subtypes."""
    status = _extract_status_code(exc)
    err_code = _extract_error_code(exc)

    if err_code in NON_RETRYABLE_ERROR_CODES:
        return False
    if status in NON_RETRYABLE_HTTP_STATUSES:
        return False
    if status == 429:
        if err_code == "seat_budget_exhausted_error":
            return False
        if err_code in RETRYABLE_429_CODES or err_code == "":
            return True
        return False
    if status in {500, 502, 503}:
        return True
    return False


class _LazySarvamClient:
    """Lazily import and cache Sarvam SDK clients only when configured."""
    def __init__(self, api_key: str) -> None:
        self._api_key = api_key
        self._openai_client: Any | None = None
        self._sarvam_client: Any | None = None

    @property
    def openai(self) -> Any:
        if self._openai_client is None:
            from openai import OpenAI  # lazy, only when used
            self._openai_client = OpenAI(
                base_url="https://api.sarvam.ai/v2",
                api_key=self._api_key,
                timeout=65.0,
                max_retries=0,
            )
        return self._openai_client

    @property
    def sarvam(self) -> Any:
        if self._sarvam_client is None:
            from sarvamai import SarvamAI  # lazy, only when used
            self._sarvam_client = SarvamAI(
                api_subscription_key=self._api_key,
                timeout=65.0,
            )
        return self._sarvam_client


class SarvamGateway:
    """Per-instance Sarvam AI /v2 client with typed retries and thread-safe INR ledger.

    This class is an optional adapter. It does not import hosted SDKs at module level.
    Instantiate only when SARVAM_API_KEY (or explicit api_key) is available.
    """
    BASE_URL = "https://api.sarvam.ai/v2"
    TIMEOUT_SECONDS = 65.0

    def __init__(
        self,
        api_key: str | None = None,
        openai_client: Any | None = None,
        sarvam_client: Any | None = None,
        max_retries: int = 4,
        base_backoff: float = 0.5,
        sleep_fn: Callable[[float], None] = time.sleep,
        budget_tracker: DailyBudgetTracker | None = None,
    ) -> None:
        if api_key is None:
            load_dotenv(override=False)
            api_key = os.getenv("SARVAM_API_KEY", "").strip()
            if not api_key:
                raise RuntimeError(
                    "SARVAM_API_KEY not found in environment or .env file. "
                    "This optional adapter requires explicit configuration."
                )

        self._api_key = api_key
        self._lock = threading.Lock()
        self._ledger: list[LedgerEntry] = []
        self._max_retries = max_retries
        self._base_backoff = base_backoff
        self._sleep_fn = sleep_fn
        self._budget = budget_tracker
        self._lazy = _LazySarvamClient(api_key)
        # Preserve injected clients for tests and custom embeddings/adapters.
        # This also avoids loading hosted SDK internals during offline calls.
        if openai_client is not None:
            self._lazy._openai_client = openai_client
        if sarvam_client is not None:
            self._lazy._sarvam_client = sarvam_client

    def get_ledger(self) -> list[LedgerEntry]:
        """Return a snapshot copy of this gateway instance's ledger."""
        with self._lock:
            return list(self._ledger)

    def _reserve_budget(
        self,
        amount_inr: float,
        state: OpsState | None,
    ) -> str | None:
        """Reserve a known/conservative hosted cost before a legacy gateway call."""
        if self._budget is None or amount_inr <= 0:
            return None

        kwargs: dict[str, Any] = {}
        if state is not None:
            from core.budget_policy import get_active_budget_policy

            policy = get_active_budget_policy(str(state.org_id))
            mission_cap = max(0.0, float(state.max_inr))
            if policy is not None:
                mission_cap = min(mission_cap, policy.per_mission_cap_inr)
                kwargs["org_daily_cap_inr"] = policy.daily_cap_inr
            kwargs.update(
                {
                    "org_id": str(state.org_id),
                    "mission_id": str(state.mission_id),
                    "mission_cap_inr": mission_cap,
                    "mission_spent_inr": state.total_inr(),
                }
            )
        return self._budget.reserve(max(0.0, float(amount_inr)), **kwargs)

    def _record_entry(
        self,
        state: OpsState | None,
        entry: LedgerEntry,
        *,
        reservation_id: str | None = None,
    ) -> None:
        with self._lock:
            self._ledger.append(entry)
            if state is not None:
                state.ledger.append(entry)
        if self._budget is not None:
            if reservation_id is not None:
                self._budget.commit_reservation(reservation_id, entry.estimated_inr)
            elif entry.estimated_inr > 0:
                self._budget.record_spend(
                    entry.estimated_inr,
                    org_id=str(state.org_id) if state is not None else "",
                    mission_id=str(state.mission_id) if state is not None else "",
                )

    def _call_with_retry(
        self,
        fn: Callable[[], Any],
        op_name: str,
        *,
        reservation_id: str | None = None,
    ) -> Any:
        last_exc: BaseException | None = None
        for attempt in range(self._max_retries + 1):
            try:
                return fn()
            except Exception as exc:
                last_exc = exc
                should_retry = is_retryable_error(exc) and attempt < self._max_retries
                status = _extract_status_code(exc)
                err_code = _extract_error_code(exc)
                safe_msg = mask_secrets(str(exc))
                if not should_retry:
                    if (
                        reservation_id is not None
                        and self._budget is not None
                        and not is_retryable_error(exc)
                    ):
                        self._budget.release_reservation(reservation_id)
                    logger.error(
                        "Sarvam %s failed (non-retryable or exhausted, status=%s, code=%s): %s",
                        op_name,
                        status,
                        err_code,
                        safe_msg,
                    )
                    raise
                retry_after = _extract_retry_after(exc)
                if retry_after is not None:
                    delay = min(retry_after, 30.0)
                else:
                    jitter = random.uniform(0.0, 0.25 * (2**attempt))
                    delay = min((self._base_backoff * (2**attempt)) + jitter, 20.0)
                logger.warning(
                    "Sarvam %s retry %d/%d (status=%s, code=%s) in %.2fs: %s",
                    op_name,
                    attempt + 1,
                    self._max_retries,
                    status,
                    err_code,
                    delay,
                    safe_msg,
                )
                self._sleep_fn(delay)
        assert last_exc is not None
        raise last_exc

    def chat_v2(
        self,
        *,
        model: str,
        messages: list[dict[str, Any]],
        agent: str = "unknown",
        state: OpsState | None = None,
        max_tokens: int = 4096,
        reasoning_effort: str | None = "low",
        tools: list[dict[str, Any]] | None = None,
        tool_choice: str | dict[str, Any] | None = None,
        parallel_tool_calls: bool | None = None,
        response_format: dict[str, Any] | None = None,
        temperature: float | None = None,
        extra_kwargs: dict[str, Any] | None = None,
    ) -> Any:
        """Call Sarvam /v2 chat completions API with typed retries and ledger accounting."""
        kwargs: dict[str, Any] = {
            "model": model,
            "messages": messages,
            "max_tokens": max_tokens,
        }
        if reasoning_effort is not None:
            kwargs["reasoning_effort"] = reasoning_effort
        if tools is not None:
            kwargs["tools"] = tools
        if tool_choice is not None:
            kwargs["tool_choice"] = tool_choice
        if parallel_tool_calls is not None:
            kwargs["parallel_tool_calls"] = parallel_tool_calls
        if response_format is not None:
            kwargs["response_format"] = response_format
        if temperature is not None:
            kwargs["temperature"] = temperature
        if extra_kwargs:
            kwargs.update(extra_kwargs)

        estimated_input_tokens = max(1, len(str(messages)) // 4)
        reservation_id = self._reserve_budget(
            estimate_inr(model, estimated_input_tokens, 0, max_tokens),
            state,
        )
        t0 = time.perf_counter()
        resp = self._call_with_retry(
            lambda: self._lazy.openai.chat.completions.create(**kwargs),
            op_name=f"chat_v2[{agent}:{model}]",
            reservation_id=reservation_id,
        )
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        usage = getattr(resp, "usage", None)
        input_tokens = int(getattr(usage, "prompt_tokens", 0) or 0)
        output_tokens = int(getattr(usage, "completion_tokens", 0) or 0)

        cached_tokens = 0
        prompt_details = getattr(usage, "prompt_tokens_details", None)
        if prompt_details is not None:
            cached_tokens = int(getattr(prompt_details, "cached_tokens", 0) or 0)

        reasoning_tokens = 0
        comp_details = getattr(usage, "completion_tokens_details", None)
        if comp_details is not None:
            reasoning_tokens = int(getattr(comp_details, "reasoning_tokens", 0) or 0)

        request_id = str(getattr(resp, "id", "") or "")
        cost_inr = estimate_inr(model, input_tokens, cached_tokens, output_tokens)

        entry = LedgerEntry(
            mission_id=state.mission_id if state is not None else "",
            agent=agent,
            model=model,
            input_tokens=input_tokens,
            cached_tokens=cached_tokens,
            output_tokens=output_tokens,
            reasoning_tokens=reasoning_tokens,
            latency_ms=latency_ms,
            estimated_inr=cost_inr,
            request_id=request_id,
        )
        self._record_entry(state, entry, reservation_id=reservation_id)
        return resp

    def decide(
        self,
        *,
        state_payload: str | dict[str, Any],
        questions: dict[str, dict[str, Any]],
        model: str = "sarvam-prism",
        agent: str = "supervisor",
        ops_state: OpsState | None = None,
        images: list[str] | None = None,
    ) -> Any:
        """Call Sarvam native client.decisions.create (sarvam-prism or clef on /v2/systemone)."""
        if images:
            if model == "sarvam-prism":
                raise ValueError("sarvam-prism is text-only; never pass images to sarvam-prism.")
            for img_uri in images:
                if not isinstance(img_uri, str) or not img_uri.startswith("data:image/") or ";base64," not in img_uri:
                    raise ValueError(
                        "clef images must be base64 data URIs (data:image/...;base64,...), never remote URLs."
                    )

        # Conservative <32,768 token pre-check per question (worst-case ~1 token per 3 chars).
        state_str = state_payload if isinstance(state_payload, str) else str(state_payload)
        state_est = max(len(state_str) // 3, int(len(state_str.split()) * 1.35))
        for q_id, q_def in questions.items():
            q_str = str(q_def)
            q_est = state_est + max(len(q_str) // 3, int(len(q_str.split()) * 1.35))
            if q_est > 32_768:
                raise ValueError(
                    f"Decision question {q_id!r} exceeds conservative 32,768-token limit (est={q_est})."
                )

        req_options: dict[str, Any] | None = None
        if images and model == "clef":
            req_options = {"additional_body_parameters": {"images": list(images)}}

        reserved_input_tokens = max(state_est, 1)
        reservation_id = self._reserve_budget(
            estimate_inr(model, reserved_input_tokens, 0, 4096),
            ops_state,
        )
        t0 = time.perf_counter()
        resp = self._call_with_retry(
            lambda: self._lazy.sarvam.decisions.create(
                model=model,
                state=state_payload,
                questions=questions,
                request_options=req_options,
            )
            if req_options is not None
            else self._lazy.sarvam.decisions.create(
                model=model,
                state=state_payload,
                questions=questions,
            ),
            op_name=f"decide[{agent}:{model}]",
            reservation_id=reservation_id,
        )
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        usage = getattr(resp, "usage", None)
        input_tokens = int(getattr(usage, "input_tokens", 0) or 0)
        output_tokens = int(getattr(usage, "output_tokens", 0) or 0)
        cost_inr = estimate_inr(model, input_tokens, 0, output_tokens)

        entry = LedgerEntry(
            mission_id=ops_state.mission_id if ops_state is not None else "",
            agent=agent,
            model=model,
            input_tokens=input_tokens,
            cached_tokens=0,
            output_tokens=output_tokens,
            reasoning_tokens=0,
            latency_ms=latency_ms,
            estimated_inr=cost_inr,
            request_id="",
        )
        self._record_entry(ops_state, entry, reservation_id=reservation_id)
        return resp

    def embed(
        self,
        *,
        texts: list[str],
        model: str = "embeddinggemma-2",
        agent: str = "memory",
        state: OpsState | None = None,
    ) -> list[list[float]] | None:
        """Compute embeddings via Sarvam /v2 embeddings endpoint."""
        if not texts:
            return []
        estimated_input_tokens = max(1, len(" ".join(texts)) // 4)
        reservation_id = self._reserve_budget(
            estimate_inr(model, estimated_input_tokens, 0, 0),
            state,
        )
        t0 = time.perf_counter()
        try:
            resp = self._call_with_retry(
                lambda: self._lazy.openai.embeddings.create(model=model, input=texts),
                op_name=f"embed[{agent}:{model}]",
                reservation_id=reservation_id,
            )
        except Exception as exc:
            logger.warning(
                "Sarvam embed[%s:%s] unavailable; falling back gracefully: %s",
                agent,
                model,
                mask_secrets(str(exc)),
            )
            return None

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        usage = getattr(resp, "usage", None)
        input_tokens = int(getattr(usage, "prompt_tokens", 0) or getattr(usage, "total_tokens", 0) or 0)
        cost_inr = estimate_inr(model, input_tokens, 0, 0)

        entry = LedgerEntry(
            mission_id=state.mission_id if state is not None else "",
            agent=agent,
            model=model,
            input_tokens=input_tokens,
            cached_tokens=0,
            output_tokens=0,
            reasoning_tokens=0,
            latency_ms=latency_ms,
            estimated_inr=cost_inr,
            request_id="",
        )
        self._record_entry(state, entry, reservation_id=reservation_id)

        data = getattr(resp, "data", None) or []
        vectors: list[list[float]] = []
        for item in data:
            vec = getattr(item, "embedding", None)
            if vec is None and isinstance(item, dict):
                vec = item.get("embedding")
            if isinstance(vec, list):
                vectors.append([float(x) for x in vec])
        if len(vectors) != len(texts):
            return None
        return vectors

    def stt(
        self,
        *,
        audio_bytes: bytes,
        filename: str = "command.wav",
        mode: str = "codemix",
        language_code: str = "unknown",
        include_word_timestamps: bool = True,
        keyterms: list[str] | None = None,
        state: OpsState | None = None,
        estimated_inr: float = 0.25,
    ) -> dict[str, Any]:
        """Gateway-managed saaras:v4 STT call with retry, masking, and daily budget accounting."""
        from core.voice import STT_MODEL, transcribe_voice_command

        reservation_id = self._reserve_budget(estimated_inr, state)
        t0 = time.perf_counter()
        result = self._call_with_retry(
            lambda: transcribe_voice_command(
                audio_bytes,
                self._lazy.sarvam,
                filename=filename,
                mode=mode,
                language_code=language_code,
                include_word_timestamps=include_word_timestamps,
                keyterms=keyterms,
            ),
            op_name=f"stt[voice:{STT_MODEL}]",
            reservation_id=reservation_id,
        )
        self._record_entry(
            state,
            LedgerEntry(
                mission_id=state.mission_id if state is not None else "",
                agent="voice_stt",
                model=STT_MODEL,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                estimated_inr=round(estimated_inr, 6),
            ),
            reservation_id=reservation_id,
        )
        return result

    def dictate(
        self,
        *,
        audio_bytes: bytes,
        filename: str = "note.wav",
        language_code: str = "en-IN",
        state: OpsState | None = None,
        estimated_inr: float = 0.25,
    ) -> dict[str, Any]:
        """Gateway-managed dictate-v1-2026-11-05 call with retry and daily budget accounting."""
        from core.voice import DICTATE_MODEL, dictate_postmortem_note

        reservation_id = self._reserve_budget(estimated_inr, state)
        t0 = time.perf_counter()
        result = self._call_with_retry(
            lambda: dictate_postmortem_note(
                audio_bytes,
                self._lazy.sarvam,
                filename=filename,
                language_code=language_code,
            ),
            op_name=f"dictate[voice:{DICTATE_MODEL}]",
            reservation_id=reservation_id,
        )
        self._record_entry(
            state,
            LedgerEntry(
                mission_id=state.mission_id if state is not None else "",
                agent="voice_dictate",
                model=DICTATE_MODEL,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                estimated_inr=round(0.0 if result.get("degraded") else estimated_inr, 6),
            ),
            reservation_id=reservation_id,
        )
        return result

    def tts(
        self,
        *,
        text: str,
        language_code: str = "en-IN",
        speaker: str | None = None,
        enable_preprocessing: bool = True,
        state: OpsState | None = None,
    ) -> bytes:
        """Gateway-managed bulbul:v4-flash TTS call with retry and daily budget accounting."""
        from core.voice import TTS_MODEL, synthesize_p0_briefing

        est_cost = round((len(text) / 1000.0) * 1.50, 6)
        reservation_id = self._reserve_budget(est_cost, state)
        t0 = time.perf_counter()
        wav_bytes = self._call_with_retry(
            lambda: synthesize_p0_briefing(
                text,
                self._lazy.sarvam,
                language_code=language_code,
                speaker=speaker,
                enable_preprocessing=enable_preprocessing,
            ),
            op_name=f"tts[briefing:{TTS_MODEL}]",
            reservation_id=reservation_id,
        )
        self._record_entry(
            state,
            LedgerEntry(
                mission_id=state.mission_id if state is not None else "",
                agent="voice_tts",
                model=TTS_MODEL,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                estimated_inr=est_cost,
            ),
            reservation_id=reservation_id,
        )
        return wav_bytes
