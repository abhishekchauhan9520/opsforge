"""Sync gateway adapter exposing the agent-facing interface over registry providers.

Agents and the security gate call the provider-neutral gateway interface
(`chat_v2`, `decide`, `embed` with OpsState ledger accounting). The provider
registry returns capability providers whose methods are async with a different
shape. This adapter bridges the two so missions launched from the app/CLI use
registry provider selection (local-first, no silent hosted fallback) while
agents keep one stable interface.

Security invariants mirror core/client.py:
- Image-capable providers only; text-only providers reject image inputs.
- Every call records a LedgerEntry so per-mission budget caps stay enforceable.
- Free/local providers record zero INR; hosted providers record estimated INR.
"""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import Callable
from types import SimpleNamespace
from typing import Any

from core.providers.base import ProviderUnavailableError, ToolUnavailableError
from core.state import LedgerEntry, OpsState


def _estimate_tokens(text: str) -> int:
    return max(1, len(text) // 4)


_TRANSIENT_NAME_MARKERS = ("Connection", "Timeout", "Unavailable", "APITimeout", "APIConnection")
_TRANSIENT_TEXT_MARKERS = ("unavailable", "temporarily", "connection", "503", "502", "429", "timed out")


def _is_transient_provider_error(exc: BaseException) -> bool:
    """Best-effort transient-outage detection without importing hosted SDKs."""
    name = type(exc).__name__
    text = str(exc).lower()
    return any(marker in name for marker in _TRANSIENT_NAME_MARKERS) or any(
        marker in text for marker in _TRANSIENT_TEXT_MARKERS
    )


class ProviderGatewayAdapter:
    """Bridge registry providers to the agent-facing SarvamGateway interface."""

    def __init__(self, provider: Any, *, budget_tracker: Any | None = None) -> None:
        from core.budget import shared_budget_tracker

        self.provider = provider
        self.info = getattr(provider, "info", None)
        # Daily cap enforcement is mandatory, not opt-in: default to the shared tracker.
        self._budget = budget_tracker if budget_tracker is not None else shared_budget_tracker()

    # ------------------------------------------------------------------ helpers
    @staticmethod
    def _run(coro: Any) -> Any:
        return asyncio.run(coro)

    def _call_provider_with_parking(self, call: Callable[[], Any]) -> Any:
        """Run a provider call; transient outages become ProviderUnavailableError.

        WAITING_FOR_MODEL park-and-resume beats FAILED when the outage is not
        the mission's fault. Non-transient errors (auth, bad requests, model
        errors) propagate unchanged.
        """
        try:
            return self._run(call())
        except Exception as exc:
            if _is_transient_provider_error(exc):
                raise ProviderUnavailableError(f"provider outage: {type(exc).__name__}: {exc}") from exc
            raise

    def _record_entry(self, state: OpsState | None, entry: LedgerEntry) -> None:
        if state is not None:
            state.ledger.append(entry)

    def _ledger_entry(
        self,
        *,
        state: OpsState | None,
        agent: str,
        model: str,
        input_tokens: int,
        output_tokens: int,
        latency_ms: float,
    ) -> None:
        from core.client import estimate_inr

        # Free/local providers must never accrue hosted INR cost.
        cost_category = str(getattr(self.info, "cost_category", "free"))
        if cost_category in {"free", "local_compute"}:
            cost_inr = 0.0
        else:
            cost_inr = estimate_inr(model, input_tokens, 0, output_tokens)
        self._record_entry(
            state,
            LedgerEntry(
                mission_id=state.mission_id if state is not None else "",
                agent=agent,
                model=model,
                input_tokens=input_tokens,
                cached_tokens=0,
                output_tokens=output_tokens,
                reasoning_tokens=0,
                latency_ms=latency_ms,
                estimated_inr=cost_inr,
                request_id="",
            ),
        )
        if cost_inr > 0:
            self._budget.record_spend(cost_inr)

    def _check_budget(self) -> None:
        """Raise DailyBudgetExceededError before any hosted-capable call.

        Free/local compute has no INR cost and is never blocked by the hosted cap.
        """
        cost_category = str(getattr(self.info, "cost_category", "free"))
        if cost_category not in {"free", "local_compute"}:
            self._budget.check_available()

    def _resolve_model(self, model: str | None, purpose: str) -> str:
        """Resolve the model to use, preferring the explicit argument and
        falling back to the provider's configured model. Never hardcodes a
        provider-branded model identifier in orchestration logic."""
        if model:
            return model
        configured = getattr(self.info, "model", None)
        if configured:
            return configured
        raise ValueError(f"no model configured for {purpose} on provider {getattr(self.info, 'name', 'unknown')!r}")

    # ------------------------------------------------------------------ chat_v2
    def chat_v2(
        self,
        *,
        model: str,
        messages: list[dict[str, Any]],
        agent: str = "unknown",
        state: OpsState | None = None,
        max_tokens: int = 4096,
        reasoning_effort: str | None = None,
        tools: list[dict[str, Any]] | None = None,
        tool_choice: str | dict[str, Any] | None = None,
        parallel_tool_calls: bool | None = None,
        response_format: dict[str, Any] | None = None,
        temperature: float | None = None,
        extra_kwargs: dict[str, Any] | None = None,
    ) -> Any:
        """Provider-backed chat completion with OpenAI-shaped response wrapper."""
        if tools and "tool_calling" not in (getattr(self.info, "capabilities", set()) or set()):
            raise ToolUnavailableError(
                f"provider {getattr(self.info, 'name', 'unknown')!r} does not support tool calling"
            )
        self._check_budget()
        t0 = time.perf_counter()

        input_tokens = _estimate_tokens(json.dumps(messages, ensure_ascii=False, default=str))

        if tools:
            calls = self._call_provider_with_parking(lambda: self.provider.generate_with_tools(tools, messages))
            tool_calls = [
                SimpleNamespace(
                    id=str(call.get("id", "")),
                    function=SimpleNamespace(
                        name=str(call.get("name", "")),
                        arguments=str(call.get("arguments", "")),
                    ),
                )
                for call in calls
            ]
            content = ""
            message = SimpleNamespace(content=content, tool_calls=tool_calls)
            output_tokens = 0
        elif response_format:
            schema = response_format.get("schema", {}) if isinstance(response_format, dict) else {}
            structured = self._call_provider_with_parking(lambda: self.provider.generate_structured(schema, messages))
            content = json.dumps(structured, ensure_ascii=False)
            message = SimpleNamespace(content=content, tool_calls=None)
            output_tokens = _estimate_tokens(content)
        else:
            content = self._call_provider_with_parking(lambda: self.provider.generate(messages))
            message = SimpleNamespace(content=content, tool_calls=None)
            output_tokens = _estimate_tokens(content)

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        self._ledger_entry(
            state=state,
            agent=agent,
            model=model,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            latency_ms=latency_ms,
        )

        return SimpleNamespace(
            id="",
            choices=[SimpleNamespace(message=message)],
            usage=SimpleNamespace(
                prompt_tokens=input_tokens,
                completion_tokens=output_tokens,
                prompt_tokens_details=None,
                completion_tokens_details=None,
            ),
        )

    # ------------------------------------------------------------------ decide
    def decide(
        self,
        *,
        state_payload: str | dict[str, Any],
        questions: dict[str, dict[str, Any]],
        model: str | None = None,
        agent: str = "supervisor",
        ops_state: OpsState | None = None,
        images: list[str] | None = None,
    ) -> Any:
        """Provider-backed decision call normalized to the gateway response shape.

        Question ids without a provider answer get zero-confidence defaults so
        callers (supervisor/gate/judge) degrade to their deterministic, fail-safe
        fallbacks instead of crashing.
        """
        model = self._resolve_model(model, "decisions")
        self._check_budget()
        if images:
            capabilities = set(getattr(self.info, "capabilities", set()) or set())
            if "image" not in capabilities:
                raise ValueError(
                    "this provider does not support image inputs; images must be base64 data URIs "
                    "(data:image/...;base64,...) and sent only to image-capable providers."
                )
            for img_uri in images:
                if (
                    not isinstance(img_uri, str)
                    or not img_uri.startswith("data:image/")
                    or ";base64," not in img_uri
                ):
                    raise ValueError(
                        "images must be base64 data URIs (data:image/...;base64,...), never remote URLs."
                    )

        t0 = time.perf_counter()
        raw_answers = self._call_provider_with_parking(
            lambda: self.provider.decide(state_payload, questions)
        )
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        by_id: dict[str, dict[str, Any]] = {}
        for item in raw_answers if isinstance(raw_answers, list) else []:
            if isinstance(item, dict) and "id" in item:
                by_id[str(item["id"])] = item

        answers: dict[str, SimpleNamespace] = {}
        for question_id, question_def in questions.items():
            item = by_id.get(str(question_id), {})
            probabilities = item.get("probabilities") or {}
            choice = item.get("choice")
            noul = item.get("noul")
            score = item.get("score")
            if score is None and question_def.get("type") == "score":
                # Scale-aware conservative default (never None: callers do float(score)).
                criteria = question_def.get("criteria")
                score = float(len(criteria) // 2) if isinstance(criteria, list) and criteria else 0.0
            top_prob = float(probabilities.get(choice, 0.0)) if choice else 0.0
            answers[str(question_id)] = SimpleNamespace(
                type=str(question_def.get("type", "")),
                choice=choice,
                noul=noul if noul is not None else 0.0,
                score=score if score is not None else None,
                probabilities={str(k): float(v) for k, v in probabilities.items()},
                legend={},
                confidence=top_prob,
            )

        state_str = state_payload if isinstance(state_payload, str) else json.dumps(state_payload)
        self._ledger_entry(
            state=ops_state,
            agent=agent,
            model=model,
            input_tokens=_estimate_tokens(state_str),
            output_tokens=0,
            latency_ms=latency_ms,
        )

        return SimpleNamespace(
            answers=answers,
            usage=SimpleNamespace(input_tokens=0, output_tokens=0),
        )

    # ------------------------------------------------------------------ embed
    def embed(
        self,
        *,
        texts: list[str],
        model: str | None = None,
        agent: str = "memory",
        state: OpsState | None = None,
    ) -> list[list[float]] | None:
        """Provider-backed embeddings; None signals keyword fallback."""
        model = self._resolve_model(model, "embeddings")
        if not texts:
            return []
        self._check_budget()
        t0 = time.perf_counter()
        vectors = self._call_provider_with_parking(lambda: self.provider.embed(texts))
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        if not vectors:
            return None

        self._ledger_entry(
            state=state,
            agent=agent,
            model=model,
            input_tokens=_estimate_tokens(" ".join(texts)),
            output_tokens=0,
            latency_ms=latency_ms,
        )
        return [[float(value) for value in vector] for vector in vectors]
