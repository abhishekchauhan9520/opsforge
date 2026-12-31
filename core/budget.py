"""Thread-safe public deployment access-code guard and global daily INR spend cap."""

from __future__ import annotations

import hmac
import json
import os
import threading
from datetime import UTC, datetime
from pathlib import Path

DEFAULT_DAILY_INR_CAP = 50.00


def _today_utc() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%d")


def verify_access_code(provided: str, expected: str | None = None) -> bool:
    """Constant-time access code check.

    If no expected access code is configured (local dev), returns True.
    Never logs or prints either value.
    """
    target = (os.getenv("OPSFORGE_ACCESS_CODE", "") if expected is None else expected).strip()
    if not target:
        return True
    candidate = (provided or "").strip()
    if not candidate:
        return False
    return hmac.compare_digest(candidate.encode("utf-8"), target.encode("utf-8"))


class DailyBudgetExceededError(RuntimeError):
    """Raised when the global UTC-day INR budget cap has been reached."""


_SHARED_TRACKER: DailyBudgetTracker | None = None
_SHARED_LOCK = threading.Lock()


def shared_budget_tracker() -> DailyBudgetTracker:
    """Process-wide tracker (env-configured cap, persistent runs/_daily_budget.json).

    Every hosted gateway construction site must attach this tracker so the
    daily cap actually enforces across missions, voice, TTS, and probes.
    """
    global _SHARED_TRACKER
    with _SHARED_LOCK:
        if _SHARED_TRACKER is None:
            _SHARED_TRACKER = DailyBudgetTracker()
        return _SHARED_TRACKER



class DailyBudgetTracker:
    """Tracks aggregate UTC-day spend across missions, voice, TTS, translate, and Doc AI."""

    def __init__(
        self,
        cap_inr: float | None = None,
        state_file: Path | str | None = "runs/_daily_budget.json",
    ) -> None:
        env_cap = os.getenv("OPSFORGE_DAILY_INR_CAP", "").strip()
        if cap_inr is not None:
            self.cap_inr = max(0.0, float(cap_inr))
        elif env_cap:
            try:
                self.cap_inr = max(0.0, float(env_cap))
            except ValueError:
                self.cap_inr = DEFAULT_DAILY_INR_CAP
        else:
            self.cap_inr = DEFAULT_DAILY_INR_CAP

        self._state_file = Path(state_file) if state_file is not None else None
        self._lock = threading.Lock()
        self._day = _today_utc()
        self._spent = 0.0
        self._load()

    def _load(self) -> None:
        if self._state_file is None or not self._state_file.exists():
            return
        try:
            data = json.loads(self._state_file.read_text(encoding="utf-8"))
            if isinstance(data, dict) and data.get("day") == _today_utc():
                self._day = str(data["day"])
                self._spent = max(0.0, float(data.get("spent_inr", 0.0)))
        except (OSError, json.JSONDecodeError, TypeError, ValueError):
            pass

    def _save(self) -> None:
        if self._state_file is None:
            return
        try:
            self._state_file.parent.mkdir(parents=True, exist_ok=True)
            tmp = self._state_file.with_suffix(".tmp")
            tmp.write_text(
                json.dumps({"day": self._day, "spent_inr": round(self._spent, 6)}),
                encoding="utf-8",
            )
            tmp.replace(self._state_file)
        except OSError:
            pass

    def _roll_day_if_needed(self) -> None:
        today = _today_utc()
        if today != self._day:
            self._day = today
            self._spent = 0.0

    def spent_today(self) -> float:
        with self._lock:
            self._roll_day_if_needed()
            return round(self._spent, 6)

    def remaining_today(self) -> float:
        with self._lock:
            self._roll_day_if_needed()
            return round(max(0.0, self.cap_inr - self._spent), 6)

    def check_available(self, required_inr: float = 0.0) -> None:
        with self._lock:
            self._roll_day_if_needed()
            if self.cap_inr > 0 and (self._spent + max(0.0, required_inr)) >= self.cap_inr:
                raise DailyBudgetExceededError(
                    f"Global daily budget cap reached (₹{self._spent:.4f} / ₹{self.cap_inr:.2f})."
                )

    def record_spend(self, amount_inr: float) -> float:
        with self._lock:
            self._roll_day_if_needed()
            self._spent += max(0.0, float(amount_inr))
            self._save()
            return round(self._spent, 6)
