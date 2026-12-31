"""Thread-safe access-code guard and process-safe daily spend authorization."""

from __future__ import annotations

import hmac
import json
import os
import sqlite3
import threading
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

DEFAULT_DAILY_INR_CAP = 50.00


def _today_utc() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%d")


def _now_utc() -> datetime:
    return datetime.now(UTC)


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
    """Raised when a daily, organization, or mission INR budget is exhausted."""


class BudgetReservationNotFoundError(RuntimeError):
    """Raised when a reservation cannot be committed or released."""


_SHARED_TRACKER: DailyBudgetTracker | None = None
_SHARED_LOCK = threading.Lock()


def shared_budget_tracker() -> DailyBudgetTracker:
    """Return the process singleton backed by a shared SQLite sidecar database."""
    global _SHARED_TRACKER
    with _SHARED_LOCK:
        if _SHARED_TRACKER is None:
            _SHARED_TRACKER = DailyBudgetTracker()
        return _SHARED_TRACKER


class DailyBudgetTracker:
    """Atomic UTC-day spend ledger shared across API and worker processes.

    The JSON state file remains a compatibility/export mirror. SQLite is
    authoritative for spend and reservations. A sibling SQLite file and
    BEGIN IMMEDIATE transactions serialize reservations across processes.
    """

    DEFAULT_RESERVATION_TTL_SECONDS = 900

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

        # Resolve relative paths once so a later os.chdir() cannot redirect
        # an already-created shared tracker to a different empty database.
        self._state_file = Path(state_file).resolve() if state_file is not None else None
        self._db_path = (
            self._state_file.with_suffix(".sqlite3") if self._state_file is not None else None
        )
        self._lock = threading.RLock()
        self._memory_connection: sqlite3.Connection | None = None

        if self._db_path is not None:
            self._db_path.parent.mkdir(parents=True, exist_ok=True)
        else:
            self._memory_connection = sqlite3.connect(
                ":memory:", timeout=30, isolation_level=None, check_same_thread=False
            )
            self._memory_connection.row_factory = sqlite3.Row

        self._ensure_schema()
        self._import_legacy_json_state()

    def _connect(self) -> tuple[sqlite3.Connection, bool]:
        if self._db_path is None:
            assert self._memory_connection is not None
            return self._memory_connection, False
        connection = sqlite3.connect(self._db_path, timeout=30, isolation_level=None)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout=30000")
        return connection, True

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        """Serialize a write transaction; SQLite arbitrates across processes."""
        with self._lock:
            db, close_after = self._connect()
            try:
                db.execute("BEGIN IMMEDIATE")
                yield db
                db.commit()
            except Exception:
                db.rollback()
                raise
            finally:
                if close_after:
                    db.close()

    @contextmanager
    def _read(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            db, close_after = self._connect()
            try:
                yield db
            finally:
                if close_after:
                    db.close()

    def _ensure_schema(self) -> None:
        with self._read() as db:
            if self._db_path is not None:
                db.execute("PRAGMA journal_mode=WAL")
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS budget_daily_spend (
                    utc_day TEXT PRIMARY KEY,
                    spent_inr REAL NOT NULL DEFAULT 0 CHECK (spent_inr >= 0)
                );

                CREATE TABLE IF NOT EXISTS budget_reservations (
                    reservation_id TEXT PRIMARY KEY,
                    utc_day TEXT NOT NULL,
                    org_id TEXT NOT NULL DEFAULT '',
                    mission_id TEXT NOT NULL DEFAULT '',
                    reserved_inr REAL NOT NULL DEFAULT 0 CHECK (reserved_inr >= 0),
                    actual_inr REAL NOT NULL DEFAULT 0 CHECK (actual_inr >= 0),
                    status TEXT NOT NULL CHECK (
                        status IN ('pending', 'committed', 'released', 'expired')
                    ),
                    reservation_type TEXT NOT NULL DEFAULT 'provider_call',
                    created_utc TEXT NOT NULL,
                    expires_utc TEXT
                );

                CREATE INDEX IF NOT EXISTS ix_budget_reservations_day_status
                    ON budget_reservations(utc_day, status);
                CREATE INDEX IF NOT EXISTS ix_budget_reservations_org_day
                    ON budget_reservations(org_id, utc_day, status);
                CREATE INDEX IF NOT EXISTS ix_budget_reservations_mission_day
                    ON budget_reservations(org_id, mission_id, utc_day, status);
                """
            )

    def _import_legacy_json_state(self) -> None:
        """Import the old JSON spend total once; INSERT OR IGNORE makes it idempotent."""
        if self._state_file is None or not self._state_file.exists():
            return
        try:
            payload = json.loads(self._state_file.read_text(encoding="utf-8"))
            day = str(payload.get("day", ""))
            amount = max(0.0, float(payload.get("spent_inr", 0.0)))
        except (OSError, json.JSONDecodeError, AttributeError, TypeError, ValueError):
            return
        if not day:
            return
        with self._transaction() as db:
            db.execute(
                """
                INSERT OR IGNORE INTO budget_daily_spend(utc_day, spent_inr)
                VALUES (?, ?)
                """,
                (day, amount),
            )

    @staticmethod
    def _spent_in_transaction(db: sqlite3.Connection, day: str) -> float:
        row = db.execute(
            "SELECT spent_inr FROM budget_daily_spend WHERE utc_day=?",
            (day,),
        ).fetchone()
        return max(0.0, float(row["spent_inr"])) if row else 0.0

    @staticmethod
    def _reserved_in_transaction(
        db: sqlite3.Connection,
        day: str,
        *,
        org_id: str | None = None,
        mission_id: str | None = None,
    ) -> float:
        clauses = ["utc_day=?", "status='pending'"]
        args: list[Any] = [day]
        if org_id is not None:
            clauses.append("org_id=?")
            args.append(org_id)
        if mission_id is not None:
            clauses.append("mission_id=?")
            args.append(mission_id)
        row = db.execute(
            "SELECT COALESCE(SUM(reserved_inr), 0) AS total "
            "FROM budget_reservations WHERE " + " AND ".join(clauses),
            args,
        ).fetchone()
        return max(0.0, float(row["total"] or 0.0)) if row else 0.0

    @staticmethod
    def _expire_stale_reservations(db: sqlite3.Connection, now: datetime) -> None:
        """Conservatively finalize abandoned holds at their reserved amount.

        If a worker dies while a paid request is in flight, the outcome is
        unknowable. Charging the held estimate is safer than silently freeing
        the money and allowing a second worker to overspend the configured cap.
        A late result may still reconcile the estimate in commit_reservation().
        """
        stale = db.execute(
            """
            SELECT reservation_id, utc_day, reserved_inr
            FROM budget_reservations
            WHERE status='pending' AND expires_utc IS NOT NULL AND expires_utc < ?
            """,
            (now.isoformat(),),
        ).fetchall()
        if not stale:
            return
        totals: dict[str, float] = {}
        for row in stale:
            day = str(row["utc_day"])
            totals[day] = totals.get(day, 0.0) + float(row["reserved_inr"])
        for day, amount in totals.items():
            db.execute(
                """
                INSERT INTO budget_daily_spend(utc_day, spent_inr) VALUES (?, ?)
                ON CONFLICT(utc_day) DO UPDATE SET spent_inr=spent_inr + excluded.spent_inr
                """,
                (day, amount),
            )
        db.executemany(
            """
            UPDATE budget_reservations
            SET status='committed', actual_inr=reserved_inr,
                reserved_inr=0, expires_utc=NULL
            WHERE reservation_id=? AND status='pending'
            """,
            [(str(row["reservation_id"]),) for row in stale],
        )

    def _save_legacy_json(self, day: str, amount: float) -> None:
        """Mirror committed totals for compatibility with existing operational tooling."""
        if self._state_file is None:
            return
        try:
            self._state_file.parent.mkdir(parents=True, exist_ok=True)
            temporary = self._state_file.with_name(
                f"{self._state_file.name}.{uuid.uuid4().hex}.tmp"
            )
            temporary.write_text(
                json.dumps({"day": day, "spent_inr": round(amount, 6)}),
                encoding="utf-8",
            )
            temporary.replace(self._state_file)
        except OSError:
            # SQLite is authoritative; mirror failures must not undo a provider call.
            pass

    def spent_today(self) -> float:
        day = _today_utc()
        with self._read() as db:
            return round(self._spent_in_transaction(db, day), 6)

    def reserved_today(self) -> float:
        day = _today_utc()
        with self._read() as db:
            return round(self._reserved_in_transaction(db, day), 6)

    def remaining_today(self) -> float:
        day = _today_utc()
        with self._read() as db:
            spent = self._spent_in_transaction(db, day)
            reserved = self._reserved_in_transaction(db, day)
            return round(max(0.0, self.cap_inr - spent - reserved), 6)

    def organization_spent_today(self, org_id: str) -> float:
        """Committed spend for one organization on the current UTC day."""
        day = _today_utc()
        with self._read() as db:
            row = db.execute(
                """
                SELECT COALESCE(SUM(actual_inr), 0) AS total
                FROM budget_reservations
                WHERE utc_day=? AND org_id=? AND status='committed'
                """,
                (day, org_id),
            ).fetchone()
            return round(max(0.0, float(row["total"] or 0.0)), 6)

    def organization_reserved_today(self, org_id: str) -> float:
        """Pending provider-call reservations for one organization."""
        day = _today_utc()
        with self._read() as db:
            return round(
                self._reserved_in_transaction(db, day, org_id=org_id),
                6,
            )

    def organization_remaining_today(self, org_id: str, cap_inr: float) -> float:
        """Remaining headroom under an organization-specific daily cap."""
        cap = max(0.0, float(cap_inr))
        spent = self.organization_spent_today(org_id)
        reserved = self.organization_reserved_today(org_id)
        return round(max(0.0, cap - spent - reserved), 6)

    def mission_spent_today(self, org_id: str, mission_id: str) -> float:
        day = _today_utc()
        with self._read() as db:
            row = db.execute(
                """
                SELECT COALESCE(SUM(actual_inr), 0) AS total
                FROM budget_reservations
                WHERE utc_day=? AND org_id=? AND mission_id=? AND status='committed'
                """,
                (day, org_id, mission_id),
            ).fetchone()
            return round(max(0.0, float(row["total"] or 0.0)), 6)

    def check_available(self, required_inr: float = 0.0) -> None:
        day = _today_utc()
        required = max(0.0, float(required_inr))
        with self._read() as db:
            used = self._spent_in_transaction(db, day) + self._reserved_in_transaction(db, day)
        if self.cap_inr > 0 and (
            used >= self.cap_inr or used + required > self.cap_inr + 1e-9
        ):
            raise DailyBudgetExceededError(
                f"Global daily budget cap reached (₹{used:.4f} / ₹{self.cap_inr:.2f})."
            )

    def reserve(
        self,
        amount_inr: float,
        *,
        org_id: str = "",
        mission_id: str = "",
        org_daily_cap_inr: float | None = None,
        mission_cap_inr: float | None = None,
        mission_spent_inr: float = 0.0,
        ttl_seconds: int = DEFAULT_RESERVATION_TTL_SECONDS,
        reservation_id: str | None = None,
    ) -> str:
        """Atomically hold estimated provider cost before making a paid request."""
        amount = max(0.0, float(amount_inr))
        day = _today_utc()
        now = _now_utc()
        expiry = now + timedelta(seconds=max(60, int(ttl_seconds)))
        identifier = reservation_id or f"budget_{uuid.uuid4().hex}"
        mission_cap = (
            None if mission_cap_inr is None else max(0.0, float(mission_cap_inr))
        )

        with self._transaction() as db:
            self._expire_stale_reservations(db, now)

            existing = db.execute(
                "SELECT status FROM budget_reservations WHERE reservation_id=?",
                (identifier,),
            ).fetchone()
            if existing is not None:
                if existing["status"] == "pending":
                    return identifier
                raise BudgetReservationNotFoundError(
                    "reservation identifier has already been finalized"
                )

            spent = self._spent_in_transaction(db, day)
            pending = self._reserved_in_transaction(db, day)
            if self.cap_inr > 0 and (
                spent + pending >= self.cap_inr
                or spent + pending + amount > self.cap_inr + 1e-9
            ):
                raise DailyBudgetExceededError(
                    f"Global daily budget cap reached (₹{spent + pending:.4f} / "
                    f"₹{self.cap_inr:.2f}); requested reservation ₹{amount:.4f}."
                )

            if org_daily_cap_inr is not None and org_id:
                organization_cap = max(0.0, float(org_daily_cap_inr))
                if organization_cap <= 0:
                    raise DailyBudgetExceededError(
                        f"Organization daily budget cap is zero for {org_id!r}; hosted calls are disabled."
                    )
                organization_row = db.execute(
                    """
                    SELECT COALESCE(SUM(actual_inr), 0) AS actual,
                           COALESCE(SUM(reserved_inr), 0) AS pending
                    FROM budget_reservations
                    WHERE utc_day=? AND org_id=?
                      AND status IN ('committed', 'pending')
                    """,
                    (day, org_id),
                ).fetchone()
                organization_used = (
                    float(organization_row["actual"] or 0.0)
                    + float(organization_row["pending"] or 0.0)
                )
                if (
                    organization_used >= organization_cap
                    or organization_used + amount > organization_cap + 1e-9
                ):
                    raise DailyBudgetExceededError(
                        f"Organization daily budget cap reached for {org_id!r} "
                        f"(₹{organization_used:.4f} / ₹{organization_cap:.2f})."
                    )

            if mission_cap is not None and org_id and mission_id:
                if mission_cap <= 0:
                    raise DailyBudgetExceededError(
                        f"Mission budget cap is zero for {mission_id!r}; hosted calls are disabled."
                    )
                mission_row = db.execute(
                    """
                    SELECT COALESCE(SUM(actual_inr), 0) AS actual,
                           COALESCE(SUM(reserved_inr), 0) AS pending
                    FROM budget_reservations
                    WHERE utc_day=? AND org_id=? AND mission_id=?
                      AND status IN ('committed', 'pending')
                    """,
                    (day, org_id, mission_id),
                ).fetchone()
                mission_used = max(
                    float(mission_row["actual"] or 0.0)
                    + float(mission_row["pending"] or 0.0),
                    max(0.0, float(mission_spent_inr)),
                )
                if (
                    mission_used >= mission_cap
                    or mission_used + amount > mission_cap + 1e-9
                ):
                    raise DailyBudgetExceededError(
                        f"Mission budget cap reached for {mission_id!r} "
                        f"(₹{mission_used:.4f} / ₹{mission_cap:.2f})."
                    )

            db.execute(
                """
                INSERT INTO budget_reservations(
                    reservation_id, utc_day, org_id, mission_id, reserved_inr,
                    actual_inr, status, reservation_type, created_utc, expires_utc
                ) VALUES (?, ?, ?, ?, ?, 0, 'pending', 'provider_call', ?, ?)
                """,
                (identifier, day, org_id, mission_id, amount, now.isoformat(), expiry.isoformat()),
            )

        return identifier

    def commit_reservation(self, reservation_id: str, actual_inr: float) -> float:
        """Convert a held reservation into actual spend exactly once.

        A late result can reconcile an expired hold. Repeating the same commit
        is idempotent and does not double count spend.
        """
        actual = max(0.0, float(actual_inr))
        current_day = _today_utc()
        with self._transaction() as db:
            row = db.execute(
                """
                SELECT utc_day, status, actual_inr, reservation_type
                FROM budget_reservations WHERE reservation_id=?
                """,
                (reservation_id,),
            ).fetchone()
            if row is None:
                raise BudgetReservationNotFoundError("budget reservation does not exist")
            if row["status"] == "released":
                raise BudgetReservationNotFoundError("budget reservation was released")
            reservation_day = str(row["utc_day"])
            previous = float(row["actual_inr"] or 0.0)
            if row["status"] == "committed":
                if row["reservation_type"] == "provider_call" and abs(actual - previous) > 1e-12:
                    difference = actual - previous
                    updated = db.execute(
                        """
                        UPDATE budget_daily_spend
                        SET spent_inr=MAX(0, spent_inr + ?)
                        WHERE utc_day=?
                        """,
                        (difference, reservation_day),
                    )
                    if updated.rowcount == 0:
                        db.execute(
                            "INSERT INTO budget_daily_spend(utc_day, spent_inr) VALUES (?, ?)",
                            (reservation_day, actual),
                        )
                    db.execute(
                        "UPDATE budget_reservations SET actual_inr=? WHERE reservation_id=?",
                        (actual, reservation_id),
                    )
            else:
                db.execute(
                    """
                    INSERT INTO budget_daily_spend(utc_day, spent_inr) VALUES (?, ?)
                    ON CONFLICT(utc_day) DO UPDATE SET spent_inr=spent_inr + excluded.spent_inr
                    """,
                    (reservation_day, actual),
                )
                db.execute(
                    """
                    UPDATE budget_reservations
                    SET status='committed', reserved_inr=0, actual_inr=?, expires_utc=NULL
                    WHERE reservation_id=?
                    """,
                    (actual, reservation_id),
                )
            total = self._spent_in_transaction(db, reservation_day)

        if reservation_day == current_day:
            self._save_legacy_json(current_day, total)
        return round(total, 6)

    def release_reservation(self, reservation_id: str) -> bool:
        """Release a provider-call hold when its request is known to have failed."""
        with self._transaction() as db:
            cursor = db.execute(
                """
                UPDATE budget_reservations
                SET status='released', reserved_inr=0, expires_utc=NULL
                WHERE reservation_id=? AND status='pending'
                """,
                (reservation_id,),
            )
            return cursor.rowcount == 1

    def record_spend(
        self,
        amount_inr: float,
        *,
        org_id: str = "",
        mission_id: str = "",
    ) -> float:
        """Record a completed spend from a legacy/non-reserved integration."""
        amount = max(0.0, float(amount_inr))
        day = _today_utc()
        now = _now_utc().isoformat()
        with self._transaction() as db:
            db.execute(
                """
                INSERT INTO budget_daily_spend(utc_day, spent_inr) VALUES (?, ?)
                ON CONFLICT(utc_day) DO UPDATE SET spent_inr=spent_inr + excluded.spent_inr
                """,
                (day, amount),
            )
            db.execute(
                """
                INSERT INTO budget_reservations(
                    reservation_id, utc_day, org_id, mission_id, reserved_inr,
                    actual_inr, status, reservation_type, created_utc, expires_utc
                ) VALUES (?, ?, ?, ?, 0, ?, 'committed', 'external_spend', ?, NULL)
                """,
                (f"budget_{uuid.uuid4().hex}", day, org_id, mission_id, amount, now),
            )
            total = self._spent_in_transaction(db, day)
        self._save_legacy_json(day, total)
        return round(total, 6)
