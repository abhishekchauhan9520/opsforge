"""Offline-safe local hardware and provider benchmark harness.

Every measurement either runs locally with no credentials or reports
UNAVAILABLE explicitly. Benchmarks never fabricate results.
"""

from __future__ import annotations

import hashlib
import os
import platform
import sqlite3
import time
from pathlib import Path
from typing import Any

_CPU_WORKLOAD_ITERATIONS = 200_000
_SQLITE_ROW_COUNT = 5_000


def system_baseline() -> dict[str, Any]:
    """Static host facts gathered without any external call."""
    return {
        "python": platform.python_version(),
        "platform": platform.platform(),
        "machine": platform.machine(),
        "cpu_count": os.cpu_count(),
    }


def benchmark_cpu(iterations: int = _CPU_WORKLOAD_ITERATIONS) -> dict[str, Any]:
    """Measure deterministic hashing throughput as a CPU baseline."""
    started = time.perf_counter()
    digest = hashlib.sha256()
    for index in range(iterations):
        digest.update(f"{index}".encode())
    elapsed = time.perf_counter() - started
    return {
        "benchmark": "cpu_sha256",
        "iterations": iterations,
        "elapsed_seconds": round(elapsed, 6),
        "operations_per_second": round(iterations / elapsed, 1) if elapsed > 0 else None,
    }


def benchmark_sqlite_io(db_path: Path | str, row_count: int = _SQLITE_ROW_COUNT) -> dict[str, Any]:
    """Measure local transactional write/read throughput on a temp database."""
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        path.unlink()

    started = time.perf_counter()
    with sqlite3.connect(path) as db:
        db.execute("CREATE TABLE bench (id INTEGER PRIMARY KEY, payload TEXT)")
        db.executemany(
            "INSERT INTO bench(id, payload) VALUES (?, ?)",
            ((index, f"payload-{index}") for index in range(row_count)),
        )
        db.commit()
        rows = db.execute("SELECT COUNT(*) FROM bench").fetchone()[0]
    db.close()
    elapsed = time.perf_counter() - started

    path.unlink(missing_ok=True)
    return {
        "benchmark": "sqlite_io",
        "rows_written": int(rows),
        "elapsed_seconds": round(elapsed, 6),
        "rows_per_second": round(row_count / elapsed, 1) if elapsed > 0 else None,
    }


def benchmark_provider_latency(provider: Any | None) -> dict[str, Any]:
    """Time a single local text generation; explicit UNAVAILABLE without a server."""
    if provider is None:
        return {"benchmark": "provider_latency", "status": "UNAVAILABLE", "reason": "no local provider configured"}

    import asyncio

    health = getattr(provider, "refresh_health", None)
    if callable(health):
        report = health()
        if report.get("status") != "available":
            return {
                "benchmark": "provider_latency",
                "status": "UNAVAILABLE",
                "reason": str(report.get("reason", "provider unavailable")),
            }

    started = time.perf_counter()
    try:
        output = asyncio.run(provider.generate([{"role": "user", "content": "Reply with OK"}]))
    except Exception as exc:
        return {
            "benchmark": "provider_latency",
            "status": "ERROR",
            "reason": str(exc),
            "elapsed_seconds": round(time.perf_counter() - started, 6),
        }
    elapsed = time.perf_counter() - started
    return {
        "benchmark": "provider_latency",
        "status": "OK",
        "elapsed_seconds": round(elapsed, 6),
        "output_chars": len(output),
    }


def run_benchmarks(
    *,
    db_path: Path | str,
    provider: Any | None = None,
    cpu_iterations: int = _CPU_WORKLOAD_ITERATIONS,
) -> dict[str, Any]:
    """Run the full local benchmark suite and return a structured report."""
    return {
        "timestamp_epoch": time.time(),
        "system": system_baseline(),
        "cpu": benchmark_cpu(cpu_iterations),
        "disk": benchmark_sqlite_io(db_path),
        "provider": benchmark_provider_latency(provider),
    }
