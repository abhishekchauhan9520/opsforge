"""Offline benchmark harness tests — no model server or credentials required."""

from pathlib import Path
from typing import Any

from core.benchmarks import (
    benchmark_cpu,
    benchmark_provider_latency,
    benchmark_sqlite_io,
    run_benchmarks,
    system_baseline,
)


def test_system_baseline_reports_host_facts() -> None:
    baseline = system_baseline()
    assert baseline["cpu_count"] and baseline["cpu_count"] > 0
    assert baseline["python"]
    assert baseline["platform"]


def test_cpu_benchmark_measures_throughput() -> None:
    result = benchmark_cpu(iterations=20_000)
    assert result["iterations"] == 20_000
    assert result["elapsed_seconds"] >= 0
    assert result["operations_per_second"] is not None and result["operations_per_second"] > 0


def test_sqlite_io_benchmark_writes_and_cleans_up(tmp_path: Path) -> None:
    db_path = tmp_path / "bench.db"
    result = benchmark_sqlite_io(db_path, row_count=500)
    assert result["rows_written"] == 500
    assert result["rows_per_second"] > 0
    assert not db_path.exists()


def test_provider_latency_is_unavailable_without_server() -> None:
    class OfflineProvider:
        def refresh_health(self) -> dict[str, Any]:
            return {"status": "unavailable", "reason": "offline test"}

    result = benchmark_provider_latency(OfflineProvider())
    assert result["status"] == "UNAVAILABLE"
    assert result["reason"] == "offline test"

    missing = benchmark_provider_latency(None)
    assert missing["status"] == "UNAVAILABLE"


def test_full_benchmark_report_structure(tmp_path: Path) -> None:
    report = run_benchmarks(db_path=tmp_path / "bench.db", provider=None)
    assert set(report) == {"timestamp_epoch", "system", "cpu", "disk", "provider"}
    assert report["provider"]["status"] == "UNAVAILABLE"
    assert report["disk"]["rows_written"] > 0
    assert not (tmp_path / "bench.db").exists()
