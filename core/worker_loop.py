"""Long-running MissionQueue worker for single-host/container deployments."""

from __future__ import annotations

import signal
import time

from core.mission_queue import MissionQueue
from core.worker import execute_queued_job

_RUNNING = True


def _stop(_signum: int, _frame: object) -> None:
    global _RUNNING
    _RUNNING = False


def main() -> int:
    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    queue = MissionQueue()
    while _RUNNING:
        jobs = queue.list(limit=20)
        queued = [job for job in jobs if job["status"] == "queued"]
        if not queued:
            time.sleep(2)
            continue
        for job in queued:
            if not _RUNNING:
                break
            execute_queued_job(job)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
