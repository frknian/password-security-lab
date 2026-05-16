"""In-memory background job models."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Any


@dataclass
class JobState:
    job_id: str
    status: str = "queued"
    stage: str = "queued"
    tested: int = 0
    max_attempts: int = 0
    started_at: float = field(default_factory=time.perf_counter)
    updated_at: float = field(default_factory=time.perf_counter)
    current_candidate_sample: str | None = None
    found: bool = False
    result: dict[str, Any] | None = None
    report_id: str | None = None
    error: str | None = None
    cancel_requested: bool = False
    cancel_event: threading.Event = field(default_factory=threading.Event)

    def to_status(self) -> dict:
        elapsed = max(time.perf_counter() - self.started_at, 0.000001)
        progress = (self.tested / self.max_attempts * 100) if self.max_attempts else 0.0
        return {
            "job_id": self.job_id,
            "status": self.status,
            "stage": self.stage,
            "tested": self.tested,
            "max_attempts": self.max_attempts,
            "progress_percent": round(min(progress, 100.0), 4),
            "elapsed_seconds": round(elapsed, 4),
            "candidates_per_second": round(self.tested / elapsed, 2),
            "current_candidate_sample": self.current_candidate_sample,
            "found": self.found,
            "result": self.result,
            "report_id": self.report_id,
            "error": self.error,
            "cancel_requested": self.cancel_requested,
        }


class JobContext:
    def __init__(self, state: JobState):
        self.state = state

    def update(self, **kwargs: Any) -> None:
        for key, value in kwargs.items():
            if hasattr(self.state, key):
                setattr(self.state, key, value)
        self.state.updated_at = time.perf_counter()

    def is_cancelled(self) -> bool:
        return self.state.cancel_event.is_set()
