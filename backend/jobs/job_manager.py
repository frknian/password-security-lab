"""Simple in-memory background job manager."""

from __future__ import annotations

import threading
import uuid
from collections.abc import Callable
from typing import Any

from backend.jobs.job_models import JobContext, JobState


def friendly_error(exc: Exception) -> str:
    text = str(exc).strip()
    if isinstance(exc, ValueError):
        return text or "Girilen simülasyon ayarları geçerli değil."
    if "mask" in text.lower():
        return "Mask formatı geçerli değil. Örnek: ?u?l?l?d?d"
    return "Simülasyon sırasında beklenmeyen bir hata oluştu. Ayarları kontrol edip tekrar deneyin."


class JobManager:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._jobs: dict[str, JobState] = {}

    def start(self, worker: Callable[[JobContext], Any], max_attempts: int = 0) -> str:
        job_id = uuid.uuid4().hex[:16]
        state = JobState(job_id=job_id, max_attempts=max_attempts)
        with self._lock:
            self._jobs[job_id] = state

        def runner() -> None:
            context = JobContext(state)
            try:
                state.status = "running"
                worker(context)
                if state.status == "running":
                    state.status = "cancelled" if state.cancel_event.is_set() else "completed"
            except Exception as exc:  # noqa: BLE001 - expose API-safe error text
                state.status = "failed"
                state.error = friendly_error(exc)

        thread = threading.Thread(target=runner, name=f"psl-job-{job_id}", daemon=True)
        thread.start()
        return job_id

    def get(self, job_id: str) -> JobState | None:
        with self._lock:
            return self._jobs.get(job_id)

    def cancel(self, job_id: str) -> bool:
        state = self.get(job_id)
        if not state:
            return False
        state.cancel_event.set()
        state.cancel_requested = True
        if state.status == "queued":
            state.status = "cancelled"
            state.stage = "cancelled"
        elif state.status == "running":
            state.stage = "cancelling"
        return True


JOB_MANAGER = JobManager()
