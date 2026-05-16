"""Optional Streamlit client for the FastAPI backend."""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from dataclasses import asdict, is_dataclass
from typing import Any


def backend_url() -> str:
    return os.environ.get("PSL_BACKEND_URL", "").rstrip("/")


def backend_configured() -> bool:
    return bool(backend_url())


class BackendClient:
    def __init__(self, base_url: str | None = None, timeout: float = 8.0):
        self.base_url = (base_url or backend_url()).rstrip("/")
        self.timeout = timeout

    def post(self, path: str, payload: dict) -> dict:
        data = json.dumps(payload, ensure_ascii=False, default=encode_json).encode("utf-8")
        request = urllib.request.Request(
            f"{self.base_url}{path}",
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        return self._read(request)

    def get(self, path: str) -> dict:
        return self._read(urllib.request.Request(f"{self.base_url}{path}", method="GET"))

    def _read(self, request: urllib.request.Request) -> dict:
        with urllib.request.urlopen(request, timeout=self.timeout) as response:
            return json.loads(response.read().decode("utf-8"))

    def health(self) -> bool:
        try:
            return self.get("/health").get("status") == "ok"
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError):
            return False


def encode_json(value: Any) -> Any:
    if is_dataclass(value):
        return asdict(value)
    if hasattr(value, "__dict__"):
        return value.__dict__
    return str(value)


def wait_for_job(client: BackendClient, job_id: str, progress_callback=None, poll_interval: float = 0.35) -> dict:
    while True:
        status = client.get(f"/api/simulation/status/{job_id}")
        if progress_callback:
            progress_callback(status)
        if status.get("status") in {"completed", "failed", "cancelled"}:
            return status
        time.sleep(poll_interval)
