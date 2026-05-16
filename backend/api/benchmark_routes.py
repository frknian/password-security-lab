"""Local benchmark routes."""

from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from backend.jobs.job_manager import JOB_MANAGER
from backend.services.local_benchmark import latest_benchmark_profile, run_benchmark_job
from backend.utils.security import require_local_token


router = APIRouter(prefix="/api/benchmark", tags=["benchmark"], dependencies=[Depends(require_local_token)])


class BenchmarkStartRequest(BaseModel):
    algorithms: list[Literal["md5", "sha1", "sha256", "bcrypt", "scrypt", "argon2"]] = Field(
        default_factory=lambda: ["md5", "sha1", "sha256", "bcrypt", "scrypt", "argon2"],
        max_length=6,
    )
    duration_seconds: int = Field(default=5, ge=1, le=10)
    include_slow_hashes: bool = True


@router.post("/start")
def start_benchmark(request: BenchmarkStartRequest) -> dict:
    payload = request.model_dump() if hasattr(request, "model_dump") else request.dict()
    max_steps = len(payload.get("algorithms") or [])
    job_id = JOB_MANAGER.start(lambda context: run_benchmark_job(payload, context), max_attempts=max_steps)
    return {"job_id": job_id, "status_url": f"/api/benchmark/status/{job_id}", "cancel_url": f"/api/benchmark/cancel/{job_id}"}


@router.get("/status/{job_id}")
def benchmark_status(job_id: str) -> dict:
    job = JOB_MANAGER.get(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Benchmark job bulunamadı.")
    status = job.to_status()
    result = status.get("result") or {}
    return {
        "job_id": job_id,
        "status": status["status"],
        "progress_percent": status["progress_percent"],
        "current_algorithm": status["stage"].replace("benchmark_", "") if status["stage"].startswith("benchmark_") else status["stage"],
        "results": result.get("results", result),
        "elapsed_seconds": status["elapsed_seconds"],
        "error": status.get("error"),
        "cancel_requested": status.get("cancel_requested"),
    }


@router.post("/cancel/{job_id}")
def cancel_benchmark(job_id: str) -> dict:
    cancelled = JOB_MANAGER.cancel(job_id)
    if not cancelled:
        raise HTTPException(status_code=404, detail="Benchmark job bulunamadı.")
    return {"job_id": job_id, "cancelled": True}


@router.get("/latest")
def latest_benchmark() -> dict:
    return latest_benchmark_profile() or {"results": {}, "message": "Henüz yerel benchmark sonucu yok."}
