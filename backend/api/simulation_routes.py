"""Simulation background job routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException

from backend.jobs.job_manager import JOB_MANAGER
from backend.models.simulation_models import (
    SimulationCancelResponse,
    SimulationStartRequest,
    SimulationStartResponse,
    SimulationStatusResponse,
)
from backend.services.attack_engine import run_simulation_job
from backend.utils.safety import safety_metadata, validate_lab_scope
from backend.utils.security import require_local_token
from backend.utils.validators import adaptive_attempt_settings, normalize_algorithm


router = APIRouter(prefix="/api/simulation", tags=["simulation"], dependencies=[Depends(require_local_token)])


@router.post("/start", response_model=SimulationStartResponse)
def start_simulation(request: SimulationStartRequest) -> dict:
    decision = validate_lab_scope(request.input_value)
    if not decision.allowed:
        raise HTTPException(status_code=400, detail=decision.reason)
    try:
        algorithm = normalize_algorithm(request.algorithm)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    payload = request.model_dump() if hasattr(request, "model_dump") else request.dict()
    adaptive = adaptive_attempt_settings(
        request.max_attempts,
        request.simulation_profile,
        algorithm,
        request.analysis,
        request.max_seconds,
    )
    max_attempts = adaptive["max_attempts"]
    adjustment_notice = adaptive["reason"]
    payload["algorithm"] = algorithm
    payload["max_attempts"] = max_attempts
    payload["hash_limit_notice"] = adjustment_notice
    payload["requested_max_attempts"] = adaptive["requested_attempts"]
    payload["algorithm_speed_class"] = adaptive["algorithm_speed_class"]
    payload["simulation_performance_budget"] = adaptive
    job_id = JOB_MANAGER.start(lambda context: run_simulation_job(payload, context), max_attempts=max_attempts)
    return {
        "job_id": job_id,
        "status_url": f"/api/simulation/status/{job_id}",
        "cancel_url": f"/api/simulation/cancel/{job_id}",
        "safety": safety_metadata(),
        "adjustment_notice": adjustment_notice,
        "adjusted_max_attempts": max_attempts,
        "requested_max_attempts": adaptive["requested_attempts"],
        "algorithm_speed_class": adaptive["algorithm_speed_class"],
    }


@router.get("/status/{job_id}", response_model=SimulationStatusResponse)
def simulation_status(job_id: str) -> dict:
    job = JOB_MANAGER.get(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Job not found.")
    return job.to_status()


@router.post("/cancel/{job_id}", response_model=SimulationCancelResponse)
def cancel_simulation(job_id: str) -> dict:
    cancelled = JOB_MANAGER.cancel(job_id)
    if not cancelled:
        raise HTTPException(status_code=404, detail="Job not found.")
    job = JOB_MANAGER.get(job_id)
    return {"job_id": job_id, "status": job.status if job else "cancelled", "cancelled": True}
