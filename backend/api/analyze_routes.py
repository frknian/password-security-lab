"""Analyze API routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException

from backend.models.analysis_models import AnalyzeRequest, AnalyzeResponse
from backend.security.safety_guard import assert_safe_analysis_request
from backend.services.password_analyzer import analyze_input
from backend.services.product_modules import safe_audit_log
from backend.utils.safety import validate_lab_scope
from backend.utils.security import require_local_token
from backend.utils.validators import normalize_algorithm


router = APIRouter(prefix="/api", tags=["analysis"], dependencies=[Depends(require_local_token)])


@router.post("/analyze", response_model=AnalyzeResponse)
def analyze(request: AnalyzeRequest) -> dict:
    assert_safe_analysis_request(request.model_dump() if hasattr(request, "model_dump") else request.dict())
    decision = validate_lab_scope(request.input_value)
    if not decision.allowed:
        raise HTTPException(status_code=400, detail=decision.reason)
    try:
        algorithm = normalize_algorithm(request.algorithm)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    profile_words = [*request.profile_names, *request.profile_words, *request.profile_years]
    try:
        response = analyze_input(
            request.input_value,
            request.input_type,
            algorithm,
            request.wordlist_words,
            profile_words,
            request.policy,
            request.simulation_profile,
        )
        safe_audit_log("analysis_completed", {"analysis_id": response.get("analysis_id"), "risk_level": response.get("analysis", {}).get("risk"), "selected_algorithm": algorithm})
        return response
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=400, detail=f"Hash algoritması hazırlanamadı: {exc}") from exc
