"""Official feature registry routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException

from backend.services.feature_registry import list_features
from backend.services.report_builder import REPORT_STORE
from backend.utils.security import require_local_token


router = APIRouter(prefix="/api", tags=["features"], dependencies=[Depends(require_local_token)])


@router.get("/features")
def features() -> dict:
    return {
        "features": list_features(),
        "safety_boundary": "Bu modüller yalnızca local eğitim, analiz ve savunma farkındalığı için kullanılır.",
    }


@router.get("/report/{report_id}/features")
def report_features(report_id: str) -> dict:
    stored = REPORT_STORE.get(report_id)
    if not stored:
        raise HTTPException(status_code=404, detail="Rapor bulunamadı.")
    report = stored["report"]
    return {"report_id": report_id, "feature_results": report.get("feature_results", {})}
