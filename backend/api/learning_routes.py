"""Local anonymized pattern learning routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends

from backend.services.learning_events import learning_stats, pattern_details, reset_learning_data
from backend.utils.security import require_local_token


router = APIRouter(prefix="/api/learning", tags=["learning"], dependencies=[Depends(require_local_token)])


@router.get("/stats")
def stats() -> dict:
    return learning_stats()


@router.get("/patterns")
def patterns() -> list[dict]:
    return pattern_details()


@router.post("/reset")
def reset() -> dict:
    return reset_learning_data()
