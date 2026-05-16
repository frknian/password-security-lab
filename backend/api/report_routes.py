"""Report API routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException

from backend.models.report_models import ReportResponse
from backend.services.report_builder import REPORT_STORE
from backend.utils.security import redact_sensitive, require_local_token


router = APIRouter(prefix="/api/report", tags=["reports"], dependencies=[Depends(require_local_token)])


@router.get("/{report_id}", response_model=ReportResponse)
def get_report(report_id: str) -> dict:
    report = REPORT_STORE.get(report_id)
    if not report:
        raise HTTPException(status_code=404, detail="Report not found. In-memory reports are available only while backend is running.")
    return redact_sensitive(report)
