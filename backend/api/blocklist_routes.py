"""Blocklist, HIBP and pattern intelligence routes."""

from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from backend.jobs.job_manager import JOB_MANAGER
from backend.services.blocklist_service import (
    check_blocklist_intelligence,
    configure_hibp_offline,
    hibp_offline_status,
    import_blocklist_job,
    list_sources,
    pattern_intelligence_stats,
    reset_pattern_intelligence,
    toggle_source,
)
from backend.utils.security import require_local_token


router = APIRouter(prefix="/api", tags=["blocklist"], dependencies=[Depends(require_local_token)])


class BlocklistOptions(BaseModel):
    use_builtin: bool = True
    use_hibp_online: bool = False
    use_hibp_offline: bool = True
    use_pattern_intelligence: bool = True
    timeout_seconds: float = Field(default=3, ge=1, le=10)


class BlocklistCheckRequest(BaseModel):
    password: str = Field(..., min_length=1, max_length=2048)
    options: BlocklistOptions = Field(default_factory=BlocklistOptions)


class ToggleRequest(BaseModel):
    enabled: bool


class ImportRequest(BaseModel):
    source_type: Literal["seclists_import", "custom_blocklist", "organization_blocklist", "classroom_safe_examples"] = "custom_blocklist"
    file_path: str = Field(..., min_length=1, max_length=2048)
    name: str | None = Field(default=None, max_length=120)
    normalize: bool = True
    store_raw: bool = False
    max_records: int = Field(default=100_000, ge=1, le=1_000_000)
    reject_combo_lists: bool = True


class OfflineConfigureRequest(BaseModel):
    folder_path: str = Field(..., min_length=1, max_length=2048)


@router.get("/database/sources")
def database_sources() -> dict[str, Any]:
    return {
        "sources": list_sources(),
        "safety_note": "Bu bölüm parola kırma listesi yönetimi değildir; savunma amaçlı zayıf/sızmış parola tespiti için güvenli indexler kullanılır.",
    }


@router.post("/database/sources/{source_id}/toggle")
def toggle_database_source(source_id: str, request: ToggleRequest) -> dict:
    try:
        return toggle_source(source_id, request.enabled)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/blocklist/check")
def blocklist_check(request: BlocklistCheckRequest) -> dict:
    options = request.options.model_dump() if hasattr(request.options, "model_dump") else request.options.dict()
    return check_blocklist_intelligence(request.password, options)


@router.post("/blocklist/import")
def blocklist_import(request: ImportRequest) -> dict:
    if request.store_raw:
        raise HTTPException(status_code=400, detail="Raw blocklist saklama desteklenmez. Import yalnızca hash/fingerprint index üretir.")
    payload = request.model_dump() if hasattr(request, "model_dump") else request.dict()
    job_id = JOB_MANAGER.start(lambda context: import_blocklist_job(payload, context), max_attempts=request.max_records)
    return {"job_id": job_id, "status_url": f"/api/blocklist/import/status/{job_id}", "cancel_url": f"/api/blocklist/import/cancel/{job_id}"}


@router.get("/blocklist/import/status/{job_id}")
def blocklist_import_status(job_id: str) -> dict:
    job = JOB_MANAGER.get(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Import job bulunamadı.")
    return job.to_status()


@router.post("/blocklist/import/cancel/{job_id}")
def blocklist_import_cancel(job_id: str) -> dict:
    if not JOB_MANAGER.cancel(job_id):
        raise HTTPException(status_code=404, detail="Import job bulunamadı.")
    return {"job_id": job_id, "cancelled": True}


@router.post("/hibp/offline/configure")
def configure_offline_hibp(request: OfflineConfigureRequest) -> dict:
    try:
        return configure_hibp_offline(request.folder_path)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/hibp/offline/status")
def offline_hibp_status() -> dict:
    return hibp_offline_status()


@router.get("/pattern-intelligence/stats")
def pattern_stats() -> dict:
    return pattern_intelligence_stats()


@router.post("/pattern-intelligence/reset")
def reset_patterns() -> dict:
    return reset_pattern_intelligence()
