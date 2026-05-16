"""Classroom/batch analysis routes."""

from __future__ import annotations

import html
import base64
import json
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from backend.jobs.job_manager import JOB_MANAGER
from backend.api.export_routes import simple_pdf_bytes
from backend.services.batch_analysis import BATCH_REPORT_STORE, run_batch_analysis_job
from backend.utils.security import redact_sensitive, require_local_token


router = APIRouter(prefix="/api/batch", tags=["batch"], dependencies=[Depends(require_local_token)])


class BatchStartRequest(BaseModel):
    passwords: list[str] = Field(..., min_length=1, max_length=100)
    algorithm: Literal["md5", "sha1", "sha256", "bcrypt", "scrypt", "argon2"] = "sha256"
    options: dict[str, Any] = Field(default_factory=dict)


class BatchExportRequest(BaseModel):
    batch_report_id: str
    format: Literal["json", "html", "pdf", "markdown", "md"] = "json"


@router.post("/analyze/start")
def start_batch(request: BatchStartRequest) -> dict:
    payload = request.model_dump() if hasattr(request, "model_dump") else request.dict()
    job_id = JOB_MANAGER.start(lambda context: run_batch_analysis_job(payload, context), max_attempts=len(request.passwords))
    return {"job_id": job_id, "status_url": f"/api/batch/analyze/status/{job_id}"}


@router.get("/analyze/status/{job_id}")
def batch_status(job_id: str) -> dict:
    job = JOB_MANAGER.get(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Batch job bulunamadı.")
    return job.to_status()


@router.post("/analyze/cancel/{job_id}")
def cancel_batch(job_id: str) -> dict:
    cancelled = JOB_MANAGER.cancel(job_id)
    if not cancelled:
        raise HTTPException(status_code=404, detail="Batch job bulunamadı.")
    return {"job_id": job_id, "cancelled": True}


@router.get("/report/{batch_report_id}")
def batch_report(batch_report_id: str) -> dict:
    report = BATCH_REPORT_STORE.get(batch_report_id)
    if not report:
        raise HTTPException(status_code=404, detail="Batch rapor bulunamadı.")
    return redact_sensitive(report)


@router.post("/export")
def batch_export(request: BatchExportRequest) -> dict:
    report = BATCH_REPORT_STORE.get(request.batch_report_id)
    if not report:
        raise HTTPException(status_code=404, detail="Batch rapor bulunamadı.")
    fmt = "markdown" if request.format == "md" else request.format
    if fmt == "html":
        content = _batch_html(report)
        ext = "html"
        mime = "text/html"
    elif fmt == "pdf":
        content = base64.b64encode(simple_pdf_bytes(_batch_markdown(report))).decode("ascii")
        ext = "pdf"
        mime = "application/pdf"
        encoding = "base64"
    elif fmt == "markdown":
        content = _batch_markdown(report)
        ext = "md"
        mime = "text/markdown"
    else:
        content = json.dumps(redact_sensitive(report), ensure_ascii=False, indent=2, default=str)
        ext = "json"
        mime = "application/json"
    encoding = locals().get("encoding", "utf-8")
    return {
        "success": True,
        "filename": f"password-security-lab-classroom-{request.batch_report_id}.{ext}",
        "format": ext,
        "mime_type": mime,
        "content": content,
        "encoding": encoding,
        "message": "Classroom report hazırlandı. Raw password içermez.",
    }


def _batch_markdown(report: dict) -> str:
    rows = "\n".join(f"- {row['masked_password']}: {row['risk']} / {row['pattern']} / score {row['score']}" for row in report.get("rows", []))
    return f"""# Password Security Lab Classroom Report

Total passwords: {report.get('total_passwords')}

## Risk Distribution
{json.dumps(report.get('summary', {}).get('risk_distribution', {}), ensure_ascii=False)}

## Pattern Frequency
{json.dumps(report.get('summary', {}).get('pattern_frequency', {}), ensure_ascii=False)}

## Rows
{rows}

## Reflection Questions
{chr(10).join('- ' + item for item in report.get('summary', {}).get('reflection_questions', []))}
"""


def _batch_html(report: dict) -> str:
    rows = "".join(
        f"<tr><td>{html.escape(str(row['masked_password']))}</td><td>{html.escape(str(row['risk']))}</td><td>{html.escape(str(row['pattern']))}</td><td>{row['score']}</td></tr>"
        for row in report.get("rows", [])
    )
    return f"""<!doctype html><html lang="tr"><meta charset="utf-8"><title>Classroom Report</title>
<style>body{{font-family:Arial;background:#f8fafc;color:#0f172a;max-width:980px;margin:32px auto}}table{{width:100%;border-collapse:collapse}}td,th{{padding:8px;border-bottom:1px solid #cbd5e1}}</style>
<h1>Password Security Lab Classroom Report</h1>
<p>Raw password içermez. Maskelenmiş eğitim çıktısıdır.</p>
<h2>Risk Distribution</h2><pre>{html.escape(json.dumps(report.get('summary', {}).get('risk_distribution', {}), ensure_ascii=False, indent=2))}</pre>
<h2>Rows</h2><table><tr><th>Masked</th><th>Risk</th><th>Pattern</th><th>Score</th></tr>{rows}</table></html>"""
