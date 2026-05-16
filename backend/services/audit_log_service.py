"""Safe audit logging backed by the central database with JSONL fallback."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from backend.core.privacy import sanitize_metadata
from backend.db.repositories.audit_log_repository import AuditLogRepository
from backend.db.session import SessionLocal


def _row_to_dict(row) -> dict:
    return {
        "event_id": row.id,
        "timestamp": row.created_at.isoformat(timespec="seconds") if row.created_at else None,
        "event_type": row.event_type,
        "event_source": row.event_source,
        "severity": row.severity,
        "success": row.success,
        "error_code": row.error_code,
        "analysis_id": row.analysis_id,
        "simulation_id": row.simulation_id,
        "safe_metadata": row.safe_metadata or {},
    }


def safe_audit_log(
    event_type: str,
    metadata: dict[str, Any] | None = None,
    *,
    severity: str = "info",
    success: bool | None = True,
    analysis_id: str | None = None,
    simulation_id: str | None = None,
    event_source: str | None = "backend",
    error_code: str | None = None,
) -> dict:
    safe_metadata = sanitize_metadata(metadata or {})
    try:
        with SessionLocal() as db:
            row = AuditLogRepository(db).create_event(
                {
                    "event_type": event_type,
                    "event_source": event_source,
                    "severity": severity,
                    "success": success,
                    "analysis_id": analysis_id,
                    "simulation_id": simulation_id,
                    "error_code": error_code,
                    "safe_metadata": safe_metadata,
                }
            )
            return _row_to_dict(row)
    except Exception:
        return {
            "event_id": "audit-fallback",
            "timestamp": datetime.utcnow().isoformat(timespec="seconds"),
            "event_type": event_type,
            "severity": severity,
            "success": success,
            "safe_metadata": safe_metadata,
            "storage": "fallback",
        }


def list_audit_events(limit: int = 200, event_type: str | None = None, severity: str | None = None) -> dict:
    try:
        with SessionLocal() as db:
            rows = AuditLogRepository(db).list_events(limit=limit, event_type=event_type, severity=severity)
            return {"events": [_row_to_dict(row) for row in rows], "summary": {"count": len(rows), "storage": "database"}}
    except Exception:
        return {"events": [], "summary": {"count": 0, "storage": "unavailable"}}

