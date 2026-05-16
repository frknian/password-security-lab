from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.core.privacy import sanitize_metadata
from backend.db.models.audit_log import AuditLog


class AuditLogRepository:
    def __init__(self, db: Session):
        self.db = db

    def create_event(self, event: dict) -> AuditLog:
        safe = sanitize_metadata(event or {})
        row = AuditLog(
            event_type=str(safe.get("event_type") or "event"),
            event_source=safe.get("event_source"),
            analysis_id=safe.get("analysis_id"),
            simulation_id=safe.get("simulation_id"),
            user_id=safe.get("user_id"),
            severity=str(safe.get("severity") or "info"),
            success=safe.get("success"),
            error_code=safe.get("error_code"),
            safe_metadata=safe.get("safe_metadata") or safe.get("metadata") or {},
        )
        self.db.add(row)
        self.db.commit()
        self.db.refresh(row)
        return row

    def list_events(self, limit: int = 200, event_type: str | None = None, severity: str | None = None) -> list[AuditLog]:
        statement = select(AuditLog).order_by(AuditLog.created_at.desc()).limit(min(max(limit, 1), 1000))
        if event_type:
            statement = statement.where(AuditLog.event_type == event_type)
        if severity:
            statement = statement.where(AuditLog.severity == severity)
        return list(self.db.execute(statement).scalars())

    def purge_old_events(self, limit_to_keep: int = 1000) -> int:
        rows = self.list_events(limit=10_000)
        for row in rows[limit_to_keep:]:
            self.db.delete(row)
        self.db.commit()
        return max(len(rows) - limit_to_keep, 0)

