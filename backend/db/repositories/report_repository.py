from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.core.privacy import sanitize_metadata
from backend.db.models.report import Report


class ReportRepository:
    def __init__(self, db: Session):
        self.db = db

    def create_report_metadata(self, metadata: dict) -> Report:
        safe = sanitize_metadata(metadata or {})
        values = {
            "analysis_id": safe.get("analysis_id"),
            "simulation_id": safe.get("simulation_id"),
            "report_type": str(safe.get("report_type") or "technical"),
            "export_format": safe.get("export_format"),
            "file_path": safe.get("file_path"),
            "file_size": safe.get("file_size"),
            "redacted": bool(safe.get("redacted", True)),
            "include_hash": bool(safe.get("include_hash", False)),
            "notes": safe.get("notes"),
        }
        report_id = safe.get("id") or safe.get("report_id")
        if report_id:
            values["id"] = report_id
        existing = self.db.get(Report, report_id) if report_id else None
        if existing:
            for key, value in values.items():
                if value is not None:
                    setattr(existing, key, value)
            report = existing
        else:
            report = Report(**values)
            self.db.add(report)
        self.db.commit()
        self.db.refresh(report)
        return report

    def get_report(self, report_id: str) -> Report | None:
        return self.db.get(Report, report_id)

    def list_reports(self, limit: int = 100) -> list[Report]:
        return list(self.db.execute(select(Report).order_by(Report.created_at.desc()).limit(limit)).scalars())
