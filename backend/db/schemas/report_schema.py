from __future__ import annotations

from pydantic import BaseModel


class ReportMetadataCreate(BaseModel):
    id: str | None = None
    analysis_id: str | None = None
    simulation_id: str | None = None
    report_type: str = "technical"
    export_format: str | None = None
    file_path: str | None = None
    redacted: bool = True
    include_hash: bool = False

