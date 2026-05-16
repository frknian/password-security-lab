"""Report endpoint models."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel


class ReportResponse(BaseModel):
    report_id: str
    report: dict[str, Any]
    result: dict[str, Any]
