from __future__ import annotations

from pydantic import BaseModel


class AuditLogEventCreate(BaseModel):
    event_type: str
    severity: str = "info"
    success: bool | None = True
    metadata: dict = {}

