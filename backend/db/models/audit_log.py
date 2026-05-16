from __future__ import annotations

import uuid

from sqlalchemy import Boolean, ForeignKey, JSON, String
from sqlalchemy.orm import Mapped, mapped_column

from backend.db.base import Base, TimestampMixin


class AuditLog(Base, TimestampMixin):
    __tablename__ = "audit_logs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    event_type: Mapped[str] = mapped_column(String(120), index=True, nullable=False)
    event_source: Mapped[str | None] = mapped_column(String(120), nullable=True)
    analysis_id: Mapped[str | None] = mapped_column(String(36), ForeignKey("password_analyses.id"), nullable=True)
    simulation_id: Mapped[str | None] = mapped_column(String(36), ForeignKey("simulations.id"), nullable=True)
    user_id: Mapped[str | None] = mapped_column(String(36), ForeignKey("users.id"), nullable=True)
    severity: Mapped[str] = mapped_column(String(32), default="info", nullable=False)
    success: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    error_code: Mapped[str | None] = mapped_column(String(80), nullable=True)
    safe_metadata: Mapped[dict | None] = mapped_column(JSON, nullable=True)
