from __future__ import annotations

import uuid

from sqlalchemy import Boolean, ForeignKey, Integer, JSON, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.db.base import Base, TimestampMixin


class Report(Base, TimestampMixin):
    __tablename__ = "reports"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: str(uuid.uuid4()))
    analysis_id: Mapped[str | None] = mapped_column(String(36), ForeignKey("password_analyses.id"), nullable=True)
    simulation_id: Mapped[str | None] = mapped_column(String(36), ForeignKey("simulations.id"), nullable=True)
    report_type: Mapped[str] = mapped_column(String(32), default="technical", nullable=False)
    export_format: Mapped[str | None] = mapped_column(String(24), nullable=True)
    file_path: Mapped[str | None] = mapped_column(String(600), nullable=True)
    file_size: Mapped[int | None] = mapped_column(Integer, nullable=True)
    redacted: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    include_hash: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    notes: Mapped[dict | None] = mapped_column(JSON, nullable=True)

    analysis = relationship("PasswordAnalysis", back_populates="reports")
    simulation = relationship("Simulation", back_populates="reports")
