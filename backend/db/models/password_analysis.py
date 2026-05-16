from __future__ import annotations

import uuid

from sqlalchemy import Boolean, Float, ForeignKey, Integer, JSON, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.db.base import Base, TimestampMixin


class PasswordAnalysis(Base, TimestampMixin):
    __tablename__ = "password_analyses"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id: Mapped[str | None] = mapped_column(String(36), ForeignKey("users.id"), nullable=True)
    password_length: Mapped[int] = mapped_column(Integer, nullable=False)
    risk_level: Mapped[str] = mapped_column(String(32), nullable=False)
    entropy_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    entropy_bits: Mapped[float | None] = mapped_column(Float, nullable=True)
    detected_patterns: Mapped[dict | list | None] = mapped_column(JSON, nullable=True)
    semantic_structure: Mapped[str | None] = mapped_column(String(120), nullable=True)
    character_mask: Mapped[str | None] = mapped_column(String(300), nullable=True)
    estimated_crack_time: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    hash_algorithm: Mapped[str | None] = mapped_column(String(32), nullable=True)
    scenario: Mapped[str | None] = mapped_column(String(80), nullable=True)
    result_type: Mapped[str | None] = mapped_column(String(80), nullable=True)
    success: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    analysis_summary: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    feature_results: Mapped[dict | None] = mapped_column(JSON, nullable=True)

    user = relationship("User", back_populates="analyses")
    simulations = relationship("Simulation", back_populates="analysis")
    reports = relationship("Report", back_populates="analysis")
