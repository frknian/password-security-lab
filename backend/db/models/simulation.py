from __future__ import annotations

import uuid

from sqlalchemy import Boolean, Float, ForeignKey, Integer, JSON, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.db.base import Base, TimestampMixin


class Simulation(Base, TimestampMixin):
    __tablename__ = "simulations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    analysis_id: Mapped[str | None] = mapped_column(String(36), ForeignKey("password_analyses.id"), nullable=True)
    simulation_profile: Mapped[str | None] = mapped_column(String(80), nullable=True)
    attack_type: Mapped[str | None] = mapped_column(String(80), nullable=True)
    attack_chain: Mapped[dict | list | None] = mapped_column(JSON, nullable=True)
    attempts_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    effective_attempt_limit: Mapped[int | None] = mapped_column(Integer, nullable=True)
    duration_seconds: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    speed_per_second: Mapped[float | None] = mapped_column(Float, nullable=True)
    found: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    found_stage: Mapped[str | None] = mapped_column(String(100), nullable=True)
    stop_reason: Mapped[str | None] = mapped_column(String(100), nullable=True)
    coverage_percent: Mapped[float | None] = mapped_column(Float, nullable=True)
    hash_algorithm: Mapped[str | None] = mapped_column(String(32), nullable=True)
    candidate_examples_masked: Mapped[list | None] = mapped_column(JSON, nullable=True)

    analysis = relationship("PasswordAnalysis", back_populates="simulations")
    reports = relationship("Report", back_populates="simulation")
