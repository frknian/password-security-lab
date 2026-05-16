from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import DateTime, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.db.base import Base, TimestampMixin


class User(Base, TimestampMixin):
    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    display_name: Mapped[str | None] = mapped_column(String(120), nullable=True)
    role: Mapped[str] = mapped_column(String(32), default="local", nullable=False)
    preferred_language: Mapped[str] = mapped_column(String(8), default="tr", nullable=False)
    last_active_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    analyses = relationship("PasswordAnalysis", back_populates="user")
    learning_progress = relationship("LearningProgress", back_populates="user")

