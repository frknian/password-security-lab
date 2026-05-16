from __future__ import annotations

from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.db.models.learning_progress import LearningProgress


class LearningRepository:
    def __init__(self, db: Session):
        self.db = db

    def set_progress(self, module_key: str, module_name: str, completed: bool = False, score: float | None = None, user_id: str | None = None) -> LearningProgress:
        row = self.db.execute(
            select(LearningProgress).where(LearningProgress.user_id == user_id, LearningProgress.module_key == module_key)
        ).scalars().first()
        now = datetime.utcnow()
        if row:
            row.module_name = module_name
            row.completed = completed
            row.score = score
            row.completed_at = now if completed else row.completed_at
        else:
            row = LearningProgress(user_id=user_id, module_key=module_key, module_name=module_name, completed=completed, score=score, started_at=now, completed_at=now if completed else None)
            self.db.add(row)
        self.db.commit()
        self.db.refresh(row)
        return row

    def list_progress(self, user_id: str | None = None) -> list[LearningProgress]:
        statement = select(LearningProgress).order_by(LearningProgress.updated_at.desc())
        if user_id:
            statement = statement.where(LearningProgress.user_id == user_id)
        return list(self.db.execute(statement).scalars())

