from __future__ import annotations

from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.db.models.user import User


class UserRepository:
    def __init__(self, db: Session):
        self.db = db

    def get_default_user(self) -> User | None:
        return self.db.execute(select(User).order_by(User.created_at.asc())).scalars().first()

    def create_local_user(self, display_name: str | None = None, role: str = "local", preferred_language: str = "tr") -> User:
        user = User(display_name=display_name, role=role, preferred_language=preferred_language, last_active_at=datetime.utcnow())
        self.db.add(user)
        self.db.commit()
        self.db.refresh(user)
        return user

