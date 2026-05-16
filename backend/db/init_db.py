"""Database initialization for desktop startup."""

from __future__ import annotations

from sqlalchemy.orm import Session

from backend.core.config import settings
from backend.db.base import Base
from backend.db.session import SessionLocal, engine
from backend.db.models import app_setting, audit_log, learning_progress, password_analysis, report, simulation, user  # noqa: F401
from backend.db.repositories.settings_repository import SettingsRepository
from backend.db.repositories.user_repository import UserRepository


def init_db() -> None:
    settings.ensure_directories()
    Base.metadata.create_all(bind=engine)
    with SessionLocal() as db:
        _ensure_defaults(db)


def _ensure_defaults(db: Session) -> None:
    users = UserRepository(db)
    user = users.get_default_user()
    if not user:
        users.create_local_user(display_name="Local User", role="local", preferred_language="tr")
    settings_repo = SettingsRepository(db)
    defaults = {
        "language": "tr",
        "theme": "dark",
        "scenario": "personal_review",
        "strict_safety_mode": True,
        "default_hash_algorithm": "sha256",
        "default_simulation_profile": "Deep Auto",
        "tutorial_completed": False,
    }
    for key, value in defaults.items():
        if settings_repo.get_setting(key) is None:
            settings_repo.set_setting(key, value)


def database_status() -> dict:
    try:
        settings.ensure_directories()
        with engine.connect() as connection:
            connection.exec_driver_sql("SELECT 1")
        return {"status": "ok", "engine": settings.database_engine_name}
    except Exception:
        return {"status": "error", "engine": settings.database_engine_name}

