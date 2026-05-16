from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.core.privacy import sanitize_metadata
from backend.db.models.app_setting import AppSetting


class SettingsRepository:
    def __init__(self, db: Session):
        self.db = db

    def get_setting(self, key: str):
        row = self.db.execute(select(AppSetting).where(AppSetting.key == key)).scalars().first()
        return row.value if row else None

    def set_setting(self, key: str, value, scope: str = "global") -> AppSetting:
        safe_value = sanitize_metadata(value)
        row = self.db.execute(select(AppSetting).where(AppSetting.key == key)).scalars().first()
        if row:
            row.value = safe_value
            row.scope = scope
        else:
            row = AppSetting(key=key, value=safe_value, scope=scope)
            self.db.add(row)
        self.db.commit()
        self.db.refresh(row)
        return row

    def get_all_settings(self) -> dict:
        rows = self.db.execute(select(AppSetting).order_by(AppSetting.key.asc())).scalars()
        return {row.key: row.value for row in rows}

