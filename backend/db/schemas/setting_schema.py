from __future__ import annotations

from typing import Any

from pydantic import BaseModel


class SettingUpdate(BaseModel):
    key: str
    value: Any
    scope: str = "global"


class SettingsUpdate(BaseModel):
    settings: dict[str, Any]

