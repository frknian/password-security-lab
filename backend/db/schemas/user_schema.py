from __future__ import annotations

from pydantic import BaseModel


class UserCreate(BaseModel):
    display_name: str | None = None
    role: str = "local"
    preferred_language: str = "tr"

