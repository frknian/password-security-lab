from __future__ import annotations

from pydantic import BaseModel


class LearningProgressUpdate(BaseModel):
    module_key: str
    module_name: str
    completed: bool = False
    score: float | None = None

