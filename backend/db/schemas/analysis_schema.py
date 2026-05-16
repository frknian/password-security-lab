from __future__ import annotations

from pydantic import BaseModel


class AnalysisMetadataCreate(BaseModel):
    password_length: int
    risk_level: str
    entropy_score: float = 0.0
    entropy_bits: float | None = None
    hash_algorithm: str | None = None
    scenario: str | None = None
    result_type: str | None = None
    success: bool | None = None

