from __future__ import annotations

from pydantic import BaseModel


class SimulationMetadataCreate(BaseModel):
    analysis_id: str | None = None
    simulation_profile: str | None = None
    attack_type: str | None = None
    attempts_count: int = 0
    found: bool = False

