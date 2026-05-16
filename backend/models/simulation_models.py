"""Simulation endpoint models."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


class SimulationStartRequest(BaseModel):
    input_value: str = Field(..., min_length=1, max_length=2048)
    input_type: Literal["password", "hash", "auto"] = "password"
    algorithm: str = "sha256"
    analysis: dict[str, Any] | None = None
    selected_attack_mode: str = "auto"
    simulation_profile: str = "Deep Auto"
    scenario: str = "personal_review"
    max_attempts: int | None = Field(default=None, ge=1, le=5_000_000)
    max_seconds: int | None = Field(default=None, ge=1, le=3600)
    threads: int = Field(default=4, ge=1, le=32)
    wordlist_words: list[str] = Field(default_factory=list, max_length=10000)
    words: list[str] = Field(default_factory=list, max_length=10000)
    auto_mask_enabled: bool = True
    manual_mask: str = Field(default="", max_length=64)
    hybrid_mask: str = Field(default="", max_length=64)
    deep_simulation_enabled: bool = True
    rule_config: dict[str, Any] = Field(default_factory=dict)
    realistic: dict[str, Any] = Field(default_factory=dict)
    progress_every: int = Field(default=500, ge=100, le=10000)
    token_structure_settings: dict[str, Any] = Field(default_factory=dict)
    semantic_settings: dict[str, Any] = Field(default_factory=dict)


class SimulationStartResponse(BaseModel):
    job_id: str
    status_url: str
    cancel_url: str
    safety: dict[str, Any]
    adjustment_notice: str | None = None
    adjusted_max_attempts: int | None = None
    requested_max_attempts: int | None = None
    algorithm_speed_class: str | None = None


class SimulationStatusResponse(BaseModel):
    job_id: str
    status: str
    stage: str
    tested: int
    max_attempts: int
    progress_percent: float
    elapsed_seconds: float
    candidates_per_second: float
    current_candidate_sample: str | None = None
    found: bool = False
    result: dict[str, Any] | None = None
    report_id: str | None = None
    error: str | None = None
    cancel_requested: bool = False


class SimulationCancelResponse(BaseModel):
    job_id: str
    status: str
    cancelled: bool
