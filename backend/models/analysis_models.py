"""Analyze endpoint models."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


class AnalyzeRequest(BaseModel):
    input_value: str = Field(..., min_length=1, max_length=2048)
    input_type: Literal["password", "hash", "auto"] = "password"
    algorithm: str = "sha256"
    wordlist_words: list[str] = Field(default_factory=list, max_length=10000)
    profile_names: list[str] = Field(default_factory=list, max_length=200)
    profile_words: list[str] = Field(default_factory=list, max_length=500)
    profile_years: list[str] = Field(default_factory=lambda: ["2024", "2025", "2026"], max_length=50)
    simulation_profile: str = "Deep Auto"
    policy: dict[str, Any] = Field(default_factory=lambda: {"min_length": 12, "upper": True, "digit": True, "symbol": False})


class AnalyzeResponse(BaseModel):
    analysis_id: str
    target: dict[str, Any]
    analysis: dict[str, Any]
    policy_check: dict[str, Any]
    hash_storage: dict[str, Any]
    simulation_recommendation: dict[str, Any]
    simulation_preview: dict[str, Any] = Field(default_factory=dict)
    feature_results: dict[str, Any] = Field(default_factory=dict)
    safety: dict[str, Any]
