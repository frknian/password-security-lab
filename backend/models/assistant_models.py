"""AI assistant endpoint models."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class AssistantChatRequest(BaseModel):
    analysis_id: str | None = None
    report_context: dict[str, Any] = Field(default_factory=dict)
    user_message: str = Field(..., min_length=1)


class AssistantChatResponse(BaseModel):
    answer: str
    safety: dict[str, Any]
