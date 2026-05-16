"""AI Security Assistant API routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends

from backend.models.assistant_models import AssistantChatRequest, AssistantChatResponse
from backend.services.ai_security_assistant import answer_question
from backend.utils.security import redact_sensitive, require_local_token


router = APIRouter(prefix="/api/ai-assistant", tags=["assistant"], dependencies=[Depends(require_local_token)])
mentor_router = APIRouter(prefix="/api/ai-mentor", tags=["assistant"], dependencies=[Depends(require_local_token)])


@router.post("/chat", response_model=AssistantChatResponse)
def chat(request: AssistantChatRequest) -> dict:
    return answer_question(request.user_message, redact_sensitive(request.report_context))


@mentor_router.post("/chat", response_model=AssistantChatResponse)
def mentor_chat(request: AssistantChatRequest) -> dict:
    return answer_question(request.user_message, redact_sensitive(request.report_context))
