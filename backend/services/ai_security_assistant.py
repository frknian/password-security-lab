"""AI Security Assistant backend service."""

from __future__ import annotations

from backend.services.ai_provider import get_assistant_provider, sanitize_assistant_context, unsafe_assistant_request
from backend.utils.safety import safety_metadata, validate_lab_scope


def answer_question(user_message: str, report_context: dict) -> dict:
    decision = validate_lab_scope(user_message)
    if not decision.allowed or unsafe_assistant_request(user_message):
        return {"answer": decision.reason, "safety": safety_metadata()}
    safe_context = sanitize_assistant_context(report_context or {})
    provider = get_assistant_provider("rule_based_local")
    answer = provider.answer(user_message, safe_context)
    return {"answer": answer, "provider": provider.name, "safety": safety_metadata()}
