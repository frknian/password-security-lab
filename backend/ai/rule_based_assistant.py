"""Default local rule-based assistant provider."""

from __future__ import annotations

from core.ai_security_assistant import LocalSecurityAssistant
from backend.ai.provider_base import AssistantProvider


class RuleBasedAssistantProvider(AssistantProvider):
    name = "rule_based_local"

    def answer(self, question: str, context: dict) -> str:
        return LocalSecurityAssistant().answer(question, context)
