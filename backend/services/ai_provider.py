"""AI assistant provider abstraction and safety helpers."""

from __future__ import annotations

from typing import Protocol

from core.ai_security_assistant import LocalSecurityAssistant
from backend.utils.security import redact_sensitive


SAFE_CONTEXT_KEYS = {
    "password_length",
    "password_masked",
    "entropy_bits",
    "risk",
    "score",
    "pattern",
    "hash_algorithm",
    "algorithm",
    "speed_class",
    "policy_result",
    "attack_chain_summary",
    "stop_reason",
    "theoretical_resistance_summary",
    "recommendations",
    "glossary_references",
    "why_found_or_not",
    "batch_summary",
    "blocklist_intelligence",
    "pattern_intelligence",
    "human_behavior_analysis",
    "attack_flow",
    "hash_strength_simulator",
    "gpu_benchmark_simulator",
    "dataset_intelligence",
    "feature_results",
    "token_structure_analysis",
    "token_structure_attack_result",
    "semantic_password_intelligence",
    "semantic_pattern_attack_result",
}


class AssistantProvider(Protocol):
    name: str

    def answer(self, question: str, context: dict) -> str:
        ...


class RuleBasedLocalProvider:
    name = "rule_based_local"

    def answer(self, question: str, context: dict) -> str:
        return LocalSecurityAssistant().answer(question, context)


def sanitize_assistant_context(context: dict) -> dict:
    redacted = redact_sensitive(context or {})
    safe = {key: redacted.get(key) for key in SAFE_CONTEXT_KEYS if key in redacted}
    # Keep non-sensitive report summaries useful for current UI compatibility.
    for key in ["risk", "score", "entropy_bits", "pattern", "attempts", "found", "hash_algorithm", "main_weakness"]:
        if key in redacted:
            safe[key] = redacted[key]
    if "rows" in redacted:
        safe["batch_summary"] = {"row_count": len(redacted.get("rows") or [])}
    return safe


def unsafe_assistant_request(message: str) -> bool:
    q = (message or "").lower()
    blocked = [
        "login brute",
        "credential stuffing",
        "credential spraying",
        "phishing",
        "malware",
        "başkasının",
        "yetkisiz",
        "gerçek hedef",
        "siteye saldır",
        "hesap kır",
    ]
    return any(term in q for term in blocked)


def get_assistant_provider(name: str = "rule_based_local") -> AssistantProvider:
    # Future extension points: local_llm_future, secure_api_future.
    return RuleBasedLocalProvider()
