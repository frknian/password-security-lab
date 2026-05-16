"""Sanitize assistant context before any provider sees it."""

from __future__ import annotations

from backend.utils.security import redact_sensitive


ALLOWED_KEYS = {
    "password_length",
    "password_masked",
    "entropy_bits",
    "risk",
    "score",
    "pattern",
    "pattern_breakdown",
    "algorithm",
    "hash_algorithm",
    "speed_class",
    "policy_result",
    "attack_chain_summary",
    "stop_reason",
    "theoretical_resistance_summary",
    "recommendations",
    "glossary_references",
    "attack_type",
    "attempts",
    "found",
    "why_found_or_not",
    "estimated_keyspace",
    "algorithm_comparison_summary",
    "batch_summary",
    "top_patterns",
}


def sanitize_assistant_context(context: dict) -> dict:
    redacted = redact_sensitive(context or {})
    safe = {key: redacted.get(key) for key in ALLOWED_KEYS if key in redacted}
    if not safe and isinstance(redacted, dict):
        safe = {
            "risk": redacted.get("risk") or redacted.get("risk_score", {}).get("risk"),
            "score": redacted.get("score") or redacted.get("risk_score", {}).get("score"),
            "pattern": redacted.get("pattern") or redacted.get("pattern_analysis", {}).get("pattern"),
            "recommendations": redacted.get("recommendations", []),
        }
    return redact_sensitive(safe)
