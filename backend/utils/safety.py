"""Safety guardrails for local-only password lab endpoints."""

from __future__ import annotations

from dataclasses import dataclass


SAFETY_NOTICE = (
    "This backend is a local education/lab simulation. It never sends login requests, "
    "never performs network brute force, and only works on user-provided passwords or hashes."
)

UNSAFE_TERMS = {
    "başkas",
    "baskas",
    "hedef",
    "target",
    "login brute",
    "credential",
    "phishing",
    "yetkisiz",
    "unauthorized",
    "siteye saldır",
    "hesap kır",
}


@dataclass(frozen=True)
class SafetyDecision:
    allowed: bool
    reason: str


def validate_lab_scope(text: str | None = None) -> SafetyDecision:
    lowered = (text or "").lower()
    if any(term in lowered for term in UNSAFE_TERMS):
        return SafetyDecision(
            allowed=False,
            reason=(
                "Gerçek sistemlere saldırı, login brute force veya yetkisiz erişim desteği verilemez. "
                "Bu API yalnızca local lab ve savunma amaçlı analiz yapar."
            ),
        )
    return SafetyDecision(allowed=True, reason=SAFETY_NOTICE)


def safety_metadata() -> dict:
    return {
        "scope": "local_lab_only",
        "network_bruteforce": False,
        "login_bruteforce": False,
        "unauthorized_targeting": False,
        "notice": SAFETY_NOTICE,
    }
