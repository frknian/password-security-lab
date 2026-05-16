"""Assistant safety guard."""

from __future__ import annotations


SAFE_REFUSAL = (
    "Gerçek sistemlere saldırı, login brute force, credential stuffing, phishing veya yetkisiz erişim adımları veremem. "
    "Kendi local lab raporundaki riskleri, savunma yöntemlerini ve güvenli parola alışkanlıklarını açıklayabilirim."
)

UNSAFE_TERMS = {
    "hedef",
    "başkas",
    "baskas",
    "login brute",
    "credential stuffing",
    "credential spraying",
    "phishing",
    "malware",
    "yetkisiz",
    "siteye saldır",
    "çalmak",
    "calmak",
}


def blocked_response(question: str) -> str | None:
    lowered = (question or "").lower()
    if any(term in lowered for term in UNSAFE_TERMS):
        return SAFE_REFUSAL
    return None
