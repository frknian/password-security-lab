"""Strict safety guard for local education-only workflows."""

from __future__ import annotations

from fastapi import HTTPException


STRICT_SAFETY_DEFAULT = True
DISALLOWED_MARKERS = ["http://", "https://", "ssh://", "ftp://", "login", "admin:", "email:password"]


def is_disallowed_target_input(value: str) -> bool:
    text = str(value or "").strip().lower()
    if any(marker in text for marker in DISALLOWED_MARKERS):
        return True
    if "@" in text and ":" in text:
        return True
    return False


def sanitize_user_intent(text: str) -> str:
    lowered = str(text or "").lower()
    unsafe = ["credential stuffing", "phishing", "login brute", "gerçek hedef", "başkasının", "yetkisiz"]
    return "blocked" if any(item in lowered for item in unsafe) else "allowed"


def block_if_unsafe(reason: str) -> None:
    raise HTTPException(status_code=400, detail=reason)


def assert_safe_analysis_request(payload: dict) -> None:
    if is_disallowed_target_input(payload.get("input_value", "")):
        block_if_unsafe("Strict Safety Mode: gerçek hedef, login URL veya email:password benzeri girişler desteklenmez.")


def assert_safe_export_request(payload: dict) -> None:
    if payload.get("include_full_candidate_list"):
        block_if_unsafe("Strict Safety Mode: full candidate list export edilemez.")


def assert_safe_import_request(payload: dict) -> None:
    if payload.get("source_type") == "raw_breach_dump" or payload.get("allow_combo_list"):
        block_if_unsafe("Strict Safety Mode: raw breach dump veya email:password combo import desteklenmez.")


def safety_status() -> dict:
    return {
        "strict_safety_mode": True,
        "disallowed": ["network brute force", "login brute force", "credential stuffing", "phishing", "raw breach dump import"],
        "allowed": ["local password analysis", "local hash simulation", "theoretical resistance analysis", "safe export"],
    }
