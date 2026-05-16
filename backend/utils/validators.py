"""Validation helpers for masks, profiles, and bounded simulations."""

from __future__ import annotations

from core.hash_profiles import HASH_SPEED_PROFILES, get_hash_speed_class, normalize_hash_algorithm
from core.mask_engine import MaskEngine
from core.simulation_budget import FAST_PROFILE_LIMITS, calculate_effective_attempt_limit


SUPPORTED_HASH_ALGORITHMS = set(HASH_SPEED_PROFILES)
SLOW_HASH_ALGORITHMS = {"bcrypt", "scrypt", "argon2"}
ALGORITHM_SPEED_CLASS = {algorithm: get_hash_speed_class(algorithm) for algorithm in SUPPORTED_HASH_ALGORITHMS}
PROFILE_ATTEMPT_LIMITS = FAST_PROFILE_LIMITS


def hard_limit_for_profile(profile: str | None) -> int:
    return PROFILE_ATTEMPT_LIMITS.get(profile or "Balanced", PROFILE_ATTEMPT_LIMITS["Balanced"])


def clamp_attempts(requested: int | None, profile: str | None) -> int:
    limit = hard_limit_for_profile(profile)
    if requested is None or requested <= 0:
        return limit
    return min(int(requested), limit)


def normalize_algorithm(algorithm: str | None) -> str:
    return normalize_hash_algorithm(algorithm)


def adaptive_attempt_settings(
    requested: int | None,
    profile: str | None,
    algorithm: str | None,
    analysis: dict | None = None,
    max_seconds: int | None = None,
) -> dict:
    return calculate_effective_attempt_limit(
        requested,
        algorithm,
        profile,
        password_analysis=analysis,
        max_seconds=max_seconds,
    )


def clamp_attempts_for_algorithm(requested: int | None, profile: str | None, algorithm: str | None) -> tuple[int, str | None]:
    settings = adaptive_attempt_settings(requested, profile, algorithm)
    return settings["max_attempts"], settings["reason"]


def validate_mask(mask: str | None, max_keyspace: int = 10_000_000_000) -> dict:
    if not mask:
        return {"valid": True, "keyspace": 0, "message": "No manual mask provided."}
    try:
        keyspace = MaskEngine().keyspace(mask)
    except ValueError as exc:
        return {"valid": False, "keyspace": 0, "message": str(exc)}
    if keyspace > max_keyspace:
        return {
            "valid": False,
            "keyspace": keyspace,
            "message": "Mask keyspace is too large for an interactive lab simulation.",
        }
    return {"valid": True, "keyspace": keyspace, "message": "Mask is valid."}
