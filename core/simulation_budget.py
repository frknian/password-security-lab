"""Adaptive live-simulation budget helpers."""

from __future__ import annotations

from core.hash_profiles import get_hash_speed_class, get_hash_speed_profile, normalize_hash_algorithm, recommend_simulation_profile
from core.performance import human_time


FAST_PROFILE_LIMITS = {
    "Fast Preview": 100_000,
    "Educational Demo": 100_000,
    "Balanced": 1_000_000,
    "Auto Recommended": 1_000_000,
    "Deep Auto": 5_000_000,
    "Deep Analysis": 5_000_000,
    "Deep Analysis+": 20_000_000,
    "Offline Hash Leak Simulation": 5_000_000,
    "Online Login Simulation": 100_000,
    "Safe Sample + Estimate": 1_000_000,
}

SLOW_PROFILE_LIMITS = {
    "Fast Preview": 500,
    "Educational Demo": 500,
    "Balanced": 1_500,
    "Auto Recommended": 1_500,
    "Deep Auto": 3_000,
    "Deep Analysis": 3_000,
    "Deep Analysis+": 5_000,
    "Offline Hash Leak Simulation": 3_000,
    "Online Login Simulation": 500,
    "Safe Sample + Estimate": 2_000,
}

DEFAULT_SLOW_SAMPLE_SECONDS = 30
DEFAULT_FAST_SAMPLE_SECONDS = 120


def profile_live_limit(profile: str | None, speed_class: str) -> int:
    limits = SLOW_PROFILE_LIMITS if speed_class == "slow_password_hash" else FAST_PROFILE_LIMITS
    return limits.get(profile or "Deep Auto", limits["Deep Auto"])


def estimate_live_duration_seconds(attempts: int, algorithm: str | None) -> float:
    profile = get_hash_speed_profile(algorithm)
    rate = max(float(profile["cpu_hash_per_second"]), 1.0)
    return max(float(attempts or 0) / rate, 0.0)


def calculate_effective_attempt_limit(
    requested_max_attempts: int | None,
    algorithm: str | None,
    simulation_profile: str | None,
    password_analysis: dict | None = None,
    max_seconds: int | None = None,
) -> dict:
    normalized = normalize_hash_algorithm(algorithm)
    speed_profile = get_hash_speed_profile(normalized)
    speed_class = speed_profile["class"]
    requested = int(requested_max_attempts or profile_live_limit(simulation_profile, speed_class))
    requested = max(requested, 1)
    profile_limit = profile_live_limit(simulation_profile, speed_class)
    algorithm_limit = int(speed_profile["live_max_attempts"])
    budget_limit = min(requested, profile_limit, algorithm_limit)

    sample_seconds = int(max_seconds or (DEFAULT_SLOW_SAMPLE_SECONDS if speed_class == "slow_password_hash" else DEFAULT_FAST_SAMPLE_SECONDS))
    if speed_class == "slow_password_hash":
        duration_limit = max(1, int(float(speed_profile["cpu_hash_per_second"]) * sample_seconds))
        budget_limit = min(budget_limit, duration_limit)

    if password_analysis and password_analysis.get("random_looking") and speed_class == "slow_password_hash":
        budget_limit = min(budget_limit, max(100, int(float(speed_profile["cpu_hash_per_second"]) * 8)))

    adjusted = budget_limit != requested
    reason = None
    stop_reason = None
    if speed_class == "slow_password_hash":
        stop_reason = "slow_hash_sample_limit_reached"
        reason = (
            f"{normalized} bilinçli olarak yavaş tasarlanmış bir parola hash algoritmasıdır. "
            f"Bu nedenle canlı simülasyon deneme limiti güvenli şekilde {budget_limit:,} deneme ile sınırlandı. "
            "Büyük arama alanı teorik dayanıklılık analiziyle hesaplandı."
        )
    elif adjusted:
        stop_reason = "max_attempts_reached"
        reason = f"Canlı simülasyon profili deneme bütçesini {budget_limit:,} aday ile sınırladı."

    estimated_duration = estimate_live_duration_seconds(budget_limit, normalized)
    return {
        "algorithm": normalized,
        "speed_class": speed_class,
        "algorithm_speed_class": speed_class,
        "requested_attempts": requested,
        "max_attempts": max(1, int(budget_limit)),
        "effective_live_attempts": max(1, int(budget_limit)),
        "profile_limit": profile_limit,
        "algorithm_limit": algorithm_limit,
        "max_seconds": sample_seconds,
        "estimated_live_duration_seconds": estimated_duration,
        "estimated_live_duration": human_time(estimated_duration),
        "adjusted": adjusted,
        "reason": reason,
        "adjusted_reason": reason,
        "stop_reason": stop_reason,
        "recommended_profile": recommend_simulation_profile(normalized, password_analysis),
        "will_use_theoretical_analysis": speed_class == "slow_password_hash" or adjusted,
        "description": speed_profile["description"],
    }


def build_simulation_preview(
    analysis: dict,
    algorithm: str | None,
    simulation_profile: str | None,
    requested_max_attempts: int | None = None,
    max_seconds: int | None = None,
) -> dict:
    from core.performance import estimate_effective_keyspace

    budget = calculate_effective_attempt_limit(
        requested_max_attempts,
        algorithm,
        simulation_profile,
        analysis,
        max_seconds=max_seconds,
    )
    warning = None
    if budget["speed_class"] == "slow_password_hash":
        warning = (
            f"{budget['algorithm']} yavaş parola hash'i olduğu için büyük arama alanı gerçek deneme yerine "
            "teorik olarak hesaplanacak."
        )
    elif budget["estimated_live_duration_seconds"] > 60:
        warning = "Bu ayarlarla canlı simülasyon uzun sürebilir. Daha hızlı analiz için önerilen moda geçebilirsiniz."
    return {
        "algorithm": budget["algorithm"],
        "speed_class": budget["speed_class"],
        "requested_attempts": budget["requested_attempts"],
        "effective_live_attempts": budget["effective_live_attempts"],
        "estimated_live_duration": budget["estimated_live_duration"],
        "estimated_live_duration_seconds": budget["estimated_live_duration_seconds"],
        "theoretical_keyspace": estimate_effective_keyspace(analysis),
        "recommended_profile": budget["recommended_profile"],
        "will_use_theoretical_analysis": budget["will_use_theoretical_analysis"],
        "warning": warning,
        "adjusted_reason": budget["adjusted_reason"],
        "description": budget["description"],
    }
