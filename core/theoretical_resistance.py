"""Theoretical resistance estimates for local educational reports."""

from __future__ import annotations

from core.hash_profiles import HASH_SPEED_PROFILES, get_hash_speed_profile, normalize_hash_algorithm
from core.performance import human_time


def estimate_theoretical_crack_time(
    estimated_keyspace: int,
    algorithm: str | None,
    attack_model: str = "offline",
    speed_overrides: dict | None = None,
) -> dict:
    normalized = normalize_hash_algorithm(algorithm)
    profile = get_hash_speed_profile(normalized)
    keyspace = max(int(estimated_keyspace or 0), 0)
    override_rate = (speed_overrides or {}).get(normalized)
    cpu_rate = max(float(override_rate or profile["cpu_hash_per_second"]), 1.0)
    gpu_rate = max(float(profile["gpu_hash_per_second"]), 1.0)
    cpu_seconds = keyspace / cpu_rate if keyspace else 0.0
    gpu_seconds = keyspace / gpu_rate if keyspace else 0.0
    return {
        "algorithm": normalized,
        "speed_class": profile["class"],
        "estimated_keyspace": keyspace,
        "cpu_time_seconds": cpu_seconds,
        "gpu_time_seconds": gpu_seconds,
        "human_readable_cpu_time": human_time(cpu_seconds),
        "human_readable_gpu_time": human_time(gpu_seconds),
        "cpu_hash_per_second": int(cpu_rate),
        "gpu_hash_per_second": int(gpu_rate),
        "attack_model": attack_model,
        "confidence": "educational_estimate",
        "note": "Bu süre eğitim amaçlı tahmindir; gerçek donanıma, hash parametrelerine ve saldırı ortamına göre değişir.",
        "estimate_source": "local_benchmark" if override_rate else "default_educational_profile",
    }


def classify_resistance_risk(algorithm: str, gpu_seconds: float) -> str:
    if algorithm in {"md5", "sha1"}:
        return "critical"
    if algorithm == "sha256":
        return "critical" if gpu_seconds < 3600 else "high"
    if algorithm in {"bcrypt", "scrypt", "argon2"}:
        if gpu_seconds < 3600:
            return "medium"
        if gpu_seconds < 31_536_000:
            return "low"
        return "strong"
    return "unknown"


def build_algorithm_comparison(estimated_keyspace: int, speed_overrides: dict | None = None) -> list[dict]:
    rows = []
    for algorithm in HASH_SPEED_PROFILES:
        estimate = estimate_theoretical_crack_time(estimated_keyspace, algorithm, speed_overrides=speed_overrides)
        rows.append(
            {
                "algorithm": algorithm,
                "speed_class": estimate["speed_class"],
                "cpu_time": estimate["human_readable_cpu_time"],
                "gpu_time": estimate["human_readable_gpu_time"],
                "cpu_seconds": estimate["cpu_time_seconds"],
                "gpu_seconds": estimate["gpu_time_seconds"],
                "cpu_hash_per_second": estimate["cpu_hash_per_second"],
                "gpu_hash_per_second": estimate["gpu_hash_per_second"],
                "risk": classify_resistance_risk(algorithm, estimate["gpu_time_seconds"]),
                "recommendation": HASH_SPEED_PROFILES[algorithm]["description"],
                "note": estimate["note"],
                "estimate_source": estimate["estimate_source"],
            }
        )
    return rows


def build_theoretical_resistance(estimated_keyspace: int, selected_algorithm: str | None, speed_overrides: dict | None = None) -> dict:
    selected = estimate_theoretical_crack_time(estimated_keyspace, selected_algorithm, speed_overrides=speed_overrides)
    return {
        "estimated_keyspace": max(int(estimated_keyspace or 0), 0),
        "selected_algorithm": selected,
        "algorithm_comparison": build_algorithm_comparison(estimated_keyspace, speed_overrides=speed_overrides),
        "estimate_source": selected["estimate_source"],
        "explanation": (
            "Teorik analiz, tüm arama alanını gerçek denemeden; parola yapısı, entropi ve hash algoritması "
            "hızına göre tahmini dayanıklılık hesaplar."
        ),
    }
