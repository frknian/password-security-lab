"""Hash algorithm speed profiles for educational local simulations."""

from __future__ import annotations


HASH_SPEED_PROFILES = {
    "md5": {
        "class": "fast_hash",
        "live_max_attempts": 20_000_000,
        "cpu_hash_per_second": 50_000_000,
        "gpu_hash_per_second": 10_000_000_000,
        "description": "Çok hızlı hash. Parola saklama için uygun değildir.",
    },
    "sha1": {
        "class": "fast_hash",
        "live_max_attempts": 20_000_000,
        "cpu_hash_per_second": 30_000_000,
        "gpu_hash_per_second": 8_000_000_000,
        "description": "Hızlı ve eski hash. Parola saklama için önerilmez.",
    },
    "sha256": {
        "class": "fast_hash",
        "live_max_attempts": 10_000_000,
        "cpu_hash_per_second": 12_000_000,
        "gpu_hash_per_second": 3_000_000_000,
        "description": "Güçlü genel amaçlı hash ama tek başına parola saklama için hızlıdır.",
    },
    "bcrypt": {
        "class": "slow_password_hash",
        "live_max_attempts": 5_000,
        "cpu_hash_per_second": 100,
        "gpu_hash_per_second": 1_000,
        "description": "Parola saklama için tasarlanmış yavaş hash.",
    },
    "scrypt": {
        "class": "slow_password_hash",
        "live_max_attempts": 4_000,
        "cpu_hash_per_second": 80,
        "gpu_hash_per_second": 800,
        "description": "Bellek maliyetli parola hash algoritması.",
    },
    "argon2": {
        "class": "slow_password_hash",
        "live_max_attempts": 200,
        "cpu_hash_per_second": 10,
        "gpu_hash_per_second": 100,
        "description": "Modern ve bilinçli olarak yavaş parola hash algoritması.",
    },
}


def normalize_hash_algorithm(algorithm: str | None) -> str:
    normalized = (algorithm or "sha256").lower().strip()
    if normalized not in HASH_SPEED_PROFILES:
        supported = ", ".join(sorted(HASH_SPEED_PROFILES))
        raise ValueError(f"Desteklenmeyen hash algoritması: {normalized}. Desteklenen algoritmalar: {supported}.")
    return normalized


def get_hash_speed_profile(algorithm: str | None) -> dict:
    normalized = normalize_hash_algorithm(algorithm)
    return {"algorithm": normalized, **HASH_SPEED_PROFILES[normalized]}


def get_hash_speed_class(algorithm: str | None) -> str:
    return get_hash_speed_profile(algorithm)["class"]


def recommend_simulation_profile(algorithm: str | None, password_analysis: dict | None = None) -> str:
    speed_class = get_hash_speed_class(algorithm)
    if speed_class == "slow_password_hash":
        return "Safe Sample + Estimate"
    normalized = normalize_hash_algorithm(algorithm)
    if normalized in {"md5", "sha1"}:
        return "Deep Analysis+"
    return "Deep Auto"
