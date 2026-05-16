"""Time and keyspace estimation helpers."""

from __future__ import annotations

from core.performance import (
    CHARSET_SIZES,
    PerformanceSimulator,
    estimate_effective_keyspace,
    human_time,
)


def charset_size_from_analysis(analysis: dict) -> int:
    return max(sum(CHARSET_SIZES.get(c, 0) for c in (analysis.get("charsets") or [])), 1)


SLOW_HASH_COST_FACTORS = {
    "md5": 1,
    "sha1": 1,
    "sha256": 1,
    "bcrypt": 120_000,
    "scrypt": 320_000,
    "argon2": 650_000,
}


def estimate_storage_times(analysis: dict, algorithm: str = "sha256", threads: int = 1) -> dict:
    total_space = estimate_effective_keyspace(analysis)
    timing = PerformanceSimulator().crack_time(total_space, algorithm, threads)
    return {
        "total_space": total_space,
        "estimated_keyspace": total_space,
        "charset_size": max(sum(CHARSET_SIZES.get(c, 0) for c in (analysis.get("charsets") or [])), 1),
        "entropy_bits": float(analysis.get("entropy_bits") or 0),
        "detected_pattern": analysis.get("pattern"),
        "slow_hash_cost_factor": SLOW_HASH_COST_FACTORS.get(algorithm.lower(), 1),
        "cpu": human_time(timing["cpu_seconds"]),
        "gpu": human_time(timing["gpu_seconds"]),
        "cpu_seconds": timing["cpu_seconds"],
        "gpu_seconds": timing["gpu_seconds"],
        "profile": timing["profile"],
    }
