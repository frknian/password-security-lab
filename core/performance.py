"""Performance and crack-time simulation helpers."""

from __future__ import annotations

import math
from dataclasses import asdict, dataclass

from core.hash_profiles import HASH_SPEED_PROFILES

HASH_RATES = {
    algorithm: {
        "cpu": int(profile["cpu_hash_per_second"]),
        "gpu": int(profile["gpu_hash_per_second"]),
    }
    for algorithm, profile in HASH_SPEED_PROFILES.items()
}

MASK_SPACE = {"?l": 26, "?u": 26, "?d": 10, "?s": 5, "?a": 94}


@dataclass
class PerformanceProfile:
    algorithm: str
    cpu_hash_per_second: int
    gpu_hash_per_second: int
    threads: int
    effective_cpu_hash_per_second: int

    def to_dict(self) -> dict:
        return asdict(self)


class PerformanceSimulator:
    def profile(self, algorithm: str, threads: int = 1) -> PerformanceProfile:
        algorithm = algorithm.lower()
        rates = HASH_RATES.get(algorithm, HASH_RATES["sha256"])
        threads = max(int(threads), 1)
        scale = min(threads, 16) ** 0.85
        return PerformanceProfile(
            algorithm=algorithm,
            cpu_hash_per_second=rates["cpu"],
            gpu_hash_per_second=rates["gpu"],
            threads=threads,
            effective_cpu_hash_per_second=max(int(rates["cpu"] * scale), 1),
        )

    def crack_time(self, search_space: int, algorithm: str, threads: int = 1) -> dict:
        profile = self.profile(algorithm, threads)
        return {
            "cpu_seconds": search_space / profile.effective_cpu_hash_per_second if search_space else 0,
            "gpu_seconds": search_space / profile.gpu_hash_per_second if search_space else 0,
            "profile": profile.to_dict(),
        }


def estimate_mask_space(mask: str) -> int:
    if not mask:
        return 0
    total = 1
    index = 0
    while index < len(mask):
        token = mask[index : index + 2]
        if token in MASK_SPACE:
            total *= MASK_SPACE[token]
            index += 2
        else:
            index += 1
        if total > 10**24:
            return total
    return total


def success_probability(attempts: int, total_space: int) -> float:
    if total_space <= 0:
        return 0.0
    return min(max(attempts / total_space, 0.0), 1.0)


def threshold_attempts(total_space: int, thresholds: list[float] | None = None) -> dict:
    thresholds = thresholds or [0.1, 0.25, 0.5, 0.75, 0.9]
    return {str(int(t * 100)): math.ceil(total_space * t) for t in thresholds}


CHARSET_SIZES = {"lower": 26, "upper": 26, "digit": 10, "symbol": 33}

PATTERN_FACTORS = {
    "keyboard_pattern": 0.00005,
    "dictionary": 0.0002,
    "name+number": 0.0004,
    "word+number": 0.0005,
    "name+year": 0.00035,
    "word+year": 0.00045,
    "word+symbol": 0.001,
    "base word + common suffix": 0.0008,
    "leetspeak": 0.002,
    "random": 1.0,
}


def estimate_effective_keyspace(analysis: dict) -> int:
    length = int(analysis.get("length") or 0)
    if length <= 0:
        return 0
    charset_size = sum(CHARSET_SIZES.get(c, 0) for c in (analysis.get("charsets") or []))
    charset_size = max(charset_size, 1)
    brute_space = min(charset_size**length, 10**36)
    mask_space = estimate_mask_space(analysis.get("auto_mask") or analysis.get("structure_mask", ""))
    entropy_bits = float(analysis.get("entropy_bits") or 0)
    entropy_space = int(2 ** min(max(entropy_bits, 1.0), 120))
    baseline = max(mask_space, entropy_space, 1)
    pattern = str(analysis.get("pattern") or "random")
    factor = PATTERN_FACTORS.get(pattern, 0.01 if analysis.get("human_like") else 1.0)
    if analysis.get("dictionary_matches"):
        factor = min(factor, 0.0003)
    if analysis.get("year_detected"):
        factor = min(factor, 0.0006)
    if analysis.get("keyboard_pattern_detected"):
        factor = min(factor, 0.00005)
    if analysis.get("passphrase_detected"):
        factor = max(factor, 0.08)
    if analysis.get("random_looking"):
        factor = 1.0
    return int(max(1, min(brute_space, math.ceil(baseline * factor))))


def human_time(seconds: float) -> str:
    if seconds < 1:
        return f"{seconds * 1000:.0f} ms"
    if seconds < 60:
        return f"{seconds:.1f} sec"
    if seconds < 3600:
        return f"{seconds / 60:.1f} min"
    if seconds < 86400:
        return f"{seconds / 3600:.1f} hr"
    if seconds < 31_536_000:
        return f"{seconds / 86400:.1f} days"
    return f"{seconds / 31_536_000:.1f} years"
