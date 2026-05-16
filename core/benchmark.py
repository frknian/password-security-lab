"""Benchmark-only estimates for lab attack modes."""

from __future__ import annotations

from dataclasses import asdict, dataclass

from core.candidate_generators import mask_from_analysis, priority_words
from core.mask_engine import MaskEngine
from core.performance import PerformanceSimulator, human_time, success_probability


@dataclass(frozen=True)
class BenchmarkResult:
    mode: str
    algorithm: str
    cpu_hash_per_second: int
    gpu_hash_per_second: int
    estimated_cpu_time: str
    estimated_gpu_time: str
    tested_candidates: int
    total_keyspace: int
    coverage_percent: float
    educational_explanation: str

    def to_dict(self) -> dict:
        return asdict(self)


class BenchmarkRunner:
    """Estimate speed and keyspace without attempting to crack."""

    def run(self, mode: str, algorithm: str, config: dict | None = None, analysis: dict | None = None) -> BenchmarkResult:
        config = config or {}
        analysis = analysis or {}
        mode = mode.lower()
        total_keyspace = self.keyspace(mode, config, analysis)
        tested = min(int(config.get("max_attempts", 250_000)), total_keyspace) if total_keyspace else int(config.get("max_attempts", 0))
        profile = PerformanceSimulator().crack_time(total_keyspace, algorithm, int(config.get("threads", 1)))
        perf = profile["profile"]
        coverage = success_probability(tested, total_keyspace) * 100 if total_keyspace else 0.0
        return BenchmarkResult(
            mode=mode,
            algorithm=algorithm,
            cpu_hash_per_second=perf["effective_cpu_hash_per_second"],
            gpu_hash_per_second=perf["gpu_hash_per_second"],
            estimated_cpu_time=human_time(profile["cpu_seconds"]),
            estimated_gpu_time=human_time(profile["gpu_seconds"]),
            tested_candidates=tested,
            total_keyspace=total_keyspace,
            coverage_percent=coverage,
            educational_explanation=(
                "Benchmark mode estimates local hash-search cost only. It does not send login requests, "
                "does not brute-force a network service, and does not verify candidates against live systems."
            ),
        )

    def keyspace(self, mode: str, config: dict, analysis: dict) -> int:
        if mode == "mask":
            return MaskEngine().keyspace(config.get("mask") or mask_from_analysis(analysis))
        if mode == "hybrid" and (config.get("hybrid_mask") or config.get("mask_suffix")):
            return len(priority_words(config, analysis)) * MaskEngine().keyspace(config.get("hybrid_mask") or config.get("mask_suffix"))
        if mode in {"dictionary", "rule_based", "rules", "hybrid"}:
            words = len(priority_words(config, analysis))
            multiplier = 1 if mode == "dictionary" else int(config.get("rule_multiplier", 250))
            return max(words * multiplier, words)
        if mode == "brute_force":
            charset_size = 0
            names = config.get("charset_names", ["lower", "digits"])
            sizes = {"lower": 26, "upper": 26, "digits": 10, "symbols": 5, "all": 67}
            for name in names:
                charset_size += sizes.get(name, 0)
            min_length = int(config.get("min_length", 1))
            max_length = int(config.get("max_length", 4))
            return sum(charset_size**length for length in range(min_length, max_length + 1))
        return int(config.get("max_attempts", 0))
