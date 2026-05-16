"""Educational report section for the Hashcat-style lab engine."""

from __future__ import annotations

import itertools

from core.benchmark import BenchmarkRunner
from core.candidate_generators import CandidateGenerator, mask_from_analysis


class LabReportBuilder:
    def build(self, analysis: dict, result: dict, config: dict | None = None) -> dict:
        config = config or {}
        mode = result.get("attack_type", "unknown")
        algorithm = result.get("algorithm") or config.get("algorithm") or "sha256"
        supported_modes = {"dictionary", "rule_based", "hybrid", "mask", "brute_force", "benchmark"}
        benchmark_mode = mode if mode in supported_modes and mode != "benchmark" else config.get("benchmark_mode", "mask")
        benchmark = BenchmarkRunner().run(benchmark_mode, algorithm, config, analysis).to_dict()
        examples = list(itertools.islice(CandidateGenerator().generate(benchmark_mode, config, analysis), 12))
        attempts = int(result.get("attempts") or benchmark["tested_candidates"])
        coverage = 0.0
        if benchmark["total_keyspace"]:
            coverage = min(attempts / benchmark["total_keyspace"], 1.0) * 100

        return {
            "selected_attack_mode": mode,
            "why_this_attack_was_chosen": self.why(mode, analysis, config),
            "generated_candidate_examples": examples,
            "tested_candidate_count": attempts,
            "estimated_crack_time": {
                "cpu": benchmark["estimated_cpu_time"],
                "gpu": benchmark["estimated_gpu_time"],
                "cpu_hash_per_second": benchmark["cpu_hash_per_second"],
                "gpu_hash_per_second": benchmark["gpu_hash_per_second"],
            },
            "search_space_coverage": {
                "tested": attempts,
                "total_keyspace": benchmark["total_keyspace"],
                "coverage_percentage": coverage,
            },
            "attack_efficiency": self.efficiency(result, attempts, benchmark["total_keyspace"]),
            "educational_explanation": self.educational_explanation(mode, analysis, config),
            "safety_constraint": (
                "This lab engine only hashes local candidates and compares them with a local target hash. "
                "It does not send login requests and does not perform network brute force."
            ),
            "benchmark": benchmark,
        }

    @staticmethod
    def why(mode: str, analysis: dict, config: dict) -> str:
        if mode == "dictionary":
            return "Dictionary was selected because common passwords and wordlist tokens are the cheapest first checks."
        if mode == "rule_based":
            return "Rule-based was selected to test human mutations such as capitalization, years, symbols, reverse, duplicate, and leetspeak."
        if mode == "hybrid":
            mask = config.get("hybrid_mask") or config.get("mask_suffix")
            if mask:
                return f"Hybrid was selected to combine wordlist tokens with the mask suffix {mask}."
            return "Hybrid was selected because the password looks like a word/name plus predictable suffix pattern."
        if mode == "mask":
            return f"Mask was selected because the visible structure can be represented as {config.get('mask') or mask_from_analysis(analysis)}."
        if mode == "brute_force":
            return "Brute force was selected only as a bounded final fallback."
        if mode == "benchmark":
            return "Benchmark was selected to estimate speed and coverage without attempting recovery."
        return "The selected mode follows the configured local lab strategy."

    @staticmethod
    def efficiency(result: dict, attempts: int, total_keyspace: int) -> str:
        speed = float(result.get("speed_per_second") or 0.0)
        if result.get("found"):
            return f"Recovered after {attempts} candidates at about {speed:.2f} candidates/sec."
        if total_keyspace:
            return f"Tested {attempts} of {total_keyspace} estimated candidates."
        return f"Tested {attempts} candidates."

    @staticmethod
    def educational_explanation(mode: str, analysis: dict, config: dict) -> str:
        if mode == "benchmark":
            return "Benchmark mode answers: if this search space were tested locally, how expensive would it be?"
        if mode == "mask":
            return "A mask reduces brute force by preserving the observed character shape, such as uppercase + lowercase + digits."
        if mode == "hybrid":
            return "Hybrid mode models a common human habit: choose a word/name, then append digits, years, or a mask."
        if mode == "rule_based":
            return "Rule-based mode shows how small human edits can create many predictable password variants."
        if mode == "dictionary":
            return "Dictionary mode shows why common passwords and known words are checked before expensive searches."
        return "This mode is bounded to local hash comparison for education and reporting."
