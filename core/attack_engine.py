"""Attack orchestration, timing, logging, and reporting."""

from __future__ import annotations

import json
import random
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Callable

from attacks.dictionary import load_wordlists
from core.analyzer import PasswordAnalyzer
from core.attack_mode_selector import AttackModeSelector
from core.benchmark import BenchmarkRunner
from core.candidate_generator import CandidateGenerator
from core.data_logger import DatasetLogger
from core.hash_engine import HashEngine
from core.strategy_engine import StrategyEngine
from utils.logger import get_logger


ProgressCallback = Callable[[dict], None]


@dataclass
class AttackResult:
    found: bool
    password: str | None
    attack_type: str
    algorithm: str
    attempts: int
    elapsed_seconds: float
    speed_per_second: float
    reason: str
    analysis: dict = field(default_factory=dict)
    strategy_plan: dict = field(default_factory=dict)
    strategy_source: str = "manual"
    metadata: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


class AttackEngine:
    def __init__(self, report_dir: str | Path = "reports"):
        self.supported_modes = {"dictionary", "rule_based", "rules", "hybrid", "brute_force", "mask", "benchmark"}
        self.report_dir = Path(report_dir)
        self.logger = get_logger(log_file=str(self.report_dir / "lab.log"))
        self.analyzer = PasswordAnalyzer()
        self.candidate_generator = CandidateGenerator()
        self.dataset_logger = DatasetLogger(self.report_dir)
        self.strategy_engine = StrategyEngine()
        self.mode_selector = AttackModeSelector()

    def run_attack(
        self,
        mode: str,
        target_hash: str,
        config: dict | None = None,
        progress_callback: ProgressCallback | None = None,
        analysis: dict | None = None,
        strategy_plan: dict | None = None,
        strategy_source: str = "manual",
        write_report: bool = True,
    ) -> AttackResult:
        config = config or {}
        mode = mode.lower()
        if mode not in self.supported_modes:
            raise ValueError(f"Unknown attack mode: {mode}")

        hash_info = HashEngine.detect_hash(target_hash)
        algorithm = config.get("algorithm") or hash_info.algorithm
        if algorithm == "unknown":
            raise ValueError("Hash type could not be detected. Set config['algorithm'].")

        if mode == "benchmark":
            benchmark_mode = config.get("benchmark_mode", "mask")
            benchmark = BenchmarkRunner().run(benchmark_mode, algorithm, config, analysis).to_dict()
            result_analysis = analysis or {}
            result = AttackResult(
                found=False,
                password=None,
                attack_type="benchmark",
                algorithm=algorithm,
                attempts=int(benchmark["tested_candidates"]),
                elapsed_seconds=0.0,
                speed_per_second=float(benchmark["cpu_hash_per_second"]),
                reason="Benchmark mode estimates local hash-search cost without attempting recovery.",
                analysis=result_analysis,
                strategy_plan=strategy_plan or {},
                strategy_source=strategy_source,
                metadata={"benchmark": benchmark, "safety": "local hash simulation only; no network brute force"},
            )
            if write_report:
                self.write_report(result)
            return result

        self.logger.info("Starting %s attack against %s hash", mode, algorithm)
        start = time.perf_counter()
        attempts = 0
        password = None
        max_attempts = int(config.get("max_attempts", 250_000))
        jitter_delay = float(config.get("jitter_delay", 0.0))
        jitter_every = int(config.get("jitter_every", 250))
        rate_limit_per_second = float(config.get("rate_limit_per_second", 0.0))
        per_attempt_delay = 1 / rate_limit_per_second if rate_limit_per_second > 0 else 0.0
        account_lock_after = int(config.get("account_lock_after", 0))
        lockout_seconds = float(config.get("lockout_seconds", 0.0))
        captcha_every = int(config.get("captcha_every", 0))
        captcha_delay = float(config.get("captcha_delay", 0.0))

        candidates = self.candidate_generator.generate(mode, config, analysis)
        for candidate in candidates:
            attempts += 1
            if attempts > max_attempts:
                break

            if HashEngine.verify(candidate, target_hash, algorithm):
                password = candidate
                break

            if progress_callback and attempts % int(config.get("progress_every", 500)) == 0:
                progress_callback({"attempts": attempts, "last_candidate": candidate, "found": False})

            if account_lock_after > 0 and lockout_seconds > 0 and attempts % account_lock_after == 0:
                if progress_callback:
                    progress_callback(
                        {
                            "attempts": attempts,
                            "last_candidate": candidate,
                            "found": False,
                            "event": "account_lock",
                            "delay": lockout_seconds,
                        }
                    )
                time.sleep(lockout_seconds)

            if captcha_every > 0 and captcha_delay > 0 and attempts % captcha_every == 0:
                if progress_callback:
                    progress_callback(
                        {
                            "attempts": attempts,
                            "last_candidate": candidate,
                            "found": False,
                            "event": "captcha",
                            "delay": captcha_delay,
                        }
                    )
                time.sleep(captcha_delay)

            if jitter_delay > 0 and jitter_every > 0 and attempts % jitter_every == 0:
                time.sleep(random.uniform(0, jitter_delay))

            if per_attempt_delay > 0:
                time.sleep(per_attempt_delay)

        elapsed = max(time.perf_counter() - start, 0.000001)
        found = password is not None
        speed = attempts / elapsed
        wordlist_words = self._analysis_words(config)
        result_analysis = self.analyzer.analyze(password, wordlist_words).to_dict() if found or not analysis else analysis
        reason = self._result_reason(found, result_analysis)

        result = AttackResult(
            found=found,
            password=password,
            attack_type=mode,
            algorithm=algorithm,
            attempts=attempts,
            elapsed_seconds=elapsed,
            speed_per_second=speed,
            reason=reason,
            analysis=result_analysis,
            strategy_plan=strategy_plan or {},
            strategy_source=strategy_source,
        )

        if progress_callback:
            progress_callback({"attempts": attempts, "last_candidate": password, "found": found})

        self.logger.info(
            "Finished %s attack: found=%s attempts=%s elapsed=%.4fs speed=%.2f/s",
            mode,
            found,
            attempts,
            elapsed,
            speed,
        )
        if write_report:
            self.write_report(result)
        self.dataset_logger.log_attack(result.to_dict())
        return result

    def run_strategy(
        self,
        target_hash: str,
        analysis: dict | None = None,
        config: dict | None = None,
        progress_callback: ProgressCallback | None = None,
    ) -> AttackResult:
        config = config or {}
        stats = self.dataset_logger.strategy_stats()
        plan_steps = self.mode_selector.select(analysis, config)
        plan = {
            "plan": [step.to_dict() for step in plan_steps],
            "source": "hashcat-style-lab-selector",
            "rationale": "common passwords -> dictionary -> rules -> hybrid -> mask -> bounded brute force",
            "dataset_hint_samples": len(list(stats or [])),
        }
        total_attempts = 0
        started = time.perf_counter()
        last_result: AttackResult | None = None

        for step in plan_steps:
            step_config = {**config, **step.config}
            remaining = int(config.get("max_attempts", 250_000)) - total_attempts
            if remaining <= 0:
                break
            step_config["max_attempts"] = remaining

            def on_step_progress(event: dict, mode: str = step.mode) -> None:
                if not progress_callback:
                    return
                merged = dict(event)
                merged["mode"] = mode
                merged["total_attempts"] = total_attempts + int(event.get("attempts", 0))
                progress_callback(merged)

            result = self.run_attack(
                step.mode,
                target_hash,
                step_config,
                progress_callback=on_step_progress,
                analysis=analysis,
                strategy_plan=plan,
                strategy_source=plan["source"],
                write_report=False,
            )
            total_attempts += result.attempts
            last_result = result
            if result.found:
                result.attempts = total_attempts
                result.elapsed_seconds = max(time.perf_counter() - started, 0.000001)
                result.speed_per_second = result.attempts / result.elapsed_seconds
                self.write_report(result)
                return result

        if last_result:
            last_result.attempts = total_attempts
            last_result.elapsed_seconds = max(time.perf_counter() - started, 0.000001)
            last_result.speed_per_second = last_result.attempts / last_result.elapsed_seconds
            last_result.strategy_plan = plan
            last_result.strategy_source = plan["source"]
            self.write_report(last_result)
            return last_result

        raise RuntimeError("Strategy plan did not produce any attack steps.")

    def write_report(self, result: AttackResult) -> Path:
        self.report_dir.mkdir(parents=True, exist_ok=True)
        stamp = time.strftime("%Y%m%d-%H%M%S")
        path = self.report_dir / f"attack-{stamp}.json"
        path.write_text(json.dumps(result.to_dict(), indent=2, ensure_ascii=False), encoding="utf-8")
        return path

    @staticmethod
    def _analysis_words(config: dict) -> list[str]:
        wordlists = config.get("wordlists") or []
        if not wordlists:
            return []
        try:
            return load_wordlists(wordlists)
        except OSError:
            return []

    @staticmethod
    def _result_reason(found: bool, analysis: dict) -> str:
        if not found:
            return "Password was not found within the configured candidate space."

        reasons = analysis.get("reasons", [])
        pattern = analysis.get("pattern", "unknown pattern")
        for reason in reasons:
            if "wordlist" in reason or "year" in reason or "suffix" in reason:
                return f"Recovered because it matched a predictable pattern: {pattern}. {reason}"
        return f"Recovered because it was present in the generated candidate space: {pattern}."
