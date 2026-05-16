"""Rule-based strategy selection with an AI-ready interface."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Iterable


@dataclass
class StrategyStep:
    mode: str
    priority: int
    rules: list[str] = field(default_factory=list)
    reason: str = ""
    config: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class StrategyPlan:
    plan: list[StrategyStep]
    source: str
    rationale: str

    def to_dict(self) -> dict:
        data = asdict(self)
        data["plan"] = [step.to_dict() for step in self.plan]
        return data


class StrategyEngine:
    def select_strategy(self, analysis: dict | None, dataset_stats: Iterable[dict] | None = None) -> StrategyPlan:
        analysis = analysis or {}
        pattern = analysis.get("pattern", "unknown")
        risk = analysis.get("risk", "UNKNOWN")
        has_dictionary_match = bool(analysis.get("dictionary_matches"))
        stats = list(dataset_stats or [])
        learned_hint = self._best_historical_mode(pattern, stats)

        steps: list[StrategyStep] = []
        if learned_hint:
            steps.append(
                StrategyStep(
                    mode=learned_hint,
                    priority=0,
                    reason=f"Historical logs show this mode worked well for pattern {pattern}.",
                )
            )

        if pattern in {"dictionary", "word+symbol"}:
            steps.extend(
                [
                    StrategyStep("dictionary", 1, reason="Password contains a known wordlist token."),
                    StrategyStep("hybrid", 2, ["symbols", "capitalize"], "Try common symbol and capitalization mutations."),
                    StrategyStep("mask", 3, ["structure_mask"], "Fallback to structure-based brute force without a wordlist."),
                ]
            )
        elif pattern in {"name+number", "word+number", "name+year", "word+year", "base word + common suffix"}:
            if has_dictionary_match:
                steps.extend(
                    [
                    StrategyStep("hybrid", 1, ["capitalize", "append_digits", "append_year", "symbols"], "Human-like suffix pattern detected."),
                    StrategyStep("dictionary", 2, reason="Check raw wordlist tokens before broader guessing."),
                    StrategyStep("mask", 3, ["structure_mask"], "Fallback to structure-based brute force without a wordlist."),
                    ]
                )
            else:
                steps.extend(
                    [
                        StrategyStep("mask", 1, ["structure_mask"], "No wordlist match; use the observed character structure."),
                        StrategyStep("hybrid", 2, ["append_digits", "append_year", "symbols"], "Try rule mutations as fallback."),
                    ]
                )
        elif pattern == "leetspeak":
            steps.extend(
                [
                    StrategyStep("hybrid", 1, ["leetspeak", "append_digits", "symbols"], "Leetspeak substitution detected."),
                    StrategyStep("mask", 2, ["structure_mask"], "Fallback to structure-based brute force without a wordlist."),
                    StrategyStep("dictionary", 3, reason="Try original wordlist tokens."),
                ]
            )
        elif pattern == "random" and risk in {"LOW", "UNKNOWN"}:
            steps.extend(
                [
                    StrategyStep("mask", 1, reason="No clear human pattern; try bounded mask simulation."),
                    StrategyStep("brute_force", 2, reason="Minimal fallback inside configured attempt limits."),
                ]
            )
        else:
            steps.extend(
                [
                    StrategyStep("hybrid", 1, ["capitalize", "append_digits", "append_year", "symbols", "leetspeak"], "General human-like fallback."),
                    StrategyStep("dictionary", 2, reason="Baseline dictionary sweep."),
                ]
            )

        unique_steps = self._dedupe_steps(steps)
        return StrategyPlan(
            plan=unique_steps,
            source="rule-based+dataset-hints" if learned_hint else "rule-based",
            rationale=f"Selected from analyzer pattern={pattern}, risk={risk}. AI layer can replace this selector later.",
        )

    @staticmethod
    def _dedupe_steps(steps: list[StrategyStep]) -> list[StrategyStep]:
        seen: set[str] = set()
        out: list[StrategyStep] = []
        for step in sorted(steps, key=lambda item: item.priority):
            if step.mode in seen:
                continue
            seen.add(step.mode)
            out.append(step)
        return out

    @staticmethod
    def _best_historical_mode(pattern: str, stats: list[dict]) -> str | None:
        candidates = [row for row in stats if row.get("pattern") == pattern and row.get("success_rate", 0) > 0]
        if not candidates:
            return None
        best = max(candidates, key=lambda row: (row.get("success_rate", 0), -row.get("avg_attempts", 999999999)))
        return best.get("attack")
