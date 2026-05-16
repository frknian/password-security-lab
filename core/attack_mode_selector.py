"""Rule-based attack ordering for the local lab engine."""

from __future__ import annotations

from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class AttackModeStep:
    mode: str
    reason: str
    config: dict

    def to_dict(self) -> dict:
        return asdict(self)


class AttackModeSelector:
    """Select a safe, local-only attack order inspired by Hashcat workflows."""

    def select(self, analysis: dict | None, config: dict | None = None) -> list[AttackModeStep]:
        analysis = analysis or {}
        config = config or {}
        pattern = analysis.get("pattern", "unknown")
        has_dictionary_match = bool(analysis.get("dictionary_matches"))

        steps = [
            AttackModeStep("dictionary", "Try common passwords and selected wordlists first.", {}),
            AttackModeStep("rule_based", "Apply capitalization, suffix, year, symbol, leetspeak, reverse, duplicate, and case rules.", {}),
        ]

        if has_dictionary_match or pattern in {"dictionary", "name+number", "word+number", "name+year", "word+year"}:
            steps.append(AttackModeStep("hybrid", "Combine wordlist tokens with masks or human-like rules.", {}))

        steps.extend(
            [
                AttackModeStep("mask", "Use the observed character structure as a bounded mask search.", {}),
                AttackModeStep("brute_force", "Use bounded brute force only as a final local fallback.", {}),
            ]
        )
        return steps
