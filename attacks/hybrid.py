"""Hybrid attack: dictionary words plus human-like rule mutations."""

from __future__ import annotations

from pathlib import Path
from typing import Iterable

from attacks.dictionary import load_wordlists
from core.rule_engine import RuleConfig, RuleEngine


class HybridAttack:
    name = "hybrid"

    def __init__(self, rule_engine: RuleEngine | None = None):
        self.rule_engine = rule_engine or RuleEngine()

    def candidates(self, wordlists: Iterable[str | Path], rule_config: RuleConfig | None = None, **_: object) -> Iterable[str]:
        engine = RuleEngine(rule_config) if rule_config else self.rule_engine
        words = load_wordlists(wordlists)
        yield from engine.iter_rules(words)

