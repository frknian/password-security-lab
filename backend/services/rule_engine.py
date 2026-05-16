"""Backend rule engine adapter."""

from __future__ import annotations

from core.rule_engine import RuleConfig, RuleEngine


def build_rule_config(settings: dict | None = None) -> RuleConfig:
    settings = settings or {}
    return RuleConfig(
        suffixes=list(settings.get("suffixes") or RuleConfig().suffixes),
        symbols=list(settings.get("symbols") or RuleConfig().symbols),
        use_capitalize=bool(settings.get("use_capitalize", settings.get("capitalize", True))),
        use_leetspeak=bool(settings.get("use_leetspeak", settings.get("leetspeak", True))),
        max_variants_per_word=int(settings.get("max_variants_per_word", 250)),
    )


def mutate_word(word: str, settings: dict | None = None) -> list[str]:
    return RuleEngine(build_rule_config(settings)).apply_rules(word)
