"""Backend mask engine adapter."""

from __future__ import annotations

from core.mask_engine import MaskEngine


def validate_and_examples(mask: str, limit: int = 10, word_tokens: list[str] | None = None) -> dict:
    engine = MaskEngine()
    keyspace = engine.keyspace(mask, word_tokens)
    return {"mask": mask, "keyspace": keyspace, "examples": engine.examples(mask, limit, word_tokens)}
