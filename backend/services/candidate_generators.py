"""Backend candidate generator adapter."""

from __future__ import annotations

from collections.abc import Iterable

from core.candidate_generators import CandidateGenerator, mask_from_analysis, priority_words


def generate_candidates(mode: str, config: dict, analysis: dict | None = None) -> Iterable[str]:
    yield from CandidateGenerator().generate(mode, config, analysis or {})


def candidate_examples(mode: str, config: dict, analysis: dict | None = None, limit: int = 12) -> list[str]:
    examples = []
    for candidate in generate_candidates(mode, config, analysis):
        examples.append(candidate)
        if len(examples) >= limit:
            break
    return examples
