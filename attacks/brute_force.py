"""Minimal controlled brute-force fallback."""

from __future__ import annotations

from typing import Iterable

from utils.generator import brute_force_candidates


class BruteForceAttack:
    name = "brute_force"

    def candidates(
        self,
        charset_names: list[str] | None = None,
        min_length: int = 1,
        max_length: int = 4,
        max_attempts: int = 50_000,
        **_: object,
    ) -> Iterable[str]:
        yield from brute_force_candidates(charset_names or ["lower", "digits"], min_length, max_length, max_attempts)

