"""Mask attack for patterns such as ?u?l?l?l?d?d."""

from __future__ import annotations

from typing import Iterable

from utils.generator import mask_candidates


class MaskAttack:
    name = "mask"

    def candidates(self, mask: str = "?l?l?l?d?d", max_attempts: int = 50_000, **_: object) -> Iterable[str]:
        yield from mask_candidates(mask, max_attempts)

