"""Mask parsing and generation for lab-safe attack simulations."""

from __future__ import annotations

import itertools
import string
from dataclasses import dataclass
from typing import Iterable


MASK_CHARSETS = {
    "?l": string.ascii_lowercase,
    "?u": string.ascii_uppercase,
    "?d": string.digits,
    "?s": "!*._-",
    "?a": string.ascii_letters + string.digits + string.punctuation,
    "?w": "",
}


@dataclass(frozen=True)
class MaskToken:
    raw: str
    charset: str
    dynamic: bool


class MaskEngine:
    """Generate candidates from masks such as ?u?l?l?l?d?d.

    This engine is deliberately local-only. It only produces candidate strings for
    comparison against a lab hash; it never sends requests to login systems.
    """

    def parse(self, mask: str, word_tokens: list[str] | None = None) -> list[MaskToken]:
        if not mask:
            raise ValueError("Mask cannot be empty.")

        tokens: list[MaskToken] = []
        index = 0
        while index < len(mask):
            raw = mask[index : index + 2]
            if raw in MASK_CHARSETS:
                if raw == "?w":
                    tokens.append(MaskToken(raw=raw, charset="\0".join(word_tokens or ["password", "admin", "furkan", "deniz", "test"]), dynamic=True))
                else:
                    tokens.append(MaskToken(raw=raw, charset=MASK_CHARSETS[raw], dynamic=True))
                index += 2
                continue
            tokens.append(MaskToken(raw=mask[index], charset=mask[index], dynamic=False))
            index += 1
        return tokens

    def keyspace(self, mask: str, word_tokens: list[str] | None = None) -> int:
        total = 1
        for token in self.parse(mask, word_tokens):
            total *= len(token.charset.split("\0")) if token.raw == "?w" else len(token.charset)
            if total > 10**30:
                return total
        return total

    def generate(self, mask: str, max_attempts: int = 50_000, word_tokens: list[str] | None = None) -> Iterable[str]:
        groups = [token.charset.split("\0") if token.raw == "?w" else token.charset for token in self.parse(mask, word_tokens)]
        attempts = 0
        for combo in itertools.product(*groups):
            if attempts >= max_attempts:
                return
            attempts += 1
            yield "".join(combo)

    def examples(self, mask: str, limit: int = 10, word_tokens: list[str] | None = None) -> list[str]:
        return list(itertools.islice(self.generate(mask, limit, word_tokens), limit))
