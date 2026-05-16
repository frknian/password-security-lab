"""Candidate generators for controlled brute-force and mask attacks."""

from __future__ import annotations

import itertools
import string
from typing import Iterable


CHARSETS = {
    "lower": string.ascii_lowercase,
    "upper": string.ascii_uppercase,
    "digits": string.digits,
    "symbols": "!*._-",
}

MASK_TOKENS = {
    "?l": string.ascii_lowercase,
    "?u": string.ascii_uppercase,
    "?d": string.digits,
    "?s": "!*._-",
    "?a": string.ascii_letters + string.digits + string.punctuation,
}


def brute_force_candidates(charset_names: list[str], min_length: int, max_length: int, max_attempts: int) -> Iterable[str]:
    charset = "".join(CHARSETS[name] for name in charset_names if name in CHARSETS)
    if not charset:
        raise ValueError("At least one valid charset is required.")

    attempts = 0
    for length in range(min_length, max_length + 1):
        for combo in itertools.product(charset, repeat=length):
            if attempts >= max_attempts:
                return
            attempts += 1
            yield "".join(combo)


def mask_candidates(mask: str, max_attempts: int) -> Iterable[str]:
    groups: list[str] = []
    i = 0
    while i < len(mask):
        token = mask[i : i + 2]
        if token in MASK_TOKENS:
            groups.append(MASK_TOKENS[token])
            i += 2
        else:
            groups.append(mask[i])
            i += 1

    attempts = 0
    for combo in itertools.product(*groups):
        if attempts >= max_attempts:
            return
        attempts += 1
        yield "".join(combo)
