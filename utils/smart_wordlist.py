"""Small profile-based wordlist generator for lab simulations."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable


TURKISH_BASE_WORDS = [
    "ankara",
    "istanbul",
    "izmir",
    "galatasaray",
    "fenerbahce",
    "besiktas",
    "turkiye",
    "merhaba",
    "sevgi",
    "okul",
    "aile",
]


@dataclass
class Profile:
    names: list[str] = field(default_factory=list)
    words: list[str] = field(default_factory=list)
    years: list[str] = field(default_factory=lambda: ["2024", "2025", "2026"])


def smart_wordlist(profile: Profile, include_turkish: bool = True, limit: int = 5000) -> list[str]:
    bases = [*profile.names, *profile.words]
    if include_turkish:
        bases.extend(TURKISH_BASE_WORDS)

    suffixes = ["", "1", "12", "123", "!", ".", "_", "123!", *profile.years]
    candidates: list[str] = []
    seen: set[str] = set()

    for base in bases:
        clean = base.strip()
        if not clean:
            continue
        forms = [clean, clean.lower(), clean.capitalize(), clean.upper()]
        for form in forms:
            for suffix in suffixes:
                add_candidate(candidates, seen, f"{form}{suffix}", limit)
                if suffix and suffix.isdigit():
                    add_candidate(candidates, seen, f"{suffix}{form}", limit)
                if len(candidates) >= limit:
                    return candidates

    return candidates


def add_candidate(candidates: list[str], seen: set[str], value: str, limit: int) -> None:
    if value and value not in seen and len(candidates) < limit:
        seen.add(value)
        candidates.append(value)


def parse_csvish(value: str) -> list[str]:
    return [item.strip() for item in value.replace("\n", ",").split(",") if item.strip()]

