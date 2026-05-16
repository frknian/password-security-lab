"""Dictionary attack implementation."""

from __future__ import annotations

from pathlib import Path
from typing import Iterable


def load_wordlists(paths: Iterable[str | Path]) -> list[str]:
    words: list[str] = []
    seen: set[str] = set()
    for path in paths:
        path = Path(path)
        if not path.exists():
            raise FileNotFoundError(f"Wordlist not found: {path}")
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            word = line.strip()
            if word and word not in seen:
                seen.add(word)
                words.append(word)
    return words


class DictionaryAttack:
    name = "dictionary"

    def candidates(self, wordlists: Iterable[str | Path], **_: object) -> Iterable[str]:
        yield from load_wordlists(wordlists)

