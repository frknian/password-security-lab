"""Unified candidate generator interface for all lab attack modes."""

from __future__ import annotations

import itertools
import string
from pathlib import Path
from typing import Iterable, Protocol

from attacks.dictionary import load_wordlists
from core.mask_engine import MaskEngine
from core.rule_engine import RuleEngine

_DATA_DIR = Path(__file__).resolve().parent.parent / "data" / "wordlists"
BUILTIN_WORDLISTS = [
    _DATA_DIR / "common_passwords.txt",
    _DATA_DIR / "names_tr.txt",
]


COMMON_PASSWORDS = [
    "password", "Password", "password1", "password123", "Password1", "Password123",
    "123456", "12345678", "123456789", "1234567890", "12345", "1234",
    "admin", "admin123", "administrator", "root", "toor", "letmein",
    "qwerty", "qwerty123", "qwertyuiop", "azerty",
    "welcome", "welcome1", "welcome123",
    "abc123", "monkey", "master", "dragon", "login", "princess", "football",
    "shadow", "sunshine", "trustno1", "iloveyou", "batman", "access",
    "hello", "charlie", "donald", "passw0rd", "P@ssw0rd", "P@ssword1",
    "123123", "654321", "111111", "000000", "121212", "666666", "696969",
    "baseball", "soccer", "hockey", "michael", "jordan", "jennifer",
    "hunter", "hunter2", "buster", "harley", "andrew", "joshua",
    "thomas", "robert", "daniel", "jessica", "pepper", "ginger", "yankees",
    "samsung", "google", "apple", "windows", "linux",
    "summer", "winter", "spring", "autumn",
    "mustafa", "mehmet", "ahmet", "furkan", "ali", "ayse", "fatma",
    "istanbul", "ankara", "izmir", "galatasaray", "fenerbahce", "besiktas",
    "trabzonspor", "turkiye", "deniz", "yildiz", "gunes", "celik",
    "parola", "sifre", "test", "test123", "guest", "guest123",
    "changeme", "default", "temp", "temp123", "pass", "pass123", "pass1234",
    "letmein1", "monkey123", "master123", "dragon123",
    "qwerty1", "asdfgh", "asdf1234", "zxcvbn", "zxcvbnm",
    "superman", "batman123", "spiderman", "ironman",
    "love", "love123", "sexy", "angel", "angel1",
    "computer", "internet", "server", "network",
    "secret", "secret123", "private", "security",
    "asd123", "q1w2e3", "q1w2e3r4", "1q2w3e4r", "1q2w3e",
    "Pa$$w0rd", "Passw0rd!", "Admin123!", "Test1234",
    "nothing", "freedom", "whatever", "trustme",
    "starwars", "pokemon", "naruto", "minecraft",
    "cookie", "cookie1", "chocolate", "banana",
    "killer", "killer123", "matrix", "matrix1",
    "2024", "2025", "2026", "abcd1234", "1234abcd",
]

BRUTE_FORCE_CHARSETS = {
    "lower": string.ascii_lowercase,
    "upper": string.ascii_uppercase,
    "digits": string.digits,
    "symbols": "!@#$%^&*._-?+~",
    "all": string.ascii_letters + string.digits + "!@#$%^&*._-?+~",
}


class Generator(Protocol):
    def generate(self, config: dict, analysis: dict | None = None) -> Iterable[str]:
        ...


class DictionaryGenerator:
    def generate(self, config: dict, analysis: dict | None = None) -> Iterable[str]:
        yield from priority_words(config, analysis or {})


class RuleBasedGenerator:
    def generate(self, config: dict, analysis: dict | None = None) -> Iterable[str]:
        engine = RuleEngine(config.get("rule_config"))
        yield from engine.iter_rules(priority_words(config, analysis or {}))


class MaskGenerator:
    def generate(self, config: dict, analysis: dict | None = None) -> Iterable[str]:
        mask = config.get("mask") or mask_from_analysis(analysis or {})
        yield from MaskEngine().generate(mask, int(config.get("max_attempts", 50_000)))


class HybridGenerator:
    def generate(self, config: dict, analysis: dict | None = None) -> Iterable[str]:
        words = priority_words(config, analysis or {})
        hybrid_mask = config.get("hybrid_mask") or config.get("mask_suffix")
        if hybrid_mask:
            mask_engine = MaskEngine()
            suffix_limit = int(config.get("hybrid_suffix_limit", config.get("max_attempts", 50_000)))
            suffixes = list(mask_engine.generate(hybrid_mask, suffix_limit))
            attempts = 0
            max_attempts = int(config.get("max_attempts", 50_000))
            for word in words:
                for suffix in suffixes:
                    if attempts >= max_attempts:
                        return
                    attempts += 1
                    yield f"{word}{suffix}"
            return

        engine = RuleEngine(config.get("rule_config"))
        yield from engine.iter_rules(words)


class BruteForceGenerator:
    def generate(self, config: dict, analysis: dict | None = None) -> Iterable[str]:
        charset_names = config.get("charset_names", ["lower", "digits"])
        charset = "".join(BRUTE_FORCE_CHARSETS[name] for name in charset_names if name in BRUTE_FORCE_CHARSETS)
        if not charset:
            raise ValueError("At least one valid charset is required for brute force.")

        attempts = 0
        max_attempts = int(config.get("max_attempts", 50_000))
        min_length = int(config.get("min_length", 1))
        max_length = int(config.get("max_length", 4))
        for length in range(min_length, max_length + 1):
            for combo in itertools.product(charset, repeat=length):
                if attempts >= max_attempts:
                    return
                attempts += 1
                yield "".join(combo)


class OrderedGenerator:
    def generate(self, config: dict, analysis: dict | None = None) -> Iterable[str]:
        seen: set[str] = set()
        order = ["dictionary", "rule_based", "hybrid", "mask", "brute_force"]
        for mode in order:
            for candidate in CandidateGenerator().generate(mode, config, analysis):
                if candidate in seen:
                    continue
                seen.add(candidate)
                yield candidate


class CandidateGenerator:
    """Facade used by the attack engine.

    Every attack mode returns an iterator of candidate passwords. The attack
    engine is the only layer that hashes and verifies candidates.
    """

    generators: dict[str, Generator]

    def __init__(self) -> None:
        self.generators = {
            "dictionary": DictionaryGenerator(),
            "rule_based": RuleBasedGenerator(),
            "rules": RuleBasedGenerator(),
            "mask": MaskGenerator(),
            "hybrid": HybridGenerator(),
            "brute_force": BruteForceGenerator(),
            "ordered": OrderedGenerator(),
        }

    def generate(self, mode: str, config: dict | None = None, analysis: dict | None = None) -> Iterable[str]:
        mode = mode.lower()
        if mode not in self.generators:
            raise ValueError(f"Unknown candidate generator mode: {mode}")
        yield from self.generators[mode].generate(config or {}, analysis or {})


def _load_builtin_words() -> list[str]:
    words: list[str] = []
    seen: set[str] = set()
    for path in BUILTIN_WORDLISTS:
        if path.exists():
            for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
                word = line.strip()
                if word and word not in seen:
                    seen.add(word)
                    words.append(word)
    return words


_BUILTIN_WORDS_CACHE: list[str] | None = None


def builtin_words() -> list[str]:
    global _BUILTIN_WORDS_CACHE
    if _BUILTIN_WORDS_CACHE is None:
        _BUILTIN_WORDS_CACHE = _load_builtin_words()
    return _BUILTIN_WORDS_CACHE


def priority_words(config: dict, analysis: dict) -> list[str]:
    wordlists = config.get("wordlists") or []
    words = load_wordlists([Path(path) for path in wordlists]) if wordlists else []
    explicit_words = config.get("words") or []
    if isinstance(explicit_words, str):
        explicit_words = [explicit_words]
    priority = analysis.get("dictionary_matches") or []

    ordered: list[str] = []
    seen: set[str] = set()
    for word in [*explicit_words, *COMMON_PASSWORDS, *priority, *builtin_words(), *words]:
        clean = str(word).strip()
        if clean and clean not in seen:
            seen.add(clean)
            ordered.append(clean)
    return ordered


def mask_from_analysis(analysis: dict) -> str:
    structure_mask = analysis.get("structure_mask")
    if structure_mask:
        return str(structure_mask)

    length = int(analysis.get("length") or 6)
    charsets = set(analysis.get("charsets") or [])
    if "upper" in charsets and "lower" in charsets and "digit" in charsets:
        return "?u" + "?l" * max(length - 3, 1) + "?d?d"
    if "lower" in charsets and "digit" in charsets:
        return "?l" * max(length - 2, 1) + "?d?d"
    if "digit" in charsets and len(charsets) == 1:
        return "?d" * min(length, 8)
    return "?l?l?l?d?d"
