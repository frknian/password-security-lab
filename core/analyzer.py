"""Password behavior analyzer used by strategy selection and reports."""

from __future__ import annotations

import re
import math
from dataclasses import dataclass, asdict
from collections import Counter
from typing import Iterable

from core.performance import estimate_effective_keyspace


@dataclass
class PasswordAnalysis:
    verdict: str
    risk: str
    pattern: str
    human_like: bool
    entropy_bits: float
    score: int
    complexity: str
    predictability_score: int
    length: int
    charsets: list[str]
    structure_mask: str
    dictionary_matches: list[str]
    year_detected: str | None
    leetspeak_detected: bool
    leetspeak_level: str
    repeated_pattern: str | None
    capitalization_pattern: str
    pattern_breakdown: list[str]
    reasons: list[str]
    suggestions: list[str]
    estimated_keyspace: int = 0

    def to_dict(self) -> dict:
        return asdict(self)


class PasswordAnalyzer:
    COMMON_SUFFIX_RE = re.compile(r"(.+?)(\d{1,4}|[!*. _-]+|\d{2,4}[!*. _-]+)$")
    NAME_NUMBER_RE = re.compile(r"^[A-Za-z@01345!._-]+(\d{1,4})$")
    WORD_SYMBOL_RE = re.compile(r"^[A-Za-z@01345]+[!*. _-]+$")
    YEAR_RE = re.compile(r"(19[0-9]{2}|20[0-1][0-9]|202[0-6])")
    LEET_RE = re.compile(r"[@01345]")
    KEYBOARD_PATTERNS = (
        "qwerty",
        "asdf",
        "zxcv",
        "12345",
        "98765",
        "password",
        "admin",
        "letmein",
    )

    def analyze(self, password: str | None, wordlist_words: Iterable[str] | None = None) -> PasswordAnalysis:
        if not password:
            return PasswordAnalysis(
                verdict="Unknown",
                risk="UNKNOWN",
                pattern="No password found",
                human_like=False,
                entropy_bits=0.0,
                score=0,
                complexity="unknown",
                predictability_score=0,
                length=0,
                charsets=[],
                structure_mask="",
                dictionary_matches=[],
                year_detected=None,
                leetspeak_detected=False,
                leetspeak_level="none",
                repeated_pattern=None,
                capitalization_pattern="none",
                pattern_breakdown=[],
                reasons=["Attack did not recover the password, so structure cannot be confirmed."],
                suggestions=["Try targeted defensive testing with explicit permission and clear scope."],
            )

        words = {w.strip().lower() for w in (wordlist_words or []) if w.strip()}
        lowered = password.lower()
        reasons: list[str] = []
        pattern_breakdown: list[str] = []
        pattern = "random"
        score = 0

        if len(password) < 10:
            score += 2
            reasons.append("Length is below 10 characters.")
            pattern_breakdown.append("short_length")
        elif len(password) < 14:
            score += 1
            reasons.append("Length is moderate; longer passphrases resist guessing better.")
            pattern_breakdown.append("moderate_length")

        dictionary_matches = [w for w in words if w and w in lowered]
        if dictionary_matches:
            score += 3
            pattern = "dictionary"
            reasons.append(f"Contains wordlist token(s): {', '.join(dictionary_matches[:3])}.")
            pattern_breakdown.append("dictionary_match")

        year_match = self.YEAR_RE.search(password)
        year_detected = year_match.group(0) if year_match else None
        if year_detected:
            score += 2
            pattern = "name+year" if dictionary_matches else "word+year"
            reasons.append(f"Contains a year-like value: {year_detected}.")
            pattern_breakdown.append("year")

        if self.NAME_NUMBER_RE.match(password):
            score += 2
            if not year_detected:
                pattern = "name+number" if dictionary_matches else "word+number"
            reasons.append("Looks like a base word or name followed by digits.")
            pattern_breakdown.append("base_plus_digits")

        if self.WORD_SYMBOL_RE.match(password):
            score += 1
            pattern = "word+symbol"
            reasons.append("Looks like a base word followed by a symbol.")
            pattern_breakdown.append("base_plus_symbol")

        if self.COMMON_SUFFIX_RE.match(password):
            score += 1
            if pattern == "random":
                pattern = "base word + common suffix"
            reasons.append("Ends with a common suffix such as digits or symbols.")
            pattern_breakdown.append("common_suffix")

        charsets = self._charsets(password)
        if len(charsets) <= 2:
            score += 1
            reasons.append("Uses a limited set of character classes.")
            pattern_breakdown.append("limited_charset")

        core_token = re.sub(r"[\d!*. _-]+$", "", password)
        leet_count = sum(1 for char in core_token if self.LEET_RE.match(char))
        leetspeak_detected = leet_count > 0 and any(ch.isalpha() for ch in core_token)
        leetspeak_level = self._leetspeak_level(leet_count, len(core_token))
        if leetspeak_detected:
            score += 1
            if pattern == "random":
                pattern = "leetspeak"
            reasons.append("Contains leetspeak-style substitutions.")
            pattern_breakdown.append(f"leetspeak_{leetspeak_level}")

        repeated_pattern = self._repeated_pattern(password)
        if repeated_pattern:
            score += 1
            reasons.append(f"Contains repeated pattern: {repeated_pattern}.")
            pattern_breakdown.append("repetition")

        keyboard_pattern = self._keyboard_pattern(lowered)
        if keyboard_pattern:
            score += 2
            if pattern == "random":
                pattern = "keyboard_pattern"
            reasons.append(f"Contains keyboard/common sequence: {keyboard_pattern}.")
            pattern_breakdown.append("keyboard_sequence")

        if len(pattern_breakdown) >= 3 and any(item in pattern_breakdown for item in {"base_plus_digits", "year", "common_suffix"}):
            score += 1
            reasons.append("Combines multiple predictable pattern blocks.")
            pattern_breakdown.append("pattern_chaining")

        human_like = pattern != "random" or bool(dictionary_matches)

        if not reasons:
            reasons.append("No simple dictionary/year/suffix pattern was detected.")

        entropy_bits = self._entropy_bits(password)
        password_score = self._password_score(password, entropy_bits, score, len(charsets))
        complexity = self._complexity(password_score)
        predictability_score = min(score * 12 + (20 if human_like else 0), 100)

        if score >= 5:
            verdict, risk = "Weak / Predictable", "HIGH"
        elif score >= 3:
            verdict, risk = "Moderately Predictable", "MEDIUM"
        else:
            verdict, risk = "Stronger for this lab", "LOW"

        partial = {
            "length": len(password),
            "charsets": sorted(charsets),
            "structure_mask": self._structure_mask(password),
            "entropy_bits": round(entropy_bits, 2),
            "pattern": pattern,
            "human_like": human_like,
            "dictionary_matches": dictionary_matches[:10],
            "year_detected": year_detected,
        }
        keyspace = estimate_effective_keyspace(partial)

        return PasswordAnalysis(
            verdict=verdict,
            risk=risk,
            pattern=pattern,
            human_like=human_like,
            entropy_bits=round(entropy_bits, 2),
            score=password_score,
            complexity=complexity,
            predictability_score=predictability_score,
            length=len(password),
            charsets=sorted(charsets),
            structure_mask=partial["structure_mask"],
            dictionary_matches=dictionary_matches[:10],
            year_detected=year_detected,
            leetspeak_detected=leetspeak_detected,
            leetspeak_level=leetspeak_level,
            repeated_pattern=repeated_pattern,
            capitalization_pattern=self._capitalization_pattern(password),
            pattern_breakdown=pattern_breakdown,
            reasons=reasons,
            suggestions=[
                "Use a longer passphrase that is not based on names, seasons, years, or keyboard patterns.",
                "Avoid predictable mutations like capitalization, 123, current years, and trailing symbols.",
            ],
            estimated_keyspace=keyspace,
        )

    @staticmethod
    def _charsets(password: str) -> set[str]:
        classes: set[str] = set()
        if any(c.islower() for c in password):
            classes.add("lower")
        if any(c.isupper() for c in password):
            classes.add("upper")
        if any(c.isdigit() for c in password):
            classes.add("digit")
        if any(not c.isalnum() for c in password):
            classes.add("symbol")
        return classes

    @staticmethod
    def _entropy_bits(password: str) -> float:
        if not password:
            return 0.0
        counts = Counter(password)
        entropy_per_char = 0.0
        for count in counts.values():
            probability = count / len(password)
            entropy_per_char -= probability * math.log2(probability)
        return entropy_per_char * len(password)

    @staticmethod
    def _password_score(password: str, entropy_bits: float, predictability_penalty: int, charset_count: int) -> int:
        length_score = min(len(password) * 4, 40)
        entropy_score = min(int(entropy_bits * 2.2), 35)
        charset_score = min(charset_count * 7, 25)
        penalty = min(predictability_penalty * 6, 55)
        return max(min(length_score + entropy_score + charset_score - penalty, 100), 0)

    @staticmethod
    def _complexity(score: int) -> str:
        if score < 40:
            return "low"
        if score < 70:
            return "medium"
        return "high"

    @staticmethod
    def _leetspeak_level(leet_count: int, token_length: int) -> str:
        if leet_count == 0 or token_length <= 0:
            return "none"
        ratio = leet_count / token_length
        if ratio < 0.2:
            return "low"
        if ratio < 0.45:
            return "medium"
        return "high"

    @staticmethod
    def _repeated_pattern(password: str) -> str | None:
        if re.search(r"(.)\1{2,}", password):
            return "repeated_character"
        for size in range(2, max(3, len(password) // 2 + 1)):
            chunk = password[:size]
            if chunk and chunk * (len(password) // size) == password:
                return chunk
        return None

    @classmethod
    def _keyboard_pattern(cls, lowered: str) -> str | None:
        for pattern in cls.KEYBOARD_PATTERNS:
            if pattern in lowered:
                return pattern
        return None

    @staticmethod
    def _capitalization_pattern(password: str) -> str:
        letters = [char for char in password if char.isalpha()]
        if not letters:
            return "none"
        if all(char.isupper() for char in letters):
            return "all_upper"
        if all(char.islower() for char in letters):
            return "all_lower"
        if letters[0].isupper() and all(char.islower() for char in letters[1:]):
            return "capitalized"
        return "mixed"

    @staticmethod
    def _structure_mask(password: str) -> str:
        tokens: list[str] = []
        for char in password:
            if char.islower():
                tokens.append("?l")
            elif char.isupper():
                tokens.append("?u")
            elif char.isdigit():
                tokens.append("?d")
            else:
                tokens.append("?s")
        return "".join(tokens)
