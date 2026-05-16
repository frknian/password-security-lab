"""Human-like password mutation rules used by hybrid attacks."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable, List


LEET_MAP = str.maketrans({"a": "@", "A": "@", "o": "0", "O": "0", "i": "1", "I": "1", "e": "3", "E": "3", "s": "$", "S": "$", "t": "7", "T": "7"})
LEET_MAPS = [
    str.maketrans({"a": "@", "A": "@", "o": "0", "O": "0"}),
    str.maketrans({"i": "1", "I": "1", "e": "3", "E": "3"}),
    str.maketrans({"a": "4", "A": "4", "s": "5", "S": "5", "t": "7", "T": "7"}),
    str.maketrans({"s": "$", "S": "$", "i": "!", "I": "!"}),
    LEET_MAP,
]


@dataclass
class RuleConfig:
    suffixes: List[str] = field(default_factory=lambda: [
        "1", "2", "3", "7", "9", "01", "07", "10", "11", "12", "13", "21", "22", "23", "24", "25", "26", "42", "69", "77", "99",
        "00", "000", "007", "111", "123", "124", "125", "126", "222", "321", "333", "456", "666", "777", "786", "888", "999",
        "1234", "12345", "1907", "2019", "2020", "2021", "2022", "2023", "2024", "2025", "2026",
        "123!", "123!!", "1234!", "2024!", "2025!", "2026!", "1907!",
        "01!", "07!", "!!", "!?", "!@", "!@#", "_123", "_1234", ".123",
    ])
    prefixes: List[str] = field(default_factory=lambda: ["", "my", "the", "i", "its", "mr", "ms"])
    symbols: List[str] = field(default_factory=lambda: ["!", "!!", "?", "*", "_", ".", "@", "#", "-", "+", "$", "%", "^", "&", "~", "!@", "!@#"])
    years: List[str] = field(default_factory=lambda: ["2019", "2020", "2021", "2022", "2023", "2024", "2025", "2026", "1907", "1905", "1903"])
    use_capitalize: bool = True
    use_leetspeak: bool = True
    use_symbol_suffix: bool = True
    use_symbol_injection: bool = True
    use_year_suffix: bool = True
    use_reverse: bool = True
    use_duplicate: bool = True
    use_case_variations: bool = True
    max_variants_per_word: int = 1000
    combinational_limit: int = 10_000


class RuleEngine:
    def __init__(self, config: RuleConfig | None = None):
        self.config = config or RuleConfig()

    def base_forms(self, word: str) -> List[str]:
        clean = word.strip()
        if not clean:
            return []

        forms = [clean]
        if self.config.use_capitalize:
            forms.append(clean.capitalize())
        if self.config.use_case_variations:
            forms.extend([clean.lower(), clean.upper(), clean.swapcase()])
            if len(clean) > 2:
                forms.append(clean[:1].swapcase() + clean[1:])
                forms.append(clean[:1].lower() + clean[1:2].upper() + clean[2:].lower())
        if self.config.use_leetspeak:
            forms.extend(clean.translate(mapping) for mapping in LEET_MAPS)
        if self.config.use_reverse:
            forms.append(clean[::-1])
        if self.config.use_duplicate:
            forms.append(f"{clean}{clean}")

        return self._dedupe(forms)

    def apply_rules(self, word: str) -> List[str]:
        variants: list[str] = []
        bases = self.base_forms(word)

        for base in bases:
            variants.append(base)
            for suffix in self.config.suffixes:
                variants.append(f"{base}{suffix}")
                variants.append(f"{suffix}{base}")

            if self.config.use_year_suffix:
                for year in self.config.years:
                    variants.append(f"{base}{year}")
                    variants.append(f"{base}{year}!")

            if self.config.use_symbol_suffix:
                for symbol in self.config.symbols:
                    variants.append(f"{base}{symbol}")
                    variants.append(f"{symbol}{base}")
                    if self.config.use_symbol_injection and len(base) > 2:
                        variants.append(f"{base[:1]}{symbol}{base[1:]}")
                        variants.append(f"{base[:-1]}{symbol}{base[-1:]}")

            for prefix in self.config.prefixes:
                if prefix:
                    variants.append(f"{prefix}{base}")
                    variants.append(f"{prefix.capitalize()}{base.capitalize()}")

        return self._dedupe(variants)[: min(self.config.max_variants_per_word, self.config.combinational_limit)]

    def iter_rules(self, words: Iterable[str]) -> Iterable[str]:
        for word in words:
            yield from self.apply_rules(word)

    @staticmethod
    def _dedupe(values: Iterable[str]) -> List[str]:
        seen: set[str] = set()
        out: list[str] = []
        for value in values:
            if value and value not in seen:
                seen.add(value)
                out.append(value)
        return out
