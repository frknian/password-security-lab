"""Token-based password structure analysis and local candidate generation.

The public analysis returned by this module contains only masked token values.
Raw token values are used only in-memory by the simulation runtime.
"""

from __future__ import annotations

import itertools
import re
from collections.abc import Iterable
from dataclasses import dataclass


SEPARATORS = {".", "_", "-", "@", "!", "#", "*", " "}
TOKEN_WORDS = {
    "baran", "furkan", "ali", "ahmet", "mehmet", "mert", "admin", "test", "okul",
    "mavi", "kalem", "orman", "dadas", "kartal", "aslan", "fener", "gs", "fb",
    "bjk", "qwerty", "asdf", "deniz", "ayse", "istanbul",
}
KEYBOARD_TOKENS = {"qwerty", "asdf", "1q2w3e", "123456"}
COMMON_YEARS = ["1903", "1905", "1907", "1923", "2023", "2024", "2025", "2026"]
COMMON_NUMBERS = ["123", "1234", "12345", "01", "07", "72", "1903", "1905", "1907", "2024", "2025"]
SUFFIX_VARIANTS = ["", "!", ".", "123", "2024", "2025"]
SEPARATOR_VARIANTS = ["", ".", "_", "-", "@", "!"]


@dataclass
class TokenPart:
    value: str
    type: str
    separator_before: str = ""


def mask_token(value: str) -> str:
    if not value:
        return ""
    if value.isdigit():
        return value
    if len(value) <= 2:
        return value[0] + "*"
    return f"{value[0]}{'*' * max(len(value) - 2, 1)}{value[-1]}"


def split_token_runs(password: str) -> list[TokenPart]:
    parts: list[TokenPart] = []
    current = ""
    current_kind = ""
    pending_separator = ""

    def kind(ch: str) -> str:
        if ch in SEPARATORS:
            return "separator"
        if ch.isdigit():
            return "digit"
        if ch.isalpha():
            return "alpha"
        return "symbol"

    def flush() -> None:
        nonlocal current, current_kind, pending_separator
        if current:
            parts.append(TokenPart(current, classify_token(current), pending_separator))
            pending_separator = ""
            current = ""
            current_kind = ""

    for ch in password or "":
        ch_kind = kind(ch)
        if ch_kind == "separator":
            flush()
            pending_separator = ch
            continue
        boundary = False
        if current and ch_kind != current_kind:
            boundary = True
        if current and current_kind == "alpha" and ch_kind == "alpha":
            prev = current[-1]
            if prev.islower() and ch.isupper():
                boundary = True
        if boundary:
            flush()
        current += ch
        current_kind = ch_kind
    flush()
    if pending_separator:
        parts.append(TokenPart(pending_separator, "symbol", ""))
    return parts


def classify_token(value: str) -> str:
    lowered = value.lower()
    if lowered in KEYBOARD_TOKENS:
        return "keyboard"
    if value.isdigit():
        if len(value) == 4 and 1900 <= int(value) <= 2099:
            return "year"
        return "number"
    if all(not char.isalnum() for char in value):
        return "symbol"
    if lowered in {"gs", "fb", "bjk"}:
        return "short_token"
    if lowered in TOKEN_WORDS:
        if lowered in {"baran", "furkan", "ali", "ahmet", "mehmet", "mert", "deniz", "ayse"}:
            return "word_or_name"
        if lowered in {"dadas", "kartal", "aslan", "fener"}:
            return "word_or_nickname"
        return "word"
    return "word"


def semantic_piece(token_type: str) -> str:
    if token_type in {"word_or_name", "word_or_nickname", "word", "short_token"}:
        return "word" if token_type != "short_token" else "short_token"
    if token_type == "keyboard":
        return "keyboard"
    if token_type == "year":
        return "year"
    if token_type == "number":
        return "number"
    if token_type == "symbol":
        return "symbol"
    return "token"


def analyze_token_structure(password: str, include_internal: bool = False) -> dict:
    parts = split_token_runs(password)
    public_tokens = []
    separators = []
    semantic = []
    separator_pattern_parts = []
    for index, part in enumerate(parts):
        piece = semantic_piece(part.type)
        public_tokens.append(
            {
                "value_masked": mask_token(part.value),
                "type": part.type,
                "length": len(part.value),
                "position": index,
            }
        )
        semantic.append(piece)
        if index > 0:
            separators.append(part.separator_before)
            if part.separator_before:
                separator_pattern_parts.append("separator")
            separator_pattern_parts.append(piece)
        else:
            separator_pattern_parts.append(piece)
    no_separator = all(not item for item in separators)
    semantic_structure = ".".join(semantic) if no_separator else ".".join(separator_pattern_parts)
    structure = ".".join(["number" if item in {"year", "number"} else item for item in semantic])
    risk = "low"
    avg_len = sum(len(part.value) for part in parts) / max(len(parts), 1)
    symbol_count = sum(1 for char in password or "" if not char.isalnum())
    alternating_short = len(parts) >= 5 and avg_len <= 2 and symbol_count >= 2
    if alternating_short:
        risk = "low"
    elif semantic_structure in {
        "word.year.word", "word.number.word", "word.year", "word.number",
        "keyboard.number", "word.word.number", "word.year.symbol", "word.year.short_token",
        "word.separator.year.separator.word", "word.separator.number.separator.word",
    }:
        risk = "high"
    elif len(parts) >= 2:
        risk = "medium"
    output = {
        "tokens": public_tokens,
        "separators": separators,
        "structure": structure,
        "semantic_structure": semantic_structure,
        "human_like": risk in {"medium", "high"},
        "risk": risk,
        "separator_pattern": "none" if no_separator else "".join(sep or "" for sep in separators),
        "token_count": len(parts),
    }
    if include_internal:
        output["internal_tokens"] = [{"value": part.value, "type": part.type, "separator_before": part.separator_before} for part in parts]
    return output


def has_token_structure(analysis: dict) -> bool:
    token = analysis.get("token_analysis") or {}
    return bool(token.get("risk") == "high" and token.get("token_count", 0) >= 2)


def generate_token_structure_candidates(token_internal: dict, options: dict | None = None) -> Iterable[tuple[str, str]]:
    options = options or {}
    parts = [TokenPart(item["value"], item["type"], item.get("separator_before", "")) for item in token_internal.get("internal_tokens", [])]
    if not parts:
        return
    max_candidates = int(options.get("max_token_structure_candidates") or 50_000)
    separator_variants = SEPARATOR_VARIANTS[: int(options.get("max_separator_variants") or 6)]
    suffix_variants = SUFFIX_VARIANTS[: int(options.get("max_suffix_variants") or 6)]
    year_variants = COMMON_YEARS[: int(options.get("max_year_variants") or 8)]
    number_variants = COMMON_NUMBERS[: int(options.get("max_year_variants") or 8)]
    count = 0

    orders = build_order_variants(parts, int(options.get("max_order_variants") or 6))
    for ordered in orders:
        token_forms = [forms_for_part(part, year_variants, number_variants) for part in ordered]
        for combo in itertools.product(*token_forms):
            for sep in separator_variants:
                base = sep.join(combo)
                for candidate in case_variants(base):
                    for suffix in suffix_variants:
                        count += 1
                        yield f"{candidate}{suffix}", "token_structure_attack"
                        if count >= max_candidates:
                            return


def build_order_variants(parts: list[TokenPart], limit: int) -> list[list[TokenPart]]:
    variants: list[list[TokenPart]] = [parts]
    words = [part for part in parts if semantic_piece(part.type) in {"word", "keyboard", "short_token"}]
    numbers = [part for part in parts if semantic_piece(part.type) in {"year", "number"}]
    symbols = [part for part in parts if semantic_piece(part.type) == "symbol"]
    if len(parts) > 1:
        variants.append(list(reversed(parts)))
    if words and numbers:
        variants.append([words[0], numbers[0]])
        variants.append([numbers[0], words[0]])
    if len(words) >= 2 and numbers:
        variants.append([words[0], words[1], numbers[0]])
        variants.append([words[-1], numbers[0], words[0]])
    if words and numbers and symbols:
        variants.append([words[0], numbers[0], symbols[0]])
    out = []
    seen = set()
    for variant in variants:
        key = tuple(part.value.lower() + ":" + part.type for part in variant)
        if key not in seen:
            seen.add(key)
            out.append(variant)
        if len(out) >= limit:
            break
    return out


def forms_for_part(part: TokenPart, year_variants: list[str], number_variants: list[str]) -> list[str]:
    piece = semantic_piece(part.type)
    original = part.value
    if piece == "year":
        return dedupe([original, *year_variants])[:6]
    if piece == "number":
        return dedupe([original, *number_variants])[:6]
    if piece == "symbol":
        return [original]
    forms = [original, original.lower(), original.capitalize()]
    if len(original) <= 4:
        forms.append(original.upper())
    return dedupe(forms)[:4]


def case_variants(value: str) -> list[str]:
    pieces = re.split(r"([._@!\-#* ])", value)
    title = "".join(piece.capitalize() if piece and piece not in SEPARATORS else piece for piece in pieces)
    return dedupe([value, value.lower(), value.capitalize(), title])[:4]


def dedupe(values: Iterable[str]) -> list[str]:
    seen = set()
    out = []
    for value in values:
        if value and value not in seen:
            seen.add(value)
            out.append(value)
    return out
