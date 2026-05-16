"""Semantic password intelligence for local defensive analysis.

The public output contains masked tokens only. Raw values are used in-memory
for the local lab simulation and are never meant for logs, exports, or AI
contexts.
"""

from __future__ import annotations

import itertools
from collections.abc import Iterable

from core.token_structure import TokenPart, mask_token, split_token_runs


T9_MAP = {
    "a": "2", "b": "2", "c": "2",
    "d": "3", "e": "3", "f": "3",
    "g": "4", "h": "4", "i": "4",
    "j": "5", "k": "5", "l": "5",
    "m": "6", "n": "6", "o": "6",
    "p": "7", "q": "7", "r": "7", "s": "7",
    "t": "8", "u": "8", "v": "8",
    "w": "9", "x": "9", "y": "9", "z": "9",
}

SEMANTIC_WORDS = {
    "furkan": "name_like",
    "baran": "name_like",
    "ahmet": "name_like",
    "mehmet": "name_like",
    "mert": "name_like",
    "deniz": "name_like",
    "ali": "name_like",
    "mavi": "word_like",
    "kalem": "word_like",
    "orman": "word_like",
    "dadas": "culture_like",
    "kartal": "culture_like",
    "aslan": "culture_like",
    "fener": "team_like",
}

ABBREVIATIONS = {
    "fb": ["team_abbreviation", "platform_abbreviation", "initials"],
    "gs": ["team_abbreviation", "initials"],
    "bjk": ["team_abbreviation", "initials"],
    "tt": ["platform_abbreviation", "initials"],
    "ig": ["platform_abbreviation", "initials"],
    "wp": ["platform_abbreviation", "initials"],
}

T9_INDEX = {"".join(T9_MAP.get(char, "") for char in word): (word, category) for word, category in SEMANTIC_WORDS.items()}
SEMANTIC_SUFFIXES = ["", "!", ".", "123", "2024", "2025"]
SEMANTIC_SEPARATORS = ["", ".", "_", "-"]


def analyze_semantic_password(password: str, include_internal: bool = False, options: dict | None = None) -> dict:
    options = options or {}
    parts = split_token_runs(password)
    signals: list[dict] = []
    internal_signals: list[dict] = []

    if options.get("abbreviation_detection", True):
        for index, part in enumerate(parts):
            lowered = part.value.lower()
            if part.type in {"word", "word_or_name", "word_or_nickname", "short_token"} and 2 <= len(lowered) <= 4:
                meanings = ABBREVIATIONS.get(lowered, [])
                if meanings:
                    signal = {
                        "type": "abbreviation",
                        "token_masked": mask_token(part.value),
                        "possible_meanings": meanings[:3],
                        "confidence": 0.65 if lowered in ABBREVIATIONS else 0.48,
                        "safe_summary_tr": "Kısa harf tokenı kısaltma veya baş harf olabilir.",
                        "explanation_tr": "Bu kısa token bir kısaltma veya kişisel baş harf yapısı olabilir.",
                    }
                    signals.append(signal)
                    internal_signals.append({**signal, "token": part.value, "position": index})

    if options.get("t9_detection", True):
        for index, part in enumerate(parts):
            if part.value.isdigit() and len(part.value) >= 4 and set(part.value) <= set("23456789"):
                match = T9_INDEX.get(part.value)
                if match:
                    word, category = match
                    signal = {
                        "type": "t9_keypad_mapping",
                        "numeric_token_masked": mask_token(part.value),
                        "possible_word_masked": mask_token(word),
                        "category": category,
                        "confidence": 0.82,
                        "safe_summary_tr": "Rakam dizisi telefon tuş takımıyla anlamlı bir kelimeye karşılık gelebilir.",
                        "explanation_tr": "Bu rakam dizisi telefon tuş takımında anlamlı bir kelime/isim karşılığına sahip olabilir.",
                    }
                    signals.append(signal)
                    internal_signals.append({**signal, "numeric_token": part.value, "possible_word": word, "position": index})

    has_year = any(part.type == "year" for part in parts)
    named_part = next((part for part in parts if part.type in {"word_or_name", "word_or_nickname", "short_token"}), None)
    if has_year and named_part:
        signal = {
            "type": "semantic_word_year_association",
            "token_masked": mask_token(named_part.value),
            "confidence": 0.62,
            "safe_summary_tr": "Anlamlı kelime/isim benzeri token yıl veya takım yılı benzeri sayı ile birlikte kullanılmış olabilir.",
            "explanation_tr": "Kelime/isim + yıl birleşimi kullanıcı için anlamlı bir çağrışım taşıyabilir.",
        }
        signals.append(signal)
        internal_signals.append({**signal, "token": named_part.value})

    t9_detected = any(signal["type"] == "t9_keypad_mapping" for signal in signals)
    abbreviation_detected = any(signal["type"] == "abbreviation" for signal in signals)
    word_year_detected = any(signal["type"] == "semantic_word_year_association" for signal in signals)
    confidence_total = sum(float(signal.get("confidence") or 0) for signal in signals)
    if t9_detected and abbreviation_detected:
        semantic_risk = "high"
    elif t9_detected or abbreviation_detected or word_year_detected or confidence_total >= 0.9:
        semantic_risk = "medium"
    else:
        semantic_risk = "low"

    output = {
        "enabled": True,
        "semantic_risk": semantic_risk,
        "signals": signals,
        "human_meaning_detected": semantic_risk in {"medium", "high"},
        "t9_mapping_detected": t9_detected,
        "abbreviation_detected": abbreviation_detected,
        "summary_tr": (
            "Parola rastgele görünse de insan anlamı taşıyan gizli patternler içeriyor olabilir."
            if semantic_risk in {"medium", "high"}
            else "Belirgin anlamsal pattern sinyali düşük görünüyor."
        ),
        "recommendation_tr": "Kişisel çağrışım, takım/platform kısaltması veya telefon tuş takımı dönüşümü yerine anlamdan uzak, benzersiz parola cümlesi kullan.",
        "privacy_note_tr": "Bu analiz olasılıksaldır; kesin kişisel veri çıkarımı yapmaz ve raw parola saklamaz.",
    }
    if include_internal:
        output["internal"] = {
            "parts": [{"value": part.value, "type": part.type, "separator_before": part.separator_before} for part in parts],
            "signals": internal_signals,
            "original": password,
        }
    return output


def has_semantic_pattern(analysis: dict) -> bool:
    semantic = analysis.get("semantic_password_intelligence") or {}
    return bool(semantic.get("human_meaning_detected"))


def generate_semantic_candidates(semantic_internal: dict, options: dict | None = None) -> Iterable[tuple[str, str]]:
    options = options or {}
    if options.get("semantic_pattern_attack_enabled") is False:
        return
    max_candidates = int(options.get("max_semantic_candidates") or 10_000)
    suffixes = SEMANTIC_SUFFIXES[: int(options.get("max_suffix_variants") or 6)]
    separators = SEMANTIC_SEPARATORS
    parts = [TokenPart(item["value"], item["type"], item.get("separator_before", "")) for item in semantic_internal.get("parts", [])]
    signals = semantic_internal.get("signals", [])
    mapped_words = [signal["possible_word"] for signal in signals if signal.get("type") == "t9_keypad_mapping" and signal.get("possible_word")]
    numeric_tokens = [signal["numeric_token"] for signal in signals if signal.get("type") == "t9_keypad_mapping" and signal.get("numeric_token")]
    abbreviations = [signal["token"] for signal in signals if signal.get("type") == "abbreviation" and signal.get("token")]
    count = 0

    bases: list[str] = []
    for abbr, number in itertools.product(abbreviations or [""], numeric_tokens or [""]):
        if abbr and number:
            bases.extend([f"{abbr}{number}", f"{number}{abbr}"])
            for sep in separators:
                if sep:
                    bases.extend([f"{abbr}{sep}{number}", f"{number}{sep}{abbr}"])
    for abbr, word in itertools.product(abbreviations or [""], mapped_words or [""]):
        if abbr and word:
            bases.extend([f"{abbr}{word}", f"{word}{abbr}"])
            for sep in separators:
                if sep:
                    bases.extend([f"{abbr}{sep}{word}", f"{word}{sep}{abbr}"])
        elif word:
            bases.append(word)
        elif abbr:
            bases.append(abbr)

    if not bases and parts:
        bases.append("".join(part.value for part in parts))

    for base in dedupe(bases):
        for variant in simple_case_variants(base):
            for suffix in suffixes:
                count += 1
                yield f"{variant}{suffix}", "semantic_pattern_attack"
                if count >= max_candidates:
                    return


def simple_case_variants(value: str) -> list[str]:
    if not value:
        return []
    return dedupe([value, value.lower(), value.upper(), value.capitalize()])


def dedupe(values: Iterable[str | None]) -> list[str]:
    seen = set()
    out: list[str] = []
    for value in values:
        if value and value not in seen:
            seen.add(value)
            out.append(value)
    return out
