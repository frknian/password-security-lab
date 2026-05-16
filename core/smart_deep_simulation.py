"""Deep local attack-chain simulation for Password Security Lab.

This module only generates local candidates and compares them with a local hash.
It does not perform login attempts, network brute force, or target external systems.
"""

from __future__ import annotations

import itertools
import time
from typing import Callable, Iterable

from core.candidate_generators import CandidateGenerator, priority_words
from core.hash_engine import HashEngine
from core.mask_engine import MaskEngine
from core.rule_engine import RuleConfig, RuleEngine
from core.semantic_password_intelligence import generate_semantic_candidates, has_semantic_pattern
from core.token_structure import generate_token_structure_candidates, has_token_structure


ProgressCallback = Callable[[dict], None]

DEEP_PROFILES = {"Deep Auto", "Deep Analysis+", "Deep Analysis"}

DEEP_SUFFIXES = [
    "1", "2", "3", "7", "9",
    "01", "07", "10", "11", "12", "13", "21", "22", "23", "24", "25", "26", "31", "42", "55", "69", "77", "99",
    "00", "000", "007", "111", "123", "124", "125", "126", "222", "321", "333", "456", "666", "777", "786", "888", "999",
    "1234", "12345", "1907", "2019", "2020", "2021", "2022", "2023", "2024", "2025", "2026",
    "123!", "123!!", "123?", "1234!", "2024!", "2025!", "2026!", "1907!",
    "01!", "07!", "!!", "!?", "!@", "!@#",
    "_123", "_1234", ".123", "-123",
    "abc", "xyz", "qwe", "asd",
]

DEEP_SYMBOLS = ["!", "!!", "?", "*", "_", ".", "@", "#", "-", "+", "$", "%", "^", "&", "~", "!@", "!@#", "!!!", "?!"]
PATTERN_WORDS = [
    "admin", "test", "password", "pass", "welcome", "login", "root", "user", "guest",
    "mehmet", "ahmet", "mustafa", "ali", "furkan", "ayse", "fatma", "deniz", "yildiz", "celik",
    "istanbul", "ankara", "izmir", "turkiye", "galatasaray", "fenerbahce", "besiktas",
    "summer", "winter", "spring", "love", "angel", "dragon", "master", "shadow",
    "qwerty", "asdf", "zxcv", "abc", "asd",
    "secret", "security", "server", "network", "computer",
    "super", "star", "king", "queen", "prince", "hero",
    "monday", "friday", "sunday", "january", "october",
]


def build_deep_attack_plan(password_analysis: dict, hash_algorithm: str, user_settings: dict | None = None) -> dict:
    user_settings = user_settings or {}
    profile = user_settings.get("deep_profile") or user_settings.get("profile") or "Deep Auto"
    if profile == "Deep Analysis":
        profile = "Deep Auto"
    max_attempts = int(user_settings.get("max_attempts") or (20_000_000 if profile == "Deep Analysis+" else 5_000_000))
    variant_budget = int(user_settings.get("variant_budget") or (100_000 if profile == "Deep Analysis+" else 25_000))
    mask_budget = int(user_settings.get("mask_budget") or (8_000_000 if profile == "Deep Analysis+" else 2_000_000))
    random_like = is_random_looking(password_analysis)
    chain = [
        "exact_pattern_replay",
        "token_structure_attack",
        "semantic_pattern_attack",
        "dictionary",
        "dictionary_rules",
        "hybrid_suffix",
        "mask_attack",
        "structure_based_bruteforce",
        "expanded_mutation",
        "benchmark_only",
    ]
    if random_like:
        chain = ["mask_attack", "structure_based_bruteforce", "benchmark_only"]
    elif not has_token_structure(password_analysis):
        chain = [stage for stage in chain if stage != "token_structure_attack"]
    if not has_semantic_pattern(password_analysis):
        chain = [stage for stage in chain if stage != "semantic_pattern_attack"]

    rules = {
        "suffixes": DEEP_SUFFIXES,
        "symbols": DEEP_SYMBOLS,
        "capitalization": ["lowercase", "UPPERCASE", "Capitalize", "toggle_first", "camel_like"],
        "leetspeak": ["a->@", "a->4", "e->3", "i->1", "i->!", "o->0", "s->$", "s->5", "t->7"],
        "max_variants_per_word": variant_budget,
    }
    masks = build_mask_variants(password_analysis)
    reason = deep_plan_reason(password_analysis, hash_algorithm, random_like)
    return {
        "profile": profile,
        "attack_chain": chain,
        "max_attempts": max_attempts,
        "variant_budget": variant_budget,
        "mask_budget": mask_budget,
        "rules": rules,
        "masks": masks,
        "reason": reason,
        "confidence": 0.86 if not random_like else 0.72,
        "depth_level": "very deep" if profile == "Deep Analysis+" else "deep",
        "random_looking": random_like,
        "safety": "local hash simulation only; no network or login brute force",
    }


def run_deep_attack_chain(
    target_hash: str,
    analysis: dict,
    algorithm: str,
    config: dict,
    progress_callback: ProgressCallback | None = None,
) -> tuple[dict, dict]:
    plan = build_deep_attack_plan(analysis, algorithm, config.get("deep_settings") or config.get("simulation_recommendation") or config)
    max_attempts = int(plan["max_attempts"])
    total_tested = 0
    started = time.perf_counter()
    stages: list[dict] = []
    found_password: str | None = None
    found_stage: str | None = None
    found_rule: str | None = None
    last_candidate = "-"

    for stage_name in plan["attack_chain"]:
        if total_tested >= max_attempts:
            break
        stage_budget = _stage_budget(stage_name, plan, max_attempts - total_tested)
        stage_started = time.perf_counter()
        stage_tested = 0
        stage_reason = why_stage(stage_name, analysis)
        stage_found = False

        if stage_name == "benchmark_only":
            stages.append(
                stage_row(
                    stage_name,
                    0,
                    False,
                    0.0,
                    stage_reason,
                    why_failed(stage_name, False, analysis, 0, plan),
                    None,
                )
            )
            continue

        for candidate, rule_name in stage_candidates(stage_name, config, analysis, plan, stage_budget):
            stage_tested += 1
            total_tested += 1
            last_candidate = candidate
            if HashEngine.verify(candidate, target_hash, algorithm):
                found_password = candidate
                found_stage = stage_name
                found_rule = rule_name
                stage_found = True
                break
            if progress_callback and total_tested % int(config.get("progress_every", 500)) == 0:
                progress_callback(
                    {
                        "event": "progress",
                        "mode": stage_name,
                        "attempts": stage_tested,
                        "total_attempts": total_tested,
                        "last_candidate": candidate,
                        "found": False,
                    }
                )
            if total_tested >= max_attempts:
                break

        elapsed = max(time.perf_counter() - stage_started, 0.000001)
        stages.append(
            stage_row(
                stage_name,
                stage_tested,
                stage_found,
                elapsed,
                stage_reason,
                why_failed(stage_name, stage_found, analysis, stage_tested, plan),
                found_rule if stage_found else None,
            )
        )
        if stage_found:
            break

    elapsed_total = max(time.perf_counter() - started, 0.000001)
    found = found_password is not None
    coverage = coverage_text(total_tested, analysis, plan)
    why = why_found_or_not(found, found_stage, analysis, total_tested, plan)
    result = {
        "found": found,
        "password": found_password,
        "attack_type": compatible_attack_type(found_stage, found),
        "algorithm": algorithm,
        "attempts": total_tested,
        "elapsed_seconds": elapsed_total,
        "speed_per_second": total_tested / elapsed_total,
        "reason": why,
        "analysis": analysis,
        "strategy_plan": {"source": "smart-deep-simulation", "plan": plan["attack_chain"], "profile": plan["profile"]},
        "strategy_source": "smart-deep-simulation",
        "metadata": {"last_candidate": last_candidate, "found_rule": found_rule},
    }
    deep_report = {
        "profile": plan["profile"],
        "attack_chain": plan["attack_chain"],
        "stages": stages,
        "total_tested": total_tested,
        "found": found,
        "found_stage": found_stage,
        "found_rule": found_rule,
        "total_elapsed_time": elapsed_total,
        "coverage": coverage,
        "why_found_or_not": why,
        "depth_level": plan["depth_level"],
        "attempt_budget": max_attempts,
        "variant_budget": plan["variant_budget"],
        "mask_budget": plan["mask_budget"],
        "masks": plan["masks"],
        "rules": plan["rules"],
        "educational_insight": (
            "Bulunamaması parolanın kesin güvenli olduğu anlamına gelmez; sadece seçilen local simülasyon sınırları içinde bulunamadığını gösterir."
        ),
        "plan_reason": plan["reason"],
    }
    return result, deep_report


def stage_candidates(stage_name: str, config: dict, analysis: dict, plan: dict, limit: int) -> Iterable[tuple[str, str]]:
    if stage_name == "exact_pattern_replay":
        yield from exact_pattern_replay_candidates(config, analysis, limit)
        return
    if stage_name == "token_structure_attack":
        token_internal = config.get("token_structure_internal") or {}
        options = config.get("token_structure_settings") or {}
        if options.get("enabled") is False:
            return
        options.setdefault("max_token_structure_candidates", limit)
        yield from generate_token_structure_candidates(token_internal, options)
        return
    if stage_name == "semantic_pattern_attack":
        semantic_internal = config.get("semantic_pattern_internal") or {}
        options = config.get("semantic_settings") or {}
        if options.get("enabled") is False or options.get("semantic_pattern_attack_enabled") is False:
            return
        options.setdefault("max_semantic_candidates", limit)
        yield from generate_semantic_candidates(semantic_internal, options)
        return
    if stage_name == "dictionary":
        yield from tagged(CandidateGenerator().generate("dictionary", config, analysis), "dictionary", limit)
        return
    if stage_name == "dictionary_rules":
        yield from tagged(CandidateGenerator().generate("rule_based", with_deep_rule_config(config, plan), analysis), "rule_engine", limit)
        return
    if stage_name == "hybrid_suffix":
        yield from tagged(CandidateGenerator().generate("hybrid", with_deep_rule_config(config, plan), analysis), "hybrid_rules", limit)
        return
    if stage_name in {"mask_attack", "structure_based_bruteforce"}:
        word_tokens = candidate_words(config, analysis)[:500]
        mask_engine = MaskEngine()
        tested = 0
        for mask in plan.get("masks", []):
            per_mask = max(1, min(limit - tested, int(plan.get("mask_budget", limit)) // max(len(plan.get("masks", [])), 1)))
            for candidate in mask_engine.generate(mask, per_mask, word_tokens=word_tokens):
                tested += 1
                yield candidate, f"mask:{mask}"
                if tested >= limit:
                    return
        return
    if stage_name == "expanded_mutation":
        expanded_config = with_deep_rule_config(config, plan)
        expanded_config["rule_config"].max_variants_per_word = min(int(plan.get("variant_budget", 5000)), 25_000)
        yield from tagged(CandidateGenerator().generate("rule_based", expanded_config, analysis), "expanded_mutation", limit)


def exact_pattern_replay_candidates(config: dict, analysis: dict, limit: int) -> Iterable[tuple[str, str]]:
    bases = candidate_words(config, analysis)
    suffixes = suffixes_from_analysis(analysis)
    symbols = symbols_from_analysis(analysis)
    count = 0
    for base in bases:
        base_forms = [base, base.lower(), base.upper(), base.capitalize()]
        if len(base) > 1:
            base_forms.append(base[:1].swapcase() + base[1:])
        for form in dedupe(base_forms):
            for suffix in suffixes:
                for symbol in symbols:
                    candidate = f"{form}{suffix}{symbol}"
                    count += 1
                    yield candidate, "exact_pattern_replay"
                    if count >= limit:
                        return


def candidate_words(config: dict, analysis: dict) -> list[str]:
    words = []
    for word in [*(analysis.get("dictionary_matches") or []), *priority_words(config, analysis), *PATTERN_WORDS]:
        clean = str(word).strip()
        if clean and clean not in words:
            words.append(clean)
    return words[:2000]


def suffixes_from_analysis(analysis: dict) -> list[str]:
    suffixes = []
    if analysis.get("year_detected"):
        suffixes.append(str(analysis["year_detected"]))
    pattern = analysis.get("pattern", "")
    if "number" in pattern or "suffix" in pattern or analysis.get("dictionary_matches"):
        suffixes.extend(["123", "1234", "01", "07", "1907", "2024", "2025", "2026", "321"])
    suffixes.extend(["", "1", "12", "00", "000", "111", "999"])
    return dedupe(suffixes)


def symbols_from_analysis(analysis: dict) -> list[str]:
    if "symbol" in set(analysis.get("charsets") or []):
        return ["!", "?", "*", "_", ".", "@", "#", "-", "+", ""]
    return ["", "!", "?", "_"]


def build_mask_variants(analysis: dict) -> list[str]:
    detected = str(analysis.get("structure_mask") or "")
    masks = []
    if detected:
        masks.append(detected)
        if detected.endswith("?s"):
            masks.append(detected[:-2])
        masks.append(detected + "?d")
        if detected.startswith("?u"):
            masks.append("?l" + detected[2:])
    pattern = analysis.get("pattern")
    if pattern in {"name+number", "word+number", "name+year", "word+year"} or analysis.get("dictionary_matches"):
        digit_count = 4 if analysis.get("year_detected") else 3
        masks.append("?w" + "?d" * digit_count)
        masks.append("?w" + "?d" * digit_count + "?s")
    if not masks:
        masks.append("?l?l?l?d?d")
    return dedupe(masks)[:8]


def with_deep_rule_config(config: dict, plan: dict) -> dict:
    deep = dict(config)
    rule_data = plan.get("rules", {})
    deep["rule_config"] = RuleConfig(
        suffixes=list(rule_data.get("suffixes") or DEEP_SUFFIXES),
        symbols=list(rule_data.get("symbols") or DEEP_SYMBOLS),
        years=["2019", "2020", "2021", "2022", "2023", "2024", "2025", "2026", "1907", "1905", "1903"],
        max_variants_per_word=int(rule_data.get("max_variants_per_word", 25_000)),
        combinational_limit=int(rule_data.get("max_variants_per_word", 25_000)),
    )
    return deep


def tagged(candidates: Iterable[str], tag: str, limit: int) -> Iterable[tuple[str, str]]:
    for index, candidate in enumerate(candidates, start=1):
        if index > limit:
            return
        yield candidate, tag


def _stage_budget(stage_name: str, plan: dict, remaining: int) -> int:
    weights = {
        "exact_pattern_replay": 0.08,
        "token_structure_attack": 0.20,
        "semantic_pattern_attack": 0.15,
        "dictionary": 0.10,
        "dictionary_rules": 0.25,
        "hybrid_suffix": 0.25,
        "mask_attack": 0.30,
        "structure_based_bruteforce": 0.25,
        "expanded_mutation": 0.30,
    }
    return max(5_000, min(remaining, int(plan["max_attempts"] * weights.get(stage_name, 0.1))))


def stage_row(name: str, tested: int, found: bool, elapsed: float, why_used: str, outcome: str, rule: str | None) -> dict:
    return {
        "name": name,
        "tested": tested,
        "found": found,
        "elapsed_time": elapsed,
        "why_this_stage_was_used": why_used,
        "why_it_failed_or_succeeded": outcome,
        "rule_or_mask": rule,
    }


def why_stage(stage_name: str, analysis: dict) -> str:
    mapping = {
        "semantic_pattern_attack": "Parolada T9/telefon tuş takımı veya kısaltma gibi anlamsal sinyaller olabileceği için sınırlı semantic adaylar üretildi.",
        "exact_pattern_replay": "Parolanın görünen insan kalıbına benzeyen adayları önce denemek için kullanıldı.",
        "token_structure_attack": "Parola tokenlara ayrıldı ve tespit edilen semantic structure üzerinden hedefli adaylar üretildi.",
        "dictionary": "Yaygın kelime ve isim tokenları düşük maliyetli ilk kontroldür.",
        "dictionary_rules": "Sözlük kelimelerine büyük harf, yıl, sayı, sembol ve leetspeak varyasyonları uygulandı.",
        "hybrid_suffix": "Kelime/isim + suffix kalıbı gerçek parolalarda sık görüldüğü için denendi.",
        "mask_attack": "Parolanın karakter dizilimi maskeye çevrilebildiği için hedefli mask araması yapıldı.",
        "structure_based_bruteforce": "Full brute force yerine aynı karakter düzenindeki adaylara odaklandı.",
        "expanded_mutation": "Önceki aşamalar sonuç vermeyince daha geniş mutation bütçesi denendi.",
        "benchmark_only": "Arama alanı çok büyük olduğunda teorik süre ve coverage açıklaması üretildi.",
    }
    return mapping.get(stage_name, "Bu aşama local lab attack chain içinde güvenli simülasyon amacıyla kullanıldı.")


def why_failed(stage_name: str, found: bool, analysis: dict, tested: int, plan: dict) -> str:
    if stage_name == "semantic_pattern_attack" and not found:
        return "Semantic pattern stage bütçesi içinde eşleşme bulunamadı; bu sinyaller olasılıksal olarak rapora eklendi."
    if found:
        return f"Bu aşamada aday üretimi hedef hash ile eşleşti; parola {tested} aday içinde bulundu."
    if stage_name == "dictionary":
        return "Doğrudan sözlük adayı hedef hash ile eşleşmedi."
    if stage_name == "token_structure_attack":
        return "Token structure stage bütçesi içinde eşleşme bulunamadı; sonraki aşamaya geçildi."
    if stage_name in {"mask_attack", "structure_based_bruteforce"}:
        return "Seçilen maskeler ve deneme bütçesi içinde eşleşme bulunamadı."
    if stage_name == "benchmark_only":
        return "Bu aşama kırma denemesi yapmaz; teorik risk ve arama alanını açıklar."
    return "Bu aşamanın adayları seçilen deneme sınırı içinde hedef hash ile eşleşmedi."


def why_found_or_not(found: bool, found_stage: str | None, analysis: dict, total_tested: int, plan: dict) -> str:
    if found:
        if found_stage == "token_structure_attack":
            return "Parola token_structure_attack aşamasında bulundu çünkü word + year/number + word gibi tahmin edilebilir bir token yapısı aday üretiminde yeniden oluşturulabildi."
        if found_stage == "semantic_pattern_attack":
            return "Parola semantic_pattern_attack aşamasında bulundu çünkü rastgele görünen yapı içinde T9/kısaltma gibi insan anlamı taşıyabilecek sinyaller aday üretiminde yeniden oluşturulabildi."
        return f"Parola {found_stage} aşamasında bulundu çünkü analiz edilen insan kalıbı aday üretiminde yeniden oluşturulabildi."
    if is_random_looking(analysis):
        return "Parola simülasyon limitleri içinde bulunamadı çünkü sözlük/insan kalıbı içermiyor, rastgele görünüyor ve arama alanı çok büyük."
    return f"Parola bulunamadı çünkü {total_tested} aday denendi ancak seçilen pattern, wordlist veya mutation bütçesi parolayı kapsamamış olabilir."


def coverage_text(total_tested: int, analysis: dict, plan: dict) -> str:
    masks = plan.get("masks") or []
    engine = MaskEngine()
    words = analysis.get("dictionary_matches") or PATTERN_WORDS
    total = 0
    for mask in masks:
        try:
            total += engine.keyspace(mask, word_tokens=words)
        except ValueError:
            continue
    if total <= 0:
        return "Arama alanı teorik olarak hesaplanamadı."
    percent = min(total_tested / total, 1.0) * 100
    return f"{percent:.10f}% ({total_tested} / yaklaşık {total})"


def is_random_looking(analysis: dict) -> bool:
    return (
        not analysis.get("dictionary_matches")
        and not analysis.get("year_detected")
        and analysis.get("pattern") == "random"
        and float(analysis.get("entropy_bits") or 0) >= 55
        and len(analysis.get("charsets") or []) >= 3
    )


def deep_plan_reason(analysis: dict, algorithm: str, random_like: bool) -> str:
    if random_like:
        return f"{algorithm} için parola rastgele görünüyor; zincir teorik benchmark ve sınırlı yapı aramasına ağırlık verir."
    if analysis.get("dictionary_matches"):
        return "Sözlük/isim tokenı bulundu; zincir pattern replay, rule-based ve hybrid aşamalarını öne alır."
    if analysis.get("structure_mask"):
        return "Karakter yapısı çıkarılabildi; zincir mask ve structure-based brute force aşamalarını kullanır."
    return "Belirgin tek bir kalıp yok; zincir birden fazla local simülasyon aşamasını sırayla dener."


def dedupe(values: Iterable[str]) -> list[str]:
    seen = set()
    out = []
    for value in values:
        if value and value not in seen:
            seen.add(value)
            out.append(value)
    return out


def compatible_attack_type(found_stage: str | None, found: bool) -> str:
    if not found:
        return "benchmark"
    if found_stage in {"mask_attack", "structure_based_bruteforce"}:
        return "mask"
    if found_stage == "dictionary":
        return "dictionary"
    return "hybrid"
