"""Background-safe attack simulation service.

This service performs only local candidate generation and hash comparison. It
does not send requests to login systems or external targets.
"""

from __future__ import annotations

import time
from typing import Iterable

from core.smart_deep_simulation import build_deep_attack_plan, stage_candidates
from core.target_engine import TargetEngine
from core.token_structure import analyze_token_structure
from core.semantic_password_intelligence import analyze_semantic_password
from backend.jobs.job_models import JobContext
from backend.services.candidate_generators import generate_candidates
from backend.services.hash_storage_simulator import simulate_storage
from backend.services.learning_events import learning_insight_for_pattern, log_learning_event
from backend.services.password_analyzer import analyze_input
from backend.services.policy_checker import check_policy
from backend.services.persistence_service import persist_analysis_result
from backend.services.product_modules import calculate_attack_budget, safe_audit_log, scenario_defaults
from backend.services.report_builder import REPORT_STORE, build_report
from backend.services.rule_engine import build_rule_config
from backend.utils.hashing import verify_candidate
from backend.utils.safety import safety_metadata
from backend.utils.validators import adaptive_attempt_settings, validate_mask


MODE_CHAIN = ["dictionary", "rule_based", "hybrid", "mask", "brute_force"]


def run_simulation_job(request: dict, context: JobContext) -> None:
    profile = request.get("simulation_profile") or "Deep Auto"
    algorithm = request.get("algorithm", "sha256")
    adaptive = request.get("simulation_performance_budget") or adaptive_attempt_settings(
        request.get("requested_max_attempts") or request.get("max_attempts"),
        profile,
        algorithm,
        request.get("analysis"),
        request.get("max_seconds"),
    )
    max_attempts = min(int(request.get("max_attempts") or adaptive["max_attempts"]), adaptive["max_attempts"])
    hash_limit_notice = request.get("hash_limit_notice") or adaptive["reason"]
    context.update(max_attempts=max_attempts, stage="preparing")

    manual_mask = request.get("manual_mask") or ""
    if manual_mask:
        mask_check = validate_mask(manual_mask)
        if not mask_check["valid"]:
            raise ValueError(mask_check["message"])

    input_value = request["input_value"]
    input_type = request.get("input_type", "password")
    target = TargetEngine.prepare(input_value, input_type, algorithm).to_dict()
    analysis = request.get("analysis") or analyze_input(
        input_value,
        input_type,
        algorithm,
        request.get("wordlist_words") or [],
        request.get("words") or [],
        simulation_profile=profile,
    )["analysis"]
    config = build_runtime_config(request, analysis, max_attempts)
    if target.get("plain_password"):
        config["token_structure_internal"] = analyze_token_structure(target["plain_password"], include_internal=True)
        config["semantic_pattern_internal"] = analyze_semantic_password(target["plain_password"], include_internal=True).get("internal", {})
        config["forbidden_candidates"] = {target["plain_password"]}
    if hash_limit_notice and not config.get("hash_limit_notice"):
        config["hash_limit_notice"] = hash_limit_notice
    config["requested_max_attempts"] = request.get("requested_max_attempts") or adaptive["requested_attempts"]
    config["algorithm_speed_class"] = request.get("algorithm_speed_class") or adaptive["algorithm_speed_class"]
    config["simulation_performance_budget"] = adaptive
    target_hash = target["target_hash"]
    algorithm = target["algorithm"]

    started = time.perf_counter()
    if request.get("deep_simulation_enabled") or profile in {"Deep Auto", "Deep Analysis", "Deep Analysis+"}:
        result, deep_report = run_deep_chain(target_hash, algorithm, analysis, config, context, started)
    else:
        result, deep_report = run_mode_chain(target_hash, algorithm, analysis, config, context, started)

    policy = check_policy(analysis, request.get("policy"))
    storage = simulate_storage(analysis, algorithm, int(config.get("threads", 4)))
    if result.get("metadata", {}).get("cancelled") or context.is_cancelled():
        result.setdefault("metadata", {})["cancelled"] = True
        deep_report["cancelled"] = True
        deep_report.setdefault("why_found_or_not", result.get("reason"))

    report = build_report(analysis, result, target, config, policy=policy, storage=storage, deep_report=deep_report)
    pattern_insight = learning_insight_for_pattern(analysis.get("pattern"))
    if pattern_insight.get("available"):
        report["pattern_learning_insight"] = {
            **pattern_insight,
            "explanation": "Bu parola yapısı, insan alışkanlıklarına benzediği için tahmin edilebilir kabul edilir.",
        }
    report["safety"] = safety_metadata()
    report_id = REPORT_STORE.save(report, result)
    report["analysis_id"] = report_id
    persistence = persist_analysis_result(analysis, result, report, {**config, "algorithm": algorithm})
    if not persistence.get("stored"):
        report["database_warning"] = "Analiz metadata veritabanina kaydedilemedi; analiz sonucu etkilenmedi."
    else:
        report["database_metadata"] = persistence
    try:
        log_learning_event(analysis, result, report, config, policy)
    except Exception:
        report["learning_log_warning"] = "Local learning event kaydedilemedi; analiz sonucu etkilenmedi."
    try:
        safe_audit_log("simulation_completed", {"analysis_id": report_id, "result_type": report.get("result_type"), "selected_algorithm": algorithm, "simulation_profile": profile, "success": True})
    except Exception:
        report["audit_log_warning"] = "Audit event kaydedilemedi; analiz sonucu etkilenmedi."
    final_status = "cancelled" if result.get("metadata", {}).get("cancelled") else "completed"
    final_stage = "cancelled" if final_status == "cancelled" else "completed"
    context.update(
        status=final_status,
        stage=final_stage,
        tested=int(result.get("attempts") or context.state.tested),
        result=result,
        report_id=report_id,
        found=bool(result.get("found")),
    )


def build_runtime_config(request: dict, analysis: dict, max_attempts: int) -> dict:
    recommendation = request.get("simulation_recommendation") or {}
    rule_settings = request.get("rule_config") or recommendation
    realistic = request.get("realistic") or {}
    selected_mode = request.get("selected_attack_mode") or recommendation.get("attack_mode") or "auto"
    auto_mask_enabled = bool(request.get("auto_mask_enabled", True))
    manual_mask = request.get("manual_mask") or recommendation.get("manual_mask", "")
    auto_mask = analysis.get("auto_mask") or analysis.get("structure_mask", "")
    selected_mask = auto_mask if auto_mask_enabled else manual_mask
    return {
        "selected_attack_mode": selected_mode,
        "max_attempts": max_attempts,
        "threads": int(request.get("threads", recommendation.get("threads", 4)) or 4),
        "words": [*(request.get("words") or []), *(request.get("wordlist_words") or [])],
        "auto_mask_enabled": auto_mask_enabled,
        "auto_mask": auto_mask,
        "manual_mask": manual_mask,
        "mask": selected_mask or auto_mask or manual_mask,
        "hybrid_mask": request.get("hybrid_mask") or recommendation.get("hybrid_mask", ""),
        "rule_config": build_rule_config(rule_settings),
        "progress_every": max(int(request.get("progress_every", 500) or 500), 1),
        "max_seconds": int(request.get("max_seconds") or 0),
        "rate_limit_per_second": float(realistic.get("rate_limit_per_second", realistic.get("rate_limit", 0)) or 0),
        "account_lock_after": int(realistic.get("account_lock_after", 0) or 0),
        "lockout_seconds": float(realistic.get("lockout_seconds", realistic.get("lockout_delay_seconds", 0)) or 0),
        "captcha_every": int(realistic.get("captcha_every", realistic.get("captcha_every_n_attempts", 0)) or 0),
        "captcha_delay": float(realistic.get("captcha_delay", realistic.get("captcha_delay_seconds", 0)) or 0),
        "simulation_recommendation": recommendation,
        "hash_limit_notice": request.get("hash_limit_notice"),
        "requested_max_attempts": request.get("requested_max_attempts") or request.get("max_attempts"),
        "algorithm_speed_class": request.get("algorithm_speed_class"),
        "simulation_performance_budget": request.get("simulation_performance_budget") or {},
        "selected_scenario": request.get("scenario") or "personal_review",
        "scenario": scenario_defaults(request.get("scenario") or "personal_review"),
        "attack_budget": calculate_attack_budget(analysis, request.get("algorithm", "sha256"), request.get("scenario") or "personal_review", {"max_attempts": max_attempts, "profile": request.get("simulation_profile")}),
        "attack_surface": realistic.get("attack_surface", "offline"),
        "deep_settings": {
            "profile": request.get("simulation_profile"),
            "max_attempts": max_attempts,
            "variant_budget": int(request.get("variant_budget", 5000) or 5000),
            "mask_budget": int(request.get("mask_budget", 500_000) or 500_000),
        },
        "token_structure_settings": {
            **(request.get("token_structure_settings") or {}),
            "enabled": bool((request.get("token_structure_settings") or {}).get("enabled", True)),
            "max_token_structure_candidates": int((request.get("token_structure_settings") or {}).get("max_token_structure_candidates", 50_000) or 50_000),
        },
        "semantic_settings": {
            **(request.get("semantic_settings") or {}),
            "enabled": bool((request.get("semantic_settings") or {}).get("enabled", True)),
            "t9_detection": bool((request.get("semantic_settings") or {}).get("t9_detection", True)),
            "abbreviation_detection": bool((request.get("semantic_settings") or {}).get("abbreviation_detection", True)),
            "semantic_pattern_attack_enabled": bool((request.get("semantic_settings") or {}).get("semantic_pattern_attack_enabled", True)),
            "max_semantic_candidates": int((request.get("semantic_settings") or {}).get("max_semantic_candidates", 10_000) or 10_000),
            "confidence_threshold": float((request.get("semantic_settings") or {}).get("confidence_threshold", 0.55) or 0.55),
        },
    }


def time_budget_exceeded(config: dict, started: float) -> bool:
    max_seconds = int(config.get("max_seconds") or 0)
    return bool(max_seconds and time.perf_counter() - started >= max_seconds)


def stop_reason_for_budget(config: dict) -> str:
    speed_class = config.get("algorithm_speed_class")
    if speed_class == "slow_password_hash":
        return "slow_hash_sample_limit_reached"
    return "max_seconds_reached"


def run_mode_chain(
    target_hash: str,
    algorithm: str,
    analysis: dict,
    config: dict,
    context: JobContext,
    started: float,
) -> tuple[dict, dict]:
    selected = config.get("selected_attack_mode", "auto")
    chain = MODE_CHAIN if selected == "auto" else [selected]
    total_tested = 0
    stages = []
    found_password = None
    found_stage = None
    stop_reason = None

    for mode in chain:
        if context.is_cancelled():
            return cancelled_result(algorithm, total_tested, started), cancelled_deep_report(stages, total_tested, config)
        if time_budget_exceeded(config, started):
            stop_reason = stop_reason_for_budget(config)
            break
        remaining = int(config["max_attempts"]) - total_tested
        if remaining <= 0:
            stop_reason = "max_attempts_reached"
            break
        context.update(stage=mode)
        stage_started = time.perf_counter()
        stage_tested, found_password = run_candidate_loop(
            mode,
            generate_candidates(mode, {**config, "max_attempts": remaining}, analysis),
            target_hash,
            algorithm,
            context,
            total_tested,
            int(config["max_attempts"]),
            started,
            config,
        )
        total_tested += stage_tested
        stage_found = found_password is not None
        stages.append(
            {
                "name": mode,
                "tested": stage_tested,
                "found": stage_found,
                "elapsed_time": max(time.perf_counter() - stage_started, 0.000001),
                "why_this_stage_was_used": stage_reason(mode, analysis),
                "why_it_failed_or_succeeded": stage_outcome(mode, stage_found, stage_tested),
            }
        )
        if stage_found:
            found_stage = mode
            stop_reason = "found"
            break

    elapsed = max(time.perf_counter() - started, 0.000001)
    found = found_password is not None
    if not stop_reason:
        stop_reason = "found" if found else "max_attempts_reached"
    if stop_reason == "max_attempts_reached" and config.get("algorithm_speed_class") == "slow_password_hash" and not found:
        stop_reason = "slow_hash_sample_limit_reached"
    result = {
        "found": found,
        "password": found_password,
        "attack_type": found_stage or selected,
        "algorithm": algorithm,
        "attempts": total_tested,
        "elapsed_seconds": elapsed,
        "speed_per_second": total_tested / elapsed,
        "reason": why_found_or_not(found, found_stage, total_tested, config["max_attempts"], analysis, stop_reason),
        "analysis": analysis,
        "metadata": {"safety": "local hash simulation only; no network brute force", "stop_reason": stop_reason},
    }
    return result, {
        "profile": config.get("deep_settings", {}).get("profile") or "Background Simulation",
        "attack_chain": chain,
        "stages": stages,
        "total_tested": total_tested,
        "found": found,
        "found_stage": found_stage,
        "why_found_or_not": result["reason"],
        "stop_reason": stop_reason,
        "depth_level": "balanced",
        "attempt_budget": config["max_attempts"],
    }


def run_deep_chain(
    target_hash: str,
    algorithm: str,
    analysis: dict,
    config: dict,
    context: JobContext,
    started: float,
) -> tuple[dict, dict]:
    plan = build_deep_attack_plan(analysis, algorithm, config.get("deep_settings") or config)
    max_attempts = int(config["max_attempts"])
    total_tested = 0
    stages = []
    found_password = None
    found_stage = None
    found_rule = None
    stop_reason = None

    for stage_name in plan["attack_chain"]:
        if context.is_cancelled():
            return cancelled_result(algorithm, total_tested, started), cancelled_deep_report(stages, total_tested, config)
        if time_budget_exceeded(config, started):
            stop_reason = stop_reason_for_budget(config)
            break
        remaining = max_attempts - total_tested
        if remaining <= 0:
            stop_reason = "max_attempts_reached"
            break
        stage_budget = min(remaining, max(1, max_attempts // max(len(plan["attack_chain"]), 1)))
        context.update(stage=stage_name)
        stage_started = time.perf_counter()
        stage_tested = 0
        stage_found = False
        if stage_name != "benchmark_only":
            for candidate, rule_name in stage_candidates(stage_name, config, analysis, plan, stage_budget):
                if context.is_cancelled():
                    break
                if time_budget_exceeded(config, started):
                    stop_reason = stop_reason_for_budget(config)
                    break
                stage_tested += 1
                total_tested += 1
                if total_tested % int(config.get("progress_every", 500)) == 0:
                    context.update(
                        tested=total_tested,
                        current_candidate_sample=safe_sample(candidate),
                        candidates_per_second=total_tested / max(time.perf_counter() - started, 0.000001),
                    )
                if candidate in set(config.get("forbidden_candidates") or []) and rule_name == "exact_pattern_replay":
                    continue
                if verify_candidate(candidate, target_hash, algorithm):
                    found_password = candidate
                    found_stage = stage_name
                    found_rule = rule_name
                    stage_found = True
                    stop_reason = "found"
                    break
                if total_tested >= max_attempts:
                    stop_reason = "max_attempts_reached"
                    break
        stages.append(
            {
                "name": stage_name,
                "tested": stage_tested,
                "found": stage_found,
                "elapsed_time": max(time.perf_counter() - stage_started, 0.000001),
                "why_this_stage_was_used": stage_reason(stage_name, analysis),
                "why_it_failed_or_succeeded": stage_outcome(stage_name, stage_found, stage_tested),
                "found_rule": found_rule if stage_found else None,
            }
        )
        if stage_found:
            break
        if stop_reason in {"max_seconds_reached", "slow_hash_sample_limit_reached"}:
            break

    elapsed = max(time.perf_counter() - started, 0.000001)
    found = found_password is not None
    if not stop_reason:
        stop_reason = "found" if found else "max_attempts_reached"
    if stop_reason == "max_attempts_reached" and config.get("algorithm_speed_class") == "slow_password_hash" and not found:
        stop_reason = "slow_hash_sample_limit_reached"
    result = {
        "found": found,
        "password": found_password,
        "attack_type": "hybrid" if found else "deep_chain",
        "algorithm": algorithm,
        "attempts": total_tested,
        "elapsed_seconds": elapsed,
        "speed_per_second": total_tested / elapsed,
        "reason": why_found_or_not(found, found_stage, total_tested, max_attempts, analysis, stop_reason),
        "analysis": analysis,
        "metadata": {"found_stage": found_stage, "found_rule": found_rule, "stop_reason": stop_reason, "safety": "local hash simulation only"},
    }
    deep_report = {
        "profile": plan["profile"],
        "attack_chain": plan["attack_chain"],
        "stages": stages,
        "total_tested": total_tested,
        "found": found,
        "found_stage": found_stage,
        "found_rule": found_rule,
        "total_elapsed_time": elapsed,
        "coverage": f"{total_tested}/{max_attempts} attempt budget",
        "why_found_or_not": result["reason"],
        "stop_reason": stop_reason,
        "depth_level": plan["depth_level"],
        "attempt_budget": max_attempts,
        "variant_budget": plan["variant_budget"],
        "mask_budget": plan["mask_budget"],
        "masks": plan["masks"],
        "rules": plan["rules"],
        "educational_insight": "Bulunamadı sonucu kesin güvenli demek değildir; seçilen local simülasyon sınırı içinde bulunamadığını gösterir.",
        "plan_reason": plan["reason"],
    }
    return result, deep_report


def run_candidate_loop(
    mode: str,
    candidates: Iterable[str],
    target_hash: str,
    algorithm: str,
    context: JobContext,
    already_tested: int,
    max_attempts: int,
    started: float,
    config: dict | None = None,
) -> tuple[int, str | None]:
    tested = 0
    for candidate in candidates:
        if context.is_cancelled() or already_tested + tested >= max_attempts:
            break
        if config and time_budget_exceeded(config, started):
            break
        tested += 1
        if candidate in set((config or {}).get("forbidden_candidates") or []):
            continue
        if verify_candidate(candidate, target_hash, algorithm):
            context.update(tested=already_tested + tested, stage=mode, current_candidate_sample=safe_sample(candidate), found=True)
            return tested, candidate
        if tested % max(int(context.state.max_attempts / 200), 1) == 0 or tested % 500 == 0:
            elapsed = max(time.perf_counter() - started, 0.000001)
            context.update(
                tested=already_tested + tested,
                stage=mode,
                current_candidate_sample=safe_sample(candidate),
                candidates_per_second=(already_tested + tested) / elapsed,
            )
    context.update(tested=already_tested + tested)
    return tested, None


def safe_sample(candidate: str | None) -> str | None:
    if not candidate:
        return None
    if len(candidate) <= 2:
        return "*" * len(candidate)
    return f"{candidate[:2]}{'*' * min(len(candidate) - 2, 8)}"


def stage_reason(stage: str, analysis: dict) -> str:
    if stage == "semantic_pattern_attack":
        return "T9/telefon tuş takımı veya kısaltma gibi anlamsal sinyaller olabileceği için sınırlı semantic adaylar üretildi."
    if stage == "token_structure_attack":
        return "Parola tokenlara ayrıldı ve tespit edilen semantic structure üzerinden hedefli adaylar üretildi."
    if stage in {"hybrid", "rule_based", "dictionary_rules", "hybrid_suffix"}:
        return "Kelime/isim + sayı/yıl/sembol gibi insan kalıplarını açıklamak için kullanıldı."
    if stage in {"mask", "mask_attack", "structure_based_bruteforce"}:
        return "Parolanın karakter yapısından çıkarılan maskeye göre arama alanı daraltıldı."
    if stage == "dictionary":
        return "Yaygın ve profil tabanlı kelimeler önce denenir."
    return f"{analysis.get('pattern', 'unknown')} pattern'i için attack chain aşaması."


def stage_outcome(stage: str, found: bool, tested: int) -> str:
    if found:
        return f"{stage} aşamasında {tested} aday içinde eşleşme bulundu."
    return f"{stage} aşamasında {tested} aday denendi ancak eşleşme bulunamadı."


def why_found_or_not(found: bool, found_stage: str | None, tested: int, max_attempts: int, analysis: dict | None = None) -> str:
    if found:
        if found_stage == "semantic_pattern_attack":
            return "Parola semantic_pattern_attack aşamasında bulundu; rastgele görünen yapı içinde T9/kısaltma gibi insan anlamı taşıyabilecek sinyaller local aday üretiminde eşleşti."
        if found_stage == "token_structure_attack":
            return "Parola token_structure_attack aşamasında bulundu; word/year/token yapısı local aday üretiminde eşleşti."
        return f"Parola {found_stage} aşamasında bulundu; yapı seçilen aday üretimiyle eşleşti."
    if analysis and analysis.get("random_looking"):
        return (
            "Bu parola seçilen simülasyon sınırları içinde bulunamadı. Bu, kesin güvenli olduğu anlamına gelmez; "
            "yalnızca mevcut deneme bütçesinde eşleşme bulunamadığını gösterir."
        )
    return (
        f"Parola {tested} aday içinde bulunamadı. Bu sonuç kesin güvenli demek değildir; "
        f"simülasyon {max_attempts} deneme limiti ve seçilen aday kapsamıyla sınırlıdır."
    )


def why_found_or_not(
    found: bool,
    found_stage: str | None,
    tested: int,
    max_attempts: int,
    analysis: dict | None = None,
    stop_reason: str | None = None,
) -> str:
    if found:
        if found_stage == "semantic_pattern_attack":
            return "Parola semantic_pattern_attack aşamasında bulundu; rastgele görünen yapı içinde T9/kısaltma gibi insan anlamı taşıyabilecek sinyaller local aday üretiminde eşleşti."
        if found_stage == "token_structure_attack":
            return "Parola token_structure_attack aşamasında bulundu; word/year/token yapısı local aday üretiminde eşleşti."
        return f"Parola {found_stage} aşamasında bulundu; yapı seçilen aday üretimiyle eşleşti."
    if stop_reason == "slow_hash_sample_limit_reached":
        return (
            "Bu algoritma yavaş olduğu için canlı örnek simülasyon kontrollü şekilde durduruldu ve büyük arama alanı "
            "teorik dayanıklılık analiziyle değerlendirildi. Bulunamadı sonucu kesin güvenli anlamına gelmez."
        )
    if stop_reason == "max_seconds_reached":
        return (
            "Canlı simülasyon süre bütçesi tamamlandığı için durduruldu. Bu sonuç yalnızca seçilen canlı simülasyon "
            "bütçesi içinde eşleşme bulunamadığını gösterir."
        )
    if analysis and analysis.get("random_looking"):
        return (
            "Bu parola seçilen simülasyon sınırları içinde bulunamadı. Bu, kesin güvenli olduğu anlamına gelmez; "
            "yalnızca mevcut deneme bütçesinde eşleşme bulunamadığını gösterir."
        )
    return (
        f"Parola {tested} aday içinde bulunamadı. Bu sonuç kesin güvenli demek değildir; "
        f"simülasyon {max_attempts} deneme limiti ve seçilen aday kapsamıyla sınırlıdır."
    )


def cancelled_result(algorithm: str, tested: int, started: float) -> dict:
    elapsed = max(time.perf_counter() - started, 0.000001)
    return {
        "found": False,
        "password": None,
        "attack_type": "cancelled",
        "algorithm": algorithm,
        "attempts": tested,
        "elapsed_seconds": elapsed,
        "speed_per_second": tested / elapsed,
        "reason": "Simülasyon kullanıcı tarafından iptal edildi. Rapor, yalnızca iptal anına kadar denenmiş adayları kapsar.",
        "metadata": {"cancelled": True},
    }


def cancelled_deep_report(stages: list[dict], tested: int, config: dict) -> dict:
    max_attempts = int(config.get("max_attempts") or 0)
    return {
        "profile": config.get("deep_settings", {}).get("profile") or "Deep Auto",
        "attack_chain": [stage.get("name") for stage in stages],
        "stages": stages,
        "total_tested": tested,
        "found": False,
        "cancelled": True,
        "found_stage": None,
        "found_rule": None,
        "coverage": f"{tested}/{max_attempts} attempt budget",
        "why_found_or_not": "Simülasyon kullanıcı tarafından durduruldu; sonuç tamamlanmış bir kırılabilirlik değerlendirmesi değildir.",
        "depth_level": "cancelled",
        "attempt_budget": max_attempts,
        "educational_insight": "İptal edilen analizde sadece o ana kadar denenmiş adaylar raporlanır.",
    }
