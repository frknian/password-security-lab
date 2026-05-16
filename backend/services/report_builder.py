"""Backend report builder and in-memory report store."""

from __future__ import annotations

import hashlib
import json
import threading
import time
from pathlib import Path

from core.report_engine import ReportEngine
from core.theoretical_resistance import build_theoretical_resistance
from backend.services.feature_registry import build_feature_results
from backend.services.local_benchmark import latest_benchmark_profile
from backend.services.result_explanation import build_result_explanation
from backend.utils.time_estimator import estimate_effective_keyspace
from backend.utils.validators import ALGORITHM_SPEED_CLASS


REPORT_DIR = Path(__file__).resolve().parents[2] / "reports"


class ReportStore:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._reports: dict[str, dict] = {}

    def save(self, report: dict, result: dict) -> str:
        payload = {"created_at": time.time(), "report": report, "result": result}
        report_id = hashlib.sha256(json.dumps(payload, ensure_ascii=False, sort_keys=True, default=str).encode("utf-8")).hexdigest()[:16]
        report["report_id"] = report_id
        with self._lock:
            self._reports[report_id] = {"report_id": report_id, "report": report, "result": result}
        return report_id

    def get(self, report_id: str) -> dict | None:
        with self._lock:
            return self._reports.get(report_id)


REPORT_STORE = ReportStore()


def mask_visible_secret(value: object) -> str:
    """Mask password-like display strings before they reach reports or exports."""
    text = str(value or "")
    if not text:
        return ""
    if len(text) <= 2:
        return "*" * len(text)
    if len(text) <= 6:
        return f"{text[0]}{'*' * (len(text) - 2)}{text[-1]}"
    return f"{text[:2]}{'*' * max(len(text) - 4, 3)}{text[-2:]}"


def mask_display_list(values: object, limit: int = 12) -> list[str]:
    if not isinstance(values, list):
        return []
    masked: list[str] = []
    for item in values[:limit]:
        if isinstance(item, dict):
            candidate = item.get("candidate") or item.get("value") or item.get("sample") or item.get("text")
            masked.append(mask_visible_secret(candidate))
        else:
            masked.append(mask_visible_secret(item))
    return masked


def build_report(analysis: dict, result: dict, target: dict, config: dict, policy: dict | None = None, storage: dict | None = None, deep_report: dict | None = None) -> dict:
    report = ReportEngine().build(analysis, result, target, config)
    report["policy"] = policy or {}
    report["hash_storage"] = storage or {}
    report["simulation_recommendation"] = config.get("simulation_recommendation", {})
    if config.get("hash_limit_notice"):
        report["slow_hash_notice"] = config["hash_limit_notice"]
    report["deep_simulation"] = deep_report or {}
    report["attack_surface"] = config.get("attack_surface", "offline")
    normalize_report_schema(report, analysis, result, config, policy or {}, storage or {}, deep_report or {})
    return report


def normalize_report_schema(
    report: dict,
    analysis: dict,
    result: dict,
    config: dict,
    policy: dict,
    storage: dict,
    deep_report: dict,
) -> None:
    """Add stable top-level keys consumed by the desktop UI and assistant."""
    found = bool(result.get("found"))
    cancelled = bool(result.get("metadata", {}).get("cancelled"))
    tested = int(result.get("attempts") or deep_report.get("total_tested") or 0)
    attempt_budget = int(deep_report.get("attempt_budget") or config.get("max_attempts") or tested or 0)
    found_stage = result.get("metadata", {}).get("found_stage") or deep_report.get("found_stage") or result.get("attack_type")
    found_rule = result.get("metadata", {}).get("found_rule") or deep_report.get("found_rule")
    verdict_label = "USER CANCELLED" if cancelled else ("FOUND" if found else "NOT FOUND")
    if found:
        verdict_text = "Parola simülasyon içinde eşleşti. Bu, yapının tahmin edilebilir olduğunu gösterir."
    elif cancelled:
        verdict_text = "Simülasyon kullanıcı tarafından durduruldu. Bu sonuç tamamlanmış bir güvenlik değerlendirmesi değildir."
    else:
        verdict_text = "Parola seçilen simülasyon sınırları içinde bulunamadı. Bu, kesin güvenli olduğu anlamına gelmez."

    report["security_verdict"] = {
        "label": verdict_label,
        "risk": analysis.get("risk", "UNKNOWN"),
        "summary": verdict_text,
    }
    report["risk_score"] = {
        "score": analysis.get("score", 0),
        "risk": analysis.get("risk", "UNKNOWN"),
        "complexity": analysis.get("complexity", "unknown"),
    }
    report["entropy"] = {
        "bits": analysis.get("entropy_bits", 0),
        "level": analysis.get("complexity", "unknown"),
        "explanation": report.get("metric_explanations", {}).get("entropy", ""),
    }
    report["pattern_analysis"] = {
        "pattern": analysis.get("pattern"),
        "structure_mask": analysis.get("structure_mask"),
        "auto_mask": analysis.get("auto_mask") or analysis.get("structure_mask"),
        "auto_mask_keyspace": analysis.get("auto_mask_keyspace", 0),
        "estimated_keyspace": analysis.get("estimated_keyspace") or estimate_effective_keyspace(analysis),
        "charset_size": analysis.get("charset_size"),
        "breakdown": analysis.get("pattern_breakdown", []),
        "human_like": analysis.get("human_like"),
        "random_looking": analysis.get("random_looking", False),
        "passphrase_detected": analysis.get("passphrase_detected", False),
    }
    token_analysis = analysis.get("token_analysis") or {}
    token_stage = next((stage for stage in deep_report.get("stages", []) if stage.get("name") == "token_structure_attack"), {})
    semantic_analysis = analysis.get("semantic_password_intelligence") or {}
    semantic_stage = next((stage for stage in deep_report.get("stages", []) if stage.get("name") == "semantic_pattern_attack"), {})
    report["token_structure_analysis"] = {
        "semantic_structure": token_analysis.get("semantic_structure"),
        "character_mask": analysis.get("auto_mask") or analysis.get("structure_mask"),
        "tokens_detected": token_analysis.get("token_count", 0),
        "tokens": token_analysis.get("tokens", []),
        "separators": token_analysis.get("separators", []),
        "separators_detected": len([sep for sep in token_analysis.get("separators", []) if sep]),
        "separator_pattern": token_analysis.get("separator_pattern", "none"),
        "human_like": bool(token_analysis.get("human_like")),
        "risk": token_analysis.get("risk", "unknown"),
    }
    report["token_structure_attack_result"] = {
        "enabled": bool(token_stage or token_analysis.get("human_like")),
        "tested": int(token_stage.get("tested") or 0),
        "found": bool(token_stage.get("found")),
        "found_stage": "token_structure_attack" if token_stage.get("found") else None,
        "candidate_budget": int(config.get("token_structure_settings", {}).get("max_token_structure_candidates", 50_000)),
        "stop_reason": "found" if token_stage.get("found") else ("candidate_budget_reached" if token_stage.get("tested") else "not_used"),
    }
    report["semantic_password_intelligence"] = {
        "enabled": bool(semantic_analysis.get("enabled", True)),
        "semantic_risk": semantic_analysis.get("semantic_risk", "low"),
        "signals": semantic_analysis.get("signals", []),
        "human_meaning_detected": bool(semantic_analysis.get("human_meaning_detected")),
        "t9_mapping_detected": bool(semantic_analysis.get("t9_mapping_detected")),
        "abbreviation_detected": bool(semantic_analysis.get("abbreviation_detected")),
        "summary_tr": semantic_analysis.get("summary_tr"),
        "recommendation_tr": semantic_analysis.get("recommendation_tr"),
        "privacy_note_tr": semantic_analysis.get("privacy_note_tr"),
    }
    report["semantic_pattern_attack_result"] = {
        "enabled": bool(semantic_stage or semantic_analysis.get("human_meaning_detected")),
        "tested": int(semantic_stage.get("tested") or 0),
        "found": bool(semantic_stage.get("found")),
        "found_stage": "semantic_pattern_attack" if semantic_stage.get("found") else None,
        "candidate_budget": int(config.get("semantic_settings", {}).get("max_semantic_candidates", 10_000)),
        "stop_reason": "found" if semantic_stage.get("found") else ("candidate_budget_reached" if semantic_stage.get("tested") else "not_used"),
    }
    report["policy_check"] = policy
    report["blocklist_intelligence"] = analysis.get("blocklist_intelligence") or {
        "checked": False,
        "compromised": False,
        "sources_used": [],
        "messages": ["Blocklist kontrolü bu raporda çalışmadı."],
    }
    report["hash_storage_simulation"] = storage
    report["hash_algorithm_comparison"] = build_hash_algorithm_comparison(storage)
    report["export_options"] = {
        "formats": ["pdf", "json", "txt", "html"],
        "report_types": ["basic", "technical"],
    }
    report["smart_simulation_decision"] = {
        **(config.get("simulation_recommendation") or {}),
        "selected_attack_mode": config.get("selected_attack_mode"),
        "max_attempts": config.get("max_attempts"),
        "requested_max_attempts": config.get("requested_max_attempts"),
        "threads": config.get("threads"),
        "realistic_mode": bool(config.get("rate_limit_per_second") or config.get("account_lock_after") or config.get("captcha_every")),
        "hash_limit_notice": config.get("hash_limit_notice"),
    }
    report["attack_chain_timeline"] = deep_report.get("stages", [])
    report["auto_mask"] = {
        "enabled": bool(config.get("auto_mask_enabled", True)),
        "mask": analysis.get("auto_mask") or analysis.get("structure_mask"),
        "manual_mask": config.get("manual_mask") or "",
        "keyspace": analysis.get("auto_mask_keyspace", 0),
        "source": "analysis" if config.get("auto_mask_enabled", True) else "manual_override",
    }
    report["estimated_keyspace"] = analysis.get("estimated_keyspace") or estimate_effective_keyspace(analysis)
    report["selected_attack_strategy"] = {
        "mode": result.get("attack_type"),
        "profile": deep_report.get("profile") or config.get("deep_settings", {}).get("profile"),
        "reason": deep_report.get("plan_reason") or report.get("attack_intelligence", {}).get("why_this_attack"),
    }
    report["candidate_examples"] = mask_display_list(report.get("lab_attack", {}).get("generated_candidate_examples", []), 12)
    report["password_twins"] = mask_display_list(report.get("password_twins", []), 8)
    if isinstance(report.get("lab_attack"), dict):
        report["lab_attack"]["generated_candidate_examples"] = report["candidate_examples"]
    algorithm = str(result.get("algorithm") or "").lower()
    simulation_budget = config.get("simulation_performance_budget") or {}
    estimated_keyspace = report["estimated_keyspace"]
    report["live_attempts_tested"] = tested
    report["theoretical_keyspace"] = estimated_keyspace
    report["estimated_cpu_time"] = report.get("crack_time", {}).get("cpu")
    report["estimated_gpu_time"] = report.get("crack_time", {}).get("gpu")
    report["algorithm_speed_class"] = (
        simulation_budget.get("speed_class")
        or config.get("algorithm_speed_class")
        or ALGORITHM_SPEED_CLASS.get(algorithm, "unknown")
    )
    report["adjusted_attempt_limit_reason"] = config.get("hash_limit_notice") or simulation_budget.get("adjusted_reason")
    report["simulation_performance"] = {
        "speed_class": report["algorithm_speed_class"],
        "requested_attempts": config.get("requested_max_attempts") or simulation_budget.get("requested_attempts"),
        "effective_live_attempts": config.get("max_attempts") or simulation_budget.get("effective_live_attempts"),
        "adjusted": bool(simulation_budget.get("adjusted") or config.get("hash_limit_notice")),
        "adjusted_reason": report["adjusted_attempt_limit_reason"],
        "live_attempts_tested": tested,
        "live_duration_seconds": result.get("elapsed_seconds"),
        "stop_reason": result.get("metadata", {}).get("stop_reason") or deep_report.get("stop_reason"),
        "theoretical_analysis_used": report["algorithm_speed_class"] == "slow_password_hash" or bool(simulation_budget.get("will_use_theoretical_analysis")),
        "live_sample_explanation": "Canlı simülasyon, saldırı zincirinin nasıl çalıştığını küçük ve kontrollü bir örnek üzerinde gösterir.",
    }
    report["live_sample_simulation"] = {
        "status": "cancelled" if cancelled else ("completed" if tested else "not_started"),
        "tested_attempts": tested,
        "effective_attempt_limit": config.get("max_attempts") or simulation_budget.get("effective_live_attempts") or 0,
        "duration_seconds": result.get("elapsed_seconds") or 0,
        "speed_per_second": result.get("speed_per_second") or 0,
        "found": found,
        "found_stage": found_stage if found else None,
        "stop_reason": result.get("metadata", {}).get("stop_reason") or deep_report.get("stop_reason") or "not_started",
        "explanation_tr": "Canlı örnek simülasyon tamamlandı. Bu bölüm saldırı zincirinin nasıl çalıştığını küçük ve kontrollü bir örnek üzerinde gösterir." if tested else "Henüz canlı örnek simülasyon çalıştırılmadı.",
        "explanation_en": "Live sample simulation completed. This section shows how the controlled simulation chain behaves on a small sample." if tested else "Live sample simulation has not been run yet.",
    }
    benchmark_profile = latest_benchmark_profile()
    speed_overrides = {
        name: row.get("hashes_per_second")
        for name, row in (benchmark_profile or {}).get("results", {}).items()
        if row.get("hashes_per_second")
    }
    report["theoretical_resistance"] = build_theoretical_resistance(
        estimated_keyspace,
        algorithm or config.get("algorithm"),
        speed_overrides=speed_overrides or None,
    )
    report["theoretical_resistance"]["entropy_bits"] = analysis.get("entropy_bits", 0)
    report["theoretical_resistance"]["source"] = report["theoretical_resistance"].get("estimate_source")
    report["theoretical_resistance"]["note_tr"] = "Bu süreler eğitim amaçlı tahmindir; gerçek donanım ve hash parametrelerine göre değişebilir."
    report["theoretical_resistance"]["note_en"] = "These durations are educational estimates and can vary by hardware and hash parameters."
    report["benchmark_source"] = {
        "used": bool(speed_overrides),
        "message": (
            "Bu tahminler cihazınızda yapılan kısa yerel benchmark sonucuna göre hesaplandı."
            if speed_overrides
            else "Bu tahminler eğitim amaçlı varsayılan hız profillerine göre hesaplandı."
        ),
        "created_at": (benchmark_profile or {}).get("created_at"),
    }
    result_explanation = build_result_explanation(result, analysis, report, config, deep_report)
    result_explanation.setdefault("summary_tr", result_explanation.get("user_friendly_explanation"))
    result_explanation.setdefault("why_found_or_not_tr", result_explanation.get("why_found_or_not_found"))
    result_explanation.setdefault("recommendation_tr", result_explanation.get("recommendation"))
    result_explanation.setdefault("confidence", "high" if found or tested else "medium")
    report["result_explanation"] = result_explanation
    report["result_type"] = result_explanation["result_type"]
    report["found_or_not_found"] = {
        "found": found,
        "cancelled": cancelled,
        "status": result_explanation["result_type"],
        "tested": tested,
        "attempt_budget": attempt_budget,
        "found_stage": found_stage if found else None,
        "found_rule": found_rule,
        "explanation": result_explanation["why_found_or_not_found"],
        "not_absolute_security": not found,
    }
    report["why_found_or_not_found"] = report["found_or_not_found"]["explanation"]
    report["recommendations"] = build_recommendations(analysis, result, storage)
    report["scenario"] = config.get("scenario") or {"scenario_id": config.get("selected_scenario", "personal_review")}
    report["attack_budget"] = config.get("attack_budget") or {
        "effective_attempts": config.get("max_attempts"),
        "estimated_keyspace": report.get("estimated_keyspace"),
        "coverage_percent": result_explanation.get("coverage_percent"),
        "warning_level": "high" if result_explanation.get("coverage_percent", 0) < 0.001 else "medium",
    }
    report["strict_safety_mode"] = True
    report["data_packs_used"] = ["builtin_basic_pack", "turkish_pattern_pack"]
    report["plugins_used"] = ["internal_simulation_engine", "ai_security_mentor_rule_based"]
    report["audit_summary"] = {"safe_metadata_only": True}
    report["feature_results"] = build_feature_results(analysis, result, report, storage)
    report["ai_assistant_context"] = {
        "password_length": analysis.get("length"),
        "risk": analysis.get("risk"),
        "score": analysis.get("score"),
        "entropy_bits": analysis.get("entropy_bits"),
        "pattern": analysis.get("pattern"),
        "pattern_breakdown": analysis.get("pattern_breakdown", []),
        "attack_type": result.get("attack_type"),
        "attempts": tested,
        "found": found,
        "hash_algorithm": result.get("algorithm"),
        "policy_result": policy.get("overall") or policy.get("status"),
        "main_weakness": report.get("executive_summary", {}).get("main_weakness"),
        "why_found_or_not": report["why_found_or_not_found"],
        "speed_class": report["simulation_performance"]["speed_class"],
        "effective_live_attempts": report["simulation_performance"]["effective_live_attempts"],
        "requested_attempts": report["simulation_performance"]["requested_attempts"],
        "adjusted_reason": report["simulation_performance"]["adjusted_reason"],
        "theoretical_analysis_used": report["simulation_performance"]["theoretical_analysis_used"],
        "stop_reason": report["simulation_performance"]["stop_reason"],
        "estimated_keyspace": report["theoretical_resistance"]["estimated_keyspace"],
        "algorithm_comparison_summary": [
            {
                "algorithm": row.get("algorithm"),
                "speed_class": row.get("speed_class"),
                "cpu_time": row.get("cpu_time"),
                "gpu_time": row.get("gpu_time"),
                "risk": row.get("risk"),
            }
            for row in report["theoretical_resistance"].get("algorithm_comparison", [])
        ],
        "blocklist_intelligence": {
            "compromised": report["blocklist_intelligence"].get("compromised"),
            "seen_count_bucket": report["blocklist_intelligence"].get("seen_count_bucket"),
            "sources_used": report["blocklist_intelligence"].get("sources_used", []),
            "pattern_risk": report["blocklist_intelligence"].get("pattern_risk"),
            "privacy_mode": report["blocklist_intelligence"].get("privacy_mode"),
            "messages": report["blocklist_intelligence"].get("messages", [])[:3],
        },
        "token_structure_analysis": report.get("token_structure_analysis"),
        "token_structure_attack_result": report.get("token_structure_attack_result"),
        "semantic_password_intelligence": report.get("semantic_password_intelligence"),
        "semantic_pattern_attack_result": report.get("semantic_pattern_attack_result"),
        "pattern_intelligence": report["feature_results"].get("pattern_intelligence"),
        "human_behavior_analysis": report["feature_results"].get("human_behavior_analysis"),
        "attack_flow": report["feature_results"].get("attack_flow_visualizer"),
        "hash_strength_simulator": report["feature_results"].get("hash_strength_simulator"),
        "gpu_benchmark_simulator": report["feature_results"].get("gpu_benchmark_simulator"),
        "dataset_intelligence": report["feature_results"].get("dataset_intelligence"),
    }


def build_recommendations(analysis: dict, result: dict, storage: dict) -> list[str]:
    recommendations = []
    blocklist = analysis.get("blocklist_intelligence") or {}
    if blocklist.get("compromised"):
        recommendations.append("Bu parolayı hemen değiştir; bilinen zayıf veya sızmış parola kaynaklarıyla eşleşiyor olabilir.")
    if analysis.get("human_like") or analysis.get("dictionary_matches"):
        recommendations.append("Kişisel bilgi, isim, yıl ve 123 gibi yaygın ekleri parola içinde kullanma.")
    if analysis.get("length", 0) < 14:
        recommendations.append("Parolayı en az 14-16 karaktere çıkar veya 4 kelimelik parola cümlesi kullan.")
    if analysis.get("passphrase_detected"):
        recommendations.append("Parola cümlesi iyi bir yaklaşım; kelimeleri kişisel olmayan ve rastgele seçmeye devam et.")
    if analysis.get("random_looking") and not result.get("found"):
        recommendations.append("Rastgele yapı iyi görünüyor; aynı parolayı başka hesaplarda tekrar kullanma.")
    selected_algorithm = storage.get("selected_algorithm") or storage.get("algorithm")
    if storage.get("level") in {"fast", "legacy"} or selected_algorithm in {"md5", "sha1", "sha256"}:
        recommendations.append("Parola saklama için hızlı hash yerine salt içeren argon2id, scrypt veya bcrypt tercih et.")
    if not recommendations:
        recommendations.append("Parolayı benzersiz tut, parola yöneticisi kullan ve mümkünse çok faktörlü doğrulamayı aç.")
    return recommendations


def _legacy_hash_algorithm_comparison(storage: dict) -> list[dict]:
    notes = {
        "md5": ("fast_hash", False, "critical", "Parola saklama için uygun değil.", "MD5 eski ve çok hızlıdır; offline denemelerde savunma sağlamaz."),
        "sha1": ("fast_hash", False, "critical", "Eski sistemler dışında kullanılmamalı.", "SHA1 eski ve hızlıdır; parola saklama için zayıf kabul edilir."),
        "sha256": ("fast_hash", False, "high", "Tek başına parola saklama için önerilmez.", "SHA256 kriptografik olarak güçlü olsa da hızlıdır; parola saklamada salt ve yavaş hash gerekir."),
        "bcrypt": ("slow_password_hash", True, "medium", "Parola saklama için daha uygundur.", "bcrypt her denemeyi bilinçli olarak yavaşlatır ve salt ile kullanılır."),
        "scrypt": ("slow_password_hash", True, "low", "Güçlü seçeneklerden biridir.", "scrypt CPU yanında bellek maliyeti de ekleyerek offline saldırı maliyetini yükseltir."),
        "argon2": ("slow_password_hash", True, "low", "Modern önerilen seçeneklerden biridir.", "Argon2 modern parola saklama için güçlü ve ayarlanabilir bir seçenektir."),
    }
    rows = []
    for item in storage.get("comparison", []):
        algorithm = str(item.get("algorithm", "")).lower()
        category, salted, risk, recommendation, explanation = notes.get(
            algorithm,
            ("unknown", False, "unknown", "Algoritma sınıflandırılamadı.", "Bu algoritma için eğitim notu bulunamadı."),
        )
        rows.append(
            {
                "algorithm": algorithm.upper(),
                "type": category,
                "salted": salted,
                "salted_assumption": "Salt varsayılır" if salted else "Salt görünmüyor / varsayılmıyor",
                "cpu_time": item.get("cpu_time"),
                "gpu_time": item.get("gpu_time"),
                "estimated_cpu_crack_time": item.get("cpu_time"),
                "estimated_gpu_crack_time": item.get("gpu_time"),
                "risk": risk,
                "risk_badge": risk.upper(),
                "recommendation": recommendation,
                "explanation": explanation,
                "short_security_note": item.get("summary") or explanation,
            }
        )
    return rows


def classify_algorithm_risk(algorithm: str, gpu_seconds: float, fallback: str) -> str:
    if algorithm in {"md5", "sha1"}:
        return "critical"
    if algorithm == "sha256":
        return "critical" if gpu_seconds < 3600 else "high"
    if algorithm in {"bcrypt", "scrypt", "argon2"}:
        if gpu_seconds < 3600:
            return "medium"
        if gpu_seconds < 31_536_000:
            return "low"
        return "strong"
    return fallback


def build_hash_algorithm_comparison(storage: dict) -> list[dict]:
    notes = {
        "md5": ("fast_hash", False, "critical", "Parola saklama icin uygun degil.", "MD5 eski ve cok hizlidir; offline denemelerde savunma saglamaz."),
        "sha1": ("fast_hash", False, "critical", "Eski sistemler disinda kullanilmamali.", "SHA1 eski ve hizlidir; parola saklama icin zayif kabul edilir."),
        "sha256": ("fast_hash", False, "high", "Tek basina parola saklama icin onerilmez.", "SHA256 kriptografik olarak guclu olsa da hizlidir; parola saklamada salt ve yavas hash gerekir."),
        "bcrypt": ("slow_password_hash", True, "medium", "Parola saklama icin daha uygundur.", "bcrypt her denemeyi bilincli olarak yavaslatir ve salt ile kullanilir."),
        "scrypt": ("slow_password_hash", True, "low", "Guclu seceneklerden biridir.", "scrypt CPU yaninda bellek maliyeti de ekleyerek offline deneme maliyetini yukseltir."),
        "argon2": ("slow_password_hash", True, "low", "Modern onerilen seceneklerden biridir.", "Argon2 modern parola saklama icin guclu ve ayarlanabilir bir secenektir."),
    }
    rows = []
    for item in storage.get("comparison", []):
        algorithm = str(item.get("algorithm", "")).lower()
        category, salted, fallback_risk, recommendation, explanation = notes.get(
            algorithm,
            ("unknown", False, "unknown", "Algoritma siniflandirilamadi.", "Bu algoritma icin egitim notu bulunamadi."),
        )
        gpu_seconds = float(item.get("gpu_seconds") or 0)
        cpu_seconds = float(item.get("cpu_seconds") or 0)
        risk = classify_algorithm_risk(algorithm, gpu_seconds, fallback_risk)
        rows.append(
            {
                "algorithm": algorithm.upper(),
                "type": item.get("type") or category,
                "salted": salted,
                "salted_assumption": "Salt varsayilir" if salted else "Salt gorunmuyor / varsayilmiyor",
                "cpu_time": item.get("cpu_time"),
                "gpu_time": item.get("gpu_time"),
                "cpu_seconds": cpu_seconds,
                "gpu_seconds": gpu_seconds,
                "estimated_keyspace": item.get("estimated_keyspace"),
                "charset_size": item.get("charset_size"),
                "entropy_bits": item.get("entropy_bits"),
                "cpu_hash_per_second": item.get("cpu_hash_per_second"),
                "gpu_hash_per_second": item.get("gpu_hash_per_second"),
                "slow_hash_cost_factor": item.get("slow_hash_cost_factor"),
                "estimated_cpu_crack_time": item.get("cpu_time"),
                "estimated_gpu_crack_time": item.get("gpu_time"),
                "risk": risk,
                "risk_badge": risk.upper(),
                "recommendation": recommendation,
                "explanation": explanation,
                "short_security_note": item.get("summary") or explanation,
            }
        )
    return rows
