"""Professional result classification and explanation layer."""

from __future__ import annotations

from backend.utils.time_estimator import estimate_effective_keyspace


def classify_result_type(result: dict, analysis: dict, report: dict, config: dict, deep_report: dict) -> str:
    metadata = result.get("metadata") or {}
    if metadata.get("cancelled"):
        return "cancelled"
    if metadata.get("unsupported") or metadata.get("limited"):
        return "unsupported_or_limited"
    if result.get("found"):
        return "found"
    if should_use_theoretical_only(analysis, report, config, deep_report):
        return "theoretical_only"
    return "not_found_within_budget"


def should_use_theoretical_only(analysis: dict, report: dict, config: dict, deep_report: dict) -> bool:
    keyspace = int(report.get("estimated_keyspace") or analysis.get("estimated_keyspace") or estimate_effective_keyspace(analysis) or 0)
    tested = int(deep_report.get("total_tested") or 0)
    human_like = bool(analysis.get("human_like") or analysis.get("token_analysis", {}).get("human_like") or analysis.get("semantic_password_intelligence", {}).get("human_meaning_detected"))
    random_like = bool(analysis.get("random_looking") or (not human_like and keyspace >= 10_000_000))
    slow_hash_theoretical = config.get("algorithm_speed_class") == "slow_password_hash" and keyspace > max(int(config.get("max_attempts") or 0), 1) * 100
    return bool((random_like and not tested) or (random_like and keyspace >= 10_000_000) or slow_hash_theoretical)


def build_result_explanation(result: dict, analysis: dict, report: dict, config: dict, deep_report: dict) -> dict:
    result_type = classify_result_type(result, analysis, report, config, deep_report)
    tested = int(result.get("attempts") or deep_report.get("total_tested") or 0)
    max_attempts = int(deep_report.get("attempt_budget") or config.get("max_attempts") or tested or 0)
    keyspace = int(report.get("estimated_keyspace") or analysis.get("estimated_keyspace") or estimate_effective_keyspace(analysis) or 0)
    coverage_percent = min((tested / keyspace) * 100, 100.0) if keyspace else 0.0
    found_stage = result.get("metadata", {}).get("found_stage") or deep_report.get("found_stage")
    stop_reason = result.get("metadata", {}).get("stop_reason") or deep_report.get("stop_reason")
    theoretical = report.get("theoretical_resistance", {}).get("selected_algorithm", {})
    detected_pattern = analysis.get("pattern") or analysis.get("token_analysis", {}).get("semantic_structure") or "unknown"

    if result_type == "found":
        why_found = (
            f"Parola {found_stage} aşamasında bulundu. Bu sonuç, seçilen aday üretim modelinin hedef hash ile eşleştiğini gösterir."
            if found_stage
            else "Parola seçilen local simülasyon adayları içinde bulundu."
        )
        user_text = "Bulundu sonucu, parolanın bu yapı ve bütçe içinde tahmin edilebilir olduğunu gösterir."
        recommendation = "Bu yapıyı gerçek hesaplarda kullanma; kişisel anlam ve yaygın suffix içermeyen benzersiz parola kullan."
    elif result_type == "theoretical_only":
        why_found = ""
        user_text = (
            "Bu parola belirgin insan pattern'i göstermediği veya arama alanı çok büyük olduğu için sonuç ağırlıklı olarak teorik analizle yorumlandı. "
            "Canlı simülasyon küçük ve kontrollü tutulur; büyük arama alanı tek tek denenmez."
        )
        recommendation = "Rastgele ve benzersiz yapı iyi bir işarettir; aynı parolayı tekrar kullanma ve güçlü parola saklama algoritmaları tercih et."
    elif result_type == "cancelled":
        why_found = ""
        user_text = "Simülasyon kullanıcı tarafından durduruldu. Sonuç tamamlanmış bir güvenlik değerlendirmesi değildir."
        recommendation = "Tam değerlendirme için önerilen bütçe ile yeniden çalıştır."
    elif result_type == "unsupported_or_limited":
        why_found = ""
        user_text = "Seçilen algoritma, maske veya ayar sınırlı destek nedeniyle tam canlı simülasyonla değerlendirilemedi."
        recommendation = "Desteklenen algoritma/ayarlarla yeniden dene veya teorik analiz bölümünü yorumla."
    else:
        why_found = ""
        user_text = (
            "Bu parola seçilen simülasyon bütçesi içinde bulunamadı. Bu sonuç parolanın kesin olarak güvenli olduğunu göstermez; "
            "yalnızca mevcut süre ve deneme sınırında eşleşme bulunamadığını gösterir."
        )
        recommendation = "Bulunamadı sonucunu kapsam ve keyspace ile birlikte yorumla; kişisel pattern varsa parolayı yine de güçlendir."

    return {
        "result_type": result_type,
        "found": bool(result.get("found")),
        "found_stage": found_stage if result.get("found") else None,
        "attempts": tested,
        "tested_attempts": tested,
        "max_attempts": max_attempts,
        "elapsed_seconds": result.get("elapsed_seconds"),
        "detected_pattern": detected_pattern,
        "candidate_generation_reason": candidate_reason(found_stage, analysis),
        "estimated_keyspace": keyspace,
        "coverage_percent": coverage_percent,
        "stop_reason": stop_reason,
        "theoretical_estimate": {
            "cpu_time": theoretical.get("human_readable_cpu_time") or theoretical.get("cpu_time"),
            "gpu_time": theoretical.get("human_readable_gpu_time") or theoretical.get("gpu_time"),
            "note": theoretical.get("note"),
        },
        "why_found": why_found,
        "why_not_found": "" if result.get("found") else user_text,
        "why_found_or_not_found": why_found or user_text,
        "user_friendly_explanation": user_text,
        "recommendation": recommendation,
        "no_fake_found": True,
    }


def candidate_reason(found_stage: str | None, analysis: dict) -> str:
    if found_stage == "semantic_pattern_attack":
        return "T9, kısaltma veya gizli insan anlamı taşıyabilecek sinyallerden sınırlı aday üretildi."
    if found_stage == "token_structure_attack":
        return "Kelime/yıl/token yapısından sınırlı aday üretildi."
    if found_stage:
        return f"{found_stage} aşaması parola yapısına göre seçildi."
    if analysis.get("random_looking"):
        return "Belirgin insan pattern'i düşük olduğu için canlı aday üretimi sınırlı tutuldu."
    return "Aday üretimi seçilen local lab bütçesiyle sınırlıdır."
