"""Official product feature registry and report feature result builders."""

from __future__ import annotations

from typing import Any


FEATURES: list[dict[str, Any]] = [
    {
        "id": "attack_flow_visualizer",
        "title_tr": "Attack Flow Visualizer",
        "title_en": "Attack Flow Visualizer",
        "short_description_tr": "Kontrollü simülasyonun hangi aşamalardan geçtiğini canlı akış olarak gösterir.",
        "short_description_en": "Shows the controlled simulation stages as a readable flow.",
        "category": "simulation",
        "status": "active",
        "used_in": ["dashboard", "report", "education", "ai_assistant", "export"],
        "privacy_note_tr": "Aday örnekleri maskelenir; tam candidate listesi saklanmaz.",
        "safety_boundary_tr": "Bu özellik yalnızca local eğitim simülasyonları için kullanılır.",
    },
    {
        "id": "pattern_intelligence_engine",
        "title_tr": "Pattern Intelligence Engine",
        "title_en": "Pattern Intelligence Engine",
        "short_description_tr": "Parolanın yapısını, maskesini, pattern sinyallerini ve tahmin edilebilirliğini analiz eder.",
        "short_description_en": "Analyzes structure, masks, pattern signals and predictability.",
        "category": "analysis",
        "status": "active",
        "used_in": ["dashboard", "report", "education", "ai_assistant", "export"],
        "privacy_note_tr": "Analiz sonucu pattern metadata içerir; raw parola saklanmaz.",
        "safety_boundary_tr": "Bu özellik yalnızca local eğitim ve savunma farkındalığı için kullanılır.",
    },
    {
        "id": "semantic_password_intelligence",
        "title_tr": "Anlamsal Parola Analizi",
        "title_en": "Semantic Password Intelligence",
        "short_description_tr": "T9, kısaltma ve gizli insan anlamı taşıyabilecek pattern sinyallerini olasılıksal olarak analiz eder.",
        "short_description_en": "Analyzes possible hidden human-meaning patterns such as T9 and abbreviations.",
        "category": "analysis",
        "status": "active",
        "used_in": ["dashboard", "report", "education", "ai_assistant", "export"],
        "privacy_note_tr": "Sinyaller maskeli ve olasılıksaldır; raw parola veya kişisel veri çıkarımı saklanmaz.",
        "safety_boundary_tr": "Bu özellik yalnızca kullanıcının kendi local lab analizini açıklamak için kullanılır.",
    },
    {
        "id": "human_behavior_analyzer",
        "title_tr": "Human Behavior Analyzer",
        "title_en": "Human Behavior Analyzer",
        "short_description_tr": "İnsanların bu tür parolaları neden seçtiğini ve bunun güvenlik etkisini açıklar.",
        "short_description_en": "Explains likely human password habits and their security impact.",
        "category": "analysis",
        "status": "active",
        "used_in": ["dashboard", "report", "education", "ai_assistant", "export"],
        "privacy_note_tr": "Yorumlar pattern sinyallerinden üretilir; kişisel veri çıkarımı yapılmaz.",
        "safety_boundary_tr": "Kullanıcıyı yargılamadan savunma odaklı eğitim açıklaması üretir.",
    },
    {
        "id": "hash_strength_simulator",
        "title_tr": "Hash Strength Simulator",
        "title_en": "Hash Strength Simulator",
        "short_description_tr": "Aynı parolanın farklı hash algoritmalarıyla saklandığında dayanıklılığının nasıl değiştiğini gösterir.",
        "short_description_en": "Compares how storage algorithms affect theoretical resistance.",
        "category": "benchmark",
        "status": "active",
        "used_in": ["dashboard", "report", "education", "ai_assistant", "export"],
        "privacy_note_tr": "Süreler eğitim amaçlı tahminlerdir; raw parola export edilmez.",
        "safety_boundary_tr": "Gerçek kırma işlemi yapmaz; savunma amaçlı saklama farkını açıklar.",
    },
    {
        "id": "gpu_benchmark_simulator",
        "title_tr": "GPU Benchmark Simulator",
        "title_en": "GPU Benchmark Simulator",
        "short_description_tr": "Farklı donanım profillerinin teorik kırılma süresini nasıl etkileyebileceğini simüle eder.",
        "short_description_en": "Simulates how hardware profiles affect theoretical crack time.",
        "category": "benchmark",
        "status": "active",
        "used_in": ["dashboard", "report", "education", "ai_assistant", "export"],
        "privacy_note_tr": "GPU tarafı tahmindir; local benchmark yalnızca test stringleriyle çalışır.",
        "safety_boundary_tr": "Gerçek GPU cracking yapmaz.",
    },
    {
        "id": "dataset_intelligence",
        "title_tr": "Dataset Intelligence",
        "title_en": "Dataset Intelligence",
        "short_description_tr": "Yerleşik veya bağlı blocklist/pattern kaynaklarıyla parola yapısının yaygınlığını analiz eder.",
        "short_description_en": "Uses safe blocklist and pattern sources to explain commonness.",
        "category": "dataset",
        "status": "active",
        "used_in": ["dashboard", "report", "education", "ai_assistant", "export"],
        "privacy_note_tr": "Raw dataset satırları, raw parola ve full hash saklanmaz.",
        "safety_boundary_tr": "Credential stuffing veya gerçek hesap verisi işleme desteği vermez.",
    },
    {
        "id": "ai_security_mentor",
        "title_tr": "AI Güvenlik Mentoru",
        "title_en": "AI Security Mentor",
        "short_description_tr": "Raporu sade dille açıklar, riskleri yorumlar ve savunma odaklı öneriler sunar.",
        "short_description_en": "Explains the report in plain language with defensive recommendations.",
        "category": "ai",
        "status": "active",
        "used_in": ["dashboard", "report", "education", "ai_assistant"],
        "privacy_note_tr": "Mentor context’i raw parola, full hash, token veya candidate listesi içermez.",
        "safety_boundary_tr": "Gerçek sistemlere saldırı veya yetkisiz deneme talimatı vermez.",
    },
]


def list_features() -> list[dict[str, Any]]:
    return FEATURES


def feature_by_id(feature_id: str) -> dict[str, Any] | None:
    return next((feature for feature in FEATURES if feature["id"] == feature_id), None)


def build_pattern_intelligence(analysis: dict[str, Any]) -> dict[str, Any]:
    signals = []
    def add_signal(signal_id: str, label: str, severity: str, explanation: str) -> None:
        signals.append({"id": signal_id, "label": label, "severity": severity, "explanation": explanation})

    if analysis.get("year_detected") or analysis.get("common_suffix_detected"):
        add_signal("numeric_suffix", "Sayı/yıl eki", "medium", "Parolanın sonunda tahmin edilebilir sayı veya yıl eki var.")
    if analysis.get("keyboard_pattern_detected"):
        add_signal("keyboard_pattern", "Klavye dizilimi", "high", "Parolada yaygın klavye dizilimi sinyali var.")
    if analysis.get("leetspeak_detected"):
        add_signal("leetspeak", "Leetspeak", "medium", "Harflerin sembol/rakamla değiştirilmesi tahmin edilebilir olabilir.")
    if analysis.get("dictionary_matches"):
        add_signal("dictionary_token", "Sözlük/isim token", "high", "Parola anlamlı kelime veya isim parçası içeriyor.")
    if analysis.get("passphrase_detected"):
        add_signal("passphrase", "Parola cümlesi", "low", "Birden fazla kelime içeren yapı tespit edildi.")
    if analysis.get("random_looking"):
        add_signal("random_like", "Rastgele görünümlü", "low", "Belirgin insan pattern'i düşük görünüyor.")

    predictability = max(0, min(100, 100 - int(analysis.get("score") or 0)))
    if analysis.get("human_like"):
        predictability = max(predictability, 72)
    if analysis.get("blocklist_intelligence", {}).get("compromised"):
        predictability = max(predictability, 92)
    token_analysis = analysis.get("token_analysis") or {}
    semantic = analysis.get("semantic_password_intelligence") or {}
    if token_analysis.get("human_like"):
        predictability = max(predictability, 82 if token_analysis.get("risk") == "high" else 68)
        signals.append(
            {
                "id": "token_structure",
                "label": "Token yapısı",
                "severity": token_analysis.get("risk", "medium"),
                "explanation": f"Parola {token_analysis.get('semantic_structure')} gibi insan yapımı token yapısına benziyor.",
            }
        )
    if semantic.get("human_meaning_detected"):
        predictability = max(predictability, 86 if semantic.get("semantic_risk") == "high" else 74)
        for signal in semantic.get("signals", [])[:4]:
            signals.append(
                {
                    "id": signal.get("type", "semantic_signal"),
                    "label": "Anlamsal sinyal",
                    "severity": semantic.get("semantic_risk", "medium"),
                    "explanation": signal.get("safe_summary_tr") or "Parola gizli insan anlamı taşıyan bir pattern içeriyor olabilir.",
                }
            )

    pattern = analysis.get("pattern") or "unknown"
    summary = (
        "Bu parola rastgele görünüyor ve belirgin insan kalıbı düşük."
        if analysis.get("random_looking")
        else f"Bu parola {pattern} yapısı ve {len(signals)} pattern sinyali içeriyor."
    )
    return {
        "detected_pattern": pattern,
        "structure_mask": analysis.get("auto_mask") or analysis.get("structure_mask"),
        "semantic_structure": token_analysis.get("semantic_structure"),
        "token_analysis": token_analysis,
        "semantic_password_intelligence": semantic,
        "human_like": bool(analysis.get("human_like")),
        "predictability_score": predictability,
        "signals": signals,
        "summary_tr": (
            "Bu parola anlamlı kelime/token + sayı/yıl + anlamlı token yapısına benziyor. Ayraç kullanılsa da kullanılmasa da tahmin edilebilir pattern ailesine girer."
            if token_analysis.get("risk") == "high"
            else (
                "Bu parola rastgele görünse de T9/kısaltma gibi insan anlamı taşıyan gizli patternler içeriyor olabilir."
                if semantic.get("human_meaning_detected")
                else summary
            )
        ),
    }


def build_human_behavior_analysis(analysis: dict[str, Any]) -> dict[str, Any]:
    tags: list[str] = []
    if analysis.get("dictionary_matches"):
        tags.extend(["hatırlanabilirlik", "anlamlı kelime/isim"])
    if analysis.get("year_detected") or analysis.get("common_suffix_detected"):
        tags.append("sayı/yıl eki")
    if "symbol" in (analysis.get("charsets") or []):
        tags.append("sembol ekleme alışkanlığı")
    if analysis.get("keyboard_pattern_detected"):
        tags.append("klavye kolaylığı")
    if analysis.get("token_analysis", {}).get("human_like"):
        tags.append("token tabanlı yapı")
    if analysis.get("semantic_password_intelligence", {}).get("human_meaning_detected"):
        tags.extend(["anlamsal çağrışım", "kısaltma/T9 olasılığı"])
    if analysis.get("passphrase_detected"):
        tags.append("parola cümlesi")
    if analysis.get("random_looking"):
        tags.append("rastgelelik")
    if not tags:
        tags.append("genel parola alışkanlığı")

    if analysis.get("semantic_password_intelligence", {}).get("human_meaning_detected"):
        likely = "Bu parola teknik olarak harf ve sayı karışımı gibi görünse de, içinde telefon tuş takımı veya kısaltma yoluyla anlamlı bir çağrışım olabilir."
    else:
        likely = (
        "Bu parola, hatırlaması kolay olması için anlamlı kelimeler ve sayı/yıl birleşimiyle oluşturulmuş görünüyor."
        if analysis.get("token_analysis", {}).get("human_like")
        else (
        "Bu parola hatırlaması kolay olacak şekilde anlamlı bir kelime ve sayı ekiyle oluşturulmuş görünüyor."
        if analysis.get("human_like") or analysis.get("dictionary_matches") or analysis.get("common_suffix_detected")
        else "Bu parola daha az belirgin insan kalıbı içeriyor; yine de sonuç simülasyon sınırlarıyla birlikte yorumlanmalı."
        )
        )
    return {
        "likely_reason_tr": likely,
        "behavior_tags": list(dict.fromkeys(tags)),
        "risk_explanation_tr": "İnsanlar genellikle unutmayacakları kelime, yıl, kısaltma veya sayıya dönüştürülmüş anlamlı parçalar kullanır. Bu davranış local simülasyonlarda olasılıksal pattern olarak açıklanır.",
        "defensive_advice_tr": "Kişisel veya tahmin edilebilir kelime yerine daha uzun, benzersiz ve rastgele seçilmiş parola cümlesi kullan.",
        "separator_note_tr": "Separator kullanmak parolayı daha düzenli gösterir fakat tek başına güçlü yapmaz.",
    }


def build_attack_flow(report: dict[str, Any], result: dict[str, Any]) -> dict[str, Any]:
    stages = []
    for index, stage in enumerate(report.get("attack_chain_timeline") or []):
        found = bool(stage.get("found"))
        tested = int(stage.get("tested") or 0)
        status = "found" if found else ("completed" if tested else "skipped")
        stages.append(
            {
                "stage_id": str(stage.get("name") or f"stage_{index}").lower().replace(" ", "_"),
                "title": stage.get("name") or f"Stage {index + 1}",
                "status": status,
                "tested": tested,
                "duration_seconds": stage.get("elapsed_seconds") or stage.get("duration_seconds"),
                "coverage_percent": stage.get("coverage_percent"),
                "reason_selected": stage.get("why_this_stage_was_used") or stage.get("reason") or "Parola yapısına göre attack chain içinde değerlendirildi.",
                "reason_skipped": None if tested else "Bu aşama için canlı deneme bütçesi ayrılmadı veya benchmark aşamasına geçildi.",
                "found": found,
                "candidate_sample_masked": stage.get("candidate_sample_masked") or result.get("sample") or "",
            }
        )
    if not stages:
        for title in ["Pattern Replay", "Dictionary", "Rule-Based", "Hybrid", "Mask", "Structure-Based Brute Force", "Expanded Mutation", "Theoretical Benchmark"]:
            stages.append({"stage_id": title.lower().replace(" ", "_"), "title": title, "status": "pending", "tested": 0, "found": False})
    return {
        "summary_tr": "Bu görsel akış, sistemin parolanın yapısına göre hangi kontrollü simülasyon adımlarını denediğini gösterir.",
        "stages": stages,
    }


def build_hash_strength_simulator(report: dict[str, Any], storage: dict[str, Any]) -> dict[str, Any]:
    comparison = report.get("hash_algorithm_comparison") or []
    selected = storage.get("selected_algorithm") or storage.get("algorithm") or report.get("theoretical_resistance", {}).get("selected_algorithm", {}).get("algorithm")
    return {
        "selected_algorithm": selected,
        "comparison": [
            {
                "algorithm": row.get("algorithm"),
                "speed_class": row.get("speed_class") or row.get("type"),
                "salted_assumption": row.get("salted_assumption"),
                "cpu_estimate": row.get("cpu_time") or row.get("estimated_cpu_crack_time"),
                "gpu_estimate": row.get("gpu_time") or row.get("estimated_gpu_crack_time"),
                "local_benchmark_used": bool(report.get("benchmark_source", {}).get("used")),
                "educational_default_used": not bool(report.get("benchmark_source", {}).get("used")),
                "risk_badge": row.get("risk_badge") or row.get("risk"),
                "recommendation_tr": row.get("recommendation"),
                "explanation": row.get("explanation"),
            }
            for row in comparison
        ],
        "summary_tr": "Hızlı hash algoritmaları parola saklama için tek başına uygun değildir. bcrypt, scrypt ve argon2 daha yüksek maliyet üretir.",
    }


def build_gpu_benchmark_simulator(report: dict[str, Any]) -> dict[str, Any]:
    comparison = report.get("theoretical_resistance", {}).get("algorithm_comparison") or []
    return {
        "mode": "local_cpu_benchmark" if report.get("benchmark_source", {}).get("used") else "educational_estimate",
        "hardware_profile": "default_midrange_gpu",
        "algorithm_speeds": {
            str(row.get("algorithm", "")).lower(): {
                "estimated_gpu_hashes_per_second": row.get("gpu_hash_per_second"),
                "source": "educational_estimate",
                "gpu_time": row.get("gpu_time"),
            }
            for row in comparison
        },
        "note_tr": "Bu değerler eğitim amaçlı tahmindir; gerçek donanım ve parametrelere göre değişebilir. Bu özellik gerçek GPU cracking yapmaz.",
    }


def build_dataset_intelligence(report: dict[str, Any]) -> dict[str, Any]:
    blocklist = report.get("blocklist_intelligence") or {}
    sources = blocklist.get("sources_used") or ["builtin_common_passwords"]
    pattern_matches = blocklist.get("pattern_matches") or []
    return {
        "sources_used": sources,
        "blocklist_found": bool(blocklist.get("compromised")),
        "seen_count_bucket": blocklist.get("seen_count_bucket", "none"),
        "pattern_frequency": "common" if blocklist.get("pattern_risk") in {"high", "medium"} else "unknown",
        "similar_patterns": pattern_matches,
        "privacy_mode": blocklist.get("privacy_mode", "local_only"),
        "raw_password_stored": False,
        "summary_tr": (
            "Bu parola yapısı bilinen zayıf parola kalıplarına benziyor."
            if blocklist.get("compromised") or blocklist.get("pattern_risk") in {"high", "medium"}
            else "Büyük veri kaynağı bağlı değilse yerleşik küçük blocklist ve pattern analizi kullanıldı."
        ),
    }


def build_semantic_password_intelligence(report: dict[str, Any], analysis: dict[str, Any]) -> dict[str, Any]:
    semantic = report.get("semantic_password_intelligence") or analysis.get("semantic_password_intelligence") or {}
    attack = report.get("semantic_pattern_attack_result") or {}
    return {
        "enabled": bool(semantic.get("enabled", True)),
        "semantic_risk": semantic.get("semantic_risk", "low"),
        "signals": semantic.get("signals", []),
        "human_meaning_detected": bool(semantic.get("human_meaning_detected")),
        "t9_mapping_detected": bool(semantic.get("t9_mapping_detected")),
        "abbreviation_detected": bool(semantic.get("abbreviation_detected")),
        "attack_tested": int(attack.get("tested") or 0),
        "attack_found": bool(attack.get("found")),
        "summary_tr": semantic.get("summary_tr") or "Belirgin anlamsal pattern sinyali düşük görünüyor.",
        "recommendation_tr": semantic.get("recommendation_tr") or "Kişisel anlamdan uzak, benzersiz parola cümlesi kullan.",
        "privacy_note_tr": semantic.get("privacy_note_tr") or "Bu analiz olasılıksaldır ve raw parola saklamaz.",
    }


def build_feature_results(analysis: dict[str, Any], result: dict[str, Any], report: dict[str, Any], storage: dict[str, Any]) -> dict[str, Any]:
    pattern = build_pattern_intelligence(analysis)
    semantic = build_semantic_password_intelligence(report, analysis)
    behavior = build_human_behavior_analysis(analysis)
    attack_flow = build_attack_flow(report, result)
    hash_strength = build_hash_strength_simulator(report, storage)
    gpu = build_gpu_benchmark_simulator(report)
    dataset = build_dataset_intelligence(report)
    mentor_context = {
        "pattern_intelligence": pattern,
        "semantic_password_intelligence": semantic,
        "human_behavior_analysis": behavior,
        "attack_flow": {"stage_count": len(attack_flow.get("stages", [])), "summary_tr": attack_flow.get("summary_tr")},
        "hash_strength_simulator": {"selected_algorithm": hash_strength.get("selected_algorithm"), "summary_tr": hash_strength.get("summary_tr")},
        "gpu_benchmark_simulator": {"mode": gpu.get("mode"), "hardware_profile": gpu.get("hardware_profile")},
        "dataset_intelligence": dataset,
        "simulation_performance": report.get("simulation_performance"),
        "recommendations": report.get("recommendations", []),
    }
    return {
        "pattern_intelligence": pattern,
        "semantic_password_intelligence": semantic,
        "human_behavior_analysis": behavior,
        "attack_flow_visualizer": attack_flow,
        "hash_strength_simulator": hash_strength,
        "gpu_benchmark_simulator": gpu,
        "dataset_intelligence": dataset,
        "ai_security_mentor_context": mentor_context,
    }
