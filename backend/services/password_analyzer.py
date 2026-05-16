"""Password analysis service."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from core.analyzer import PasswordAnalyzer
from core.mask_engine import MaskEngine
from core.semantic_password_intelligence import analyze_semantic_password
from core.simulation_budget import build_simulation_preview
from core.target_engine import TargetEngine
from core.token_structure import analyze_token_structure
from backend.services.hash_storage_simulator import simulate_storage
from backend.services.blocklist_service import check_blocklist_intelligence
from backend.services.feature_registry import build_human_behavior_analysis, build_pattern_intelligence
from backend.services.policy_checker import check_policy
from backend.services.smart_simulation import recommend_settings
from backend.utils.safety import safety_metadata
from backend.utils.security import redact_sensitive
from backend.utils.time_estimator import charset_size_from_analysis, estimate_effective_keyspace


def analyze_input(
    input_value: str,
    input_type: str = "password",
    algorithm: str = "sha256",
    wordlist_words: list[str] | None = None,
    profile_words: list[str] | None = None,
    policy: dict | None = None,
    simulation_profile: str = "Auto Recommended",
) -> dict[str, Any]:
    words = [*(wordlist_words or []), *(profile_words or [])]
    target = TargetEngine.prepare(input_value, input_type, algorithm).to_dict()
    analyzable_password = target.get("plain_password") or ""
    analysis = PasswordAnalyzer().analyze(analyzable_password, words).to_dict()
    analysis = enrich_analysis_for_backend(analysis, analyzable_password)
    analysis["blocklist_intelligence"] = (
        check_blocklist_intelligence(
            analyzable_password,
            {
                "use_builtin": True,
                "use_hibp_online": False,
                "use_hibp_offline": True,
                "use_pattern_intelligence": True,
            },
        )
        if analyzable_password
        else {
            "checked": False,
            "sources_used": [],
            "compromised": False,
            "messages": ["Hash girdisi için blocklist kontrolü düz parola olmadan yapılmadı."],
        }
    )
    analysis["pattern_intelligence"] = build_pattern_intelligence(analysis)
    analysis["human_behavior_analysis"] = build_human_behavior_analysis(analysis)
    policy_check = check_policy(analysis, policy)
    hash_storage = simulate_storage(analysis, target.get("algorithm", algorithm))
    recommendation = recommend_settings(
        analysis,
        target.get("algorithm", algorithm),
        profile=simulation_profile,
        user_wordlist_available=bool(wordlist_words),
        smart_profile_inputs=bool(profile_words),
    )
    simulation_preview = build_simulation_preview(
        analysis,
        target.get("algorithm", algorithm),
        recommendation.get("profile") or simulation_profile,
        recommendation.get("max_attempts"),
    )
    analysis_id = hashlib.sha256(
        json.dumps(
            {
                "target_hash": target.get("target_hash"),
                "analysis": analysis,
                "algorithm": target.get("algorithm"),
            },
            ensure_ascii=False,
            sort_keys=True,
            default=str,
        ).encode("utf-8")
    ).hexdigest()[:16]
    return {
        "analysis_id": analysis_id,
        "target": redact_sensitive(target),
        "analysis": analysis,
        "policy_check": policy_check,
        "hash_storage": hash_storage,
        "simulation_recommendation": recommendation,
        "simulation_preview": simulation_preview,
        "feature_results": {
            "pattern_intelligence": analysis["pattern_intelligence"],
            "semantic_password_intelligence": analysis["semantic_password_intelligence"],
            "human_behavior_analysis": analysis["human_behavior_analysis"],
            "attack_flow_visualizer": {
                "summary_tr": "Simülasyon başlatıldığında attack chain aşamaları canlı timeline olarak gösterilir.",
                "stages": [],
            },
            "hash_strength_simulator": {
                "selected_algorithm": target.get("algorithm", algorithm),
                "comparison": hash_storage.get("comparison", []),
                "summary_tr": "Bu karşılaştırma, aynı parolanın farklı hash algoritmalarıyla saklanması durumunda teorik dayanıklılığını gösterir.",
            },
            "gpu_benchmark_simulator": {
                "mode": "educational_estimate",
                "hardware_profile": "default_midrange_gpu",
                "note_tr": "GPU tarafı eğitim amaçlı tahmindir; bu özellik gerçek GPU cracking yapmaz.",
            },
            "dataset_intelligence": {
                "sources_used": analysis["blocklist_intelligence"].get("sources_used", []),
                "blocklist_found": analysis["blocklist_intelligence"].get("compromised", False),
                "seen_count_bucket": analysis["blocklist_intelligence"].get("seen_count_bucket", "none"),
                "pattern_frequency": analysis["blocklist_intelligence"].get("pattern_risk", "unknown"),
                "privacy_mode": analysis["blocklist_intelligence"].get("privacy_mode", "local_only"),
                "raw_password_stored": False,
            },
            "ai_security_mentor_context": {
                "pattern_intelligence": analysis["pattern_intelligence"],
                "semantic_password_intelligence": analysis["semantic_password_intelligence"],
                "human_behavior_analysis": analysis["human_behavior_analysis"],
                "dataset_intelligence": {
                    "sources_used": analysis["blocklist_intelligence"].get("sources_used", []),
                    "privacy_mode": analysis["blocklist_intelligence"].get("privacy_mode", "local_only"),
                    "raw_password_stored": False,
                },
            },
        },
        "safety": safety_metadata(),
    }


def enrich_analysis_for_backend(analysis: dict[str, Any], password: str) -> dict[str, Any]:
    """Expose stable analysis fields used by the desktop/main API contract."""
    breakdown = set(analysis.get("pattern_breakdown") or [])
    chunks = [chunk for chunk in password.replace("_", "-").replace(" ", "-").split("-") if chunk]
    alpha_chunks = [chunk for chunk in chunks if any(char.isalpha() for char in chunk)]
    dictionary_matches = analysis.get("dictionary_matches") or []
    charsets = analysis.get("charsets") or []
    score = int(analysis.get("score") or 0)
    entropy = float(analysis.get("entropy_bits") or 0)
    analysis.setdefault(
        "charset_analysis",
        {
            "types": charsets,
            "has_lower": "lower" in charsets,
            "has_upper": "upper" in charsets,
            "has_digit": "digit" in charsets,
            "has_symbol": "symbol" in charsets,
        },
    )
    analysis["detected_tokens"] = {
        "dictionary": dictionary_matches,
        "names": dictionary_matches,
        "years": [analysis.get("year_detected")] if analysis.get("year_detected") else [],
        "common_suffix": bool("common_suffix" in breakdown),
    }
    analysis["common_suffix_detected"] = bool("common_suffix" in breakdown)
    analysis["keyboard_pattern_detected"] = bool("keyboard_sequence" in breakdown)
    analysis["passphrase_detected"] = len(alpha_chunks) >= 3
    analysis["random_looking"] = bool(
        analysis.get("pattern") == "random"
        and score >= 70
        and entropy >= 45
        and not dictionary_matches
        and not analysis.get("year_detected")
        and not analysis.get("leetspeak_detected")
    )
    auto_mask = analysis.get("structure_mask") or PasswordAnalyzer()._structure_mask(password)
    analysis["auto_mask"] = auto_mask
    try:
        analysis["auto_mask_keyspace"] = MaskEngine().keyspace(auto_mask)
    except ValueError:
        analysis["auto_mask_keyspace"] = 0
    analysis["charset_size"] = charset_size_from_analysis(analysis)
    analysis["estimated_keyspace"] = estimate_effective_keyspace(analysis)
    analysis["token_analysis"] = analyze_token_structure(password)
    analysis["semantic_password_intelligence"] = analyze_semantic_password(password)
    if analysis["semantic_password_intelligence"].get("human_meaning_detected"):
        analysis["human_like"] = True
        analysis["random_looking"] = False
        analysis["predictability_score"] = max(int(analysis.get("predictability_score") or 0), 76)
    return analysis
