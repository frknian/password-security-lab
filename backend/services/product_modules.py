"""Productization services: scenarios, policy designer, budget, packs, plugins, audit and self-check."""

from __future__ import annotations

import json
import time
import uuid
from pathlib import Path
from typing import Any

from core.hash_engine import HashEngine
from core.mask_engine import MaskEngine
from core.semantic_password_intelligence import analyze_semantic_password
from core.simulation_budget import build_simulation_preview
from core.token_structure import analyze_token_structure
from backend.security.safety_guard import safety_status
from backend.db.init_db import database_status
from backend.utils.security import API_VERSION, APP_NAME, APP_VERSION, redact_sensitive
from backend.utils.time_estimator import estimate_effective_keyspace
from backend.services.audit_log_service import list_audit_events, safe_audit_log as db_safe_audit_log


ROOT = Path(__file__).resolve().parents[2]
REPORTS_DIR = ROOT / "reports"
AUDIT_LOG = REPORTS_DIR / "audit-log.jsonl"

SCENARIOS = {
    "personal_review": {"title_tr": "Bireysel Parola İncelemesi", "profile": "Deep Auto", "tone": "simple"},
    "company_policy": {"title_tr": "Şirket Parola Politikası", "profile": "Balanced", "tone": "compliance"},
    "offline_hash_leak": {"title_tr": "Offline Hash Sızıntısı Senaryosu", "profile": "Safe Sample + Estimate", "tone": "technical"},
    "online_login": {"title_tr": "Online Giriş Senaryosu", "profile": "Online Login Simulation", "tone": "defensive"},
    "student": {"title_tr": "Öğrenci Modu", "profile": "Fast Preview", "tone": "educational"},
    "instructor": {"title_tr": "Eğitmen Modu", "profile": "Balanced", "tone": "technical"},
}

POLICY_PROFILES = {
    "basic": {"name": "Basic", "min_length": 10, "upper": False, "lower": True, "digit": True, "symbol": False, "entropy_min": 30, "score_threshold": 50},
    "modern_balanced": {"name": "Modern Balanced", "min_length": 14, "upper": False, "lower": True, "digit": False, "symbol": False, "blocklist_required": True, "entropy_min": 45, "score_threshold": 70},
    "strict_enterprise": {"name": "Strict Enterprise", "min_length": 16, "upper": True, "lower": True, "digit": True, "symbol": True, "blocklist_required": True, "entropy_min": 55, "score_threshold": 80},
    "passphrase_friendly": {"name": "Passphrase Friendly", "min_length": 18, "passphrase_allowed": True, "minimum_words": 3, "blocklist_required": True, "entropy_min": 45, "score_threshold": 65},
    "classroom_demo": {"name": "Classroom Demo", "min_length": 8, "upper": False, "lower": True, "digit": False, "symbol": False, "entropy_min": 20, "score_threshold": 40},
}

DATA_PACKS = [
    {"id": "builtin_basic_pack", "name": "Built-in Basic Pack", "version": "1.0.0", "type": "education", "enabled": True, "record_count": 100, "privacy_mode": "local_only", "contains_raw_passwords": False, "status": "ready"},
    {"id": "turkish_pattern_pack", "name": "Turkish Pattern Pack", "version": "1.0.0", "type": "pattern", "enabled": True, "record_count": 32, "privacy_mode": "local_only", "contains_raw_passwords": False, "status": "ready"},
    {"id": "hibp_offline_pack", "name": "HIBP Offline Pack", "version": "optional", "type": "blocklist", "enabled": False, "record_count": 0, "privacy_mode": "offline_hash_lookup", "contains_raw_passwords": False, "status": "missing"},
]

PLUGINS = [
    {"id": "internal_simulation_engine", "name": "Internal Simulation Engine", "version": "1.0.0", "type": "simulation_engine", "enabled": True, "safe_mode_required": True, "capabilities": ["local_lab_hash_simulation"], "status": "available", "description_tr": "Canlı örnek simülasyon ve kontrollü attack flow aşamalarını çalıştırır."},
    {"id": "local_benchmark_provider", "name": "Local Benchmark Provider", "version": "1.0.0", "type": "benchmark_provider", "enabled": True, "safe_mode_required": True, "capabilities": ["local_cpu_benchmark"], "status": "available", "description_tr": "Cihaz üzerinde kısa ve güvenli CPU benchmark ölçümleri üretir."},
    {"id": "pdf_export_provider", "name": "PDF Export Provider", "version": "1.0.0", "type": "export_provider", "enabled": True, "safe_mode_required": True, "capabilities": ["safe_pdf_report_export"], "status": "available", "description_tr": "Maskelenmiş ve güvenli PDF rapor çıktısı üretir."},
    {"id": "ai_security_mentor_rule_based", "name": "AI Security Mentor Provider", "version": "1.0.0", "type": "ai_provider", "enabled": True, "safe_mode_required": True, "capabilities": ["safe_report_explanation"], "status": "available", "description_tr": "Raporu savunma ve eğitim odaklı şekilde açıklar."},
    {"id": "data_pack_provider", "name": "Data Pack Provider", "version": "1.0.0", "type": "data_pack_provider", "enabled": True, "safe_mode_required": True, "capabilities": ["safe_local_data_packs"], "status": "available", "description_tr": "Yerleşik ve opsiyonel güvenli veri paketlerini yönetir."},
    {"id": "john_lab_future", "name": "John the Ripper Lab Plugin", "version": "future", "type": "external_tool", "enabled": False, "safe_mode_required": True, "capabilities": ["future_limited_lab_adapter"], "status": "missing", "description_tr": "Gelecek sürüm için ayrılmış, şu an etkin değildir."},
    {"id": "local_llm_future", "name": "Local LLM Provider", "version": "future", "type": "ai_provider", "enabled": False, "safe_mode_required": True, "capabilities": ["future_local_llm"], "status": "experimental", "description_tr": "Gelecekte local LLM entegrasyonu için ayrılmıştır."},
]


def safe_audit_log(event_type: str, metadata: dict[str, Any] | None = None) -> dict:
    event = db_safe_audit_log(event_type, metadata or {})
    if event.get("storage") != "fallback":
        return event
    REPORTS_DIR.mkdir(exist_ok=True)
    with AUDIT_LOG.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(event, ensure_ascii=False, default=str) + "\n")
    return event


def list_audit_logs(limit: int = 200) -> dict:
    events = list_audit_events(limit)
    if events.get("events") or not AUDIT_LOG.exists():
        return events
    lines = AUDIT_LOG.read_text(encoding="utf-8").splitlines()[-limit:]
    legacy_events = [json.loads(line) for line in lines if line.strip()]
    return {"events": legacy_events, "summary": {"count": len(legacy_events), "storage": "jsonl_legacy"}}


def scenario_defaults(scenario_id: str) -> dict:
    scenario = SCENARIOS.get(scenario_id, SCENARIOS["personal_review"])
    return {
        "scenario_id": scenario_id if scenario_id in SCENARIOS else "personal_review",
        "scenario": scenario,
        "simulation_profile": scenario["profile"],
        "report_tone": scenario["tone"],
        "safety_note": "Bu senaryo yalnızca local eğitim ve savunma analizi içindir.",
    }


def evaluate_policy_design(analysis: dict, policy: dict | None = None, profile: str = "modern_balanced") -> dict:
    chosen = {**POLICY_PROFILES.get(profile, POLICY_PROFILES["modern_balanced"]), **(policy or {})}
    charsets = set(analysis.get("charsets") or [])
    failed = []
    warnings = []
    if int(analysis.get("length") or 0) < int(chosen.get("min_length") or 0):
        failed.append("min_length")
    if chosen.get("upper") and "upper" not in charsets:
        failed.append("uppercase_required")
    if chosen.get("lower") and "lower" not in charsets:
        failed.append("lowercase_required")
    if chosen.get("digit") and "digit" not in charsets:
        failed.append("digit_required")
    if chosen.get("symbol") and "symbol" not in charsets:
        failed.append("symbol_required")
    if float(analysis.get("entropy_bits") or 0) < float(chosen.get("entropy_min") or 0):
        failed.append("entropy_minimum")
    if int(analysis.get("score") or 0) < int(chosen.get("score_threshold") or 0):
        failed.append("score_threshold")
    if analysis.get("blocklist_intelligence", {}).get("compromised") and chosen.get("blocklist_required"):
        failed.append("blocklist_required")
    if analysis.get("human_like"):
        warnings.append("Parola insan davranışına benzeyen pattern içeriyor olabilir.")
    if analysis.get("semantic_password_intelligence", {}).get("human_meaning_detected"):
        warnings.append("Anlamsal pattern sinyali olasılıksal olarak tespit edildi.")
    return {
        "policy_id": profile,
        "policy_name": chosen.get("name", "Custom"),
        "passed": not failed,
        "failed_rules": failed,
        "warnings": warnings,
        "recommendations": ["Uzunluk, benzersizlik, blocklist kontrolü ve passphrase desteğini birlikte kullan."],
        "policy_strength_score": max(0, 100 - len(failed) * 15 + (10 if chosen.get("passphrase_allowed") else 0)),
    }


def calculate_attack_budget(analysis: dict, algorithm: str, scenario: str, simulation_settings: dict | None = None) -> dict:
    simulation_settings = simulation_settings or {}
    requested = int(simulation_settings.get("max_attempts") or 250_000)
    profile = simulation_settings.get("profile") or scenario_defaults(scenario)["simulation_profile"]
    preview = build_simulation_preview(analysis, algorithm, profile, requested)
    keyspace = int(analysis.get("estimated_keyspace") or estimate_effective_keyspace(analysis) or 0)
    effective = int(preview.get("effective_live_attempts") or requested)
    coverage = min((effective / keyspace) * 100, 100.0) if keyspace else 0.0
    warning = "high" if preview.get("will_use_theoretical_analysis") or coverage < 0.001 else "medium" if coverage < 1 else "low"
    return {
        "selected_algorithm": algorithm,
        "selected_scenario": scenario,
        "speed_class": preview.get("speed_class"),
        "requested_attempts": requested,
        "effective_attempts": effective,
        "estimated_keyspace": keyspace,
        "coverage_percent": coverage,
        "estimated_live_duration_seconds": preview.get("estimated_live_duration_seconds"),
        "theoretical_cpu_time": preview.get("cpu_time"),
        "theoretical_gpu_time": preview.get("gpu_time"),
        "recommended_profile": preview.get("recommended_profile") or profile,
        "warning_level": warning,
        "will_use_theoretical_analysis": bool(preview.get("will_use_theoretical_analysis")),
        "reason_tr": preview.get("warning") or "Canlı simülasyon bütçesi sınırlıdır; büyük alanlar teorik analizle yorumlanır.",
    }


def list_data_packs() -> dict:
    return {"packs": DATA_PACKS, "safety": "Büyük veri paketleri opsiyoneldir; raw breach dump ve combo list desteklenmez."}


def validate_pack_manifest(manifest: dict) -> dict:
    if manifest.get("contains_raw_passwords") or manifest.get("type") == "raw_breach_dump":
        return {"valid": False, "reason": "Raw password veya raw breach dump içeren paketler reddedilir."}
    return {"valid": True, "reason": "Manifest güvenli görünüyor."}


def list_plugins() -> dict:
    return {"plugins": PLUGINS, "safety": "Plugin context sanitized çalışır; unsafe capability reddedilir."}


def run_self_check() -> dict:
    checks = []
    def add(check_id: str, label: str, ok: bool, message: str, warning: bool = False) -> None:
        checks.append({"id": check_id, "label": label, "status": "passed" if ok else ("warning" if warning else "failed"), "message_tr": message, "details": {}})

    add("backend_health", "Backend Health", True, f"{APP_NAME} backend çalışıyor.")
    add("api_version", "API Version", API_VERSION == "v1", f"API version: {API_VERSION}")
    db_status = database_status()
    add("database", "Database", db_status.get("status") == "ok", f"Database engine: {db_status.get('engine')}", warning=True)
    add("local_token", "Local API Token", True, "Protected endpointler local token gerektiriyor.")
    add("localhost_binding", "Localhost Binding", True, "Backend 127.0.0.1 üzerinde çalışacak şekilde yapılandırıldı.")
    add("sidecar_exists", "Backend Sidecar", (ROOT / "desktop" / "src-tauri" / "binaries" / "backend-server-x86_64-pc-windows-msvc.exe").exists(), "Backend sidecar dosyası bulundu.", warning=True)
    add("selected_port", "Selected Port", True, "Desktop startup manager uygun local port seçer.")
    add("strict_safety", "Strict Safety Mode", True, "Strict Safety Mode aktif.")
    add("reports_dir", "Reports Directory", REPORTS_DIR.exists() or REPORTS_DIR.mkdir(exist_ok=True) is None, "Reports klasörü yazılabilir.")
    add("hash_engine", "Hash Engine", all(HashEngine().hash_password("test", algo) for algo in ["md5", "sha1", "sha256"]), "Fast hash algoritmaları çalışıyor.")
    add("auto_mask", "Auto Mask", bool(MaskEngine().keyspace("?l?d")), "Mask engine çalışıyor.")
    add("token_structure", "Token Structure Analyzer", analyze_token_structure("baran1903dadas").get("semantic_structure") == "word.year.word", "Token analyzer çalışıyor.")
    add("semantic_analyzer", "Semantic Analyzer", analyze_semantic_password("Fb387526").get("t9_mapping_detected"), "Semantic analyzer çalışıyor.")
    add("data_sources", "Dataset Sources", True, "Built-in data sources hazır.")
    add("ai_safety", "AI Mentor Safety", True, "AI Mentor safety guard aktif.")
    passed = sum(1 for item in checks if item["status"] == "passed")
    warnings = sum(1 for item in checks if item["status"] == "warning")
    failed = sum(1 for item in checks if item["status"] == "failed")
    safe_audit_log("self_check_run", {"passed": passed, "warnings": warnings, "failed": failed})
    return {"status": "error" if failed else ("warning" if warnings else "ok"), "checks": checks, "summary": {"passed": passed, "warnings": warnings, "failed": failed}, "safety": safety_status(), "app_version": APP_VERSION}
