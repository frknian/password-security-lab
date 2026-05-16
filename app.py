"""Professional Streamlit interface for Password Security Lab."""

from __future__ import annotations

import itertools
import hashlib
import json
import os
import secrets
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

import streamlit as st

from attacks.dictionary import load_wordlists
from backend_client import BackendClient, backend_configured, wait_for_job
from chat_ui import render_floating_ai_assistant
from core.analyzer import PasswordAnalyzer
from core.attack_engine import AttackEngine
from core.candidate_generator import CandidateGenerator
from core.data_logger import DatasetLogger
from core.education_glossary import (
    CATEGORIES as GLOSSARY_CATEGORIES,
    DIFFICULTIES as GLOSSARY_DIFFICULTIES,
    get_contextual_explanation,
    get_related_terms,
    get_term_by_id,
    list_terms as glossary_terms,
    search_terms as search_glossary_terms,
)
from core.performance import HASH_RATES, PerformanceSimulator, estimate_mask_space, human_time
from core.report_engine import ReportEngine
from core.rule_engine import RuleConfig
from core.smart_deep_simulation import build_deep_attack_plan, run_deep_attack_chain
from core.smart_simulation import PROFILE_LABELS, recommend_simulation_settings
from core.strategy_engine import StrategyEngine
from core.target_engine import TargetEngine
from utils.smart_wordlist import Profile, parse_csvish, smart_wordlist


BASE_DIR = Path(__file__).resolve().parent
REPORT_DIR = BASE_DIR / "reports"
DEFAULT_WORDLISTS = [
    str(BASE_DIR / "wordlists" / "common.txt"),
    str(BASE_DIR / "wordlists" / "names.txt"),
    str(BASE_DIR / "wordlists" / "turkish.txt"),
]


TEXT = {
    "tr": {
        "app_title": "Password Security Lab",
        "caption": "Parola davranışını analiz eden, uygun saldırı simülasyonunu seçen ve okunabilir güvenlik raporu üreten eğitim laboratuvarı.",
        "language": "Dil",
        "theme": "Tema",
        "light": "Açık",
        "dark": "Koyu",
        "input_title": "Yeni Analiz",
        "password": "Parola",
        "password_help": "Parola lab ortamında hash'e çevrilir; ardından yapısı analiz edilip kontrollü simülasyon çalıştırılır.",
        "run": "Analizi Başlat",
        "empty": "Önce bir parola gir.",
        "settings": "Simülasyon",
        "algorithm": "Hash algoritması",
        "max_attempts": "Deneme limiti",
        "threads": "Thread sayısı",
        "human_like": "Gerçekçi gecikme",
        "advanced": "Gelişmiş simülasyon",
        "rate_limit": "Rate limit (deneme/sn, 0=kapalı)",
        "lock_after": "Hesap kilidi deneme aralığı",
        "lock_delay": "Kilit bekleme süresi",
        "captcha_every": "Captcha deneme aralığı",
        "captcha_delay": "Captcha bekleme süresi",
        "rules": "Hibrit kurallar",
        "suffixes": "Ekler",
        "symbols": "Semboller",
        "capitalize": "Büyük harf varyasyonu",
        "leetspeak": "Leetspeak varyasyonu",
        "variant_limit": "Kelime başına varyasyon limiti",
        "wordlist": "Ek wordlist",
        "profile": "Akıllı wordlist profili",
        "profile_names": "İsimler",
        "profile_words": "Kelimeler",
        "profile_years": "Yıllar",
        "turkish_words": "Türkçe temel kelimeleri ekle",
        "running": "Analiz yapılıyor, strateji seçiliyor ve simülasyon çalıştırılıyor...",
        "report": "Güvenlik Raporu",
        "new": "Yeni analiz",
        "overview": "Özet",
        "analysis": "Analiz",
        "attack": "Saldırı",
        "charts": "Grafikler",
        "logs": "Loglar",
        "export": "Dışa aktar",
        "details": "Teknik detaylar",
        "insight": "Sonuç",
        "key_findings": "Önemli bulgular",
        "strength": "Güç",
        "risk": "Risk",
        "score": "Skor",
        "entropy": "Entropi",
        "pattern": "Yapı",
        "method": "Yöntem",
        "attempts": "Deneme",
        "duration": "Süre",
        "speed": "Hız",
        "found": "Parola bulundu",
        "not_found": "Parola bulunamadı",
        "main_weakness": "Ana zayıflık",
        "recommendation": "Öneri",
        "crack_time": "Kırılma süresi",
        "cpu_time": "CPU süresi",
        "gpu_time": "GPU süresi",
        "impact": "Gerçek dünya etkisi",
        "coverage": "Kapsama",
        "tested": "Denenen",
        "total_space": "Toplam alan",
        "success_probability": "Başarı ihtimali",
        "coverage_note": "Kapsama yorumu",
        "length": "Uzunluk",
        "mask": "Yapı maskesi",
        "charsets": "Karakter türleri",
        "human_behavior": "İnsan davranışı analizi",
        "reverse": "Parola reverse analizi",
        "why_attack": "Neden bu saldırı?",
        "strategy": "Saldırı stratejisi",
        "efficiency": "Verimlilik",
        "story": "Saldırgan simülasyonu",
        "candidates": "İlk aday örnekleri",
        "twins": "Benzer zayıf parola örnekleri",
        "defense": "Savunma önerisi",
        "hash_security": "Hash güvenliği",
        "progression": "Deneme ilerleyişi",
        "score_chart": "Skor dağılımı",
        "coverage_chart": "Arama alanı",
        "event_log": "Canlı süreç logu",
        "saved_log": "Kaydedilen UI logu",
        "dataset_log": "Dataset logu",
        "no_events": "Bu çalıştırmada ara event oluşmadı; sonuç yine rapora kaydedildi.",
        "download": "İndir",
        "raw_json": "Ham JSON",
        "remaining": "Kalan",
        "event": "Olay",
        "candidate": "Aday",
        "found_bool": "Bulundu",
        "algorithm_label": "Algoritma",
        "level": "Seviye",
        "salted": "Salt var mı?",
        "fast_slow": "Hızlı / yavaş hash",
        "rainbow": "Rainbow table riski",
        "modern": "Modern öneri",
        "account_lock": "Hesap kilidi",
        "captcha": "Captcha",
        "progress": "İlerleme",
        "trainer": "Canlı parola analizi",
        "trainer_empty": "Parola yazdığında skor, yapı, entropi ve iyileştirme önerileri burada canlı görünür.",
        "fix_generator": "Güçlü alternatif",
        "breach_check": "Sızıntı kontrolü",
        "breach_enabled": "HIBP k-anonymity kontrolü",
        "breach_found": "Bu parola veri sızıntılarında görülmüş olabilir.",
        "breach_clean": "Bu parola HIBP aralığında bulunmadı.",
        "breach_unavailable": "Sızıntı kontrolü yapılamadı.",
        "breach_privacy": "Kontrolde parola gönderilmez; SHA-1 hash'in yalnızca ilk 5 karakteri sorgulanır.",
        "mask_builder": "Mask saldırı oluşturucu",
        "manual_mask": "Manuel mask",
        "hybrid_mask": "Hibrit ek maskesi",
        "suggested_mask": "Önerilen mask",
        "attack_mode": "Saldırı modu",
        "attack_surface": "Saldırı yüzeyi",
        "auto_mode": "Otomatik sıralama",
        "offline": "Offline hash simülasyonu",
        "online": "Online giriş simülasyonu",
        "policy": "Politika kontrolü",
        "policy_min_length": "Minimum uzunluk",
        "policy_require_upper": "Büyük harf zorunlu",
        "policy_require_digit": "Rakam zorunlu",
        "policy_require_symbol": "Sembol zorunlu",
        "policy_pass": "Policy sonucu: geçiyor",
        "policy_fail": "Policy sonucu: geçmiyor",
        "storage_sim": "Parola saklama simülatörü",
        "benchmark": "Saldırı karşılaştırması",
        "global_stats": "Global pattern istatistikleri",
        "risk_profile": "Kullanıcı risk profili",
        "timeline": "Risk timeline",
        "glossary": "Terim sözlüğü",
        "dashboard": "Toplu analiz paneli",
        "bulk_passwords": "Toplu hızlı analiz",
        "shareable": "Paylaşılabilir rapor",
        "lab_engine": "Hashcat tarzı lab motoru",
        "selected_attack_mode": "Seçilen saldırı modu",
        "why_chosen": "Neden seçildi?",
        "tested_candidates": "Test edilen aday",
        "estimated_crack": "Kırılma süresi",
        "what_this_means": "Bu ne demek?",
        "gpu_time_short": "GPU süresi",
        "relative_power": "Göreli güç",
        "success_rate": "Başarı oranı",
        "samples": "Örnek",
        "term": "Terim",
        "description": "Açıklama",
        "nav_dashboard": "Dashboard",
        "nav_analyzer": "Parola Analizi",
        "nav_config": "Saldırı Konfigürasyonu",
        "nav_report": "Rapor",
        "nav_education": "Eğitim Rehberi",
        "security_verdict": "Security Verdict",
        "last_scan": "Son analiz özeti",
        "overall_risk_score": "Genel risk skoru",
        "attack_configuration": "Saldırı konfigürasyonu",
        "empty_dashboard": "Henüz analiz yapılmadı. İlk rapor oluşunca dashboard metrikleri burada görünecek.",
        "empty_report": "Henüz rapor yok. Parola analizi başlatınca rapor ekranı otomatik dolar.",
        "open_analyzer": "Analize git",
        "copy_hint": "Kopyalamak için alanı seçebilirsin.",
        "dictionary_settings": "Dictionary ayarları",
        "rule_settings": "Rule engine ayarları",
        "hybrid_options": "Hybrid attack seçenekleri",
        "benchmark_mode": "Benchmark modu",
        "export_report": "Raporu dışa aktar",
        "educational_help": "Bu ne demek?",
        "hashcat_logic": "Hashcat mantığı nedir?",
        "fast_vs_slow_title": "Fast hash vs slow hash",
        "safe_note": "Bu uygulama yalnızca kendi parolalarını veya izinli test verilerini analiz etmek için tasarlanmış kontrollü bir eğitim simülasyonudur.",
    },
    "en": {
        "app_title": "Password Security Lab",
        "caption": "An educational lab that analyzes password behavior, selects a suitable attack simulation, and produces a readable security report.",
        "language": "Language",
        "theme": "Theme",
        "light": "Light",
        "dark": "Dark",
        "input_title": "New Analysis",
        "password": "Password",
        "password_help": "The password is hashed inside the lab, analyzed structurally, and tested through a controlled simulation.",
        "run": "Start Analysis",
        "empty": "Enter a password first.",
        "settings": "Simulation",
        "algorithm": "Hash algorithm",
        "max_attempts": "Attempt limit",
        "threads": "Threads",
        "human_like": "Human-like delay",
        "advanced": "Advanced simulation",
        "rate_limit": "Rate limit (attempts/sec, 0=off)",
        "lock_after": "Account lock attempt interval",
        "lock_delay": "Lockout delay",
        "captcha_every": "Captcha attempt interval",
        "captcha_delay": "Captcha delay",
        "rules": "Hybrid rules",
        "suffixes": "Suffixes",
        "symbols": "Symbols",
        "capitalize": "Capitalization variants",
        "leetspeak": "Leetspeak variants",
        "variant_limit": "Variants per word limit",
        "wordlist": "Extra wordlist",
        "profile": "Smart wordlist profile",
        "profile_names": "Names",
        "profile_words": "Words",
        "profile_years": "Years",
        "turkish_words": "Include Turkish base words",
        "running": "Analyzing, selecting strategy, and running the simulation...",
        "report": "Security Report",
        "new": "New analysis",
        "overview": "Overview",
        "analysis": "Analysis",
        "attack": "Attack",
        "charts": "Charts",
        "logs": "Logs",
        "export": "Export",
        "details": "Technical details",
        "insight": "Insight",
        "key_findings": "Key findings",
        "strength": "Strength",
        "risk": "Risk",
        "score": "Score",
        "entropy": "Entropy",
        "pattern": "Pattern",
        "method": "Method",
        "attempts": "Attempts",
        "duration": "Duration",
        "speed": "Speed",
        "found": "Password found",
        "not_found": "Password not found",
        "main_weakness": "Main weakness",
        "recommendation": "Recommendation",
        "crack_time": "Crack time estimate",
        "cpu_time": "CPU time",
        "gpu_time": "GPU time",
        "impact": "Real-world impact",
        "coverage": "Coverage",
        "tested": "Tested",
        "total_space": "Total space",
        "success_probability": "Success probability",
        "coverage_note": "Coverage note",
        "length": "Length",
        "mask": "Structure mask",
        "charsets": "Character classes",
        "human_behavior": "Human behavior analysis",
        "reverse": "Password reverse analysis",
        "why_attack": "Why this attack?",
        "strategy": "Attack strategy",
        "efficiency": "Efficiency",
        "story": "Attacker simulation",
        "candidates": "First candidate examples",
        "twins": "Similar weak password examples",
        "defense": "Defense recommendation",
        "hash_security": "Hash security",
        "progression": "Attempt progression",
        "score_chart": "Score breakdown",
        "coverage_chart": "Search space",
        "event_log": "Live process log",
        "saved_log": "Saved UI log",
        "dataset_log": "Dataset log",
        "no_events": "No intermediate event was emitted in this run; the final result was still logged.",
        "download": "Download",
        "raw_json": "Raw JSON",
        "remaining": "Remaining",
        "event": "Event",
        "candidate": "Candidate",
        "found_bool": "Found",
        "algorithm_label": "Algorithm",
        "level": "Level",
        "salted": "Salted",
        "fast_slow": "Fast / slow hash",
        "rainbow": "Rainbow table risk",
        "modern": "Modern recommendation",
        "account_lock": "Account lock",
        "captcha": "Captcha",
        "progress": "Progress",
        "trainer": "Live password analysis",
        "trainer_empty": "As you type, score, structure, entropy, and improvement hints appear here.",
        "fix_generator": "Strong alternative",
        "breach_check": "Breach check",
        "breach_enabled": "HIBP k-anonymity check",
        "breach_found": "This password may have appeared in data breaches.",
        "breach_clean": "This password was not found in the HIBP range response.",
        "breach_unavailable": "Breach check could not be completed.",
        "breach_privacy": "The password is not sent; only the first 5 characters of its SHA-1 hash are queried.",
        "mask_builder": "Mask Attack Builder",
        "manual_mask": "Manual mask",
        "hybrid_mask": "Hybrid suffix mask",
        "suggested_mask": "Suggested mask",
        "attack_mode": "Attack mode",
        "attack_surface": "Attack surface",
        "auto_mode": "Automatic ordering",
        "offline": "Offline hash simulation",
        "online": "Online login simulation",
        "policy": "Policy checker",
        "policy_min_length": "Minimum length",
        "policy_require_upper": "Require uppercase",
        "policy_require_digit": "Require digit",
        "policy_require_symbol": "Require symbol",
        "policy_pass": "Policy result: pass",
        "policy_fail": "Policy result: fail",
        "storage_sim": "Password storage simulator",
        "benchmark": "Attack benchmark",
        "global_stats": "Global pattern stats",
        "risk_profile": "User risk profile",
        "timeline": "Risk timeline",
        "glossary": "Glossary",
        "dashboard": "Dashboard mode",
        "bulk_passwords": "Bulk quick analysis",
        "shareable": "Shareable report",
        "lab_engine": "Hashcat-style lab engine",
        "selected_attack_mode": "Selected attack mode",
        "why_chosen": "Why chosen?",
        "tested_candidates": "Tested candidates",
        "estimated_crack": "Estimated crack time",
        "what_this_means": "What this means",
        "gpu_time_short": "GPU time",
        "relative_power": "Relative power",
        "success_rate": "Success rate",
        "samples": "Samples",
        "term": "Term",
        "description": "Description",
        "nav_dashboard": "Dashboard",
        "nav_analyzer": "Password Analysis",
        "nav_config": "Attack Configuration",
        "nav_report": "Report",
        "nav_education": "Education Guide",
        "security_verdict": "Security Verdict",
        "last_scan": "Last scan summary",
        "overall_risk_score": "Overall risk score",
        "attack_configuration": "Attack configuration",
        "empty_dashboard": "No analysis has been run yet. Dashboard metrics will appear after the first report.",
        "empty_report": "No report yet. Start a password analysis to populate this screen.",
        "open_analyzer": "Open analyzer",
        "copy_hint": "Select the field to copy it.",
        "dictionary_settings": "Dictionary settings",
        "rule_settings": "Rule engine settings",
        "hybrid_options": "Hybrid attack options",
        "benchmark_mode": "Benchmark mode",
        "export_report": "Export report",
        "educational_help": "What this means",
        "hashcat_logic": "What is Hashcat logic?",
        "fast_vs_slow_title": "Fast hash vs slow hash",
        "safe_note": "This application is a controlled educational simulation for analyzing your own passwords or explicitly authorized test data.",
    },
}


PATTERNS = {
    "tr": {
        "dictionary": "Sözlük kelimesi",
        "name+number": "İsim + sayı",
        "word+number": "Kelime + sayı",
        "name+year": "İsim + yıl",
        "word+year": "Kelime + yıl",
        "word+symbol": "Kelime + sembol",
        "base word + common suffix": "Kelime + yaygın ek",
        "leetspeak": "Leetspeak dönüşümü",
        "keyboard_pattern": "Klavye dizilimi",
        "random": "Rastgeleye yakın",
        "No password found": "Parola bulunamadı",
    },
    "en": {},
}

ATTACKS = {
    "tr": {
        "dictionary": "Sözlük saldırısı",
        "hybrid": "Hibrit saldırı",
        "mask": "Yapı tabanlı brute force",
        "brute_force": "Limitli brute force",
    },
    "en": {
        "dictionary": "Dictionary attack",
        "hybrid": "Hybrid attack",
        "mask": "Structure-based brute force",
        "brute_force": "Limited brute force",
    },
}

ATTACKS_COMPACT = {
    "tr": {
        "dictionary": "Sözlük",
        "hybrid": "Hibrit",
        "mask": "Mask BF",
        "brute_force": "Brute force",
    },
    "en": {
        "dictionary": "Dictionary",
        "hybrid": "Hybrid",
        "mask": "Mask BF",
        "brute_force": "Brute force",
    },
}

CHARSETS = {
    "tr": {"lower": "küçük harf", "upper": "büyük harf", "digit": "rakam", "symbol": "sembol"},
    "en": {"lower": "lowercase", "upper": "uppercase", "digit": "digit", "symbol": "symbol"},
}

RISK = {
    "tr": {"HIGH": "Yüksek", "MEDIUM": "Orta", "LOW": "Düşük", "UNKNOWN": "Bilinmiyor", "CRITICAL": "Kritik", "STRONG": "Güçlü"},
    "en": {"HIGH": "High", "MEDIUM": "Medium", "LOW": "Low", "UNKNOWN": "Unknown", "CRITICAL": "Critical", "STRONG": "Strong"},
}

COMPLEXITY = {
    "tr": {"low": "Düşük", "medium": "Orta", "high": "Yüksek", "unknown": "Bilinmiyor"},
    "en": {"low": "Low", "medium": "Medium", "high": "High", "unknown": "Unknown"},
}


def setup_state() -> None:
    defaults = {
        "screen": "input",
        "lang": "tr",
        "theme": "dark",
        "analysis": None,
        "strategy": None,
        "target": None,
        "result": None,
        "report_data": None,
        "exports": None,
        "events": [],
        "candidate_examples": [],
        "ui_log_path": "",
        "smart_auto_enabled": True,
        "smart_manual_edit": False,
        "assistant_state": "closed",
        "assistant_current_report_id": "",
        "assistant_messages": [],
        "assistant_typing": False,
        "assistant_last_question": "",
        "assistant_context_cache": {},
    }
    for key, value in defaults.items():
        st.session_state.setdefault(key, value)


def tx(key: str) -> str:
    return TEXT[st.session_state.lang][key]


def local(mapping: dict, key: str | None) -> str:
    if key is None:
        return "-"
    return mapping.get(st.session_state.lang, {}).get(key, key)


def number(value: int | float | None, digits: int = 2) -> str:
    if value is None:
        return "-"
    if isinstance(value, float):
        return f"{value:.{digits}f}"
    return f"{value:,}".replace(",", ".") if st.session_state.lang == "tr" else f"{value:,}"


def pct(value: float | None, digits: int = 4) -> str:
    if value is None:
        return "-"
    return f"{value:.{digits}f}%"


def apply_theme() -> None:
    dark = st.session_state.theme == "dark"
    colors = {
        "bg": "#0B1020" if dark else "#f6f7f9",
        "panel": "#151B2E" if dark else "#ffffff",
        "panel2": "#1F2937" if dark else "#f0f3f7",
        "text": "#e7edf3" if dark else "#17202a",
        "muted": "#9aa8b6" if dark else "#5f6b76",
        "border": "#273449" if dark else "#d9e0e7",
        "accent": "#22d3ee" if dark else "#1769c2",
        "accent2": "#3b82f6",
        "good": "#22c55e",
        "warn": "#f59e0b",
        "bad": "#ef4444",
    }
    st.markdown(
        f"""
        <style>
        .stApp {{
            background:
                radial-gradient(circle at top right, rgba(34, 211, 238, 0.08), transparent 30%),
                linear-gradient(180deg, {colors["bg"]} 0%, #111827 100%);
            color: {colors["text"]};
        }}
        [data-testid="stSidebar"] {{
            display: none;
        }}
        [data-testid="collapsedControl"] {{
            display: none;
        }}
        .block-container {{
            padding-top: 1.4rem;
            max-width: 1380px;
        }}
        h1, h2, h3, h4, p, label, span, div {{
            letter-spacing: 0 !important;
        }}
        .psl-topbar {{
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 18px;
            border: 0;
            border-radius: 8px;
            padding: 4px 0 10px 0;
            margin-bottom: 4px;
            background: transparent;
            box-shadow: none;
        }}
        .psl-topbar-title {{
            font-size: 20px;
            font-weight: 840;
            color: {colors["text"]};
        }}
        .psl-topbar-subtitle {{
            color: {colors["muted"]};
            font-size: 13px;
            margin-top: 2px;
        }}
        .psl-hero {{
            background: linear-gradient(135deg, rgba(21, 27, 46, 0.94), rgba(31, 41, 55, 0.76));
            border: 1px solid {colors["border"]};
            border-radius: 8px;
            padding: 16px 20px;
            margin-bottom: 18px;
            box-shadow: 0 12px 36px rgba(0, 0, 0, 0.22);
        }}
        .psl-title {{
            font-size: 24px;
            font-weight: 760;
            color: {colors["text"]};
            margin: 0 0 8px 0;
        }}
        .psl-caption {{
            color: {colors["muted"]};
            font-size: 15px;
            line-height: 1.55;
            max-width: 920px;
            margin: 0;
        }}
        .psl-panel {{
            background: linear-gradient(180deg, rgba(21, 27, 46, 0.96), rgba(17, 24, 39, 0.92));
            border: 1px solid {colors["border"]};
            border-radius: 8px;
            padding: 16px 18px;
            margin-bottom: 14px;
            box-shadow: 0 14px 38px rgba(0, 0, 0, 0.18);
            transition: transform 160ms ease, border-color 160ms ease, box-shadow 160ms ease;
        }}
        .psl-panel:hover {{
            transform: translateY(-1px);
            border-color: rgba(34, 211, 238, 0.38);
            box-shadow: 0 18px 46px rgba(0, 0, 0, 0.24);
        }}
        .psl-panel h3 {{
            margin-top: 0;
            font-size: 17px;
        }}
        .psl-muted {{
            color: {colors["muted"]};
            font-size: 13px;
            line-height: 1.5;
        }}
        .psl-insight {{
            border-left: 4px solid {colors["accent"]};
            background: {colors["panel2"]};
            border-radius: 8px;
            padding: 15px 18px;
            margin-bottom: 14px;
            font-size: 16px;
            line-height: 1.5;
        }}
        .psl-risk {{
            display: inline-block;
            border-radius: 999px;
            padding: 4px 10px;
            font-weight: 760;
            font-size: 12px;
            color: #fff;
            margin-right: 8px;
        }}
        .psl-risk-critical, .psl-risk-high {{ background: {colors["bad"]}; }}
        .psl-risk-medium {{ background: {colors["warn"]}; }}
        .psl-risk-strong, .psl-risk-low {{ background: {colors["good"]}; }}
        .psl-header {{
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 16px;
            margin: 4px 0 18px 0;
        }}
        .psl-kicker {{
            color: {colors["accent"]};
            text-transform: uppercase;
            font-size: 11px;
            font-weight: 780;
            letter-spacing: .08em !important;
            margin-bottom: 6px;
        }}
        .psl-page-title {{
            margin: 0;
            font-size: clamp(24px, 3vw, 34px);
            color: {colors["text"]};
            font-weight: 820;
        }}
        .psl-page-subtitle {{
            color: {colors["muted"]};
            margin-top: 6px;
            max-width: 900px;
            line-height: 1.55;
        }}
        .psl-card-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
            gap: 14px;
            margin: 14px 0;
        }}
        .psl-card {{
            background: linear-gradient(180deg, rgba(21, 27, 46, .96), rgba(31, 41, 55, .80));
            border: 1px solid {colors["border"]};
            border-radius: 8px;
            padding: 16px;
            box-shadow: 0 12px 34px rgba(0, 0, 0, .20);
            min-height: 112px;
            transition: transform 160ms ease, border-color 160ms ease;
        }}
        .psl-card:hover {{
            transform: translateY(-2px);
            border-color: rgba(34, 211, 238, .44);
        }}
        .psl-card-label {{
            color: {colors["muted"]};
            font-size: 12px;
            text-transform: uppercase;
            font-weight: 760;
            letter-spacing: .06em !important;
        }}
        .psl-card-value {{
            margin-top: 10px;
            color: {colors["text"]};
            font-size: clamp(21px, 2.4vw, 30px);
            font-weight: 820;
            overflow-wrap: anywhere;
        }}
        .psl-card-note {{
            color: {colors["muted"]};
            margin-top: 8px;
            font-size: 13px;
            line-height: 1.45;
        }}
        .psl-verdict {{
            background: linear-gradient(135deg, rgba(21, 27, 46, .98), rgba(15, 23, 42, .88));
            border: 1px solid rgba(34, 211, 238, .28);
            border-radius: 8px;
            padding: 22px;
            margin-bottom: 16px;
            box-shadow: 0 18px 50px rgba(0, 0, 0, .28);
        }}
        .psl-verdict-title {{
            font-size: clamp(24px, 3.2vw, 42px);
            font-weight: 860;
            color: {colors["text"]};
            margin: 8px 0;
        }}
        .psl-verdict-copy {{
            color: {colors["muted"]};
            font-size: 15px;
            line-height: 1.6;
        }}
        .psl-gauge-wrap {{
            display: flex;
            align-items: center;
            gap: 18px;
            flex-wrap: wrap;
        }}
        .psl-gauge {{
            width: 132px;
            height: 132px;
            border-radius: 50%;
            display: grid;
            place-items: center;
            background: conic-gradient(var(--gauge-color) calc(var(--score) * 1%), rgba(148, 163, 184, .15) 0);
            box-shadow: inset 0 0 0 1px rgba(255,255,255,.06), 0 14px 36px rgba(0,0,0,.24);
        }}
        .psl-gauge-inner {{
            width: 94px;
            height: 94px;
            border-radius: 50%;
            display: grid;
            place-items: center;
            background: {colors["panel"]};
            color: {colors["text"]};
            font-size: 24px;
            font-weight: 840;
        }}
        .psl-help {{
            border-left: 3px solid {colors["accent"]};
            background: rgba(34, 211, 238, .08);
            padding: 12px 14px;
            border-radius: 8px;
            color: {colors["muted"]};
            line-height: 1.5;
            margin: 10px 0;
        }}
        .psl-skeleton {{
            height: 116px;
            border-radius: 8px;
            background: linear-gradient(90deg, rgba(148,163,184,.08), rgba(148,163,184,.18), rgba(148,163,184,.08));
            background-size: 200% 100%;
            animation: psl-shimmer 1.35s infinite linear;
            border: 1px solid {colors["border"]};
        }}
        @keyframes psl-shimmer {{
            0% {{ background-position: 200% 0; }}
            100% {{ background-position: -200% 0; }}
        }}
        div[data-testid="stMetric"] {{
            background: {colors["panel"]};
            border: 1px solid {colors["border"]};
            border-radius: 8px;
            padding: 12px 14px;
        }}
        div[data-testid="stMetricLabel"] p {{
            color: {colors["muted"]};
            font-size: 12px;
        }}
        div[data-testid="stMetricValue"] {{
            font-size: clamp(17px, 2.1vw, 26px);
            line-height: 1.15;
            overflow-wrap: anywhere;
            word-break: normal;
        }}
        .stTabs [data-baseweb="tab-list"] {{
            gap: 6px;
            border-bottom: 1px solid {colors["border"]};
        }}
        .stTabs [data-baseweb="tab"] {{
            border-radius: 8px 8px 0 0;
            padding: 10px 14px;
        }}
        div[data-testid="stRadio"] [role="radiogroup"] {{
            gap: 8px;
            flex-wrap: nowrap;
        }}
        div[data-testid="stSelectbox"] {{
            min-width: 120px;
        }}
        div[data-testid="stSelectbox"] div[data-baseweb="select"] {{
            min-height: 38px;
        }}
        div[data-testid="stSelectbox"] [data-baseweb="select"] > div {{
            white-space: nowrap;
        }}
        code {{
            border-radius: 6px;
        }}
        .st-key-ai_assistant_shell,
        .st-key-ai_assistant_shell_expanded {{
            position: fixed !important;
            right: 22px !important;
            bottom: 22px !important;
            width: min(420px, calc(100vw - 32px)) !important;
            z-index: 9999 !important;
            background: linear-gradient(145deg, rgba(21, 27, 46, .96), rgba(15, 23, 42, .94));
            border: 1px solid rgba(34, 211, 238, .22);
            border-radius: 8px;
            padding: 12px;
            box-shadow: 0 22px 60px rgba(0, 0, 0, .42);
            backdrop-filter: blur(14px);
        }}
        div[data-testid="stVerticalBlockBorderWrapper"]:has(.st-key-ai_assistant_shell),
        div[data-testid="stVerticalBlockBorderWrapper"]:has(.st-key-ai_assistant_shell_expanded) {{
            position: fixed;
            right: 22px;
            bottom: 22px;
            width: min(420px, calc(100vw - 32px));
            z-index: 9999;
        }}
        div[data-testid="stVerticalBlockBorderWrapper"]:has(.st-key-ai_assistant_shell_expanded) {{
            width: min(640px, calc(100vw - 32px));
        }}
        .st-key-ai_assistant_shell_expanded {{
            width: min(640px, calc(100vw - 32px)) !important;
        }}
        .st-key-ai_assistant_shell [data-testid="stVerticalBlockBorderWrapper"],
        .st-key-ai_assistant_shell_expanded [data-testid="stVerticalBlockBorderWrapper"] {{
            background: linear-gradient(145deg, rgba(21, 27, 46, .96), rgba(15, 23, 42, .94));
            border: 1px solid rgba(34, 211, 238, .22);
            box-shadow: 0 22px 60px rgba(0, 0, 0, .42);
            backdrop-filter: blur(14px);
        }}
        .psl-ai-closed {{
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 12px;
        }}
        .psl-ai-closed-title,
        .psl-ai-minimized-title,
        .psl-ai-header-title {{
            color: {colors["text"]};
            font-weight: 820;
            font-size: 15px;
        }}
        .psl-ai-closed-note,
        .psl-ai-minimized-note,
        .psl-ai-header-subtitle,
        .psl-ai-footer,
        .psl-ai-suggest-title {{
            color: {colors["muted"]};
            font-size: 12px;
            line-height: 1.35;
        }}
        .psl-ai-panel,
        .psl-ai-panel-expanded {{
            max-height: min(650px, calc(100vh - 56px));
            overflow: hidden;
        }}
        .psl-ai-panel-expanded {{
            width: min(640px, calc(100vw - 32px));
        }}
        .psl-ai-messages {{
            max-height: 310px;
            overflow-y: auto;
            padding: 8px 2px;
            margin: 8px 0;
            scrollbar-width: thin;
        }}
        .psl-ai-message {{
            border-radius: 8px;
            padding: 10px 12px;
            margin: 8px 0;
            line-height: 1.45;
            font-size: 13px;
            border: 1px solid {colors["border"]};
            overflow-wrap: anywhere;
        }}
        .psl-ai-message-assistant {{
            background: rgba(34, 211, 238, .08);
            color: {colors["text"]};
        }}
        .psl-ai-message-user {{
            background: rgba(59, 130, 246, .18);
            color: {colors["text"]};
            margin-left: 26px;
        }}
        .psl-ai-message-label {{
            color: {colors["muted"]};
            font-size: 11px;
            font-weight: 720;
            margin-bottom: 4px;
        }}
        .psl-ai-suggest-title {{
            margin: 10px 0 6px;
            font-weight: 760;
        }}
        .psl-ai-footer {{
            border-top: 1px solid {colors["border"]};
            margin-top: 10px;
            padding-top: 8px;
        }}
        .psl-ai-typing {{
            color: {colors["accent"]};
            font-size: 12px;
            padding: 6px 0;
        }}
        .st-key-ai_assistant_shell button,
        .st-key-ai_assistant_shell_expanded button {{
            border-radius: 8px !important;
            transition: border-color .16s ease, transform .16s ease, background .16s ease;
        }}
        .st-key-ai_assistant_shell button:hover,
        .st-key-ai_assistant_shell_expanded button:hover {{
            border-color: {colors["accent"]} !important;
            transform: translateY(-1px);
        }}
        @media (max-width: 760px) {{
            .psl-header {{ align-items: flex-start; flex-direction: column; }}
            .psl-gauge-wrap {{ align-items: flex-start; }}
            .psl-card {{ min-height: auto; }}
            div[data-testid="stVerticalBlockBorderWrapper"]:has(.st-key-ai_assistant_shell),
            div[data-testid="stVerticalBlockBorderWrapper"]:has(.st-key-ai_assistant_shell_expanded) {{
                left: 12px;
                right: 12px;
                bottom: 12px;
                width: auto;
            }}
            .st-key-ai_assistant_shell,
            .st-key-ai_assistant_shell_expanded {{
                left: 12px !important;
                right: 12px !important;
                bottom: 12px !important;
                width: auto !important;
            }}
            .psl-ai-message-user {{
                margin-left: 0;
            }}
        }}
        </style>
        """,
        unsafe_allow_html=True,
    )


def hero() -> None:
    st.markdown(
        f"""
        <div class="psl-hero">
            <div class="psl-title">{tx("app_title")}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def topbar_controls() -> None:
    title_col, lang_col, theme_col = st.columns([1.0, 0.16, 0.16], vertical_alignment="center")
    with title_col:
        st.markdown(
            """
            <div class="psl-topbar">
                <div>
                    <div class="psl-topbar-title">Password Security Lab</div>
                    <div class="psl-topbar-subtitle">Local password behavior and attack simulation lab</div>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with lang_col:
        lang_label = st.selectbox(tx("language"), ["Türkçe", "English"], index=0 if st.session_state.lang == "tr" else 1, label_visibility="collapsed")
        st.session_state.lang = "tr" if lang_label == "Türkçe" else "en"
    with theme_col:
        theme_options = [tx("dark"), tx("light")]
        theme_label = st.selectbox(tx("theme"), theme_options, index=0 if st.session_state.theme == "dark" else 1, label_visibility="collapsed")
        st.session_state.theme = "dark" if theme_label == tx("dark") else "light"


def page_header(title: str, subtitle: str = "", kicker: str = "Threat Intelligence Lab") -> None:
    st.markdown(
        f"""
        <div class="psl-header">
            <div>
                <div class="psl-kicker">{kicker}</div>
                <h1 class="psl-page-title">{title}</h1>
                <div class="psl-page-subtitle">{subtitle}</div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def metric_card(label: str, value: str, note: str = "", tone: str = "neutral") -> None:
    color = {"danger": "#ef4444", "warning": "#f59e0b", "success": "#22c55e", "primary": "#22d3ee"}.get(tone, "#94a3b8")
    st.markdown(
        f"""
        <div class="psl-card" style="border-top: 3px solid {color};">
            <div class="psl-card-label">{label}</div>
            <div class="psl-card-value">{value}</div>
            <div class="psl-card-note">{note}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def risk_tone(label: str) -> str:
    if label in {"CRITICAL", "HIGH"}:
        return "danger"
    if label == "MEDIUM":
        return "warning"
    return "success"


def risk_score_value(analysis: dict | None) -> int:
    if not analysis:
        return 0
    return max(0, min(100, int(analysis.get("predictability_score", 0))))


def risk_gauge(score: int, label: str) -> None:
    color = "#22c55e"
    if score >= 70:
        color = "#ef4444"
    elif score >= 40:
        color = "#f59e0b"
    st.markdown(
        f"""
        <div class="psl-gauge-wrap">
            <div class="psl-gauge" style="--score:{score};--gauge-color:{color};">
                <div class="psl-gauge-inner">{score}</div>
            </div>
            <div>
                <div class="psl-card-label">{tx("overall_risk_score")}</div>
                <div class="psl-card-value">{label}</div>
                <div class="psl-card-note">0 güvenli tarafa, 100 yüksek tahmin edilebilirliğe yakındır.</div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def empty_state(message: str) -> None:
    st.info(message)
    st.markdown(
        """
        <div class="psl-card-grid">
            <div class="psl-skeleton"></div>
            <div class="psl-skeleton"></div>
            <div class="psl-skeleton"></div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def help_box(text: str) -> None:
    st.markdown(f'<div class="psl-help"><strong>{tx("educational_help")}:</strong> {text}</div>', unsafe_allow_html=True)


def make_rule_config(suffixes: str, symbols: str, use_capitalize: bool, use_leetspeak: bool, max_variants: int) -> RuleConfig:
    return RuleConfig(
        suffixes=[item.strip() for item in suffixes.split(",") if item.strip()],
        symbols=[item.strip() for item in symbols.split(",") if item.strip()],
        use_capitalize=use_capitalize,
        use_leetspeak=use_leetspeak,
        max_variants_per_word=max_variants,
    )


def build_config(values: dict) -> dict:
    online_mode = values.get("attack_surface") == "online"
    rate_limit = float(values["rate_limit"])
    lock_after = int(values["lock_after"])
    lock_delay = float(values["lock_delay"])
    captcha_every = int(values["captcha_every"])
    captcha_delay = float(values["captcha_delay"])
    if online_mode:
        rate_limit = rate_limit or 5.0
        lock_after = lock_after or 25
        lock_delay = lock_delay or 1.0
        captcha_every = captcha_every or 50
        captcha_delay = captcha_delay or 1.0
    brute_min = int(values.get("brute_min_length", 1))
    brute_max = max(int(values.get("brute_max_length", 4)), brute_min)
    return {
        "algorithm": values["algorithm"],
        "wordlists": values["wordlists"],
        "max_attempts": int(values["max_attempts"]),
        "progress_every": 25,
        "jitter_delay": 0.02 if values["human_like"] else 0.0,
        "jitter_every": 250,
        "rule_config": values["rule_config"],
        "threads": int(values["threads"]),
        "rate_limit_per_second": rate_limit,
        "account_lock_after": lock_after,
        "lockout_seconds": lock_delay,
        "captcha_every": captcha_every,
        "captcha_delay": captcha_delay,
        "mask": values.get("manual_mask") or "",
        "hybrid_mask": values.get("hybrid_mask") or "",
        "min_length": brute_min,
        "max_length": brute_max,
        "charset_names": values.get("brute_charsets") or ["lower", "digits"],
        "breach_check": bool(values.get("breach_check", False)),
        "attack_surface": values.get("attack_surface", "offline"),
        "selected_attack_mode": values.get("selected_attack_mode", "auto"),
        "policy": values.get("policy", {}),
        "simulation_recommendation": values.get("simulation_recommendation", {}),
        "deep_simulation_enabled": bool(values.get("deep_simulation_enabled", False)),
        "deep_settings": values.get("deep_settings", {}),
    }


def write_uploaded_wordlist(uploaded) -> str | None:
    if not uploaded:
        return None
    temp = tempfile.NamedTemporaryFile(delete=False, suffix=".txt")
    temp.write(uploaded.getvalue())
    temp.close()
    return temp.name


def write_profile_wordlist(names: str, words: str, years: str, include_turkish: bool) -> str | None:
    profile = Profile(names=parse_csvish(names), words=parse_csvish(words), years=parse_csvish(years))
    generated = smart_wordlist(profile, include_turkish=include_turkish, limit=5000)
    if not generated:
        return None
    temp = tempfile.NamedTemporaryFile(delete=False, suffix=".txt", mode="w", encoding="utf-8")
    temp.write("\n".join(generated))
    temp.close()
    return temp.name


def save_ui_log(payload: dict, events: list[dict]) -> str:
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    path = REPORT_DIR / f"ui-session-{time.strftime('%Y%m%d-%H%M%S')}.jsonl"
    rows = [
        {"type": "summary", "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"), **payload},
        *[
            {"type": "event", "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"), "event": event}
            for event in events
        ],
    ]
    path.write_text("\n".join(json.dumps(row, ensure_ascii=False) for row in rows), encoding="utf-8")
    return str(path)


def breach_check(password: str) -> dict:
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]
    request = urllib.request.Request(
        f"https://api.pwnedpasswords.com/range/{prefix}",
        headers={"Add-Padding": "true", "User-Agent": "PasswordSecurityLab/1.0"},
    )
    try:
        with urllib.request.urlopen(request, timeout=4) as response:
            body = response.read().decode("utf-8", errors="replace")
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return {"status": "unavailable", "count": 0, "prefix": prefix, "error": str(exc)}

    for line in body.splitlines():
        item_suffix, _, count = line.partition(":")
        if item_suffix.strip().upper() == suffix:
            return {"status": "found", "count": int(count or 0), "prefix": prefix}
    return {"status": "clean", "count": 0, "prefix": prefix}


def passphrase_generator(lang: str = "tr") -> str:
    words = {
        "tr": ["nehir", "gezegen", "kahve", "pusula", "liman", "bulut", "kitap", "orman", "merkez", "atlas"],
        "en": ["river", "planet", "coffee", "compass", "harbor", "cloud", "book", "forest", "center", "atlas"],
    }[lang]
    selected = [secrets.choice(words) for _ in range(3)]
    return "-".join([*selected, f"{secrets.randbelow(90) + 10}"])


def tailored_strong_alternative(password: str, analysis: dict, lang: str = "tr") -> str:
    word_bank = {
        "tr": ["nehir", "atlas", "pusula", "liman", "orman", "merkez", "bulut", "kitap"],
        "en": ["river", "atlas", "compass", "harbor", "forest", "center", "cloud", "book"],
    }[lang]
    digits = f"{secrets.randbelow(90) + 10}"
    pattern = analysis.get("pattern")
    if pattern in {"name+number", "word+number", "name+year", "word+year"} or analysis.get("dictionary_matches"):
        selected: list[str] = []
        while len(selected) < 3:
            item = secrets.choice(word_bank)
            if item not in selected and item.lower() not in password.lower():
                selected.append(item)
        return "-".join([*selected, digits])
    if analysis.get("length", 0) < 12:
        return "-".join([secrets.choice(word_bank), secrets.choice(word_bank), secrets.choice(word_bank), digits])
    if "symbol" not in analysis.get("charsets", []):
        return f"{secrets.choice(word_bank)}-{secrets.choice(word_bank)}-{digits}!"
    return passphrase_generator(lang)


def trainer_feedback(password: str, wordlist_words: list[str]) -> dict | None:
    if not password:
        return None
    analysis = PasswordAnalyzer().analyze(password, wordlist_words).to_dict()
    hints = []
    if st.session_state.lang == "tr":
        if analysis["length"] < 14:
            hints.append("Bir kelime daha ekle veya uzunluğu 14+ karaktere çıkar.")
        if analysis.get("year_detected"):
            hints.append("Yıl bilgisini kaldır veya tahmin edilemeyen bir parçayla değiştir.")
        if analysis.get("pattern") != "random":
            hints.append("İsim/kelime + sayı kalıbını parola cümlesine dönüştür.")
        if len(analysis.get("charsets", [])) < 3:
            hints.append("Karakter çeşitliliğini artır, ama sadece sona tek sembol eklemekle yetinme.")
    else:
        if analysis["length"] < 14:
            hints.append("Add one more word or move beyond 14 characters.")
        if analysis.get("year_detected"):
            hints.append("Remove year-like values or replace them with less predictable text.")
        if analysis.get("pattern") != "random":
            hints.append("Turn the word/name + number pattern into a passphrase.")
        if len(analysis.get("charsets", [])) < 3:
            hints.append("Increase variety, but do not rely on one trailing symbol only.")
    return {"analysis": analysis, "hints": hints[:4], "fix": tailored_strong_alternative(password, analysis, st.session_state.lang)}


def policy_result(analysis: dict, policy: dict) -> dict:
    checks = {
        "length": int(analysis.get("length", 0)) >= int(policy["min_length"]),
        "upper": (not policy["upper"]) or ("upper" in analysis.get("charsets", [])),
        "digit": (not policy["digit"]) or ("digit" in analysis.get("charsets", [])),
        "symbol": (not policy["symbol"]) or ("symbol" in analysis.get("charsets", [])),
    }
    return {"passed": all(checks.values()), "checks": checks}


def storage_rows(report: dict) -> list[dict]:
    total_space = int(report.get("coverage", {}).get("total_space") or 0)
    if total_space <= 0:
        return []
    rows = []
    for algorithm in ["md5", "sha256", "bcrypt", "scrypt", "argon2"]:
        profile = PerformanceSimulator().crack_time(total_space, algorithm, 4)
        rows.append(
            {
                tx("algorithm_label"): algorithm,
                "CPU": human_time(profile["cpu_seconds"]),
                tx("gpu_time_short"): human_time(profile["gpu_seconds"]),
                "GPU h/s": HASH_RATES[algorithm]["gpu"],
            }
        )
    return rows


def benchmark_rows(result: dict, analysis: dict, report: dict) -> list[dict]:
    total = max(int(report.get("coverage", {}).get("total_space") or 1), 1)
    found_mode = result.get("attack_type")
    base_attempts = max(int(result.get("attempts") or 1), 1)
    rows = []
    for mode, multiplier in [("dictionary", 0.18), ("hybrid", 0.42), ("mask", 1.0), ("brute_force", 1.8)]:
        estimated = base_attempts if mode == found_mode else min(int(total * multiplier), int(result.get("attempts", 1) * (1 + multiplier * 4)))
        rows.append(
            {
                tx("method"): local(ATTACKS_COMPACT, mode),
                tx("attempts"): max(estimated, 1),
            tx("success_rate"): round(min(max(estimated / total, 0), 1) * 100, 6),
            }
        )
    return rows


def risk_timeline_rows(report: dict) -> list[dict]:
    total = int(report.get("coverage", {}).get("total_space") or 0)
    if total <= 0:
        return []
    base_gpu = HASH_RATES["sha256"]["gpu"]
    return [
        {"year": 2020, tx("gpu_time_short"): human_time(total / (base_gpu * 0.20)), tx("relative_power"): 20},
        {"year": 2023, tx("gpu_time_short"): human_time(total / (base_gpu * 0.55)), tx("relative_power"): 55},
        {"year": 2026, tx("gpu_time_short"): human_time(total / base_gpu), tx("relative_power"): 100},
        {"year": 2029, tx("gpu_time_short"): human_time(total / (base_gpu * 2.2)), tx("relative_power"): 220},
    ]


def global_stats_rows() -> list[dict]:
    rows = DatasetLogger(REPORT_DIR).strategy_stats()
    return [
        {
            tx("pattern"): row.get("pattern", "-"),
            tx("method"): local(ATTACKS_COMPACT, row.get("attack")),
            tx("success_rate"): round(float(row.get("success_rate") or 0) * 100, 2),
            "avg_attempts": int(row.get("avg_attempts") or 0),
            tx("samples"): int(row.get("samples") or 0),
        }
        for row in rows
    ]


def glossary_rows() -> list[dict]:
    if st.session_state.lang == "en":
        data = [
            ("Entropy", "An estimate of uncertainty. Higher entropy means a larger search space."),
            ("Mask attack", "A brute-force simulation constrained by a structure such as ?u?l?l?d."),
            ("Hybrid attack", "Wordlist candidates mutated with years, digits, symbols, capitalization, and leetspeak."),
            ("Coverage", "The percentage of estimated candidate space tested in this run."),
            ("K-anonymity", "A privacy-preserving lookup where only a hash prefix is sent."),
            ("Salt", "Random per-password data added before hashing to prevent identical hashes."),
            ("Fast hash", "Hash algorithms like MD5/SHA that are cheap to test at high speed."),
            ("Slow hash", "Password hashes like bcrypt/scrypt/argon2 that intentionally slow guessing."),
        ]
    else:
        data = [
            ("Entropi", "Belirsizlik tahminidir. Yüksek entropi daha geniş arama alanı demektir."),
            ("Mask attack", "?u?l?l?d gibi bir yapıyla sınırlandırılmış brute force simülasyonudur."),
            ("Hibrit saldırı", "Wordlist adaylarını yıl, rakam, sembol, büyük harf ve leetspeak kurallarıyla çoğaltır."),
            ("Coverage", "Bu çalıştırmada tahmini aday alanının yüzde kaçının denendiğini gösterir."),
            ("K-anonymity", "Gizlilik için yalnızca hash prefix'i gönderilen sorgu yöntemidir."),
            ("Salt", "Aynı parolaların aynı hash'i üretmesini engelleyen rastgele ek veridir."),
            ("Hızlı hash", "MD5/SHA gibi çok yüksek hızda denenebilen hash türleridir."),
            ("Yavaş hash", "bcrypt/scrypt/argon2 gibi tahmin hızını bilinçli düşüren parola hash'leridir."),
        ]
    return [{tx("term"): term, tx("description"): description} for term, description in data]


def glossary_rows() -> list[dict]:
    return [
        {
            tx("term"): term["title"],
            "English": term["english"],
            "Kategori": term["category"],
            "Zorluk": term["difficulty"],
            tx("description"): term["short_definition"],
        }
        for term in glossary_terms()
    ]


def preview_analysis_for_recommendation(password: str, profile_names: str, profile_words: str) -> dict:
    if not password:
        return {
            "length": 0,
            "entropy_bits": 0,
            "score": 0,
            "risk": "UNKNOWN",
            "pattern": "random",
            "dictionary_matches": [],
            "charsets": [],
        }
    try:
        words = load_wordlists(DEFAULT_WORDLISTS)
    except OSError:
        words = []
    words.extend(parse_csvish(profile_names))
    words.extend(parse_csvish(profile_words))
    return PasswordAnalyzer().analyze(password, words).to_dict()


def localized_profile_name(profile: str) -> str:
    if st.session_state.lang == "en":
        return profile
    names = {
        "Auto Recommended": "Otomatik önerilen",
        "Fast Preview": "Hızlı önizleme",
        "Balanced": "Dengeli",
        "Deep Analysis": "Derin analiz",
        "Deep Auto": "Derin otomatik",
        "Deep Analysis+": "Derin analiz+",
        "Online Login Simulation": "Online giriş simülasyonu",
        "Offline Hash Leak Simulation": "Offline hash sızıntısı simülasyonu",
        "Educational Demo": "Eğitim demosu",
    }
    return names.get(profile, profile)


def simulation_preview_rows(recommendation: dict) -> list[dict]:
    label = "Ayar" if st.session_state.lang == "tr" else "Setting"
    value = "Değer" if st.session_state.lang == "tr" else "Value"
    return [
        {label: "Profile", value: localized_profile_name(recommendation.get("profile", "-"))},
        {label: tx("attack_mode"), value: recommendation.get("attack_mode", "-")},
        {label: tx("max_attempts"), value: number(recommendation.get("max_attempts"))},
        {label: tx("threads"), value: recommendation.get("threads", "-")},
        {label: tx("attack_surface"), value: recommendation.get("attack_surface", "-")},
        {label: tx("rate_limit"), value: recommendation.get("rate_limit", 0)},
        {label: tx("captcha"), value: recommendation.get("captcha_every", 0)},
    ]


def simulation_focus_text(recommendation: dict, algorithm: str) -> str:
    focus = recommendation.get("explanation_focus")
    if st.session_state.lang == "en":
        if focus == "online_login_defense":
            return "Online mode simulates rate limits, lockouts, and captcha locally. It never sends login requests."
        if focus == "slow_hash_storage":
            return f"{algorithm} is a slow password hash family; the lab uses lower attempts and emphasizes storage defense."
        if focus == "educational_demo":
            return "Educational demo keeps attempts low and explains why the selected attack would or would not work."
        return "Offline hash leak mode assumes the hash is already available locally, so rate limits and lockouts do not apply."
    if focus == "online_login_defense":
        return "Online mod rate limit, hesap kilidi ve captcha savunmalarını yerel olarak simüle eder. Gerçek login isteği göndermez."
    if focus == "slow_hash_storage":
        return f"{algorithm} yavaş parola hash ailesindedir; lab daha düşük deneme limitiyle saklama güvenliğine odaklanır."
    if focus == "educational_demo":
        return "Eğitim demosu deneme sayısını düşük tutar ve seçilen saldırının neden çalışıp çalışmadığını açıklar."
    return "Offline hash sızıntısı modu hash'in yerel olarak elde olduğunu varsayar; rate limit ve hesap kilidi uygulanmaz."


def deep_plan_preview_rows(plan: dict) -> list[dict]:
    return [
        {
            "Aşama" if st.session_state.lang == "tr" else "Stage": index,
            "Mod" if st.session_state.lang == "tr" else "Mode": stage,
        }
        for index, stage in enumerate(plan.get("attack_chain", []), start=1)
    ]


def try_backend_password_simulation(password: str, config: dict, progress_bar, status_box) -> bool:
    if not backend_configured():
        return False
    client = BackendClient()
    if not client.health():
        status_box.warning("Backend API yanıt vermiyor; lokal Streamlit motoru kullanılacak.")
        return False

    wordlist_words = load_wordlists(config["wordlists"])[:10_000]
    recommendation = config.get("simulation_recommendation", {})
    payload = {
        "input_value": password,
        "input_type": "password",
        "algorithm": config.get("algorithm", "sha256"),
        "selected_attack_mode": config.get("selected_attack_mode", recommendation.get("attack_mode", "auto")),
        "simulation_profile": recommendation.get("profile", recommendation.get("selected_profile", "Deep Auto")),
        "max_attempts": int(config.get("max_attempts", 250_000)),
        "threads": int(config.get("threads", 4)),
        "wordlist_words": wordlist_words,
        "manual_mask": config.get("manual_mask", ""),
        "hybrid_mask": config.get("hybrid_mask", ""),
        "deep_simulation_enabled": bool(config.get("deep_simulation_enabled", True)),
        "rule_config": getattr(config.get("rule_config"), "__dict__", {}),
        "realistic": {
            "rate_limit": config.get("rate_limit_per_second", 0),
            "account_lock_after": config.get("account_lock_after", 0),
            "lockout_delay_seconds": config.get("lockout_seconds", 0),
            "captcha_every": config.get("captcha_every", 0),
            "captcha_delay_seconds": config.get("captcha_delay", 0),
            "attack_surface": config.get("attack_surface", "offline"),
        },
        "progress_every": int(config.get("progress_every", 500)),
    }
    started = client.post("/api/simulation/start", payload)
    job_id = started["job_id"]

    def on_status(status: dict) -> None:
        tested = int(status.get("tested") or 0)
        maximum = max(int(status.get("max_attempts") or payload["max_attempts"]), 1)
        progress_bar.progress(min(tested / maximum, 1.0))
        status_box.write(
            f"backend:{status.get('stage', '-')} | {tx('attempts')}={tested} | "
            f"{tx('speed')}={status.get('candidates_per_second', 0)}/sn | "
            f"{tx('candidate')}={status.get('current_candidate_sample') or '-'}"
        )

    final_status = wait_for_job(client, job_id, on_status)
    if final_status.get("status") == "failed":
        raise RuntimeError(final_status.get("error") or "Backend simulation failed.")
    report_id = final_status.get("report_id")
    if not report_id:
        if final_status.get("status") == "cancelled":
            raise RuntimeError("Backend simulation was cancelled before a report could be created.")
        raise RuntimeError("Backend did not return a report id.")

    report_payload = client.get(f"/api/report/{report_id}")
    result = report_payload["result"]
    report = report_payload["report"]
    target = TargetEngine.prepare(password, "password", config.get("algorithm", "sha256")).to_dict()
    exports = {} if os.environ.get("PSL_DESKTOP_PRIVACY") == "1" else ReportEngine().write_exports(report, result, REPORT_DIR)
    ui_log_path = save_ui_log(
        {
            "analysis": report.get("analysis", result.get("analysis", {})),
            "result": result,
            "report": {
                "insight": report.get("insight"),
                "coverage": report.get("coverage"),
                "hash_security": report.get("hash_security"),
            },
            "backend_job_id": job_id,
        },
        [],
    )

    st.session_state.screen = "report"
    st.session_state.analysis = result.get("analysis", {})
    st.session_state.strategy = {"source": "fastapi-backend", "job_id": job_id}
    st.session_state.target = target
    st.session_state.result = result
    st.session_state.report_data = report
    st.session_state.exports = exports
    st.session_state.events = []
    st.session_state.candidate_examples = []
    st.session_state.ui_log_path = ui_log_path
    st.session_state.assistant_current_report_id = ""
    st.session_state.assistant_messages = []
    st.session_state.assistant_typing = False
    st.session_state.assistant_last_question = ""
    st.session_state.assistant_state = "closed"
    return True


def run_password_simulation(password: str, config: dict, progress_bar, status_box) -> None:
    if try_backend_password_simulation(password, config, progress_bar, status_box):
        return

    wordlist_words = load_wordlists(config["wordlists"])
    target = TargetEngine.prepare(password, "password", config["algorithm"])
    analysis = PasswordAnalyzer().analyze(password, wordlist_words).to_dict()
    strategy = StrategyEngine().select_strategy(analysis, DatasetLogger(REPORT_DIR).strategy_stats()).to_dict()
    events: list[dict] = []

    def on_progress(event: dict) -> None:
        events.append(dict(event))
        attempts = int(event.get("total_attempts", event.get("attempts", 0)))
        progress_bar.progress(min(attempts / max(int(config["max_attempts"]), 1), 1.0))
        mode = event.get("mode") or "-"
        candidate = event.get("last_candidate") or "-"
        if event.get("event") == "account_lock":
            status_box.info(f"{tx('account_lock')}: {event.get('delay')}s | {tx('attempts')}={attempts}")
        elif event.get("event") == "captcha":
            status_box.info(f"{tx('captcha')}: {event.get('delay')}s | {tx('attempts')}={attempts}")
        else:
            status_box.write(f"{mode} | {tx('attempts')}={attempts} | {tx('candidate')}={candidate}")

    deep_report = None
    if config.get("deep_simulation_enabled"):
        deep_result, deep_report = run_deep_attack_chain(
            target.target_hash,
            analysis,
            config["algorithm"],
            config,
            progress_callback=on_progress,
        )
        from core.attack_engine import AttackResult

        result = AttackResult(
            found=bool(deep_result.get("found")),
            password=deep_result.get("password"),
            attack_type=deep_result.get("attack_type", "deep_chain"),
            algorithm=deep_result.get("algorithm", config["algorithm"]),
            attempts=int(deep_result.get("attempts", 0)),
            elapsed_seconds=float(deep_result.get("elapsed_seconds", 0.0)),
            speed_per_second=float(deep_result.get("speed_per_second", 0.0)),
            reason=deep_result.get("reason", ""),
            analysis=analysis,
            strategy_plan=deep_result.get("strategy_plan", {}),
            strategy_source=deep_result.get("strategy_source", "smart-deep-simulation"),
            metadata=deep_result.get("metadata", {}),
        )
    else:
        result = AttackEngine(report_dir=REPORT_DIR).run_strategy(
            target.target_hash,
            analysis,
            config,
            progress_callback=on_progress,
        ) if config.get("selected_attack_mode", "auto") == "auto" else AttackEngine(report_dir=REPORT_DIR).run_attack(
            config.get("selected_attack_mode", "auto"),
            target.target_hash,
            config,
            progress_callback=on_progress,
            analysis=analysis,
        )
    examples = [] if result.attack_type in {"benchmark", "benchmark_only"} else list(itertools.islice(CandidateGenerator().generate(result.attack_type if result.attack_type in {"dictionary", "rule_based", "hybrid", "mask", "brute_force"} else "hybrid", config, analysis), 12))
    report_engine = ReportEngine()
    report = report_engine.build(analysis, result.to_dict(), target.to_dict(), config)
    report["breach_check"] = breach_check(password) if config.get("breach_check") else {"status": "disabled", "count": 0}
    report["policy"] = policy_result(analysis, config.get("policy") or {"min_length": 12, "upper": True, "digit": True, "symbol": False})
    report["fixed_password"] = tailored_strong_alternative(password, analysis, st.session_state.lang)
    report["attack_surface"] = config.get("attack_surface", "offline")
    report["simulation_recommendation"] = config.get("simulation_recommendation", {})
    report["deep_simulation"] = deep_report or {}
    report_id_payload = {
        "created_at": time.time(),
        "analysis": analysis,
        "result": result.to_dict(),
        "algorithm": config.get("algorithm"),
    }
    report["report_id"] = hashlib.sha256(
        json.dumps(report_id_payload, ensure_ascii=False, sort_keys=True, default=str).encode("utf-8")
    ).hexdigest()[:16]
    exports = {} if os.environ.get("PSL_DESKTOP_PRIVACY") == "1" else report_engine.write_exports(report, result.to_dict(), REPORT_DIR)
    ui_log_path = save_ui_log(
        {
            "analysis": {
                "risk": analysis.get("risk"),
                "pattern": analysis.get("pattern"),
                "score": analysis.get("score"),
                "entropy_bits": analysis.get("entropy_bits"),
            },
            "result": result.to_dict(),
            "strategy": strategy,
            "report": {
                "insight": report.get("insight"),
                "coverage": report.get("coverage"),
                "hash_security": report.get("hash_security"),
            },
        },
        events,
    )

    st.session_state.screen = "report"
    st.session_state.analysis = analysis
    st.session_state.strategy = strategy
    st.session_state.target = target.to_dict()
    st.session_state.result = result.to_dict()
    st.session_state.report_data = report
    st.session_state.exports = exports
    st.session_state.events = events
    st.session_state.candidate_examples = examples
    st.session_state.ui_log_path = ui_log_path
    st.session_state.assistant_current_report_id = ""
    st.session_state.assistant_messages = []
    st.session_state.assistant_typing = False
    st.session_state.assistant_last_question = ""
    st.session_state.assistant_state = "closed"


def risk_badge_html(label: str) -> str:
    cls = str(label).lower()
    return f'<span class="psl-risk psl-risk-{cls}">{local(RISK, label)}</span>'


def insight_sentence(report: dict, result: dict, analysis: dict) -> str:
    if st.session_state.lang == "en":
        return report.get("insight", {}).get("sentence", "")
    attempts = number(result.get("attempts"))
    pattern = local(PATTERNS, analysis.get("pattern"))
    gpu = report.get("crack_time", {}).get("gpu", "-")
    coverage = report.get("coverage", {}).get("coverage_percent", 0.0)
    if result.get("found"):
        return f"Bu parola {attempts} denemede bulundu; {pattern} yapısı tahmin edilebilir olduğu için güvensiz."
    if coverage < 1:
        return f"Simülasyon tahmini alanın yalnızca {coverage:.8f}% kısmını taradı; bulunamaması tek başına güçlü olduğu anlamına gelmez."
    return f"Bu çalıştırmada bulunamadı; tahmini GPU tam tarama süresi {gpu}."


def weakness_text(analysis: dict) -> str:
    lang = st.session_state.lang
    if analysis.get("dictionary_matches"):
        token = ", ".join(analysis["dictionary_matches"][:3])
        return f"Sözlük/isim eşleşmesi: {token}" if lang == "tr" else f"Dictionary/name token: {token}"
    if analysis.get("year_detected"):
        year = analysis["year_detected"]
        return f"Yıl benzeri ek: {year}" if lang == "tr" else f"Year-like suffix: {year}"
    if analysis.get("pattern") in {"name+number", "word+number", "name+year", "word+year"}:
        return "İnsan alışkanlığı: kelime/isim + sayı/yıl" if lang == "tr" else "Human habit: word/name + number/year"
    if analysis.get("length", 0) < 10:
        return "Kısa parola" if lang == "tr" else "Short password"
    return "Belirgin tek zayıflık yok" if lang == "tr" else "No single dominant weakness"


def recommendation_text(analysis: dict, report: dict) -> str:
    if st.session_state.lang == "en":
        return report.get("executive_summary", {}).get("recommendation", "Use a longer, less predictable passphrase.")
    if analysis.get("pattern") != "random":
        return "İsim, kelime, yıl ve 123 gibi eklerden bağımsız, en az 14-16 karakterlik bir parola cümlesi kullan."
    return "Uzunluğu artır, farklı karakter türlerini koru ve aynı yapıyı tekrar eden parolalardan kaçın."


def recommendation_lines(analysis: dict, report: dict) -> list[str]:
    if st.session_state.lang == "en":
        items = []
        if analysis.get("dictionary_matches"):
            items.append("Do not build the password around a visible name, word, team, city, or profile token.")
        if analysis.get("year_detected"):
            items.append("Remove year-like suffixes; they are among the first mutations tested.")
        if analysis.get("length", 0) < 14:
            items.append("Move to at least 14-16 characters with multiple unrelated words.")
        if len(analysis.get("charsets", [])) < 3:
            items.append("Add variety naturally, not only one symbol at the end.")
        if not items:
            items.append("Keep the length high and avoid reusing the same structure on other accounts.")
        return items
    items = []
    if analysis.get("dictionary_matches"):
        items.append("Parolayı isim, şehir, takım, okul veya sözlükte geçen tek bir kelime üzerine kurma.")
    if analysis.get("year_detected"):
        items.append("Yıl benzeri ekleri kaldır; saldırı motoru bu ekleri erken dener.")
    if analysis.get("length", 0) < 14:
        items.append("Uzunluğu 14-16 karakterin üzerine çıkar ve birbirinden bağımsız kelimeler kullan.")
    if len(analysis.get("charsets", [])) < 3:
        items.append("Karakter çeşitliliğini doğal artır; sadece sona tek sembol koymak yeterli değildir.")
    if analysis.get("pattern") != "random":
        items.append("İsim/kelime + sayı/yıl yapısını parola cümlesine dönüştür.")
    if not items:
        items.append("Uzunluğu koru, aynı yapıyı başka hesaplarda tekrar etme ve modern hash/salt kullan.")
    return items


def result_reason_text(analysis: dict, result: dict, report: dict) -> str:
    pattern = local(PATTERNS, analysis.get("pattern"))
    attack = local(ATTACKS, result.get("attack_type"))
    coverage = float(report.get("coverage", {}).get("coverage_percent", 0))
    if st.session_state.lang == "en":
        if result.get("found"):
            return f"It was cracked because the {pattern} structure matched the {attack} candidate order early."
        return f"It was not cracked because only {coverage:.8f}% of the estimated space was tested or the selected pattern was incomplete."
    if result.get("found"):
        return f"Kolay kırıldı çünkü {pattern} yapısı {attack} aday sıralamasında erken yakalandı."
    return f"Kırılamadı çünkü tahmini alanın yalnızca {coverage:.8f}% kısmı tarandı veya seçilen pattern parolayı kapsamıyordu."


def policy_explanation(report: dict) -> str:
    policy = report.get("policy", {})
    if st.session_state.lang == "en":
        return "Policy check shows whether the password meets a simple company-style baseline. Passing policy does not guarantee strong security; it only means the selected rules were met."
    if not policy:
        return ""
    if policy.get("passed"):
        return "Bu kontrol, parolanın belirlenen şirket politikası eşiklerini geçtiğini gösterir. Yine de policy geçmek parolanın mutlaka güçlü olduğu anlamına gelmez."
    return "Bu kontrol, parolanın belirlenen şirket politikası eşiklerinden en az birini geçemediğini gösterir. Özellikle uzunluk, büyük harf, rakam veya sembol şartları eksik olabilir."


def key_findings(analysis: dict, result: dict, report: dict) -> list[str]:
    if st.session_state.lang == "en":
        return report.get("key_findings", [])
    items = []
    if result.get("found"):
        items.append(f"Parola {local(ATTACKS, result.get('attack_type'))} ile {number(result.get('attempts'))} denemede bulundu.")
    else:
        items.append("Parola bu deneme limiti içinde bulunamadı; bu sonuç yalnızca seçilen kapsam için geçerlidir.")
    if analysis.get("human_like"):
        items.append("Parola insan tarafından sık kullanılan bir üretim alışkanlığına benziyor.")
    if analysis.get("structure_mask"):
        items.append(f"Yapı maskesi doğrudan hedeflenebilir: {analysis['structure_mask']}.")
    coverage = report.get("coverage", {}).get("coverage_percent", 0.0)
    items.append(f"Tahmini alanın {coverage:.8f}% kısmı test edildi.")
    return items


def hash_security_text(report: dict) -> dict:
    data = report.get("hash_security", {})
    algorithm = data.get("algorithm", "-")
    if st.session_state.lang == "en":
        return data
    level = data.get("level", "unknown")
    if level in {"legacy", "fast"}:
        summary = f"{algorithm} hızlı bir hash türüdür; parola saklama için argon2, scrypt veya bcrypt tercih edilmelidir."
        salt = "Bu lab hash formatında görünür salt yok; aynı parola aynı hash'i üretebilir."
    elif level == "modern":
        summary = f"{algorithm} doğru maliyet ayarları ve benzersiz salt ile modern parola saklama için daha uygundur."
        salt = "Salt hash formatının içinde yer alır veya algoritma tarafından doğal olarak desteklenir."
    else:
        summary = "Hash güvenliği sınıflandırılamadı."
        salt = "Salt durumu bilinmiyor."
    return {
        "algorithm": algorithm,
        "level": level,
        "salted": data.get("salted"),
        "summary": summary,
        "salt_explanation": salt,
        "fast_vs_slow": "Hızlı hash'lerde her tahmin ucuzdur; yavaş parola hash'leri saldırganın deneme hızını bilinçli olarak düşürür.",
        "rainbow_table_risk": "Salt yoksa rainbow table ve önceden hesaplanmış hash riski anlamlıdır.",
        "modern_recommendation": "Benzersiz salt ile argon2id, scrypt veya bcrypt kullan.",
    }


def human_behavior_lines(analysis: dict, report: dict) -> list[str]:
    behavior = report.get("human_behavior", {})
    if st.session_state.lang == "en":
        return [
            f"Base token: {behavior.get('base_word', '-')}",
            f"Suffix type: {behavior.get('suffix_type', '-')}",
            f"Capitalization: {behavior.get('capitalization', '-')}",
            f"Leetspeak level: {behavior.get('leetspeak_level', '-')}",
            f"Predictability: {behavior.get('predictability_explanation', '-')}",
        ]
    base = behavior.get("base_word", "-")
    suffix = behavior.get("suffix_type", "-")
    cap = behavior.get("capitalization", "-")
    leet = behavior.get("leetspeak_level", "-")
    pred = analysis.get("predictability_score", 0)
    return [
        f"Temel kelime/isim adayı: {base}",
        f"Ek tipi: {suffix}",
        f"Büyük/küçük harf alışkanlığı: {cap}",
        f"Leetspeak seviyesi: {leet}",
        f"Tahmin edilebilirlik: {pred}/100. Skor yüksekse parola insan alışkanlıklarına daha çok benzer.",
    ]


def reverse_lines(analysis: dict) -> list[str]:
    pattern = local(PATTERNS, analysis.get("pattern"))
    mask = analysis.get("structure_mask") or "-"
    if st.session_state.lang == "en":
        return [
            f"Likely creation pattern: {pattern}.",
            f"Structure mask: {mask}.",
            f"Predictability score: {analysis.get('predictability_score', 0)}/100.",
        ]
    lines = [f"Muhtemel oluşturma mantığı: {pattern}.", f"Karakter yapı maskesi: {mask}."]
    if analysis.get("dictionary_matches"):
        lines.append(f"Temel ifade wordlist içinde geçiyor: {', '.join(analysis['dictionary_matches'][:3])}.")
    if analysis.get("year_detected"):
        lines.append(f"Yıl benzeri ek bulundu: {analysis['year_detected']}.")
    lines.append(f"Tahmin edilebilirlik skoru: {analysis.get('predictability_score', 0)}/100.")
    return lines


def attack_text(report: dict, result: dict, analysis: dict) -> dict:
    intelligence = report.get("attack_intelligence", {})
    if st.session_state.lang == "en":
        return intelligence
    mode = result.get("attack_type")
    mask = analysis.get("structure_mask") or "-"
    if mode == "mask":
        why = f"Sözlük eşleşmesi güvenilir olmadığı için sistem parolanın görünen karakter yapısından {mask} maskesini çıkardı."
        strategy = "Önce aynı uzunluk ve karakter sınıflarına uyan adaylar üretildi; her aday hash'lenip hedef hash ile karşılaştırıldı."
    elif mode == "hybrid":
        why = "Kelime/isim + sayı/yıl/sembol alışkanlığı görüldüğü için hibrit saldırı en mantıklı başlangıç oldu."
        strategy = "Önce temel kelime/isim adayları, sonra büyük harf, yıl, 123, sembol ve leetspeak varyasyonları denendi."
    elif mode == "dictionary":
        why = "Parola sözlük veya isim listesiyle güçlü eşleşme verdiği için doğrudan sözlük saldırısı seçildi."
        strategy = "Öncelikli wordlist adayları sırayla hash'lenip hedef hash ile karşılaştırıldı."
    else:
        why = "Belirgin hedefli kalıp kalmadığında limitli brute force son seçenek olarak kullanıldı."
        strategy = "Seçilen karakter seti ve uzunluk sınırı içinde adaylar üretildi."
    attempts = max(int(result.get("attempts", 0)), 1)
    speed = float(result.get("speed_per_second", 0))
    return {
        "why_this_attack": why,
        "strategy": strategy,
        "efficiency": f"{number(attempts)} deneme, yaklaşık {speed:.2f} aday/sn.",
    }


def story_lines(report: dict, result: dict, analysis: dict) -> list[str]:
    if st.session_state.lang == "en":
        return report.get("attacker_story", [])
    return [
        "Analyzer parolanın insan üretimi bir kalıba benzeyip benzemediğini kontrol etti.",
        f"Yapı {local(PATTERNS, analysis.get('pattern'))} olarak sınıflandırıldı.",
        f"Strategy Engine öncelikli yöntem olarak {local(ATTACKS, result.get('attack_type'))} seçti.",
        "Candidate Generator en olası adayları önce deneyecek şekilde sıraladı.",
        f"Eşleşme {number(result.get('attempts'))} denemede bulundu." if result.get("found") else "Deneme limiti dolduğu için simülasyon durdu.",
    ]


def defense_lines(analysis: dict, report: dict) -> list[str]:
    if st.session_state.lang == "en":
        return [report.get("defender_view", ""), report.get("hash_security", {}).get("modern_recommendation", "")]
    items = [
        "Parolayı tek bir isim/kelime + ek mantığından çıkar.",
        "En az 14-16 karakterlik, daha uzun ve anlamlı ama tahmin edilmesi zor bir parola cümlesi kullan.",
    ]
    if analysis.get("year_detected"):
        items.append("Doğum yılı, güncel yıl veya kolay tahmin edilen tarih eklerini kullanma.")
    if analysis.get("dictionary_matches"):
        items.append("Kişisel isim, şehir, takım, okul gibi profil verilerini parola temeli yapma.")
    items.append("Sistem tarafında argon2id, scrypt veya bcrypt gibi salt'lı ve yavaş hash kullan.")
    return items


def chart_rows(analysis: dict, report: dict) -> list[dict]:
    coverage = report.get("coverage", {})
    return [
        {tx("score_chart"): tx("score"), "value": int(analysis.get("score", 0))},
        {tx("score_chart"): tx("entropy"), "value": min(float(analysis.get("entropy_bits", 0)), 100)},
        {tx("score_chart"): "Predictability" if st.session_state.lang == "en" else "Tahmin edilebilirlik", "value": int(analysis.get("predictability_score", 0))},
        {tx("score_chart"): tx("coverage"), "value": min(float(coverage.get("coverage_percent", 0)), 100)},
    ]


def event_rows(events: list[dict], result: dict) -> list[dict]:
    rows = []
    for index, event in enumerate(events, start=1):
        rows.append(
            {
                "#": index,
                tx("method"): local(ATTACKS, event.get("mode") or result.get("attack_type")),
                tx("attempts"): event.get("total_attempts", event.get("attempts")),
                tx("event"): tx(event.get("event", "progress")) if event.get("event") in {"account_lock", "captcha", "progress"} else event.get("event", "progress"),
                tx("candidate"): event.get("last_candidate") or "-",
                tx("found_bool"): bool(event.get("found")),
            }
        )
    return rows


def render_dashboard_page() -> None:
    page_header(
        "Dashboard",
        "Son analizlerden risk, saldırı modu, kapsama ve kırılma süresi özetini izle.",
        "Security Operations Overview",
    )
    analysis = st.session_state.analysis
    result = st.session_state.result
    report = st.session_state.report_data
    if not analysis or not result or not report:
        empty_state(tx("empty_dashboard"))
        return

    badge = report.get("risk_badge", {}).get("label", analysis.get("risk", "UNKNOWN"))
    left, right = st.columns([0.9, 1.35])
    with left:
        with st.container(border=True):
            risk_gauge(risk_score_value(analysis), local(RISK, badge))
    with right:
        st.markdown(f"### {tx('last_scan')}")
        st.write(insight_sentence(report, result, analysis))
        st.caption(f"{tx('pattern')}: {local(PATTERNS, analysis.get('pattern'))} | {tx('method')}: {local(ATTACKS_COMPACT, result.get('attack_type'))}")

    c1, c2, c3, c4 = st.columns(4)
    coverage = report.get("coverage", {})
    with c1:
        metric_card(tx("tested"), number(result.get("attempts")), "Toplam denenmiş aday", "primary")
    with c2:
        metric_card("Kırılma süresi" if st.session_state.lang == "tr" else "Crack time", report.get("crack_time", {}).get("gpu", "-"), "GPU simülasyonu" if st.session_state.lang == "tr" else "GPU simulation", "warning")
    with c3:
        metric_card(tx("attack_mode"), local(ATTACKS_COMPACT, result.get("attack_type")), "Son kullanılan mod", "primary")
    with c4:
        metric_card(tx("coverage"), pct(float(coverage.get("coverage_percent", 0)), 8), "Taranan arama alanı", risk_tone(badge))

    st.markdown("### Risk analizi" if st.session_state.lang == "tr" else "### Risk analysis")
    st.bar_chart(chart_rows(analysis, report), x=tx("score_chart"), y="value")
    st.markdown(f"### {tx('progression')}")
    rows = event_rows(st.session_state.events, result)
    if rows:
        st.line_chart([{"step": row["#"], "attempts": row[tx("attempts")]} for row in rows], x="step", y="attempts")
    else:
        help_box("Bu analizde ara progress event oluşmadı; final sonuç yine log dosyalarına yazıldı.")


def render_attack_configuration_page() -> None:
    page_header(
        tx("attack_configuration"),
        "Dictionary, rule-based, mask, hybrid ve benchmark ayarlarının ne işe yaradığını düzenli bir ekranda incele.",
        "Attack Surface Configuration",
    )
    col1, col2 = st.columns(2)
    with col1:
        with st.container(border=True):
            st.markdown(f"### {tx('dictionary_settings')}")
            st.write("Common password ve wordlist adayları en düşük maliyetli ilk kontroldür.")
            st.code("\n".join(["password", "admin123", "qwerty123", "furkan"]), language="text")
        with st.container(border=True):
            st.markdown(f"### {tx('rule_settings')}")
            st.write("Rule engine; capitalize, number/year/symbol ekleme, leetspeak, reverse, duplicate ve case varyasyonları üretir.")
            st.code("furkan -> Furkan123\nadmin -> Admin2026!\npassword -> p@ssw0rd", language="text")
    with col2:
        with st.container(border=True):
            st.markdown(f"### {tx('mask_builder')}")
            st.write("Mask attack, parolanın görünen karakter şeklini hedefler.")
            st.code("?u?l?l?l?d?d -> Aaaa00, Aaaa01, ...", language="text")
        with st.container(border=True):
            st.markdown(f"### {tx('hybrid_options')}")
            st.write("Hybrid attack wordlist + mask birleşimiyle çalışır.")
            st.code("furkan + ?d?d?d -> furkan000 ... furkan999", language="text")

    with st.expander(tx("benchmark_mode"), expanded=True):
        st.write("Benchmark modu gerçek kırma yapmadan tahmini CPU/GPU hızını, toplam keyspace değerini ve coverage yüzdesini hesaplar.")
        st.code("py main.py attack dummy -m benchmark -a sha256 --input-type password --benchmark-mode mask --mask ?u?l?l?l?d?d --json", language="powershell")

    help_box("Bu yapı yalnızca local hash karşılaştırması yapar. Login endpoint, ağ servisi veya gerçek kullanıcı hesabı hedeflemez.")


def render_security_verdict(analysis: dict, result: dict, report: dict) -> None:
    badge = report.get("risk_badge", {}).get("label", analysis.get("risk", "UNKNOWN"))
    verdict = f"{local(RISK, badge).upper()} RISK"
    if st.session_state.lang == "tr":
        sentence = insight_sentence(report, result, analysis)
    else:
        sentence = report.get("insight", {}).get("sentence", "")
    st.markdown(
        f"""
        <div class="psl-verdict">
            <div class="psl-kicker">{tx("security_verdict")}</div>
            <div class="psl-verdict-title">{risk_badge_html(badge)} {verdict}</div>
            <div class="psl-verdict-copy">{sentence}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    c1, c2, c3 = st.columns(3)
    with c1:
        metric_card("Kırılma süresi" if st.session_state.lang == "tr" else "Crack time", report.get("crack_time", {}).get("gpu", "-"), "GPU simülasyonu" if st.session_state.lang == "tr" else "GPU simulation", risk_tone(badge))
    with c2:
        metric_card(tx("entropy"), f"{analysis.get('entropy_bits', 0)} bit", local(COMPLEXITY, analysis.get("complexity")), "primary")
    with c3:
        metric_card(tx("efficiency"), f"{number(result.get('attempts'))} aday", f"{float(result.get('speed_per_second', 0)):.2f}/sn", "warning")

    h1, h2, h3 = st.columns(3)
    with h1:
        render_contextual_help("crack_time", "Bu ne demek? Kırılma süresi", {"analysis": analysis, "result": result, "report": report})
    with h2:
        render_contextual_help("entropy", "Bu ne demek? Entropy", {"analysis": analysis, "result": result, "report": report})
    with h3:
        render_contextual_help("attack_efficiency", "Bu ne demek? Verimlilik", {"analysis": analysis, "result": result, "report": report})

    with st.container(border=True):
        st.markdown(f"### {tx('recommendation')}")
        for item in recommendation_lines(analysis, report):
            st.markdown(f"- {item}")
        st.markdown(f"**{tx('fix_generator')}:**")
        st.code(report.get("fixed_password") or passphrase_generator(st.session_state.lang), language="text")


def render_education_page() -> None:
    page_header(
        tx("nav_education"),
        "Parola güvenliği ve Hashcat-style lab simülasyonunda kullanılan temel kavramlar.",
        "Knowledge Base",
    )
    topics = [
        ("Entropi nedir?", "Entropi, parolanın tahmin edilme belirsizliğini ifade eder. Daha yüksek entropi genellikle daha geniş arama alanı anlamına gelir."),
        ("Hash nedir?", "Hash, parolanın tek yönlü özetidir. İyi sistemler parolayı düz metin saklamak yerine salt'lı ve yavaş hash algoritmalarıyla saklar."),
        ("Brute force nedir?", "Brute force, seçilen karakter kümesindeki olasılıkları sırayla deneme yaklaşımıdır. Bu projede sadece limitli ve yerel simülasyon olarak kullanılır."),
        ("Dictionary attack nedir?", "Yaygın parolalar, kelimeler ve isimler gibi wordlist adaylarının denenmesidir."),
        ("Mask attack nedir?", "?u?l?l?d gibi karakter yapısı maskesiyle arama alanını daraltan saldırı simülasyonudur."),
        ("Hybrid attack nedir?", "Wordlist kelimelerine sayı, yıl, sembol veya mask ekleyerek insan alışkanlıklarını simüle eder."),
        (tx("hashcat_logic"), "Hashcat mantığı, aday üretim stratejilerini verimli sıraya koyar: common passwords, dictionary, rules, hybrid, mask ve brute force."),
        (tx("fast_vs_slow_title"), "MD5/SHA gibi hızlı hash'ler çok yüksek hızda denenebilir. bcrypt/scrypt/argon2 gibi yavaş hash'ler saldırı maliyetini bilinçli artırır."),
    ]
    for title, body in topics:
        with st.expander(title, expanded=False):
            st.write(body)


def current_report_context() -> dict:
    return {
        "analysis": st.session_state.get("analysis") or {},
        "result": st.session_state.get("result") or {},
        "report": st.session_state.get("report_data") or {},
    }


def render_contextual_help(term_id: str, label: str | None = None, context: dict | None = None) -> None:
    term = get_term_by_id(term_id)
    if not term:
        return
    title = label or f"{tx('what_this_means')}: {term['title']}"
    target = st.popover if hasattr(st, "popover") else st.expander
    with target(title):
        st.markdown(f"#### {term['title']}")
        st.write(term["short_definition"])
        st.markdown("**Bu analizde ne anlama geliyor?**")
        st.info(get_contextual_explanation(term_id, context or current_report_context()))
        st.markdown("**Nasıl iyileştirilir?**")
        st.write(term["how_to_improve"])
        if term.get("related_terms"):
            st.caption("İlgili kavramlar: " + ", ".join(term["related_terms"][:5]))


def render_glossary_detail(term: dict, context: dict | None = None) -> None:
    st.markdown(f"### {term['title']}")
    st.caption(f"{term['english']} | {term['category']} | {term['difficulty']}")
    st.write(term["short_definition"])
    sections = [
        ("Detaylı açıklama", term["detailed_explanation"]),
        ("Bu raporda ne anlama gelir?", term["report_meaning"]),
        ("Bu analizde ne anlama geliyor?", get_contextual_explanation(term["id"], context or current_report_context())),
        ("Neden önemli?", term["why_it_matters"]),
        ("Örnek", term["example"]),
        ("Yaygın yanlış anlama", term["common_misconception"]),
        ("Nasıl iyileştirilir?", term["how_to_improve"]),
    ]
    for heading, body in sections:
        st.markdown(f"**{heading}:**")
        st.write(body)
    ex1, ex2 = st.columns(2)
    ex1.warning(f"Zayıf örnek: {term['weak_example']}")
    ex2.success(f"Daha iyi: {term['better_example']}")
    related = get_related_terms(term["id"])
    if related:
        st.markdown("**İlgili kavramlar:** " + ", ".join(item["title"] for item in related[:6]))


def render_glossary_card(term: dict, context: dict | None = None) -> None:
    with st.container(border=True):
        st.markdown(f"### {term['title']}")
        st.caption(f"{term['category']} | {term['difficulty']} | {term['english']}")
        st.write(term["short_definition"])
        with st.expander("Detayları Gör", expanded=False):
            render_glossary_detail(term, context)


def render_education_page() -> None:
    page_header(
        "Güvenlik Sözlüğü",
        "Raporlarda gördüğün kavramları sade açıklama, örnek, güvenlik etkisi ve mevcut analiz bağlamıyla öğren.",
        "Knowledge Base",
    )
    st.info("Bu platform, gerçek sistemlere saldırı yapmak için değil; parola güvenliğini anlamak, savunma farkındalığı kazanmak ve güvenli parola saklama yöntemlerini öğrenmek için tasarlanmıştır.")
    query_col, category_col, difficulty_col = st.columns([1.25, 1, 0.75])
    with query_col:
        query = st.text_input("Sözlükte ara", placeholder="Entropy, hash, hybrid, coverage...")
    with category_col:
        category = st.selectbox("Kategori", ["Tümü", *GLOSSARY_CATEGORIES])
    with difficulty_col:
        difficulty = st.selectbox("Zorluk", ["Tümü", *GLOSSARY_DIFFICULTIES])

    terms = search_glossary_terms(query, category, difficulty)
    st.caption(f"{len(terms)} kavram gösteriliyor.")
    if not terms:
        empty_state("Bu kavram bulunamadı. Farklı bir anahtar kelime deneyin.")
        return

    featured_ids = {
        "entropy",
        "hash",
        "salt",
        "fast_hash_vs_slow_password_hash",
        "brute_force",
        "hybrid_attack",
        "mask_attack",
        "search_coverage",
        "pass_but_predictable",
        "found_not_found",
    }
    if not query and category == "Tümü" and difficulty == "Tümü":
        st.markdown("### Öne çıkan kavramlar")
        featured = [term for term in terms if term["id"] in featured_ids]
        for index in range(0, len(featured), 2):
            cols = st.columns(2)
            for col, term in zip(cols, featured[index : index + 2]):
                with col:
                    render_glossary_card(term)
        st.markdown("### Tüm sözlük")

    remaining = [term for term in terms if query or category != "Tümü" or difficulty != "Tümü" or term["id"] not in featured_ids]
    for index in range(0, len(remaining), 2):
        cols = st.columns(2)
        for col, term in zip(cols, remaining[index : index + 2]):
            with col:
                render_glossary_card(term)


def render_input_screen() -> None:
    page_header(
        tx("nav_analyzer"),
        "Parola veya hash üzerinde yerel, kontrollü kırılabilirlik simülasyonu başlat.",
        "Password Analyzer",
    )
    password = st.session_state.get("password_input", "")
    existing_profile_names = st.session_state.get("profile_names_input", "")
    existing_profile_words = st.session_state.get("profile_words_input", "")
    existing_profile_years = st.session_state.get("profile_years_input", "2024,2025,2026")
    existing_wordlist = bool(st.session_state.get("extra_wordlist"))
    existing_profile_inputs = any(
        [
            parse_csvish(existing_profile_names),
            parse_csvish(existing_profile_words),
            parse_csvish(existing_profile_years),
        ]
    )

    with st.container(border=True):
        st.markdown(f"### {tx('attack_configuration')}")
        algorithm = st.selectbox(tx("algorithm"), ["sha256", "sha1", "md5", "scrypt", "bcrypt", "argon2"])
        previous_auto_settings = bool(st.session_state.smart_auto_enabled)
        auto_settings = st.checkbox(
            "Akıllı ayarlar / Auto recommended settings",
            value=bool(st.session_state.smart_auto_enabled),
            help="Parola yapısına göre saldırı modu, deneme limiti, rule ve gerçekçi simülasyon ayarlarını önerir.",
        )
        if auto_settings and not previous_auto_settings:
            st.session_state.smart_manual_edit = False
        st.session_state.smart_auto_enabled = auto_settings
        if not auto_settings:
            st.session_state.smart_manual_edit = True
        profile_options = PROFILE_LABELS
        profile_label = st.selectbox(
            "Simulation Profile",
            profile_options,
            format_func=localized_profile_name,
            index=profile_options.index("Deep Auto") if "Deep Auto" in profile_options else 0,
            disabled=not auto_settings,
        )
        recommendation_analysis = preview_analysis_for_recommendation(password, existing_profile_names, existing_profile_words)
        recommendation = recommend_simulation_settings(
            recommendation_analysis,
            algorithm,
            user_wordlist_available=existing_wordlist,
            smart_profile_inputs=existing_profile_inputs,
            requested_profile=profile_label,
            realistic_timing_requested=False,
        )
        deep_enabled = recommendation.get("profile") in {"Deep Auto", "Deep Analysis+", "Deep Analysis"}
        deep_plan = build_deep_attack_plan(
            recommendation_analysis,
            algorithm,
            {
                "profile": recommendation.get("profile"),
                "max_attempts": recommendation.get("max_attempts"),
            },
        )
        manual_edit = bool(st.session_state.smart_manual_edit)
        if auto_settings:
            help_box(f"{recommendation.get('reason')} {simulation_focus_text(recommendation, algorithm)}")
            st.dataframe(simulation_preview_rows(recommendation), width="stretch", hide_index=True)
            if deep_enabled:
                st.warning(
                    "Deep Analysis+ daha fazla aday üretir ve daha uzun sürebilir. Bu mod yalnızca local eğitim/lab simülasyonu içindir."
                    if recommendation.get("profile") == "Deep Analysis+" and st.session_state.lang == "tr"
                    else deep_plan.get("reason", "")
                )
                with st.expander("Attack chain preview", expanded=True):
                    st.dataframe(deep_plan_preview_rows(deep_plan), width="stretch", hide_index=True)
            button_label = "Otomatik uygula" if manual_edit and st.session_state.lang == "tr" else ("Use auto settings" if manual_edit else ("Manuel düzenle" if st.session_state.lang == "tr" else "Edit manually"))
            if st.button(button_label):
                if manual_edit:
                    st.session_state.smart_manual_edit = False
                    st.rerun()
                else:
                    st.session_state.smart_manual_edit = True
                    manual_edit = True
                    st.rerun()
        settings_locked = auto_settings and not manual_edit
        mode_labels = {
            tx("auto_mode"): "auto",
            "Dictionary": "dictionary",
            "Rule-based": "rule_based",
            "Mask": "mask",
            "Hybrid": "hybrid",
            "Brute force": "brute_force",
            "Benchmark": "benchmark",
        }
        reverse_mode_labels = {value: key for key, value in mode_labels.items()}
        mode_default = recommendation.get("attack_mode", "auto") if auto_settings else "auto"
        mode_default_label = reverse_mode_labels.get(mode_default, tx("auto_mode"))
        selected_mode_label = st.selectbox(
            tx("attack_mode"),
            list(mode_labels.keys()),
            index=list(mode_labels.keys()).index(mode_default_label),
            disabled=settings_locked,
        )
        selected_attack_mode = mode_labels[selected_mode_label]
        max_attempts = st.number_input(
            tx("max_attempts"),
            min_value=100,
            max_value=10_000_000,
            value=int(recommendation.get("max_attempts", 500_000)) if auto_settings else 500_000,
            step=50_000,
            disabled=settings_locked,
        )
        threads = st.slider(tx("threads"), 1, 16, int(recommendation.get("threads", 4)) if auto_settings else 4, disabled=settings_locked)
        variant_budget = st.slider(
            "Variant budget",
            100,
            25_000,
            int(recommendation.get("max_variants_per_word", 5000 if deep_enabled else 500)) if auto_settings else 500,
            100,
            disabled=settings_locked,
        )
        mask_depth = st.selectbox(
            "Mask depth",
            ["shallow", "balanced", "deep", "very deep"],
            index=2 if deep_enabled else 1,
            disabled=settings_locked,
        )
        human_like = st.checkbox(tx("human_like"), value=bool(recommendation.get("realistic_mode", False)) if auto_settings else False, disabled=settings_locked)
        surface_options = [tx("offline"), tx("online")]
        surface_default = tx("online") if recommendation.get("attack_surface") == "online" else tx("offline")
        attack_surface_label = st.selectbox(tx("attack_surface"), surface_options, index=surface_options.index(surface_default), disabled=settings_locked)
        attack_surface = "online" if attack_surface_label == tx("online") else "offline"
        breach_enabled = st.checkbox(tx("breach_enabled"), value=True, help=tx("breach_privacy"))

        with st.expander(tx("advanced")):
            rate_limit = st.number_input(tx("rate_limit"), min_value=0.0, max_value=10000.0, value=float(recommendation.get("rate_limit", 0.0)) if auto_settings else 0.0, step=1.0, disabled=settings_locked)
            lock_after = st.number_input(tx("lock_after"), min_value=0, max_value=100000, value=int(recommendation.get("account_lock_after", 0)) if auto_settings else 0, step=5, disabled=settings_locked)
            lock_delay = st.number_input(tx("lock_delay"), min_value=0.0, max_value=120.0, value=float(recommendation.get("lockout_delay_seconds", 0.0)) if auto_settings else 0.0, step=1.0, disabled=settings_locked)
            captcha_every = st.number_input(tx("captcha_every"), min_value=0, max_value=100000, value=int(recommendation.get("captcha_every", 0)) if auto_settings else 0, step=5, disabled=settings_locked)
            captcha_delay = st.number_input(tx("captcha_delay"), min_value=0.0, max_value=120.0, value=float(recommendation.get("captcha_delay_seconds", 0.0)) if auto_settings else 0.0, step=1.0, disabled=settings_locked)

        with st.expander(tx("mask_builder")):
            suggested_mask_preview = recommendation.get("manual_mask") or "?u?l?l?l?d?d"
            st.caption(f"{tx('suggested_mask')}: {suggested_mask_preview}")
            manual_mask = st.text_input(tx("manual_mask"), value=recommendation.get("manual_mask", "") if auto_settings else "", placeholder="?u?l?l?l?d?d", disabled=settings_locked)
            hybrid_mask = st.text_input(tx("hybrid_mask"), value=recommendation.get("hybrid_mask", "") if auto_settings else "", placeholder="?d?d?d", disabled=settings_locked)

        with st.expander("Brute force ayarları" if st.session_state.lang == "tr" else "Brute force settings"):
            brute_min_length = st.number_input("Minimum uzunluk" if st.session_state.lang == "tr" else "Minimum length", min_value=1, max_value=16, value=int(recommendation.get("brute_min_length", 1)) if auto_settings else 1, step=1, disabled=settings_locked)
            brute_max_length = st.number_input("Maksimum uzunluk" if st.session_state.lang == "tr" else "Maximum length", min_value=int(brute_min_length), max_value=16, value=max(int(recommendation.get("brute_max_length", 4)) if auto_settings else 4, int(brute_min_length)), step=1, disabled=settings_locked)
            b1, b2, b3, b4 = st.columns(4)
            recommended_charsets = set(recommendation.get("brute_charsets", ["lower", "digits"]))
            with b1:
                brute_lower = st.checkbox("a-z", value=("lower" in recommended_charsets) if auto_settings else True, disabled=settings_locked)
            with b2:
                brute_upper = st.checkbox("A-Z", value=("upper" in recommended_charsets) if auto_settings else False, disabled=settings_locked)
            with b3:
                brute_digits = st.checkbox("0-9", value=("digits" in recommended_charsets) if auto_settings else True, disabled=settings_locked)
            with b4:
                brute_symbols = st.checkbox("!*._-", value=("symbols" in recommended_charsets) if auto_settings else False, disabled=settings_locked)
            brute_charsets = []
            if brute_lower:
                brute_charsets.append("lower")
            if brute_upper:
                brute_charsets.append("upper")
            if brute_digits:
                brute_charsets.append("digits")
            if brute_symbols:
                brute_charsets.append("symbols")
            st.caption(
                "Brute force her kombinasyonu dener. Uzunluk ve karakter seti büyüdükçe arama alanı çok hızlı artar."
                if st.session_state.lang == "tr"
                else "Brute force tries every combination. Search space grows very quickly with length and charset size."
            )

        with st.expander(tx("rules")):
            suffixes = st.text_input(tx("suffixes"), ",".join(recommendation.get("suffixes", ["1", "12", "123", "!", "2024", "2025", "2026", "123!"])) if auto_settings else "1,12,123,!,2024,2025,2026,123!", disabled=settings_locked)
            symbols = st.text_input(tx("symbols"), ",".join(recommendation.get("symbols", ["!", "*", ".", "_"])) if auto_settings else "!,*,.,_", disabled=settings_locked)
            use_capitalize = st.checkbox(tx("capitalize"), value=bool(recommendation.get("capitalize", True)) if auto_settings else True, disabled=settings_locked)
            use_leetspeak = st.checkbox(tx("leetspeak"), value=bool(recommendation.get("leetspeak", True)) if auto_settings else True, disabled=settings_locked)
            max_variants = st.slider(tx("variant_limit"), 10, 1000, int(recommendation.get("max_variants_per_word", 250)) if auto_settings else 250, 10, disabled=settings_locked)

        uploaded = st.file_uploader(tx("wordlist"), type=["txt"], key="extra_wordlist")

        with st.expander(tx("profile")):
            profile_names = st.text_area(tx("profile_names"), placeholder="furkan, deniz, ayse", key="profile_names_input")
            profile_words = st.text_area(tx("profile_words"), placeholder="okul, takim, sehir", key="profile_words_input")
            profile_years = st.text_input(tx("profile_years"), "2024,2025,2026", key="profile_years_input")
            include_turkish = st.checkbox(tx("turkish_words"), value=True)

        with st.expander(tx("policy")):
            st.write(
                "Politika kontrolü, parolanın kurumlarda kullanılan basit güvenlik şartlarını geçip geçmediğini gösterir. "
                "Bu bir kalite filtresidir; tek başına kırılmazlık garantisi değildir."
                if st.session_state.lang == "tr"
                else "Policy check shows whether the password passes basic organization-style requirements. It is a quality filter, not a guarantee."
            )
            p1, p2 = st.columns([0.85, 1.15])
            with p1:
                policy_min_length = st.number_input(tx("policy_min_length"), min_value=6, max_value=32, value=12, step=1)
            with p2:
                req1, req2, req3 = st.columns(3)
                with req1:
                    policy_upper = st.checkbox(tx("policy_require_upper"), value=True)
                with req2:
                    policy_digit = st.checkbox(tx("policy_require_digit"), value=True)
                with req3:
                    policy_symbol = st.checkbox(tx("policy_require_symbol"), value=False)

        with st.expander("Parola bulunmuyorsa hangi ayarlar değişmeli?" if st.session_state.lang == "tr" else "What should I change if it is not found?"):
            if st.session_state.lang == "tr":
                st.markdown(
                    """
                    - `Deneme limiti` küçükse aday üretimi erken durur. Önce `500.000`, gerekirse `1.000.000+` dene.
                    - Parola bir isim/kelime içeriyorsa `Akıllı wordlist profili` alanına o isimleri ve kelimeleri ekle.
                    - Sonda rakam varsa `Hibrit ek maskesi` için `?d?d`, `?d?d?d` veya `?d?d?d?d` kullan.
                    - Yapıyı biliyorsan `Manuel mask` kullan: `Furkan123` için `?u?l?l?l?l?l?d?d?d`.
                    - Tam brute force istiyorsan `Brute force ayarları` içinde uzunluğu ve karakter setlerini parolana göre büyüt.
                    """
                )
            else:
                st.markdown(
                    """
                    - Increase `Attempt limit` if candidate generation stops too early.
                    - If the password contains a name/word, add those tokens to the smart wordlist profile.
                    - If it ends with digits, use a hybrid suffix mask such as `?d?d`, `?d?d?d`, or `?d?d?d?d`.
                    - If you know the structure, use `Manual mask`; for `Furkan123`, use `?u?l?l?l?l?l?d?d?d`.
                    - For brute force, increase length and charset settings carefully.
                    """
                )

        if settings_locked:
            selected_attack_mode = recommendation.get("attack_mode", selected_attack_mode)
            max_attempts = int(recommendation.get("max_attempts", max_attempts))
            threads = int(recommendation.get("threads", threads))
            human_like = bool(recommendation.get("realistic_mode", human_like))
            attack_surface = recommendation.get("attack_surface", attack_surface)
            rate_limit = float(recommendation.get("rate_limit", rate_limit))
            lock_after = int(recommendation.get("account_lock_after", lock_after))
            lock_delay = float(recommendation.get("lockout_delay_seconds", lock_delay))
            captcha_every = int(recommendation.get("captcha_every", captcha_every))
            captcha_delay = float(recommendation.get("captcha_delay_seconds", captcha_delay))
            manual_mask = recommendation.get("manual_mask", manual_mask)
            hybrid_mask = recommendation.get("hybrid_mask", hybrid_mask)
            brute_min_length = int(recommendation.get("brute_min_length", brute_min_length))
            brute_max_length = int(recommendation.get("brute_max_length", brute_max_length))
            brute_charsets = recommendation.get("brute_charsets", brute_charsets)
            suffixes = ",".join(recommendation.get("suffixes", parse_csvish(suffixes)))
            symbols = ",".join(recommendation.get("symbols", parse_csvish(symbols)))
            use_capitalize = bool(recommendation.get("capitalize", use_capitalize))
            use_leetspeak = bool(recommendation.get("leetspeak", use_leetspeak))
            max_variants = int(recommendation.get("max_variants_per_word", max_variants))
            variant_budget = int(recommendation.get("max_variants_per_word", variant_budget))
            mask_depth = "deep" if recommendation.get("profile") in {"Deep Auto", "Deep Analysis+", "Deep Analysis"} else mask_depth

    left, right = st.columns([1.25, 0.75])
    with left:
        with st.container(border=True):
            password = st.text_input(tx("password"), type="password", placeholder="Furkan123", key="password_input")
            st.caption(tx("password_help"))
            if st.button(tx("run"), type="primary", width="stretch"):
                if not password.strip():
                    st.error(tx("empty"))
                    return
                wordlists = list(DEFAULT_WORDLISTS)
                uploaded_path = write_uploaded_wordlist(uploaded)
                profile_path = write_profile_wordlist(profile_names, profile_words, profile_years, include_turkish)
                if uploaded_path:
                    wordlists.insert(0, uploaded_path)
                if profile_path:
                    wordlists.insert(0, profile_path)

                effective_recommendation = dict(recommendation)
                rule_names = []
                if use_capitalize:
                    rule_names.append("capitalize")
                if use_leetspeak:
                    rule_names.append("leetspeak")
                if suffixes.strip():
                    rule_names.append("append_suffixes")
                if symbols.strip():
                    rule_names.append("append_symbols")
                effective_recommendation.update(
                    {
                        "profile": profile_label,
                        "selected_profile": profile_label,
                        "resolved_profile": recommendation.get("profile", profile_label),
                        "algorithm": algorithm,
                        "attack_mode": selected_attack_mode,
                        "max_attempts": int(max_attempts),
                        "threads": int(threads),
                        "realistic_mode": bool(human_like),
                        "attack_surface": attack_surface,
                        "rate_limit": float(rate_limit),
                        "account_lock_after": int(lock_after),
                        "lockout_delay_seconds": float(lock_delay),
                        "captcha_every": int(captcha_every),
                        "captcha_delay_seconds": float(captcha_delay),
                        "rules": rule_names,
                        "selected_rules": [item for item in [*parse_csvish(suffixes), *parse_csvish(symbols)] if item],
                        "user_overrode_settings": (not auto_settings) or manual_edit,
                    }
                )
                effective_recommendation["profile"] = recommendation.get("profile", profile_label)
                deep_runtime_enabled = effective_recommendation["profile"] in {"Deep Auto", "Deep Analysis+", "Deep Analysis"}
                config = build_config(
                    {
                        "algorithm": algorithm,
                        "selected_attack_mode": selected_attack_mode,
                        "wordlists": wordlists,
                        "max_attempts": max_attempts,
                        "human_like": human_like,
                        "rule_config": make_rule_config(suffixes, symbols, use_capitalize, use_leetspeak, max_variants),
                        "threads": threads,
                        "rate_limit": rate_limit,
                        "lock_after": lock_after,
                        "lock_delay": lock_delay,
                        "captcha_every": captcha_every,
                        "captcha_delay": captcha_delay,
                        "manual_mask": manual_mask.strip(),
                        "hybrid_mask": hybrid_mask.strip(),
                        "brute_min_length": brute_min_length,
                        "brute_max_length": brute_max_length,
                        "brute_charsets": brute_charsets,
                        "breach_check": breach_enabled,
                        "attack_surface": attack_surface,
                        "policy": {
                            "min_length": policy_min_length,
                            "upper": policy_upper,
                            "digit": policy_digit,
                            "symbol": policy_symbol,
                        },
                        "simulation_recommendation": effective_recommendation,
                        "deep_simulation_enabled": deep_runtime_enabled,
                        "deep_settings": {
                            "profile": effective_recommendation["profile"],
                            "max_attempts": int(max_attempts),
                            "variant_budget": int(variant_budget),
                            "mask_budget": 1_500_000 if mask_depth == "very deep" else (750_000 if mask_depth == "deep" else 250_000),
                        },
                    }
                )
                progress_bar = st.progress(0)
                status_box = st.empty()
                try:
                    st.session_state.assistant_current_report_id = ""
                    st.session_state.assistant_messages = []
                    st.session_state.assistant_typing = False
                    st.session_state.assistant_last_question = ""
                    st.session_state.assistant_state = "closed"
                    with st.spinner(tx("running")):
                        run_password_simulation(password.strip(), config, progress_bar, status_box)
                    st.toast("Analiz tamamlandı." if st.session_state.lang == "tr" else "Analysis completed.")
                    st.rerun()
                except Exception as exc:
                    st.error(str(exc))

    with right:
        with st.container(border=True):
            st.markdown(f"### {tx('trainer')}")
            try:
                trainer = trainer_feedback(password, load_wordlists(DEFAULT_WORDLISTS))
            except OSError:
                trainer = trainer_feedback(password, [])
            if trainer:
                live = trainer["analysis"]
                st.metric(tx("score"), f"{live['score']}/100")
                st.progress(min(live["score"] / 100, 1.0), text=f"{local(PATTERNS, live['pattern'])} | {live['entropy_bits']} bit")
                for hint in trainer["hints"]:
                    st.markdown(f"- {hint}")
                st.markdown(f"**{tx('fix_generator')}**")
                st.code(trainer["fix"], language="text")
            else:
                st.caption(tx("trainer_empty"))

        with st.expander(tx("bulk_passwords")):
            bulk_passwords = st.text_area(tx("bulk_passwords"), placeholder="Furkan123\nSummer2026!\nriver-planet-coffee-92")
            if bulk_passwords.strip():
                quick_rows = []
                for item in [line.strip() for line in bulk_passwords.splitlines() if line.strip()][:20]:
                    quick = PasswordAnalyzer().analyze(item, []).to_dict()
                    quick_rows.append(
                        {
                            tx("score"): quick["score"],
                            tx("risk"): local(RISK, quick["risk"]),
                            tx("pattern"): local(PATTERNS, quick["pattern"]),
                            tx("mask"): quick["structure_mask"],
                        }
                    )
                st.dataframe(quick_rows, width="stretch", hide_index=True)

    st.caption(f"{tx('caption')} {tx('safe_note')}")


def render_overview(analysis: dict, result: dict, report: dict) -> None:
    badge = report.get("risk_badge", {}).get("label", analysis.get("risk", "UNKNOWN"))
    st.markdown(
        f"""
        <div class="psl-insight">
            {risk_badge_html(badge)}
            <strong>{tx("insight")}:</strong> {insight_sentence(report, result, analysis)}
        </div>
        """,
        unsafe_allow_html=True,
    )

    c1, c2, c3, c4 = st.columns(4)
    c1.metric(tx("risk"), local(RISK, badge))
    c2.metric(tx("score"), f"{analysis.get('score', 0)}/100")
    c3.metric("Kırılma süresi" if st.session_state.lang == "tr" else "Crack time", report.get("crack_time", {}).get("gpu", "-"))
    c4.metric(tx("attempts"), number(result.get("attempts")))

    if result.get("found"):
        st.success(f"{tx('found')}: {result.get('password')}")
    else:
        st.warning(tx("not_found"))
    render_contextual_help("found_not_found", "Bu ne demek? Bulundu / Bulunamadı", {"analysis": analysis, "result": result, "report": report})

    st.markdown(f"### {tx('recommendation')}")
    for item in recommendation_lines(analysis, report):
        st.markdown(f"- {item}")

    st.markdown("### Neden kolay kırıldı / kırılamadı?" if st.session_state.lang == "tr" else "### Why was it cracked / not cracked?")
    st.write(result_reason_text(analysis, result, report))

    st.markdown(f"### {tx('key_findings')}")
    for item in key_findings(analysis, result, report):
        st.markdown(f"- {item}")

    st.markdown("### Kırılma süresi" if st.session_state.lang == "tr" else "### Crack time")
    t1, t2, t3 = st.columns(3)
    t1.metric(tx("cpu_time"), report.get("crack_time", {}).get("cpu", "-"))
    t2.metric(tx("gpu_time"), report.get("crack_time", {}).get("gpu", "-"))
    cost = report.get("crack_time", {}).get("real_world_impact", {}).get("gpu_rental_cost_usd", 0)
    t3.metric(tx("impact"), f"${cost}")
    render_contextual_help("crack_time", "Bu ne demek? CPU/GPU süresi", {"analysis": analysis, "result": result, "report": report})
    st.info(
        report.get("crack_time", {}).get("explanation", "")
        if st.session_state.lang == "en"
        else "CPU/GPU süresi, aynı aday alanının farklı donanım hızlarıyla ne kadar sürede taranabileceğini gösterir. GPU değeri düşükse hızlı hash ve tahmin edilebilir yapı daha risklidir."
    )

    st.markdown(f"### {tx('breach_check')}")
    breach = report.get("breach_check", {"status": "disabled"})
    if breach.get("status") == "found":
        count_label = "Sayı" if st.session_state.lang == "tr" else "Count"
        st.error(f"{tx('breach_found')} {count_label}: {number(breach.get('count', 0))}")
    elif breach.get("status") == "clean":
        st.success(tx("breach_clean"))
    elif breach.get("status") == "disabled":
        st.caption(tx("breach_privacy"))
    else:
        st.warning(f"{tx('breach_unavailable')} {breach.get('error', '')}")
    st.caption(tx("breach_privacy"))


def render_analysis_tab(analysis: dict, report: dict) -> None:
    c1, c2, c3, c4 = st.columns(4)
    c1.metric(tx("length"), analysis.get("length", 0))
    c2.metric(tx("pattern"), local(PATTERNS, analysis.get("pattern")))
    c3.metric(tx("entropy"), f"{analysis.get('entropy_bits', 0)} bit")
    c4.metric(tx("mask"), analysis.get("structure_mask") or "-")

    st.progress(min(int(analysis.get("score", 0)) / 100, 1.0), text=f"{tx('score')}: {analysis.get('score', 0)}/100")
    st.progress(min(float(analysis.get("entropy_bits", 0)) / 100, 1.0), text=f"{tx('entropy')}: {analysis.get('entropy_bits', 0)} bit")
    a1, a2, a3 = st.columns(3)
    with a1:
        render_contextual_help("password_score", "Bu ne demek? Skor", {"analysis": analysis, "report": report})
    with a2:
        render_contextual_help("entropy", "Bu ne demek? Entropy", {"analysis": analysis, "report": report})
    with a3:
        render_contextual_help("human_pattern", "Bu ne demek? İnsan pattern'i", {"analysis": analysis, "report": report})

    charsets = [local(CHARSETS, item) for item in analysis.get("charsets", [])]
    st.write(f"**{tx('charsets')}:** {', '.join(charsets) if charsets else '-'}")
    yes_no = ("Evet", "Hayır") if st.session_state.lang == "tr" else ("Yes", "No")
    st.write(f"**{tx('human_behavior')}:** {yes_no[0] if analysis.get('human_like') else yes_no[1]}")

    st.markdown(f"### {tx('human_behavior')}")
    for line in human_behavior_lines(analysis, report):
        st.markdown(f"- {line}")

    st.markdown(f"### {tx('reverse')}")
    for line in reverse_lines(analysis):
        st.markdown(f"- {line}")

    st.markdown(f"### {tx('fix_generator')}")
    st.code(report.get("fixed_password") or passphrase_generator(st.session_state.lang), language="text")

    st.markdown(f"### {tx('risk_profile')}")
    if st.session_state.lang == "tr":
        profile_line = "Bu analiz, parola alışkanlığının insan kalıplarına yakın olduğunu gösteriyor." if analysis.get("human_like") else "Bu analizde belirgin insan kalıbı daha düşük görünüyor."
    else:
        profile_line = "This analysis suggests a human-like password habit." if analysis.get("human_like") else "This analysis shows fewer obvious human patterns."
    st.write(profile_line)


def render_attack_tab(analysis: dict, result: dict, report: dict) -> None:
    attack = attack_text(report, result, analysis)
    lab_attack = report.get("lab_attack", {})
    st.markdown(f"### {tx('why_attack')}")
    st.write(attack.get("why_this_attack", "-"))
    st.markdown(f"### {tx('strategy')}")
    st.write(attack.get("strategy", "-"))
    st.markdown(f"### {tx('efficiency')}")
    st.write(attack.get("efficiency", "-"))
    b1, b2 = st.columns(2)
    with b1:
        render_contextual_help("attack_chain", "Bu ne demek? Saldırı modu", {"analysis": analysis, "result": result, "report": report})
    with b2:
        render_contextual_help("attack_efficiency", "Bu ne demek? Attack efficiency", {"analysis": analysis, "result": result, "report": report})

    if lab_attack:
        st.markdown(f"### {tx('lab_engine')}")
        st.write(f"**{tx('selected_attack_mode')}:** {lab_attack.get('selected_attack_mode', '-')}")
        st.write(f"**{tx('why_chosen')}:** {lab_attack.get('why_this_attack_was_chosen', '-')}")
        st.write(f"**{tx('tested_candidates')}:** {lab_attack.get('tested_candidate_count', '-')}")
        coverage = lab_attack.get("search_space_coverage", {})
        st.write(
            f"**Coverage:** {coverage.get('coverage_percentage', 0):.8f}% "
            f"({coverage.get('tested', 0)} / {coverage.get('total_keyspace', 0)})"
        )
        crack = lab_attack.get("estimated_crack_time", {})
        label = "Kırılma süresi" if st.session_state.lang == "tr" else "Crack time"
        st.write(f"**{label}:** CPU {crack.get('cpu', '-')} | GPU {crack.get('gpu', '-')}")
        st.info(lab_attack.get("educational_explanation", "-"))
        examples = lab_attack.get("generated_candidate_examples") or []
        if examples:
            st.code("\n".join(examples[:12]), language="text")

    st.markdown(f"### {tx('story')}")
    for index, line in enumerate(story_lines(report, result, analysis), start=1):
        st.markdown(f"**{index}.** {line}")

    st.markdown(f"### {tx('candidates')}")
    examples = st.session_state.candidate_examples
    if examples:
        st.code("\n".join(examples), language="text")
    else:
        st.caption("-")

    st.markdown(f"### {tx('twins')}")
    twins = report.get("password_twins", [])
    st.code("\n".join(twins), language="text")

    st.markdown(f"### {tx('defense')}")
    for item in defense_lines(analysis, report):
        st.markdown(f"- {item}")


def render_charts_tab(analysis: dict, result: dict, report: dict, events: list[dict]) -> None:
    coverage = report.get("coverage", {})
    c1, c2, c3 = st.columns(3)
    c1.metric(tx("tested"), number(coverage.get("tested")))
    c2.metric(tx("total_space"), number(coverage.get("total_space")))
    c3.metric(tx("success_probability"), pct(float(coverage.get("success_probability", 0)) * 100, 8))
    ch1, ch2 = st.columns(2)
    with ch1:
        render_contextual_help("search_coverage", "Bu ne demek? Search coverage", {"analysis": analysis, "result": result, "report": report})
    with ch2:
        render_contextual_help("success_probability", "Bu ne demek? Success probability", {"analysis": analysis, "result": result, "report": report})

    st.markdown(f"### {tx('score_chart')}")
    st.bar_chart(chart_rows(analysis, report), x=tx("score_chart"), y="value")

    st.markdown(f"### {tx('coverage_chart')}")
    tested = int(coverage.get("tested") or 0)
    total = int(coverage.get("total_space") or 0)
    remaining = max(total - tested, 0)
    st.bar_chart(
        [
            {"area": tx("tested"), "value": tested},
            {"area": tx("remaining"), "value": remaining},
        ],
        x="area",
        y="value",
    )
    st.info(
        coverage.get("interpretation", "")
        if st.session_state.lang == "en"
        else f"Tahmini alanın {float(coverage.get('coverage_percent', 0)):.8f}% kısmı tarandı. Düşük kapsama, bulunamayan parolanın kesin güçlü olduğu anlamına gelmez."
    )

    st.markdown(f"### {tx('progression')}")
    rows = event_rows(events, result)
    if rows:
        st.line_chart([{"step": row["#"], "attempts": row[tx("attempts")]} for row in rows], x="step", y="attempts")
    else:
        st.caption(tx("no_events"))

    st.markdown(f"### {tx('benchmark')}")
    benchmark = benchmark_rows(result, analysis, report)
    st.dataframe(benchmark, width="stretch", hide_index=True)
    st.bar_chart(benchmark, x=tx("method"), y=tx("attempts"))

    st.markdown(f"### {tx('storage_sim')}")
    storage = storage_rows(report)
    if storage:
        st.dataframe(storage, width="stretch", hide_index=True)

    st.markdown(f"### {tx('timeline')}")
    timeline = risk_timeline_rows(report)
    if timeline:
        st.dataframe(timeline, width="stretch", hide_index=True)
        st.line_chart(timeline, x="year", y=tx("relative_power"))

    st.markdown(f"### {tx('global_stats')}")
    stats = global_stats_rows()
    if stats:
        st.dataframe(stats, width="stretch", hide_index=True)
    else:
        st.caption("-")


def render_simulation_decision_tab(report: dict) -> None:
    recommendation = report.get("simulation_recommendation", {})
    title = "Otomatik Simülasyon Kararı" if st.session_state.lang == "tr" else "Automatic Simulation Decision"
    st.markdown(f"### {title}")
    if not recommendation:
        st.caption("-")
        return
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Profile", localized_profile_name(recommendation.get("profile", "-")))
    c2.metric(tx("attack_mode"), recommendation.get("attack_mode", "-"))
    c3.metric(tx("max_attempts"), number(recommendation.get("max_attempts")))
    c4.metric(tx("threads"), recommendation.get("threads", "-"))
    st.info(recommendation.get("reason", "-"))
    st.write(f"**Confidence:** {float(recommendation.get('confidence', 0)):.2f}")
    st.write(f"**Realistic mode:** {bool(recommendation.get('realistic_mode'))}")
    st.write(f"**User overrode settings:** {bool(recommendation.get('user_overrode_settings'))}")
    rows = [
        {"field": "rate_limit", "value": recommendation.get("rate_limit", 0)},
        {"field": "account_lock_after", "value": recommendation.get("account_lock_after", 0)},
        {"field": "captcha_every", "value": recommendation.get("captcha_every", 0)},
        {"field": "lockout_delay_seconds", "value": recommendation.get("lockout_delay_seconds", 0)},
        {"field": "captcha_delay_seconds", "value": recommendation.get("captcha_delay_seconds", 0)},
        {"field": "rules", "value": ", ".join(recommendation.get("rules", []))},
        {"field": "selected_rules", "value": ", ".join(recommendation.get("selected_rules", []))},
    ]
    st.dataframe(rows, width="stretch", hide_index=True)
    st.info(simulation_focus_text(recommendation, recommendation.get("algorithm", "-")))


def render_deep_simulation_tab(report: dict) -> None:
    deep = report.get("deep_simulation", {})
    title = "Deep Simulation Summary" if st.session_state.lang == "en" else "Derin Simülasyon Özeti"
    st.markdown(f"### {title}")
    if not deep:
        st.caption("Bu analiz normal simülasyon motoruyla çalıştı; Deep Auto profili seçilirse attack chain raporu burada görünür.")
        return
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Profile", deep.get("profile", "-"))
    c2.metric("Stages", len(deep.get("stages", [])))
    c3.metric(tx("tested"), number(deep.get("total_tested")))
    c4.metric("Found", str(bool(deep.get("found"))))
    st.info(deep.get("why_found_or_not", "-"))

    st.markdown("### Attack Chain Timeline")
    timeline_rows = []
    for stage in deep.get("stages", []):
        status = "✅" if stage.get("found") else "❌"
        timeline_rows.append(
            {
                "Stage": f"{status} {stage.get('name')}",
                tx("tested"): number(stage.get("tested")),
                tx("duration"): f"{float(stage.get('elapsed_time') or 0):.4f}s",
                "Outcome": stage.get("why_it_failed_or_succeeded", "-"),
            }
        )
    st.dataframe(timeline_rows, width="stretch", hide_index=True)

    st.markdown("### Simulation Depth")
    d1, d2, d3 = st.columns(3)
    d1.metric("Depth", deep.get("depth_level", "-"))
    d2.metric("Attempt budget", number(deep.get("attempt_budget")))
    d3.metric("Variant budget", number(deep.get("variant_budget")))
    st.write(f"**Coverage:** {deep.get('coverage', '-')}")
    st.info(deep.get("educational_insight", "-"))

    with st.expander("Candidate generation details"):
        st.write(f"**Found stage:** {deep.get('found_stage') or '-'}")
        st.write(f"**Found rule/mask:** {deep.get('found_rule') or '-'}")
        st.write(f"**Plan reason:** {deep.get('plan_reason', '-')}")
    with st.expander("Rule / mask details"):
        st.json({"rules": deep.get("rules", {}), "masks": deep.get("masks", [])})


def render_policy_tab(report: dict) -> None:
    policy = report.get("policy", {})
    st.markdown(f"### {tx('policy')}")
    if not policy:
        st.caption("-")
        return
    st.success(tx("policy_pass")) if policy.get("passed") else st.warning(tx("policy_fail"))
    rule_col = "Kural" if st.session_state.lang == "tr" else "Rule"
    status_col = "Durum" if st.session_state.lang == "tr" else "Status"
    ok_label = "Geçti" if st.session_state.lang == "tr" else "Passed"
    miss_label = "Eksik" if st.session_state.lang == "tr" else "Missing"

    def policy_status(name: str) -> str:
        return ok_label if policy.get("checks", {}).get(name) else miss_label

    policy_rows = [
        {rule_col: tx("policy_min_length"), status_col: policy_status("length")},
        {rule_col: tx("policy_require_upper"), status_col: policy_status("upper")},
        {rule_col: tx("policy_require_digit"), status_col: policy_status("digit")},
        {rule_col: tx("policy_require_symbol"), status_col: policy_status("symbol")},
    ]
    st.dataframe(policy_rows, width="stretch", hide_index=True)
    render_contextual_help("policy_checker", "Bu ne demek? Policy Checker", {"report": report})
    st.info(policy_explanation(report))


def render_logs_tab(result: dict, events: list[dict]) -> None:
    rows = event_rows(events, result)
    st.markdown(f"### {tx('event_log')}")
    if rows:
        st.dataframe(rows, width="stretch", hide_index=True)
    else:
        st.caption(tx("no_events"))

    st.markdown(f"### {tx('saved_log')}")
    st.code(st.session_state.ui_log_path or "-", language="text")
    st.markdown(f"### {tx('dataset_log')}")
    st.code(str(REPORT_DIR / "learning.sqlite3"), language="text")
    st.code(str(REPORT_DIR / "lab.log"), language="text")


def render_export_tab(analysis: dict, result: dict, report: dict, target: dict) -> None:
    exports = st.session_state.exports or {}
    if os.environ.get("PSL_DESKTOP_PRIVACY") == "1" and not exports:
        st.info("Desktop gizlilik modunda raporlar otomatik diske yazılmaz. Export dosyalarını oluşturmak için aşağıdaki butonu kullan.")
        if st.button("Export dosyalarını oluştur", width="stretch"):
            st.session_state.exports = ReportEngine().write_exports(report, result, REPORT_DIR)
            st.rerun()
        return
    cols = st.columns(4)
    mime = {"json": "application/json", "txt": "text/plain", "html": "text/html", "pdf": "application/pdf"}
    for index, export_type in enumerate(["json", "txt", "html", "pdf"]):
        export_path = exports.get(export_type)
        with cols[index]:
            if export_path and Path(export_path).exists():
                st.download_button(
                    f"{tx('download')} {export_type.upper()}",
                    data=Path(export_path).read_bytes(),
                    file_name=Path(export_path).name,
                    mime=mime[export_type],
                    width="stretch",
                    key=f"download-{export_type}",
                )
            else:
                st.button(f"{tx('download')} {export_type.upper()}", disabled=True, width="stretch")

    st.markdown(f"### {tx('shareable')}")
    st.code(exports.get("html", "-"), language="text")

    hash_data = hash_security_text(report)
    st.markdown(f"### {tx('hash_security')}")
    h1, h2, h3 = st.columns(3)
    h1.metric(tx("algorithm_label"), hash_data.get("algorithm", "-"))
    h2.metric(tx("level"), hash_data.get("level", "-"))
    h3.metric(tx("salted"), str(hash_data.get("salted", "-")))
    render_contextual_help("hash_storage_simulator", "Bu ne demek? Hash Storage Simulator", {"analysis": analysis, "result": result, "report": report})
    st.info(hash_data.get("summary", "-"))
    st.write(f"**Salt:** {hash_data.get('salt_explanation', '-')}")
    st.write(f"**{tx('fast_slow')}:** {hash_data.get('fast_vs_slow', '-')}")
    st.write(f"**{tx('rainbow')}:** {hash_data.get('rainbow_table_risk', '-')}")
    st.write(f"**{tx('modern')}:** {hash_data.get('modern_recommendation', '-')}")

    with st.expander(tx("raw_json")):
        st.json({"analysis": analysis, "result": result, "report": report, "target": target})


def render_glossary_tab() -> None:
    st.dataframe(glossary_rows(), width="stretch", hide_index=True)


def render_report_screen() -> None:
    analysis = st.session_state.analysis
    result = st.session_state.result
    target = st.session_state.target
    report = st.session_state.report_data
    events = st.session_state.events

    if not all([analysis, result, target, report]):
        page_header(tx("nav_report"), "Analiz tamamlandığında executive summary ve teknik rapor burada görünür.", "Report Center")
        empty_state(tx("empty_report"))
        return

    top_left, top_right = st.columns([1, 0.18])
    with top_left:
        page_header(tx("report"), "Executive summary, risk badge, crack time, entropy ve attack efficiency tek ekranda.", "Report Center")
    with top_right:
        if st.button(tx("new"), width="stretch"):
            st.session_state.screen = "input"
            st.session_state.analysis = None
            st.session_state.strategy = None
            st.session_state.target = None
            st.session_state.result = None
            st.session_state.report_data = None
            st.session_state.exports = None
            st.session_state.events = []
            st.session_state.candidate_examples = []
            st.session_state.assistant_current_report_id = ""
            st.session_state.assistant_messages = []
            st.session_state.assistant_typing = False
            st.session_state.assistant_last_question = ""
            st.session_state.assistant_state = "closed"
            st.rerun()

    render_security_verdict(analysis, result, report)
    render_floating_ai_assistant(analysis, result, report)

    sim_tab = "Otomatik Simülasyon Kararı" if st.session_state.lang == "tr" else "Simulation Decision"
    deep_tab = "Derin Simülasyon" if st.session_state.lang == "tr" else "Deep Simulation"
    tabs = st.tabs([tx("overview"), deep_tab, sim_tab, tx("analysis"), tx("attack"), tx("charts"), tx("policy"), tx("logs"), tx("export")])
    with tabs[0]:
        render_overview(analysis, result, report)
    with tabs[1]:
        render_deep_simulation_tab(report)
    with tabs[2]:
        render_simulation_decision_tab(report)
    with tabs[3]:
        render_analysis_tab(analysis, report)
    with tabs[4]:
        render_attack_tab(analysis, result, report)
    with tabs[5]:
        render_charts_tab(analysis, result, report, events)
    with tabs[6]:
        render_policy_tab(report)
    with tabs[7]:
        render_logs_tab(result, events)
    with tabs[8]:
        render_export_tab(analysis, result, report, target)


st.set_page_config(page_title="Password Security Lab", layout="wide", initial_sidebar_state="collapsed")
setup_state()
topbar_controls()
apply_theme()

if st.session_state.screen == "report" and all(
    [st.session_state.analysis, st.session_state.result, st.session_state.target, st.session_state.report_data]
):
    render_report_screen()
else:
    render_input_screen()
    st.divider()
    render_education_page()
