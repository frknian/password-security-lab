"""Smart simulation preset decision engine for the local password lab."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field


FAST_HASHES = {"md5", "sha1", "sha256"}
SLOW_HASHES = {"bcrypt", "scrypt", "argon2"}

PROFILE_LABELS = [
    "Auto Recommended",
    "Fast Preview",
    "Balanced",
    "Deep Auto",
    "Deep Analysis",
    "Deep Analysis+",
    "Safe Sample + Estimate",
    "Online Login Simulation",
    "Offline Hash Leak Simulation",
    "Educational Demo",
]


@dataclass
class SimulationRecommendation:
    profile: str
    attack_mode: str
    max_attempts: int
    threads: int
    realistic_mode: bool
    attack_surface: str
    rate_limit: float
    account_lock_after: int
    lockout_delay_seconds: float
    captcha_every: int
    captcha_delay_seconds: float
    suffixes: list[str] = field(default_factory=list)
    symbols: list[str] = field(default_factory=list)
    capitalize: bool = True
    leetspeak: bool = True
    max_variants_per_word: int = 1000
    manual_mask: str = ""
    hybrid_mask: str = ""
    brute_min_length: int = 1
    brute_max_length: int = 4
    brute_charsets: list[str] = field(default_factory=lambda: ["lower", "digits"])
    reason: str = ""
    confidence: float = 0.7
    user_overrode_settings: bool = False
    explanation_focus: str = "offline_hash_leak"
    rules: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        data = asdict(self)
        data["rate_limit_per_second"] = data["rate_limit"]
        data["lockout_seconds"] = data["lockout_delay_seconds"]
        return data


def recommend_simulation_settings(
    analysis: dict,
    selected_hash_algorithm: str,
    user_wordlist_available: bool = False,
    smart_profile_inputs: bool = False,
    requested_profile: str = "Auto Recommended",
    realistic_timing_requested: bool = False,
) -> dict:
    """Return local-only simulation settings based on password structure.

    The result is a recommendation, not an attack against any external system.
    It only configures the lab's local candidate generation and hash comparison.
    """

    algorithm = (selected_hash_algorithm or "sha256").lower()
    profile = _resolve_profile(requested_profile, analysis, algorithm, realistic_timing_requested)
    attack_mode, reason, confidence = _select_attack_mode(analysis, user_wordlist_available, smart_profile_inputs)
    settings = _base_profile(profile, algorithm)
    settings.profile = profile
    settings.attack_mode = attack_mode
    settings.reason = reason
    settings.confidence = confidence

    if attack_mode == "mask":
        settings.manual_mask = _mask_from_analysis(analysis)
    elif attack_mode == "hybrid":
        settings.hybrid_mask = _hybrid_suffix_mask(analysis)
    elif attack_mode == "brute_force":
        settings.brute_min_length, settings.brute_max_length = _brute_lengths(analysis)
        settings.brute_charsets = _brute_charsets(analysis)

    _apply_hash_adjustments(settings, algorithm)
    _apply_rule_adjustments(settings, analysis, smart_profile_inputs)
    settings.rules = _rule_names(settings)
    return settings.to_dict()


def _resolve_profile(requested: str, analysis: dict, algorithm: str, realistic_timing_requested: bool) -> str:
    if requested and requested != "Auto Recommended":
        return requested
    if realistic_timing_requested:
        return "Online Login Simulation"
    if algorithm in SLOW_HASHES:
        return "Safe Sample + Estimate"
    if analysis.get("risk") == "HIGH":
        return "Deep Auto"
    if analysis.get("score", 0) >= 80 or analysis.get("pattern") == "random":
        return "Offline Hash Leak Simulation"
    return "Balanced"


def _select_attack_mode(analysis: dict, user_wordlist_available: bool, smart_profile_inputs: bool) -> tuple[str, str, float]:
    pattern = analysis.get("pattern")
    charsets = set(analysis.get("charsets") or [])
    length = int(analysis.get("length") or 0)

    if analysis.get("dictionary_matches") or smart_profile_inputs:
        return (
            "hybrid",
            "Sistem hibrit saldırıyı seçti çünkü parola sözlük/profil tokenı veya isim benzeri bir temel içeriyor.",
            0.9,
        )
    if pattern in {"name+number", "word+number", "name+year", "word+year", "base word + common suffix"}:
        return (
            "hybrid",
            "Sistem hibrit saldırıyı seçti çünkü parola kelime/isim + sayı/yıl kalıbına benziyor.",
            0.88,
        )
    if user_wordlist_available:
        return (
            "rule_based",
            "Ek wordlist yüklendiği için sistem önce sözlük kelimeleri ve rule-based varyasyonları denemeyi seçti.",
            0.82,
        )
    if charsets == {"digit"}:
        return (
            "mask",
            "Parola yalnızca rakamlardan oluşuyor; numeric mask brute force en dar ve açıklanabilir arama alanını verir.",
            0.84,
        )
    if length <= 10 and len(charsets) >= 3:
        return (
            "mask",
            "Parola kısa ve karışık karakterli görünüyor; yapı tabanlı mask saldırısı brute force alanını daraltır.",
            0.78,
        )
    if length >= 16 and pattern == "random":
        return (
            "benchmark",
            "Parola uzun ve rastgele görünüyor; gerçek deneme yerine benchmark, policy ve storage analizi daha öğretici olur.",
            0.74,
        )
    if analysis.get("structure_mask"):
        return (
            "mask",
            "Sözlük eşleşmesi yok ama karakter yapısı çıkarılabildi; sistem structure-based mask simülasyonunu seçti.",
            0.72,
        )
    return (
        "hybrid",
        "Belirgin güçlü rastgelelik görülmediği için sistem güvenli varsayılan olarak hibrit simülasyonu seçti.",
        0.66,
    )


def _base_profile(profile: str, algorithm: str) -> SimulationRecommendation:
    if profile == "Fast Preview":
        return SimulationRecommendation(profile, "hybrid", 100_000, 4, False, "offline", 0, 0, 0, 0, 0, max_variants_per_word=250)
    if profile == "Deep Analysis":
        return SimulationRecommendation(profile, "hybrid", 5_000_000, 8, False, "offline", 0, 0, 0, 0, 0, max_variants_per_word=5000)
    if profile == "Deep Auto":
        return SimulationRecommendation(profile, "hybrid", 5_000_000, 8, False, "offline", 0, 0, 0, 0, 0, max_variants_per_word=25_000)
    if profile == "Deep Analysis+":
        return SimulationRecommendation(profile, "hybrid", 20_000_000, 12, False, "offline", 0, 0, 0, 0, 0, max_variants_per_word=100_000)
    if profile == "Safe Sample + Estimate":
        return SimulationRecommendation(profile, "benchmark", 2_000, 2, False, "offline", 0, 0, 0, 0, 0, max_variants_per_word=500, explanation_focus="slow_hash_storage")
    if profile == "Online Login Simulation":
        return SimulationRecommendation(profile, "hybrid", 5_000, 1, True, "online", 5.0, 5, 60.0, 5, 10.0, max_variants_per_word=100, explanation_focus="online_login_defense")
    if profile == "Offline Hash Leak Simulation":
        return SimulationRecommendation(profile, "benchmark", 5_000_000, 8, False, "offline", 0, 0, 0, 0, 0, max_variants_per_word=1000, explanation_focus="offline_hash_leak")
    if profile == "Educational Demo":
        return SimulationRecommendation(profile, "hybrid", 100_000, 2, True, "offline", 0, 0, 0, 0, 0, max_variants_per_word=250, explanation_focus="educational_demo")
    return SimulationRecommendation(profile, "hybrid", 1_000_000, 4, False, "offline", 0, 0, 0, 0, 0, max_variants_per_word=1000)


def _apply_hash_adjustments(settings: SimulationRecommendation, algorithm: str) -> None:
    if algorithm in FAST_HASHES and settings.profile not in {"Fast Preview", "Online Login Simulation", "Educational Demo"}:
        settings.max_attempts = max(settings.max_attempts, 2_000_000)
        settings.threads = max(settings.threads, 4)
        settings.explanation_focus = "offline_hash_leak"
    if algorithm in SLOW_HASHES:
        settings.max_attempts = min(settings.max_attempts, 3_000)
        settings.threads = min(settings.threads, 4)
        if settings.profile != "Online Login Simulation":
            settings.explanation_focus = "slow_hash_storage"


def _apply_rule_adjustments(settings: SimulationRecommendation, analysis: dict, smart_profile_inputs: bool) -> None:
    settings.suffixes = ["1", "12", "123", "1234", "123!", "2024", "2025", "2026", "1907", "!", "!!", "?", "01", "07"]
    settings.symbols = ["!", "!!", "?", "*", "_", ".", "@", "#", "$"]
    settings.capitalize = True
    settings.leetspeak = True

    risk = analysis.get("risk")
    if risk == "HIGH" or smart_profile_inputs:
        settings.max_variants_per_word = max(settings.max_variants_per_word, 1000)
    elif risk == "MEDIUM":
        settings.max_variants_per_word = min(max(settings.max_variants_per_word, 500), 1000)
    else:
        settings.max_variants_per_word = min(settings.max_variants_per_word, 250)


def _rule_names(settings: SimulationRecommendation) -> list[str]:
    rules = []
    if settings.capitalize:
        rules.append("capitalize")
    if settings.leetspeak:
        rules.append("leetspeak")
    if settings.suffixes:
        rules.append("append_numbers_years")
    if settings.symbols:
        rules.append("append_symbols")
    if settings.hybrid_mask:
        rules.append(f"hybrid_mask:{settings.hybrid_mask}")
    if settings.manual_mask:
        rules.append(f"mask:{settings.manual_mask}")
    return rules


def _mask_from_analysis(analysis: dict) -> str:
    mask = analysis.get("structure_mask")
    if mask:
        return str(mask)
    length = int(analysis.get("length") or 6)
    charsets = set(analysis.get("charsets") or [])
    if charsets == {"digit"}:
        return "?d" * min(length, 12)
    if "upper" in charsets and "lower" in charsets and "digit" in charsets:
        return "?u" + "?l" * max(length - 3, 1) + "?d?d"
    return "?l" * min(length, 8)


def _hybrid_suffix_mask(analysis: dict) -> str:
    # Keep this empty for auto mode so RuleEngine can test capitalization,
    # suffixes, years, symbols, and leetspeak together. A fixed suffix mask is
    # useful when the user explicitly enters one, but it can miss candidates
    # such as "Furkan123" if the base wordlist token is lowercase.
    return ""


def _brute_lengths(analysis: dict) -> tuple[int, int]:
    length = int(analysis.get("length") or 4)
    return max(1, min(length, 6)), min(max(length, 4), 12)


def _brute_charsets(analysis: dict) -> list[str]:
    charsets = set(analysis.get("charsets") or [])
    names = []
    if "lower" in charsets:
        names.append("lower")
    if "upper" in charsets:
        names.append("upper")
    if "digit" in charsets:
        names.append("digits")
    if "symbol" in charsets:
        names.append("symbols")
    return names or ["lower", "digits"]
