"""Password policy checker service."""

from __future__ import annotations


DEFAULT_POLICY = {"min_length": 12, "upper": True, "digit": True, "symbol": False}


def check_policy(analysis: dict, policy: dict | None = None) -> dict:
    policy = {**DEFAULT_POLICY, **(policy or {})}
    blocklist = analysis.get("blocklist_intelligence") or {}
    checks = {
        "length": int(analysis.get("length", 0)) >= int(policy["min_length"]),
        "upper": (not policy.get("upper")) or "upper" in analysis.get("charsets", []),
        "digit": (not policy.get("digit")) or "digit" in analysis.get("charsets", []),
        "symbol": (not policy.get("symbol")) or "symbol" in analysis.get("charsets", []),
        "blocklist": not bool(blocklist.get("compromised")),
    }
    missing = [name for name, passed in checks.items() if not passed]
    warnings = []
    if blocklist.get("compromised"):
        warnings.append("Bu parola bilinen sızıntı veya blocklist kaynaklarında görülmüş olabilir.")
    if blocklist.get("common_password_rank_bucket") in {"top_1k", "top_10k", "top_100k"}:
        warnings.append("Bu parola yaygın zayıf parola listelerine benziyor.")
    passed = all(checks.values())
    explanation = (
        "Parola bilinen zayıf/sızmış parola kaynakları nedeniyle policy açısından riskli."
        if blocklist.get("compromised")
        else (
            "Parola belirlenen minimum kurum politikasını geçiyor."
            if passed
            else "Parola policy için eksik şartlar içeriyor: " + ", ".join(missing)
        )
    )
    return {
        "passed": passed,
        "overall": "FAIL" if blocklist.get("compromised") else ("PASS" if passed else "FAIL"),
        "checks": checks,
        "missing": missing,
        "warnings": warnings,
        "policy": policy,
        "explanation": explanation,
    }
