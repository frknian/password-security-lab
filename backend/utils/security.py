"""Local API security helpers for desktop mode."""

from __future__ import annotations

import os
from collections.abc import Mapping
from typing import Any

from fastapi import Header, HTTPException


APP_VERSION = "0.1.0"
API_VERSION = "v1"
APP_NAME = "Password Security Lab"
LOCAL_TOKEN_ENV = "PSL_LOCAL_API_TOKEN"
SENSITIVE_KEYS = {"password", "plain_password", "input_value", "target_hash", "hash_value", "full_hash", "token", "local_token", "api_token", "candidate"}


def configured_local_token() -> str:
    return os.environ.get(LOCAL_TOKEN_ENV, "").strip()


def token_required() -> bool:
    return True


def require_local_token(x_psl_local_token: str | None = Header(default=None)) -> None:
    expected = configured_local_token()
    if not expected:
        raise HTTPException(status_code=401, detail="Local API token yapılandırılmamış. Uygulamayı desktop launcher üzerinden başlatın.")
    if not x_psl_local_token or x_psl_local_token != expected:
        raise HTTPException(status_code=401, detail="Bu işlem için geçerli local uygulama oturumu gerekiyor.")


def public_health_payload() -> dict[str, Any]:
    return {
        "status": "ok",
        "backend_version": APP_VERSION,
        "api_version": API_VERSION,
        "app_name": APP_NAME,
        "desktop_mode": bool(os.environ.get("PSL_DESKTOP_MODE") == "1" or os.environ.get(LOCAL_TOKEN_ENV)),
        "features": {
            "analyze": True,
            "simulation": True,
            "reports": True,
            "export": True,
            "assistant": True,
            "education": True,
            "benchmark": True,
            "blocklist": True,
            "learning_stats": True,
            "batch_analyze": True,
            "database_sources": True,
            "hibp_offline": True,
            "pattern_intelligence": True,
            "plugins": True,
            "policy_profiles": True,
            "safety_status": True,
            "self_check": True,
            "audit_logs": True,
            "scenarios": True,
            "attack_budget": True,
            "data_packs": True,
        },
        "security": {
            "localhost_only": True,
            "token_required": token_required(),
        },
    }


def mask_secret(value: Any) -> str:
    text = str(value or "")
    if not text:
        return ""
    if len(text) <= 10:
        return "[REDACTED]"
    return f"{text[:4]}...{text[-4:]}[REDACTED]"


def redact_sensitive(value: Any) -> Any:
    if isinstance(value, Mapping):
        redacted: dict[str, Any] = {}
        for key, item in value.items():
            lowered = str(key).lower()
            token_like = lowered in {"token", "local_token", "api_token", "access_token", "refresh_token"} or lowered.endswith("_token")
            if lowered in SENSITIVE_KEYS or token_like or "secret" in lowered or lowered.endswith("_hash"):
                redacted[key] = mask_secret(item) if "hash" in lowered else "[REDACTED]"
            else:
                redacted[key] = redact_sensitive(item)
        return redacted
    if isinstance(value, list):
        return [redact_sensitive(item) for item in value[:200]]
    return value


def safe_log_payload(payload: Mapping[str, Any]) -> dict[str, Any]:
    return redact_sensitive(dict(payload))
