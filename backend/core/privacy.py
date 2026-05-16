"""Privacy and redaction helpers for persistent storage and audit metadata."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any


SENSITIVE_KEY_FRAGMENTS = {
    "password",
    "raw_password",
    "plaintext",
    "plain_text",
    "plain",
    "secret",
    "token",
    "authorization",
    "x-psl-local-token",
    "full_hash",
    "candidate",
    "candidate_list",
    "wordlist",
    "wordlist_content",
    "private_key",
}

SAFE_METADATA_KEYS = {
    "password_length",
    "password_masked",
    "masked_password",
    "hash_algorithm",
    "algorithm",
    "candidate_examples_masked",
    "masked_candidate_examples",
}


def _is_sensitive_key(key: Any) -> bool:
    lowered = str(key).lower().replace("-", "_")
    if lowered in SAFE_METADATA_KEYS:
        return False
    return any(fragment in lowered for fragment in SENSITIVE_KEY_FRAGMENTS) or lowered.endswith("_key")


def redact_sensitive_value(value: Any, *, mask_hash: bool = False) -> str:
    if mask_hash:
        text = str(value or "")
        if len(text) > 12:
            return f"{text[:6]}...{text[-4:]}[REDACTED]"
    return "[REDACTED]"


def sanitize_metadata(data: Any) -> Any:
    if isinstance(data, Mapping):
        safe: dict[str, Any] = {}
        for key, value in data.items():
            if _is_sensitive_key(key):
                safe[str(key)] = redact_sensitive_value(value, mask_hash="hash" in str(key).lower())
            else:
                safe[str(key)] = sanitize_metadata(value)
        return safe
    if isinstance(data, list):
        return [sanitize_metadata(item) for item in data[:100]]
    if isinstance(data, tuple):
        return [sanitize_metadata(item) for item in data[:100]]
    return data


def assert_no_sensitive_keys(data: Any) -> None:
    if isinstance(data, Mapping):
        for key, value in data.items():
            if _is_sensitive_key(key):
                raise ValueError(f"Sensitive metadata key is not allowed for persistence: {key}")
            assert_no_sensitive_keys(value)
    elif isinstance(data, list | tuple):
        for item in data:
            assert_no_sensitive_keys(item)


def assert_no_plaintext_password(data: Any) -> None:
    assert_no_sensitive_keys(data)
