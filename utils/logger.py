"""Small logging helper used by CLI, UI, and attack modules."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any


SENSITIVE_KEYWORDS = ("password", "plain", "hash", "token", "secret", "candidate", "wordlist")


def get_logger(name: str = "password_security_lab", log_file: str | None = None) -> logging.Logger:
    logger = logging.getLogger(name)
    logger.setLevel(logging.INFO)

    if not logger.handlers:
        formatter = logging.Formatter("%(asctime)s | %(levelname)s | %(message)s")
        stream = logging.StreamHandler()
        stream.setFormatter(formatter)
        logger.addHandler(stream)

    if log_file and not any(isinstance(h, logging.FileHandler) and h.baseFilename == str(Path(log_file).resolve()) for h in logger.handlers):
        Path(log_file).parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.FileHandler(log_file, encoding="utf-8")
        file_handler.setFormatter(logging.Formatter("%(asctime)s | %(levelname)s | %(message)s"))
        logger.addHandler(file_handler)

    return logger


def redact_value(key: str, value: Any) -> Any:
    lowered = key.lower()
    if any(keyword in lowered for keyword in SENSITIVE_KEYWORDS):
        text = str(value or "")
        if "hash" in lowered and len(text) > 10:
            return f"{text[:4]}...{text[-4:]}[REDACTED]"
        return "[REDACTED]"
    return value


def safe_log(logger: logging.Logger, message: str, **metadata: Any) -> None:
    safe_metadata = {key: redact_value(key, value) for key, value in metadata.items()}
    logger.info("%s | %s", message, safe_metadata)
