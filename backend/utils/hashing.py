"""Backend hash helpers."""

from __future__ import annotations

from core.hash_engine import HashEngine
from core.target_engine import TargetEngine
from backend.utils.validators import normalize_algorithm


def prepare_target(input_value: str, input_type: str = "password", algorithm: str = "sha256") -> dict:
    return TargetEngine.prepare(input_value, input_type, normalize_algorithm(algorithm)).to_dict()


def verify_candidate(candidate: str, target_hash: str, algorithm: str) -> bool:
    normalized = normalize_algorithm(algorithm)
    try:
        return HashEngine.verify(candidate, target_hash, normalized)
    except RuntimeError as exc:
        raise ValueError(f"{normalized} doğrulaması için gerekli backend bağımlılığı hazır değil: {exc}") from exc


def detect_hash(hash_value: str) -> dict:
    return HashEngine.detect_hash(hash_value).__dict__
