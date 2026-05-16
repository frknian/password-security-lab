"""Normalize plain password or hash input into an attack target."""

from __future__ import annotations

from dataclasses import asdict, dataclass

from core.hash_engine import HashEngine, HashInfo


@dataclass(frozen=True)
class Target:
    kind: str
    target_hash: str
    algorithm: str
    plain_password: str | None
    hash_info: dict

    def to_dict(self) -> dict:
        return asdict(self)


class TargetEngine:
    @staticmethod
    def prepare(input_value: str, input_type: str = "auto", algorithm: str = "sha256") -> Target:
        value = input_value.strip()
        algorithm = (algorithm or "sha256").lower().strip()
        if not value:
            raise ValueError("Input cannot be empty.")
        if algorithm not in HashEngine.SUPPORTED:
            raise ValueError(f"Desteklenmeyen hash algoritması: {algorithm}.")

        requested_type = input_type.lower()
        if requested_type not in {"auto", "password", "hash"}:
            raise ValueError("input_type must be auto, password, or hash.")

        detected = HashEngine.detect_hash(value)
        is_hash = detected.algorithm != "unknown"
        if requested_type == "auto":
            requested_type = "hash" if is_hash else "password"

        if requested_type == "hash":
            hash_algorithm = detected.algorithm if detected.algorithm != "unknown" else algorithm
            return Target("hash", value, hash_algorithm, None, detected.__dict__)

        target_hash = HashEngine.hash_password(value, algorithm)
        hash_info = HashInfo(algorithm=algorithm, confidence="high", reason="generated from plain lab password")
        return Target("password", target_hash, algorithm, value, hash_info.__dict__)
