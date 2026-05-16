"""Small local CPU benchmark service for educational estimates.

The benchmark uses only generated test strings. It never uses user passwords,
target hashes, wordlists, or network resources.
"""

from __future__ import annotations

import hashlib
import json
import time
from datetime import datetime, timezone
from pathlib import Path

from core.hash_engine import HashEngine
from core.hash_profiles import HASH_SPEED_PROFILES, normalize_hash_algorithm
from backend.jobs.job_models import JobContext


BENCHMARK_DIR = Path(__file__).resolve().parents[2] / "reports"
BENCHMARK_FILE = BENCHMARK_DIR / "benchmark-profile.json"
FAST_ALGORITHMS = {"md5", "sha1", "sha256"}
SLOW_ALGORITHMS = {"bcrypt", "scrypt", "argon2"}


def latest_benchmark_profile() -> dict | None:
    if not BENCHMARK_FILE.exists():
        return None
    try:
        return json.loads(BENCHMARK_FILE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def benchmark_speed_for(algorithm: str | None) -> int | None:
    try:
        normalized = normalize_hash_algorithm(algorithm)
    except ValueError:
        return None
    profile = latest_benchmark_profile() or {}
    value = (profile.get("results") or {}).get(normalized, {}).get("hashes_per_second")
    if not value:
        return None
    return max(int(value), 1)


def run_benchmark_job(request: dict, context: JobContext) -> None:
    algorithms = [normalize_hash_algorithm(item) for item in request.get("algorithms") or list(HASH_SPEED_PROFILES)]
    include_slow = bool(request.get("include_slow_hashes", True))
    algorithms = [item for item in algorithms if include_slow or item not in SLOW_ALGORITHMS]
    duration = min(max(float(request.get("duration_seconds") or 5), 1.0), 10.0)
    if not algorithms:
        raise ValueError("Benchmark için en az bir desteklenen algoritma seçilmelidir.")

    context.update(max_attempts=len(algorithms), stage="benchmark_starting")
    results: dict[str, dict] = {}
    per_fast = min(duration / max(len([a for a in algorithms if a in FAST_ALGORITHMS]) or 1, 1), 1.5)

    for index, algorithm in enumerate(algorithms, start=1):
        if context.is_cancelled():
            context.update(status="cancelled", stage="cancelled", result=_profile_payload(results))
            return
        context.update(stage=f"benchmark_{algorithm}", tested=index - 1, current_candidate_sample="local-test-string")
        if algorithm in FAST_ALGORITHMS:
            row = _benchmark_fast_hash(algorithm, per_fast)
        else:
            row = _benchmark_slow_hash(algorithm)
        results[algorithm] = row
        context.update(tested=index, current_candidate_sample=f"{algorithm}: {int(row['hashes_per_second'])}/sn", result={"results": results})

    profile = _profile_payload(results)
    _save_profile(profile)
    context.update(status="completed", stage="completed", tested=len(algorithms), result=profile)


def _benchmark_fast_hash(algorithm: str, duration_seconds: float) -> dict:
    started = time.perf_counter()
    count = 0
    seed = b"password-security-lab-local-benchmark"
    while time.perf_counter() - started < duration_seconds:
        payload = seed + str(count).encode("ascii")
        getattr(hashlib, algorithm)(payload).hexdigest()
        count += 1
    elapsed = max(time.perf_counter() - started, 0.000001)
    return {
        "hashes_per_second": max(int(count / elapsed), 1),
        "sample_size": count,
        "duration_seconds": round(elapsed, 4),
        "source": "local_benchmark",
        "safety": "generated test strings only",
    }


def _benchmark_slow_hash(algorithm: str) -> dict:
    engine = HashEngine()
    sample_counts = {"bcrypt": 2, "scrypt": 2, "argon2": 1}
    count = sample_counts.get(algorithm, 1)
    started = time.perf_counter()
    for index in range(count):
        engine.hash_password(f"psl-benchmark-{algorithm}-{index}", algorithm)
    elapsed = max(time.perf_counter() - started, 0.000001)
    return {
        "hashes_per_second": max(round(count / elapsed, 4), 0.0001),
        "sample_size": count,
        "duration_seconds": round(elapsed, 4),
        "source": "local_benchmark",
        "safety": "generated test strings only",
    }


def _profile_payload(results: dict) -> dict:
    return {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "device_label": "Local CPU",
        "results": results,
        "privacy": "Benchmark uses generated test strings only; no user password, hash, token, or candidate list is stored.",
    }


def _save_profile(profile: dict) -> None:
    BENCHMARK_DIR.mkdir(parents=True, exist_ok=True)
    BENCHMARK_FILE.write_text(json.dumps(profile, ensure_ascii=False, indent=2), encoding="utf-8")
