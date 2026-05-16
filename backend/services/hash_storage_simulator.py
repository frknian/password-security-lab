"""Hash storage comparison service."""

from __future__ import annotations

from core.performance import human_time
from core.report_engine import ReportEngine
from backend.services.local_benchmark import benchmark_speed_for, latest_benchmark_profile
from backend.utils.time_estimator import estimate_storage_times


ALGORITHMS = ["md5", "sha1", "sha256", "bcrypt", "scrypt", "argon2"]


def simulate_storage(analysis: dict, selected_algorithm: str = "sha256", threads: int = 4) -> dict:
    selected = selected_algorithm.lower()
    rows = []
    for algorithm in ALGORITHMS:
        timing = estimate_storage_times(analysis, algorithm, threads)
        estimate_source = "default_educational_profile"
        local_speed = benchmark_speed_for(algorithm)
        if local_speed:
            timing["cpu_seconds"] = timing["estimated_keyspace"] / max(float(local_speed), 1.0)
            timing["cpu"] = human_time(timing["cpu_seconds"])
            timing["profile"]["effective_cpu_hash_per_second"] = int(local_speed)
            timing["profile"]["cpu_hash_per_second"] = int(local_speed)
            estimate_source = "local_benchmark"
        security = ReportEngine.hash_security(algorithm, "")
        rows.append(
            {
                "algorithm": algorithm,
                "level": security["level"],
                "type": "slow_password_hash" if algorithm in {"bcrypt", "scrypt", "argon2"} else "fast_hash",
                "estimated_keyspace": timing["estimated_keyspace"],
                "charset_size": timing["charset_size"],
                "entropy_bits": timing["entropy_bits"],
                "detected_pattern": timing["detected_pattern"],
                "cpu_seconds": timing["cpu_seconds"],
                "gpu_seconds": timing["gpu_seconds"],
                "cpu_hash_per_second": timing["profile"]["effective_cpu_hash_per_second"],
                "gpu_hash_per_second": timing["profile"]["gpu_hash_per_second"],
                "slow_hash_cost_factor": timing["slow_hash_cost_factor"],
                "cpu_time": timing["cpu"],
                "gpu_time": timing["gpu"],
                "summary": security["summary"],
                "selected": algorithm == selected,
                "estimate_source": estimate_source,
            }
        )
    return {
        "selected_algorithm": selected,
        "comparison": rows,
        "benchmark_profile": latest_benchmark_profile(),
        "recommendation": "Parola saklama için argon2id, scrypt veya bcrypt gibi salt'lı ve yavaş hash aileleri tercih edilmelidir.",
    }
