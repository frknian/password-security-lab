"""Local anonymized learning events for educational pattern statistics."""

from __future__ import annotations

import time

from sqlalchemy import text

from backend.db.session import engine


def _ensure_table() -> None:
    with engine.begin() as conn:
        conn.execute(
            text(
        """
        CREATE TABLE IF NOT EXISTS learning_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            analysis_id TEXT,
            timestamp REAL NOT NULL,
            password_length INTEGER,
            charset_summary TEXT,
            pattern TEXT,
            structure_mask TEXT,
            entropy_bucket TEXT,
            risk_level TEXT,
            selected_algorithm TEXT,
            speed_class TEXT,
            attack_profile TEXT,
            attack_chain TEXT,
            found INTEGER,
            attempts_bucket TEXT,
            duration_bucket TEXT,
            stop_reason TEXT,
            coverage_bucket TEXT,
            success_stage TEXT,
            policy_result_summary TEXT
        )
        """
            )
        )


def bucket_number(value: float | int | None, buckets: list[tuple[float, str]]) -> str:
    number = float(value or 0)
    for upper, label in buckets:
        if number <= upper:
            return label
    return buckets[-1][1]


def log_learning_event(analysis: dict, result: dict, report: dict, config: dict, policy: dict | None = None) -> None:
    """Store only anonymized metadata. Raw passwords, hashes and candidates are never saved."""
    event = {
        "analysis_id": report.get("report_id") or "",
        "timestamp": time.time(),
        "password_length": int(analysis.get("length") or 0),
        "charset_summary": ",".join(analysis.get("charsets") or []),
        "pattern": str(analysis.get("pattern") or "unknown"),
        "structure_mask": str(analysis.get("structure_mask") or analysis.get("auto_mask") or ""),
        "entropy_bucket": bucket_number(analysis.get("entropy_bits"), [(30, "low"), (50, "medium"), (80, "high"), (10**9, "very_high")]),
        "risk_level": str(analysis.get("risk") or "UNKNOWN"),
        "selected_algorithm": str(result.get("algorithm") or config.get("algorithm") or ""),
        "speed_class": str(report.get("algorithm_speed_class") or report.get("simulation_performance", {}).get("speed_class") or ""),
        "attack_profile": str(report.get("selected_attack_strategy", {}).get("profile") or config.get("deep_settings", {}).get("profile") or ""),
        "attack_chain": ",".join(report.get("deep_simulation", {}).get("attack_chain") or []),
        "found": 1 if result.get("found") else 0,
        "attempts_bucket": bucket_number(result.get("attempts"), [(100, "0-100"), (1_000, "101-1k"), (10_000, "1k-10k"), (100_000, "10k-100k"), (10**12, "100k+")]),
        "duration_bucket": bucket_number(result.get("elapsed_seconds"), [(1, "0-1s"), (5, "1-5s"), (30, "5-30s"), (120, "30-120s"), (10**12, "120s+")]),
        "stop_reason": str(report.get("simulation_performance", {}).get("stop_reason") or result.get("metadata", {}).get("stop_reason") or ""),
        "coverage_bucket": bucket_number((report.get("coverage") or {}).get("coverage_percent"), [(0, "0"), (0.001, "tiny"), (1, "<1%"), (10, "1-10%"), (100, "10%+")]),
        "success_stage": str(report.get("deep_simulation", {}).get("found_stage") or result.get("metadata", {}).get("found_stage") or ""),
        "policy_result_summary": str((policy or report.get("policy_check") or {}).get("overall") or (policy or report.get("policy_check") or {}).get("status") or ""),
    }
    _ensure_table()
    with engine.begin() as conn:
        conn.execute(
            text(
                """
            INSERT INTO learning_events (
                analysis_id, timestamp, password_length, charset_summary, pattern, structure_mask, entropy_bucket,
                risk_level, selected_algorithm, speed_class, attack_profile, attack_chain, found, attempts_bucket,
                duration_bucket, stop_reason, coverage_bucket, success_stage, policy_result_summary
            ) VALUES (
                :analysis_id, :timestamp, :password_length, :charset_summary, :pattern, :structure_mask, :entropy_bucket,
                :risk_level, :selected_algorithm, :speed_class, :attack_profile, :attack_chain, :found, :attempts_bucket,
                :duration_bucket, :stop_reason, :coverage_bucket, :success_stage, :policy_result_summary
            )
            """,
            ),
            event,
        )


def learning_stats() -> dict:
    _ensure_table()
    with engine.begin() as conn:
        total = conn.execute(text("SELECT COUNT(*) AS count FROM learning_events")).mappings().first()["count"]
        patterns = conn.execute(
            text("SELECT pattern, COUNT(*) AS count, AVG(found) AS success_rate FROM learning_events GROUP BY pattern ORDER BY count DESC LIMIT 10")
        ).mappings().all()
        risk = conn.execute(text("SELECT risk_level, COUNT(*) AS count FROM learning_events GROUP BY risk_level")).mappings().all()
        algorithms = conn.execute(text("SELECT selected_algorithm, COUNT(*) AS count FROM learning_events GROUP BY selected_algorithm")).mappings().all()
        attempts = conn.execute(
            text("SELECT pattern, attempts_bucket, COUNT(*) AS count FROM learning_events GROUP BY pattern, attempts_bucket")
        ).mappings().all()
        stops = conn.execute(text("SELECT stop_reason, COUNT(*) AS count FROM learning_events GROUP BY stop_reason ORDER BY count DESC LIMIT 10")).mappings().all()
    return {
        "total_analyses": int(total),
        "top_patterns": [{"pattern": row["pattern"], "count": row["count"], "success_rate": round(float(row["success_rate"] or 0), 4)} for row in patterns],
        "risk_distribution": {row["risk_level"] or "UNKNOWN": row["count"] for row in risk},
        "algorithm_distribution": {row["selected_algorithm"] or "unknown": row["count"] for row in algorithms},
        "average_attempts_by_pattern": {},
        "attempt_buckets_by_pattern": [{"pattern": row["pattern"], "attempts_bucket": row["attempts_bucket"], "count": row["count"]} for row in attempts],
        "common_stop_reasons": [{"stop_reason": row["stop_reason"] or "unknown", "count": row["count"]} for row in stops],
        "privacy": "Only anonymized local metadata is stored. Raw passwords, full hashes, tokens and candidate lists are never saved.",
    }


def pattern_details() -> list[dict]:
    _ensure_table()
    with engine.begin() as conn:
        rows = conn.execute(
            text(
                """
            SELECT pattern, risk_level, COUNT(*) AS count, AVG(found) AS success_rate
            FROM learning_events
            GROUP BY pattern, risk_level
            ORDER BY count DESC
            """
            )
        ).mappings().all()
    return [{"pattern": row["pattern"], "risk_level": row["risk_level"], "count": row["count"], "success_rate": round(float(row["success_rate"] or 0), 4)} for row in rows]


def reset_learning_data() -> dict:
    _ensure_table()
    with engine.begin() as conn:
        conn.execute(text("DELETE FROM learning_events"))
    return {"success": True, "message": "Local learning dataset temizlendi."}


def learning_insight_for_pattern(pattern: str | None) -> dict:
    stats = learning_stats()
    target = str(pattern or "")
    for row in stats["top_patterns"]:
        if row["pattern"] == target and row["count"] > 0:
            return {
                "available": True,
                "message": "Bu yapı geçmiş local simülasyonlarda görülen ve eğitim amaçlı takip edilen kalıplardan biridir.",
                "local_count": row["count"],
                "local_success_rate": row["success_rate"],
                "privacy": "Bu içgörü yalnızca bu cihazdaki anonimleştirilmiş eğitim verilerine dayanır.",
            }
    return {"available": False, "message": "Bu pattern için henüz yeterli local learning verisi yok."}
