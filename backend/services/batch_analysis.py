"""Classroom/batch analysis service with masked outputs only."""

from __future__ import annotations

import hashlib
import json
import threading
import time

from backend.jobs.job_models import JobContext
from backend.services.hash_storage_simulator import simulate_storage
from backend.services.password_analyzer import analyze_input
from backend.services.policy_checker import check_policy
from backend.utils.security import redact_sensitive


class BatchReportStore:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._reports: dict[str, dict] = {}

    def save(self, report: dict) -> str:
        batch_id = hashlib.sha256(json.dumps(report, ensure_ascii=False, sort_keys=True, default=str).encode("utf-8")).hexdigest()[:16]
        report["batch_report_id"] = batch_id
        with self._lock:
            self._reports[batch_id] = report
        return batch_id

    def get(self, batch_id: str) -> dict | None:
        with self._lock:
            return self._reports.get(batch_id)


BATCH_REPORT_STORE = BatchReportStore()


def mask_password(value: str) -> str:
    if not value:
        return ""
    if len(value) <= 2:
        return "*" * len(value)
    return f"{value[0]}{'*' * max(len(value) - 2, 1)}{value[-1]}"


def run_batch_analysis_job(request: dict, context: JobContext) -> None:
    passwords = [str(item) for item in (request.get("passwords") or []) if str(item).strip()]
    if not passwords:
        raise ValueError("Batch analiz için en az bir parola girilmelidir.")
    if len(passwords) > 100:
        raise ValueError("Batch analiz en fazla 100 parola ile sınırlıdır.")
    algorithm = str(request.get("algorithm") or "sha256").lower()
    options = request.get("options") or {}
    context.update(max_attempts=len(passwords), stage="batch_analysis")
    rows = []
    for index, password in enumerate(passwords, start=1):
        if context.is_cancelled():
            break
        payload = analyze_input(password, "password", algorithm, profile_words=options.get("profile_words") or [], simulation_profile="Deep Auto")
        analysis = payload["analysis"]
        policy = check_policy(analysis, options.get("policy"))
        storage = simulate_storage(analysis, algorithm)
        rows.append(
            {
                "row_id": index,
                "masked_password": mask_password(password),
                "length": analysis.get("length"),
                "score": analysis.get("score"),
                "risk": analysis.get("risk"),
                "entropy_bits": analysis.get("entropy_bits"),
                "pattern": analysis.get("pattern"),
                "recommended_profile": payload.get("simulation_recommendation", {}).get("profile"),
                "estimated_crack_time": storage.get("comparison", [{}])[2].get("cpu_time") if storage.get("comparison") else "-",
                "policy_result": policy.get("overall") or policy.get("status"),
            }
        )
        context.update(tested=index, current_candidate_sample=f"row-{index}")
    report = build_batch_report(rows, algorithm, cancelled=context.is_cancelled())
    batch_id = BATCH_REPORT_STORE.save(report)
    context.update(status="cancelled" if context.is_cancelled() else "completed", stage="completed", result=redact_sensitive(report), report_id=batch_id)
    passwords.clear()


def build_batch_report(rows: list[dict], algorithm: str, cancelled: bool = False) -> dict:
    risk_distribution = _count(rows, "risk")
    pattern_frequency = _count(rows, "pattern")
    score_distribution = {
        "0-40": sum(1 for row in rows if int(row.get("score") or 0) <= 40),
        "41-70": sum(1 for row in rows if 40 < int(row.get("score") or 0) <= 70),
        "71-100": sum(1 for row in rows if int(row.get("score") or 0) > 70),
    }
    entropy_distribution = {
        "low": sum(1 for row in rows if float(row.get("entropy_bits") or 0) <= 30),
        "medium": sum(1 for row in rows if 30 < float(row.get("entropy_bits") or 0) <= 60),
        "high": sum(1 for row in rows if float(row.get("entropy_bits") or 0) > 60),
    }
    return {
        "created_at": time.time(),
        "algorithm": algorithm,
        "cancelled": cancelled,
        "total_passwords": len(rows),
        "rows": rows,
        "summary": {
            "risk_distribution": risk_distribution,
            "pattern_frequency": pattern_frequency,
            "score_distribution": score_distribution,
            "entropy_distribution": entropy_distribution,
            "teaching_points": [
                "Aynı uzunluktaki parolalar farklı pattern risklerine sahip olabilir.",
                "Policy geçmek, tahmin edilebilirliği tamamen ortadan kaldırmaz.",
                "Slow password hash algoritmaları offline maliyeti artırır.",
            ],
            "reflection_questions": [
                "Sınıfta en sık görülen pattern hangisi?",
                "En yüksek skorlu parola neden daha güçlü görünüyor?",
                "Bu sonuçları kesin güvenlik kanıtı sayabilir miyiz?",
            ],
        },
        "privacy": "Raw passwords are not stored in this batch report; only masked passwords and analysis metadata are kept.",
    }


def _count(rows: list[dict], key: str) -> dict:
    counts: dict[str, int] = {}
    for row in rows:
        value = str(row.get(key) or "unknown")
        counts[value] = counts.get(value, 0) + 1
    return counts
