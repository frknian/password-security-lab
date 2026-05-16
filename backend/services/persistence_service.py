"""Service helpers that persist safe metadata from existing analysis flows."""

from __future__ import annotations

from typing import Any

from backend.core.privacy import sanitize_metadata
from backend.db.repositories.analysis_repository import AnalysisRepository
from backend.db.repositories.learning_repository import LearningRepository
from backend.db.repositories.report_repository import ReportRepository
from backend.db.repositories.settings_repository import SettingsRepository
from backend.db.repositories.simulation_repository import SimulationRepository
from backend.db.session import SessionLocal


def _analysis_metadata(report: dict, result: dict, analysis: dict, config: dict) -> dict:
    return sanitize_metadata(
        {
            "id": report.get("report_id") or report.get("analysis_id"),
            "password_length": analysis.get("length") or report.get("password_length") or 0,
            "risk_level": report.get("risk_score", {}).get("risk") or analysis.get("risk") or "unknown",
            "entropy_score": report.get("risk_score", {}).get("score") or analysis.get("score") or 0,
            "entropy_bits": report.get("entropy", {}).get("bits") or analysis.get("entropy_bits"),
            "detected_patterns": analysis.get("detected_patterns") or analysis.get("pattern_analysis") or report.get("pattern_analysis"),
            "semantic_structure": report.get("token_structure_analysis", {}).get("semantic_structure") or analysis.get("semantic_structure"),
            "character_mask": report.get("auto_mask", {}).get("mask") or report.get("token_structure_analysis", {}).get("character_mask") or analysis.get("auto_mask"),
            "estimated_crack_time": report.get("theoretical_resistance") or report.get("crack_time"),
            "hash_algorithm": report.get("theoretical_resistance", {}).get("selected_algorithm", {}).get("algorithm") or config.get("algorithm") or result.get("algorithm"),
            "scenario": report.get("scenario", {}).get("scenario_id") or config.get("scenario"),
            "result_type": report.get("result_type") or report.get("result_explanation", {}).get("result_type"),
            "success": bool(result.get("found")),
            "analysis_summary": {
                "pattern": analysis.get("pattern"),
                "human_like": analysis.get("human_like"),
                "score": analysis.get("score"),
            },
            "feature_results": report.get("feature_results"),
        }
    )


def _simulation_metadata(report: dict, result: dict, config: dict, analysis_id: str | None) -> dict:
    performance = report.get("simulation_performance") or {}
    return sanitize_metadata(
        {
            "analysis_id": analysis_id,
            "simulation_profile": performance.get("profile") or config.get("deep_settings", {}).get("profile") or config.get("profile"),
            "attack_type": result.get("attack_type"),
            "attack_chain": report.get("attack_chain_timeline"),
            "attempts_count": result.get("attempts") or report.get("live_attempts_tested") or 0,
            "effective_attempt_limit": performance.get("effective_live_attempts"),
            "duration_seconds": result.get("duration_seconds") or performance.get("live_duration_seconds") or 0,
            "speed_per_second": report.get("live_sample_simulation", {}).get("speed_per_second"),
            "found": bool(result.get("found")),
            "found_stage": result.get("metadata", {}).get("found_stage") or report.get("live_sample_simulation", {}).get("found_stage"),
            "stop_reason": performance.get("stop_reason") or result.get("reason"),
            "coverage_percent": report.get("coverage", {}).get("coverage_percent"),
            "hash_algorithm": result.get("algorithm") or config.get("algorithm"),
            "candidate_examples_masked": report.get("candidate_examples", [])[:10],
        }
    )


def persist_analysis_result(analysis: dict, result: dict, report: dict, config: dict) -> dict:
    try:
        with SessionLocal() as db:
            analysis_row = AnalysisRepository(db).create_analysis(_analysis_metadata(report, result, analysis, config))
            simulation_row = SimulationRepository(db).create_simulation(_simulation_metadata(report, result, config, analysis_row.id))
            ReportRepository(db).create_report_metadata(
                {
                    "id": report.get("report_id") or analysis_row.id,
                    "analysis_id": analysis_row.id,
                    "simulation_id": simulation_row.id,
                    "report_type": "technical",
                    "redacted": True,
                    "include_hash": False,
                    "notes": {"source": "simulation_completed"},
                }
            )
            return {"analysis_id": analysis_row.id, "simulation_id": simulation_row.id, "stored": True}
    except Exception as exc:
        return {"stored": False, "error": str(exc)}


def record_report_export(report_id: str, export_format: str, report_type: str, file_path: str | None = None, file_size: int | None = None, include_hash: bool = False) -> dict:
    try:
        with SessionLocal() as db:
            row = ReportRepository(db).create_report_metadata(
                {
                    "id": report_id,
                    "report_type": report_type,
                    "export_format": export_format,
                    "file_path": file_path,
                    "file_size": file_size,
                    "redacted": True,
                    "include_hash": include_hash,
                    "notes": {"source": "export"},
                }
            )
            return {"stored": True, "report_id": row.id}
    except Exception as exc:
        return {"stored": False, "error": str(exc)}


def get_settings() -> dict:
    with SessionLocal() as db:
        return SettingsRepository(db).get_all_settings()


def set_settings(values: dict[str, Any]) -> dict:
    with SessionLocal() as db:
        repo = SettingsRepository(db)
        for key, value in values.items():
            repo.set_setting(key, value)
        return repo.get_all_settings()


def list_report_metadata(limit: int = 100) -> dict:
    with SessionLocal() as db:
        rows = ReportRepository(db).list_reports(limit=limit)
        return {
            "reports": [
                {
                    "id": row.id,
                    "analysis_id": row.analysis_id,
                    "simulation_id": row.simulation_id,
                    "report_type": row.report_type,
                    "export_format": row.export_format,
                    "file_path": row.file_path,
                    "file_size": row.file_size,
                    "redacted": row.redacted,
                    "include_hash": row.include_hash,
                    "created_at": row.created_at.isoformat(timespec="seconds") if row.created_at else None,
                }
                for row in rows
            ]
        }


def set_learning_progress(module_key: str, module_name: str, completed: bool = False, score: float | None = None) -> dict:
    with SessionLocal() as db:
        row = LearningRepository(db).set_progress(module_key=module_key, module_name=module_name, completed=completed, score=score)
        return {"id": row.id, "module_key": row.module_key, "completed": row.completed, "score": row.score}


def list_learning_progress() -> dict:
    with SessionLocal() as db:
        rows = LearningRepository(db).list_progress()
        return {
            "progress": [
                {
                    "module_key": row.module_key,
                    "module_name": row.module_name,
                    "completed": row.completed,
                    "score": row.score,
                    "updated_at": row.updated_at.isoformat(timespec="seconds") if row.updated_at else None,
                }
                for row in rows
            ]
        }

