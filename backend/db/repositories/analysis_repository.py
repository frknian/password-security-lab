from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.core.privacy import sanitize_metadata
from backend.db.models.password_analysis import PasswordAnalysis


class AnalysisRepository:
    def __init__(self, db: Session):
        self.db = db

    def create_analysis(self, metadata: dict) -> PasswordAnalysis:
        safe = sanitize_metadata(metadata or {})
        values = {
            "user_id": safe.get("user_id"),
            "password_length": int(safe.get("password_length") or 0),
            "risk_level": str(safe.get("risk_level") or "unknown"),
            "entropy_score": float(safe.get("entropy_score") or safe.get("score") or 0),
            "entropy_bits": safe.get("entropy_bits"),
            "detected_patterns": safe.get("detected_patterns"),
            "semantic_structure": safe.get("semantic_structure"),
            "character_mask": safe.get("character_mask"),
            "estimated_crack_time": safe.get("estimated_crack_time"),
            "hash_algorithm": safe.get("hash_algorithm"),
            "scenario": safe.get("scenario"),
            "result_type": safe.get("result_type"),
            "success": safe.get("success"),
            "analysis_summary": safe.get("analysis_summary"),
            "feature_results": safe.get("feature_results"),
        }
        analysis_id = safe.get("id") or safe.get("analysis_id")
        if analysis_id:
            values["id"] = analysis_id
            existing = self.db.get(PasswordAnalysis, analysis_id)
            if existing:
                for key, value in values.items():
                    if value is not None:
                        setattr(existing, key, value)
                self.db.commit()
                self.db.refresh(existing)
                return existing
        analysis = PasswordAnalysis(**values)
        self.db.add(analysis)
        self.db.commit()
        self.db.refresh(analysis)
        return analysis

    def get_analysis(self, analysis_id: str) -> PasswordAnalysis | None:
        return self.db.get(PasswordAnalysis, analysis_id)

    def list_recent(self, limit: int = 50) -> list[PasswordAnalysis]:
        return list(self.db.execute(select(PasswordAnalysis).order_by(PasswordAnalysis.created_at.desc()).limit(limit)).scalars())

    def list_by_user(self, user_id: str, limit: int = 100) -> list[PasswordAnalysis]:
        return list(self.db.execute(select(PasswordAnalysis).where(PasswordAnalysis.user_id == user_id).order_by(PasswordAnalysis.created_at.desc()).limit(limit)).scalars())

    def delete_analysis(self, analysis_id: str) -> bool:
        item = self.get_analysis(analysis_id)
        if not item:
            return False
        self.db.delete(item)
        self.db.commit()
        return True
