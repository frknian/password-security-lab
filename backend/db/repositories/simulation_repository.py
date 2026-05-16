from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.core.privacy import sanitize_metadata
from backend.db.models.simulation import Simulation


class SimulationRepository:
    def __init__(self, db: Session):
        self.db = db

    def create_simulation(self, metadata: dict) -> Simulation:
        safe = sanitize_metadata(metadata or {})
        simulation = Simulation(
            analysis_id=safe.get("analysis_id"),
            simulation_profile=safe.get("simulation_profile"),
            attack_type=safe.get("attack_type"),
            attack_chain=safe.get("attack_chain"),
            attempts_count=int(safe.get("attempts_count") or 0),
            effective_attempt_limit=safe.get("effective_attempt_limit"),
            duration_seconds=float(safe.get("duration_seconds") or 0),
            speed_per_second=safe.get("speed_per_second"),
            found=bool(safe.get("found", False)),
            found_stage=safe.get("found_stage"),
            stop_reason=safe.get("stop_reason"),
            coverage_percent=safe.get("coverage_percent"),
            hash_algorithm=safe.get("hash_algorithm"),
            candidate_examples_masked=safe.get("candidate_examples_masked"),
        )
        self.db.add(simulation)
        self.db.commit()
        self.db.refresh(simulation)
        return simulation

    def update_simulation_result(self, simulation_id: str, metadata: dict) -> Simulation | None:
        simulation = self.db.get(Simulation, simulation_id)
        if not simulation:
            return None
        safe = sanitize_metadata(metadata or {})
        for key in ["attempts_count", "duration_seconds", "speed_per_second", "found", "found_stage", "stop_reason", "coverage_percent"]:
            if key in safe:
                setattr(simulation, key, safe[key])
        self.db.commit()
        self.db.refresh(simulation)
        return simulation

    def get_by_analysis_id(self, analysis_id: str) -> list[Simulation]:
        return list(self.db.execute(select(Simulation).where(Simulation.analysis_id == analysis_id).order_by(Simulation.created_at.desc())).scalars())

