"""Smoke tests for the SQLAlchemy database layer."""

from __future__ import annotations

import os
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ["PSL_LOCAL_API_TOKEN"] = "test-local-token"
os.environ["PSL_LOCAL_DATA_DIR"] = str(ROOT / "data" / f"test-db-{uuid.uuid4().hex[:8]}")

from fastapi.testclient import TestClient  # noqa: E402

from backend.core.config import Settings  # noqa: E402
from backend.db.init_db import database_status, init_db  # noqa: E402
from backend.db.repositories.analysis_repository import AnalysisRepository  # noqa: E402
from backend.db.repositories.learning_repository import LearningRepository  # noqa: E402
from backend.db.repositories.report_repository import ReportRepository  # noqa: E402
from backend.db.repositories.simulation_repository import SimulationRepository  # noqa: E402
from backend.db.repositories.user_repository import UserRepository  # noqa: E402
from backend.db.session import SessionLocal  # noqa: E402
from backend.main import app  # noqa: E402
from backend.services.audit_log_service import list_audit_events, safe_audit_log  # noqa: E402
from backend.services.persistence_service import get_settings, set_settings  # noqa: E402


def assert_true(value, message: str) -> None:
    if not value:
        raise AssertionError(message)


def main() -> None:
    init_db()
    assert_true(database_status()["status"] == "ok", "database status should be ok")
    assert_true((Path(os.environ["PSL_LOCAL_DATA_DIR"]) / "password_security_lab.db").exists(), "sqlite db file should exist")
    assert_true(get_settings().get("language") == "tr", "default language should be tr")
    assert_true(set_settings({"language": "en"})["language"] == "en", "settings set/get should work")

    event = safe_audit_log("db_test", {"password": "Secret123!", "token": "local-token", "hash_algorithm": "sha256"})
    text = str(event)
    assert_true("Secret123!" not in text and "local-token" not in text, "audit log must redact password/token")
    assert_true(list_audit_events(limit=1)["summary"]["storage"] == "database", "audit events should come from database")

    with SessionLocal() as db:
        user = UserRepository(db).get_default_user()
        assert_true(user is not None, "default local user should exist")
        analysis = AnalysisRepository(db).create_analysis(
            {
                "password_length": 10,
                "risk_level": "medium",
                "entropy_score": 55,
                "entropy_bits": 42.5,
                "hash_algorithm": "sha256",
                "analysis_summary": {"password": "DoNotStore123!", "pattern": "word.year"},
            }
        )
        assert_true("DoNotStore123!" not in str(analysis.analysis_summary), "analysis metadata must be sanitized")
        simulation = SimulationRepository(db).create_simulation(
            {
                "analysis_id": analysis.id,
                "simulation_profile": "Deep Auto",
                "attack_type": "token_structure_attack",
                "attempts_count": 123,
                "found": True,
                "candidate_examples_masked": ["b***n1903"],
            }
        )
        ReportRepository(db).create_report_metadata({"id": "db-test-report", "analysis_id": analysis.id, "simulation_id": simulation.id, "report_type": "technical"})
        LearningRepository(db).set_progress("guide.database", "Database Architecture", completed=True, score=1.0)

    client = TestClient(app, headers={"X-PSL-Local-Token": "test-local-token"})
    health = client.get("/api/health")
    assert_true(health.status_code == 200 and health.json()["database"]["status"] == "ok", "health should include database status")
    assert_true(client.get("/api/settings").json()["settings"]["language"] == "en", "settings endpoint should read database")
    assert_true(client.get("/api/reports").json()["reports"], "reports metadata endpoint should return rows")
    assert_true(client.get("/api/learning/progress").json()["progress"], "learning progress endpoint should return rows")
    denied = TestClient(app).get("/api/settings")
    assert_true(denied.status_code == 401, "settings endpoint must require local token")

    old_database_url = os.environ.get("DATABASE_URL")
    os.environ["DATABASE_URL"] = "postgresql+psycopg://user:pass@localhost:5432/password_security_lab"
    assert_true(Settings().database_engine_name == "postgresql", "config should recognize PostgreSQL URLs")
    if old_database_url is None:
        os.environ.pop("DATABASE_URL", None)
    else:
        os.environ["DATABASE_URL"] = old_database_url

    print("PASS database layer smoke tests")


if __name__ == "__main__":
    main()

