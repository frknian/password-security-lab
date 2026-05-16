"""Smoke-test the stabilized backend main flow without starting uvicorn."""

from __future__ import annotations

import time
import sys
import os
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ["PSL_LOCAL_API_TOKEN"] = "test-local-token"

from backend.main import app


client = TestClient(app, headers={"X-PSL-Local-Token": "test-local-token"})
unauthenticated_client = TestClient(app)


def wait_job(job_id: str, timeout: float = 30.0) -> dict:
    deadline = time.time() + timeout
    last_status: dict = {}
    while time.time() < deadline:
        response = client.get(f"/api/simulation/status/{job_id}")
        response.raise_for_status()
        last_status = response.json()
        if last_status["status"] in {"completed", "failed", "cancelled"}:
            return last_status
        time.sleep(0.05)
    raise AssertionError(f"job {job_id} did not finish in time; last status={last_status}")


def analyze(password: str, profile: str = "Deep Auto", algorithm: str = "sha256") -> dict:
    response = client.post(
        "/api/analyze",
        json={
            "input_value": password,
            "input_type": "password",
            "algorithm": algorithm,
            "simulation_profile": profile,
            "profile_words": ["furkan", "mavi", "kalem", "orman"],
        },
    )
    response.raise_for_status()
    return response.json()


def run_simulation(password: str, profile: str = "Deep Auto", max_attempts: int = 50_000, algorithm: str = "sha256") -> tuple[dict, dict]:
    analysis_payload = analyze(password, profile, algorithm)
    response = client.post(
        "/api/simulation/start",
        json={
            "input_value": password,
            "input_type": "password",
            "algorithm": algorithm,
            "analysis": analysis_payload["analysis"],
            "simulation_profile": profile,
            "deep_simulation_enabled": True,
            "max_attempts": max_attempts,
            "max_seconds": 20,
            "words": ["furkan", "mavi", "kalem", "orman"],
            "progress_every": 250,
        },
    )
    response.raise_for_status()
    status = wait_job(response.json()["job_id"])
    assert status["status"] == "completed", status
    assert status["report_id"], status
    report_response = client.get(f"/api/report/{status['report_id']}")
    report_response.raise_for_status()
    assert report_response.json()["result"].get("password") in {None, "[REDACTED]"}
    return status, report_response.json()["report"]


def test_predictable_password() -> None:
    status, report = run_simulation("Furkan123!", max_attempts=80_000)
    assert report["pattern_analysis"]["human_like"] is True
    assert report["deep_simulation"]["attack_chain"]
    assert report["found_or_not_found"]["tested"] == status["tested"]


def test_pass_but_predictable() -> None:
    _, report = run_simulation("Furkan2025!", max_attempts=80_000)
    policy = report["policy_check"]
    assert "predictable" in str(policy).lower() or report["pattern_analysis"]["human_like"] is True


def test_random_looking_password() -> None:
    _, report = run_simulation("A9x!Pq7#Lm2", max_attempts=20_000)
    assert "coverage" in report
    assert report["found_or_not_found"]["not_absolute_security"] is True


def test_passphrase() -> None:
    _, report = run_simulation("mavi-kalem-orman-72", max_attempts=80_000)
    assert report["pattern_analysis"]["passphrase_detected"] is True
    assert report["recommendations"]


def test_export_endpoint() -> None:
    status, report = run_simulation("Furkan123!", max_attempts=50_000)
    assert report["hash_algorithm_comparison"]
    response = client.post("/api/export", json={"report_id": status["report_id"], "format": "json"})
    response.raise_for_status()
    payload = response.json()
    assert payload["success"] is True
    assert payload["filename"].endswith(".json")
    assert "security_verdict" in payload["content"]
    assert "Furkan123!" not in payload["content"]
    for fmt in ["txt", "html", "pdf"]:
        response = client.post("/api/export", json={"report_id": status["report_id"], "format": fmt, "report_type": "basic"})
        response.raise_for_status()
        payload = response.json()
        assert payload["success"] is True
        assert payload["content"]
        if fmt == "pdf":
            assert payload["encoding"] == "base64"


def test_hash_algorithms() -> None:
    for algorithm in ["md5", "sha1", "sha256"]:
        status, report = run_simulation("Furkan123!", max_attempts=80_000, algorithm=algorithm)
        assert status["status"] == "completed", status
        assert report["ai_assistant_context"]["hash_algorithm"] == algorithm


def test_slow_hash_limits() -> None:
    for algorithm in ["bcrypt", "scrypt", "argon2"]:
        analysis_payload = analyze("Furkan123!", "Fast Preview", algorithm)
        response = client.post(
            "/api/simulation/start",
            json={
                "input_value": "Furkan123!",
                "input_type": "password",
                "algorithm": algorithm,
                "analysis": analysis_payload["analysis"],
                "simulation_profile": "Fast Preview",
                "deep_simulation_enabled": False,
                "max_attempts": 5,
                "words": ["furkan"],
                "progress_every": 100,
            },
        )
        response.raise_for_status()
        started = response.json()
        assert started["adjustment_notice"]
        status = wait_job(started["job_id"], timeout=45.0)
        assert status["status"] == "completed", status
        assert status["max_attempts"] < 50_000


def test_argon2_deep_plus_adaptive_limit() -> None:
    analysis_payload = analyze("A9x!Pq7#Lm2", "Deep Analysis+", "argon2")
    response = client.post(
        "/api/simulation/start",
        json={
            "input_value": "A9x!Pq7#Lm2",
            "input_type": "password",
            "algorithm": "argon2",
            "analysis": analysis_payload["analysis"],
            "simulation_profile": "Deep Analysis+",
            "deep_simulation_enabled": True,
            "max_attempts": 5_000_000,
            "progress_every": 500,
        },
    )
    response.raise_for_status()
    started = response.json()
    assert started["adjusted_max_attempts"] <= 200
    assert started["requested_max_attempts"] == 5_000_000
    assert started["algorithm_speed_class"] == "slow_password_hash"
    assert "teorik" in started["adjustment_notice"]
    status = wait_job(started["job_id"], timeout=30.0)
    assert status["status"] == "completed", status
    assert status["max_attempts"] <= 200
    report_response = client.get(f"/api/report/{status['report_id']}")
    report_response.raise_for_status()
    report = report_response.json()["report"]
    assert report["algorithm_speed_class"] == "slow_password_hash"
    assert report["live_attempts_tested"] <= 200
    assert report["theoretical_keyspace"] > report["live_attempts_tested"]
    assert report["adjusted_attempt_limit_reason"]
    assert report["simulation_performance"]["theoretical_analysis_used"] is True
    assert report["theoretical_resistance"]["algorithm_comparison"]


def test_phase2_estimation_and_auto_mask() -> None:
    expected_masks = {
        "Furkan123!": "?u?l?l?l?l?l?d?d?d?s",
        "Admin2025!": "?u?l?l?l?l?d?d?d?d?s",
        "qwerty123": "?l?l?l?l?l?l?d?d?d",
        "A9x!Pq7#Lm2": "?u?d?l?s?u?l?d?s?u?l?d",
    }
    md5_gpu_seconds = []
    for password, expected_mask in expected_masks.items():
        payload = analyze(password)
        analysis = payload["analysis"]
        assert analysis["auto_mask"] == expected_mask
        assert analysis["estimated_keyspace"] > 0
        comparison = payload["hash_storage"]["comparison"]
        seconds = {row["algorithm"]: row["gpu_seconds"] for row in comparison}
        assert seconds["md5"] != seconds["sha256"]
        assert seconds["sha256"] < seconds["bcrypt"] < seconds["argon2"]
        md5_gpu_seconds.append(seconds["md5"])
    assert len(set(md5_gpu_seconds)) > 1


def test_phase2_reports() -> None:
    for password in ["Furkan123!", "Admin2025!", "qwerty123", "A9x!Pq7#Lm2", "mavi-kalem-orman-72"]:
        status, report = run_simulation(password, max_attempts=20_000)
        assert report["auto_mask"]["mask"]
        assert report["estimated_keyspace"] > 0
        assert report["hash_algorithm_comparison"]
        assert report["attack_chain_timeline"]
        assert report["found_or_not_found"]["explanation"]
        assert report["result_type"] in {"found", "not_found_within_budget", "theoretical_only"}
        assert report["result_explanation"]["no_fake_found"] is True
        assert status["status"] == "completed"


def test_cancel_flow() -> None:
    analysis_payload = analyze("ZorCancelTest99!", "Deep Analysis+")
    started = client.post(
        "/api/simulation/start",
        json={
            "input_value": "ZorCancelTest99!",
            "input_type": "password",
            "algorithm": "sha256",
            "analysis": analysis_payload["analysis"],
            "simulation_profile": "Deep Analysis+",
            "deep_simulation_enabled": True,
            "selected_attack_mode": "mask",
            "manual_mask": "?a?a?a?a?a",
            "max_attempts": 5_000_000,
            "progress_every": 1_000,
        },
    )
    started.raise_for_status()
    job_id = started.json()["job_id"]
    cancel_response = client.post(f"/api/simulation/cancel/{job_id}")
    cancel_response.raise_for_status()
    status = wait_job(job_id, timeout=15.0)
    assert status["status"] in {"cancelled", "completed"}, status
    if status["status"] == "cancelled":
        assert status["report_id"], status


def test_health() -> None:
    response = client.get("/api/health")
    response.raise_for_status()
    assert response.json()["status"] == "ok"
    assert "safety" not in response.json()


def test_token_required() -> None:
    response = unauthenticated_client.post("/api/analyze", json={"input_value": "Furkan123!", "algorithm": "sha256"})
    assert response.status_code == 401
    response = unauthenticated_client.post(
        "/api/analyze",
        headers={"X-PSL-Local-Token": "wrong"},
        json={"input_value": "Furkan123!", "algorithm": "sha256"},
    )
    assert response.status_code == 401


if __name__ == "__main__":
    tests = [
        test_health,
        test_token_required,
        test_predictable_password,
        test_pass_but_predictable,
        test_random_looking_password,
        test_passphrase,
        test_export_endpoint,
        test_hash_algorithms,
        test_slow_hash_limits,
        test_argon2_deep_plus_adaptive_limit,
        test_phase2_estimation_and_auto_mask,
        test_phase2_reports,
        test_cancel_flow,
    ]
    for test in tests:
        test()
        print(f"PASS {test.__name__}")
