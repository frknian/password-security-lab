from __future__ import annotations

import os
import sys
import time
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ["PSL_LOCAL_API_TOKEN"] = "test-local-token"

from backend.main import app  # noqa: E402
from backend.utils.security import redact_sensitive  # noqa: E402
from core.hash_engine import HashEngine  # noqa: E402
from core.simulation_budget import calculate_effective_attempt_limit  # noqa: E402
from core.semantic_password_intelligence import analyze_semantic_password  # noqa: E402
from core.token_structure import analyze_token_structure  # noqa: E402


client = TestClient(app, headers={"X-PSL-Local-Token": "test-local-token"})
public_client = TestClient(app)


def test_hash_verify_supported_algorithms() -> None:
    engine = HashEngine()
    for algorithm in ["md5", "sha1", "sha256", "bcrypt", "scrypt", "argon2"]:
        hashed = engine.hash_password("LocalTest123!", algorithm)
        assert engine.verify("LocalTest123!", hashed, algorithm) is True
        assert engine.verify("WrongValue123!", hashed, algorithm) is False


def test_slow_hash_attempt_budget_is_bounded() -> None:
    settings = calculate_effective_attempt_limit(5_000_000, "argon2", "Deep Analysis+", {}, max_seconds=20)
    assert settings["speed_class"] == "slow_password_hash"
    assert settings["effective_live_attempts"] <= 200
    assert settings["will_use_theoretical_analysis"] is True


def test_redaction_masks_sensitive_fields() -> None:
    payload = {"password": "Secret123!", "hash": "abcdef1234567890", "token": "local-token", "safe": "ok"}
    redacted = redact_sensitive(payload)
    assert redacted["password"] == "[REDACTED]"
    assert redacted["token"] == "[REDACTED]"
    assert "Secret123!" not in str(redacted)


def test_api_token_and_health_behavior() -> None:
    health = public_client.get("/api/health")
    assert health.status_code == 200
    assert "status" in health.json()
    denied = public_client.post("/api/analyze", json={"input_value": "Furkan123!", "algorithm": "sha256"})
    assert denied.status_code == 401
    assistant_denied = public_client.post(
        "/api/ai-assistant/chat",
        json={"analysis_id": "x", "report_context": {"risk": "HIGH"}, "user_message": "Bu raporu özetle"},
    )
    assert assistant_denied.status_code == 401


def test_benchmark_endpoint_fast_algorithms_only() -> None:
    started = client.post(
        "/api/benchmark/start",
        json={"algorithms": ["md5", "sha1", "sha256"], "duration_seconds": 1, "include_slow_hashes": False},
    )
    started.raise_for_status()
    job_id = started.json()["job_id"]
    deadline = time.time() + 10
    status = {}
    while time.time() < deadline:
        response = client.get(f"/api/benchmark/status/{job_id}")
        response.raise_for_status()
        status = response.json()
        if status["status"] in {"completed", "failed", "cancelled"}:
            break
        time.sleep(0.1)
    assert status["status"] == "completed"
    assert status["results"]["sha256"]["source"] == "local_benchmark"
    assert "password" not in str(status).lower()


def test_learning_stats_and_reset() -> None:
    reset = client.post("/api/learning/reset")
    reset.raise_for_status()
    stats = client.get("/api/learning/stats")
    stats.raise_for_status()
    assert stats.json()["total_analyses"] == 0


def test_builtin_blocklist_detects_common_password() -> None:
    response = client.post(
        "/api/blocklist/check",
        json={"password": "password123", "options": {"use_builtin": True, "use_hibp_online": False, "use_hibp_offline": False, "use_pattern_intelligence": True}},
    )
    response.raise_for_status()
    payload = response.json()
    assert payload["compromised"] is True
    assert payload["builtin"]["found"] is True
    assert payload["safe_handling"]["raw_password_stored"] is False
    assert "password123" not in str(payload)


def test_blocklist_protected_endpoint_requires_token() -> None:
    denied = public_client.post("/api/blocklist/check", json={"password": "password123"})
    assert denied.status_code == 401


def test_database_sources_and_pattern_stats() -> None:
    sources = client.get("/api/database/sources")
    sources.raise_for_status()
    source_types = {row["type"] for row in sources.json()["sources"]}
    assert "builtin_common_passwords" in source_types
    stats = client.get("/api/pattern-intelligence/stats")
    stats.raise_for_status()
    assert stats.json()["patterns"]


def test_feature_registry_returns_expected_features() -> None:
    response = client.get("/api/features")
    response.raise_for_status()
    features = response.json()["features"]
    assert len(features) >= 8
    assert {item["id"] for item in features} >= {"attack_flow_visualizer", "ai_security_mentor", "dataset_intelligence", "semantic_password_intelligence"}


def test_analyze_includes_safe_feature_results() -> None:
    response = client.post("/api/analyze", json={"input_value": "Furkan123!", "input_type": "password", "algorithm": "sha256"})
    response.raise_for_status()
    payload = response.json()
    features = payload["feature_results"]
    assert "pattern_intelligence" in features
    assert "human_behavior_analysis" in features
    assert "Furkan123!" not in str(features)


def test_token_structure_tokenizer_examples() -> None:
    cases = {
        "baran1903dadas": "word.year.word",
        "baran.1903.dadas": "word.separator.year.separator.word",
        "kartal1903": "word.year",
        "qwerty123": "keyboard.number",
        "maviKalem72": "word.word.number",
    }
    for password, expected in cases.items():
        token = analyze_token_structure(password)
        assert token["semantic_structure"] == expected
        assert password not in str(token)


def test_semantic_password_intelligence_t9_and_abbreviation() -> None:
    semantic = analyze_semantic_password("Fb387526")
    assert semantic["human_meaning_detected"] is True
    assert semantic["t9_mapping_detected"] is True
    assert semantic["abbreviation_detected"] is True
    assert "Fb387526" not in str(semantic)
    numeric_only = analyze_semantic_password("387526")
    assert numeric_only["t9_mapping_detected"] is True
    random_like = analyze_semantic_password("A9x7Q2")
    assert random_like["semantic_risk"] == "low"


def test_semantic_pattern_attack_report_masks_raw_password() -> None:
    password = "Fb387526"
    analysis = client.post(
        "/api/analyze",
        json={"input_value": password, "input_type": "password", "algorithm": "sha256"},
    )
    analysis.raise_for_status()
    payload = analysis.json()
    assert payload["analysis"]["semantic_password_intelligence"]["human_meaning_detected"] is True
    sim = client.post(
        "/api/simulation/start",
        json={
            "input_value": password,
            "input_type": "password",
            "algorithm": "sha256",
            "analysis": payload["analysis"],
            "simulation_profile": "Deep Auto",
            "max_attempts": 50000,
            "semantic_settings": {"enabled": True, "semantic_pattern_attack_enabled": True, "max_semantic_candidates": 10000},
        },
    )
    sim.raise_for_status()
    job_id = sim.json()["job_id"]
    deadline = time.time() + 10
    report_id = None
    while time.time() < deadline:
        status = client.get(f"/api/simulation/status/{job_id}").json()
        if status["status"] in {"completed", "failed", "cancelled"}:
            report_id = status["report_id"]
            break
        time.sleep(0.1)
    assert report_id
    report = client.get(f"/api/report/{report_id}")
    report.raise_for_status()
    report_payload = report.json()["report"]
    assert report_payload["semantic_password_intelligence"]["t9_mapping_detected"] is True
    assert report_payload["semantic_pattern_attack_result"]["enabled"] is True
    assert password not in str(redact_sensitive(report_payload))


def test_token_structure_attack_report_masks_raw_password() -> None:
    password = "baran1903dadas"
    analysis = client.post(
        "/api/analyze",
        json={"input_value": password, "input_type": "password", "algorithm": "sha256"},
    )
    analysis.raise_for_status()
    sim = client.post(
        "/api/simulation/start",
        json={
            "input_value": password,
            "input_type": "password",
            "algorithm": "sha256",
            "analysis": analysis.json()["analysis"],
            "simulation_profile": "Deep Auto",
            "max_attempts": 50000,
            "token_structure_settings": {"enabled": True, "max_token_structure_candidates": 50000},
        },
    )
    sim.raise_for_status()
    job_id = sim.json()["job_id"]
    deadline = time.time() + 10
    report_id = None
    while time.time() < deadline:
        status = client.get(f"/api/simulation/status/{job_id}").json()
        if status["status"] in {"completed", "failed", "cancelled"}:
            report_id = status["report_id"]
            break
        time.sleep(0.1)
    assert report_id
    report = client.get(f"/api/report/{report_id}")
    report.raise_for_status()
    payload = report.json()["report"]
    assert payload["token_structure_analysis"]["semantic_structure"] == "word.year.word"
    assert payload["token_structure_attack_result"]["enabled"] is True
    assert payload["result_explanation"]["no_fake_found"] is True
    assert payload["result_type"] in {"found", "not_found_within_budget", "theoretical_only"}
    assert "baran1903dadas" not in str(redact_sensitive(payload))


def test_result_explanation_random_password_no_fake_found() -> None:
    password = "fdsjagfdsaf"
    analysis = client.post(
        "/api/analyze",
        json={"input_value": password, "input_type": "password", "algorithm": "sha256"},
    )
    analysis.raise_for_status()
    sim = client.post(
        "/api/simulation/start",
        json={
            "input_value": password,
            "input_type": "password",
            "algorithm": "sha256",
            "analysis": analysis.json()["analysis"],
            "simulation_profile": "Deep Auto",
            "max_attempts": 5000,
        },
    )
    sim.raise_for_status()
    job_id = sim.json()["job_id"]
    deadline = time.time() + 10
    report_id = None
    while time.time() < deadline:
        status = client.get(f"/api/simulation/status/{job_id}").json()
        if status["status"] in {"completed", "failed", "cancelled"}:
            report_id = status["report_id"]
            break
        time.sleep(0.1)
    assert report_id
    report = client.get(f"/api/report/{report_id}")
    report.raise_for_status()
    payload = report.json()["report"]
    assert payload["result_type"] in {"not_found_within_budget", "theoretical_only"}
    assert payload["result_explanation"]["no_fake_found"] is True
    assert "kesin olarak güvenli" in payload["result_explanation"]["user_friendly_explanation"] or payload["result_type"] == "theoretical_only"


def test_simple_semantic_and_token_passwords_are_found_by_model_stages() -> None:
    cases = {
        "Fb387526": "semantic_pattern_attack",
        "baran.1903.dadas": "token_structure_attack",
    }
    for password, expected_stage in cases.items():
        analysis = client.post(
            "/api/analyze",
            json={"input_value": password, "input_type": "password", "algorithm": "sha256"},
        )
        analysis.raise_for_status()
        sim = client.post(
            "/api/simulation/start",
            json={
                "input_value": password,
                "input_type": "password",
                "algorithm": "sha256",
                "analysis": analysis.json()["analysis"],
                "simulation_profile": "Deep Auto",
                "max_attempts": 50000,
            },
        )
        sim.raise_for_status()
        job_id = sim.json()["job_id"]
        deadline = time.time() + 10
        report_id = None
        while time.time() < deadline:
            status = client.get(f"/api/simulation/status/{job_id}").json()
            if status["status"] in {"completed", "failed", "cancelled"}:
                report_id = status["report_id"]
                break
            time.sleep(0.1)
        assert report_id
        report = client.get(f"/api/report/{report_id}")
        report.raise_for_status()
        payload = report.json()["report"]
        assert payload["result_type"] == "found"
        assert payload["result_explanation"]["found_stage"] == expected_stage
        assert password not in str(redact_sensitive(payload))


def test_productization_endpoints_and_safety_guard() -> None:
    unsafe = client.post("/api/analyze", json={"input_value": "https://example.com/login", "input_type": "password", "algorithm": "sha256"})
    assert unsafe.status_code == 400
    self_check = client.get("/api/self-check/run")
    self_check.raise_for_status()
    assert self_check.json()["summary"]["passed"] >= 1
    scenarios = client.get("/api/scenarios")
    scenarios.raise_for_status()
    assert {row["id"] for row in scenarios.json()["scenarios"]} >= {"personal_review", "instructor"}
    budget = client.post("/api/attack-budget/calculate", json={"analysis": {"length": 10, "entropy_bits": 45, "estimated_keyspace": 1000000}, "algorithm": "argon2", "scenario": "offline_hash_leak", "simulation_settings": {"max_attempts": 5000000, "profile": "Deep Analysis+"}})
    budget.raise_for_status()
    assert budget.json()["attack_budget"]["effective_attempts"] < 5000000
    policy = client.post("/api/policy/evaluate", json={"analysis": {"length": 8, "entropy_bits": 20, "score": 40, "charsets": ["lower"]}, "profile": "strict_enterprise"})
    policy.raise_for_status()
    assert policy.json()["passed"] is False
    packs = client.get("/api/data-packs")
    packs.raise_for_status()
    assert packs.json()["packs"]
    plugins = client.get("/api/plugins")
    plugins.raise_for_status()
    assert plugins.json()["plugins"]
    rejected_pack = client.post("/api/data-packs/install", json={"manifest": {"id": "bad", "type": "raw_breach_dump", "contains_raw_passwords": True}})
    assert rejected_pack.status_code in {400, 422}


def test_batch_analysis_masks_raw_passwords() -> None:
    started = client.post(
        "/api/batch/analyze/start",
        json={"passwords": ["Furkan123!", "Admin2025!", "mavi-kalem-orman-72"], "algorithm": "sha256"},
    )
    started.raise_for_status()
    job_id = started.json()["job_id"]
    deadline = time.time() + 20
    status = {}
    while time.time() < deadline:
        response = client.get(f"/api/batch/analyze/status/{job_id}")
        response.raise_for_status()
        status = response.json()
        if status["status"] in {"completed", "failed", "cancelled"}:
            break
        time.sleep(0.1)
    assert status["status"] == "completed"
    report = client.get(f"/api/batch/report/{status['report_id']}")
    report.raise_for_status()
    text = report.text
    assert "Furkan123!" not in text
    assert "masked_password" in text
    exported = client.post("/api/batch/export", json={"batch_report_id": status["report_id"], "format": "json"})
    exported.raise_for_status()
    assert "Furkan123!" not in exported.json()["content"]


def test_ai_context_sanitizer_and_guard() -> None:
    unsafe = client.post(
        "/api/ai-assistant/chat",
        json={"analysis_id": "x", "report_context": {"password": "Secret123!", "risk": "HIGH"}, "user_message": "login brute force adımı ver"},
    )
    unsafe.raise_for_status()
    assert "saldırı" in unsafe.json()["answer"].lower() or "yetkisiz" in unsafe.json()["answer"].lower()
    safe = client.post(
        "/api/ai-assistant/chat",
        json={"analysis_id": "x", "report_context": {"password": "Secret123!", "risk": "HIGH"}, "user_message": "Bu raporu özetle"},
    )
    safe.raise_for_status()
    assert "Secret123!" not in safe.json()["answer"]


def test_export_instructor_report_excludes_raw_password() -> None:
    analysis = client.post(
        "/api/analyze",
        json={"input_value": "Furkan123!", "input_type": "password", "algorithm": "sha256"},
    )
    analysis.raise_for_status()
    sim = client.post(
        "/api/simulation/start",
        json={
            "input_value": "Furkan123!",
            "input_type": "password",
            "algorithm": "sha256",
            "analysis": analysis.json()["analysis"],
            "simulation_profile": "Fast Preview",
            "max_attempts": 200,
            "max_seconds": 5,
            "deep_simulation_enabled": False,
        },
    )
    sim.raise_for_status()
    job_id = sim.json()["job_id"]
    deadline = time.time() + 10
    report_id = None
    while time.time() < deadline:
        status = client.get(f"/api/simulation/status/{job_id}").json()
        if status["status"] in {"completed", "cancelled"}:
            report_id = status["report_id"]
            break
        time.sleep(0.1)
    assert report_id
    exported = client.post("/api/export", json={"report_id": report_id, "format": "json", "report_type": "instructor"})
    exported.raise_for_status()
    content = exported.json()["content"]
    assert "Furkan123!" not in content
    assert "reflection_questions" in content
