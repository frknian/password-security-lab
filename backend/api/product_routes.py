"""Productization module routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from backend.security.safety_guard import assert_safe_import_request, safety_status
from backend.services.product_modules import (
    calculate_attack_budget,
    evaluate_policy_design,
    list_audit_logs,
    list_data_packs,
    list_plugins,
    run_self_check,
    safe_audit_log,
    scenario_defaults,
    validate_pack_manifest,
    SCENARIOS,
    POLICY_PROFILES,
)
from backend.services.persistence_service import (
    get_settings,
    list_learning_progress,
    list_report_metadata,
    set_learning_progress,
    set_settings,
)
from backend.services.audit_log_service import list_audit_events
from backend.utils.security import require_local_token


router = APIRouter(prefix="/api", tags=["product"], dependencies=[Depends(require_local_token)])


class PolicyEvaluateRequest(BaseModel):
    analysis: dict = Field(default_factory=dict)
    policy: dict = Field(default_factory=dict)
    profile: str = "modern_balanced"


class AttackBudgetRequest(BaseModel):
    analysis: dict = Field(default_factory=dict)
    algorithm: str = "sha256"
    scenario: str = "personal_review"
    simulation_settings: dict = Field(default_factory=dict)


class DataPackInstallRequest(BaseModel):
    manifest: dict = Field(default_factory=dict)


class SettingsUpdateRequest(BaseModel):
    settings: dict = Field(default_factory=dict)


class LearningProgressRequest(BaseModel):
    module_key: str
    module_name: str
    completed: bool = False
    score: float | None = None


@router.get("/safety/status")
def get_safety_status() -> dict:
    return safety_status()


@router.get("/self-check/run")
def self_check_run() -> dict:
    return run_self_check()


@router.get("/audit/logs")
def audit_logs(limit: int = 200) -> dict:
    return list_audit_logs(limit)


@router.post("/audit/log")
def audit_log_event(payload: dict) -> dict:
    return safe_audit_log(str(payload.get("event_type") or "frontend_event"), payload.get("metadata") or {})


@router.get("/audit-logs")
def audit_logs_alias(limit: int = 200, event_type: str | None = None, severity: str | None = None) -> dict:
    return list_audit_events(limit=limit, event_type=event_type, severity=severity)


@router.get("/settings")
def settings_get() -> dict:
    return {"settings": get_settings()}


@router.post("/settings")
def settings_post(request: SettingsUpdateRequest) -> dict:
    safe_audit_log("settings_changed", {"keys": list(request.settings.keys())})
    return {"settings": set_settings(request.settings)}


@router.get("/learning/progress")
def learning_progress_get() -> dict:
    return list_learning_progress()


@router.post("/learning/progress")
def learning_progress_post(request: LearningProgressRequest) -> dict:
    safe_audit_log("learning_progress_updated", {"module_key": request.module_key, "completed": request.completed})
    return set_learning_progress(request.module_key, request.module_name, request.completed, request.score)


@router.get("/reports")
def reports_get(limit: int = 100) -> dict:
    return list_report_metadata(limit)


@router.get("/scenarios")
def list_scenarios() -> dict:
    return {"scenarios": [{"id": key, **value} for key, value in SCENARIOS.items()]}


@router.get("/scenarios/{scenario_id}/defaults")
def scenario_defaults_route(scenario_id: str) -> dict:
    return scenario_defaults(scenario_id)


@router.get("/policy/profiles")
def policy_profiles() -> dict:
    return {"profiles": POLICY_PROFILES}


@router.post("/policy/evaluate")
def policy_evaluate(request: PolicyEvaluateRequest) -> dict:
    return evaluate_policy_design(request.analysis, request.policy, request.profile)


@router.post("/attack-budget/calculate")
def attack_budget(request: AttackBudgetRequest) -> dict:
    return {"attack_budget": calculate_attack_budget(request.analysis, request.algorithm, request.scenario, request.simulation_settings)}


@router.get("/data-packs")
def data_packs() -> dict:
    return list_data_packs()


@router.post("/data-packs/install")
def data_pack_install(request: DataPackInstallRequest) -> dict:
    assert_safe_import_request(request.manifest)
    validation = validate_pack_manifest(request.manifest)
    if not validation["valid"]:
        raise HTTPException(status_code=400, detail=validation["reason"])
    safe_audit_log("data_source_added", {"pack_id": request.manifest.get("id"), "type": request.manifest.get("type")})
    return {"success": True, "validation": validation, "message": "Data pack manifest güvenli görünüyor; MVP modunda listeye kalıcı ekleme yapılmadı."}


@router.post("/data-packs/{pack_id}/enable")
def data_pack_enable(pack_id: str) -> dict:
    safe_audit_log("data_pack_enabled", {"pack_id": pack_id})
    return {"success": True, "pack_id": pack_id, "enabled": True}


@router.post("/data-packs/{pack_id}/disable")
def data_pack_disable(pack_id: str) -> dict:
    safe_audit_log("data_pack_disabled", {"pack_id": pack_id})
    return {"success": True, "pack_id": pack_id, "enabled": False}


@router.delete("/data-packs/{pack_id}")
def data_pack_remove(pack_id: str) -> dict:
    safe_audit_log("data_pack_removed", {"pack_id": pack_id})
    return {"success": True, "pack_id": pack_id}


@router.post("/data-packs/{pack_id}/rebuild-index")
def data_pack_rebuild(pack_id: str) -> dict:
    safe_audit_log("data_pack_rebuild_index", {"pack_id": pack_id})
    return {"success": True, "pack_id": pack_id, "status": "queued"}


@router.get("/plugins")
def plugins() -> dict:
    return list_plugins()


@router.post("/plugins/{plugin_id}/enable")
def plugin_enable(plugin_id: str) -> dict:
    if plugin_id == "external_tool_future":
        raise HTTPException(status_code=400, detail="Strict Safety Mode: external tool future adapter bu sürümde etkinleştirilemez.")
    safe_audit_log("plugin_enabled", {"plugin_id": plugin_id})
    return {"success": True, "plugin_id": plugin_id, "enabled": True}


@router.post("/plugins/{plugin_id}/disable")
def plugin_disable(plugin_id: str) -> dict:
    safe_audit_log("plugin_disabled", {"plugin_id": plugin_id})
    return {"success": True, "plugin_id": plugin_id, "enabled": False}
