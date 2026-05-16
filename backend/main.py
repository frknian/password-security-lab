"""FastAPI backend for Password Security Lab."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI, Response
from fastapi.middleware.cors import CORSMiddleware

from backend.api.analyze_routes import router as analyze_router
from backend.api.assistant_routes import mentor_router, router as assistant_router
from backend.api.batch_routes import router as batch_router
from backend.api.benchmark_routes import router as benchmark_router
from backend.api.blocklist_routes import router as blocklist_router
from backend.api.education_routes import router as education_router
from backend.api.export_routes import router as export_router
from backend.api.feature_routes import router as feature_router
from backend.api.learning_routes import router as learning_router
from backend.api.product_routes import router as product_router
from backend.api.report_routes import router as report_router
from backend.api.simulation_routes import router as simulation_router
from backend.db.init_db import database_status, init_db
from backend.services.audit_log_service import safe_audit_log
from backend.utils.security import public_health_payload


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    safe_audit_log("database_initialized", {"engine": database_status().get("engine")})
    yield


app = FastAPI(
    title="Password Security Lab API",
    version="0.1.0",
    description="Local-only password analysis and attack simulation backend for education and defense.",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:1420",
        "http://127.0.0.1:1420",
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://tauri.localhost",
        "https://tauri.localhost",
        "tauri://localhost",
        "null",
    ],
    allow_origin_regex=r"^(tauri://localhost|https?://(localhost|127\.0\.0\.1|tauri\.localhost)(:\d+)?)$",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(analyze_router)
app.include_router(simulation_router)
app.include_router(report_router)
app.include_router(assistant_router)
app.include_router(mentor_router)
app.include_router(batch_router)
app.include_router(benchmark_router)
app.include_router(blocklist_router)
app.include_router(education_router)
app.include_router(export_router)
app.include_router(feature_router)
app.include_router(learning_router)
app.include_router(product_router)


@app.get("/health")
def health() -> dict:
    payload = public_health_payload()
    payload["database"] = database_status()
    return payload


@app.options("/health")
def health_options() -> Response:
    return Response(status_code=204)


@app.get("/api/health")
def api_health() -> dict:
    return health()


@app.options("/api/health")
def api_health_options() -> Response:
    return Response(status_code=204)
