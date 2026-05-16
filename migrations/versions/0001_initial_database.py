"""initial database schema

Revision ID: 0001_initial_database
Revises:
Create Date: 2026-05-14
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa


revision = "0001_initial_database"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "users",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("display_name", sa.String(length=120), nullable=True),
        sa.Column("role", sa.String(length=32), nullable=False),
        sa.Column("preferred_language", sa.String(length=8), nullable=False),
        sa.Column("last_active_at", sa.DateTime(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
    )
    op.create_table(
        "password_analyses",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("user_id", sa.String(length=36), sa.ForeignKey("users.id"), nullable=True),
        sa.Column("password_length", sa.Integer(), nullable=False),
        sa.Column("risk_level", sa.String(length=32), nullable=False),
        sa.Column("entropy_score", sa.Float(), nullable=False),
        sa.Column("entropy_bits", sa.Float(), nullable=True),
        sa.Column("detected_patterns", sa.JSON(), nullable=True),
        sa.Column("semantic_structure", sa.String(length=120), nullable=True),
        sa.Column("character_mask", sa.String(length=300), nullable=True),
        sa.Column("estimated_crack_time", sa.JSON(), nullable=True),
        sa.Column("hash_algorithm", sa.String(length=32), nullable=True),
        sa.Column("scenario", sa.String(length=80), nullable=True),
        sa.Column("result_type", sa.String(length=80), nullable=True),
        sa.Column("success", sa.Boolean(), nullable=True),
        sa.Column("analysis_summary", sa.JSON(), nullable=True),
        sa.Column("feature_results", sa.JSON(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
    )
    op.create_table(
        "simulations",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("analysis_id", sa.String(length=36), sa.ForeignKey("password_analyses.id"), nullable=True),
        sa.Column("simulation_profile", sa.String(length=80), nullable=True),
        sa.Column("attack_type", sa.String(length=80), nullable=True),
        sa.Column("attack_chain", sa.JSON(), nullable=True),
        sa.Column("attempts_count", sa.Integer(), nullable=False),
        sa.Column("effective_attempt_limit", sa.Integer(), nullable=True),
        sa.Column("duration_seconds", sa.Float(), nullable=False),
        sa.Column("speed_per_second", sa.Float(), nullable=True),
        sa.Column("found", sa.Boolean(), nullable=False),
        sa.Column("found_stage", sa.String(length=100), nullable=True),
        sa.Column("stop_reason", sa.String(length=100), nullable=True),
        sa.Column("coverage_percent", sa.Float(), nullable=True),
        sa.Column("hash_algorithm", sa.String(length=32), nullable=True),
        sa.Column("candidate_examples_masked", sa.JSON(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
    )
    op.create_table(
        "reports",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column("analysis_id", sa.String(length=36), sa.ForeignKey("password_analyses.id"), nullable=True),
        sa.Column("simulation_id", sa.String(length=36), sa.ForeignKey("simulations.id"), nullable=True),
        sa.Column("report_type", sa.String(length=32), nullable=False),
        sa.Column("export_format", sa.String(length=24), nullable=True),
        sa.Column("file_path", sa.String(length=600), nullable=True),
        sa.Column("file_size", sa.Integer(), nullable=True),
        sa.Column("redacted", sa.Boolean(), nullable=False),
        sa.Column("include_hash", sa.Boolean(), nullable=False),
        sa.Column("notes", sa.JSON(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
    )
    op.create_table(
        "learning_progress",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("user_id", sa.String(length=36), sa.ForeignKey("users.id"), nullable=True),
        sa.Column("module_key", sa.String(length=120), nullable=False),
        sa.Column("module_name", sa.String(length=200), nullable=False),
        sa.Column("completed", sa.Boolean(), nullable=False),
        sa.Column("score", sa.Float(), nullable=True),
        sa.Column("started_at", sa.DateTime(), nullable=True),
        sa.Column("completed_at", sa.DateTime(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.UniqueConstraint("user_id", "module_key", name="uq_learning_user_module"),
    )
    op.create_table(
        "app_settings",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("key", sa.String(length=140), nullable=False, unique=True, index=True),
        sa.Column("value", sa.JSON(), nullable=True),
        sa.Column("scope", sa.String(length=40), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
    )
    op.create_table(
        "audit_logs",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("event_type", sa.String(length=120), nullable=False, index=True),
        sa.Column("event_source", sa.String(length=120), nullable=True),
        sa.Column("analysis_id", sa.String(length=36), sa.ForeignKey("password_analyses.id"), nullable=True),
        sa.Column("simulation_id", sa.String(length=36), sa.ForeignKey("simulations.id"), nullable=True),
        sa.Column("user_id", sa.String(length=36), sa.ForeignKey("users.id"), nullable=True),
        sa.Column("severity", sa.String(length=32), nullable=False),
        sa.Column("success", sa.Boolean(), nullable=True),
        sa.Column("error_code", sa.String(length=80), nullable=True),
        sa.Column("safe_metadata", sa.JSON(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
    )


def downgrade() -> None:
    for table in ["audit_logs", "app_settings", "learning_progress", "reports", "simulations", "password_analyses", "users"]:
        op.drop_table(table)

