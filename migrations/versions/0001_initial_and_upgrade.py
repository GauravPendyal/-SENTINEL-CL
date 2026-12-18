"""Initial schema creation and safe upgrade of legacy sentinel.db tables.

Revision ID: 0001_initial_and_upgrade
Revises: None
Create Date: 2026-12-18
"""

from __future__ import annotations

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect

from backend.core.database import Base
import backend.models  # noqa: F401


revision: str = "0001_initial_and_upgrade"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _add_missing_columns(table_name: str, columns: list[sa.Column]) -> None:
    bind = op.get_bind()
    insp = inspect(bind)
    existing = {c["name"] for c in insp.get_columns(table_name)}
    with op.batch_alter_table(table_name) as batch_op:
        for col in columns:
            if col.name not in existing:
                batch_op.add_column(col)


def upgrade() -> None:
    bind = op.get_bind()
    insp = inspect(bind)
    existing_tables = set(insp.get_table_names())

    # Create all tables that do not exist yet
    Base.metadata.create_all(bind=bind)

    # Safely upgrade legacy `users` table if it existed prior to this migration
    if "users" in existing_tables:
        _add_missing_columns(
            "users",
            [
                sa.Column("username", sa.String(100), nullable=True),
                sa.Column("password_hash", sa.String(255), nullable=True),
                sa.Column("role", sa.String(32), nullable=False, server_default="analyst"),
                sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.text("1")),
                sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True),
            ],
        )

    # Safely upgrade legacy `scans` table while preserving existing scan rows
    if "scans" in existing_tables:
        _add_missing_columns(
            "scans",
            [
                sa.Column("sample_id", sa.String(36), nullable=True),
                sa.Column("user_id", sa.Integer(), nullable=True),
                sa.Column("analysis_mode", sa.String(32), nullable=False, server_default="heuristic"),
                sa.Column("model_version", sa.String(64), nullable=True),
                sa.Column("predicted_class", sa.String(64), nullable=True),
                sa.Column("uncertainty_score", sa.Float(), nullable=True),
                sa.Column("risk_level", sa.String(32), nullable=True),
                sa.Column("calibrated_probs_json", sa.Text(), nullable=True),
                sa.Column("feature_contributions_json", sa.Text(), nullable=True),
                sa.Column("stages_json", sa.Text(), nullable=True),
                sa.Column("evidence_json", sa.Text(), nullable=True),
                sa.Column("limitations_json", sa.Text(), nullable=True),
                sa.Column("mitre_techniques_json", sa.Text(), nullable=True),
                sa.Column("pe_metadata_json", sa.Text(), nullable=True),
            ],
        )


def downgrade() -> None:
    # Non-destructive downgrade: drop newly added research/intel tables only
    for tbl in [
        "audit_logs",
        "chat_messages",
        "chat_conversations",
        "sample_relationships",
        "investigation_notes",
        "investigation_cases",
        "sandbox_submissions",
        "threat_intel_records",
        "replay_experiments",
        "training_experiments",
        "evaluation_runs",
        "model_versions",
        "malware_families",
        "extracted_indicators",
        "samples",
    ]:
        op.execute(sa.text(f"DROP TABLE IF EXISTS {tbl}"))
