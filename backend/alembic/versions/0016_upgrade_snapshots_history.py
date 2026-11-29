"""Upgrade snapshots + upgrade history (safe upgrades, workstream 1).

Revision ID: 0016
Revises: 0015
Create Date: 2026-11-28

Two tables, all plain types — NO Postgres ENUMs (the 0002 enum-label
trap: SQLAlchemy Enum stores member NAMES in Postgres, so adding a
lowercase value 500'd every insert — found live 2026-11-28). Status
columns are plain VARCHAR validated in the API/service layer.

  app_snapshots: one row per pre-upgrade snapshot. backup_path points
    at the snapshot archive (project snapshots/<id>.tar.gz, written
    by scripts/snapshot.sh — see UPGRADER_CONTRACT.md §5). manifest
    holds image tags/digests, compose hash, env KEYS present (NEVER
    values — secrets must never land in the DB), DB row counts, and
    created_by. verified is True only after the archive lists
    cleanly and its db.sql is non-empty (snapshot service check).
  upgrade_history: one row per upgrade/rollback attempt. status is
    one of started / succeeded / failed / rolled_back /
    auto_rolled_back. log is the step-by-step text log; error holds
    the failure detail (never a secret).

Downgrade drops both tables (indexes first). Fully reversible.
"""
revision = "0016"
down_revision = "0015"  # wired by coordinator 2026-11-28
branch_labels = None
depends_on = None

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import UUID as PGUUID

from alembic import op


def upgrade() -> None:
    op.create_table(
        "app_snapshots",
        sa.Column("id", PGUUID(as_uuid=True), primary_key=True),
        sa.Column("name", sa.String(255), nullable=True),
        sa.Column("label", sa.String(255), nullable=True),
        sa.Column("app_version", sa.String(50), nullable=False, server_default="unknown"),
        sa.Column("alembic_revision", sa.String(100), nullable=True),
        sa.Column("backup_path", sa.String(500), nullable=False),
        sa.Column("manifest", sa.JSON(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("created_by", PGUUID(as_uuid=True), sa.ForeignKey("users.id"), nullable=True),
        sa.Column("verified", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("verified_at", sa.DateTime(), nullable=True),
        sa.Column("notes", sa.Text(), nullable=True),
    )
    op.create_index("ix_app_snapshots_created_at", "app_snapshots", ["created_at"])
    op.create_table(
        "upgrade_history",
        sa.Column("id", PGUUID(as_uuid=True), primary_key=True),
        sa.Column("from_version", sa.String(50), nullable=True),
        sa.Column("to_version", sa.String(50), nullable=True),
        sa.Column("snapshot_id", PGUUID(as_uuid=True), sa.ForeignKey("app_snapshots.id"), nullable=True),
        sa.Column("status", sa.String(30), nullable=False, server_default="started"),
        sa.Column("initiated_by", PGUUID(as_uuid=True), sa.ForeignKey("users.id"), nullable=True),
        sa.Column("started_at", sa.DateTime(), nullable=False),
        sa.Column("finished_at", sa.DateTime(), nullable=True),
        sa.Column("log", sa.Text(), nullable=True),
        sa.Column("error", sa.Text(), nullable=True),
    )
    op.create_index("ix_upgrade_history_started_at", "upgrade_history", ["started_at"])


def downgrade() -> None:
    op.drop_index("ix_upgrade_history_started_at", table_name="upgrade_history")
    op.drop_table("upgrade_history")
    op.drop_index("ix_app_snapshots_created_at", table_name="app_snapshots")
    op.drop_table("app_snapshots")
