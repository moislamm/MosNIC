"""Add posture_history table (WS-B: security posture score).

Revision ID: 0012
Revises: None  # COORDINATOR: wire chain at integration
Create Date: 2026-11-28

One row per posture computation: device_id NULL = whole-network score,
otherwise the device's score at that moment. breakdown is a JSON list
of {points, reason} — the same shape services/posture.py returns, so
the UI can show exactly why a score is what it is. Plain types only
(INTEGER / TIMESTAMP / JSON / UUID) — no Postgres ENUM (0002 trap).

Rows are written by the scan pipeline (record_posture_after_scan, in
scanner/nmap_runner.py) whenever a scan completes and whenever
findings are stored; the API only reads them.
"""
revision = "0012"
down_revision = "0011"  # wired by coordinator 2026-11-28
branch_labels = None
depends_on = None

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op


def upgrade() -> None:
    op.create_table(
        "posture_history",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("device_id", postgresql.UUID(as_uuid=True),
                  sa.ForeignKey("devices.id"), nullable=True),
        sa.Column("score", sa.Integer(), nullable=False),
        sa.Column("computed_at", sa.DateTime(), nullable=False),
        sa.Column("breakdown", sa.JSON(), nullable=True),
    )
    op.create_index("ix_posture_history_device_id", "posture_history", ["device_id"])
    op.create_index("ix_posture_history_computed_at", "posture_history", ["computed_at"])


def downgrade() -> None:
    op.drop_index("ix_posture_history_computed_at", table_name="posture_history")
    op.drop_index("ix_posture_history_device_id", table_name="posture_history")
    op.drop_table("posture_history")
