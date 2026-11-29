"""Default-credential flag + external-exposure history table.

Revision ID: 0014
Revises: None  # COORDINATOR: wire chain at integration
Create Date: 2026-11-28

- scans.default_creds_check BOOLEAN NOT NULL DEFAULT FALSE: the
  "Default credential check" toggle for a scan (resolved at creation
  in schemas.ScanCreate — ON by default for vulnerability scans, OFF
  otherwise; see scanner/default_creds.py).
- exposure_checks table: one row per port per check (see
  backend/app/models.py ExposureCheck and backend/app/services/
  exposure.py). Plain VARCHAR/Integer/Boolean/DateTime only — no
  Postgres ENUM (the 0002 enum-label trap does not apply here).

Run with `alembic upgrade head` once the coordinator has wired
down_revision. Downgrade drops the table and the column.
"""
revision = "0014"
down_revision = "0013"  # wired by coordinator 2026-11-28
branch_labels = None
depends_on = None

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op


def upgrade() -> None:
    op.add_column("scans", sa.Column(
        "default_creds_check", sa.Boolean(), nullable=False,
        server_default=sa.false()))
    op.create_table(
        "exposure_checks",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("public_ip", sa.String(45), nullable=False),
        sa.Column("port", sa.Integer(), nullable=False),
        sa.Column("protocol", sa.String(10), nullable=False,
                  server_default="tcp"),
        sa.Column("reachable", sa.Boolean(), nullable=False,
                  server_default=sa.false()),
        sa.Column("checked_at", sa.DateTime(), nullable=False),
        sa.Column("scan_id", postgresql.UUID(as_uuid=True),
                  sa.ForeignKey("scans.id"), nullable=True),
    )
    op.create_index("ix_exposure_checks_public_ip", "exposure_checks", ["public_ip"])
    op.create_index("ix_exposure_checks_port", "exposure_checks", ["port"])
    op.create_index("ix_exposure_checks_checked_at", "exposure_checks", ["checked_at"])
    op.create_index("ix_exposure_checks_scan_id", "exposure_checks", ["scan_id"])


def downgrade() -> None:
    op.drop_index("ix_exposure_checks_scan_id", table_name="exposure_checks")
    op.drop_index("ix_exposure_checks_checked_at", table_name="exposure_checks")
    op.drop_index("ix_exposure_checks_port", table_name="exposure_checks")
    op.drop_index("ix_exposure_checks_public_ip", table_name="exposure_checks")
    op.drop_table("exposure_checks")
    op.drop_column("scans", "default_creds_check")
