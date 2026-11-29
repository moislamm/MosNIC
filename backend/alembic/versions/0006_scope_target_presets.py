"""Scanning scope (RFC1918 + public): target presets + public-confirmation
columns.

Revision ID: 0006
Revises: 0005
Create Date: 2026-11-28

- New table `target_presets` (see backend/app/models.py TargetPreset):
  a named, reusable target list. A preset's targets are validated
  against the CURRENT scope at creation time (API) and re-validated
  at scan time (a preset that has gone out of scope fails scan
  creation with a clear message, never at run time).
- `scans.public_confirmed` / `scheduled_scans.public_confirmed`
  (Boolean, default False): the per-scan / per-schedule public-target
  confirmation, so the run-time re-validation in the scanner and the
  scheduler knows whether the public targets were confirmed at
  creation time. Without the stored flag a confirmed public scan
  would be rejected at execution time (the runner defaults to
  "not confirmed").

Plain strings/booleans/JSON only — no Postgres ENUM (the 0002
enum-label trap does not apply here). Create-only: no existing table
is recreated or altered beyond the two added columns, both with
server defaults so existing rows need no data migration.

NOTE (2026-11-28, scope worker): revisions 0011-0015 exist in this
tree with down_revision=None (other coordinators' unchained work), so
alembic has several heads besides this one. The coordinator owns
chaining them; this revision chains 0005 -> 0006 as instructed.
"""
revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op


def upgrade() -> None:
    op.create_table(
        "target_presets",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("name", sa.String(255), nullable=False, unique=True),
        sa.Column("targets", sa.JSON(), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("created_by", postgresql.UUID(as_uuid=True),
                  sa.ForeignKey("users.id"), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
    )
    op.create_index("ix_target_presets_created_by", "target_presets",
                    ["created_by"])
    op.add_column("scans", sa.Column(
        "public_confirmed", sa.Boolean(), nullable=False,
        server_default=sa.false()))
    op.add_column("scheduled_scans", sa.Column(
        "public_confirmed", sa.Boolean(), nullable=False,
        server_default=sa.false()))


def downgrade() -> None:
    op.drop_column("scheduled_scans", "public_confirmed")
    op.drop_column("scans", "public_confirmed")
    op.drop_index("ix_target_presets_created_by", table_name="target_presets")
    op.drop_table("target_presets")
