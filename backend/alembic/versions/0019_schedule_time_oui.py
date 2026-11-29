"""A2 scheduled-scan time-of-day + A3 OUI backfill columns (Round 2).

Revision ID: 0019
Revises: 0017
Create Date: 2026-11-28

A2 — scheduled scans, specific time of day:
  * scheduled_scans.run_time   String(5), nullable — "HH:MM" (24-hour).
  * scheduled_scans.timezone   String(64), nullable, default
    "Europe/London" — IANA timezone the run_time is expressed in.
  next_run stays UTC (naive, like every other timestamp); the
  timezone only decides which UTC instant a local HH:MM means
  (backend/app/services/schedule_time.py, used by both the API and
  the scheduler). Existing rows keep run_time NULL, which preserves
  the pre-A2 behaviour exactly (daily +24h, weekly +7d, monthly
  +30d). No data migration: NULL is the correct backfill.

A3 — MAC -> manufacturer: no schema change is needed. Device.mac_vendor
already exists (0001) and is now filled from the bundled IEEE OUI
list (backend/app/data/oui.json) by the scanner at upsert time and by
the one-off POST /devices/backfill-vendors endpoint for existing
devices — see backend/app/services/oui.py. This migration therefore
carries only the A2 columns; the A3 half is code + data file.

Downgrade drops both columns.
"""
revision = "0019"
down_revision = "0017"
branch_labels = None
depends_on = None

import sqlalchemy as sa

from alembic import op


def upgrade() -> None:
    op.add_column("scheduled_scans", sa.Column("run_time", sa.String(5), nullable=True))
    op.add_column("scheduled_scans", sa.Column("timezone", sa.String(64), nullable=True,
                                               server_default="Europe/London"))


def downgrade() -> None:
    op.drop_column("scheduled_scans", "timezone")
    op.drop_column("scheduled_scans", "run_time")
