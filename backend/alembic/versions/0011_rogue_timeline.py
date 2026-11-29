"""Rogue device alerts: Device.trusted flag (WS-A).

Revision ID: 0011
Revises: None  # COORDINATOR: wire chain at integration
Create Date: 2026-11-28

Adds ``devices.trusted`` (BOOLEAN NOT NULL DEFAULT FALSE). Every device
that exists when this migration runs is backfilled trusted=True, so the
live inventory does NOT all alert at once — only devices discovered
AFTER this lands start untrusted (the scanner creates them with
trusted=False) and raise a ``rogue_device`` notification.

Plain boolean only — no Postgres ENUM (the 0002 enum-label trap does
not apply here).

Run with `alembic upgrade head` from the wired head (update.sh does
this, once the coordinator has chained this revision in).
Downgrade drops the column.
"""
revision = "0011"
down_revision = "000X"  # wired by coordinator 2026-11-28
branch_labels = None
depends_on = None

import sqlalchemy as sa

from alembic import op


def upgrade() -> None:
    op.add_column("devices", sa.Column(
        "trusted", sa.Boolean(), nullable=False,
        server_default=sa.false()))
    # Backfill: everything discovered before this migration is trusted,
    # so no rogue alert fires for the existing inventory.
    op.execute("UPDATE devices SET trusted = true")


def downgrade() -> None:
    op.drop_column("devices", "trusted")
