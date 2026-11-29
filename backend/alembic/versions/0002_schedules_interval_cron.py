"""Add interval/cron schedule types + interval_minutes column.

Revision ID: 0002
Revises: 0001
Create Date: 2026-11-28

The live DB already has the `scheduletype` enum (once/hourly/daily/weekly/
monthly/custom) from 0001; Postgres enum values can only be added, never
removed, and ADD VALUE cannot run inside a transaction block, so the
ALTER TYPE statements run in an autocommit block. Fresh installs get the
new values automatically via create_all. Run with `alembic upgrade head`
(update.sh does this) — create_all alone will NOT alter the live enum.
"""
revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None

import sqlalchemy as sa

from alembic import op


def upgrade() -> None:
    op.add_column("scheduled_scans", sa.Column("interval_minutes", sa.Integer(), nullable=True))
    if op.get_bind().dialect.name != "postgresql":
        # SQLite has no enum types (stores plain text); the ALTER TYPE
        # statements below are Postgres-only. Guarded 2026-11-28 so the
        # full chain can be validated offline on SQLite; Postgres
        # behaviour is unchanged (live DB is already past 0002).
        return
    with op.get_context().autocommit_block():
        # IMPORTANT: SQLAlchemy's Enum(ScheduleType) stores the member NAME
        # ('INTERVAL', 'CRON') in Postgres, not the lowercase .value — the
        # pre-existing labels are ONCE/HOURLY/DAILY/... (uppercase). Adding
        # lowercase 'interval'/'cron' made every interval/cron INSERT fail
        # live with "invalid input value for enum scheduletype: CRON"
        # (found 2026-11-28, Pass 2). Add the UPPERCASE names to match.
        op.execute("ALTER TYPE scheduletype ADD VALUE IF NOT EXISTS 'INTERVAL'")
        op.execute("ALTER TYPE scheduletype ADD VALUE IF NOT EXISTS 'CRON'")


def downgrade() -> None:
    # Postgres cannot drop enum values; only the column is reversible.
    op.drop_column("scheduled_scans", "interval_minutes")
