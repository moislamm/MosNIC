"""Archive / lifecycle columns for scans, reports, devices,
notification_settings, scheduled_scans, scan_profiles and
vulnerability_findings.

Revision ID: 0005
Revises: 0004
Create Date: 2026-11-28

Each of the seven tables gains:
  archived    BOOLEAN NOT NULL DEFAULT FALSE
  archived_at TIMESTAMP NULL

`archived` hides a row from default list responses (the API filters
`archived == <query param>`, default False); `archived_at` records
when it was archived (NULL again on restore). Rows are still fully
readable by id while archived, and purge permanently deletes them.

audit_logs, users and settings are deliberately untouched: logs have
no archive (only purge), and users/settings have no lifecycle.

All new columns use server defaults, so existing rows need no data
migration. Plain booleans/timestamps only — no Postgres ENUM involved
(the 0002 enum-label trap does not apply here).

Run with `alembic upgrade head` from 0004 (update.sh does this).
Downgrade drops all fourteen columns.
"""
revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None

import sqlalchemy as sa

from alembic import op

# (table, ) — every table that participates in the archive lifecycle.
_TABLES = (
    "scans",
    "reports",
    "devices",
    "notification_settings",
    "scheduled_scans",
    "scan_profiles",
    "vulnerability_findings",
)


def upgrade() -> None:
    for table in _TABLES:
        op.add_column(table, sa.Column(
            "archived", sa.Boolean(), nullable=False,
            server_default=sa.false()))
        op.add_column(table, sa.Column(
            "archived_at", sa.DateTime(), nullable=True))


def downgrade() -> None:
    for table in _TABLES:
        op.drop_column(table, "archived_at")
        op.drop_column(table, "archived")
