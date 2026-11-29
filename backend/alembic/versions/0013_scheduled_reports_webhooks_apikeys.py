"""Scheduled emailed reports, webhooks and API keys (WS-C).

Revision ID: 0013
Revises: None — COORDINATOR: wire chain at integration
Create Date: 2026-11-28

Tables:
  scheduled_reports — a report (type/tier/format) emailed on a weekly
    or monthly cadence to a JSON list of recipients.
  report_deliveries — one row per attempted send (sent|failed + error).
  api_keys — SHA-256 hash of the key (the full key is shown once at
    creation and never stored), prefix, scopes, expiry, revocation.
  webhooks — URL + subscribed events + HMAC secret (stored so the
    server can sign; only a masked prefix is ever returned).
  webhook_deliveries — one row per delivery attempt (status, snippet).

All new fields are plain VARCHAR/text/JSON/Boolean/DateTime — NEVER a
Postgres ENUM (the 0002 enum-label trap: SQLAlchemy Enum stores member
NAMES in Postgres, so lowercase values 500 every insert).
"""
revision = "0013"
down_revision = "0012"  # wired by coordinator 2026-11-28
branch_labels = None
depends_on = None

import sqlalchemy as sa

from alembic import op


def upgrade() -> None:
    op.create_table(
        "scheduled_reports",
        sa.Column("id", sa.UUID(), primary_key=True),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("report_type", sa.String(100), nullable=False, server_default="inventory"),
        sa.Column("tier", sa.String(20), nullable=False, server_default="senior"),
        sa.Column("schedule_type", sa.String(20), nullable=False, server_default="weekly"),
        sa.Column("day_of_week", sa.Integer(), nullable=True),
        sa.Column("day_of_month", sa.Integer(), nullable=True),
        sa.Column("recipients", sa.JSON(), nullable=False, server_default="[]"),
        sa.Column("format", sa.String(20), nullable=False, server_default="pdf"),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("last_run", sa.DateTime(), nullable=True),
        sa.Column("last_status", sa.String(50), nullable=True),
        sa.Column("created_by", sa.UUID(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
    )
    op.create_table(
        "report_deliveries",
        sa.Column("id", sa.UUID(), primary_key=True),
        sa.Column("scheduled_report_id", sa.UUID(), nullable=False),
        sa.Column("report_id", sa.UUID(), nullable=True),
        sa.Column("sent_at", sa.DateTime(), nullable=False),
        sa.Column("status", sa.String(20), nullable=False, server_default="sent"),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("recipients", sa.JSON(), nullable=True),
        sa.ForeignKeyConstraint(["scheduled_report_id"], ["scheduled_reports.id"],
                                ondelete="CASCADE"),
    )
    op.create_index("ix_report_deliveries_scheduled_report_id",
                    "report_deliveries", ["scheduled_report_id"])
    op.create_table(
        "api_keys",
        sa.Column("id", sa.UUID(), primary_key=True),
        sa.Column("user_id", sa.UUID(), nullable=False),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("key_hash", sa.String(64), nullable=False, unique=True),
        sa.Column("prefix", sa.String(16), nullable=False),
        sa.Column("scopes", sa.JSON(), nullable=True),
        sa.Column("expires_at", sa.DateTime(), nullable=True),
        sa.Column("last_used_at", sa.DateTime(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("revoked", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
    )
    op.create_index("ix_api_keys_key_hash", "api_keys", ["key_hash"], unique=True)
    op.create_table(
        "webhooks",
        sa.Column("id", sa.UUID(), primary_key=True),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("url", sa.String(2000), nullable=False),
        sa.Column("events", sa.JSON(), nullable=False, server_default="[]"),
        sa.Column("secret", sa.String(255), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_by", sa.UUID(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
    )
    op.create_table(
        "webhook_deliveries",
        sa.Column("id", sa.UUID(), primary_key=True),
        sa.Column("webhook_id", sa.UUID(), nullable=False),
        sa.Column("event", sa.String(100), nullable=False),
        sa.Column("status_code", sa.Integer(), nullable=True),
        sa.Column("response", sa.Text(), nullable=True),
        sa.Column("attempts", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(["webhook_id"], ["webhooks.id"], ondelete="CASCADE"),
    )
    op.create_index("ix_webhook_deliveries_webhook_id",
                    "webhook_deliveries", ["webhook_id"])


def downgrade() -> None:
    op.drop_index("ix_webhook_deliveries_webhook_id", table_name="webhook_deliveries")
    op.drop_table("webhook_deliveries")
    op.drop_table("webhooks")
    op.drop_index("ix_api_keys_key_hash", table_name="api_keys")
    op.drop_table("api_keys")
    op.drop_index("ix_report_deliveries_scheduled_report_id", table_name="report_deliveries")
    op.drop_table("report_deliveries")
    op.drop_table("scheduled_reports")
