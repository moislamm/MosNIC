"""TOTP two-factor columns on users (WS-E).

Revision ID: 0015
Revises: None  # COORDINATOR: wire chain at integration
Create Date: 2026-11-28

Adds to `users` (all plain types — no Postgres ENUM, per the 0002 trap):
  totp_enabled           BOOLEAN NOT NULL DEFAULT FALSE — TOTP is OFF
                         by default for every user; opt-in via setup.
  totp_secret_encrypted  TEXT NULL — Fernet-encrypted base32 secret
                         (key derived from SECRET_KEY; see
                         backend/app/services/totp.py).
  totp_backup_codes      JSON NULL — list of SHA-256 hex digests of
                         the 10 backup codes; plaintext never stored.
  totp_enabled_at        TIMESTAMP NULL — when TOTP was enabled.

The `totp_required_roles` switch is a settings-table key (JSON list
of role names, default []), not a column — see
backend/app/api/v1/settings.py. Downgrade drops all four columns.
"""
revision = "0015"
down_revision = "0014"  # wired by coordinator 2026-11-28
branch_labels = None
depends_on = None

import sqlalchemy as sa

from alembic import op


def upgrade() -> None:
    op.add_column("users", sa.Column(
        "totp_enabled", sa.Boolean(), nullable=False,
        server_default=sa.false()))
    op.add_column("users", sa.Column("totp_secret_encrypted", sa.Text(), nullable=True))
    op.add_column("users", sa.Column("totp_backup_codes", sa.JSON(), nullable=True))
    op.add_column("users", sa.Column("totp_enabled_at", sa.DateTime(), nullable=True))


def downgrade() -> None:
    op.drop_column("users", "totp_enabled_at")
    op.drop_column("users", "totp_backup_codes")
    op.drop_column("users", "totp_secret_encrypted")
    op.drop_column("users", "totp_enabled")
