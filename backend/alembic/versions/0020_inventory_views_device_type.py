"""Enterprise inventory rework (A6, Round 2, 2026-11-28).

Revision ID: 0020
Revises: 0017
Create Date: 2026-11-28

1. devices.device_type (String(50), nullable): the device-type label
   the Inventory page groups by ("type" group key) and shows in its
   Type column. NULL = Unclassified. Set only by a user via
   PATCH /devices/{id}; the scanner never guesses it. Plain VARCHAR,
   never an enum (the 0002 enum-label trap).
2. inventory_views table: per-user saved inventory views (name +
   filters JSON + columns JSON + density + page_size). user_id FK to
   users.id ON DELETE CASCADE (a deleted user's views go with them);
   (user_id, name) unique so one user cannot save two views with the
   same name. Downgrade drops the table and the column.
"""
revision = "0020"
down_revision = "0017"
branch_labels = None
depends_on = None

import sqlalchemy as sa

from alembic import op


def upgrade() -> None:
    op.add_column("devices", sa.Column("device_type", sa.String(50), nullable=True))
    op.create_table(
        "inventory_views",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("user_id", sa.UUID(), nullable=False),
        sa.Column("name", sa.String(100), nullable=False),
        sa.Column("filters", sa.JSON(), nullable=False),
        sa.Column("columns", sa.JSON(), nullable=True),
        sa.Column("density", sa.String(20), nullable=False),
        sa.Column("page_size", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("user_id", "name", name="uq_inventory_views_user_name"),
    )
    op.create_index("ix_inventory_views_user_id", "inventory_views", ["user_id"])


def downgrade() -> None:
    op.drop_index("ix_inventory_views_user_id", table_name="inventory_views")
    op.drop_table("inventory_views")
    op.drop_column("devices", "device_type")
