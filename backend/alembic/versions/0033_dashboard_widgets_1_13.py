"""1.13.0 dashboard widgets + profile + date/time range: profile
columns, range indexes and the RSS feed cache.

Revision ID: 0033
Revises: 0032 (single head — verified free at build time; 0032 is
taken by 1.12.0, Master Scan shifts to 0034)

What it adds:
1. `users.display_name` (String(100), nullable) and
   `users.avatar_path` (String(255), nullable — stored filename
   only, e.g. avatar-<user-uuid>.png).
2. Indexes on `devices.first_seen` and `ports.first_seen` (the two
   range keys without one; findings/scans/device_history created_at
   are already indexed).
3. `dashboard_feed_cache` — one row per RSS feed widget
   (widget_id TEXT PK, fetched_at, status, items_json, error).
4. RBAC backfill (the 0027/0031/0032 pattern): dashboard.customise
   and profile.edit are added to every built-in role (self-scoped —
   every role holds both). Custom roles are untouched.

Data moves: none (new columns/indexes/table only; the role backfill
only appends keys that did not exist before).

Downgrade: drops the columns, indexes and table, strips the two
RBAC keys from every role, and deletes the three new user_settings
keys (dashboard_layout, dashboard_custom_widgets, dashboard_range).
Avatar FILES under REPORTS_DIR/avatars/ are NOT deleted by the
downgrade (files on disk are outside the migration's reach) — the
rollback note must say they remain and where.
"""
revision = "0033"
down_revision = "0032"

import json

import sqlalchemy as sa
from alembic import op
from sqlalchemy import text

NEW_KEYS = ("dashboard.customise", "profile.edit")
NEW_SETTING_KEYS = ("dashboard_layout", "dashboard_custom_widgets",
                    "dashboard_range")


def upgrade():
    op.add_column("users", sa.Column("display_name", sa.String(100), nullable=True))
    op.add_column("users", sa.Column("avatar_path", sa.String(255), nullable=True))
    op.create_index("ix_devices_first_seen", "devices", ["first_seen"])
    op.create_index("ix_ports_first_seen", "ports", ["first_seen"])
    op.create_table(
        "dashboard_feed_cache",
        sa.Column("widget_id", sa.String(100), primary_key=True),
        sa.Column("fetched_at", sa.DateTime(), nullable=False),
        sa.Column("status", sa.String(20), nullable=False, server_default="ok"),
        sa.Column("items_json", sa.JSON(), nullable=True),
        sa.Column("error", sa.Text(), nullable=True),
    )
    # RBAC backfill (the 0027 pattern): append the new keys to the
    # built-in roles only; custom roles are untouched.
    bind = op.get_bind()
    rows = list(bind.execute(text("SELECT id, name, permissions FROM roles")))
    for row_id, name, permissions in rows:
        if name not in ("junior", "senior", "manager", "superadmin"):
            continue
        try:
            perms = json.loads(permissions) if isinstance(permissions, str) else list(permissions or [])
        except (ValueError, TypeError):
            perms = []
        merged = list(dict.fromkeys(list(perms) + [k for k in NEW_KEYS if k not in perms]))
        if merged != list(perms):
            bind.execute(
                text("UPDATE roles SET permissions = :perms WHERE id = :id"),
                {"perms": json.dumps(merged), "id": str(row_id)},
            )


def downgrade():
    # Strip the new RBAC keys from every role's permissions JSON.
    bind = op.get_bind()
    all_new = set(NEW_KEYS)
    rows = list(bind.execute(text("SELECT id, permissions FROM roles")))
    for row_id, permissions in rows:
        try:
            perms = json.loads(permissions) if isinstance(permissions, str) else list(permissions or [])
        except (ValueError, TypeError):
            continue
        stripped = [p for p in perms if p not in all_new]
        if stripped != list(perms):
            bind.execute(
                text("UPDATE roles SET permissions = :perms WHERE id = :id"),
                {"perms": json.dumps(stripped), "id": str(row_id)},
            )
    # Delete this build's user_settings keys (stale preferences must
    # not survive a rollback and be read by a future re-install).
    for key in NEW_SETTING_KEYS:
        bind.execute(
            text("DELETE FROM user_settings WHERE key = :key"),
            {"key": key},
        )
    op.drop_table("dashboard_feed_cache")
    op.drop_index("ix_ports_first_seen", table_name="ports")
    op.drop_index("ix_devices_first_seen", table_name="devices")
    op.drop_column("users", "avatar_path")
    op.drop_column("users", "display_name")
