"""1.35.0 NetBox write-back.

Revision ID: 0053
Revises: 0052

Creates netbox_sync_runs/items, netbox_object_links and
netbox_mapping_rules; backfills 4 RBAC keys (248 -> 252): junior
view, senior +sync, manager +resolve, superadmin all (configure is
superadmin-only). Custom roles untouched. Adds the executive
netbox_writeback_summary report section to the Default template.
Write-back itself stays OFF by default (settings defaults, no rows
seeded here).
"""
revision = "0053"
down_revision = "0052"

import json
from datetime import datetime
import sqlalchemy as sa
from alembic import op
from sqlalchemy import text

ALL_KEYS = ["netbox.view", "netbox.sync", "netbox.resolve",
            "netbox.configure"]
ROLE_KEYS = {
    "junior": ["netbox.view"],
    "senior": ["netbox.view", "netbox.sync"],
    "manager": ["netbox.view", "netbox.sync", "netbox.resolve"],
    "superadmin": ALL_KEYS,
}


def _edit_roles(bind, add):
    if "roles" not in sa.inspect(bind).get_table_names():
        return
    for row in bind.execute(text("SELECT id, name, permissions FROM roles")):
        try:
            perms = json.loads(row.permissions or "[]")
        except (TypeError, ValueError):
            perms = row.permissions or []
        if not isinstance(perms, list):
            continue
        if add:
            wanted = ROLE_KEYS.get(row.name, [])
            new = list(perms) + [k for k in wanted if k not in perms]
        else:
            new = [p for p in perms if p not in ALL_KEYS]
        if new != perms:
            bind.execute(text(
                "UPDATE roles SET permissions=:p WHERE id=:id"),
                {"p": json.dumps(new), "id": str(row.id)})


def _edit_default_executive(bind, add):
    tables = sa.inspect(bind).get_table_names()
    if "report_branding_templates" not in tables:
        return
    rows = list(bind.execute(text(
        "SELECT id, name, is_default, sections FROM report_branding_templates")))
    row = next((r for r in rows if r.is_default), None) or next(
        (r for r in rows if r.name == "Default"), None)
    if row is None:
        return

    def parse(raw):
        try:
            v = json.loads(raw or "{}")
        except (TypeError, ValueError):
            return {}
        return v if isinstance(v, dict) else {}

    def edit(sections):
        cur = sections.get("executive")
        cur = cur if isinstance(cur, list) else []
        if add:
            if "netbox_writeback_summary" in cur:
                return sections, False
            out = dict(sections)
            out["executive"] = cur + ["netbox_writeback_summary"]
            return out, True
        kept = [s for s in cur if s != "netbox_writeback_summary"]
        if kept == cur:
            return sections, False
        out = dict(sections)
        out["executive"] = kept
        return out, True

    updated, changed = edit(parse(row.sections))
    if not changed:
        return
    bind.execute(text(
        "UPDATE report_branding_templates SET sections=:s, updated_at=:now "
        "WHERE id=:id"),
        {"s": json.dumps(updated, sort_keys=True), "now": datetime.utcnow(),
         "id": str(row.id)})
    if "settings" in tables:
        existing = bind.execute(text(
            "SELECT value FROM settings WHERE key='branding_sections'")).fetchone()
        if existing is not None:
            m_up, m_ch = edit(parse(existing.value))
            if m_ch:
                bind.execute(text(
                    "UPDATE settings SET value=:v WHERE key='branding_sections'"),
                    {"v": json.dumps(m_up, sort_keys=True)})


def upgrade():
    bind = op.get_bind()
    existing = set(sa.inspect(bind).get_table_names())
    if "netbox_sync_runs" not in existing:
        op.create_table(
            "netbox_sync_runs",
            sa.Column("id", sa.Uuid(), primary_key=True),
            sa.Column("mode", sa.String(20), nullable=False, server_default="review"),
            sa.Column("status", sa.String(20), nullable=False, server_default="dry_run"),
            sa.Column("diff_hash", sa.String(64), nullable=True),
            sa.Column("config_snapshot", sa.JSON(), nullable=True),
            sa.Column("counts", sa.JSON(), nullable=True),
            sa.Column("actor_id", sa.Uuid(), sa.ForeignKey(
                "users.id", ondelete="SET NULL"), nullable=True),
            sa.Column("error", sa.Text(), nullable=True),
            sa.Column("created_at", sa.DateTime(), nullable=False),
            sa.Column("applied_at", sa.DateTime(), nullable=True),
            sa.Column("ended_at", sa.DateTime(), nullable=True))
        op.create_index("ix_netbox_sync_runs_status", "netbox_sync_runs", ["status"])
        op.create_index("ix_netbox_sync_runs_diff_hash", "netbox_sync_runs", ["diff_hash"])
        op.create_index("ix_netbox_sync_runs_created_at", "netbox_sync_runs", ["created_at"])
    if "netbox_sync_items" not in existing:
        op.create_table(
            "netbox_sync_items",
            sa.Column("id", sa.Uuid(), primary_key=True),
            sa.Column("run_id", sa.Uuid(), sa.ForeignKey(
                "netbox_sync_runs.id", ondelete="CASCADE"), nullable=True),
            sa.Column("queue_key", sa.String(500), nullable=True),
            sa.Column("object_type", sa.String(50), nullable=False),
            sa.Column("mosnic_key", sa.String(500), nullable=False),
            sa.Column("device_id", sa.Uuid(), sa.ForeignKey(
                "devices.id", ondelete="SET NULL"), nullable=True),
            sa.Column("action", sa.String(20), nullable=False),
            sa.Column("status", sa.String(20), nullable=False, server_default="planned"),
            sa.Column("name", sa.String(500), nullable=True),
            sa.Column("reason", sa.Text(), nullable=True),
            sa.Column("reason_code", sa.String(100), nullable=True),
            sa.Column("actions", sa.JSON(), nullable=True),
            sa.Column("candidates", sa.JSON(), nullable=True),
            sa.Column("evidence", sa.JSON(), nullable=True),
            sa.Column("payload", sa.JSON(), nullable=True),
            sa.Column("field_changes", sa.JSON(), nullable=True),
            sa.Column("netbox_id", sa.Integer(), nullable=True),
            sa.Column("resolution", sa.JSON(), nullable=True),
            sa.Column("resolved_by", sa.Uuid(), sa.ForeignKey(
                "users.id", ondelete="SET NULL"), nullable=True),
            sa.Column("resolved_at", sa.DateTime(), nullable=True),
            sa.Column("created_at", sa.DateTime(), nullable=False),
            sa.Column("updated_at", sa.DateTime(), nullable=False),
            sa.UniqueConstraint("queue_key",
                                name="uq_netbox_sync_items_queue_key"))
        for col in ("run_id", "object_type", "mosnic_key", "device_id",
                    "action", "status", "reason_code"):
            op.create_index(f"ix_netbox_sync_items_{col}",
                            "netbox_sync_items", [col])
    if "netbox_object_links" not in existing:
        op.create_table(
            "netbox_object_links",
            sa.Column("id", sa.Uuid(), primary_key=True),
            sa.Column("profile_key", sa.String(500), nullable=False),
            sa.Column("object_type", sa.String(50), nullable=False),
            sa.Column("mosnic_key", sa.String(500), nullable=False),
            sa.Column("device_id", sa.Uuid(), sa.ForeignKey(
                "devices.id", ondelete="SET NULL"), nullable=True),
            sa.Column("netbox_id", sa.Integer(), nullable=False),
            sa.Column("last_hash", sa.String(64), nullable=True),
            sa.Column("managed", sa.JSON(), nullable=True),
            sa.Column("created_at", sa.DateTime(), nullable=False),
            sa.Column("updated_at", sa.DateTime(), nullable=False),
            sa.Column("last_seen_at", sa.DateTime(), nullable=False),
            sa.UniqueConstraint(
                "profile_key", "object_type", "mosnic_key",
                name="uq_netbox_object_links_profile_type_key"))
        for col in ("profile_key", "object_type", "mosnic_key", "device_id"):
            op.create_index(f"ix_netbox_object_links_{col}",
                            "netbox_object_links", [col])
    if "netbox_mapping_rules" not in existing:
        op.create_table(
            "netbox_mapping_rules",
            sa.Column("id", sa.Uuid(), primary_key=True),
            sa.Column("kind", sa.String(20), nullable=False),
            sa.Column("match_type", sa.String(30), nullable=False),
            sa.Column("pattern", sa.String(500), nullable=False),
            sa.Column("target_name", sa.String(255), nullable=False),
            sa.Column("target_slug", sa.String(255), nullable=False),
            sa.Column("priority", sa.Integer(), nullable=False, server_default="100"),
            sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
            sa.Column("created_by", sa.Uuid(), sa.ForeignKey(
                "users.id", ondelete="SET NULL"), nullable=True),
            sa.Column("created_at", sa.DateTime(), nullable=False),
            sa.Column("updated_at", sa.DateTime(), nullable=False))
        op.create_index("ix_netbox_mapping_rules_kind",
                        "netbox_mapping_rules", ["kind"])
    _edit_roles(bind, True)
    _edit_default_executive(bind, True)


def downgrade():
    bind = op.get_bind()
    _edit_roles(bind, False)
    _edit_default_executive(bind, False)
    existing = set(sa.inspect(bind).get_table_names())
    for table in ("netbox_mapping_rules", "netbox_object_links",
                  "netbox_sync_items", "netbox_sync_runs"):
        if table in existing:
            op.drop_table(table)
