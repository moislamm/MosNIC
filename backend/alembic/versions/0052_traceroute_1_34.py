"""1.34.0 Traceroute engine.

Revision ID: 0052
Revises: 0051

Creates traceroute_runs/traceroute_hops and backfills 8 RBAC keys
(240 -> 248): junior view+run, senior +public/cancel/import/export/
archive, manager/superadmin all. Custom roles untouched.
"""
revision = "0052"
down_revision = "0051"

import json
from datetime import datetime
import sqlalchemy as sa
from alembic import op
from sqlalchemy import text

ALL_KEYS = ["traceroute.view", "traceroute.run", "traceroute.run.public",
            "traceroute.cancel", "traceroute.import", "traceroute.export",
            "traceroute.archive", "traceroute.delete"]
ROLE_KEYS = {
    "junior": ["traceroute.view", "traceroute.run"],
    "senior": [k for k in ALL_KEYS if k != "traceroute.delete"],
    "manager": ALL_KEYS,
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
            if "traceroute_summary" in cur:
                return sections, False
            out = dict(sections); out["executive"] = cur + ["traceroute_summary"]
            return out, True
        kept = [s for s in cur if s != "traceroute_summary"]
        if kept == cur:
            return sections, False
        out = dict(sections); out["executive"] = kept
        return out, True
    updated, changed = edit(parse(row.sections))
    if not changed:
        return
    bind.execute(text(
        "UPDATE report_branding_templates SET sections=:s, updated_at=:now WHERE id=:id"),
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
    if "traceroute_runs" not in existing:
        op.create_table(
            "traceroute_runs",
            sa.Column("id", sa.Uuid(), primary_key=True),
            sa.Column("target", sa.Text(), nullable=False),
            sa.Column("options", sa.JSON(), nullable=False, server_default="{}"),
            sa.Column("status", sa.String(20), nullable=False, server_default="pending"),
            sa.Column("stage", sa.String(100), nullable=True),
            sa.Column("progress_note", sa.Text(), nullable=True),
            sa.Column("celery_task_id", sa.String(255), nullable=True),
            sa.Column("raw_output_path", sa.String(500), nullable=True),
            sa.Column("error", sa.Text(), nullable=True),
            sa.Column("emails_found", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("hosts_found", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("ips_found", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("results_count", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("created_by", sa.Uuid(), nullable=True),
            sa.Column("started_at", sa.DateTime(), nullable=True),
            sa.Column("ended_at", sa.DateTime(), nullable=True),
            sa.Column("elapsed_seconds", sa.Float(), nullable=True),
            sa.Column("created_at", sa.DateTime(), nullable=False),
            sa.Column("archived", sa.Boolean(), nullable=False, server_default=sa.false()),
            sa.Column("archived_at", sa.DateTime(), nullable=True))
        op.create_index("ix_traceroute_runs_status", "traceroute_runs", ["status"])
        op.create_index("ix_traceroute_runs_created_at", "traceroute_runs", ["created_at"])
    if "traceroute_hops" not in existing:
        op.create_table(
            "traceroute_hops",
            sa.Column("id", sa.Uuid(), primary_key=True),
            sa.Column("run_id", sa.Uuid(), sa.ForeignKey(
                "traceroute_runs.id", ondelete="CASCADE"), nullable=False),
            sa.Column("kind", sa.String(20), nullable=False),
            sa.Column("value", sa.String(500), nullable=False),
            sa.Column("source", sa.String(100), nullable=True),
            sa.Column("extra", sa.JSON(), nullable=True),
            sa.Column("created_at", sa.DateTime(), nullable=False),
            sa.UniqueConstraint("run_id", "kind", "value", "source",
                                name="uq_traceroute_hops_run_kind_value_source"))
        for col in ("run_id", "kind", "value", "source"):
            op.create_index(f"ix_traceroute_hops_{col}", "traceroute_hops", [col])
    _edit_roles(bind, True)
    _edit_default_executive(bind, True)


def downgrade():
    bind = op.get_bind()
    _edit_roles(bind, False)
    _edit_default_executive(bind, False)
    existing = set(sa.inspect(bind).get_table_names())
    if "traceroute_hops" in existing:
        op.drop_table("traceroute_hops")
    if "traceroute_runs" in existing:
        op.drop_table("traceroute_runs")
