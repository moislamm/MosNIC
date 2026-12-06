"""1.26.0 report branding templates: one table + Report.template_id.

Revision ID: 0037
Revises: 0036 (single head — verified free at build time)

What it adds (report-branding-templates-brief.md §2/§3):
1. `report_branding_templates` — one row per report look: name
   (unique), org_name, header_text, footer_text, accent_color,
   sections (JSON text, same shape as branding_sections), logo_path
   (the stored logo filename, "" when none), is_default (exactly one
   row true), created_by, created_at, updated_at.
2. `reports.template_id` — UUID FK to the table, nullable. A report
   keeps its template even when the template is later edited.
3. Seed: one Default row, copied verbatim from the six branding_*
   settings keys as they stand at migration time (MosNIC / "" /
   "MosNIC network report" / #1f2937 / {} / no logo when the keys
   are absent). The current logo file, when one exists, is COPIED
   (not moved) into the Default template's folder.
4. Backfill: every existing report gets template_id = the Default
   row — they were all generated with today's single branding, so
   the Default is the honest record of what they used.

The six branding_* settings keys are NOT deleted: they stay as the
mirror of the Default row (the API writes both on every Default
edit), so GET /branding and every existing consumer keep working.

No RBAC change in v1 (settings.edit gates template create/edit/
delete; reports.generate gates using one) — the catalogue stays
at 137 keys.

Data moves: the Default seed + the report backfill only.

Downgrade: drops the column and the table (the copied logo file is
left on disk — a file, not a row — and is harmless).
"""
revision = "0037"
down_revision = "0036"

import json
import os
import shutil
import uuid
from datetime import datetime

import sqlalchemy as sa
from alembic import op
from sqlalchemy import text

BRANDING_DEFAULTS = {
    "branding_org_name": "MosNIC",
    "branding_header_text": "",
    "branding_footer_text": "MosNIC network report",
    "branding_accent_color": "#1f2937",
    "branding_sections": "{}",
    "branding_logo": "",
}


def upgrade():
    op.create_table(
        "report_branding_templates",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("name", sa.String(100), nullable=False, unique=True),
        sa.Column("org_name", sa.String(100), nullable=False,
                  server_default="MosNIC"),
        sa.Column("header_text", sa.String(500), nullable=False,
                  server_default=""),
        sa.Column("footer_text", sa.String(500), nullable=False,
                  server_default="MosNIC network report"),
        sa.Column("accent_color", sa.String(7), nullable=False,
                  server_default="#1f2937"),
        sa.Column("sections", sa.Text(), nullable=False,
                  server_default="{}"),
        sa.Column("logo_path", sa.String(500), nullable=True),
        sa.Column("is_default", sa.Boolean(), nullable=False,
                  server_default=sa.false()),
        sa.Column("created_by", sa.Uuid(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
    )
    op.add_column("reports", sa.Column(
        "template_id", sa.Uuid(), nullable=True))
    op.create_foreign_key(
        "fk_reports_template_id", "reports", "report_branding_templates",
        ["template_id"], ["id"])

    # Seed the Default from the live settings keys (or the stock
    # defaults when a key is absent — a fresh install has none).
    bind = op.get_bind()
    stored = {}
    try:
        rows = list(bind.execute(text(
            "SELECT key, value FROM settings "
            "WHERE key LIKE 'branding_%'")))
        stored = {k: v for k, v in rows}
    except Exception:
        stored = {}
    merged = dict(BRANDING_DEFAULTS)
    merged.update({k: v for k, v in stored.items()
                   if k in BRANDING_DEFAULTS and v is not None})
    # The sections value must be valid JSON; a corrupt row falls
    # back to the empty default rather than failing the migration.
    try:
        sections = json.loads(merged["branding_sections"] or "{}")
        if not isinstance(sections, dict):
            sections = {}
    except ValueError:
        sections = {}
    default_id = uuid.uuid4()
    now = datetime.utcnow()
    logo_name = (merged["branding_logo"] or "").strip()
    # Copy the current logo file into the Default template's folder
    # (best-effort: a missing file or an unwritable volume never
    # fails the migration — the Default simply has no logo then).
    logo_path = None
    if logo_name:
        try:
            reports_dir = os.environ.get("REPORTS_DIR") or "/app/reports"
            src = os.path.join(reports_dir, "branding", logo_name)
            dest_dir = os.path.join(reports_dir, "branding", "templates",
                                    str(default_id))
            if os.path.exists(src):
                os.makedirs(dest_dir, exist_ok=True)
                shutil.copyfile(src, os.path.join(dest_dir, logo_name))
                logo_path = logo_name
        except Exception:
            logo_path = None
    bind.execute(text(
        "INSERT INTO report_branding_templates "
        "(id, name, org_name, header_text, footer_text, accent_color, "
        " sections, logo_path, is_default, created_by, created_at, "
        " updated_at) VALUES "
        "(:id, 'Default', :org, :header, :footer, :accent, :sections, "
        " :logo, true, NULL, :now, :now)"),
        {"id": str(default_id), "org": merged["branding_org_name"],
         "header": merged["branding_header_text"],
         "footer": merged["branding_footer_text"],
         "accent": merged["branding_accent_color"],
         "sections": json.dumps(sections, sort_keys=True),
         "logo": logo_path, "now": now})
    # Every existing report was generated with today's single
    # branding — the Default is what it used.
    bind.execute(text(
        "UPDATE reports SET template_id = :tid "
        "WHERE template_id IS NULL"),
        {"tid": str(default_id)})


def downgrade():
    op.drop_constraint("fk_reports_template_id", "reports",
                       type_="foreignkey")
    op.drop_column("reports", "template_id")
    op.drop_table("report_branding_templates")
