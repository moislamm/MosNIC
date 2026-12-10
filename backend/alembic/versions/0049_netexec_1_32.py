"""1.32.0 NetExec engine (netexec-brief.md).

Revision ID: 0049
Revises: 0048 (single head)

What it adds:
1. Run/result table pair for the netexec table engine (the
   _make_engine_models shape, 0027 pattern): netexec_runs /
   netexec_results. Plain VARCHAR/JSON/Boolean/DateTime only —
   NEVER a Postgres ENUM (the 0002 trap). No credential column:
   a typed-in credential is transient (Celery task arg only) and
   a saved set lives in engine_credentials (kind 'netexec').
2. RBAC backfill for the 10 new keys (7 uniform netexec.* + 3 tier
   keys pentest.netexec.check/prove/full; 219 -> 229): junior gains
   netexec.view + pentest.netexec.check only; senior/manager/
   superadmin gain all 10. Appended to already-seeded built-in
   roles only — custom roles are untouched, and the DB role rows
   themselves carry the keys (the 1.30.5 lesson: catalogue-only
   keys grant nothing).
3. Appends "netexec_summary" to the Default branding template's
   executive section list (+ its branding_sections settings
   mirror), the 0045 append-only pattern, so a default executive
   report carries the NetExec counts block. No-op when there is
   no Default row yet.

Downgrade: drops the two tables, strips the 10 keys from every
role, deletes saved credential sets of kind 'netexec' only (never
the whole vault), and strips netexec_summary from the Default
executive list + mirror. Per-engine removal: no other engine's
tables, keys or credentials are touched.
"""
revision = "0049"
down_revision = "0048"

import json
from datetime import datetime

import sqlalchemy as sa
from alembic import op
from sqlalchemy import text

ACTIONS = ("view", "run", "cancel", "import", "export", "archive", "delete")
ALL_NEW_KEYS = [f"netexec.{a}" for a in ACTIONS] + [
    "pentest.netexec.check", "pentest.netexec.prove",
    "pentest.netexec.full"]
JUNIOR_KEYS = ["netexec.view", "pentest.netexec.check"]


def _new_keys_for_role(name: str) -> list[str]:
    if name == "junior":
        return list(JUNIOR_KEYS)
    if name in ("senior", "manager", "superadmin"):
        return list(ALL_NEW_KEYS)
    return []


def _create_run_result_tables():
    run_table, result_table = "netexec_runs", "netexec_results"
    # Idempotent: a DB snapshot restore does not drop tables created
    # after the snapshot, so a redeploy after a failed upgrade can
    # meet these tables already present with alembic at 0048.
    existing = set(sa.inspect(op.get_bind()).get_table_names())
    if run_table in existing and result_table in existing:
        return
    op.create_table(
        run_table,
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("target", sa.Text(), nullable=False),
        sa.Column("options", sa.JSON(), nullable=False,
                  server_default="{}"),
        sa.Column("status", sa.String(20), nullable=False,
                  server_default="pending"),
        sa.Column("stage", sa.String(100), nullable=True),
        sa.Column("progress_note", sa.Text(), nullable=True),
        sa.Column("celery_task_id", sa.String(255), nullable=True),
        sa.Column("raw_output_path", sa.String(500), nullable=True),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("emails_found", sa.Integer(), nullable=False,
                  server_default="0"),
        sa.Column("hosts_found", sa.Integer(), nullable=False,
                  server_default="0"),
        sa.Column("ips_found", sa.Integer(), nullable=False,
                  server_default="0"),
        sa.Column("results_count", sa.Integer(), nullable=False,
                  server_default="0"),
        sa.Column("created_by", sa.Uuid(), nullable=True),
        sa.Column("started_at", sa.DateTime(), nullable=True),
        sa.Column("ended_at", sa.DateTime(), nullable=True),
        sa.Column("elapsed_seconds", sa.Float(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("archived", sa.Boolean(), nullable=False,
                  server_default=sa.false()),
        sa.Column("archived_at", sa.DateTime(), nullable=True),
    )
    op.create_index(f"ix_{run_table}_status", run_table, ["status"])
    op.create_index(f"ix_{run_table}_created_at", run_table,
                    ["created_at"])
    op.create_table(
        result_table,
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("run_id", sa.Uuid(),
                  sa.ForeignKey(f"{run_table}.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("kind", sa.String(20), nullable=False),
        sa.Column("value", sa.String(500), nullable=False),
        sa.Column("source", sa.String(100), nullable=True),
        sa.Column("extra", sa.JSON(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.UniqueConstraint("run_id", "kind", "value", "source",
                            name=f"uq_{result_table}_run_kind_value_source"),
    )
    op.create_index(f"ix_{result_table}_run_id", result_table, ["run_id"])
    op.create_index(f"ix_{result_table}_kind", result_table, ["kind"])
    op.create_index(f"ix_{result_table}_value", result_table, ["value"])
    op.create_index(f"ix_{result_table}_source", result_table, ["source"])


def _parse_sections(raw):
    try:
        parsed = json.loads(raw or "{}")
    except ValueError:
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _edit_default_executive(bind, *, add: bool):
    """Append (upgrade) or strip (downgrade) netexec_summary in the
    Default template's executive list + branding_sections mirror.
    The 0045 pattern; a missing table/row is a no-op."""
    insp = sa.inspect(bind)
    tables = insp.get_table_names()
    if "report_branding_templates" not in tables:
        return
    rows = list(bind.execute(text(
        "SELECT id, name, is_default, sections "
        "FROM report_branding_templates")))
    row = next((r for r in rows if r.is_default), None) or \
        next((r for r in rows if r.name == "Default"), None)
    if row is None:
        return

    def _edit(sections):
        current = sections.get("executive")
        if not isinstance(current, list):
            current = []
        if add:
            if "netexec_summary" in current:
                return sections, False
            updated = dict(sections)
            updated["executive"] = list(current) + ["netexec_summary"]
            return updated, True
        kept = [s for s in current if s != "netexec_summary"]
        if kept == current:
            return sections, False
        updated = dict(sections)
        updated["executive"] = kept
        return updated, True

    updated, changed = _edit(_parse_sections(row.sections))
    if not changed:
        return
    bind.execute(text(
        "UPDATE report_branding_templates SET sections = :sections, "
        "updated_at = :now WHERE id = :id"),
        {"sections": json.dumps(updated, sort_keys=True),
         "now": datetime.utcnow(), "id": str(row.id)})
    if "settings" in tables:
        existing = bind.execute(text(
            "SELECT value FROM settings WHERE key = 'branding_sections'")
        ).fetchone()
        if existing is not None:
            m_updated, m_changed = _edit(_parse_sections(existing.value))
            if m_changed:
                bind.execute(text(
                    "UPDATE settings SET value = :value "
                    "WHERE key = 'branding_sections'"),
                    {"value": json.dumps(m_updated, sort_keys=True)})


def upgrade():
    _create_run_result_tables()
    # RBAC backfill for already-seeded built-in roles (0027/0048
    # pattern — merge only missing keys; custom roles untouched).
    bind = op.get_bind()
    rows = list(bind.execute(text("SELECT id, name, permissions FROM roles")))
    for row_id, name, permissions in rows:
        if name not in ("junior", "senior", "manager", "superadmin"):
            continue
        try:
            perms = json.loads(permissions) if isinstance(permissions, str) \
                else list(permissions or [])
        except (ValueError, TypeError):
            perms = []
        wanted = _new_keys_for_role(name)
        merged = list(dict.fromkeys(
            list(perms) + [k for k in wanted if k not in perms]))
        if merged != list(perms):
            bind.execute(
                text("UPDATE roles SET permissions = :perms WHERE id = :id"),
                {"perms": json.dumps(merged), "id": str(row_id)},
            )
    _edit_default_executive(bind, add=True)


def downgrade():
    bind = op.get_bind()
    # Strip the 10 keys from every role (0027 pattern).
    rows = list(bind.execute(text("SELECT id, permissions FROM roles")))
    for row_id, permissions in rows:
        try:
            perms = json.loads(permissions) if isinstance(permissions, str) \
                else list(permissions or [])
        except (ValueError, TypeError):
            continue
        stripped = [p for p in perms if p not in ALL_NEW_KEYS]
        if stripped != list(perms):
            bind.execute(
                text("UPDATE roles SET permissions = :perms WHERE id = :id"),
                {"perms": json.dumps(stripped), "id": str(row_id)},
            )
    # Saved NetExec credential sets go with the engine — by kind
    # only, never the whole vault (brief §11).
    insp = sa.inspect(bind)
    if "engine_credentials" in insp.get_table_names():
        bind.execute(text(
            "DELETE FROM engine_credentials WHERE kind = 'netexec'"))
    _edit_default_executive(bind, add=False)
    op.drop_index("ix_netexec_results_source", table_name="netexec_results")
    op.drop_index("ix_netexec_results_value", table_name="netexec_results")
    op.drop_index("ix_netexec_results_kind", table_name="netexec_results")
    op.drop_index("ix_netexec_results_run_id", table_name="netexec_results")
    op.drop_table("netexec_results")
    op.drop_index("ix_netexec_runs_created_at", table_name="netexec_runs")
    op.drop_index("ix_netexec_runs_status", table_name="netexec_runs")
    op.drop_table("netexec_runs")
