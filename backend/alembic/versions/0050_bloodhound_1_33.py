"""1.33.0 BloodHound CE engine (bloodhound-brief.md).

Revision ID: 0050
Revises: 0049 (single head)

What it adds:
1. Run/result table pair for the bloodhound table engine (the
   _make_engine_models shape, 0027 pattern): bloodhound_runs /
   bloodhound_results. Plain VARCHAR/JSON/Boolean/DateTime only —
   NEVER a Postgres ENUM (the 0002 trap). No credential column:
   a typed-in credential is transient (Celery task arg only) and
   a saved set lives in engine_credentials (kind 'bloodhound').
   The graph itself lives in Neo4j + the CE app database (compose
   services mosnic-bloodhound-graph / mosnic-bloodhound-db) — this
   migration creates no graph tables.
2. bloodhound_domains: one row per AD domain MosNIC may collect
   (domain unique, DC host/IP, scope/schedule defaults, optional
   saved credential set, last collect facts).
3. RBAC backfill for the 10 new keys (7 uniform bloodhound.* +
   bloodhound.collect.scoped / collect.full / query.sensitive;
   229 -> 239): junior gains bloodhound.view only; senior/manager/
   superadmin gain all 10. Appended to already-seeded built-in
   roles only — custom roles are untouched.
4. Appends "bloodhound_summary" to the Default branding template's
   executive section list (+ its branding_sections settings
   mirror), the 0045 append-only pattern, so a default executive
   report carries the BloodHound counts block (counts only — never
   a name or a path). No-op when there is no Default row yet.

Downgrade: drops the three tables, strips the 10 keys from every
role, deletes saved credential sets of kind 'bloodhound' only
(never the whole vault), and strips bloodhound_summary from the
Default executive list + mirror. Per-engine removal: no other
engine's tables, keys or credentials are touched. The Neo4j/CE
volumes are NOT touched by downgrade — purging the graph is a
separate confirmed action (brief §11).
"""
revision = "0050"
down_revision = "0049"

import json
from datetime import datetime

import sqlalchemy as sa
from alembic import op
from sqlalchemy import text

ACTIONS = ("view", "run", "cancel", "import", "export", "archive", "delete")
ALL_NEW_KEYS = [f"bloodhound.{a}" for a in ACTIONS] + [
    "bloodhound.collect.scoped", "bloodhound.collect.full",
    "bloodhound.query.sensitive"]
JUNIOR_KEYS = ["bloodhound.view"]


def _new_keys_for_role(name: str) -> list[str]:
    if name == "junior":
        return list(JUNIOR_KEYS)
    if name in ("senior", "manager", "superadmin"):
        return list(ALL_NEW_KEYS)
    return []


def _create_tables():
    # Idempotent: a DB snapshot restore does not drop tables created
    # after the snapshot, so a redeploy after a failed upgrade can
    # meet these tables already present with alembic at 0049.
    existing = set(sa.inspect(op.get_bind()).get_table_names())
    if "bloodhound_runs" not in existing:
        op.create_table(
            "bloodhound_runs",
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
        op.create_index("ix_bloodhound_runs_status",
                        "bloodhound_runs", ["status"])
        op.create_index("ix_bloodhound_runs_created_at",
                        "bloodhound_runs", ["created_at"])
    if "bloodhound_results" not in existing:
        op.create_table(
            "bloodhound_results",
            sa.Column("id", sa.Uuid(), primary_key=True),
            sa.Column("run_id", sa.Uuid(),
                      sa.ForeignKey("bloodhound_runs.id",
                                    ondelete="CASCADE"),
                      nullable=False),
            sa.Column("kind", sa.String(20), nullable=False),
            sa.Column("value", sa.String(500), nullable=False),
            sa.Column("source", sa.String(100), nullable=True),
            sa.Column("extra", sa.JSON(), nullable=True),
            sa.Column("created_at", sa.DateTime(), nullable=False),
            sa.UniqueConstraint(
                "run_id", "kind", "value", "source",
                name="uq_bloodhound_results_run_kind_value_source"),
        )
        op.create_index("ix_bloodhound_results_run_id",
                        "bloodhound_results", ["run_id"])
        op.create_index("ix_bloodhound_results_kind",
                        "bloodhound_results", ["kind"])
        op.create_index("ix_bloodhound_results_value",
                        "bloodhound_results", ["value"])
        op.create_index("ix_bloodhound_results_source",
                        "bloodhound_results", ["source"])
    if "bloodhound_domains" not in existing:
        op.create_table(
            "bloodhound_domains",
            sa.Column("id", sa.Uuid(), primary_key=True),
            sa.Column("domain", sa.String(255), nullable=False,
                      unique=True),
            sa.Column("dc_host", sa.String(255), nullable=True),
            sa.Column("dc_ip", sa.String(45), nullable=True),
            sa.Column("scope_default", sa.String(20), nullable=False,
                      server_default="dc_only"),
            sa.Column("schedule", sa.String(20), nullable=False,
                      server_default="off"),
            sa.Column("credential_set_id", sa.Uuid(),
                      sa.ForeignKey("engine_credentials.id"),
                      nullable=True),
            sa.Column("last_collect_at", sa.DateTime(), nullable=True),
            sa.Column("last_object_count", sa.Integer(), nullable=False,
                      server_default="0"),
            sa.Column("created_by", sa.Uuid(), nullable=True),
            sa.Column("created_at", sa.DateTime(), nullable=False),
        )
        op.create_index("ix_bloodhound_domains_domain",
                        "bloodhound_domains", ["domain"])


def _parse_sections(raw):
    try:
        parsed = json.loads(raw or "{}")
    except ValueError:
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _edit_default_executive(bind, *, add: bool):
    """Append (upgrade) or strip (downgrade) bloodhound_summary in
    the Default template's executive list + branding_sections
    mirror. The 0045 pattern; a missing table/row is a no-op."""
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
            if "bloodhound_summary" in current:
                return sections, False
            updated = dict(sections)
            updated["executive"] = list(current) + ["bloodhound_summary"]
            return updated, True
        kept = [s for s in current if s != "bloodhound_summary"]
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
    _create_tables()
    # RBAC backfill for already-seeded built-in roles (0027/0049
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
    # Saved BloodHound credential sets go with the engine — by kind
    # only, never the whole vault (brief §11). Domains referencing
    # them go first (FK), with the domains table itself.
    insp = sa.inspect(bind)
    tables = insp.get_table_names()
    if "bloodhound_domains" in tables:
        op.drop_index("ix_bloodhound_domains_domain",
                      table_name="bloodhound_domains")
        op.drop_table("bloodhound_domains")
    if "engine_credentials" in tables:
        bind.execute(text(
            "DELETE FROM engine_credentials WHERE kind = 'bloodhound'"))
    _edit_default_executive(bind, add=False)
    op.drop_index("ix_bloodhound_results_source",
                  table_name="bloodhound_results")
    op.drop_index("ix_bloodhound_results_value",
                  table_name="bloodhound_results")
    op.drop_index("ix_bloodhound_results_kind",
                  table_name="bloodhound_results")
    op.drop_index("ix_bloodhound_results_run_id",
                  table_name="bloodhound_results")
    op.drop_table("bloodhound_results")
    op.drop_index("ix_bloodhound_runs_created_at",
                  table_name="bloodhound_runs")
    op.drop_index("ix_bloodhound_runs_status",
                  table_name="bloodhound_runs")
    op.drop_table("bloodhound_runs")
