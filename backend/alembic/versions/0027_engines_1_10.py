"""1.10.0 engines: run+result tables for the seven table-engines,
masscan/zmap columns on scans, and RBAC backfill for the 63 new keys.

Revision ID: 0027
Revises: 0026 (single head)

What it adds:
1. Seven run+result table pairs (harvester, amass, whatweb, nikto,
   gobuster, ffuf, snmp) — plain VARCHAR/JSON/Boolean/DateTime only,
   NEVER a Postgres ENUM (the 0002 trap). Status is a plain
   String(20) holding ScanStatus values. Results carry a
   (run_id, kind, value, source) unique constraint and an `extra`
   JSON column for engine-specific detail.
2. `scans.masscan_rate` (Float, nullable), `scans.masscan_banners`
   (Boolean, default False), `scans.masscan_output` (Text, nullable)
   — masscan and ZMap reuse the scans table (scan_type is already a
   plain String(50), so no enum change is needed).
3. RBAC backfill: the 63 new `<engine>.<action>` keys are appended
   to the existing built-in roles' permissions JSON following the
   harvester-brief tier pattern (junior: `<engine>.view` only;
   senior/manager: all seven keys per engine; superadmin: all keys).
   ensure_builtin_roles() never overwrites existing roles, so this
   backfill is the only way already-seeded roles gain the keys.
   Custom roles are untouched.

Data moves: none (new tables only; the role backfill only appends
keys that did not exist before).
"""
revision = "0027"
down_revision = "0026"

import json

import sqlalchemy as sa
from alembic import op
from sqlalchemy import text

# slug -> (run table, result table)
TABLE_ENGINES = (
    ("harvester", "harvester_runs", "harvester_results"),
    ("amass", "amass_runs", "amass_subdomains"),
    ("whatweb", "whatweb_runs", "whatweb_results"),
    ("nikto", "nikto_runs", "nikto_results"),
    ("gobuster", "gobuster_runs", "gobuster_results"),
    ("ffuf", "ffuf_runs", "ffuf_results"),
    ("snmp", "snmp_runs", "snmp_results"),
)

ACTIONS = ("view", "run", "cancel", "import", "export", "archive", "delete")
ENGINES = ("harvester", "masscan", "amass", "whatweb", "nikto",
           "gobuster", "ffuf", "snmp", "zmap")


def _new_keys_for_role(role_name: str) -> list[str]:
    """The 1.10.0 keys a built-in role gains (harvester-brief tiers)."""
    keys: list[str] = []
    for slug in ENGINES:
        if role_name == "junior":
            keys.append(f"{slug}.view")
        elif role_name in ("senior", "manager", "superadmin"):
            keys.extend(f"{slug}.{a}" for a in ACTIONS)
    return keys


def upgrade():
    for _slug, run_table, result_table in TABLE_ENGINES:
        op.create_table(
            run_table,
            sa.Column("id", sa.Uuid(), primary_key=True),
            sa.Column("target", sa.String(500), nullable=False),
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
            sa.Column("archived_at", sa.DateTime(), nullable=True),
        )
        op.create_index(f"ix_{run_table}_status", run_table, ["status"])
        op.create_index(f"ix_{run_table}_created_at", run_table, ["created_at"])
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
    op.add_column("scans", sa.Column("masscan_rate", sa.Float(), nullable=True))
    op.add_column("scans", sa.Column("masscan_banners", sa.Boolean(), nullable=False,
                                      server_default=sa.false()))
    op.add_column("scans", sa.Column("masscan_output", sa.Text(), nullable=True))
    # RBAC backfill for already-seeded built-in roles.
    bind = op.get_bind()
    rows = list(bind.execute(text("SELECT id, name, permissions FROM roles")))
    for row_id, name, permissions in rows:
        if name not in ("junior", "senior", "manager", "superadmin"):
            continue
        try:
            perms = json.loads(permissions) if isinstance(permissions, str) else list(permissions or [])
        except (ValueError, TypeError):
            perms = []
        wanted = _new_keys_for_role(name)
        merged = list(dict.fromkeys(list(perms) + [k for k in wanted if k not in perms]))
        if merged != list(perms):
            bind.execute(
                text("UPDATE roles SET permissions = :perms WHERE id = :id"),
                {"perms": json.dumps(merged), "id": str(row_id)},
            )


def downgrade():
    # Strip the 1.10.0 keys from every role's permissions JSON.
    bind = op.get_bind()
    all_new = {f"{slug}.{a}" for slug in ENGINES for a in ACTIONS}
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
    op.drop_column("scans", "masscan_output")
    op.drop_column("scans", "masscan_banners")
    op.drop_column("scans", "masscan_rate")
    for _slug, run_table, result_table in reversed(TABLE_ENGINES):
        op.drop_index(f"ix_{result_table}_source", table_name=result_table)
        op.drop_index(f"ix_{result_table}_value", table_name=result_table)
        op.drop_index(f"ix_{result_table}_kind", table_name=result_table)
        op.drop_index(f"ix_{result_table}_run_id", table_name=result_table)
        op.drop_table(result_table)
        op.drop_index(f"ix_{run_table}_created_at", table_name=run_table)
        op.drop_index(f"ix_{run_table}_status", table_name=run_table)
        op.drop_table(run_table)
