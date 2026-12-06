"""1.28.0 authenticated deep scan — SSH collector (brief §6).

Revision ID: 0039
Revises: 0038 (single head — verified free at build time)

What it adds:
1. Run/result table pair for the ssh table engine (the
   _make_engine_models shape, 0027/0034/0038 pattern):
   ssh_runs / ssh_results.
2. Device.wmi_os_build (String(255), nullable) — the Windows build
   number the WMI runner already collects (brief Q3=yes), promoted
   to a column so the matching engine can judge Windows patch
   state.
3. RBAC backfill for the 7 ssh.* keys ONLY (the 0038 precedent):
   junior gets ssh.view; senior gets ssh.run/cancel/import/export/
   archive; delete is superadmin-only for discovery methods
   (the 0038 wmi precedent — NOT the standard senior-delete engine
   tier). Custom roles untouched. The 8th key in the brief's §6
   table, patch.view, is backfilled by the parallel matching-engine
   migration, NOT here — do not add it to this file.

Downgrade: strips the 7 ssh.* keys from every role, drops the
ssh tables and the wmi_os_build column. The downgrade target is
0038.
"""
revision = "0039"
down_revision = "0038"

import json

import sqlalchemy as sa
from alembic import op
from sqlalchemy import text

TABLE_ENGINES = (
    ("ssh", "ssh_runs", "ssh_results"),
)

ACTIONS = ("view", "run", "cancel", "import", "export", "archive", "delete")

ALL_NEW_KEYS = [f"ssh.{a}" for a in ACTIONS]


def _new_keys_for_role(name: str) -> list[str]:
    if name == "junior":
        return ["ssh.view"]
    if name == "senior":
        return [f"ssh.{a}" for a in
                ("run", "cancel", "import", "export", "archive")]
    if name == "manager":
        return []
    if name == "superadmin":
        return list(ALL_NEW_KEYS)
    return []


def _create_run_result_tables():
    for _slug, run_table, result_table in TABLE_ENGINES:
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


def upgrade():
    _create_run_result_tables()

    op.add_column("devices", sa.Column("wmi_os_build", sa.String(255),
                                       nullable=True))

    # --- RBAC backfill for already-seeded built-in roles (0034/0038
    # pattern). Custom roles are untouched.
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
    # Strip the 1.28.0 ssh.* keys from every role's permissions JSON.
    bind = op.get_bind()
    rows = list(bind.execute(text("SELECT id, permissions FROM roles")))
    for row_id, permissions in rows:
        try:
            perms = json.loads(permissions) if isinstance(permissions, str) else list(permissions or [])
        except (ValueError, TypeError):
            continue
        stripped = [p for p in perms if p not in ALL_NEW_KEYS]
        if stripped != list(perms):
            bind.execute(
                text("UPDATE roles SET permissions = :perms WHERE id = :id"),
                {"perms": json.dumps(stripped), "id": str(row_id)},
            )

    op.drop_column("devices", "wmi_os_build")

    for _slug, run_table, result_table in reversed(TABLE_ENGINES):
        op.drop_index(f"ix_{result_table}_source", table_name=result_table)
        op.drop_index(f"ix_{result_table}_value", table_name=result_table)
        op.drop_index(f"ix_{result_table}_kind", table_name=result_table)
        op.drop_index(f"ix_{result_table}_run_id", table_name=result_table)
        op.drop_table(result_table)
        op.drop_index(f"ix_{run_table}_created_at", table_name=run_table)
        op.drop_index(f"ix_{run_table}_status", table_name=run_table)
        op.drop_table(run_table)
