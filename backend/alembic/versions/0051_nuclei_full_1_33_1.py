"""1.33.1 Nuclei Full mode.

Revision ID: 0051
Revises: 0050 (single head)

Adds scans.nuclei_full_mode / nuclei_full_confirmed,
scheduled_scans.nuclei_full_mode (Safe-only schedules; default
False) and vulnerability_findings.full_mode. Backfills the new
vuln.nuclei.full RBAC key (239 -> 240) to manager + superadmin
built-in roles only; custom roles untouched.

Idempotent column adds: a DB snapshot restore does not drop
columns created after the snapshot, so a redeploy after a failed
upgrade can meet them already present with alembic at 0050.
"""
revision = "0051"
down_revision = "0050"

import json

import sqlalchemy as sa
from alembic import op
from sqlalchemy import text

KEY = "vuln.nuclei.full"
COLUMNS = (
    ("scans", "nuclei_full_mode"),
    ("scans", "nuclei_full_confirmed"),
    ("scheduled_scans", "nuclei_full_mode"),
    ("vulnerability_findings", "full_mode"),
)


def _columns(bind, table):
    insp = sa.inspect(bind)
    if table not in insp.get_table_names():
        return set()
    return {c["name"] for c in insp.get_columns(table)}


def _edit_roles(bind, *, add: bool):
    if "roles" not in sa.inspect(bind).get_table_names():
        return
    rows = list(bind.execute(text("SELECT id, name, permissions FROM roles")))
    for row in rows:
        try:
            perms = json.loads(row.permissions or "[]")
        except (TypeError, ValueError):
            perms = row.permissions or []
        if not isinstance(perms, list):
            continue
        if add:
            if row.name not in ("manager", "superadmin") or KEY in perms:
                continue
            perms = list(perms) + [KEY]
        else:
            if KEY not in perms:
                continue
            perms = [p for p in perms if p != KEY]
        bind.execute(
            text("UPDATE roles SET permissions = :permissions WHERE id = :id"),
            {"permissions": json.dumps(perms), "id": str(row.id)})


def upgrade():
    bind = op.get_bind()
    for table, column in COLUMNS:
        if column not in _columns(bind, table):
            op.add_column(table, sa.Column(
                column, sa.Boolean(), nullable=False,
                server_default=sa.false()))
    _edit_roles(bind, add=True)


def downgrade():
    bind = op.get_bind()
    _edit_roles(bind, add=False)
    for table, column in reversed(COLUMNS):
        if column in _columns(bind, table):
            op.drop_column(table, column)
