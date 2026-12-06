"""1.30.6 patch — traffic RBAC backfill (1.30.5 defect).

Revision ID: 0047
Revises: 0046 (single head)

What it does (RBAC backfill only — no schema change):
1.30.5's migration 0046 created the traffic tables and catalogued
traffic.view / traffic.manage (permissions.py, Traffic group), but
never backfilled the roles rows. The DB stores flat permission
lists and user_permissions reads the flat list with no inheritance,
so the catalogue alone grants nothing: live DB rows held traffic.view
in 0 roles, and GET /api/v1/traffic/status 403s for everyone
including superadmin. This migration merges the keys into the
already-seeded built-in roles, exactly as 0042 did for the
Deep Discovery / SSH view keys:

- traffic.view -> junior, senior, manager, superadmin (the
  all-roles view list in permissions.py, ~lines 777-780).
- traffic.manage -> superadmin only (superadmin-only, NOT in the
  all-roles view list).

Pattern: the 0042 cumulative backfill — append to the
already-seeded built-in roles, never overwrite custom roles,
idempotent (merge only missing keys). No tables are created or
dropped, so the create_all-collision trap of 0041 does not apply
here.

Downgrade: strips, per role, only what the upgrade could have added
to that role (traffic.view from all four roles, traffic.manage from
superadmin only). traffic.view predates this migration in the
catalogue but in NO role's DB row before 0047 (that is the defect),
so stripping it from every role removes nothing pre-existing.
It touches nothing else.
"""
revision = "0047"
down_revision = "0046"

import json

from alembic import op
from sqlalchemy import text

# traffic.view is the all-roles view key (junior already holds every
# other engine's .view key by the same per-engine pattern).
_VIEW_KEYS = ["traffic.view"]

# traffic.manage is superadmin-only.
_SUPERADMIN_KEYS = ["traffic.manage"]

ALL_NEW_KEYS = sorted(set(_VIEW_KEYS) | set(_SUPERADMIN_KEYS))


def _new_keys_for_role(role_name: str) -> list[str]:
    if role_name in ("junior", "senior", "manager"):
        return list(_VIEW_KEYS)
    if role_name == "superadmin":
        return list(_VIEW_KEYS) + list(_SUPERADMIN_KEYS)
    return []


def upgrade():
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
    # Per-role strip (NOT the whole ALL_NEW_KEYS set): traffic.manage
    # was only ever added to superadmin, so stripping it from every
    # role would be harmless but wrong in principle — only remove
    # what this migration's upgrade could have added to each role.
    bind = op.get_bind()
    rows = list(bind.execute(text("SELECT id, name, permissions FROM roles")))
    for row_id, name, permissions in rows:
        if name not in ("junior", "senior", "manager", "superadmin"):
            continue
        try:
            perms = json.loads(permissions) if isinstance(permissions, str) else list(permissions or [])
        except (ValueError, TypeError):
            continue
        stripped = [p for p in perms if p not in _new_keys_for_role(name)]
        if stripped != list(perms):
            bind.execute(
                text("UPDATE roles SET permissions = :perms WHERE id = :id"),
                {"perms": json.dumps(stripped), "id": str(row_id)},
            )
