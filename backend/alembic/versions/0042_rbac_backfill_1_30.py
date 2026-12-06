"""1.30.0 audit — RBAC backfill (G3) + catalogue keys (G11).

Revision ID: 0042
Revises: 0041 (single head)

What it does (RBAC backfill only — no schema change):
1. G3 — Deep Discovery backfill gap (pre-existing 1.27.0/1.28.0
   defect): migrations 0038/0039 assumed role inheritance, but the DB
   stores flat permission lists and user_permissions reads the flat
   list with no inheritance. Live DB rows were senior 175 / manager
   144 against BASE_ROLES 184 / 197. Senior was missing exactly the
   9 Deep Discovery + SSH `.view` keys; manager was missing 53
   (the 9 view keys + run/cancel/import/export/archive x 8 slugs +
   firewall.rules + correlation.review + correlation.export +
   discovery.credentials). Junior already holds the views; superadmin
   already holds all 209.
2. G11 — `updates.manage` (new "Updates" group in permissions.py,
   superadmin-only) is backfilled to superadmin. `masterscan.view`
   (new "Master Scan" group) is UNGRANTED — no role gains it here,
   by design; it is catalogued but held by nobody until Master Scan
   lands.

Pattern: the 0041 cumulative backfill — append to the already-seeded
built-in roles, never overwrite custom roles, idempotent (merge only
missing keys). No tables are created or dropped, so the
create_all-collision trap of 0041 does not apply here.

Downgrade: strips, per role, only what the upgrade could have added
to that role (senior 9, manager 53, superadmin 1) — junior's
pre-existing view keys are NOT stripped. It touches nothing else.
"""
revision = "0042"
down_revision = "0041"

import json

from alembic import op
from sqlalchemy import text

# 1.27.0 Deep Discovery + 1.28.0 SSH view keys (junior already holds
# them in the DB; senior was missing all 9).
_SENIOR_VIEW_KEYS = [
    "banner.view", "correlation.view", "firewall.view", "flow.view",
    "neighbours.view", "ssh.view", "sweep.view", "wmi.view",
    "zeroconf.view",
]

# Manager's 53: the 9 view keys + run/cancel/import/export/archive
# x 8 slugs (neighbours, wmi, sweep, zeroconf, banner, firewall,
# flow, ssh) + firewall.rules + correlation.review +
# correlation.export + discovery.credentials. (The 8 superadmin-only
# deletes are NOT here; correlation.merge + discovery.polling were
# already held.)
_MANAGER_EXTRA_KEYS = _SENIOR_VIEW_KEYS + [
    "neighbours.run", "neighbours.cancel", "neighbours.import",
    "neighbours.export", "neighbours.archive",
    "wmi.run", "wmi.cancel", "wmi.import", "wmi.export", "wmi.archive",
    "sweep.run", "sweep.cancel", "sweep.import", "sweep.export",
    "sweep.archive",
    "zeroconf.run", "zeroconf.cancel", "zeroconf.import",
    "zeroconf.export", "zeroconf.archive",
    "banner.run", "banner.cancel", "banner.import", "banner.export",
    "banner.archive",
    "firewall.run", "firewall.cancel", "firewall.import",
    "firewall.export", "firewall.archive", "firewall.rules",
    "flow.run", "flow.cancel", "flow.import", "flow.export",
    "flow.archive",
    "correlation.review", "correlation.export", "discovery.credentials",
    "ssh.run", "ssh.cancel", "ssh.import", "ssh.export", "ssh.archive",
]

# G11: updates.manage is superadmin-only.
_SUPERADMIN_KEYS = ["updates.manage"]

ALL_NEW_KEYS = sorted(set(_SENIOR_VIEW_KEYS) | set(_MANAGER_EXTRA_KEYS)
                      | set(_SUPERADMIN_KEYS))


def _new_keys_for_role(role_name: str) -> list[str]:
    if role_name == "senior":
        return list(_SENIOR_VIEW_KEYS)
    if role_name == "manager":
        return list(_MANAGER_EXTRA_KEYS)
    if role_name == "superadmin":
        return list(_SUPERADMIN_KEYS)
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
    # Per-role strip (NOT the whole ALL_NEW_KEYS set): the 9 view
    # keys predate this migration for junior (0038 gave junior the
    # views — junior's live row is already 38), so stripping them
    # from every role would wrongly remove junior's pre-existing
    # grants. Only remove what this migration's upgrade could have
    # added to each role.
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
