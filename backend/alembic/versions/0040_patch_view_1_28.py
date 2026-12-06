"""1.28.0 authenticated deep scan — patch tracking RBAC (brief §6).

Revision ID: 0040
Revises: 0039 (SSH collector; single head — verified free at build time)

What it adds:
1. RBAC backfill for patch.view ONLY (the 0034/0038/0039 precedent):
   granted to all four built-in roles (junior / senior / manager /
   superadmin) — the data is the user's own inventory plus public
   CVE data, so every role holds it. Custom roles untouched. The
   catalogue entry lives in backend/app/permissions.py (next to
   findings.view); this migration backfills already-seeded roles,
   exactly as 0039 did for the 7 ssh.* keys. The 0039 docstring
   names this file as the one that backfills patch.view.

No tables, no columns — the JSON cache (patch_cache.json) needs no
migration, by the cvss.py precedent.

Downgrade: strips patch.view from every role.
"""
revision = "0040"
down_revision = "0039"

import json

from alembic import op
from sqlalchemy import text

ALL_NEW_KEYS = ["patch.view"]


def _new_keys_for_role(name: str) -> list[str]:
    if name in ("junior", "senior", "manager", "superadmin"):
        return ["patch.view"]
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
