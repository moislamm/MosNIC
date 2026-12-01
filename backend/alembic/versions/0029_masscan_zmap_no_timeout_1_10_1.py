"""1.10.1 item 7: masscan/ZMap no longer have a hard timeout.

Revision ID: 0029
Revises: 0028 (single head)

What it does:
1. Resets a stored `zmap_max_runtime_seconds` of exactly "300" to
   "0" (no ZMap-side -t cap). "300" was the value shipped as the
   1.10.0 default, and the runner now treats 0 as "omit -t". Only
   rows still equal to the shipped default are touched — a value
   the user deliberately set to something else is left alone.
   (A stored "300" the user set deliberately is indistinguishable
   from the shipped default; the setting has only existed since
   1.10.0 and nothing in the record shows it being changed, so the
   reset is the honest default for this release. The new default
   in backend/app/engines.py is "0".)

2. Nothing else. The new `masscan_timeout_seconds` and
   `zmap_timeout_seconds` settings need no rows: the settings API
   serves them from ENGINE_SETTINGS defaults ("0" = no timeout)
   when no row exists, and the runners read them through
   engine_setting with the same "0" fallback.

Data moves: the one conditional UPDATE above, nothing else.
Downgrade: the exact inverse — restores "300" where the value is
"0" for `zmap_max_runtime_seconds`. This is safe because 0 was
never a value 1.10.0 accepted for this key (its validator required
a positive number and its shipped default was 300), so any "0"
present after the upgrade is either the migrated default or a
value set while running 1.10.1 — and a downgrade to 1.10.0 is a
rollback to a version where 0 was not a supported value, so the
shipped default is the correct rollback state. A value the user
set to anything else (e.g. "600") is untouched by both directions.
"""
revision = "0029"
down_revision = "0028"

import sqlalchemy as sa
from alembic import op


def upgrade():
    settings_t = sa.table(
        "settings",
        sa.column("key", sa.String(100)),
        sa.column("value", sa.Text),
    )
    op.execute(
        settings_t.update()
        .where(settings_t.c.key == "zmap_max_runtime_seconds")
        .where(settings_t.c.value == "300")
        .values(value="0")
    )


def downgrade():
    # Exact inverse of upgrade(): restore the shipped 1.10.0 default
    # ("300") where the value is "0". 0 was never a value 1.10.0
    # accepted for this key, so no legitimate 1.10.0 row holds a
    # deliberate "0" — any "0" here is the migrated default (or a
    # value set while on 1.10.1, where 0 means "no limit"; on a
    # rollback to 1.10.0 the shipped default is the correct state).
    # Any other value is untouched, in both directions.
    settings_t = sa.table(
        "settings",
        sa.column("key", sa.String(100)),
        sa.column("value", sa.Text),
    )
    op.execute(
        settings_t.update()
        .where(settings_t.c.key == "zmap_max_runtime_seconds")
        .where(settings_t.c.value == "0")
        .values(value="300")
    )
