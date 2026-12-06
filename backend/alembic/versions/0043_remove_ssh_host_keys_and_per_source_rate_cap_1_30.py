"""1.30.1 audit follow-up — D3 + D5 (Mo 2026-12-05 ~09:15).

Revision ID: 0043
Revises: 0042 (single head)

D3 — DELETE the SSH host-keys store: the `ssh_accepted_host_keys`
setting is removed entirely (backend default, validation, and the
live settings row). The SSH collector ignores host checks per Mo's
2026-12-04 §0.5 override and never read this setting — the runner
only records each run's presented fingerprint as an audit trail —
so deleting the store changes no collection behaviour. Downgrade
re-inserts the row with the default empty value.

D5 — REMOVE the per-source rate cap: the `rate_cap_override`
column on `syslog_sources` is dropped (downgrade re-adds it,
nullable) and the `syslog_ingest_per_source_rate_cap` setting is
removed as a per-source concept. The GLOBAL cap is NOT removed:
it was never a separate setting — its value lived in that same
per-source-named key (services/syslog_ingest.py read it as
`global_cap` and enforced it per listener via
`ratelimit.interval/burst`). So the key is RENAMED, not deleted,
to `syslog_ingest_global_rate_cap`, preserving the stored value
(the default "5000" applies where no row exists). Downgrade
renames it back to `syslog_ingest_per_source_rate_cap`.

Idempotent: the rename is a no-op when the old key has no row;
the delete is a no-op when the row is already gone; the column
drop is guarded by an inspector check so a second upgrade (or an
upgrade against a DB where the column is already gone) passes.
"""
revision = "0043"
down_revision = "0042"

import sqlalchemy as sa
from alembic import op
from sqlalchemy import text

_OLD_CAP_KEY = "syslog_ingest_per_source_rate_cap"
_NEW_CAP_KEY = "syslog_ingest_global_rate_cap"
_HOST_KEYS_KEY = "ssh_accepted_host_keys"


def upgrade():
    bind = op.get_bind()
    # D3: delete the host-keys settings row (if present).
    bind.execute(
        text("DELETE FROM settings WHERE key = :key"),
        {"key": _HOST_KEYS_KEY},
    )
    # D5: rename the cap setting — the value IS the global cap
    # (enforced per listener); only the per-source name goes.
    bind.execute(
        text("UPDATE settings SET key = :new WHERE key = :old"),
        {"new": _NEW_CAP_KEY, "old": _OLD_CAP_KEY},
    )
    # D5: drop the per-source override column (guarded so a repeat
    # upgrade passes). Batch mode so SQLite test DBs work too.
    insp = sa.inspect(bind)
    cols = [c["name"] for c in insp.get_columns("syslog_sources")]
    if "rate_cap_override" in cols:
        with op.batch_alter_table("syslog_sources") as batch_op:
            batch_op.drop_column("rate_cap_override")


def downgrade():
    bind = op.get_bind()
    # D5: rename the cap setting back to its per-source name,
    # preserving the value.
    bind.execute(
        text("UPDATE settings SET key = :old WHERE key = :new"),
        {"old": _OLD_CAP_KEY, "new": _NEW_CAP_KEY},
    )
    # D3: re-insert the host-keys row with the default empty value
    # (only if it is not already there).
    bind.execute(
        text(
            "INSERT INTO settings (key, value) "
            "SELECT :key, :value WHERE NOT EXISTS "
            "(SELECT 1 FROM settings WHERE key = :key)"
        ),
        {"key": _HOST_KEYS_KEY, "value": ""},
    )
    # D5: re-add the per-source override column, nullable.
    insp = sa.inspect(bind)
    cols = [c["name"] for c in insp.get_columns("syslog_sources")]
    if "rate_cap_override" not in cols:
        with op.batch_alter_table("syslog_sources") as batch_op:
            batch_op.add_column(
                sa.Column("rate_cap_override", sa.Integer(), nullable=True))
