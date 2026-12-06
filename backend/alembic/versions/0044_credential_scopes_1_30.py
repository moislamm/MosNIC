"""1.30.1 audit follow-up — D4 (Mo 2026-12-05 ~09:15: one home for
credentials, with scope options per device / group / global /
per engine).

Revision ID: 0044
Revises: 0043 (single head)

Schema only — NO data is created, moved or deleted here:

* `engine_credentials.scope_ref_text` (String 100, nullable):
  the engine slug for scope='engine' rows. The existing
  `scope_ref` column is a UUID, and an engine slug (e.g.
  'neighbours') is not a UUID, so the engine scope needs its
  own text column. device rows keep scope_ref = Device id,
  group rows keep scope_ref = Tag id (tags are the only
  user-managed device grouping — there is no device-group
  entity), global rows keep both NULL.
* Two lookup indexes for the scoped resolver
  (services/credentials.resolve_vault_credentials):
  (kind, scope, scope_ref) and (kind, scope, scope_ref_text).

The legacy-settings migration (snmp_community /
snmp_communities → one global snmp_v1v2c vault row holding
'public') is NOT done here: creating the row needs the
Fernet encryption path (SECRET_KEY from the app env), which a
migration cannot prove. It runs instead as an idempotent
startup backfill in the app
(services/credentials.backfill_legacy_credentials, called from
main.lifespan) — and the resolvers keep the legacy settings as
a last-resort fallback until a vault row exists, so no run can
lose its community if the backfill has not run yet.

Idempotent: the column add and both index creates are guarded
by inspector checks, so a second upgrade passes.
"""
revision = "0044"
down_revision = "0043"

import sqlalchemy as sa
from alembic import op


def upgrade():
    bind = op.get_bind()
    insp = sa.inspect(bind)
    cols = [c["name"] for c in insp.get_columns("engine_credentials")]
    if "scope_ref_text" not in cols:
        with op.batch_alter_table("engine_credentials") as batch_op:
            batch_op.add_column(
                sa.Column("scope_ref_text", sa.String(100), nullable=True))
    idx = {i["name"] for i in insp.get_indexes("engine_credentials")}
    if "ix_engine_credentials_kind_scope_ref" not in idx:
        op.create_index(
            "ix_engine_credentials_kind_scope_ref", "engine_credentials",
            ["kind", "scope", "scope_ref"])
    if "ix_engine_credentials_kind_scope_ref_text" not in idx:
        op.create_index(
            "ix_engine_credentials_kind_scope_ref_text",
            "engine_credentials", ["kind", "scope", "scope_ref_text"])


def downgrade():
    bind = op.get_bind()
    insp = sa.inspect(bind)
    idx = {i["name"] for i in insp.get_indexes("engine_credentials")}
    if "ix_engine_credentials_kind_scope_ref_text" in idx:
        op.drop_index("ix_engine_credentials_kind_scope_ref_text",
                      table_name="engine_credentials")
    if "ix_engine_credentials_kind_scope_ref" in idx:
        op.drop_index("ix_engine_credentials_kind_scope_ref",
                      table_name="engine_credentials")
    cols = [c["name"] for c in insp.get_columns("engine_credentials")]
    if "scope_ref_text" in cols:
        with op.batch_alter_table("engine_credentials") as batch_op:
            batch_op.drop_column("scope_ref_text")
