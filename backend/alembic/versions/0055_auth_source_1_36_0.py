"""users.auth_source (TACACS+ / Entra SSO, 1.36.0).

Revision ID: 0055
Revises: 0054

One column: how an account signs in / was provisioned
(local | radius | tacacs | sso). Backfill: placeholder emails from
external provisioning map to their method, everything else local.
Standalone — never imports app code.
"""
revision = "0055"
down_revision = "0054"

import sqlalchemy as sa
from alembic import op


def upgrade():
    bind = op.get_bind()
    insp = sa.inspect(bind)
    if "users" not in insp.get_table_names():
        return
    cols = {c["name"] for c in insp.get_columns("users")}
    if "auth_source" not in cols:
        op.add_column(
            "users",
            sa.Column("auth_source", sa.String(20), nullable=False,
                      server_default="local"),
        )
    bind.execute(sa.text(
        "UPDATE users SET auth_source = 'radius' "
        "WHERE email LIKE '%@radius.local'"))
    bind.execute(sa.text(
        "UPDATE users SET auth_source = 'tacacs' "
        "WHERE email LIKE '%@tacacs.local'"))
    bind.execute(sa.text(
        "UPDATE users SET auth_source = 'sso' "
        "WHERE email LIKE '%@entra.local'"))


def downgrade():
    bind = op.get_bind()
    insp = sa.inspect(bind)
    if "users" not in insp.get_table_names():
        return
    cols = {c["name"] for c in insp.get_columns("users")}
    if "auth_source" in cols:
        op.drop_column("users", "auth_source")
