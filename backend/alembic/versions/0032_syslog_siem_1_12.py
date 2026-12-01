"""1.12.0 syslog / SIEM streaming: two tables for destinations and
delivery history.

Revision ID: 0032
Revises: 0031 (single head — verified free at build time; 0031 is
taken by 1.10.7, 0032 was claimed by the Master Scan brief but the
queue order changed — this build lands before Master Scan, so Master
Scan shifts to 0033)

What it adds:
1. `syslog_destinations` — one row = one SIEM/syslog receiver
   (host, port, protocol udp|tcp|tls, format rfc3164|rfc5424|cef|
   json, facility 16-23, tls_verify, optional PEM CA bundle,
   channels ["events","audit"], categories list, enabled). No
   credential column exists at all — syslog has no authentication
   (brief §6); the CA bundle is stored like other secrets (masked
   on read, never returned in full).
2. `syslog_deliveries` — one row per dispatched message, mirroring
   webhook_deliveries plus a `queued` state: dispatch writes the row
   as queued (that is what the 10,000-message queue cap counts) and
   the Celery task updates it to sent/failed. destination_id has NO
   FK (the 0028/0031 pattern) so delivery history survives a
   destination delete.
3. RBAC backfill (the 0027 pattern): junior gains syslog.view;
   senior/manager/superadmin gain syslog.view + syslog.manage.
   Custom roles are untouched.

Data moves: none (new tables only; the role backfill only appends
keys that did not exist before).

Downgrade: drops the two tables and strips the syslog.* keys from
every role.
"""
revision = "0032"
down_revision = "0031"

import json

import sqlalchemy as sa
from alembic import op
from sqlalchemy import text

NEW_KEYS = ("syslog.view", "syslog.manage")


def _new_keys_for_role(role_name: str) -> list[str]:
    if role_name == "junior":
        return ["syslog.view"]
    if role_name in ("senior", "manager", "superadmin"):
        return list(NEW_KEYS)
    return []


def upgrade():
    op.create_table(
        "syslog_destinations",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("host", sa.String(255), nullable=False),
        sa.Column("port", sa.Integer(), nullable=False, server_default="514"),
        sa.Column("protocol", sa.String(10), nullable=False, server_default="tcp"),
        sa.Column("format", sa.String(10), nullable=False, server_default="rfc5424"),
        sa.Column("facility", sa.Integer(), nullable=False, server_default="16"),
        sa.Column("tls_verify", sa.String(20), nullable=False, server_default="verify"),
        sa.Column("tls_ca_cert", sa.Text(), nullable=True),
        sa.Column("channels", sa.JSON(), nullable=False, server_default="[]"),
        sa.Column("categories", sa.JSON(), nullable=False, server_default="[]"),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_by", sa.Uuid(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
    )
    op.create_index("ix_syslog_destinations_name", "syslog_destinations", ["name"])
    op.create_table(
        "syslog_deliveries",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("destination_id", sa.Uuid(), nullable=False),
        sa.Column("event", sa.String(100), nullable=False),
        sa.Column("format", sa.String(10), nullable=True),
        sa.Column("transport", sa.String(10), nullable=True),
        sa.Column("status", sa.String(20), nullable=False, server_default="queued"),
        sa.Column("attempts", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
    )
    op.create_index("ix_syslog_deliveries_destination_id", "syslog_deliveries",
                    ["destination_id"])
    op.create_index("ix_syslog_deliveries_status", "syslog_deliveries", ["status"])
    op.create_index("ix_syslog_deliveries_created_at", "syslog_deliveries",
                    ["created_at"])
    # RBAC backfill (the 0027 pattern): append the new keys to the
    # built-in roles only; custom roles are untouched.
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
    # Strip the syslog.* keys from every role's permissions JSON.
    bind = op.get_bind()
    all_new = set(NEW_KEYS)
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
    op.drop_index("ix_syslog_deliveries_created_at", table_name="syslog_deliveries")
    op.drop_index("ix_syslog_deliveries_status", table_name="syslog_deliveries")
    op.drop_index("ix_syslog_deliveries_destination_id", table_name="syslog_deliveries")
    op.drop_table("syslog_deliveries")
    op.drop_index("ix_syslog_destinations_name", table_name="syslog_destinations")
    op.drop_table("syslog_destinations")
