"""1.10.7 ARP sync: three tables for multi-VLAN MAC acquisition from
router/firewall ARP tables (OPNsense + Cisco).

Revision ID: 0031
Revises: 0030 (single head — verified free at build time; 0030 is
taken by 1.10.5, nothing else claims 0031)

What it adds:
1. `arp_sources` — one row = one device + one method (kind
   opnsense|cisco-ios|cisco-asa|cisco-nxos|cisco-catalyst, method
   api|ssh|snmp). Secrets live ONLY here, Fernet-encrypted
   (secret_encrypted / ssh_key_encrypted, Text); api_key is stored
   plaintext but treated as sensitive (masked on read, never in
   logs). Plain VARCHAR/JSON/Boolean/DateTime/UUID only — NEVER a
   Postgres ENUM (the 0002 trap).
2. `arp_sync_runs` — one row per sync attempt per source. source_id
   is a UUID with NO FK (the 0028 pattern).
3. `arp_entries` — the raw synced rows, one per IP per source
   (source_id NO FK). Extra column beyond the brief's "key columns"
   (which the brief itself says are not exhaustive): `conflict_status`
   (pending|accepted|kept, NULL = no conflict) — this IS the conflict
   record of brief §4.2 rule 3 (a MAC that disagrees with the stored
   device MAC is kept for human review, never silently applied), so
   the review list needs somewhere to live. A separate conflict table
   would duplicate the entry row; a status on the entry is the
   1.10.5 "apply suggestions" review-list pattern.
4. RBAC backfill (the 0027 pattern): junior gains arpsync.view;
   senior/manager/superadmin gain all three arpsync.* keys. Custom
   roles are untouched.

Data moves: none (new tables only; the role backfill only appends
keys that did not exist before).

Downgrade: drops the three tables and strips the arpsync.* keys
from every role. It does NOT touch devices.mac_address/mac_vendor:
those values are inventory once populated (brief §10 layer 2) — a
rollback must not null them. Deleting a source likewise never
clears device MACs (the API deletes only the source row and its
run rows).
"""
revision = "0031"
down_revision = "0030"

import json

import sqlalchemy as sa
from alembic import op
from sqlalchemy import text

NEW_KEYS = ("arpsync.view", "arpsync.manage", "arpsync.sync")


def _new_keys_for_role(role_name: str) -> list[str]:
    if role_name == "junior":
        return ["arpsync.view"]
    if role_name in ("senior", "manager", "superadmin"):
        return list(NEW_KEYS)
    return []


def upgrade():
    op.create_table(
        "arp_sources",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("name", sa.String(255), nullable=False, unique=True),
        sa.Column("kind", sa.String(50), nullable=False),
        sa.Column("method", sa.String(20), nullable=False),
        sa.Column("host", sa.String(255), nullable=False),
        sa.Column("port", sa.Integer(), nullable=True),
        sa.Column("username", sa.String(255), nullable=True),
        sa.Column("api_key", sa.String(255), nullable=True),
        sa.Column("secret_encrypted", sa.Text(), nullable=True),
        sa.Column("auth_protocol", sa.String(20), nullable=True),
        sa.Column("priv_protocol", sa.String(20), nullable=True),
        sa.Column("security_level", sa.String(20), nullable=True),
        sa.Column("context", sa.String(255), nullable=True),
        sa.Column("engine_id", sa.String(255), nullable=True),
        sa.Column("ssh_key_encrypted", sa.Text(), nullable=True),
        sa.Column("tls_fingerprint", sa.String(255), nullable=True),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("priority", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("interval_minutes", sa.Integer(), nullable=True),
        sa.Column("last_sync_at", sa.DateTime(), nullable=True),
        sa.Column("last_sync_status", sa.String(20), nullable=False, server_default="never"),
        sa.Column("last_sync_rows", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("created_by", sa.String(100), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
    )
    op.create_index("ix_arp_sources_name", "arp_sources", ["name"])
    op.create_table(
        "arp_sync_runs",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("source_id", sa.Uuid(), nullable=False),
        sa.Column("status", sa.String(20), nullable=False, server_default="running"),
        sa.Column("started_at", sa.DateTime(), nullable=False),
        sa.Column("ended_at", sa.DateTime(), nullable=True),
        sa.Column("rows_seen", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("rows_new_mac", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("rows_updated", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("rows_conflicted", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("rows_skipped", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("error", sa.Text(), nullable=True),
    )
    op.create_index("ix_arp_sync_runs_source_id", "arp_sync_runs", ["source_id"])
    op.create_index("ix_arp_sync_runs_status", "arp_sync_runs", ["status"])
    op.create_table(
        "arp_entries",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("ip", sa.String(45), nullable=False),
        sa.Column("mac", sa.String(17), nullable=False),
        sa.Column("source_id", sa.Uuid(), nullable=False),
        sa.Column("interface", sa.String(255), nullable=True),
        sa.Column("hostname", sa.String(255), nullable=True),
        sa.Column("first_seen_at", sa.DateTime(), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(), nullable=False),
        sa.Column("conflict_status", sa.String(20), nullable=True),
    )
    op.create_index("ix_arp_entries_ip", "arp_entries", ["ip"])
    op.create_index("ix_arp_entries_mac", "arp_entries", ["mac"])
    op.create_index("ix_arp_entries_source_id", "arp_entries", ["source_id"])
    # RBAC backfill for already-seeded built-in roles (0027 pattern).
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
    # Strip the arpsync.* keys from every role's permissions JSON.
    # devices.mac_address/mac_vendor are deliberately NOT touched
    # (see module docstring).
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
    op.drop_index("ix_arp_entries_source_id", table_name="arp_entries")
    op.drop_index("ix_arp_entries_mac", table_name="arp_entries")
    op.drop_index("ix_arp_entries_ip", table_name="arp_entries")
    op.drop_table("arp_entries")
    op.drop_index("ix_arp_sync_runs_status", table_name="arp_sync_runs")
    op.drop_index("ix_arp_sync_runs_source_id", table_name="arp_sync_runs")
    op.drop_table("arp_sync_runs")
    op.drop_index("ix_arp_sources_name", table_name="arp_sources")
    op.drop_table("arp_sources")
