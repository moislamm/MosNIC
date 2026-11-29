"""Seed discovery toggles — SNMP / CDP / LLDP / WMI (A9, Round 2, 2026-11-28).

Revision ID: 0022
Revises: 0017
Create Date: 2026-11-28

Baseline (audited before writing this migration): MosNIC had NO seed
discovery at all. The only SNMP traces in the tree were the `snmp-info`
NSE script sitting unused in the runner's ALLOWED_NSE_SCRIPTS whitelist
(no profile or seed ever selected it), a posture penalty of -5 for an
open port 161, and an explicit exclusion of snmp_enum-with-community
in the Metasploit module policy. No CDP/LLDP/WMI probing, no neighbour
data, no sysDescr storage anywhere.

What this migration adds (all plain columns / one plain table — no
Postgres ENUMs, per the 0002 trap):
  * scans / scan_profiles / scheduled_scans: four Boolean toggles each
    — snmp_discovery, cdp_discovery, lldp_discovery, wmi_discovery —
    all default False. A toggle OFF means its protocol is never probed
    (the runner skips the stage entirely when all four are off, and
    each protocol's code path re-checks its own flag).
  * devices: snmp_sysdescr (Text), snmp_sysname, snmp_sysobjectid,
    wmi_os_name, wmi_hostname — the seed data a discovery stage
    records on the device it probed. NULL = never discovered.
  * device_neighbours: one row per observed neighbour advertisement
    (CDP/LLDP via the device's SNMP neighbour tables — see
    scanner/seed_discovery.py for why a containerised scanner cannot
    see raw L2 CDP/LLDP frames on the Docker bridge network).
    device_id FK ON DELETE CASCADE; a neighbour whose IP matches a
    known device can be joined to it, otherwise it is just a name/IP.

Downgrade drops the table and all columns. SQLite-compatible (plain
add_column / create_table only — no drop_constraint, so the offline
guard in tests/test_migrations_downgrade.py can render it).
"""
revision = "0022"
down_revision = "0017"
branch_labels = None
depends_on = None

import sqlalchemy as sa

from alembic import op

SEED_FLAG_COLUMNS = (
    ("snmp_discovery", "SNMP"),
    ("cdp_discovery", "CDP"),
    ("lldp_discovery", "LLDP"),
    ("wmi_discovery", "WMI"),
)


def upgrade() -> None:
    for table in ("scans", "scan_profiles", "scheduled_scans"):
        for col, _label in SEED_FLAG_COLUMNS:
            op.add_column(table, sa.Column(col, sa.Boolean(), nullable=False,
                                           server_default=sa.false()))
    op.add_column("devices", sa.Column("snmp_sysdescr", sa.Text(), nullable=True))
    op.add_column("devices", sa.Column("snmp_sysname", sa.String(255), nullable=True))
    op.add_column("devices", sa.Column("snmp_sysobjectid", sa.String(255), nullable=True))
    op.add_column("devices", sa.Column("wmi_os_name", sa.String(255), nullable=True))
    op.add_column("devices", sa.Column("wmi_hostname", sa.String(255), nullable=True))
    op.create_table(
        "device_neighbours",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("device_id", sa.Uuid(), nullable=False),
        sa.Column("neighbour_ip", sa.String(45), nullable=True),
        sa.Column("neighbour_name", sa.String(255), nullable=True),
        sa.Column("neighbour_port", sa.String(100), nullable=True),
        sa.Column("local_port", sa.String(100), nullable=True),
        sa.Column("protocol", sa.String(10), nullable=False),  # 'cdp' | 'lldp'
        sa.Column("scan_id", sa.Uuid(), nullable=True),
        sa.Column("discovered_at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(["device_id"], ["devices.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["scan_id"], ["scans.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_device_neighbours_device_id", "device_neighbours", ["device_id"])
    op.create_index("ix_device_neighbours_protocol", "device_neighbours", ["protocol"])


def downgrade() -> None:
    op.drop_index("ix_device_neighbours_protocol", table_name="device_neighbours")
    op.drop_index("ix_device_neighbours_device_id", table_name="device_neighbours")
    op.drop_table("device_neighbours")
    for col in ("wmi_hostname", "wmi_os_name", "snmp_sysobjectid",
                "snmp_sysname", "snmp_sysdescr"):
        op.drop_column("devices", col)
    for table in ("scans", "scan_profiles", "scheduled_scans"):
        for col, _label in SEED_FLAG_COLUMNS:
            op.drop_column(table, col)
