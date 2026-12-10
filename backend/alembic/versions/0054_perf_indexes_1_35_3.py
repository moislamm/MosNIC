"""1.35.3 performance indexes.

Revision ID: 0054
Revises: 0053

Composite indexes for the hot read paths audited in 1.35.3:
open-port counts/topology (ports device+state), findings
aggregate (device+archived), latest-ARP max join (ip+last_seen),
syslog overview (minute+src_ip), topology flow pairs
(src_ip+dst_ip), traffic overview/unidentified (bucket+src_ip),
open drift (status+device). Each is created only when its table
and columns exist and the index is absent — safe on SQLite
(tests) and on a partially-migrated Postgres. Plain CREATE INDEX
(not CONCURRENTLY): the upgrader runs migrations in a transaction,
and these tables are LAN-scale; the lock is brief.
"""
revision = "0054"
down_revision = "0053"

import sqlalchemy as sa
from alembic import op

INDEXES = [
    ("ix_ports_device_state", "ports", ["device_id", "state"]),
    ("ix_vuln_findings_device_archived", "vulnerability_findings",
     ["device_id", "archived"]),
    ("ix_arp_entries_ip_last_seen", "arp_entries",
     ["ip", "last_seen_at"]),
    ("ix_syslog_minute_rollups_minute_src", "syslog_minute_rollups",
     ["minute", "src_ip"]),
    ("ix_flow_records_src_dst", "flow_records", ["src_ip", "dst_ip"]),
    ("ix_traffic_rollups_5m_bucket_src", "traffic_rollups_5m",
     ["bucket_5m", "src_ip"]),
    ("ix_config_drift_status_device", "config_drift_findings",
     ["status", "device_id"]),
]


def upgrade():
    bind = op.get_bind()
    insp = sa.inspect(bind)
    tables = set(insp.get_table_names())
    for name, table, cols in INDEXES:
        if table not in tables:
            continue
        existing_cols = {c["name"] for c in insp.get_columns(table)}
        if not set(cols) <= existing_cols:
            continue
        existing_idx = {i["name"] for i in insp.get_indexes(table)}
        if name not in existing_idx:
            op.create_index(name, table, cols)


def downgrade():
    bind = op.get_bind()
    insp = sa.inspect(bind)
    tables = set(insp.get_table_names())
    for name, table, _cols in reversed(INDEXES):
        if table not in tables:
            continue
        if name in {i["name"] for i in insp.get_indexes(table)}:
            op.drop_index(name, table_name=table)
