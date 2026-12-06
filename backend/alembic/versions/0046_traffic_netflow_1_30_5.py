"""1.30.5 — NetFlow traffic analysis (netflow-brief.md Rev. 2).

Revision ID: 0046
Revises: 0045 (single head)

New tables ONLY (brief §3.1): traffic_rollups_5m,
traffic_rollups_hourly, traffic_collectors, traffic_meta. The raw
store is the EXISTING flow_records table — traffic_flows_raw is NOT
created (it would duplicate a live table). flow_records is untouched
by this migration (and by its downgrade — it belongs to the existing
Flow listener, not to this build).

Settings carried over from the Flow listener (the one-toggle
reconciliation, brief §6.2 Rev. 2): traffic_enabled is the single
toggle that owns both the listener and the aggregation. The
migration copies the live values so an upgrade never silently
stops a running listener:
  * traffic_enabled <- flow_enabled (if present, else "false")
  * traffic_raw_retention_hours <- flow_retention_days * 24
    (live ring is 7 days / 1,000,000 rows — the traffic defaults
    map onto that ring exactly, they do not replace it)
  * traffic_raw_cap_rows <- flow_max_rows
Existing traffic_* rows are left alone (a re-run never overwrites
a value Mo already set). The old flow_enabled / flow_retention_days
/ flow_max_rows rows stay in the settings table as dormant history;
nothing reads them after this build.

Downgrade: drops the four tables + deletes the traffic_* settings
keys this migration may have created. It does NOT touch
flow_records, flow_sessions, or the flow_* settings rows.
"""
revision = "0046"
down_revision = "0045"

import sqlalchemy as sa
from alembic import op
from sqlalchemy import text

TRAFFIC_SETTINGS = ("traffic_enabled", "traffic_5m_retention_days",
                    "traffic_hourly_retention_days",
                    "traffic_raw_retention_hours", "traffic_raw_cap_rows",
                    "traffic_ioc_matching")


def _rollup_columns(bucket_name):
    return [
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("collector_id", sa.Uuid(), nullable=True),
        sa.Column(bucket_name, sa.DateTime(), nullable=False),
        sa.Column("src_ip", sa.String(45), nullable=False),
        sa.Column("dst_ip", sa.String(45), nullable=True),
        sa.Column("dst_port", sa.Integer(), nullable=True),
        sa.Column("protocol", sa.Integer(), nullable=True),
        sa.Column("src_device_id", sa.Uuid(), nullable=True),
        sa.Column("dst_device_id", sa.Uuid(), nullable=True),
        sa.Column("ownership", sa.String(20), nullable=False,
                  server_default="unknown"),
        sa.Column("app_label", sa.String(255), nullable=True),
        sa.Column("app_source", sa.String(20), nullable=True),
        sa.Column("domain", sa.String(255), nullable=True),
        sa.Column("domain_source", sa.String(20), nullable=True),
        sa.Column("bytes", sa.BigInteger(), nullable=False,
                  server_default="0"),
        sa.Column("packets", sa.BigInteger(), nullable=False,
                  server_default="0"),
        sa.Column("flow_count", sa.Integer(), nullable=False,
                  server_default="0"),
        sa.Column("first_seen", sa.DateTime(), nullable=False),
        sa.Column("last_seen", sa.DateTime(), nullable=False),
    ]


def _rollup_constraint(table, bucket_name):
    return sa.UniqueConstraint(
        "collector_id", bucket_name, "src_ip", "dst_ip", "dst_port",
        "protocol", "src_device_id", "ownership", "app_label", "domain",
        name=f"uq_{table}_key", postgresql_nulls_not_distinct=True)


def _create_rollup(table, bucket_name):
    op.create_table(table, *_rollup_columns(bucket_name),
                    _rollup_constraint(table, bucket_name))
    op.create_index(f"ix_{table}_collector_id", table, ["collector_id"])
    op.create_index(f"ix_{table}_{bucket_name}", table, [bucket_name])
    op.create_index(f"ix_{table}_src_ip", table, ["src_ip"])
    op.create_index(f"ix_{table}_dst_ip", table, ["dst_ip"])
    op.create_index(f"ix_{table}_app_label", table, ["app_label"])
    op.create_index(f"ix_{table}_domain", table, ["domain"])


def _copy_setting(bind, key, value):
    """INSERT the traffic setting only when no row exists yet."""
    exists = bind.execute(
        text("SELECT 1 FROM settings WHERE key = :key"),
        {"key": key}).fetchone()
    if exists is None:
        bind.execute(
            text("INSERT INTO settings (key, value) VALUES (:key, :value)"),
            {"key": key, "value": str(value)})


def upgrade():
    bind = op.get_bind()
    _create_rollup("traffic_rollups_5m", "bucket_5m")
    _create_rollup("traffic_rollups_hourly", "hour")
    op.create_table(
        "traffic_collectors",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("kind", sa.String(50), nullable=False,
                  server_default="opnsense"),
        sa.Column("token_hash", sa.String(64), nullable=True),
        sa.Column("last_seen_at", sa.DateTime(), nullable=True),
        sa.Column("flows_received", sa.BigInteger(), nullable=False,
                  server_default="0"),
        sa.Column("status", sa.String(20), nullable=False,
                  server_default="active"),
        sa.Column("created_by", sa.String(100), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.UniqueConstraint("name", name="uq_traffic_collectors_name"),
    )
    op.create_index("ix_traffic_collectors_name", "traffic_collectors",
                    ["name"])
    op.create_table(
        "traffic_meta",
        sa.Column("key", sa.String(100), primary_key=True),
        sa.Column("value", sa.JSON(), nullable=True),
    )
    # One-toggle reconciliation: copy the live Flow listener values
    # onto the traffic settings (never overwrite an existing row).
    if "settings" in sa.inspect(bind).get_table_names():
        rows = {r.key: r.value for r in bind.execute(
            text("SELECT key, value FROM settings")).fetchall()}
        _copy_setting(bind, "traffic_enabled",
                      rows.get("flow_enabled", "false"))
        try:
            raw_hours = str(int(rows.get("flow_retention_days", "7")) * 24)
        except (TypeError, ValueError):
            raw_hours = "168"
        _copy_setting(bind, "traffic_raw_retention_hours", raw_hours)
        _copy_setting(bind, "traffic_raw_cap_rows",
                      rows.get("flow_max_rows", "1000000"))


def downgrade():
    bind = op.get_bind()
    op.drop_table("traffic_meta")
    op.drop_table("traffic_collectors")
    op.drop_table("traffic_rollups_hourly")
    op.drop_table("traffic_rollups_5m")
    if "settings" in sa.inspect(bind).get_table_names():
        for key in TRAFFIC_SETTINGS:
            bind.execute(
                text("DELETE FROM settings WHERE key = :key"),
                {"key": key})
