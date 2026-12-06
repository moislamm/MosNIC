"""1.18.0 syslog ingest (inbound log collection): eight tables.

Revision ID: 0036
Revises: 0035 (single head — verified free at build time; Master
Scan's brief claim on 0036 is superseded by queue order — syslog
ingest lands first, so Master Scan shifts to 0037)

What it adds (brief §9.1 — plain VARCHAR/JSON/Boolean/DateTime/UUID
only, never a Postgres ENUM; source_id/device_id have NO FK, the
0028 pattern):
1. `syslog_sources` — one log source (kind, host, allowed_sender,
   protocol udp|tcp|tls, format, owned_networks JSON null = inherit
   global, tls_client_fingerprint, rate_cap_override, enabled,
   status ok|silent|throttled|quarantined|never, counters).
2. `syslog_events_raw` — one staged raw line per message (rsyslog
   ompgsql writes here; parsed/processed flags for the aggregator).
3. `syslog_minute_rollups` — one minute of one (source, src, dst,
   port, action, protocol) combination, unique on the key with NULLS
   NOT DISTINCT (Postgres 15+ — two rows with dst_ip NULL are the
   same key, so the aggregator's ON CONFLICT upsert matches them).
4. `syslog_hourly_rollups` — same shape at hour grain, built from
   the minute table.
5. `syslog_dns_cache` — one cached DNS/ASN answer per IP (PK ip).
6. `syslog_alerts` — rate|flood|silent|parse_failures|receiver_down
   with cooldown via notified_at.
7. `syslog_reviews` — owned_no_device|external_in_owned_range|
   trusted_device_hammering, pending|accepted|dismissed.
8. `syslog_ingest_meta` — key/value store (watermark, last
   aggregation, config_version, receiver heartbeat, disk-guard).
9. RBAC backfill (the 0027 pattern): junior gains
   syslog_ingest.view; senior/manager/superadmin gain all 9 new
   keys. Custom roles are untouched. Catalogue total 128 -> 137.

Data moves: none (new tables only; the role backfill only appends
keys that did not exist before).

Downgrade: drops the eight tables and strips the syslog_ingest.*
keys from every role. The mosnic-syslog service + published ports
are removed from compose by the deploy rollback (recorded as exact
commands in the project notes) — the migration itself touches only the DB.
"""
revision = "0036"
down_revision = "0035"

import json

import sqlalchemy as sa
from alembic import op
from sqlalchemy import text

NEW_KEYS = (
    "syslog_ingest.view", "syslog_ingest.run", "syslog_ingest.cancel",
    "syslog_ingest.import", "syslog_ingest.export",
    "syslog_ingest.archive", "syslog_ingest.delete",
    "syslog_ingest.manage", "syslog_ingest.review",
)


def _new_keys_for_role(role_name: str) -> list[str]:
    if role_name == "junior":
        return ["syslog_ingest.view"]
    if role_name in ("senior", "manager", "superadmin"):
        return list(NEW_KEYS)
    return []


def upgrade():
    op.create_table(
        "syslog_sources",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("kind", sa.String(50), nullable=False,
                  server_default="generic"),
        sa.Column("host", sa.String(255), nullable=False),
        sa.Column("allowed_sender", sa.String(255), nullable=False),
        sa.Column("protocol", sa.String(20), nullable=False,
                  server_default="udp"),
        sa.Column("format", sa.String(20), nullable=False,
                  server_default="auto"),
        sa.Column("owned_networks", sa.JSON(), nullable=True),
        sa.Column("tls_client_fingerprint", sa.String(255), nullable=True),
        sa.Column("rate_cap_override", sa.Integer(), nullable=True),
        sa.Column("enabled", sa.Boolean(), nullable=False,
                  server_default=sa.true()),
        sa.Column("status", sa.String(20), nullable=False,
                  server_default="never"),
        sa.Column("last_seen_at", sa.DateTime(), nullable=True),
        sa.Column("messages_received", sa.Integer(), nullable=False,
                  server_default="0"),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("created_by", sa.String(100), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
    )
    op.create_index("ix_syslog_sources_name", "syslog_sources", ["name"],
                    unique=True)
    op.create_table(
        "syslog_events_raw",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("source_id", sa.Uuid(), nullable=False),
        sa.Column("received_at", sa.DateTime(), nullable=False),
        sa.Column("sender_ip", sa.String(45), nullable=False),
        sa.Column("facility", sa.Integer(), nullable=True),
        sa.Column("severity", sa.Integer(), nullable=True),
        sa.Column("program", sa.String(255), nullable=True),
        sa.Column("message", sa.Text(), nullable=False),
        sa.Column("parsed", sa.Boolean(), nullable=False,
                  server_default=sa.false()),
        sa.Column("processed", sa.Boolean(), nullable=False,
                  server_default=sa.false()),
    )
    op.create_index("ix_syslog_events_raw_source_id",
                    "syslog_events_raw", ["source_id"])
    op.create_index("ix_syslog_events_raw_received_at",
                    "syslog_events_raw", ["received_at"])
    op.create_index("ix_syslog_events_raw_processed",
                    "syslog_events_raw", ["processed"])
    op.create_table(
        "syslog_minute_rollups",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("source_id", sa.Uuid(), nullable=False),
        sa.Column("minute", sa.DateTime(), nullable=False),
        sa.Column("src_ip", sa.String(45), nullable=False),
        sa.Column("dst_ip", sa.String(45), nullable=True),
        sa.Column("dst_port", sa.Integer(), nullable=True),
        sa.Column("action", sa.String(50), nullable=True),
        sa.Column("protocol", sa.String(20), nullable=True),
        sa.Column("ownership", sa.String(20), nullable=False,
                  server_default="unknown"),
        sa.Column("device_id", sa.Uuid(), nullable=True),
        sa.Column("count", sa.Integer(), nullable=False,
                  server_default="0"),
        sa.Column("bytes", sa.Integer(), nullable=True),
        sa.Column("first_seen", sa.DateTime(), nullable=False),
        sa.Column("last_seen", sa.DateTime(), nullable=False),
        sa.Column("sample_msg", sa.Text(), nullable=True),
        sa.Column("extra", sa.JSON(), nullable=True),
        sa.Column("imported", sa.Boolean(), nullable=False,
                  server_default=sa.false()),
        sa.UniqueConstraint("source_id", "minute", "src_ip", "dst_ip",
                            "dst_port", "action", "protocol",
                            postgresql_nulls_not_distinct=True),
    )
    op.create_index("ix_syslog_minute_rollups_source_id",
                    "syslog_minute_rollups", ["source_id"])
    op.create_index("ix_syslog_minute_rollups_minute",
                    "syslog_minute_rollups", ["minute"])
    op.create_index("ix_syslog_minute_rollups_src_ip",
                    "syslog_minute_rollups", ["src_ip"])
    op.create_table(
        "syslog_hourly_rollups",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("source_id", sa.Uuid(), nullable=False),
        sa.Column("hour", sa.DateTime(), nullable=False),
        sa.Column("src_ip", sa.String(45), nullable=False),
        sa.Column("dst_ip", sa.String(45), nullable=True),
        sa.Column("dst_port", sa.Integer(), nullable=True),
        sa.Column("action", sa.String(50), nullable=True),
        sa.Column("protocol", sa.String(20), nullable=True),
        sa.Column("ownership", sa.String(20), nullable=False,
                  server_default="unknown"),
        sa.Column("device_id", sa.Uuid(), nullable=True),
        sa.Column("count", sa.Integer(), nullable=False,
                  server_default="0"),
        sa.Column("bytes", sa.Integer(), nullable=True),
        sa.Column("first_seen", sa.DateTime(), nullable=False),
        sa.Column("last_seen", sa.DateTime(), nullable=False),
        sa.Column("sample_msg", sa.Text(), nullable=True),
        sa.Column("extra", sa.JSON(), nullable=True),
        sa.Column("imported", sa.Boolean(), nullable=False,
                  server_default=sa.false()),
        sa.UniqueConstraint("source_id", "hour", "src_ip", "dst_ip",
                            "dst_port", "action", "protocol",
                            postgresql_nulls_not_distinct=True),
    )
    op.create_index("ix_syslog_hourly_rollups_source_id",
                    "syslog_hourly_rollups", ["source_id"])
    op.create_index("ix_syslog_hourly_rollups_hour",
                    "syslog_hourly_rollups", ["hour"])
    op.create_index("ix_syslog_hourly_rollups_src_ip",
                    "syslog_hourly_rollups", ["src_ip"])
    op.create_table(
        "syslog_dns_cache",
        sa.Column("ip", sa.String(45), primary_key=True),
        sa.Column("ptr", sa.String(255), nullable=True),
        sa.Column("asn", sa.String(20), nullable=True),
        sa.Column("asn_org", sa.String(255), nullable=True),
        sa.Column("prefix", sa.String(45), nullable=True),
        sa.Column("country", sa.String(10), nullable=True),
        sa.Column("resolved_at", sa.DateTime(), nullable=False),
        sa.Column("ttl_seconds", sa.Integer(), nullable=False,
                  server_default="86400"),
    )
    op.create_table(
        "syslog_alerts",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("source_id", sa.Uuid(), nullable=True),
        sa.Column("kind", sa.String(30), nullable=False),
        sa.Column("src_ip", sa.String(45), nullable=True),
        sa.Column("threshold", sa.Integer(), nullable=True),
        sa.Column("observed", sa.Integer(), nullable=False,
                  server_default="0"),
        sa.Column("started_at", sa.DateTime(), nullable=False),
        sa.Column("ended_at", sa.DateTime(), nullable=True),
        sa.Column("notified_at", sa.DateTime(), nullable=True),
        sa.Column("status", sa.String(20), nullable=False,
                  server_default="active"),
        sa.Column("created_at", sa.DateTime(), nullable=False),
    )
    op.create_index("ix_syslog_alerts_kind", "syslog_alerts", ["kind"])
    op.create_index("ix_syslog_alerts_status", "syslog_alerts", ["status"])
    op.create_table(
        "syslog_reviews",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("kind", sa.String(50), nullable=False),
        sa.Column("src_ip", sa.String(45), nullable=False),
        sa.Column("detail", sa.JSON(), nullable=True),
        sa.Column("status", sa.String(20), nullable=False,
                  server_default="pending"),
        sa.Column("decided_by", sa.String(100), nullable=True),
        sa.Column("decided_at", sa.DateTime(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
    )
    op.create_index("ix_syslog_reviews_src_ip", "syslog_reviews",
                    ["src_ip"])
    op.create_index("ix_syslog_reviews_status", "syslog_reviews",
                    ["status"])
    op.create_table(
        "syslog_ingest_meta",
        sa.Column("key", sa.String(100), primary_key=True),
        sa.Column("value", sa.JSON(), nullable=True),
    )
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
    # Strip the syslog_ingest.* keys from every role's permissions JSON.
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
    op.drop_table("syslog_ingest_meta")
    op.drop_index("ix_syslog_reviews_status", table_name="syslog_reviews")
    op.drop_index("ix_syslog_reviews_src_ip", table_name="syslog_reviews")
    op.drop_table("syslog_reviews")
    op.drop_index("ix_syslog_alerts_status", table_name="syslog_alerts")
    op.drop_index("ix_syslog_alerts_kind", table_name="syslog_alerts")
    op.drop_table("syslog_alerts")
    op.drop_table("syslog_dns_cache")
    op.drop_index("ix_syslog_hourly_rollups_src_ip", table_name="syslog_hourly_rollups")
    op.drop_index("ix_syslog_hourly_rollups_hour", table_name="syslog_hourly_rollups")
    op.drop_index("ix_syslog_hourly_rollups_source_id", table_name="syslog_hourly_rollups")
    op.drop_table("syslog_hourly_rollups")
    op.drop_index("ix_syslog_minute_rollups_src_ip", table_name="syslog_minute_rollups")
    op.drop_index("ix_syslog_minute_rollups_minute", table_name="syslog_minute_rollups")
    op.drop_index("ix_syslog_minute_rollups_source_id", table_name="syslog_minute_rollups")
    op.drop_table("syslog_minute_rollups")
    op.drop_index("ix_syslog_events_raw_processed", table_name="syslog_events_raw")
    op.drop_index("ix_syslog_events_raw_received_at", table_name="syslog_events_raw")
    op.drop_index("ix_syslog_events_raw_source_id", table_name="syslog_events_raw")
    op.drop_table("syslog_events_raw")
    op.drop_index("ix_syslog_sources_name", table_name="syslog_sources")
    op.drop_table("syslog_sources")
