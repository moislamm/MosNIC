"""RADIUS server (managed FreeRADIUS), 1.37.0.

Revision ID: 0056
Revises: 0055

Creates radius_* tables; backfills 4 RBAC keys (252 -> 256): junior view, senior +test, manager +manage, superadmin all
(secrets is superadmin-only). Custom roles untouched. Service stays
OFF by default: no state/client/user rows seeded, no ports published.
"""
revision = "0056"
down_revision = "0055"

import json
import sqlalchemy as sa
from alembic import op
from sqlalchemy import text

ALL_KEYS = ["radius_server.view", "radius_server.manage",
            "radius_server.secrets", "radius_server.test"]
ROLE_KEYS = {
    "junior": ["radius_server.view"],
    "senior": ["radius_server.view", "radius_server.test"],
    "manager": ["radius_server.view", "radius_server.test",
                "radius_server.manage"],
    "superadmin": ALL_KEYS,
}
TABLES = ["radius_auth_events", "radius_service_state",
          "radius_config_versions", "radius_accounting_events",
          "radius_accounting_sessions", "radius_policies",
          "radius_group_members", "radius_users", "radius_groups",
          "radius_clients", "radius_certificates"]


def _edit_roles(bind, add):
    if "roles" not in sa.inspect(bind).get_table_names():
        return
    for row in bind.execute(text("SELECT id, name, permissions FROM roles")):
        try:
            perms = json.loads(row.permissions or "[]")
        except (TypeError, ValueError):
            perms = row.permissions or []
        if not isinstance(perms, list):
            continue
        if add:
            wanted = ROLE_KEYS.get(row.name, [])
            new = list(perms) + [k for k in wanted if k not in perms]
        else:
            new = [p for p in perms if p not in ALL_KEYS]
        if new != perms:
            bind.execute(text(
                "UPDATE roles SET permissions=:p WHERE id=:id"),
                {"p": json.dumps(new), "id": str(row.id)})


def upgrade():
    bind = op.get_bind()
    existing = set(sa.inspect(bind).get_table_names())
    if "radius_certificates" not in existing:
        op.create_table(
            "radius_certificates",
            sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
            sa.Column("name", sa.String(128), nullable=False, unique=True),
            sa.Column("cert_type", sa.String(20), nullable=False),
            sa.Column("subject", sa.String(512)),
            sa.Column("issuer", sa.String(512)),
            sa.Column("san", sa.JSON(), nullable=False),
            sa.Column("serial_number", sa.String(64)),
            sa.Column("fingerprint_sha256", sa.String(64)),
            sa.Column("not_before", sa.DateTime()),
            sa.Column("not_after", sa.DateTime()),
            sa.Column("certificate_pem", sa.String(None)),
            sa.Column("private_key_encrypted", sa.String(None)),
            sa.Column("issuer_certificate_id", sa.Uuid(), sa.ForeignKey("radius_certificates.id", ondelete="SET NULL")),
            sa.Column("status", sa.String(20), nullable=False),
            sa.Column("revoked_at", sa.DateTime()),
            sa.Column("revocation_reason", sa.String(255)),
            sa.Column("created_at", sa.DateTime(), nullable=False),
            sa.Column("updated_at", sa.DateTime(), nullable=False),
        )
    if "radius_clients" not in existing:
        op.create_table(
            "radius_clients",
            sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
            sa.Column("name", sa.String(128), nullable=False, unique=True),
            sa.Column("ip_or_cidr", sa.String(64), nullable=False),
            sa.Column("client_type", sa.String(30), nullable=False),
            sa.Column("secret_encrypted", sa.String(None)),
            sa.Column("enabled", sa.Boolean(), nullable=False),
            sa.Column("radsec_enabled", sa.Boolean(), nullable=False),
            sa.Column("description", sa.String(None)),
            sa.Column("break_glass_confirmed", sa.Boolean(), nullable=False),
            sa.Column("last_seen_at", sa.DateTime()),
            sa.Column("last_auth_result", sa.String(20)),
            sa.Column("created_at", sa.DateTime(), nullable=False),
            sa.Column("updated_at", sa.DateTime(), nullable=False),
        )
    if "radius_groups" not in existing:
        op.create_table(
            "radius_groups",
            sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
            sa.Column("name", sa.String(128), nullable=False, unique=True),
            sa.Column("description", sa.String(None)),
            sa.Column("reply_attributes", sa.JSON(), nullable=False),
            sa.Column("created_at", sa.DateTime(), nullable=False),
            sa.Column("updated_at", sa.DateTime(), nullable=False),
        )
    if "radius_users" not in existing:
        op.create_table(
            "radius_users",
            sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
            sa.Column("username", sa.String(128), nullable=False, unique=True),
            sa.Column("display_name", sa.String(255)),
            sa.Column("enabled", sa.Boolean(), nullable=False),
            sa.Column("expires_at", sa.DateTime()),
            sa.Column("credential_type", sa.String(40), nullable=False),
            sa.Column("password_encrypted", sa.String(None)),
            sa.Column("nt_hash_encrypted", sa.String(None)),
            sa.Column("certificate_id", sa.Uuid(), sa.ForeignKey("radius_certificates.id", ondelete="SET NULL")),
            sa.Column("last_auth_at", sa.DateTime()),
            sa.Column("last_auth_result", sa.String(20)),
            sa.Column("failure_count", sa.Integer(), nullable=False),
            sa.Column("created_at", sa.DateTime(), nullable=False),
            sa.Column("updated_at", sa.DateTime(), nullable=False),
        )
    if "radius_group_members" not in existing:
        op.create_table(
            "radius_group_members",
            sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
            sa.Column("group_id", sa.Uuid(), sa.ForeignKey("radius_groups.id", ondelete="CASCADE"), nullable=False),
            sa.Column("user_id", sa.Uuid(), sa.ForeignKey("radius_users.id", ondelete="CASCADE"), nullable=False),
            sa.Column("created_at", sa.DateTime(), nullable=False),
            sa.UniqueConstraint("group_id", "user_id", name="uq_radius_group_members_group_user"),
        )
    if "radius_policies" not in existing:
        op.create_table(
            "radius_policies",
            sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
            sa.Column("name", sa.String(128), nullable=False, unique=True),
            sa.Column("priority", sa.Integer(), nullable=False),
            sa.Column("enabled", sa.Boolean(), nullable=False),
            sa.Column("match_username", sa.String(128)),
            sa.Column("match_group_id", sa.Uuid(), sa.ForeignKey("radius_groups.id", ondelete="SET NULL")),
            sa.Column("match_client_id", sa.Uuid(), sa.ForeignKey("radius_clients.id", ondelete="SET NULL")),
            sa.Column("match_client_type", sa.String(30)),
            sa.Column("match_ssid", sa.String(128)),
            sa.Column("match_mac", sa.String(32)),
            sa.Column("match_auth_type", sa.String(30)),
            sa.Column("time_start", sa.String(5)),
            sa.Column("time_end", sa.String(5)),
            sa.Column("outcome", sa.String(10), nullable=False),
            sa.Column("vlan_id", sa.Integer()),
            sa.Column("vlan_name", sa.String(64)),
            sa.Column("filter_id", sa.String(128)),
            sa.Column("session_timeout", sa.Integer()),
            sa.Column("idle_timeout", sa.Integer()),
            sa.Column("reply_attributes", sa.JSON(), nullable=False),
            sa.Column("created_at", sa.DateTime(), nullable=False),
            sa.Column("updated_at", sa.DateTime(), nullable=False),
        )
    if "radius_accounting_sessions" not in existing:
        op.create_table(
            "radius_accounting_sessions",
            sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
            sa.Column("nas_identifier", sa.String(255), nullable=False),
            sa.Column("session_id", sa.String(255), nullable=False),
            sa.Column("username", sa.String(128)),
            sa.Column("client_id", sa.Uuid(), sa.ForeignKey("radius_clients.id", ondelete="SET NULL")),
            sa.Column("calling_station_id", sa.String(64)),
            sa.Column("called_station_id", sa.String(255)),
            sa.Column("framed_ip", sa.String(64)),
            sa.Column("status", sa.String(20), nullable=False),
            sa.Column("started_at", sa.DateTime()),
            sa.Column("last_event_at", sa.DateTime()),
            sa.Column("stopped_at", sa.DateTime()),
            sa.Column("input_octets", sa.BigInteger(), nullable=False),
            sa.Column("output_octets", sa.BigInteger(), nullable=False),
            sa.Column("input_packets", sa.BigInteger(), nullable=False),
            sa.Column("output_packets", sa.BigInteger(), nullable=False),
            sa.Column("terminate_cause", sa.String(100)),
            sa.Column("policy_result", sa.String(100)),
            sa.Column("source", sa.String(50), nullable=False),
            sa.Column("created_at", sa.DateTime(), nullable=False),
            sa.Column("updated_at", sa.DateTime(), nullable=False),
            sa.UniqueConstraint("nas_identifier", "session_id", name="uq_radius_acct_sessions_nas_session"),
        )
    if "radius_accounting_events" not in existing:
        op.create_table(
            "radius_accounting_events",
            sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
            sa.Column("dedupe_key", sa.String(64), nullable=False, unique=True),
            sa.Column("session_ref_id", sa.Uuid(), sa.ForeignKey("radius_accounting_sessions.id", ondelete="CASCADE")),
            sa.Column("record_type", sa.String(20), nullable=False),
            sa.Column("event_time", sa.DateTime(), nullable=False),
            sa.Column("raw", sa.JSON(), nullable=False),
            sa.Column("created_at", sa.DateTime(), nullable=False),
        )
    if "radius_config_versions" not in existing:
        op.create_table(
            "radius_config_versions",
            sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
            sa.Column("bundle_hash", sa.String(64), nullable=False),
            sa.Column("status", sa.String(30), nullable=False),
            sa.Column("validation_status", sa.String(50)),
            sa.Column("validation_detail", sa.String(None)),
            sa.Column("redacted_files", sa.JSON(), nullable=False),
            sa.Column("created_by", sa.Uuid(), sa.ForeignKey("users.id", ondelete="SET NULL")),
            sa.Column("created_at", sa.DateTime(), nullable=False),
            sa.Column("promoted_at", sa.DateTime()),
        )
    if "radius_service_state" not in existing:
        op.create_table(
            "radius_service_state",
            sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
            sa.Column("key", sa.String(50), nullable=False, unique=True),
            sa.Column("enabled", sa.Boolean(), nullable=False),
            sa.Column("running_state", sa.String(30), nullable=False),
            sa.Column("auth_methods", sa.JSON(), nullable=False),
            sa.Column("accounting_retention_days", sa.Integer(), nullable=False),
            sa.Column("current_config_version_id", sa.Uuid(), sa.ForeignKey("radius_config_versions.id", ondelete="SET NULL")),
            sa.Column("current_config_hash", sa.String(64)),
            sa.Column("last_validation_status", sa.String(50)),
            sa.Column("last_validation_at", sa.DateTime()),
            sa.Column("last_promoted_at", sa.DateTime()),
            sa.Column("last_error", sa.String(None)),
            sa.Column("created_at", sa.DateTime(), nullable=False),
            sa.Column("updated_at", sa.DateTime(), nullable=False),
        )
    if "radius_auth_events" not in existing:
        op.create_table(
            "radius_auth_events",
            sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
            sa.Column("username", sa.String(128)),
            sa.Column("client_name", sa.String(128)),
            sa.Column("auth_type", sa.String(30), nullable=False),
            sa.Column("result", sa.String(20), nullable=False),
            sa.Column("reason", sa.String(255)),
            sa.Column("source", sa.String(30), nullable=False),
            sa.Column("created_at", sa.DateTime(), nullable=False),
        )
    _edit_roles(bind, True)


def downgrade():
    bind = op.get_bind()
    _edit_roles(bind, False)
    existing = set(sa.inspect(bind).get_table_names())
    for table in TABLES:
        if table in existing:
            op.drop_table(table)
