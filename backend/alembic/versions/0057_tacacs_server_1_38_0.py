"""TACACS+ server (managed tac_plus-ng), 1.38.0.

Revision ID: 0057
Revises: 0056 (RADIUS server 1.37.0)

Creates tacacs_* tables; backfills 7 RBAC keys (256 -> 263): junior view, senior +view_accounting, manager +manage_users/
clients/policies +export_accounting, superadmin all (manage_service
superadmin-only). Custom roles untouched. Service OFF by default:
no rows seeded, no listener published.
"""
revision = "0057"
down_revision = "0056"

import json
import sqlalchemy as sa
from alembic import op
from sqlalchemy import text

ALL_KEYS = ["tacacs.view", "tacacs.manage_users", "tacacs.manage_clients",
            "tacacs.manage_policies", "tacacs.manage_service",
            "tacacs.view_accounting", "tacacs.export_accounting"]
ROLE_KEYS = {
    "junior": ["tacacs.view"],
    "senior": ["tacacs.view", "tacacs.view_accounting"],
    "manager": ["tacacs.view", "tacacs.view_accounting",
                "tacacs.manage_users", "tacacs.manage_clients",
                "tacacs.manage_policies", "tacacs.export_accounting"],
    "superadmin": ALL_KEYS,
}
TABLES = ["tacacs_events", "tacacs_service_state",
          "tacacs_config_versions", "tacacs_clients",
          "tacacs_client_groups", "tacacs_user_groups",
          "tacacs_users", "tacacs_groups", "tacacs_command_policies",
          "tacacs_av_profiles"]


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
    if "tacacs_av_profiles" not in existing:
        op.create_table("tacacs_av_profiles",
            sa.Column("id", sa.Uuid(), primary_key=True, nullable=False, unique=False),
            sa.Column("name", sa.String(128), primary_key=False, nullable=False, unique=True),
            sa.Column("description", sa.Text(), primary_key=False, nullable=True, unique=False),
            sa.Column("privilege_level", sa.Integer(), primary_key=False, nullable=False, unique=False),
            sa.Column("av_pairs", sa.JSON(), primary_key=False, nullable=False, unique=False),
            sa.Column("created_at", sa.DateTime(), primary_key=False, nullable=False, unique=False),
            sa.Column("updated_at", sa.DateTime(), primary_key=False, nullable=False, unique=False),
        )
    if "tacacs_command_policies" not in existing:
        op.create_table("tacacs_command_policies",
            sa.Column("id", sa.Uuid(), primary_key=True, nullable=False, unique=False),
            sa.Column("name", sa.String(128), primary_key=False, nullable=False, unique=True),
            sa.Column("description", sa.Text(), primary_key=False, nullable=True, unique=False),
            sa.Column("enabled", sa.Boolean(), primary_key=False, nullable=False, unique=False),
            sa.Column("default_action", sa.String(10), primary_key=False, nullable=False, unique=False),
            sa.Column("rules", sa.JSON(), primary_key=False, nullable=False, unique=False),
            sa.Column("created_at", sa.DateTime(), primary_key=False, nullable=False, unique=False),
            sa.Column("updated_at", sa.DateTime(), primary_key=False, nullable=False, unique=False),
        )
    if "tacacs_groups" not in existing:
        op.create_table("tacacs_groups",
            sa.Column("id", sa.Uuid(), primary_key=True, nullable=False, unique=False),
            sa.Column("name", sa.String(128), primary_key=False, nullable=False, unique=True),
            sa.Column("description", sa.Text(), primary_key=False, nullable=True, unique=False),
            sa.Column("enabled", sa.Boolean(), primary_key=False, nullable=False, unique=False),
            sa.Column("privilege_level", sa.Integer(), primary_key=False, nullable=True, unique=False),
            sa.Column("av_profile_id", sa.Uuid(), sa.ForeignKey("tacacs_av_profiles.id", ondelete="SET NULL"), primary_key=False, nullable=True, unique=False),
            sa.Column("command_policy_id", sa.Uuid(), sa.ForeignKey("tacacs_command_policies.id", ondelete="SET NULL"), primary_key=False, nullable=True, unique=False),
            sa.Column("allowed_client_group_ids", sa.JSON(), primary_key=False, nullable=False, unique=False),
            sa.Column("session_timeout", sa.Integer(), primary_key=False, nullable=True, unique=False),
            sa.Column("idle_timeout", sa.Integer(), primary_key=False, nullable=True, unique=False),
            sa.Column("created_at", sa.DateTime(), primary_key=False, nullable=False, unique=False),
            sa.Column("updated_at", sa.DateTime(), primary_key=False, nullable=False, unique=False),
        )
    if "tacacs_users" not in existing:
        op.create_table("tacacs_users",
            sa.Column("id", sa.Uuid(), primary_key=True, nullable=False, unique=False),
            sa.Column("username", sa.String(128), primary_key=False, nullable=False, unique=True),
            sa.Column("display_name", sa.String(255), primary_key=False, nullable=True, unique=False),
            sa.Column("description", sa.Text(), primary_key=False, nullable=True, unique=False),
            sa.Column("enabled", sa.Boolean(), primary_key=False, nullable=False, unique=False),
            sa.Column("password_hash", sa.Text(), primary_key=False, nullable=True, unique=False),
            sa.Column("enable_password_hash", sa.Text(), primary_key=False, nullable=True, unique=False),
            sa.Column("primary_group_id", sa.Uuid(), sa.ForeignKey("tacacs_groups.id", ondelete="SET NULL"), primary_key=False, nullable=True, unique=False),
            sa.Column("privilege_level", sa.Integer(), primary_key=False, nullable=True, unique=False),
            sa.Column("av_profile_id", sa.Uuid(), sa.ForeignKey("tacacs_av_profiles.id", ondelete="SET NULL"), primary_key=False, nullable=True, unique=False),
            sa.Column("command_policy_id", sa.Uuid(), sa.ForeignKey("tacacs_command_policies.id", ondelete="SET NULL"), primary_key=False, nullable=True, unique=False),
            sa.Column("valid_from", sa.DateTime(), primary_key=False, nullable=True, unique=False),
            sa.Column("valid_until", sa.DateTime(), primary_key=False, nullable=True, unique=False),
            sa.Column("linked_mosnic_user_id", sa.Uuid(), sa.ForeignKey("users.id", ondelete="SET NULL"), primary_key=False, nullable=True, unique=False),
            sa.Column("last_auth_at", sa.DateTime(), primary_key=False, nullable=True, unique=False),
            sa.Column("last_auth_result", sa.String(20), primary_key=False, nullable=True, unique=False),
            sa.Column("failure_count", sa.Integer(), primary_key=False, nullable=False, unique=False),
            sa.Column("created_at", sa.DateTime(), primary_key=False, nullable=False, unique=False),
            sa.Column("updated_at", sa.DateTime(), primary_key=False, nullable=False, unique=False),
        )
    if "tacacs_user_groups" not in existing:
        op.create_table("tacacs_user_groups",
            sa.Column("id", sa.Uuid(), primary_key=True, nullable=False, unique=False),
            sa.Column("group_id", sa.Uuid(), sa.ForeignKey("tacacs_groups.id", ondelete="CASCADE"), primary_key=False, nullable=False, unique=False),
            sa.Column("user_id", sa.Uuid(), sa.ForeignKey("tacacs_users.id", ondelete="CASCADE"), primary_key=False, nullable=False, unique=False),
            sa.Column("created_at", sa.DateTime(), primary_key=False, nullable=False, unique=False),
            sa.UniqueConstraint("group_id", "user_id", name="uq_tacacs_user_groups_group_user"),
        )
    if "tacacs_client_groups" not in existing:
        op.create_table("tacacs_client_groups",
            sa.Column("id", sa.Uuid(), primary_key=True, nullable=False, unique=False),
            sa.Column("name", sa.String(128), primary_key=False, nullable=False, unique=True),
            sa.Column("description", sa.Text(), primary_key=False, nullable=True, unique=False),
            sa.Column("created_at", sa.DateTime(), primary_key=False, nullable=False, unique=False),
            sa.Column("updated_at", sa.DateTime(), primary_key=False, nullable=False, unique=False),
        )
    if "tacacs_clients" not in existing:
        op.create_table("tacacs_clients",
            sa.Column("id", sa.Uuid(), primary_key=True, nullable=False, unique=False),
            sa.Column("name", sa.String(128), primary_key=False, nullable=False, unique=True),
            sa.Column("ip_or_cidr", sa.String(64), primary_key=False, nullable=False, unique=False),
            sa.Column("description", sa.Text(), primary_key=False, nullable=True, unique=False),
            sa.Column("secret_encrypted", sa.Text(), primary_key=False, nullable=True, unique=False),
            sa.Column("secret_rotated_at", sa.DateTime(), primary_key=False, nullable=True, unique=False),
            sa.Column("enabled", sa.Boolean(), primary_key=False, nullable=False, unique=False),
            sa.Column("client_group_id", sa.Uuid(), sa.ForeignKey("tacacs_client_groups.id", ondelete="SET NULL"), primary_key=False, nullable=True, unique=False),
            sa.Column("inventory_device_id", sa.Uuid(), primary_key=False, nullable=True, unique=False),
            sa.Column("allowed_group_ids", sa.JSON(), primary_key=False, nullable=False, unique=False),
            sa.Column("break_glass_confirmed", sa.Boolean(), primary_key=False, nullable=False, unique=False),
            sa.Column("last_seen_at", sa.DateTime(), primary_key=False, nullable=True, unique=False),
            sa.Column("last_auth_result", sa.String(20), primary_key=False, nullable=True, unique=False),
            sa.Column("created_at", sa.DateTime(), primary_key=False, nullable=False, unique=False),
            sa.Column("updated_at", sa.DateTime(), primary_key=False, nullable=False, unique=False),
        )
    if "tacacs_config_versions" not in existing:
        op.create_table("tacacs_config_versions",
            sa.Column("id", sa.Uuid(), primary_key=True, nullable=False, unique=False),
            sa.Column("config_hash", sa.String(64), primary_key=False, nullable=False, unique=False),
            sa.Column("status", sa.String(30), primary_key=False, nullable=False, unique=False),
            sa.Column("validation_status", sa.String(50), primary_key=False, nullable=True, unique=False),
            sa.Column("validation_detail", sa.Text(), primary_key=False, nullable=True, unique=False),
            sa.Column("redacted_summary", sa.JSON(), primary_key=False, nullable=False, unique=False),
            sa.Column("created_by", sa.Uuid(), sa.ForeignKey("users.id", ondelete="SET NULL"), primary_key=False, nullable=True, unique=False),
            sa.Column("created_at", sa.DateTime(), primary_key=False, nullable=False, unique=False),
            sa.Column("promoted_at", sa.DateTime(), primary_key=False, nullable=True, unique=False),
        )
    if "tacacs_service_state" not in existing:
        op.create_table("tacacs_service_state",
            sa.Column("id", sa.Uuid(), primary_key=True, nullable=False, unique=False),
            sa.Column("key", sa.String(50), primary_key=False, nullable=False, unique=True),
            sa.Column("enabled", sa.Boolean(), primary_key=False, nullable=False, unique=False),
            sa.Column("running_state", sa.String(30), primary_key=False, nullable=False, unique=False),
            sa.Column("bind_address", sa.String(64), primary_key=False, nullable=True, unique=False),
            sa.Column("port", sa.Integer(), primary_key=False, nullable=False, unique=False),
            sa.Column("accounting_retention_days", sa.Integer(), primary_key=False, nullable=False, unique=False),
            sa.Column("break_glass_checklist", sa.JSON(), primary_key=False, nullable=False, unique=False),
            sa.Column("current_config_version_id", sa.Uuid(), sa.ForeignKey("tacacs_config_versions.id", ondelete="SET NULL"), primary_key=False, nullable=True, unique=False),
            sa.Column("current_config_hash", sa.String(64), primary_key=False, nullable=True, unique=False),
            sa.Column("last_validation_status", sa.String(50), primary_key=False, nullable=True, unique=False),
            sa.Column("last_validation_at", sa.DateTime(), primary_key=False, nullable=True, unique=False),
            sa.Column("last_promoted_at", sa.DateTime(), primary_key=False, nullable=True, unique=False),
            sa.Column("last_accounting_at", sa.DateTime(), primary_key=False, nullable=True, unique=False),
            sa.Column("last_error", sa.Text(), primary_key=False, nullable=True, unique=False),
            sa.Column("created_at", sa.DateTime(), primary_key=False, nullable=False, unique=False),
            sa.Column("updated_at", sa.DateTime(), primary_key=False, nullable=False, unique=False),
        )
    if "tacacs_events" not in existing:
        op.create_table("tacacs_events",
            sa.Column("id", sa.Uuid(), primary_key=True, nullable=False, unique=False),
            sa.Column("dedupe_key", sa.String(64), primary_key=False, nullable=False, unique=True),
            sa.Column("event_type", sa.String(30), primary_key=False, nullable=False, unique=False),
            sa.Column("event_time", sa.DateTime(), primary_key=False, nullable=False, unique=False),
            sa.Column("username", sa.String(128), primary_key=False, nullable=True, unique=False),
            sa.Column("client_id", sa.Uuid(), sa.ForeignKey("tacacs_clients.id", ondelete="SET NULL"), primary_key=False, nullable=True, unique=False),
            sa.Column("client_name", sa.String(128), primary_key=False, nullable=True, unique=False),
            sa.Column("source_address", sa.String(64), primary_key=False, nullable=True, unique=False),
            sa.Column("session_id", sa.String(128), primary_key=False, nullable=True, unique=False),
            sa.Column("command", sa.Text(), primary_key=False, nullable=True, unique=False),
            sa.Column("result", sa.String(20), primary_key=False, nullable=True, unique=False),
            sa.Column("reason", sa.String(255), primary_key=False, nullable=True, unique=False),
            sa.Column("av_pairs", sa.JSON(), primary_key=False, nullable=False, unique=False),
            sa.Column("source", sa.String(30), primary_key=False, nullable=False, unique=False),
            sa.Column("created_at", sa.DateTime(), primary_key=False, nullable=False, unique=False),
        )
    _edit_roles(bind, add=True)


def downgrade():
    bind = op.get_bind()
    _edit_roles(bind, add=False)
    existing = set(sa.inspect(bind).get_table_names())
    for table in TABLES:
        if table in existing:
            op.drop_table(table)
