"""Customisable roles (RBAC).

Revision ID: 000X  (kept as the literal id — the live DB already ran
this chain with revision "000X", so renumbering would diverge from
the deployed history. Do NOT rename it.)
Revises: 0006  (wired by the integration coordinator 2026-11-28:
chain 0006 -> 000X -> 0011 -> 0012 -> 0013 -> 0014 -> 0015 -> 0016,
single head 0016.)

What it does:
  1. Creates the `roles` table (id UUID PK, name unique, description,
     is_builtin, permissions JSON list of plain strings — NEVER a
     Postgres ENUM) and seeds the four built-in roles with their
     default permission sets (snapshot of backend/app/permissions.py
     BASE_ROLES — duplicated here on purpose: migrations must never
     import app code).
  2. Adds users.role_id (FK -> roles.id), backfills it from the old
     users.role enum (admin -> superadmin, network_admin -> senior,
     readonly -> junior; anything unknown -> junior), then sets
     role_id NOT NULL (Postgres only — SQLite cannot ALTER NULL-ness).
  3. Drops the old users.role column and the Postgres `role` enum type.

Idempotent-safe on re-run: every step checks first (inspector for
tables/columns, check-then-insert for the seed rows, backfill only
touches NULL role_ids). SQLite-safe: the column drop uses batch mode
on SQLite, and Postgres-only DDL is guarded by dialect checks.
Downgrade restores the enum column (best-effort), backfills it from
the roles table, then drops role_id and the roles table.
"""
revision = "000X"
down_revision = "0006"  # wired by coordinator 2026-11-28: chain 0006 -> 000X -> 0011 -> 0012 -> 0013 -> 0014 -> 0015 -> 0016
branch_labels = None
depends_on = None

import uuid

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

# --- Snapshot of the built-in roles (backend/app/permissions.py) -------
# Catalogue keys are plain strings; superadmin holds every key.
_JUNIOR = [
    "dashboard.view", "system.view", "scans.view", "scans.create",
    "scans.cancel", "findings.view", "reports.view", "reports.generate",
    "inventory.view",
]
_SENIOR_EXTRA = [
    "scans.restart", "scans.archive", "scans.delete", "inventory.edit",
    "inventory.rescan", "inventory.archive", "reports.archive", "vuln.run",
    "pentest.zap", "pentest.metasploit.check", "schedules.manage",
    "profiles.manage", "reports.schedule", "integrations.manage",
]
_MANAGER_EXTRA = [
    "reports.delete", "inventory.delete", "notifications.manage",
    "users.view", "users.manage", "purge.run", "scans.purge",
    "pentest.metasploit.prove", "pentest.metasploit.full", "settings.view",
]
_ALL = list(dict.fromkeys(
    _JUNIOR + _SENIOR_EXTRA + _MANAGER_EXTRA
    + ["audit.view", "settings.edit", "roles.manage"]))

BUILTIN_ROLES = [
    ("junior",
     "Junior operator — view the dashboard and inventory, run basic "
     "scans, view findings and generate reports.",
     list(_JUNIOR)),
    ("senior",
     "Senior operator — everything a junior can do, plus managing "
     "scans, inventory, schedules, profiles and vulnerability scans.",
     list(_JUNIOR) + list(_SENIOR_EXTRA)),
    ("manager",
     "Manager — everything a senior can do, plus user management, "
     "purge actions and the advanced Metasploit tiers.",
     list(_JUNIOR) + list(_SENIOR_EXTRA) + list(_MANAGER_EXTRA)),
    ("superadmin",
     "Super admin — every permission, including settings and role "
     "management.",
     list(_ALL)),
]

# Old users.role value -> new role name. SQLAlchemy's Enum stores
# member NAMES in Postgres ("ADMIN") while the values are lowercase
# ("admin"); accept both (and anything else -> junior).
LEGACY_ROLE_MAP = {
    "admin": "superadmin",
    "network_admin": "senior",
    "readonly": "junior",
}


def map_old_role(value) -> str:
    """Map one stored old-role value to a new role name (junior when
    the value is missing or unknown). Used by upgrade() and covered by
    tests/test_rbac.py."""
    if value is None:
        return "junior"
    return LEGACY_ROLE_MAP.get(str(value).strip().lower(), "junior")


def _reverse_map(new_name: str) -> str:
    for old, new in LEGACY_ROLE_MAP.items():
        if new == new_name:
            return old
    return "readonly"


def upgrade() -> None:
    bind = op.get_bind()
    dialect = bind.dialect.name
    insp = sa.inspect(bind)

    # 1. roles table ------------------------------------------------------
    if "roles" not in insp.get_table_names():
        op.create_table(
            "roles",
            sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
            sa.Column("name", sa.String(100), nullable=False),
            sa.Column("description", sa.Text(), nullable=True),
            sa.Column("is_builtin", sa.Boolean(), nullable=False,
                      server_default=sa.false()),
            sa.Column("permissions", sa.JSON(), nullable=False),
            sa.Column("created_at", sa.DateTime(), nullable=False),
            sa.Column("updated_at", sa.DateTime(), nullable=True),
            sa.UniqueConstraint("name"),
        )
        op.create_index("ix_roles_name", "roles", ["name"])

    # Seed the built-in roles (check-then-insert by name, so a re-run
    # or a DB where ensure_builtin_roles() already ran is a no-op).
    roles_tbl = sa.table(
        "roles",
        sa.column("id", postgresql.UUID(as_uuid=True)),
        sa.column("name", sa.String(100)),
        sa.column("description", sa.Text()),
        sa.column("is_builtin", sa.Boolean()),
        sa.column("permissions", sa.JSON()),
        sa.column("created_at", sa.DateTime()),
    )
    existing = {r[0] for r in bind.execute(
        sa.select(roles_tbl.c.name)).fetchall()}
    from datetime import datetime
    now = datetime.utcnow()
    for name, description, permissions in BUILTIN_ROLES:
        if name not in existing:
            bind.execute(roles_tbl.insert().values(
                id=uuid.uuid4(), name=name, description=description,
                is_builtin=True, permissions=list(permissions),
                created_at=now))

    role_ids = {r[1]: r[0] for r in bind.execute(
        sa.select(roles_tbl.c.id, roles_tbl.c.name)).fetchall()}
    junior_id = role_ids.get("junior")
    if junior_id is None:  # pragma: no cover - seed above always adds it
        raise RuntimeError("RBAC migration: junior role was not seeded")

    # 2. users.role_id ----------------------------------------------------
    user_cols = {c["name"] for c in insp.get_columns("users")}
    if "role_id" not in user_cols:
        op.add_column("users", sa.Column(
            "role_id", postgresql.UUID(as_uuid=True), nullable=True))
        # SQLite needs a fresh inspector view after DDL.
        insp = sa.inspect(bind)
        user_cols = {c["name"] for c in insp.get_columns("users")}

    users_tbl = sa.table(
        "users",
        sa.column("id", postgresql.UUID(as_uuid=True)),
        sa.column("role", sa.String(50)),
        sa.column("role_id", postgresql.UUID(as_uuid=True)),
    )
    if "role" in user_cols:
        # Backfill from the old enum column (only rows still NULL,
        # so a re-run never overwrites an already-assigned role).
        for user_id, old_role in bind.execute(
                sa.select(users_tbl.c.id, users_tbl.c.role)
                .where(users_tbl.c.role_id.is_(None))).fetchall():
            new_id = role_ids.get(map_old_role(old_role), junior_id)
            bind.execute(users_tbl.update().where(
                users_tbl.c.id == user_id).values(role_id=new_id))
    # Any row still NULL (no old column, or a NULL old value) -> junior.
    bind.execute(users_tbl.update().where(
        users_tbl.c.role_id.is_(None)).values(role_id=junior_id))

    # 3. role_id NOT NULL (Postgres only — SQLite cannot change a
    # column's nullability with ALTER, and the model enforces it).
    if dialect == "postgresql":
        op.alter_column("users", "role_id", nullable=False,
                        existing_type=postgresql.UUID(as_uuid=True))
        # FK constraint (deferred creation so the backfill above, which
        # runs before the constraint exists, cannot fail on ordering).
        op.create_foreign_key("fk_users_role_id", "users", "roles",
                              ["role_id"], ["id"])

    # 4. Drop the old enum column + type ---------------------------------
    if "role" in user_cols:
        if dialect == "sqlite":
            with op.batch_alter_table("users") as batch:
                batch.drop_column("role")
        else:
            op.drop_column("users", "role")
    if dialect == "postgresql":
        op.execute("DROP TYPE IF EXISTS role")


def downgrade() -> None:
    bind = op.get_bind()
    dialect = bind.dialect.name
    insp = sa.inspect(bind)
    user_cols = {c["name"] for c in insp.get_columns("users")}

    if "role" not in user_cols:
        if dialect == "postgresql":
            role_enum = sa.Enum("admin", "network_admin", "readonly",
                                name="role")
            role_enum.create(bind, checkfirst=True)
            op.add_column("users", sa.Column(
                "role", role_enum, nullable=True))
        else:
            op.add_column("users", sa.Column(
                "role", sa.String(50), nullable=True))

    # Backfill the enum from the roles table (superadmin -> admin, ...).
    if "roles" in insp.get_table_names() and "role_id" in user_cols:
        roles_tbl = sa.table(
            "roles",
            sa.column("id", postgresql.UUID(as_uuid=True)),
            sa.column("name", sa.String(100)),
        )
        users_tbl = sa.table(
            "users",
            sa.column("id", postgresql.UUID(as_uuid=True)),
            sa.column("role", sa.String(50)),
            sa.column("role_id", postgresql.UUID(as_uuid=True)),
        )
        names = {r[0]: r[1] for r in bind.execute(
            sa.select(roles_tbl.c.id, roles_tbl.c.name)).fetchall()}
        for user_id, role_id in bind.execute(
                sa.select(users_tbl.c.id, users_tbl.c.role_id)).fetchall():
            old = _reverse_map(names.get(role_id, "junior"))
            bind.execute(users_tbl.update().where(
                users_tbl.c.id == user_id).values(role=old))

    if "role_id" in user_cols:
        if dialect == "postgresql":
            op.drop_constraint("fk_users_role_id", "users", type_="foreignkey")
        if dialect == "sqlite":
            with op.batch_alter_table("users") as batch:
                batch.drop_column("role_id")
        else:
            op.drop_column("users", "role_id")
    if "roles" in insp.get_table_names():
        op.drop_table("roles")
    if dialect == "postgresql":
        op.execute("DROP TYPE IF EXISTS role")
