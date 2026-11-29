"""Asset classification and tagging (A10, Round 2, 2026-11-28).

Revision ID: 0023
Revises: 0020, 0022 (merge — both Round 2 siblings branched off 0017,
so this revision merges those two branches. NOTE: 0019 (schedule
time / OUI, another Round 2 branch off 0017) is NOT merged here, so
after 0023 there are still two heads (0019 and 0023) — deploy with
`alembic upgrade heads`, and run the migration BEFORE recreating
the backend container, or the new image crashes on startup
referencing columns the DB does not have yet (seen 2026-11-28).)
Create Date: 2026-11-28

What it adds (all plain VARCHAR/JSON/Boolean — never a Postgres ENUM,
per the 0002 enum-label trap):

1. asset_classes table: one row per asset class (server,
   network-device, endpoint, iot, printer, storage, virtual, other).
   Seeded here with is_builtin=True; built-ins can be renamed but not
   deleted (enforced in the API). Custom classes are created via the
   API. IDs are deterministic uuid5 values (uuid5(DNS,
   "mosnic.asset_class.<name>")) so a re-run / re-seed converges on
   the same rows.
2. tags table: one row per free-form tag name (unique, case-insensitive
   in the API — the DB keeps the name as typed; the API dedupes
   case-insensitively).
3. device_tags association: (device_id, tag_id) pairs, both FKs
   ON DELETE CASCADE — deleting a device or a tag drops its links.
4. devices columns:
     asset_class_id  FK -> asset_classes.id ON DELETE SET NULL
                       (deleting a class unclassifies its devices)
     classification_source   'auto' | 'manual' | NULL
     classification_confidence  Float 0..1 (auto suggestions only)
     suggested_asset_class_id FK -> asset_classes.id SET NULL
     suggested_confidence    Float 0..1
     suggested_at / classified_at  DateTime
   The suggestion columns are what "suggest-only" mode writes (see
   backend/app/services/classification.py): in suggest mode a scan
   NEVER changes a device's class — it only records what it would
   have picked. In apply mode the class is set (source 'auto') and
   never overrides a 'manual' class.
5. Backfill: existing Device.tags JSON lists are copied into
   device_tags (creating Tag rows as needed), so tags users already
   set in the Inventory survive the move to the association table.
   The JSON column itself is kept and kept in sync on write (see
   services/classification.set_device_tags) for backward compat.

Downgrade drops the association table, the tags table, the devices
columns and the asset_classes table. The backfill is data, not
schema — not reversible by design (the JSON column still holds the
old tag lists, so no tag data is lost by a downgrade).
"""
revision = "0023"
down_revision = ("0020", "0022")  # merge point for 0020+0022; 0019 stays a second head (see docstring)
branch_labels = None
depends_on = None

import json
import uuid

import sqlalchemy as sa

from alembic import op

# Deterministic ids for the seeded classes (uuid5, DNS namespace).
_NAMESP = uuid.NAMESPACE_DNS


def _class_id(name: str) -> uuid.UUID:
    return uuid.uuid5(_NAMESP, f"mosnic.asset_class.{name}")


DEFAULT_CLASSES = [
    ("server", "Servers — physical or virtual machines running services"),
    ("network-device", "Switches, routers, firewalls, access points"),
    ("endpoint", "Desktops, laptops, tablets, phones used by people"),
    ("iot", "Smart-home / sensor / camera devices"),
    ("printer", "Printers and multifunction devices"),
    ("storage", "NAS, SAN and other storage devices"),
    ("virtual", "Hypervisors and virtualisation hosts"),
    ("other", "Anything that fits no other class"),
]


def upgrade() -> None:
    op.create_table(
        "asset_classes",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("name", sa.String(100), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("is_builtin", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("name", name="uq_asset_classes_name"),
    )
    op.create_index("ix_asset_classes_name", "asset_classes", ["name"])
    op.create_table(
        "tags",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("name", sa.String(100), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("name", name="uq_tags_name"),
    )
    op.create_index("ix_tags_name", "tags", ["name"])
    op.create_table(
        "device_tags",
        sa.Column("device_id", sa.UUID(), nullable=False),
        sa.Column("tag_id", sa.UUID(), nullable=False),
        sa.ForeignKeyConstraint(["device_id"], ["devices.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tag_id"], ["tags.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("device_id", "tag_id"),
    )
    op.create_index("ix_device_tags_tag_id", "device_tags", ["tag_id"])
    op.create_index("ix_device_tags_device_id", "device_tags", ["device_id"])

    # Batch mode for the devices columns: adding a FOREIGN KEY with a
    # plain ALTER TABLE is not supported by SQLite (and the offline
    # migration guard runs this on SQLite), while batch mode works on
    # both SQLite and Postgres.
    with op.batch_alter_table("devices") as batch:
        batch.add_column(sa.Column("asset_class_id", sa.UUID(), nullable=True))
        batch.create_foreign_key("devices_asset_class_id_fkey", "asset_classes",
                                 ["asset_class_id"], ["id"], ondelete="SET NULL")
        batch.add_column(sa.Column("classification_source", sa.String(20), nullable=True))
        batch.add_column(sa.Column("classification_confidence", sa.Float(), nullable=True))
        batch.add_column(sa.Column("suggested_asset_class_id", sa.UUID(), nullable=True))
        batch.create_foreign_key("devices_suggested_asset_class_id_fkey", "asset_classes",
                                 ["suggested_asset_class_id"], ["id"], ondelete="SET NULL")
        batch.add_column(sa.Column("suggested_confidence", sa.Float(), nullable=True))
        batch.add_column(sa.Column("suggested_at", sa.DateTime(), nullable=True))
        batch.add_column(sa.Column("classified_at", sa.DateTime(), nullable=True))
    op.create_index("ix_devices_asset_class_id", "devices", ["asset_class_id"])

    # Seed the default classes (deterministic ids — re-runnable).
    from datetime import datetime

    now = datetime.utcnow()
    conn = op.get_bind()
    asset_classes = sa.table(
        "asset_classes",
        sa.column("id", sa.UUID()),
        sa.column("name", sa.String(100)),
        sa.column("description", sa.Text()),
        sa.column("is_builtin", sa.Boolean()),
        sa.column("created_at", sa.DateTime()),
    )
    for name, description in DEFAULT_CLASSES:
        existing = conn.execute(
            sa.select(sa.literal(1)).select_from(asset_classes)
            .where(asset_classes.c.name == name)).first()
        if existing is None:
            conn.execute(asset_classes.insert().values(
                id=_class_id(name), name=name, description=description,
                is_builtin=True, created_at=now))

    # Backfill device_tags from the legacy Device.tags JSON column.
    devices = sa.table(
        "devices",
        sa.column("id", sa.UUID()),
        sa.column("tags", sa.JSON()),
    )
    tags_t = sa.table(
        "tags",
        sa.column("id", sa.UUID()),
        sa.column("name", sa.String(100)),
        sa.column("created_at", sa.DateTime()),
    )
    device_tags = sa.table(
        "device_tags",
        sa.column("device_id", sa.UUID()),
        sa.column("tag_id", sa.UUID()),
    )
    tag_ids: dict[str, uuid.UUID] = {}
    for row in conn.execute(sa.select(devices.c.id, devices.c.tags)).all():
        raw = row[1]
        if raw is None:
            continue
        names = raw if isinstance(raw, list) else None
        if names is None:
            try:
                names = json.loads(raw) if isinstance(raw, str) else None
            except (ValueError, TypeError):
                names = None
        if not names:
            continue
        seen: set[str] = set()
        for raw_name in names:
            name = str(raw_name).strip()
            if not name or name.lower() in seen:
                continue
            seen.add(name.lower())
            key = name.lower()
            if key not in tag_ids:
                existing = conn.execute(
                    sa.select(tags_t.c.id).where(
                        sa.func.lower(tags_t.c.name) == key)).first()
                if existing is not None:
                    tag_ids[key] = existing[0]
                else:
                    tid = uuid.uuid4()
                    conn.execute(tags_t.insert().values(
                        id=tid, name=name, created_at=now))
                    tag_ids[key] = tid
            conn.execute(device_tags.insert().values(
                device_id=row[0], tag_id=tag_ids[key]))


def downgrade() -> None:
    op.drop_table("device_tags")
    op.drop_table("tags")
    op.drop_index("ix_devices_asset_class_id", table_name="devices")
    # Batch mode for the devices column drops (portable to SQLite,
    # which needs table-rebuild DDL for DROP COLUMN).
    with op.batch_alter_table("devices") as batch:
        batch.drop_constraint("devices_suggested_asset_class_id_fkey", type_="foreignkey")
        batch.drop_constraint("devices_asset_class_id_fkey", type_="foreignkey")
        batch.drop_column("classified_at")
        batch.drop_column("suggested_at")
        batch.drop_column("suggested_confidence")
        batch.drop_column("suggested_asset_class_id")
        batch.drop_column("classification_confidence")
        batch.drop_column("classification_source")
        batch.drop_column("asset_class_id")
    op.drop_table("asset_classes")
