"""Per-user settings (follow-up to MosNIC Round 2, 2026-11-28).

Revision ID: 0025
Revises: 0024 (single head)

What it adds (all plain VARCHAR/JSON/Boolean — never a Postgres ENUM,
per the 0002 enum-label trap):

1. ``user_settings`` table: one row per (user, key) — the per-user
   counterpart of the global ``settings`` table. Keys are the ones in
   backend/app/services/user_settings.py (telegram_chat_id,
   telegram_enabled, notifications_enabled, report_email,
   report_default_tier, report_default_sections, netbox_url,
   netbox_token). Rows die with the user (ON DELETE CASCADE).
2. ``scheduled_reports.sections``: a JSON list of report sections for
   this schedule (NULL = the owner's per-user default sections).
3. NO new system setting row is created by DDL — but the data move
   below may INSERT one settings row (``telegram_bot_token``).

Data moves (upgrade) — what happens to each existing global row:
- Telegram (live 2026-11-28 ~19:42: exactly 2 rows, both owned by
  the admin, SAME bot token, SAME chat id; no telegram_* settings
  rows exist): when the telegram rows carry exactly ONE distinct bot
  token, that token becomes the SYSTEM setting ``telegram_bot_token``
  (the bot token is system-level, superadmin-only — it must not live
  in per-user rows any more), the token is stripped from every
  telegram row's config, and each distinct chat id is written into
  its owner's ``user_settings.telegram_chat_id`` (first chat id wins
  per user). Rows with no owner (user_id NULL) are left untouched.
  When the rows carry SEVERAL distinct bot tokens, nothing is moved
  at all — the tokens stay in the row configs, where the dispatcher
  still honours them as a legacy fallback (a single system setting
  cannot hold two different bots, so guessing would silently break
  one user's alerts). When no row carries a token, nothing is moved.
- Scheduled reports (live: 2 rows, both created_by = UUIDs of temp
  users who have since been deleted): a report whose created_by is
  NULL or names no existing user is re-assigned to the earliest-
  created superadmin, so it stays visible and editable instead of
  becoming an orphan nobody can see (the API is owner-scoped after
  this revision). If no superadmin exists, the row is left as-is.
- NetBox: NOT moved. The global ``netbox_url`` / ``netbox_token``
  rows stay exactly where they are and become the SYSTEM DEFAULT —
  a user who never connects their own NetBox keeps using them
  (services/netbox.load_netbox_config resolves per-user > global >
  env). Live there are no netbox_* rows at all (NetBox not yet
  configured), so this is a no-op in practice.
- Notification rows of other channels, webhooks, and every other
  settings row: untouched.

Downgrade reverses the schema and, best-effort, the Telegram data
move: for every user who has a ``telegram_chat_id`` setting, their
telegram rows get the chat id (and the system bot token, when one is
stored) written back into the row config, then the
``telegram_bot_token`` settings row is deleted and the
``user_settings`` table + ``scheduled_reports.sections`` column are
dropped. The scheduled-report re-assignment is NOT reversed (the
original owner UUIDs no longer exist as users — there is nothing to
restore them to). The backfill is data, not schema — same convention
as 0023's tag backfill.
"""
revision = "0025"
down_revision = "0024"
branch_labels = None
depends_on = None

import json

import sqlalchemy as sa

from alembic import op


def _parse_config(raw):
    """A notification_settings.config value as a dict, whether the
    driver returned JSON text (SQLite) or an object (Postgres)."""
    if raw is None:
        return {}
    if isinstance(raw, dict):
        return dict(raw)
    try:
        parsed = json.loads(raw)
    except (ValueError, TypeError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def upgrade() -> None:
    op.create_table(
        "user_settings",
        sa.Column("user_id", sa.UUID(), nullable=False),
        sa.Column("key", sa.String(100), nullable=False),
        sa.Column("value", sa.Text(), nullable=True),
        sa.Column("updated_at", sa.DateTime(), nullable=True),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("user_id", "key"),
    )
    op.create_index("ix_user_settings_user_id", "user_settings", ["user_id"])
    with op.batch_alter_table("scheduled_reports") as batch:
        batch.add_column(sa.Column("sections", sa.JSON(), nullable=True))

    conn = op.get_bind()

    notif = sa.table(
        "notification_settings",
        sa.column("id", sa.UUID()),
        sa.column("user_id", sa.UUID()),
        sa.column("channel", sa.String(50)),
        sa.column("config", sa.JSON()),
    )
    settings_t = sa.table(
        "settings",
        sa.column("key", sa.String(100)),
        sa.column("value", sa.Text()),
        sa.column("updated_at", sa.DateTime()),
    )
    user_settings = sa.table(
        "user_settings",
        sa.column("user_id", sa.UUID()),
        sa.column("key", sa.String(100)),
        sa.column("value", sa.Text()),
        sa.column("updated_at", sa.DateTime()),
    )

    # --- Telegram: one distinct bot token -> system setting; chat ids
    # -> each owner's per-user setting; strip both from row configs.
    telegram_rows = conn.execute(
        sa.select(notif.c.id, notif.c.user_id, notif.c.config)
        .where(notif.c.channel == "telegram")).all()
    parsed = [(r[0], r[1], _parse_config(r[2])) for r in telegram_rows]
    tokens = {c.get("bot_token") for _, _, c in parsed
              if c.get("bot_token")}
    if len(tokens) == 1:
        (token,) = tokens
        existing = conn.execute(
            sa.select(sa.literal(1)).select_from(settings_t)
            .where(settings_t.c.key == "telegram_bot_token")).first()
        if existing is None:
            conn.execute(settings_t.insert().values(
                key="telegram_bot_token", value=token))
        seen_chat: dict = {}
        for row_id, user_id, cfg in parsed:
            if user_id is None:
                continue
            chat = cfg.get("chat_id")
            if chat and user_id not in seen_chat:
                seen_chat[user_id] = str(chat)
                already = conn.execute(
                    sa.select(sa.literal(1)).select_from(user_settings)
                    .where((user_settings.c.user_id == user_id)
                           & (user_settings.c.key == "telegram_chat_id"))).first()
                if already is None:
                    conn.execute(user_settings.insert().values(
                        user_id=user_id, key="telegram_chat_id",
                        value=str(chat)))
            new_cfg = {k: v for k, v in cfg.items()
                       if k not in ("bot_token", "chat_id")}
            # Pass the dict itself: the JSON column type serialises
            # it (passing json.dumps() would double-encode it).
            conn.execute(
                notif.update().where(notif.c.id == row_id)
                .values(config=new_cfg))
    # len(tokens) != 1 (0, or several distinct bots): move nothing —
    # the dispatcher still honours a row's own bot_token as a legacy
    # fallback, so no user's alerts break.

    # --- Orphaned scheduled reports -> earliest-created superadmin.
    users = sa.table(
        "users",
        sa.column("id", sa.UUID()),
        sa.column("role_id", sa.UUID()),
        sa.column("created_at", sa.DateTime()),
    )
    roles = sa.table(
        "roles",
        sa.column("id", sa.UUID()),
        sa.column("name", sa.String(100)),
    )
    sched = sa.table(
        "scheduled_reports",
        sa.column("id", sa.UUID()),
        sa.column("created_by", sa.UUID()),
    )
    superadmin = conn.execute(
        sa.select(users.c.id)
        .select_from(users.join(roles, users.c.role_id == roles.c.id))
        .where(roles.c.name == "superadmin")
        .order_by(users.c.created_at).limit(1)).first()
    if superadmin is not None:
        known_ids = {r[0] for r in conn.execute(sa.select(users.c.id)).all()}
        for row in conn.execute(
                sa.select(sched.c.id, sched.c.created_by)).all():
            if row[1] is None or row[1] not in known_ids:
                conn.execute(
                    sched.update().where(sched.c.id == row[0])
                    .values(created_by=superadmin[0]))


def downgrade() -> None:
    conn = op.get_bind()
    notif = sa.table(
        "notification_settings",
        sa.column("id", sa.UUID()),
        sa.column("user_id", sa.UUID()),
        sa.column("channel", sa.String(50)),
        sa.column("config", sa.JSON()),
    )
    settings_t = sa.table(
        "settings",
        sa.column("key", sa.String(100)),
        sa.column("value", sa.Text()),
    )
    user_settings = sa.table(
        "user_settings",
        sa.column("user_id", sa.UUID()),
        sa.column("key", sa.String(100)),
        sa.column("value", sa.Text()),
    )
    # Best-effort restore of the Telegram data move: put each owner's
    # chat id (and the system bot token, when one is stored) back into
    # their telegram rows' configs before the per-user table goes.
    token_row = conn.execute(
        sa.select(settings_t.c.value)
        .where(settings_t.c.key == "telegram_bot_token")).first()
    token = token_row[0] if token_row else None
    chats = {r[0]: r[1] for r in conn.execute(
        sa.select(user_settings.c.user_id, user_settings.c.value)
        .where(user_settings.c.key == "telegram_chat_id")).all()}
    if chats:
        for row_id, user_id, raw in conn.execute(
                sa.select(notif.c.id, notif.c.user_id, notif.c.config)
                .where(notif.c.channel == "telegram")).all():
            if user_id not in chats:
                continue
            cfg = _parse_config(raw)
            cfg["chat_id"] = chats[user_id]
            if token:
                cfg["bot_token"] = token
            # Pass the dict itself: the JSON column type serialises
            # it (passing json.dumps() would double-encode it).
            conn.execute(
                notif.update().where(notif.c.id == row_id)
                .values(config=cfg))
    conn.execute(
        settings_t.delete().where(settings_t.c.key == "telegram_bot_token"))
    with op.batch_alter_table("scheduled_reports") as batch:
        batch.drop_column("sections")
    op.drop_index("ix_user_settings_user_id", table_name="user_settings")
    op.drop_table("user_settings")
