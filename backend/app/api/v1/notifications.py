"""Notification settings: one row per (user, channel, event_type).

Shape: NotificationSetting {id, channel, event_type, enabled, config}
where channel is email | telegram | webhook and config is a free-form
object, e.g. webhook {"url": "https://..."}, telegram {"chat_id":
"1537591525"}, email {"to": "noc@example.com"}.

OWNERSHIP (Alembic 0025): a row belongs to exactly one user and is
visible ONLY to that user — not even to a manager or superadmin (a
row for another user is a 404, never a hint that it exists). The
Telegram BOT TOKEN is a system setting (settings.telegram_bot_token,
superadmin-only) and is REJECTED in a row's config (400); a row's
chat_id falls back to its owner's per-user telegram_chat_id when the
row carries none. A stored legacy bot_token is never returned by GET
(it is shown masked), and the dispatcher still honours one as a
legacy fallback server-side.

POST /notifications/test never fakes success: webhook/telegram actually
POST, email actually sends via the settings-backed SMTP service
(services.mail — settings table first, env fallback, Yahoo/Gmail
presets) and otherwise returns an honest 400 "SMTP not configured" —
never "ok".
"""
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy.orm import Session
import uuid
from datetime import datetime, timedelta

from ...auth import get_current_user
from ...database import get_db
from ...models import NotificationSetting, User
from ...permissions import require_permission
from ...schemas import (BulkIdsIn, NotificationPurgeIn, NotificationSettingIn,
                        NotificationSettingOut, NotificationSettingUpdate)
from ...services.audit import write_audit
from ...services.mail import SmtpNotConfigured, recipients_from_config, send_mail
from ...services.user_settings import MASKED_SECRET, resolve_telegram

router = APIRouter()
CHANNELS = {"email", "telegram", "webhook"}


def _visible_to(db: Session, setting_id: uuid.UUID, user: User) -> NotificationSetting:
    row = db.query(NotificationSetting).filter(NotificationSetting.id == setting_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Notification setting not found")
    # A row is visible ONLY to its owner. Managers and superadmins
    # used to see any row (users.manage) — that ended with the
    # per-user settings work (Alembic 0025): personal notification
    # settings are private, and everyone else gets a 404, never a
    # hint that the row exists. (The purge endpoint below is the one
    # exception: purge.run is an admin-wide bulk operation that
    # deletes by filter and returns counts, never rows.)
    if row.user_id != user.id:
        raise HTTPException(status_code=404, detail="Notification setting not found")
    return row


def _public_row(row: NotificationSetting) -> dict:
    """A row as the API returns it: a legacy bot_token stored in the
    config is masked, never returned in the clear (the token is a
    system secret now)."""
    cfg = dict(row.config or {})
    if cfg.get("bot_token"):
        cfg["bot_token"] = MASKED_SECRET
    return {"id": row.id, "channel": row.channel, "event_type": row.event_type,
            "enabled": row.enabled, "config": cfg, "archived": row.archived,
            "archived_at": row.archived_at}


def _reject_row_bot_token(config: dict | None, channel: str | None) -> None:
    """The bot token is system-level (settings.telegram_bot_token) and
    must not be stored in a per-user row any more (Alembic 0025)."""
    if channel == "telegram" and isinstance(config, dict) and config.get("bot_token"):
        raise HTTPException(
            status_code=400,
            detail="bot_token must not be stored in a notification setting: "
                   "the Telegram bot token is a system setting, set by a "
                   "superadmin in System settings. Store only your own "
                   "chat_id here (or set it once in My settings).")


@router.get("/notifications/settings", response_model=list[NotificationSettingOut])
def list_notif(archived: bool = Query(False, description="True lists only archived settings; default lists only non-archived"),
               db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    rows = (db.query(NotificationSetting)
            .filter(NotificationSetting.user_id == user.id,
                    NotificationSetting.archived == archived).all())
    return [_public_row(r) for r in rows]


def _ip(request: Request) -> str | None:
    return request.client.host if request.client else None


# --- Lifecycle: bulk + purge BEFORE the /{setting_id} routes (see scans.py).
# Archive/restore/bulk are owner-scoped via _visible_to (any
# authenticated user for their own rows ONLY — even a superadmin
# cannot touch another user's rows); purge is purge.run across all
# users (an admin-wide bulk operation that returns counts, never
# rows). ---

@router.post("/notifications/settings/bulk-archive")
def bulk_archive_notif(payload: BulkIdsIn, request: Request, db: Session = Depends(get_db),
                       user: User = Depends(get_current_user)):
    done, skipped = [], []
    for sid in payload.ids:
        try:
            row = _visible_to(db, sid, user)
        except HTTPException:
            skipped.append({"id": str(sid), "reason": "not found"})
            continue
        row.archived = True
        row.archived_at = datetime.utcnow()
        done.append(str(sid))
    db.commit()
    write_audit(db, action="notification_settings_bulk_archived", component="notifications",
                description=f"Bulk-archived {len(done)} notification setting(s): {', '.join(done)}"
                            + (f" (skipped {len(skipped)})" if skipped else ""),
                user=user, ip_address=_ip(request))
    return {"archived": len(done), "ids": done, "skipped": skipped}


@router.post("/notifications/settings/bulk-delete")
def bulk_delete_notif(payload: BulkIdsIn, request: Request, db: Session = Depends(get_db),
                      user: User = Depends(get_current_user)):
    done, skipped = [], []
    for sid in payload.ids:
        try:
            row = _visible_to(db, sid, user)
        except HTTPException:
            skipped.append({"id": str(sid), "reason": "not found"})
            continue
        db.delete(row)
        done.append(str(sid))
    db.commit()
    write_audit(db, action="notification_settings_bulk_deleted", component="notifications",
                description=f"Bulk-deleted {len(done)} notification setting(s): {', '.join(done)}"
                            + (f" (skipped {len(skipped)})" if skipped else ""),
                user=user, ip_address=_ip(request))
    return {"deleted": len(done), "ids": done, "skipped": skipped}


@router.post("/notifications/settings/purge")
def purge_notif(payload: NotificationPurgeIn, request: Request, db: Session = Depends(get_db),
                user: User = Depends(require_permission("purge.run"))):
    """Permanently delete notification settings matching the filters.
    ADMIN only, across all users (purge is an admin-wide operation, not
    scoped to the caller's own rows). No filters deletes everything —
    the UI gates this with typed confirmation."""
    q = db.query(NotificationSetting)
    if payload.archived_only:
        q = q.filter(NotificationSetting.archived == True)  # noqa: E712
    if payload.older_than_days is not None:
        cutoff = datetime.utcnow() - timedelta(days=payload.older_than_days)
        q = q.filter(NotificationSetting.created_at < cutoff)
    deleted = q.delete(synchronize_session=False)
    db.commit()
    write_audit(db, action="notification_settings_purged", component="notifications",
                description=(f"Purged {deleted} notification setting(s)"
                             f" (older_than_days={payload.older_than_days}, "
                             f"archived_only={payload.archived_only})"),
                user=user, ip_address=_ip(request))
    return {"deleted": deleted}


@router.post("/notifications/settings/{setting_id}/archive", response_model=NotificationSettingOut)
def archive_notif(setting_id: uuid.UUID, request: Request, db: Session = Depends(get_db),
                  user: User = Depends(get_current_user)):
    row = _visible_to(db, setting_id, user)
    row.archived = True
    row.archived_at = datetime.utcnow()
    db.commit()
    db.refresh(row)
    write_audit(db, action="notification_setting_archived", component="notifications",
                description=f"Notification setting {row.id} archived",
                user=user, ip_address=_ip(request))
    return _public_row(row)


@router.post("/notifications/settings/{setting_id}/restore", response_model=NotificationSettingOut)
def restore_notif(setting_id: uuid.UUID, request: Request, db: Session = Depends(get_db),
                  user: User = Depends(get_current_user)):
    row = _visible_to(db, setting_id, user)
    row.archived = False
    row.archived_at = None
    db.commit()
    db.refresh(row)
    write_audit(db, action="notification_setting_restored", component="notifications",
                description=f"Notification setting {row.id} restored",
                user=user, ip_address=_ip(request))
    return _public_row(row)


@router.post("/notifications/settings", response_model=NotificationSettingOut, status_code=201)
def create_notif(payload: NotificationSettingIn, db: Session = Depends(get_db),
                 user: User = Depends(get_current_user)):
    if payload.channel not in CHANNELS:
        raise HTTPException(status_code=400, detail=f"channel must be one of {sorted(CHANNELS)}")
    _reject_row_bot_token(payload.config, payload.channel)
    row = NotificationSetting(**payload.model_dump(), user_id=user.id)
    db.add(row)
    db.commit()
    db.refresh(row)
    return _public_row(row)


@router.put("/notifications/settings/{setting_id}", response_model=NotificationSettingOut)
def update_notif(setting_id: uuid.UUID, payload: NotificationSettingUpdate,
                 db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    row = _visible_to(db, setting_id, user)
    if payload.channel is not None and payload.channel not in CHANNELS:
        raise HTTPException(status_code=400, detail=f"channel must be one of {sorted(CHANNELS)}")
    changes = payload.model_dump(exclude_unset=True)
    # The bot token can never be (re)written through this endpoint:
    # a new/different token is a 400 (it is a system setting), a
    # masked value round-tripped from GET or the already-stored token
    # keeps the stored value, and anything else drops the key — the
    # row's config never gains a token it did not already have.
    incoming = changes.get("config")
    if isinstance(incoming, dict) and "bot_token" in incoming:
        stored_token = (row.config or {}).get("bot_token")
        new_token = incoming.get("bot_token")
        if new_token and new_token != MASKED_SECRET and new_token != stored_token:
            raise HTTPException(
                status_code=400,
                detail="bot_token must not be stored in a notification setting: "
                       "the Telegram bot token is a system setting, set by a "
                       "superadmin in System settings. Store only your own "
                       "chat_id here (or set it once in My settings).")
        changes = dict(changes)
        cfg = {k: v for k, v in incoming.items() if k != "bot_token"}
        if stored_token:
            cfg["bot_token"] = stored_token
        changes["config"] = cfg
    for k, v in changes.items():
        setattr(row, k, v)
    db.commit()
    db.refresh(row)
    return _public_row(row)


@router.delete("/notifications/settings/{setting_id}")
def delete_notif(setting_id: uuid.UUID, request: Request, db: Session = Depends(get_db),
                 user: User = Depends(get_current_user)):
    row = _visible_to(db, setting_id, user)
    db.delete(row)
    db.commit()
    write_audit(db, action="notification_setting_deleted", component="notifications",
                description=f"Notification setting {setting_id} deleted",
                user=user, ip_address=_ip(request))
    return {"status": "deleted", "id": str(setting_id)}


@router.post("/notifications/test")
def test_notif(payload: dict, db: Session = Depends(get_db),
               user: User = Depends(require_permission("notifications.manage"))):
    """Attempt a real test send. Body: {"channel": "webhook"|"telegram"|"email",
    "config": {...}} — or {"setting_id": "<uuid>"} to test a saved row
    (payload channel/config override the row's). Returns
    {"status": "sent", "channel": ..., "http_status": ...} on success.
    A missing/invalid destination is a 400; a failed delivery is a 502;
    email with no SMTP configured is an honest 400, never a fake "ok"."""
    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="Test payload must be a JSON object")
    channel = payload.get("channel")
    config = dict(payload.get("config") or {})
    if payload.get("setting_id"):
        try:
            sid = uuid.UUID(str(payload["setting_id"]))
        except ValueError:
            raise HTTPException(status_code=400, detail="setting_id must be a UUID")
        row = _visible_to(db, sid, user)
        channel = channel or row.channel
        merged = dict(row.config or {})
        merged.update(config)
        config = merged
    if channel not in CHANNELS:
        raise HTTPException(status_code=400,
                            detail=f"channel is required and must be one of {sorted(CHANNELS)}")
    if channel == "webhook":
        url = config.get("url")
        if not url:
            raise HTTPException(status_code=400, detail="webhook config.url is required for a test")
        try:
            import httpx
            r = httpx.post(url, json={"event": "test", "message": "MosNIC notification test"}, timeout=10)
        except Exception as e:
            raise HTTPException(status_code=502, detail=f"Webhook test failed: {e}")
        if r.status_code >= 400:
            raise HTTPException(status_code=502,
                                detail=f"Webhook test failed: endpoint returned HTTP {r.status_code}")
        return {"status": "sent", "channel": channel, "http_status": r.status_code}
    if channel == "telegram":
        # Token: an explicit (unmasked) bot_token in the payload — a
        # one-off test may supply one — else the SYSTEM bot token.
        # Chat: the payload/row chat_id, else the TESTER's own
        # per-user telegram_chat_id. A masked "********" token from a
        # round-tripped row is not a real token (resolve_telegram
        # drops it and falls back to the system token).
        owner_id = None
        if payload.get("setting_id"):
            owner_id = row.user_id
        else:
            owner_id = user.id
        token, chat_id = resolve_telegram(db, config, owner_id)
        if not token or not chat_id:
            raise HTTPException(
                status_code=400,
                detail="telegram requires a bot token (system setting, "
                       "superadmin-only) and a chat_id — set your own "
                       "chat id in My settings or in this row's config")
        try:
            import httpx
            r = httpx.post(f"https://api.telegram.org/bot{token}/sendMessage",
                           json={"chat_id": chat_id, "text": "MosNIC notification test"}, timeout=10)
        except Exception as e:
            raise HTTPException(status_code=502, detail=f"Telegram test failed: {e}")
        if r.status_code != 200:
            raise HTTPException(status_code=502,
                                detail=f"Telegram test failed: HTTP {r.status_code}: {r.text[:200]}")
        return {"status": "sent", "channel": channel, "http_status": r.status_code}
    if channel == "email":
        # Recipients may be config.to, config.email or config.recipients
        # (the Notifications page stores "recipients").
        recipients = recipients_from_config(config)
        if not recipients:
            raise HTTPException(
                status_code=400,
                detail="email requires a recipient address in config (to / email / recipients) for a test")
        try:
            send_mail(to=recipients, subject="MosNIC notification test",
                      body_text="MosNIC notification test — if you received this, email alerts are working.",
                      db=db)
        except SmtpNotConfigured as e:
            raise HTTPException(status_code=400, detail=str(e))
        except Exception as e:
            raise HTTPException(status_code=502, detail=f"Email test failed: {e}")
        return {"status": "sent", "channel": channel, "to": ", ".join(recipients)}
    raise HTTPException(status_code=400, detail="Unknown channel")
