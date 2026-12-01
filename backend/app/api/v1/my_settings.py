"""Per-user settings — "My settings" (Alembic 0025).

Every logged-in user has their own settings (notification
preferences, their Telegram chat id, their report-delivery email and
report defaults, their own NetBox connection). These endpoints serve
ONLY the caller's own rows:

- GET /my-settings — the caller's effective settings (defaults
  merged over stored rows; secrets masked).
- PUT /my-settings — update the caller's own settings. Only the
  per-user keys are accepted (anything else is a 400); a masked
  secret ("********") or "" keeps the stored secret.
- GET/PUT /my-settings/{user_id} — the same, addressed by id: the
  caller may only address THEMSELVES. Any other user_id is a 403 —
  for every caller, including a superadmin. (A superadmin reads the
  SYSTEM settings, never another user's personal settings; that
  privacy rule is explicit.) A non-self id is 403 whether or not
  that user exists, so the endpoint never leaks user existence.

Anonymous callers get 401 (get_current_user). There is deliberately
no list endpoint: nobody enumerates other users' settings.
"""
from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from ...auth import get_current_user
from ...database import get_db
from ...models import User, UserSetting
from ...permissions import refresh_role_permissions, require_permission
from ...services.audit import write_audit
from ...services.dashboard_widgets import DEFAULT_LAYOUT, DEFAULT_RANGE
from ...services.user_settings import (
    MASKED_SECRET, SECRET_KEYS, USER_SETTING_KEYS, get_user_settings,
    resolve_telegram, validate_user_setting,
)

router = APIRouter()


def _require_self(user_id: uuid.UUID, user: User) -> None:
    if user_id != user.id:
        raise HTTPException(
            status_code=403,
            detail="You can only view or change your own settings. "
                   "Even a superadmin cannot read another user's "
                   "personal settings — system settings live under "
                   "GET /settings instead.")


def _read(db: Session, user: User) -> dict:
    return get_user_settings(db, user)


def _write(db: Session, user: User, payload: dict) -> dict:
    if not isinstance(payload, dict) or not payload:
        raise HTTPException(status_code=400,
                            detail="Settings payload must be a non-empty JSON object")
    unknown = sorted(set(payload) - set(USER_SETTING_KEYS))
    if unknown:
        raise HTTPException(
            status_code=400,
            detail=f"Unknown per-user setting key(s): {', '.join(unknown)}. "
                   f"Accepted keys: {', '.join(USER_SETTING_KEYS)}. "
                   f"System settings (SMTP server, Telegram bot token, "
                   f"scanning scope, RADIUS) live under PUT /settings "
                   f"and are superadmin-only.")
    # 1.17.12 (§7): saving the inventory_columns choice requires
    # inventory.customise — a caller without it gets a 403 naming the
    # key (the same wording require_permission uses). Reading the
    # choice and viewing with the default columns needs only
    # inventory.view, so this gate is save-time only.
    perms = refresh_role_permissions(db, user)
    if "inventory_columns" in payload and "inventory.customise" not in perms:
        raise HTTPException(
            status_code=403,
            detail="Requires permission 'inventory.customise'")
    stored = {}
    for k, v in payload.items():
        try:
            # Fresh permissions only for the new key: the dashboard
            # keys keep their existing resolution from user.role, so
            # their behaviour is unchanged.
            if k == "inventory_columns":
                stored[k] = validate_user_setting(k, v, user=user, permissions=perms)
            else:
                stored[k] = validate_user_setting(k, v, user=user)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
    for k, v in stored.items():
        # A secret is only overwritten by a real new value: an empty
        # string or the masked placeholder means "keep what is stored"
        # (same convention as the global secrets in settings.py).
        if k in SECRET_KEYS and (not payload[k] or payload[k] == MASKED_SECRET):
            continue
        row = (db.query(UserSetting)
               .filter(UserSetting.user_id == user.id,
                       UserSetting.key == k).first())
        if row:
            row.value = v
        else:
            db.add(UserSetting(user_id=user.id, key=k, value=v))
    db.commit()
    return get_user_settings(db, user)


@router.get("/my-settings")
def get_my_settings(db: Session = Depends(get_db),
                    user: User = Depends(get_current_user)):
    return _read(db, user)


@router.put("/my-settings")
def update_my_settings(payload: dict, request: Request,
                       db: Session = Depends(get_db),
                       user: User = Depends(get_current_user)):
    out = _write(db, user, payload)
    write_audit(db, action="my_settings_updated", component="my_settings",
                description=f"Own settings updated: {', '.join(payload.keys())}",
                user=user, ip_address=request.client.host if request.client else None)
    return out


@router.delete("/my-settings/dashboard")
def reset_dashboard(request: Request, db: Session = Depends(get_db),
                    user: User = Depends(require_permission("dashboard.customise"))):
    """Reset-to-empty (§2.1/§2.6, 1.15.0; tabs added 1.17.7): deletes
    the caller's dashboard_layout, dashboard_range AND dashboard_tabs
    rows — every tab starts empty again — custom widgets survive
    (reset removes the built-in widgets and restores the range to
    24h; a user's own widgets stay exactly as they are). Returns the
    empty defaults."""
    (db.query(UserSetting)
       .filter(UserSetting.user_id == user.id,
               UserSetting.key.in_(("dashboard_layout", "dashboard_range",
                                    "dashboard_tabs")))
       .delete(synchronize_session=False))
    db.commit()
    write_audit(db, action="my_settings_updated", component="my_settings",
                description="Dashboard reset to empty (layout, range and tabs)",
                user=user, ip_address=request.client.host if request.client else None)
    return {"dashboard_layout": dict(DEFAULT_LAYOUT),
            "dashboard_range": dict(DEFAULT_RANGE),
            "dashboard_tabs": {"active": "global", "tabs": {}, "seen": {}}}


@router.get("/my-settings/{user_id}")
def get_my_settings_for(user_id: uuid.UUID, db: Session = Depends(get_db),
                        user: User = Depends(get_current_user)):
    _require_self(user_id, user)
    return _read(db, user)


@router.put("/my-settings/{user_id}")
def update_my_settings_for(user_id: uuid.UUID, payload: dict, request: Request,
                           db: Session = Depends(get_db),
                           user: User = Depends(get_current_user)):
    _require_self(user_id, user)
    out = _write(db, user, payload)
    write_audit(db, action="my_settings_updated", component="my_settings",
                description=f"Own settings updated: {', '.join(payload.keys())}",
                user=user, ip_address=request.client.host if request.client else None)
    return out


@router.post("/my-settings/telegram/test")
def test_my_telegram(db: Session = Depends(get_db),
                     user: User = Depends(get_current_user)):
    """Send a real Telegram test to the CALLER's own chat id, using
    the SYSTEM bot token. Any authenticated user may test their own
    Telegram (the admin test endpoint needs notifications.manage).
    A missing system token or chat id is an honest 400; a failed
    delivery is a 502 — never a fake "ok"."""
    token, chat_id = resolve_telegram(db, {}, user.id)
    if not token:
        raise HTTPException(
            status_code=400,
            detail="Telegram bot token is not configured yet — ask a "
                   "superadmin to set it in System settings")
    if not chat_id:
        raise HTTPException(
            status_code=400,
            detail="Set your Telegram chat id in My settings first")
    try:
        import httpx
        r = httpx.post(f"https://api.telegram.org/bot{token}/sendMessage",
                       json={"chat_id": chat_id,
                             "text": "MosNIC notification test"}, timeout=10)
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"Telegram test failed: {e}")
    if r.status_code != 200:
        raise HTTPException(status_code=502,
                            detail=f"Telegram test failed: HTTP {r.status_code}: {r.text[:200]}")
    return {"status": "sent", "channel": "telegram", "http_status": r.status_code}
