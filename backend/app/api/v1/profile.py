"""Profile settings (1.13.0, dashboard-widgets brief §5).

All self-scoped — the caller can only ever address themselves; there
is deliberately no /{user_id} variant (unlike /my-settings/{user_id}).

- GET /my-profile → {username, email, display_name, role,
  avatar_url, totp_enabled, is_radius_user, radius_enabled}
- PUT /my-profile → partial {display_name, username, email};
  a username change requires the current password in the same
  request, is checked case-insensitively (clash → 409), and signs
  the user out on all devices BY CONSTRUCTION (the JWT subject IS
  the username — old tokens 401 after the rename, D6). Audit rows
  keep the old username, frozen (D7); only new rows use the new name.
- POST/DELETE/GET /my-profile/avatar + GET /users/{user_id}/avatar
  (§2.3): PNG/JPG only (no SVG), 1 MB cap, magic-byte validation,
  atomic write to REPORTS_DIR/avatars/avatar-<user-uuid>.<ext>,
  previous file removed on replace, Cache-Control: private,
  max-age=3600. Never touches frontend/public/mo-icon.png or the
  branding logo.

RADIUS (§5.3, read from api/v1/auth.py _login_radius_user at build
time): a RADIUS login looks the user up BY THE NAME TYPED AT LOGIN
and, when no local row matches, PROVISIONS A NEW ROW under the
RADIUS name (email <name>@radius.local, random password). So a
RADIUS-provisioned user who renames locally would be re-provisioned
under the RADIUS name on next sign-in, leaving the renamed row
orphaned — the rename cannot be done safely for them. The username
field is therefore refused (400, plain language) for
RADIUS-provisioned users while RADIUS is enabled, and GET /my-profile
reports is_radius_user + radius_enabled so the page shows the note:
"Your account is provided by RADIUS — changing the username here
will be overwritten at your next sign-in." A local user is unaffected
(RADIUS disabled, or a local account), and a RADIUS user may still
change display name and email.
"""
from __future__ import annotations

import os
import re
import uuid

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse
from sqlalchemy import func
from sqlalchemy.orm import Session

from ...auth import get_current_user, verify_password
from ...config import get_settings
from ...database import get_db
from ...models import User
from ...permissions import require_permission
from ...services.audit import write_audit
from ...services.radius import load_radius_config

router = APIRouter()

MAX_AVATAR_BYTES = 1_048_576  # 1 MB
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
RADIUS_EMAIL_SUFFIX = "@radius.local"


def _ip(request: Request) -> str | None:
    return request.client.host if request.client else None


def avatar_dir() -> str:
    return os.path.join(get_settings().REPORTS_DIR, "avatars")


def _avatar_files(user_id) -> list[str]:
    directory = avatar_dir()
    if not os.path.isdir(directory):
        return []
    prefix = f"avatar-{user_id}."
    return [os.path.join(directory, name) for name in os.listdir(directory)
            if name.startswith(prefix)]


def _avatar_path(user: User) -> str | None:
    """The stored avatar file, if the column names a file that still
    exists on disk (a stale row never breaks the endpoint)."""
    if not user.avatar_path:
        return None
    path = os.path.join(avatar_dir(), os.path.basename(user.avatar_path))
    return path if os.path.isfile(path) else None


def _is_radius_user(user: User) -> bool:
    """A user provisioned by RADIUS: the placeholder email the
    provisioner writes (api/v1/auth.py _login_radius_user)."""
    return str(user.email or "").lower().endswith(RADIUS_EMAIL_SUFFIX)


def _profile_out(user: User, db: Session) -> dict:
    role = getattr(user, "role", None)
    radius_enabled = False
    try:
        radius_enabled = load_radius_config(db).enabled
    except Exception:
        radius_enabled = False
    return {
        "username": user.username,
        "email": user.email,
        "display_name": user.display_name,
        "role": role.name if role is not None else None,
        "avatar_url": ("/api/v1/my-profile/avatar"
                       if _avatar_path(user) else None),
        "totp_enabled": bool(user.totp_enabled),
        "is_radius_user": _is_radius_user(user),
        "radius_enabled": radius_enabled,
    }


@router.get("/my-profile")
def get_my_profile(db: Session = Depends(get_db),
                   user: User = Depends(get_current_user)):
    return _profile_out(user, db)


@router.put("/my-profile")
def update_my_profile(payload: dict, request: Request,
                      db: Session = Depends(get_db),
                      user: User = Depends(require_permission("profile.edit"))):
    if not isinstance(payload, dict) or not payload:
        raise HTTPException(status_code=400,
                            detail="Profile update must be a non-empty JSON object")
    unknown = sorted(set(payload) - {"display_name", "username", "email",
                                     "current_password"})
    if unknown:
        raise HTTPException(
            status_code=400,
            detail=f"Unknown profile field(s): {', '.join(unknown)}. "
                   f"Accepted fields: display_name, username, email, "
                   f"current_password.")
    changed: list[str] = []
    username_changed = False
    # --- display name: free text, ≤ 100 chars; "" clears it.
    if "display_name" in payload:
        name = payload["display_name"]
        if name is not None:
            name = str(name).strip()
            if len(name) > 100:
                raise HTTPException(
                    status_code=400,
                    detail="Display name must be at most 100 characters")
            name = name or None
        if name != user.display_name:
            user.display_name = name
            changed.append("display_name")
    # --- username: 3–100 chars, unique case-insensitively, current
    # password required in the same request (§5.2/§5.3).
    if "username" in payload:
        new_username = str(payload["username"] or "").strip()
        if len(new_username) < 3 or len(new_username) > 100:
            raise HTTPException(
                status_code=400,
                detail="Username must be between 3 and 100 characters")
        if not _USERNAME_RE.match(new_username):
            raise HTTPException(
                status_code=400,
                detail="Username may only contain letters, numbers, dots, "
                       "underscores and hyphens")
        if new_username != user.username:
            if _is_radius_user(user):
                try:
                    radius_enabled = load_radius_config(db).enabled
                except Exception:
                    radius_enabled = False
                if radius_enabled:
                    raise HTTPException(
                        status_code=400,
                        detail="Your account is provided by RADIUS — "
                               "changing the username here will be "
                               "overwritten at your next sign-in, so the "
                               "username cannot be changed here")
            current = payload.get("current_password")
            if not current or not verify_password(str(current),
                                                  user.hashed_password):
                raise HTTPException(
                    status_code=400,
                    detail="Enter your current password to change your username")
            clash = (db.query(User)
                     .filter(func.lower(User.username) == new_username.lower(),
                             User.id != user.id).first())
            if clash is not None:
                raise HTTPException(
                    status_code=409,
                    detail="That username is already taken")
            user.username = new_username
            username_changed = True
            changed.append("username")
    # --- email: valid address, unique case-insensitively (§5.2).
    # Changing the email does NOT require the password (it is not the
    # login identity) — stated, not re-decided.
    if "email" in payload:
        new_email = str(payload["email"] or "").strip()
        if not new_email or len(new_email) > 255 or not _EMAIL_RE.match(new_email):
            raise HTTPException(
                status_code=400,
                detail="Enter a valid email address")
        if new_email.lower() != (user.email or "").lower():
            clash = (db.query(User)
                     .filter(func.lower(User.email) == new_email.lower(),
                             User.id != user.id).first())
            if clash is not None:
                raise HTTPException(
                    status_code=409,
                    detail="That email address is already in use")
            user.email = new_email
            changed.append("email")
    if not changed:
        return dict(_profile_out(user, db), username_changed=False)
    db.commit()
    db.refresh(user)
    # Audit names the FIELDS changed, never the values (§5.2). The
    # row is written AFTER the rename, so its username snapshot is
    # the NEW name; rows written before keep the old name (D7).
    write_audit(db, action="profile_updated", component="profile",
                description=f"Profile updated: {', '.join(changed)}",
                user=user, ip_address=_ip(request))
    return dict(_profile_out(user, db), username_changed=username_changed)


def _validate_avatar_bytes(data: bytes) -> str:
    """Magic-byte validation, PNG/JPG only (no SVG — §2.3). Returns
    the extension to store. Raises ValueError with a plain-language
    message."""
    if not data:
        raise ValueError("Avatar file is empty")
    if len(data) > MAX_AVATAR_BYTES:
        raise ValueError("Avatar is larger than the 1 MB limit")
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return ".png"
    if data.startswith(b"\xff\xd8\xff"):
        return ".jpg"
    raise ValueError("Avatar must be a PNG or JPG photo")


@router.post("/my-profile/avatar")
async def upload_my_avatar(request: Request, file: UploadFile = File(...),
                           db: Session = Depends(get_db),
                           user: User = Depends(require_permission("profile.edit"))):
    data = await file.read()
    try:
        ext = _validate_avatar_bytes(data)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    directory = avatar_dir()
    os.makedirs(directory, exist_ok=True)
    filename = f"avatar-{user.id}{ext}"
    final = os.path.join(directory, filename)
    tmp = os.path.join(directory, f".avatar-{user.id}.tmp")
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, final)  # atomic write (branding pattern, §2.3)
    # The previous file (any extension) is removed on replace.
    for old in _avatar_files(user.id):
        if old != final:
            try:
                os.remove(old)
            except OSError:
                pass
    user.avatar_path = filename
    db.commit()
    write_audit(db, action="profile_updated", component="profile",
                description="Profile updated: avatar",
                user=user, ip_address=_ip(request))
    return dict(_profile_out(user, db), username_changed=False)


@router.delete("/my-profile/avatar")
def delete_my_avatar(request: Request,
                     db: Session = Depends(get_db),
                     user: User = Depends(require_permission("profile.edit"))):
    for path in _avatar_files(user.id):
        try:
            os.remove(path)
        except OSError:
            pass
    user.avatar_path = None
    db.commit()
    write_audit(db, action="profile_updated", component="profile",
                description="Profile updated: avatar",
                user=user, ip_address=_ip(request))
    return dict(_profile_out(user, db), username_changed=False)


@router.get("/my-profile/avatar")
def get_my_avatar(db: Session = Depends(get_db),
                  user: User = Depends(get_current_user)):
    path = _avatar_path(user)
    if path is None:
        raise HTTPException(status_code=404, detail="No avatar uploaded yet")
    media = "image/png" if path.endswith(".png") else "image/jpeg"
    return FileResponse(path, media_type=media,
                        headers={"Cache-Control": "private, max-age=3600"})


@router.get("/users/{user_id}/avatar")
def get_user_avatar(user_id: uuid.UUID, db: Session = Depends(get_db),
                    user: User = Depends(get_current_user)):
    """Any authenticated user may see another user's avatar (a profile
    photo is public inside the app, like a username); a missing avatar
    is a 404 and the frontend falls back to the initials circle."""
    target = db.query(User).filter(User.id == user_id).first()
    if target is None:
        raise HTTPException(status_code=404, detail="User not found")
    path = _avatar_path(target)
    if path is None:
        raise HTTPException(status_code=404, detail="No avatar uploaded yet")
    media = "image/png" if path.endswith(".png") else "image/jpeg"
    return FileResponse(path, media_type=media,
                        headers={"Cache-Control": "private, max-age=3600"})
