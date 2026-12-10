"""Auth: Argon2id passwords, JWT HS256 Bearer, lockout, RBAC.
No hardcoded passwords anywhere; first admin comes from the setup wizard.

WS-C (Alembic 0013): Bearer tokens may also be API keys
(``mosnic_<64 hex chars>``). A key authenticates as its owning user,
with the key's scopes (an empty scopes list means the owner's full
role permissions); revoked/expired keys are 401. last_used_at is
updated at most every 5 minutes per key (1.35.3 — a write+commit
on every authenticated request was pure overhead). The full key is never stored — only its SHA-256
hash.

Scope model: the roles system (backend/app/permissions.py) is the
permission catalogue — scope names are validated against its
ALL_PERMISSIONS, and a key's effective permissions are the owning
user's role permissions (User.permissions, read from the DB) intersected
with the key's scopes, so a key can never exceed what its owner could
do with a JWT. JWT callers are NOT scope-checked here — their
permissions are enforced by require_permission as before; require_scope
only restricts API-key callers."""
from __future__ import annotations

import hashlib
import secrets
from datetime import datetime, timedelta, timezone
from typing import Optional

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import JWTError, jwt
from sqlalchemy.orm import Session, joinedload

from .config import get_settings
from .database import get_db
from .models import ApiKey, User

settings = get_settings()
_ph = PasswordHasher()  # Argon2id by default
_bearer = HTTPBearer(auto_error=False)

MAX_FAILED_LOGINS = 5
LOCKOUT_MINUTES = 15

API_KEY_PREFIX = "mosnic_"
# Pre-rebrand keys were issued with the `nnic_` prefix; they keep
# authenticating (the lookup is by SHA-256 hash, so the prefix only
# gates which tokens are tried as API keys). New keys get `mosnic_`.
LEGACY_API_KEY_PREFIX = "nnic_"


def as_aware_utc(dt: datetime | None) -> datetime | None:
    """Normalise a datetime to aware UTC. Naive values are treated as
    UTC — the ApiKey.expires_at column is timezone-naive, so stored
    values come back naive, while the frontend sends aware ISO strings.
    Comparing aware with naive raises TypeError, so every expires_at
    comparison must go through this (fixed 2026-11-28: creating a key
    with an expiry 500'd on ``payload.expires_at <= datetime.utcnow()``)."""
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def as_naive_utc(dt: datetime | None) -> datetime | None:
    """Normalise to naive UTC for storage in timezone-naive columns
    (e.g. ApiKey.expires_at): an aware value is converted to UTC first,
    so the stored wall time is unambiguous regardless of the DB
    session timezone."""
    aware = as_aware_utc(dt)
    return aware.replace(tzinfo=None) if aware is not None else None


def hash_api_key(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def generate_api_key() -> tuple[str, str]:
    """(full key, sha256 hash). The full key is shown once at creation
    and never stored; only the hash goes in the DB."""
    secret = secrets.token_hex(32)
    return API_KEY_PREFIX + secret, hash_api_key(API_KEY_PREFIX + secret)


def api_key_prefix(key: str) -> str:
    """First 8 chars of the secret part (after the ``mosnic_`` prefix)."""
    secret = key[len(API_KEY_PREFIX):] if key.startswith(API_KEY_PREFIX) else key
    return secret[:8]


def hash_password(password: str) -> str:
    return _ph.hash(password)


def verify_password(password: str, hashed: str) -> bool:
    try:
        return _ph.verify(hashed, password)
    except Exception:
        return False


def create_access_token(subject: str, expires_minutes: int | None = None,
                        role: str | None = None) -> str:
    """JWT for `subject`. `role` is the caller's CURRENT role name
    (new RBAC name, e.g. "superadmin") — the upgrader sidecar reads
    this claim to authorise upgrades/rollbacks without the backend
    (UPGRADER_CONTRACT.md §2 stage 1); pre-upgrade tokens without the
    claim fall back to the upgrader's read-only DB role lookup."""
    exp = datetime.utcnow() + timedelta(
        minutes=expires_minutes or settings.JWT_ACCESS_TOKEN_EXPIRE_MINUTES)
    payload = {"sub": subject, "exp": exp}
    if role:
        payload["role"] = role
    return jwt.encode(payload, settings.SECRET_KEY,
                      algorithm=settings.JWT_ALGORITHM)


def decode_token(token: str) -> str:
    try:
        payload = jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.JWT_ALGORITHM])
    except JWTError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")
    sub = payload.get("sub")
    if not sub:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")
    return sub


def _user_from_api_key(token: str, db: Session) -> User | None:
    """Authenticate a Bearer API key (``mosnic_...``; pre-rebrand
    ``nnic_...`` keys still work). Returns the owning
    user with ``_api_key_scopes`` / ``_api_key_id`` attached, or None
    when the key is unknown, revoked or expired. Updates last_used_at."""
    if not (token.startswith(API_KEY_PREFIX)
            or token.startswith(LEGACY_API_KEY_PREFIX)):
        return None
    row = db.query(ApiKey).filter(ApiKey.key_hash == hash_api_key(token)).first()
    if not row or row.revoked:
        return None
    if row.expires_at is not None and as_aware_utc(row.expires_at) <= datetime.now(timezone.utc):
        return None
    user = db.query(User).options(joinedload(User.role)).filter(
        User.id == row.user_id).first()
    if not user or not user.is_active:
        return None
    # Empty scopes = the owner's full role permissions (see ApiKey
    # docstring). User.permissions reads the DB-backed Role row.
    scopes = list(row.scopes or []) or list(user.permissions or [])
    user._api_key_scopes = scopes  # type: ignore[attr-defined]
    user._api_key_id = str(row.id)  # type: ignore[attr-defined]
    # 1.35.3: throttle the last_used write — API clients polling
    # every few seconds each forced a commit. 5-minute granularity
    # is all the UI/audit use of this field needs.
    now = datetime.utcnow()
    last = as_naive_utc(row.last_used_at)
    if last is None or (now - last) >= timedelta(minutes=5):
        row.last_used_at = now
        db.commit()
    return user


def get_current_user(
    creds: HTTPAuthorizationCredentials | None = Depends(_bearer),
    db: Session = Depends(get_db),
) -> User:
    if creds is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Not authenticated")
    token = creds.credentials
    try:
        username = decode_token(token)
    except HTTPException:
        # Not a JWT — it may be an API key. A revoked/expired/unknown
        # key is a 401 either way (never reveal which).
        user = _user_from_api_key(token, db)
        if user is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")
        return user
    # Eager-load the role: response models (UserOut) read it during
    # serialisation, and permission checks must see the current row.
    user = db.query(User).options(joinedload(User.role)).filter(
        User.username == username).first()
    if not user or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid user")
    return user


def require_scope(permission: str):
    """Dependency for endpoints that want a permission check on API-key
    callers. JWT callers pass (permissions enforced separately via
    require_permission); an API-key caller needs ``permission`` in the
    key's scopes."""
    def _dep(user: User = Depends(get_current_user)) -> User:
        scopes = getattr(user, "_api_key_scopes", None)
        if scopes is not None and permission not in scopes:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                                detail=f"API key lacks required scope: {permission}")
        return user
    return _dep


def is_locked(user: User) -> bool:
    return bool(user.locked_until and user.locked_until > datetime.utcnow())
