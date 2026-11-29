"""TOTP two-factor authentication (WS-E).

Secret encryption at rest — mechanism (recorded):
  Fernet key = base64.urlsafe_b64encode(SHA-256(SECRET_KEY)).
  Fernet is AES-128-CBC + HMAC-SHA256 (authenticated encryption) from
  the `cryptography` package, which is already a transitive dependency
  via python-jose[cryptography]. No new key material is stored anywhere:
  the key is derived from the app's existing SECRET_KEY env var on every
  use. Consequence: rotating SECRET_KEY orphans every stored TOTP
  secret (decryption fails) — affected users must be reset by a
  superadmin (POST /auth/totp/reset/{user_id}) and set TOTP up again.
  That reset path is the documented recovery route; it is also why
  setup is opt-in and totp_required_roles defaults to [].

Backup codes: 10 per user, each `XXXX-XXXX` from an unambiguous
alphabet, stored ONLY as SHA-256 hex digests (JSON list on the user
row). Plaintext codes are returned once, at verify-setup time, and
never again. Each code is consumed (removed from the list) on first
use; a used code never verifies again.

Pending-login tokens: after a correct password for a TOTP-enabled
user, login returns a short-lived single-use `totp_token` (signed JWT,
purpose="totp", 5-minute expiry, random jti) and NO access token.
Rate limits (exact): at most 5 failed code attempts per totp_token;
the 5th failure invalidates the token (the user must sign in with
their password again to get a fresh one). A successful verification
also consumes the token. Attempt counters live in process memory
(single-backend deployment; a multi-worker deployment would need
them in Redis — noted for the coordinator).

RADIUS: TOTP applies to LOCAL DB auth only. A RADIUS Access-Accept
issues a JWT immediately and never asks for a TOTP code (the RADIUS
server owns that user's second factor, if any). A RADIUS outage that
falls back to local DB auth DOES go through TOTP, because that path
is local authentication.
"""
from __future__ import annotations

import base64
import hashlib
import io
import json
import secrets
import string
import threading
import uuid
from datetime import datetime, timedelta

import pyotp
import qrcode
from cryptography.fernet import Fernet, InvalidToken
from jose import JWTError, jwt
from sqlalchemy.orm import Session

from ..config import get_settings
from ..models import Setting, User

ISSUER = "MosNIC"

# --- pending-login token limits (see module docstring) -------------------
TOTP_TOKEN_EXPIRE_MINUTES = 5
TOTP_MAX_FAILURES = 5  # failed code attempts per totp_token, then it dies
TOTP_WINDOW = 1  # pyotp verify window: accept ±1 30s step (clock skew)
BACKUP_CODE_COUNT = 10

_lock = threading.Lock()
_used_totp_tokens: set[str] = set()  # jti values already redeemed
_totp_failures: dict[str, int] = {}  # jti -> failed attempts so far

_BACKUP_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # no 0/O/1/I


def _fernet() -> Fernet:
    """Fernet keyed by SHA-256(SECRET_KEY) — see module docstring."""
    digest = hashlib.sha256(get_settings().SECRET_KEY.encode("utf-8")).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def encrypt_totp_secret(secret: str) -> str:
    return _fernet().encrypt(secret.encode("utf-8")).decode("utf-8")


def decrypt_totp_secret(encrypted: str | None) -> str | None:
    """Returns the plaintext secret, or None when there is nothing stored
    or the stored value cannot be decrypted (e.g. SECRET_KEY rotated —
    caller treats that as 'TOTP unusable, needs superadmin reset')."""
    if not encrypted:
        return None
    try:
        return _fernet().decrypt(encrypted.encode("utf-8")).decode("utf-8")
    except (InvalidToken, ValueError):
        return None


def generate_totp_secret() -> str:
    return pyotp.random_base32()


def provisioning_uri(secret: str, username: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name=ISSUER)


def qr_code_data_uri(uri: str) -> str:
    """PNG QR code of the otpauth URI as a data: URI (no file written)."""
    img = qrcode.make(uri)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode("ascii")


def _normalise_code(code: str) -> str:
    return "".join(str(code).split()).replace("-", "").upper()


def generate_backup_codes() -> tuple[list[str], list[str]]:
    """Returns (plaintext_codes, sha256_hex_hashes). Plaintext is shown
    to the user once and never stored."""
    plain: list[str] = []
    for _ in range(BACKUP_CODE_COUNT):
        raw = "".join(secrets.choice(_BACKUP_ALPHABET) for _ in range(8))
        plain.append(f"{raw[:4]}-{raw[4:]}")
    hashes = [hashlib.sha256(_normalise_code(c).encode()).hexdigest() for c in plain]
    return plain, hashes


def _stored_backup_hashes(user: User) -> list[str]:
    try:
        parsed = json.loads(user.totp_backup_codes) if user.totp_backup_codes else []
    except (ValueError, TypeError):
        return []
    return parsed if isinstance(parsed, list) else []


def backup_codes_remaining(user: User) -> int:
    return len(_stored_backup_hashes(user))


def verify_totp_code(user: User, code: str) -> bool:
    """True when `code` is the current TOTP code for the user's stored
    secret (window ±1 step). Never raises on bad input."""
    secret = decrypt_totp_secret(user.totp_secret_encrypted)
    if not secret:
        return False
    try:
        return pyotp.TOTP(secret).verify(_normalise_code(code), valid_window=TOTP_WINDOW)
    except Exception:
        return False


def consume_backup_code(db: Session, user: User, code: str) -> bool:
    """True (and the code removed + committed) when `code` matches an
    unused stored backup-code hash. One use only."""
    digest = hashlib.sha256(_normalise_code(code).encode()).hexdigest()
    hashes = _stored_backup_hashes(user)
    if digest not in hashes:
        return False
    hashes.remove(digest)
    user.totp_backup_codes = json.dumps(hashes)
    db.commit()
    return True


def verify_code_or_backup(db: Session, user: User, code: str) -> bool:
    """TOTP code first; a backup code is accepted (and consumed) as the
    fallback. Returns False for either failing."""
    if verify_totp_code(user, code):
        return True
    return consume_backup_code(db, user, code)


# --- pending-login (totp_token) handling ---------------------------------

def create_totp_token(username: str, setup_required: bool = False) -> tuple[str, str]:
    """Returns (token, jti). Signed JWT, purpose 'totp', 5-minute expiry.
    setup_required=True marks a token issued to a user whose role
    requires TOTP but who has not enabled it yet: it authorises the
    setup endpoints, never a completed login."""
    settings = get_settings()
    jti = str(uuid.uuid4())
    exp = datetime.utcnow() + timedelta(minutes=TOTP_TOKEN_EXPIRE_MINUTES)
    token = jwt.encode(
        {"sub": username, "purpose": "totp", "jti": jti,
         "setup_required": setup_required, "exp": exp},
        settings.SECRET_KEY, algorithm=settings.JWT_ALGORITHM)
    return token, jti


def resolve_totp_token(token: str) -> tuple[str | None, bool]:
    """(username, setup_required) for a live totp_token, or (None, False)
    when expired, wrong purpose, already used, or past the failure limit."""
    try:
        payload = jwt.decode(token, get_settings().SECRET_KEY,
                             algorithms=[get_settings().JWT_ALGORITHM])
    except JWTError:
        return None, False
    if payload.get("purpose") != "totp" or not payload.get("sub") or not payload.get("jti"):
        return None, False
    jti = payload["jti"]
    with _lock:
        if jti in _used_totp_tokens:
            return None, False
        if _totp_failures.get(jti, 0) >= TOTP_MAX_FAILURES:
            return None, False
    return payload["sub"], bool(payload.get("setup_required"))


def record_totp_failure(token: str) -> int:
    """Counts one failed attempt against the token's jti; returns the
    running failure count for that token."""
    try:
        payload = jwt.decode(token, get_settings().SECRET_KEY,
                             algorithms=[get_settings().JWT_ALGORITHM],
                             options={"verify_exp": False})
        jti = payload.get("jti")
    except JWTError:
        return TOTP_MAX_FAILURES
    if not jti:
        return TOTP_MAX_FAILURES
    with _lock:
        _totp_failures[jti] = _totp_failures.get(jti, 0) + 1
        return _totp_failures[jti]


def consume_totp_token(token: str) -> None:
    """Marks the token single-use-consumed and drops its failure count."""
    try:
        payload = jwt.decode(token, get_settings().SECRET_KEY,
                             algorithms=[get_settings().JWT_ALGORITHM],
                             options={"verify_exp": False})
        jti = payload.get("jti")
    except JWTError:
        return
    if not jti:
        return
    with _lock:
        _used_totp_tokens.add(jti)
        _totp_failures.pop(jti, None)


# --- totp_required_roles setting ------------------------------------------

def load_totp_required_roles(db: Session | None = None) -> list[str]:
    """Roles that must have TOTP enabled (settings key
    totp_required_roles, JSON list of role names, default []). A user
    whose role is listed and who has not enabled TOTP yet cannot finish
    login with a JWT: they get a totp_token flagged setup-required and
    complete setup with that token instead."""
    raw = "[]"
    if db is not None:
        row = db.query(Setting).filter(Setting.key == "totp_required_roles").first()
        if row is not None and row.value:
            raw = row.value
    try:
        parsed = json.loads(raw)
    except ValueError:
        return []
    if not isinstance(parsed, list):
        return []
    # Stored values are canonical new names (settings validation
    # canonicalises legacy names on write); accept legacy names too
    # for rows written before that. RBAC-compat shim — the roles
    # coordinator owns the migration.
    from ..permissions import BASE_ROLES, LEGACY_ROLE_MAP, canonical_role_name
    valid = set(BASE_ROLES) | set(LEGACY_ROLE_MAP)
    out = []
    for r in parsed:
        if str(r) in valid:
            canon = canonical_role_name(str(r))
            if canon is not None and canon not in out:
                out.append(canon)
    return out


def totp_required_for_role(db: Session, user: User) -> bool:
    """True when the user's (canonical) role is in totp_required_roles.
    Role is now a table row (.name), not an enum (.value)."""
    role = getattr(user, "role", None)
    if role is None:
        return False
    # `.value` first — see backend/app/auth.py _canonical_role_name.
    raw = getattr(role, "value", None) or getattr(role, "name", None) or role
    from ..permissions import canonical_role_name
    name = canonical_role_name(str(raw))
    if name is None:
        return False
    return name in load_totp_required_roles(db)
