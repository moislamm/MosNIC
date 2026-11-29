"""Login (OAuth2 password flow), me, logout, change-password.
Lockout after 5 failures / 15 min. All attempts are audit-logged.
RADIUS (backend/app/services/radius.py): when radius_enabled is true the
login tries RADIUS FIRST. Access-Accept auto-provisions the user if
needed; Access-Reject fails like a local bad password; an unreachable
server falls back to local DB auth, so the local admin can always log
in even during a RADIUS outage.
TOTP (backend/app/services/totp.py): local DB logins for TOTP-enabled
users stop after the password check and return
{totp_required: true, totp_token} with NO JWT; POST /auth/login/totp
completes the login with a 6-digit code or a backup code. RADIUS
Access-Accept logins SKIP TOTP entirely (the RADIUS server owns that
user's second factor, if any); only the local-fallback path goes
through TOTP. A role listed in the totp_required_roles setting that
has not enabled TOTP yet gets a setup-required totp_token instead of
a JWT and completes setup with that token."""
import json
import secrets
from datetime import datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer, OAuth2PasswordRequestForm
from pydantic import BaseModel
from sqlalchemy.orm import Session

from ...auth import (
    MAX_FAILED_LOGINS, LOCKOUT_MINUTES, create_access_token, decode_token, get_current_user,
    hash_password, is_locked, verify_password,
)
from ...permissions import require_permission
from ...database import get_db
from ...models import Role, User
from ...permissions import canonical_role_name, get_role_by_name
from ...ratelimit import limiter
from ...schemas import (
    ChangePasswordIn, TokenOut, TotpDisableIn, TotpLoginIn, TotpSetupOut,
    TotpStatusOut, TotpVerifySetupIn, TotpVerifySetupOut, UserOut,
)
from ...services.audit import write_audit
from ...services.radius import (
    RadiusResult, authenticate_radius, load_radius_config, resolve_role,
)
from ...services.totp import (
    TOTP_MAX_FAILURES, backup_codes_remaining,
    consume_totp_token, create_totp_token, decrypt_totp_secret,
    encrypt_totp_secret, generate_backup_codes, generate_totp_secret,
    provisioning_uri, qr_code_data_uri, record_totp_failure,
    resolve_totp_token, totp_required_for_role, verify_code_or_backup,
    verify_totp_code,
)

router = APIRouter()
_optional_bearer = HTTPBearer(auto_error=False)


class TotpSetupIn(BaseModel):
    # Setup-required login flow: the totp_token from /auth/login, used
    # instead of a JWT when the user's role requires TOTP but it is
    # not enabled yet.
    totp_token: str | None = None


def _role_name(user: User | None) -> str:
    """The user's role name as a plain string (new RBAC name when
    known, else the legacy name). Role is now a table row (.name),
    not an enum (.value) — see backend/app/permissions.py."""
    if user is None:
        return ""
    role = getattr(user, "role", None)
    if role is None:
        return ""
    # `.value` first: legacy enum members have .name == "ADMIN"
    # (member name), .value == "admin" (role name). Role rows have no
    # .value, so getattr falls through to .name. Either way the raw
    # value is the role name for canonical_role_name().
    raw = getattr(role, "value", None) or getattr(role, "name", None) or role
    canon = canonical_role_name(str(raw))
    return canon if canon is not None else str(raw)


def _optional_user(
    creds: HTTPAuthorizationCredentials | None = Depends(_optional_bearer),
    db: Session = Depends(get_db),
) -> User | None:
    """The JWT-authenticated user, or None when no (valid) token was
    sent. The TOTP setup endpoints accept either this or a
    setup-required totp_token."""
    if creds is None:
        return None
    try:
        username = decode_token(creds.credentials)
    except HTTPException:
        return None
    user = db.query(User).filter(User.username == username).first()
    return user if user and user.is_active else None


def _resolve_setup_actor(user: User | None, totp_token: str | None,
                         db: Session) -> tuple[User, bool]:
    """Who is performing a TOTP setup step: a JWT-authenticated user,
    or the holder of a setup-required totp_token. Returns (user,
    via_totp_token). Raises 401 when neither authenticates."""
    if user is not None:
        return user, False
    if totp_token:
        username, setup_required = resolve_totp_token(totp_token)
        if username is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED,
                                detail="Invalid or expired verification token. Sign in again.")
        if not setup_required:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED,
                                detail="This verification token cannot be used for setup. "
                                       "Sign in again.")
        target = db.query(User).filter(User.username == username).first()
        if not target or not target.is_active:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid user")
        return target, True
    raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Not authenticated")


@router.post("/auth/login")
@limiter.limit("30/minute")
def login(request: Request, form: OAuth2PasswordRequestForm = Depends(),
          db: Session = Depends(get_db)):
    """No response_model: a TOTP user gets {totp_required, totp_token}
    (no JWT) instead of a TokenOut — see the TOTP branch below."""
    ip = request.client.host if request.client else None
    user = db.query(User).filter(User.username == form.username).first()
    if user and is_locked(user):
        write_audit(db, action="login_locked", component="auth",
                    description=f"Locked-out login attempt for {form.username}", username=form.username,
                    severity="warning", ip_address=ip)
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                            detail="Account locked. Try again later.")
    radius_cfg = load_radius_config(db)
    if radius_cfg.enabled:
        result = authenticate_radius(radius_cfg, form.username, form.password)
        if result.status == "accept":
            return _login_radius_user(db, user, form.username, result, radius_cfg, ip)
        if result.status == "reject":
            # Bad credentials at the RADIUS server: count exactly like a
            # local failure (including lockout).
            if user:
                user.failed_logins = (user.failed_logins or 0) + 1
                if user.failed_logins >= MAX_FAILED_LOGINS:
                    user.locked_until = datetime.utcnow() + timedelta(minutes=LOCKOUT_MINUTES)
                db.commit()
            write_audit(db, action="login_failed", component="auth",
                        description=f"RADIUS rejected credentials for {form.username}",
                        username=form.username, severity="warning", ip_address=ip)
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")
        # "unavailable" (timeout / unreachable / misconfigured): fall
        # through to local DB auth below, so the local admin can always
        # log in. The fallback itself is audit-logged.
        write_audit(db, action="login_radius_unavailable", component="auth",
                    description=f"RADIUS server unavailable ({result.detail}); "
                                f"falling back to local authentication for {form.username}",
                    username=form.username, severity="warning", ip_address=ip)
    if not user or not verify_password(form.password, user.hashed_password):
        if user:
            user.failed_logins = (user.failed_logins or 0) + 1
            if user.failed_logins >= MAX_FAILED_LOGINS:
                user.locked_until = datetime.utcnow() + timedelta(minutes=LOCKOUT_MINUTES)
            db.commit()
        write_audit(db, action="login_failed", component="auth",
                    description=f"Failed login for {form.username}", username=form.username,
                    severity="warning", ip_address=ip)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")
    if not user.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account disabled")
    # TOTP (local DB auth only — RADIUS accepts returned above, before
    # this point, and never reach here). A TOTP-enabled user gets a
    # short-lived single-use totp_token and NO JWT; the second step is
    # POST /auth/login/totp. A user whose role requires TOTP but who
    # has not enabled it yet gets a setup-required token instead.
    if user.totp_enabled:
        token, _ = create_totp_token(user.username)
        write_audit(db, action="login_totp_challenge", component="auth",
                    description=f"TOTP challenge issued for {user.username}",
                    user=user, ip_address=ip)
        return {"totp_required": True, "totp_token": token}
    if totp_required_for_role(db, user):
        token, _ = create_totp_token(user.username, setup_required=True)
        write_audit(db, action="login_totp_setup_required", component="auth",
                    description=f"TOTP setup required for {user.username} "
                                f"(role {_role_name(user)})",
                    user=user, ip_address=ip)
        return {"totp_required": True, "totp_setup_required": True, "totp_token": token}
    user.failed_logins = 0
    user.locked_until = None
    user.last_login_at = datetime.utcnow()
    db.commit()
    write_audit(db, action="login", component="auth", description=f"User {user.username} logged in",
                user=user, ip_address=ip)
    return {"access_token": create_access_token(user.username, role=_role_name(user)), "token_type": "bearer"}


@router.post("/auth/login/totp", response_model=TokenOut)
@limiter.limit("30/minute")
def login_totp(payload: TotpLoginIn, request: Request, db: Session = Depends(get_db)):
    """Second login step: exchange a totp_token + 6-digit TOTP code (or
    an unused backup code) for a JWT. Max 5 failed attempts per token —
    the 5th failure invalidates it and the user must sign in with
    their password again. A successful verification consumes the token
    (single-use); a setup-required token cannot complete a login."""
    ip = request.client.host if request.client else None
    username, setup_required = resolve_totp_token(payload.totp_token)
    if username is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED,
                            detail="Invalid or expired verification token. Sign in again.")
    if setup_required:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST,
                            detail="Two-factor setup is required for your role. "
                                   "Complete setup first, then sign in.")
    user = db.query(User).filter(User.username == username).first()
    if not user or not user.is_active or not user.totp_enabled:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")
    if verify_code_or_backup(db, user, payload.code):
        consume_totp_token(payload.totp_token)
        user.failed_logins = 0
        user.locked_until = None
        user.last_login_at = datetime.utcnow()
        db.commit()
        write_audit(db, action="login", component="auth",
                    description=f"User {user.username} logged in (TOTP verified)",
                    user=user, ip_address=ip)
        return {"access_token": create_access_token(user.username, role=_role_name(user)), "token_type": "bearer"}
    failures = record_totp_failure(payload.totp_token)
    write_audit(db, action="login_totp_failed", component="auth",
                description=f"Wrong TOTP code for {user.username} "
                            f"(attempt {failures}/{TOTP_MAX_FAILURES})",
                user=user, severity="warning", ip_address=ip)
    if failures >= TOTP_MAX_FAILURES:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED,
                            detail="Too many incorrect codes. Sign in again with your password.")
    raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED,
                        detail="Invalid verification code")


@router.post("/auth/totp/setup", response_model=TotpSetupOut)
def totp_setup(payload: TotpSetupIn, request: Request,
               user: User | None = Depends(_optional_user), db: Session = Depends(get_db)):
    """Start (or restart) TOTP setup: generates a fresh secret, stores
    it Fernet-encrypted, and returns the secret + otpauth URI + QR PNG
    data URI. TOTP stays OFF until POST /auth/totp/verify-setup
    succeeds with a correct code. Re-running setup replaces the
    pending secret. Authenticated by JWT, or by a setup-required
    totp_token from /auth/login."""
    actor, _ = _resolve_setup_actor(user, payload.totp_token, db)
    if actor.totp_enabled:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST,
                            detail="Two-factor authentication is already enabled. "
                                   "Disable it first to set it up again.")
    secret = generate_totp_secret()
    actor.totp_secret_encrypted = encrypt_totp_secret(secret)
    db.commit()
    write_audit(db, action="totp_setup_started", component="auth",
                description=f"TOTP setup started for {actor.username}",
                user=actor, ip_address=request.client.host if request.client else None)
    uri = provisioning_uri(secret, actor.username)
    return {"secret": secret, "otpauth_uri": uri, "qr_code": qr_code_data_uri(uri)}


@router.post("/auth/totp/verify-setup", response_model=TotpVerifySetupOut)
def totp_verify_setup(payload: TotpVerifySetupIn, request: Request,
                      user: User | None = Depends(_optional_user), db: Session = Depends(get_db)):
    """Enable TOTP after a correct code for the pending secret. Returns
    the 10 backup codes ONCE — they are never shown or returned again,
    and only their SHA-256 hashes are stored. A setup-required
    totp_token is consumed here; the user then signs in normally
    (password + authenticator code)."""
    actor, via_token = _resolve_setup_actor(user, payload.totp_token, db)
    if actor.totp_enabled:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST,
                            detail="Two-factor authentication is already enabled")
    if not actor.totp_secret_encrypted or decrypt_totp_secret(actor.totp_secret_encrypted) is None:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST,
                            detail="No two-factor setup in progress. Start setup first.")
    if not verify_totp_code(actor, payload.code):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED,
                            detail="Invalid verification code")
    plain, hashes = generate_backup_codes()
    actor.totp_enabled = True
    actor.totp_enabled_at = datetime.utcnow()
    actor.totp_backup_codes = json.dumps(hashes)
    db.commit()
    if via_token and payload.totp_token:
        consume_totp_token(payload.totp_token)
    write_audit(db, action="totp_enabled", component="auth",
                description=f"TOTP enabled for {actor.username}",
                user=actor, ip_address=request.client.host if request.client else None)
    return {"totp_enabled": True, "backup_codes": plain}


@router.post("/auth/totp/disable")
def totp_disable(payload: TotpDisableIn, request: Request,
                 user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Disable TOTP: requires the current password AND a valid
    authenticator code (a backup code is accepted as the code). Clears
    the secret and all backup codes."""
    if not user.totp_enabled:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST,
                            detail="Two-factor authentication is not enabled")
    if not verify_password(payload.password, user.hashed_password):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Current password incorrect")
    if not verify_code_or_backup(db, user, payload.code):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED,
                            detail="Invalid verification code")
    user.totp_enabled = False
    user.totp_secret_encrypted = None
    user.totp_backup_codes = None
    user.totp_enabled_at = None
    db.commit()
    write_audit(db, action="totp_disabled", component="auth",
                description=f"TOTP disabled for {user.username}",
                user=user, ip_address=request.client.host if request.client else None)
    return {"status": "ok"}


@router.get("/auth/totp/status", response_model=TotpStatusOut)
def totp_status(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return {
        "totp_enabled": bool(user.totp_enabled),
        "totp_enabled_at": user.totp_enabled_at,
        "backup_codes_remaining": backup_codes_remaining(user),
        "totp_required": totp_required_for_role(db, user),
    }


@router.post("/auth/totp/reset/{user_id}")
def totp_reset(user_id: str, request: Request, db: Session = Depends(get_db),
               admin: User = Depends(require_permission("users.manage"))):
    """Superadmin recovery: clears a user's TOTP entirely (secret,
    backup codes, enabled flag) so they can sign in with just their
    password and set TOTP up again. This is THE recovery route when a
    user loses their authenticator and has no backup codes left, and
    also the fix when a SECRET_KEY rotation orphans a stored secret.
    Audit-logged. A superadmin resetting their own TOTP is allowed —
    it only removes the second factor, never the password."""
    import uuid as _uuid
    try:
        uid = _uuid.UUID(user_id)
    except ValueError:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    target = db.query(User).filter(User.id == uid).first()
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    was_enabled = bool(target.totp_enabled)
    target.totp_enabled = False
    target.totp_secret_encrypted = None
    target.totp_backup_codes = None
    target.totp_enabled_at = None
    db.commit()
    write_audit(db, action="totp_reset", component="auth",
                description=f"Superadmin {admin.username} reset TOTP for {target.username} "
                            f"(was enabled: {was_enabled})",
                user=admin, ip_address=request.client.host if request.client else None)
    return {"status": "ok", "username": target.username, "was_enabled": was_enabled}


def _login_radius_user(db: Session, user: User | None, username: str, result: RadiusResult,
                       radius_cfg, ip: str | None):
    """Handle a RADIUS Access-Accept: auto-provision the user if there is
    no local row yet, refresh the role from the reply's group attributes
    on later logins, then issue a token.

    The local admin account (username "admin") keeps its role whatever
    RADIUS says — RADIUS must never demote or promote it. The same
    applies to ANY superadmin account: RADIUS only ever syncs the
    role of non-superadmin users (integration fix 2026-11-28).
    """
    # resolve_role() returns a current role name (legacy names
    # translated). valid_roles extends it with any custom roles that
    # exist, so a RADIUS group named after a custom role maps to it.
    valid_roles = {r.name for r in db.query(Role).all()}
    role_name = resolve_role(result.attributes, radius_cfg.role_map,
                             valid_roles=valid_roles)
    role_row = db.query(Role).filter(Role.name == role_name).first()
    if role_row is None:
        role_row = get_role_by_name(db, "junior")
    canonical = role_row.name
    if user is None:
        # No EmailStr validation here (unlike the setup wizard, which
        # rejects .local): the placeholder is only an identifier, never
        # a deliverable address. The random 64-char Argon2 password
        # means this account can never be logged into locally.
        local_part = "".join(c if c.isalnum() or c in "._%+-" else "_" for c in username)[:200]
        user = User(username=username, email=f"{local_part}@radius.local",
                    hashed_password=hash_password(secrets.token_urlsafe(48)),
                    role=role_row, is_active=True)
        db.add(user)
    else:
        if not user.is_active:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account disabled")
        if (
            _role_name(user) != "superadmin"
            and user.username != "admin"
            and _role_name(user) != canonical
        ):
            user.role = role_row
    user.failed_logins = 0
    user.locked_until = None
    user.last_login_at = datetime.utcnow()
    db.commit()
    write_audit(db, action="login_radius", component="auth",
                description=f"User {user.username} logged in via RADIUS (role {_role_name(user)})",
                user=user, ip_address=ip)
    return {"access_token": create_access_token(user.username, role=_role_name(user)), "token_type": "bearer"}


@router.get("/auth/config")
def auth_config(db: Session = Depends(get_db)):
    """Public: what the login page needs to know (no auth required).
    Only the enabled flag is exposed — never the host or secret."""
    return {"radius_enabled": load_radius_config(db).enabled}


@router.get("/auth/me", response_model=UserOut)
def me(user: User = Depends(get_current_user)):
    return user


@router.post("/auth/logout")
def logout(request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    write_audit(db, action="logout", component="auth", description=f"User {user.username} logged out",
                user=user, ip_address=request.client.host if request.client else None)
    return {"status": "ok"}


@router.post("/auth/change-password")
def change_password(payload: ChangePasswordIn, request: Request,
                    user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if not verify_password(payload.current_password, user.hashed_password):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Current password incorrect")
    user.hashed_password = hash_password(payload.new_password)
    db.commit()
    write_audit(db, action="change_password", component="auth",
                description=f"User {user.username} changed password", user=user,
                ip_address=request.client.host if request.client else None)
    return {"status": "ok"}
