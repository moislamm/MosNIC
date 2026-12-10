"""Login (OAuth2 password flow), me, logout, change-password.
Lockout after 5 failures / 15 min. All attempts are audit-logged.
Password methods run in the auth_method_order chain (default
["radius", "tacacs", "local"], local always last and cannot be
removed): accept ends the chain (auto-provisioning external users),
reject ends it with failure + lockout counting, unavailable falls
through with an audit row, so the local admin can always log in.
Entra ID SSO (services/entra.py) is OIDC code+PKCE with a single-use
handoff JWT; the MosNIC JWT never travels in a URL.
TOTP (backend/app/services/totp.py): local DB logins for TOTP-enabled
users stop after the password check and return
{totp_required: true, totp_token} with NO JWT; POST /auth/login/totp
completes the login with a 6-digit code or a backup code. External-method logins (RADIUS/TACACS+/SSO) SKIP MosNIC TOTP
entirely (the IdP owns the second factor); only the local path goes
through TOTP. A role listed in the totp_required_roles setting that
has not enabled TOTP yet gets a setup-required totp_token instead of
a JWT and completes setup with that token."""
import json
import secrets
from datetime import datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import RedirectResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer, OAuth2PasswordRequestForm
from pydantic import BaseModel
from sqlalchemy.orm import Session

from ...auth import (
    MAX_FAILED_LOGINS, LOCKOUT_MINUTES, create_access_token, decode_token, get_current_user,
    hash_password, is_locked, verify_password,
)
from ...permissions import require_permission
from ...database import get_db
from ...models import Role, Setting, User
from ...permissions import canonical_role_name, get_role_by_name
from ...ratelimit import limiter
from ...schemas import (
    ChangePasswordIn, TokenOut, TotpDisableIn, TotpLoginIn, TotpSetupOut,
    TotpStatusOut, TotpVerifySetupIn, TotpVerifySetupOut, UserOut,
)
from ...services.audit import write_audit
from ...services import entra as entra_svc
from ...services.entra import EntraError, load_entra_config
from ...services.radius import (
    RadiusResult, authenticate_radius, load_radius_config,
)
from ...services.radius import resolve_role as resolve_radius_role
from ...services.tacacs import (
    authenticate_tacacs, load_tacacs_config,
)
from ...services.tacacs import resolve_role as resolve_tacacs_role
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
    for method in _auth_method_order(db):
        if method == "local":
            break
        if method == "radius":
            cfg = load_radius_config(db)
            if not cfg.enabled:
                continue
            result = authenticate_radius(cfg, form.username, form.password)
            label, unavailable_action = "RADIUS", "login_radius_unavailable"
            role_name = None
            if result.status == "accept":
                valid_roles = {r.name for r in db.query(Role).all()}
                role_name = resolve_radius_role(result.attributes, cfg.role_map,
                                                valid_roles=valid_roles)
        elif method == "tacacs":
            cfg = load_tacacs_config(db)
            if not cfg.enabled:
                continue
            result = authenticate_tacacs(cfg, form.username, form.password)
            label, unavailable_action = "TACACS+", "login_tacacs_unavailable"
            role_name = None
            if result.status == "accept":
                valid_roles = {r.name for r in db.query(Role).all()}
                role_name = resolve_tacacs_role(
                    result.attributes, cfg.role_map, cfg.priv_map,
                    role_attr=cfg.role_attr, valid_roles=valid_roles)
        else:
            continue
        if result.status == "accept":
            return _login_external_user(db, user, form.username, role_name,
                                        method, ip)
        if result.status == "reject":
            # Reject ends the chain: count exactly like a local
            # failure (including lockout), never fall through.
            _count_login_failure(db, user)
            write_audit(db, action="login_failed", component="auth",
                        description=f"{label} rejected credentials for {form.username}",
                        username=form.username, severity="warning", ip_address=ip)
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")
        # Unavailable: audit and continue down the chain (local last).
        write_audit(db, action=unavailable_action, component="auth",
                    description=f"{label} server unavailable ({result.detail}); "
                                f"continuing sign-in chain for {form.username}",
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


def _auth_method_order(db: Session) -> list:
    row = db.query(Setting).filter(Setting.key == "auth_method_order").first()
    order = None
    if row and row.value:
        try:
            parsed = json.loads(row.value)
            if isinstance(parsed, list):
                order = [str(m) for m in parsed]
        except ValueError:
            order = None
    if not order or "local" not in order:
        order = ["radius", "tacacs", "local"]
    # Invariant whatever is stored: known methods only, no dupes,
    # local pinned last.
    seen, out = set(), []
    for m in order:
        if m in ("radius", "tacacs") and m not in seen:
            seen.add(m)
            out.append(m)
    out.append("local")
    return out


def _count_login_failure(db: Session, user) -> None:
    if user:
        user.failed_logins = (user.failed_logins or 0) + 1
        if user.failed_logins >= MAX_FAILED_LOGINS:
            user.locked_until = datetime.utcnow() + timedelta(minutes=LOCKOUT_MINUTES)
        db.commit()


def _login_external_user(db: Session, user, username: str, role_name: str,
                         method: str, ip: str | None, email: str | None = None):
    """Shared RADIUS/TACACS+/SSO accept path: auto-provision if needed,
    refresh role on later logins, issue a token. The admin account and
    any superadmin keep their role whatever the external method says;
    disabled accounts get 403 on every method; external logins skip
    MosNIC TOTP (the IdP owns the second factor)."""
    role_row = db.query(Role).filter(Role.name == role_name).first()
    if role_row is None:
        role_row = get_role_by_name(db, "junior")
    canonical = role_row.name
    auth_source = {"radius": "radius", "tacacs": "tacacs", "sso": "sso"}[method]
    if user is None:
        local_part = "".join(c if c.isalnum() or c in "._%+-" else "_"
                             for c in username.split("@")[0])[:200]
        placeholder = {"radius": f"{local_part}@radius.local",
                       "tacacs": f"{local_part}@tacacs.local",
                       "sso": f"{local_part}@entra.local"}[method]
        user = User(username=username, email=email or placeholder,
                    hashed_password=hash_password(secrets.token_urlsafe(48)),
                    role=role_row, is_active=True, auth_source=auth_source)
        db.add(user)
    else:
        if not user.is_active:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                                detail="Account disabled")
        if (_role_name(user) != "superadmin" and user.username != "admin"
                and _role_name(user) != canonical):
            user.role = role_row
        if user.username != "admin" and _role_name(user) != "superadmin":
            user.auth_source = auth_source
    user.failed_logins = 0
    user.locked_until = None
    user.last_login_at = datetime.utcnow()
    db.commit()
    action = {"radius": "login_radius", "tacacs": "login_tacacs",
              "sso": "login_sso"}[method]
    label = {"radius": "RADIUS", "tacacs": "TACACS+", "sso": "Entra SSO"}[method]
    write_audit(db, action=action, component="auth",
                description=f"User {user.username} logged in via {label} "
                            f"(role {_role_name(user)})",
                user=user, ip_address=ip)
    return {"access_token": create_access_token(user.username, role=_role_name(user)),
            "token_type": "bearer"}


def _login_radius_user(db, user, username, result, radius_cfg, ip):
    """Back-compat wrapper (tests / older callers)."""
    valid_roles = {r.name for r in db.query(Role).all()}
    role_name = resolve_radius_role(result.attributes, radius_cfg.role_map,
                                    valid_roles=valid_roles)
    return _login_external_user(db, user, username, role_name, "radius", ip)


class SsoCompleteIn(BaseModel):
    sso_token: str


def _sso_guard(db: Session):
    cfg = load_entra_config(db)
    if db.query(User).count() == 0:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                            detail="Finish first-time setup first")
    if not cfg.enabled or not cfg.tenant_id or not cfg.client_id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                            detail="Microsoft sign-in is not enabled")
    return cfg


@router.get("/auth/entra/login")
@limiter.limit("30/minute")
def entra_login(request: Request, db: Session = Depends(get_db)):
    cfg = _sso_guard(db)
    try:
        doc = entra_svc.discovery(cfg)
    except EntraError as exc:
        write_audit(db, action="login_sso_failed", component="auth",
                    description=f"SSO login unavailable: {exc}",
                    severity="warning",
                    ip_address=request.client.host if request.client else None)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED,
                            detail="Sign-in service temporarily unavailable")
    state, challenge, nonce = entra_svc.create_login_state()
    return RedirectResponse(
        entra_svc.authorize_url(cfg, doc, state, challenge, nonce),
        status_code=status.HTTP_302_FOUND)


@router.get("/auth/entra/callback")
@limiter.limit("10/minute")
def entra_callback(request: Request, code: str | None = None,
                   state: str | None = None, error: str | None = None,
                   db: Session = Depends(get_db)):
    ip = request.client.host if request.client else None
    cfg = _sso_guard(db)
    if error:
        write_audit(db, action="login_sso_failed", component="auth",
                    description=f"SSO sign-in returned error {error}",
                    severity="warning", ip_address=ip)
        detail = ("Sign-in was cancelled at Microsoft. Try again or use "
                  "your password." if error == "access_denied"
                  else "Microsoft sign-in failed. Try again or use your password.")
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=detail)
    stored = entra_svc.consume_login_state(state or "")
    if stored is None or not code:
        write_audit(db, action="login_sso_failed", component="auth",
                    description="SSO callback with invalid, expired or reused state",
                    severity="warning", ip_address=ip)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED,
                            detail="Sign-in link expired. Try again.")
    try:
        doc = entra_svc.discovery(cfg)
        id_token = entra_svc.exchange_code(cfg, doc, code, stored["verifier"])
        claims = entra_svc.verify_id_token(id_token, cfg, stored["nonce"], doc)
    except EntraError as exc:
        write_audit(db, action="login_sso_failed", component="auth",
                    description=f"SSO sign-in failed: {exc}",
                    severity="warning", ip_address=ip)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED,
                            detail="Microsoft sign-in failed. Try again or use your password.")
    username = str(claims["preferred_username"]).lower()
    email = claims.get("email") or (username if "@" in username else None)
    if entra_svc.groups_overage(claims):
        write_audit(db, action="login_sso_overage", component="auth",
                    description=f"SSO groups overage for {username}: resolved as "
                                "junior; ask a superadmin to map the role",
                    username=username, severity="warning", ip_address=ip)
        role_name = "junior"
    else:
        if "groups" not in claims:
            write_audit(db, action="login_sso_failed", component="auth",
                        description="SSO id_token has no groups claim "
                                    "(set groupMembershipClaims to SecurityGroup "
                                    "in the Entra app registration); resolved as junior",
                        username=username, severity="warning", ip_address=ip)
        valid_roles = {r.name for r in db.query(Role).all()}
        role_name = entra_svc.resolve_role(claims.get("groups"), cfg.role_map,
                                           valid_roles=valid_roles)
    user = db.query(User).filter(User.username == username).first()
    # Provision/link now (disabled -> 403 here, before any handoff),
    # but hand the browser only a single-use handoff token.
    _login_external_user(db, user, username, role_name, "sso", ip, email=email)
    handoff = entra_svc.create_handoff(username)
    return RedirectResponse(f"/login?sso_token={handoff}",
                            status_code=status.HTTP_302_FOUND)


@router.post("/auth/sso/complete")
@limiter.limit("30/minute")
def sso_complete(payload: SsoCompleteIn, request: Request,
                 db: Session = Depends(get_db)):
    username = entra_svc.consume_handoff(payload.sso_token)
    if username is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED,
                            detail="Sign-in link expired. Try again.")
    user = db.query(User).filter(User.username == username).first()
    if not user or not user.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                            detail="Account disabled")
    return {"access_token": create_access_token(user.username, role=_role_name(user)),
            "token_type": "bearer"}


@router.get("/auth/config")
def auth_config(db: Session = Depends(get_db)):
    """Public: what the login page needs to know (no auth required).
    Only enabled flags are exposed — never a host, secret or tenant."""
    entra_cfg = load_entra_config(db)
    setup_complete = db.query(User).count() > 0
    return {"radius_enabled": load_radius_config(db).enabled,
            "tacacs_enabled": load_tacacs_config(db).enabled,
            "sso_enabled": bool(entra_cfg.enabled and setup_complete),
            "setup_complete": setup_complete}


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
