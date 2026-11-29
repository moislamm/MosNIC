"""Users API (RBAC).

List/get need users.view; create/update/delete need users.manage.
Responses carry the role as an object ({id, name, ...}) plus the
user's flat permission list (see schemas.UserOut).

Role assignment accepts `role_id` (preferred) or `role` by name: a
current built-in or custom role name, or a legacy name (admin /
network_admin / readonly, translated via LEGACY_ROLE_MAP). New users
default to junior.
"""
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy.orm import Session
import uuid

from ...auth import hash_password
from ...database import get_db
from ...models import (
    AppSnapshot, AuditLog, NotificationSetting, Report, Role,
    Scan, ScanProfile, ScheduledScan, TargetPreset, UpgradeHistory, User,
)
from ...permissions import (
    canonical_role_name, get_role_by_name, require_permission,
)
from ...schemas import UserCreate, UserOut, UserUpdate
from ...services.audit import write_audit

router = APIRouter()
_view_only = require_permission("users.view")
_manage = require_permission("users.manage")


def _resolve_role(db: Session, role_id: uuid.UUID | None,
                  role_name: str | None) -> Role:
    """Resolve a role reference from a Users API payload. role_id wins
    when both are given. A name may be a current built-in/custom role
    or a legacy name (translated). Raises 400 when neither resolves."""
    if role_id is not None:
        role = db.query(Role).filter(Role.id == role_id).first()
        if role is None:
            raise HTTPException(status_code=400, detail="Invalid role_id")
        return role
    if role_name is not None:
        canon = canonical_role_name(role_name)
        if canon is not None:
            role = get_role_by_name(db, canon)
            if role is not None:
                return role
        role = db.query(Role).filter(Role.name == role_name).first()
        if role is not None:
            return role
        raise HTTPException(status_code=400, detail="Invalid role")
    return get_role_by_name(db, "junior")


@router.get("/users", response_model=list[UserOut])
def list_users(skip: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=500),
               db: Session = Depends(get_db), user: User = Depends(_view_only)):
    return db.query(User).order_by(User.username).offset(skip).limit(limit).all()


@router.post("/users", response_model=UserOut, status_code=201)
def create_user(payload: UserCreate, request: Request, db: Session = Depends(get_db),
                user: User = Depends(_manage)):
    role = _resolve_role(db, payload.role_id, payload.role)
    if db.query(User).filter((User.username == payload.username) | (User.email == payload.email)).first():
        raise HTTPException(status_code=400, detail="Username or email already exists")
    u = User(username=payload.username, email=payload.email,
             hashed_password=hash_password(payload.password), role=role)
    db.add(u)
    db.commit()
    db.refresh(u)
    write_audit(db, action="user_created", component="users", description=f"User {u.username} created",
                user=user, ip_address=request.client.host if request.client else None)
    return u


@router.get("/users/{user_id}", response_model=UserOut)
def get_user(user_id: uuid.UUID, db: Session = Depends(get_db), user: User = Depends(_view_only)):
    u = db.query(User).filter(User.id == user_id).first()
    if not u:
        raise HTTPException(status_code=404, detail="User not found")
    return u


@router.put("/users/{user_id}", response_model=UserOut)
def update_user(user_id: uuid.UUID, payload: UserUpdate, request: Request,
                db: Session = Depends(get_db), user: User = Depends(_manage)):
    u = db.query(User).filter(User.id == user_id).first()
    if not u:
        raise HTTPException(status_code=404, detail="User not found")
    if payload.email is not None:
        u.email = payload.email
    if payload.role_id is not None or payload.role is not None:
        u.role = _resolve_role(db, payload.role_id, payload.role)
    if payload.is_active is not None:
        u.is_active = payload.is_active
    if payload.password:
        u.hashed_password = hash_password(payload.password)
    db.commit()
    db.refresh(u)
    write_audit(db, action="user_updated", component="users", description=f"User {u.username} updated",
                user=user, ip_address=request.client.host if request.client else None)
    return u


def _unlink_user_rows(db: Session, user_id: uuid.UUID) -> None:
    """Null out every nullable FK that references a user about to be
    deleted, so the DELETE itself cannot 500 on a ForeignKeyViolation
    while the history rows themselves are preserved. ORM updates (not
    raw text) so the UUID binds correctly on both Postgres and SQLite
    — a raw string comparison matches nothing on SQLite's bare-UUID
    columns."""
    for model, column in (
        (AuditLog, "user_id"),
        (NotificationSetting, "user_id"),
        (Scan, "created_by"),
        (Report, "created_by"),
        (ScanProfile, "created_by"),
        (ScheduledScan, "created_by"),
        (TargetPreset, "created_by"),
        (AppSnapshot, "created_by"),
        (UpgradeHistory, "initiated_by"),
    ):
        db.query(model).filter(getattr(model, column) == user_id).update(
            {column: None}, synchronize_session=False)


@router.delete("/users/{user_id}")
def delete_user(user_id: uuid.UUID, request: Request, db: Session = Depends(get_db),
                user: User = Depends(_manage)):
    u = db.query(User).filter(User.id == user_id).first()
    if not u:
        raise HTTPException(status_code=404, detail="User not found")
    if u.id == user.id:
        raise HTTPException(status_code=400, detail="Cannot delete your own account")
    # Unlink every row that references this user before deleting it:
    # audit_logs.user_id and the various created_by / initiated_by
    # columns are nullable on purpose, so the history is preserved
    # with the user reference cleared. Without this the DELETE 500s
    # with a ForeignKeyViolation for any user who has ever logged in
    # or created anything (found live 2026-11-28 during RBAC
    # verification — api_keys cascades, so it needs no handling).
    _unlink_user_rows(db, u.id)
    db.delete(u)
    db.commit()
    write_audit(db, action="user_deleted", component="users", description=f"User {u.username} deleted",
                user=user, ip_address=request.client.host if request.client else None)
    return {"status": "deleted"}
