"""Roles API (RBAC): manage customisable roles and read the
permission catalogue.

- GET /roles — list roles. Requires users.view OR roles.manage
  (a manager can see the role list; a junior cannot).
- GET /roles/permissions — the permission catalogue (groups of
  key + label + description). Any authenticated user.
- POST /roles — create a custom role, optionally cloning the
  permissions of an existing role. Requires roles.manage.
- PUT /roles/{id} — edit a role. Built-in roles: name, description
  and permissions are editable; is_builtin can never be changed and
  built-ins cannot be deleted. Requires roles.manage.
- DELETE /roles/{id} — custom roles only; 409 while any user holds
  the role. Requires roles.manage.
- POST /roles/{id}/clone — copy a role under a new name.
  Requires roles.manage.

Role names are lowercase slugs ([a-z][a-z0-9_-]*). Permissions are
validated against the catalogue in backend/app/permissions.py.
"""
from __future__ import annotations

import re
import uuid

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import func
from sqlalchemy.orm import Session

from ...auth import get_current_user
from ...database import get_db
from ...models import Role, User
from ...permissions import (
    ALL_PERMISSIONS, PERMISSION_GROUPS, require_any_permission, require_permission,
)
from ...schemas import RoleCloneIn, RoleCreate, RoleOut, RoleUpdate
from ...services.audit import write_audit

router = APIRouter()

_NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{0,99}$")

# List and single-get need users.view OR roles.manage (a manager
# holds users.view; only a superadmin holds roles.manage).
_list_guard = require_any_permission("users.view", "roles.manage")
_manage_guard = require_permission("roles.manage")


def _ip(request: Request | None) -> str | None:
    return request.client.host if request and request.client else None


def _validate_name(name: str) -> str:
    name = (name or "").strip()
    if not _NAME_RE.match(name):
        raise HTTPException(
            status_code=400,
            detail="Role name must be lowercase letters, digits, '-' or '_', "
                   "starting with a letter (e.g. 'auditor')")
    return name


def _validate_permissions(permissions) -> list[str]:
    if permissions is None:
        return []
    if not isinstance(permissions, list) or not all(isinstance(p, str) for p in permissions):
        raise HTTPException(status_code=400, detail="permissions must be a list of permission keys")
    unknown = sorted(set(permissions) - set(ALL_PERMISSIONS))
    if unknown:
        raise HTTPException(status_code=400, detail=f"unknown permission(s): {unknown}")
    seen: list[str] = []
    for p in permissions:
        if p not in seen:
            seen.append(p)
    return seen


def _get_role_or_404(db: Session, role_id: uuid.UUID) -> Role:
    role = db.query(Role).filter(Role.id == role_id).first()
    if not role:
        raise HTTPException(status_code=404, detail="Role not found")
    return role


def _role_out(db: Session, role: Role, user_count: int | None = None) -> dict:
    if user_count is None:
        user_count = db.query(func.count(User.id)).filter(User.role_id == role.id).scalar() or 0
    return {
        "id": role.id, "name": role.name, "description": role.description,
        "is_builtin": role.is_builtin, "permissions": list(role.permissions or []),
        "user_count": user_count, "created_at": role.created_at,
    }


@router.get("/roles/permissions")
def list_permissions(user: User = Depends(get_current_user)):
    """The permission catalogue: ordered groups of {key, label,
    description}, plus the flat list of all keys. Any authenticated
    user (the role editor renders this; it is not sensitive)."""
    return {"groups": PERMISSION_GROUPS, "all_permissions": list(ALL_PERMISSIONS)}


@router.get("/roles", response_model=list[RoleOut])
def list_roles(db: Session = Depends(get_db), user: User = Depends(_list_guard)):
    counts = dict(db.query(User.role_id, func.count(User.id))
                  .group_by(User.role_id).all())
    return [_role_out(db, r, counts.get(r.id, 0))
            for r in db.query(Role).order_by(Role.name).all()]


@router.get("/roles/{role_id}", response_model=RoleOut)
def get_role(role_id: uuid.UUID, db: Session = Depends(get_db),
             user: User = Depends(_list_guard)):
    return _role_out(db, _get_role_or_404(db, role_id))


@router.post("/roles", response_model=RoleOut, status_code=201)
def create_role(payload: RoleCreate, request: Request, db: Session = Depends(get_db),
                user: User = Depends(_manage_guard)):
    name = _validate_name(payload.name)
    if db.query(Role).filter(Role.name == name).first():
        raise HTTPException(status_code=400, detail=f"Role {name!r} already exists")
    permissions: list[str] = []
    if payload.clone_from is not None:
        source = _get_role_or_404(db, payload.clone_from)
        permissions = list(source.permissions or [])
    if payload.permissions:
        permissions = _validate_permissions(payload.permissions)
    role = Role(name=name, description=payload.description,
                is_builtin=False, permissions=permissions)
    db.add(role)
    db.commit()
    db.refresh(role)
    write_audit(db, action="role_created", component="roles",
                description=f"Role {role.name} created "
                            f"({len(permissions)} permission(s)"
                            + (f", cloned from {source.name}" if payload.clone_from else "")
                            + ")",
                user=user, ip_address=_ip(request))
    return _role_out(db, role, 0)


@router.put("/roles/{role_id}", response_model=RoleOut)
def update_role(role_id: uuid.UUID, payload: RoleUpdate, request: Request,
                db: Session = Depends(get_db), user: User = Depends(_manage_guard)):
    role = _get_role_or_404(db, role_id)
    if payload.name is not None:
        name = _validate_name(payload.name)
        clash = db.query(Role).filter(Role.name == name, Role.id != role.id).first()
        if clash:
            raise HTTPException(status_code=400, detail=f"Role {name!r} already exists")
        role.name = name
    if payload.description is not None:
        role.description = payload.description
    if payload.permissions is not None:
        role.permissions = _validate_permissions(payload.permissions)
    db.commit()
    db.refresh(role)
    write_audit(db, action="role_updated", component="roles",
                description=f"Role {role.name} updated "
                            f"({len(role.permissions or [])} permission(s))",
                user=user, ip_address=_ip(request))
    return _role_out(db, role)


@router.delete("/roles/{role_id}")
def delete_role(role_id: uuid.UUID, request: Request, db: Session = Depends(get_db),
                user: User = Depends(_manage_guard)):
    role = _get_role_or_404(db, role_id)
    if role.is_builtin:
        raise HTTPException(status_code=400, detail="Built-in roles cannot be deleted")
    assigned = db.query(func.count(User.id)).filter(User.role_id == role.id).scalar() or 0
    if assigned:
        raise HTTPException(
            status_code=409,
            detail=f"Role {role.name!r} is still assigned to {assigned} user(s) — "
                   f"reassign them first")
    db.delete(role)
    db.commit()
    write_audit(db, action="role_deleted", component="roles",
                description=f"Role {role.name} deleted", user=user, ip_address=_ip(request))
    return {"status": "deleted", "id": str(role_id)}


@router.post("/roles/{role_id}/clone", response_model=RoleOut, status_code=201)
def clone_role(role_id: uuid.UUID, payload: RoleCloneIn, request: Request,
               db: Session = Depends(get_db), user: User = Depends(_manage_guard)):
    source = _get_role_or_404(db, role_id)
    name = _validate_name(payload.name)
    if db.query(Role).filter(Role.name == name).first():
        raise HTTPException(status_code=400, detail=f"Role {name!r} already exists")
    role = Role(name=name,
                description=payload.description if payload.description is not None
                else source.description,
                is_builtin=False, permissions=list(source.permissions or []))
    db.add(role)
    db.commit()
    db.refresh(role)
    write_audit(db, action="role_created", component="roles",
                description=f"Role {role.name} cloned from {source.name} "
                            f"({len(role.permissions or [])} permission(s))",
                user=user, ip_address=_ip(request))
    return _role_out(db, role, 0)
