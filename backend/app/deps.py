"""Shared FastAPI dependencies: DB session, auth, RBAC, pagination.

RBAC goes through backend/app/permissions.py (require_permission /
has_permission) — role checks are permission checks on the caller's
current DB-backed role, never on the old Role enum (removed).
"""
from __future__ import annotations

from fastapi import Query

from .auth import get_current_user
from .database import get_db
from .permissions import has_permission, require_any_permission, require_permission

__all__ = ["get_db", "get_current_user", "require_permission",
           "require_any_permission", "has_permission", "pagination"]


def pagination(
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=500),
) -> dict:
    return {"skip": skip, "limit": limit}
