"""API keys (WS-C, Alembic 0013).

Per-user self-service: any authenticated user may create keys for
themselves and list/revoke their own. An admin may revoke any key.
POST returns the full key ONCE — it is never stored (only its SHA-256
hash) and can never be fetched again. GET returns the prefix only,
never the hash. DELETE revokes (the row is kept, so last_used_at and
the audit trail survive).

Scopes: permission names from the roles system
(backend/app/permissions.py ALL_PERMISSIONS). An empty scopes list means
"all permissions of the owning user's role" — the key can never exceed
what its owner could do with a JWT. Revoked/expired keys are 401
(see auth._user_from_api_key).
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from ...auth import api_key_prefix, as_aware_utc, as_naive_utc, generate_api_key, get_current_user
from ...database import get_db
from ...models import ApiKey, User
from ...permissions import ALL_PERMISSIONS, has_permission
from ...schemas import ApiKeyCreate, ApiKeyCreatedOut, ApiKeyOut
from ...services.audit import write_audit

router = APIRouter()


def _ip(request: Request) -> str | None:
    return request.client.host if request.client else None


def _out(row: ApiKey) -> dict:
    return {
        "id": row.id, "name": row.name, "prefix": row.prefix,
        "scopes": list(row.scopes or []), "expires_at": row.expires_at,
        "last_used_at": row.last_used_at, "created_at": row.created_at,
        "revoked": row.revoked,
    }


@router.post("/api-keys", response_model=ApiKeyCreatedOut, status_code=201)
def create_api_key(payload: ApiKeyCreate, request: Request,
                   db: Session = Depends(get_db),
                   user: User = Depends(get_current_user)):
    scopes = list(payload.scopes or [])
    bad = sorted(set(scopes) - set(ALL_PERMISSIONS))
    if bad:
        raise HTTPException(status_code=400, detail=f"unknown scopes: {bad}")
    # expires_at arrives as an aware ISO string from the frontend; the
    # column is timezone-naive, so normalise to naive UTC for storage
    # and compare aware-vs-aware (naive vs aware raises TypeError).
    expires_at = as_naive_utc(payload.expires_at)
    if expires_at is not None and as_aware_utc(expires_at) <= datetime.now(timezone.utc):
        raise HTTPException(status_code=400, detail="expires_at must be in the future")
    full_key, key_hash = generate_api_key()
    row = ApiKey(user_id=user.id, name=payload.name, key_hash=key_hash,
                 prefix=api_key_prefix(full_key), scopes=scopes,
                 expires_at=expires_at)
    db.add(row)
    db.commit()
    db.refresh(row)
    write_audit(db, action="api_key_created", component="api_keys",
                description=f"API key {row.name} (prefix {row.prefix}) created",
                user=user, ip_address=_ip(request))
    return {**_out(row), "api_key": full_key}


@router.get("/api-keys", response_model=list[ApiKeyOut])
def list_api_keys(db: Session = Depends(get_db),
                  user: User = Depends(get_current_user)):
    # Superadmins (roles.manage holders) see every key; everyone else
    # sees only their own.
    q = db.query(ApiKey)
    if not has_permission(user, "roles.manage"):
        q = q.filter(ApiKey.user_id == user.id)
    return [_out(r) for r in q.order_by(ApiKey.created_at.desc()).all()]


@router.delete("/api-keys/{key_id}")
def revoke_api_key(key_id: uuid.UUID, request: Request,
                   db: Session = Depends(get_db),
                   user: User = Depends(get_current_user)):
    row = db.query(ApiKey).filter(ApiKey.id == key_id).first()
    if not row or (row.user_id != user.id and not has_permission(user, "roles.manage")):
        raise HTTPException(status_code=404, detail="API key not found")
    if row.revoked:
        return {"status": "already_revoked", "id": str(key_id)}
    row.revoked = True
    db.commit()
    write_audit(db, action="api_key_revoked", component="api_keys",
                description=f"API key {row.name} (prefix {row.prefix}) revoked",
                user=user, ip_address=_ip(request))
    return {"status": "revoked", "id": str(key_id)}
