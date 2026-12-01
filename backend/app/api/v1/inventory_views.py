"""Saved inventory views (A6 enterprise inventory, Alembic 0020).

GET /inventory/views — the caller's own saved views, newest first.
POST /inventory/views — save the current Inventory filter set +
display preferences under a name (unique per user, max 20/user).
DELETE /inventory/views/{id} — delete one of the caller's own views.

A view stores exactly what the Inventory page needs to restore
itself: `filters` (GET /devices query keys only — anything else is
rejected so a view can never carry a filter the list ignores),
`columns` (visible-column keys, validated against the known set),
`density` (comfortable|compact) and `page_size` (10|25|50/100).
Views are personal: every query is scoped to the caller's user id,
and another user's id is indistinguishable from a missing one (404).
Any role with inventory.view may keep views; no separate permission
exists for them.
"""
from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from ...database import get_db
from ...models import InventoryView, User
from ...permissions import require_permission
from ...schemas import InventoryViewIn, InventoryViewOut
from ...services.inventory_columns import COLUMN_BY_KEY, expand_legacy_columns
from ...services.inventory_grouping import GROUP_BY_KEYS

router = APIRouter()

# Filter keys a saved view may carry — the GET /devices query keys
# the Inventory page actually sends (plus the group keys, which the
# page restores as its grouping state).
_ALLOWED_FILTER_KEYS = {
    "search", "status", "os_name", "vendor", "subnet", "trusted",
    "device_type", "group_by", "group", "subgroup_by", "subgroup",
    "sort", "archived",
}
# Column keys the Inventory page's column chooser offers (1.17.12):
# the registry keys, from services/inventory_columns.py — the single
# source of truth, so a view can store any column the picker offers.
# The retired `mac` key is NOT in the set: _validate expands it to
# its two halves (§3.2) before checking, so an old view still saves.
_ALLOWED_COLUMNS = set(COLUMN_BY_KEY)
_ALLOWED_DENSITIES = ("comfortable", "compact")
_ALLOWED_PAGE_SIZES = (10, 25, 50, 100)
_MAX_VIEWS_PER_USER = 20


def _validate(payload: InventoryViewIn) -> None:
    bad = sorted(set(payload.filters) - _ALLOWED_FILTER_KEYS)
    if bad:
        raise HTTPException(status_code=400,
                            detail=f"Unknown filter key(s): {', '.join(bad)}")
    gb = payload.filters.get("group_by")
    if gb is not None and gb not in GROUP_BY_KEYS:
        raise HTTPException(status_code=400, detail=f"group_by must be one of: {', '.join(GROUP_BY_KEYS)}")
    sb = payload.filters.get("subgroup_by")
    if sb is not None and (sb not in GROUP_BY_KEYS or sb == gb):
        raise HTTPException(status_code=400, detail="subgroup_by must be a group key different from group_by")
    if payload.columns is not None:
        # The retired `mac` key expands to its two halves in place
        # (§3.2/§3.3): an old view naming it still applies, with the
        # split columns. A genuinely unknown key is still a 400.
        expanded = expand_legacy_columns(payload.columns)
        bad_cols = sorted(set(expanded) - _ALLOWED_COLUMNS)
        if bad_cols:
            raise HTTPException(status_code=400,
                                detail=f"Unknown column(s): {', '.join(bad_cols)}")
        payload.columns = expanded
    if payload.density not in _ALLOWED_DENSITIES:
        raise HTTPException(status_code=400, detail="density must be comfortable or compact")
    if payload.page_size not in _ALLOWED_PAGE_SIZES:
        raise HTTPException(status_code=400, detail="page_size must be one of: 10, 25, 50, 100")


@router.get("/inventory/views", response_model=list[InventoryViewOut])
def list_views(db: Session = Depends(get_db),
               user: User = Depends(require_permission("inventory.view"))):
    rows = (db.query(InventoryView).filter(InventoryView.user_id == user.id)
            .order_by(InventoryView.updated_at.desc()).all())
    return rows


@router.post("/inventory/views", response_model=InventoryViewOut, status_code=201)
def create_view(payload: InventoryViewIn, db: Session = Depends(get_db),
                user: User = Depends(require_permission("inventory.view"))):
    _validate(payload)
    name = payload.name.strip()
    if not name:
        raise HTTPException(status_code=400, detail="name must not be blank")
    existing = (db.query(InventoryView)
                .filter(InventoryView.user_id == user.id, InventoryView.name == name).first())
    if existing:
        raise HTTPException(status_code=409, detail=f"A view named {name!r} already exists")
    count = db.query(InventoryView).filter(InventoryView.user_id == user.id).count()
    if count >= _MAX_VIEWS_PER_USER:
        raise HTTPException(status_code=400,
                            detail=f"Too many saved views (max {_MAX_VIEWS_PER_USER} per user)")
    row = InventoryView(user_id=user.id, name=name, filters=dict(payload.filters),
                        columns=list(payload.columns) if payload.columns is not None else None,
                        density=payload.density, page_size=payload.page_size)
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


@router.delete("/inventory/views/{view_id}")
def delete_view(view_id: uuid.UUID, db: Session = Depends(get_db),
                user: User = Depends(require_permission("inventory.view"))):
    row = (db.query(InventoryView)
           .filter(InventoryView.id == view_id, InventoryView.user_id == user.id).first())
    if not row:
        raise HTTPException(status_code=404, detail="View not found")
    db.delete(row)
    db.commit()
    return {"status": "deleted", "id": str(view_id)}
