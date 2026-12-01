"""Inventory column registry endpoint (1.17.12, inventory-columns-brief.md §6.3).

GET /inventory/columns — the server-side column registry with
per-caller availability (§2, §4.3). Any authenticated user may read
it; availability is computed server-side from the caller's
permissions and the engine toggle states, never trusted from the
client. The frontend renders its column picker from this response
and never hardcodes its own copy.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from ...auth import get_current_user
from ...database import get_db
from ...models import User
from ...permissions import refresh_role_permissions
from ...services.inventory_columns import available_columns, default_columns

router = APIRouter()


@router.get("/inventory/columns")
def list_inventory_columns(db: Session = Depends(get_db),
                           user: User = Depends(get_current_user)):
    perms = refresh_role_permissions(db, user)
    return {"columns": available_columns(db, perms),
            "default_columns": default_columns()}
