"""Engine registry endpoint (MosNIC 1.14.0).

GET /api/v1/engines returns every registered engine with its
Settings toggle state — the nav uses it to HIDE the three 1.14.0
engines when they are off (the Master Scan pattern, brief §1), and
the engine pages use it for their disabled banner. Any
authenticated user may read it: the toggle state is not a secret,
and the nav renders for every role.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from ...auth import get_current_user
from ...database import get_db
from ...engines import ENGINE_SPECS
from ...models import Setting

router = APIRouter()


@router.get("/engines")
def list_engines(db: Session = Depends(get_db),
                 user=Depends(get_current_user)):
    rows = {r.key: r.value for r in db.query(Setting).all()}
    out = []
    for slug, spec in ENGINE_SPECS.items():
        out.append({
            "slug": slug,
            "label": spec["label"],
            "version": spec["version"],
            "kind": spec["kind"],
            "group": spec["group"],
            "enabled": str(rows.get(f"{slug}_enabled", "false")).lower() == "true",
        })
    return out
