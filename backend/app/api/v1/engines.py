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
from ...engines import ENGINE_SETTINGS, ENGINE_SPECS, engine_enabled_key
from ...models import Setting

router = APIRouter()


@router.get("/engines")
def list_engines(db: Session = Depends(get_db),
                 user=Depends(get_current_user)):
    rows = {r.key: r.value for r in db.query(Setting).all()}
    out = []
    for slug, spec in ENGINE_SPECS.items():
        # 1.29.0: the fallback is the ENGINE_SETTINGS default for
        # the slug's *_enabled key (not a hard-coded "false") — every
        # engine defaults OFF except config_drift (default ON, brief
        # §8.3), and the nav's disabledWhenOff must agree with the
        # Settings page before anyone has saved a row.
        # 1.30.5: engine_enabled_key() — the flow engine's toggle is
        # traffic_enabled, and GET /engines is what the nav's
        # disabledWhenOff reads, so this is the reader that must
        # agree with the Settings page.
        key = engine_enabled_key(slug)
        default = ENGINE_SETTINGS.get(slug, {}).get(key, "false")
        out.append({
            "slug": slug,
            "label": spec["label"],
            "version": spec["version"],
            "kind": spec["kind"],
            "group": spec["group"],
            "enabled": str(rows.get(key, default)).lower() == "true",
        })
    return out
