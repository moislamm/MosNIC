"""Patch tracking API (MosNIC 1.28.0).

  GET  /patch/summary          — counts by state, products covered,
                                 advisory freshness.
  GET  /patch/devices          — paginated device list (skip/limit +
                                 X-Total-Count), filter by state /
                                 product / vendor / asset class / text.
  GET  /patch/devices/{id}     — one device, every signal, every CVE.
  POST /patch/refresh          — refresh advisories for the named
                                 products (empty list = all); per-product
                                 outcome; rate-limited 20/minute.

Gated by ``patch.view`` (catalogue entry in permissions.py, backfill
in Alembic 0040 — all four roles by default).

Kill-switch: ``patch_tracking_enabled=false`` → 403 on every
endpoint here with the disabled wording.
"""
from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlalchemy.orm import Session

from ...database import get_db
from ...models import AssetClass, Device, User
from ...permissions import require_permission
from ...ratelimit import limiter
from ...services import patch as patch_svc
from ...services.classification import resolve_asset_class

router = APIRouter()

PATCH_DISABLED_DETAIL = (
    "Patch tracking is off — enable it in Settings → Updates "
    "(patch_tracking_enabled)")

_require_patch_view = require_permission("patch.view")


def _require_patch_enabled(db: Session = Depends(get_db),
                           user: User = Depends(_require_patch_view)) -> User:
    if not patch_svc.patch_tracking_enabled(db):
        raise HTTPException(status_code=403, detail=PATCH_DISABLED_DETAIL)
    return user


def _rename_refresh(fn):
    """Give the refresh endpoint a unique __name__ BEFORE the
    @limiter.limit decorator runs (decorators apply bottom-up) —
    the 1.14.1 lesson: slowapi keys limits by module.function_name,
    so two endpoints sharing a name share one bucket."""
    fn.__name__ = "patch_refresh"
    return fn


@router.get("/patch/summary")
def patch_summary(db: Session = Depends(get_db),
                  user: User = Depends(_require_patch_enabled)):
    return patch_svc.patch_summary(db, allow_fetch=False)


@router.get("/patch/devices")
def patch_devices(response: Response, state: str | None = None,
                  product: str | None = None,
                  vendor: str | None = None,
                  asset_class: str | None = None,
                  search: str | None = None,
                  skip: int = 0, limit: int = 50,
                  db: Session = Depends(get_db),
                  user: User = Depends(_require_patch_enabled)):
    """Paginated like GET /devices (skip/limit + X-Total-Count).
    Cold products warm on first request (one NVD query, ≤10 s),
    then cached 24 h. vendor / asset_class mirror GET /devices
    (1.28.1 bug 4 — the /patches page sends both and FastAPI used
    to silently ignore them): vendor is a substring match on the
    device's MAC vendor, asset_class is a class name or id
    ('Unclassified' = no class set; unknown name → 400, like
    GET /devices). Every entry carries vendor + asset_class so the
    page can filter client-side too."""
    limit = max(1, min(limit, 200))
    skip = max(0, skip)
    # Resolve the class filter once, before the loop (same rule as
    # GET /devices: name or id, 'Unclassified' = no class).
    class_id = None
    class_unclassified = False
    if asset_class:
        if asset_class == "Unclassified":
            class_unclassified = True
        else:
            try:
                cls = resolve_asset_class(db, asset_class)
            except ValueError as e:
                raise HTTPException(status_code=400, detail=str(e))
            class_id = cls.id
    devices = db.query(Device).filter(Device.archived == False).all()  # noqa: E712
    states = patch_svc.compute_patch_states(db, devices, allow_fetch=True)
    # Class names in bulk (one query, the GET /devices pattern).
    class_ids = {d.asset_class_id for d in devices if d.asset_class_id}
    class_names = {}
    if class_ids:
        class_names = {c.id: c.name for c in
                       db.query(AssetClass).filter(
                           AssetClass.id.in_(class_ids)).all()}
    entries = []
    for d in devices:
        st = states[str(d.id)]
        # Vendor / class on the entry itself (the page's
        # client-side filtering reads these).
        st["vendor"] = d.mac_vendor or None
        st["mac_vendor"] = d.mac_vendor or None
        st["asset_class"] = (class_names.get(d.asset_class_id)
                             if d.asset_class_id else None)
        st["asset_class_id"] = (str(d.asset_class_id)
                                if d.asset_class_id else None)
        if state and st["state"] != state:
            continue
        if product and not any(s.get("product") == product
                               for s in st["signals"]):
            continue
        if vendor and vendor.strip().lower() not in (d.mac_vendor or "").lower():
            continue
        if class_unclassified and d.asset_class_id is not None:
            continue
        if class_id is not None and d.asset_class_id != class_id:
            continue
        if search:
            needle = search.strip().lower()
            hay = " ".join([
                st.get("ip") or "", st.get("hostname") or "",
                *[c.get("id", "") for s in st["signals"]
                  for c in (s.get("cves") or [])],
                *[s.get("label") or "" for s in st["signals"]],
            ]).lower()
            if needle not in hay:
                continue
        entries.append(st)
    # Urgency order, then device (the page's order).
    rank = {s: i for i, s in enumerate(patch_svc.PATCH_STATES)}
    entries.sort(key=lambda e: (rank.get(e["state"], 9), e.get("ip") or ""))
    total = len(entries)
    response.headers["X-Total-Count"] = str(total)
    return {"devices": entries[skip:skip + limit], "total": total}


@router.get("/patch/devices/{device_id}")
def patch_device(device_id: uuid.UUID,
                 db: Session = Depends(get_db),
                 user: User = Depends(_require_patch_enabled)):
    device = db.query(Device).filter(Device.id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")
    # 1.28.2: gather engine signals exactly like the bulk path
    # (compute_patch_states) — without them the detail view only
    # ever saw Device/Port signals and understated devices whose
    # verdict comes from SSH/WMI/WhatWeb runs (list said vulnerable,
    # detail said unknown).
    engine = patch_svc.gather_engine_signals(db, [device])
    return patch_svc.compute_device_patch_state(
        db, device, allow_fetch=True, include_findings_link=True,
        engine_signals=engine.get(str(device.id)) or [])


@router.post("/patch/refresh")
@limiter.limit("20/minute")
@_rename_refresh
def refresh_patch(payload: dict, request: Request,
                  db: Session = Depends(get_db),
                  user: User = Depends(_require_patch_enabled)):
    """Refresh advisories for the named products (empty list = all
    products in the map). One NVD query per product, spaced per the
    shared limits. Unknown product → 400. Manual refresh does NOT
    send KEV alerts (nightly-refresh path only — see
    notifications.check_patch_kev_alerts)."""
    wanted = payload.get("products") or []
    if not isinstance(wanted, list):
        raise HTTPException(status_code=400,
                            detail="products must be a list")
    wanted = [str(p) for p in wanted]
    unknown = [p for p in wanted if p not in patch_svc.PRODUCTS]
    if unknown:
        raise HTTPException(
            status_code=400,
            detail=f"unknown product(s): {', '.join(unknown)} "
                   f"(valid: {', '.join(sorted(patch_svc.PRODUCTS))})")
    result = patch_svc.refresh_patch_advisories(db, products=wanted or None)
    return result
