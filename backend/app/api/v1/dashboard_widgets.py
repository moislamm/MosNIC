"""Dashboard widgets + custom widgets + features (1.13.0).

- GET /dashboard/widgets — the registry (§2.2) plus, for the caller,
  visible/size/label per widget and their custom-widget instances.
  A widget the caller lacks the data permission for is never listed
  as visible and is absent from their toggle set (the frontend
  renders from this response, never from a hardcoded list).
- POST/PUT/DELETE /dashboard/custom-widgets[/{id}] — the caller's own
  custom widgets only; an id belonging to another user is a 404,
  never a 403 (§7.1).
- GET /dashboard/custom-widgets/{id}/feed — RSS items for one feed
  widget (§4.7): serves the cache while fresh, else fetches with the
  SSRF guards; a failed fetch serves the stale cache with an error
  badge, or a 502 when there is no cache.
- GET /features — feature availability (§7.2): Master Scan has
  landed (true; its engine toggle still defaults off), NetBox
  lookup has (true when its endpoints exist and the kill-switch
  is on).
"""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from ...auth import get_current_user
from ...database import get_db
from ...models import DashboardFeedCache, User, UserSetting
from ...permissions import require_permission, user_permissions
from ...services.audit import write_audit
from ...services.dashboard_widgets import (
    TAB_LABELS, TAB_ORDER, WIDGETS, default_layout, parse_custom_widgets,
    parse_dashboard_tabs, parse_layout, validate_custom_widget_instance,
    widget_available, widget_chart_types, widget_default_chart_type,
    widget_default_display, widget_modes, widget_permitted,
    widget_scope,
)
from ...services.feed_fetch import FeedError, fetch_feed
from ...services.user_settings import get_user_setting

router = APIRouter()

CUSTOM_WIDGETS_KEY = "dashboard_custom_widgets"


def _ip(request: Request) -> str | None:
    return request.client.host if request.client else None


def _load_custom_widgets(db: Session, user: User) -> list:
    raw = get_user_setting(db, user.id, CUSTOM_WIDGETS_KEY, user=user)
    return parse_custom_widgets(raw)


def _save_custom_widgets(db: Session, user: User, instances: list) -> None:
    row = (db.query(UserSetting)
           .filter(UserSetting.user_id == user.id,
                   UserSetting.key == CUSTOM_WIDGETS_KEY).first())
    value = json.dumps(instances, sort_keys=True)
    if row:
        row.value = value
    else:
        db.add(UserSetting(user_id=user.id, key=CUSTOM_WIDGETS_KEY,
                           value=value))
    db.commit()


def _find_widget(db: Session, user: User, widget_id: str) -> tuple[list, dict]:
    """The caller's custom widgets + the one with `widget_id`.
    A missing id (including another user's) is a 404 — never a 403
    that confirms it exists (§7.1)."""
    try:
        uuid.UUID(str(widget_id))
    except ValueError:
        raise HTTPException(status_code=404, detail="Custom widget not found")
    instances = _load_custom_widgets(db, user)
    for inst in instances:
        if inst["id"] == str(widget_id):
            return instances, inst
    raise HTTPException(status_code=404, detail="Custom widget not found")


@router.get("/dashboard/widgets")
def list_dashboard_widgets(tab: str | None = None,
                            db: Session = Depends(get_db),
                            user: User = Depends(require_permission("dashboard.view"))):
    """The registry (§2.2) plus, for the caller, visible/size/label
    per widget and their custom-widget instances. `?tab=` (1.17.7)
    selects which tab's layout applies — "global" (the default) or
    one engine slug; an unknown tab is a 400. A widget the caller
    lacks the data permission for is never listed as visible and is
    absent from their toggle set (the frontend renders from this
    response, never from a hardcoded list). On an engine tab a widget
    is visible only when its scope belongs to that tab — a KPI or
    another engine's summary can never render there, even if a stored
    layout somehow lists it as visible."""
    if tab is None:
        tab = "global"
    if tab != "global" and tab not in TAB_ORDER:
        raise HTTPException(status_code=400, detail=f"Unknown dashboard tab: {tab!r}")
    if tab == "global":
        layout = parse_layout(get_user_setting(db, user.id, "dashboard_layout", user=user))
    else:
        tabs_state = parse_dashboard_tabs(
            get_user_setting(db, user.id, "dashboard_tabs", user=user))
        layout = tabs_state["tabs"].get(tab, {}).get("layout") or default_layout()
    perms = user_permissions(user)
    widgets = []
    for widget in WIDGETS:
        key = widget["key"]
        permitted = widget_permitted(widget, perms)
        scope = widget_scope(widget)
        in_scope = (tab == "global" or scope in ("all", tab))
        widgets.append({
            "key": key,
            "title": widget["title"],
            "permission": widget["permission"],
            "kind": widget["kind"],
            "default": widget["default"],
            "sizes": widget["sizes"],
            "default_size": widget["default_size"],
            "modes": widget_modes(widget),
            "default_display": widget_default_display(widget),
            "chart_types": widget_chart_types(widget),
            "default_chart_type": widget_default_chart_type(widget),
            "available": widget_available(widget),
            "feature": widget.get("feature"),
            "engine_permissions": widget.get("engine_permissions"),
            "scope": scope,
            "visible": permitted and in_scope and key not in layout["hidden"],
            "size": layout["sizes"].get(key, list(widget["default_size"])),
            "label": layout["labels"].get(key, widget["title"]),
        })
    return {"widgets": widgets,
            "custom_widgets": _load_custom_widgets(db, user),
            "features": _features(db)}


@router.post("/dashboard/custom-widgets", status_code=201)
def create_custom_widget(payload: dict, request: Request,
                         db: Session = Depends(get_db),
                         user: User = Depends(require_permission("dashboard.customise"))):
    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="Custom widget must be a JSON object")
    instances = _load_custom_widgets(db, user)
    if len(instances) >= 20:
        raise HTTPException(status_code=400,
                            detail="At most 20 custom widgets are allowed")
    try:
        instance = validate_custom_widget_instance(payload)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    instances.append(instance)
    _save_custom_widgets(db, user, instances)
    write_audit(db, action="custom_widget_created", component="dashboard",
                description=f"Custom widget created: {instance['type']} "
                            f"({instance['label']})",
                user=user, ip_address=_ip(request))
    return instance


@router.put("/dashboard/custom-widgets/order")
def reorder_custom_widgets(payload: dict, request: Request,
                           db: Session = Depends(get_db),
                           user: User = Depends(require_permission("dashboard.customise"))):
    """Reorder the caller's own custom widgets (1.17.4, brief §3.2):
    drag-and-drop in the dashboard writes the new order through
    here, debounced. The ids must match the current set exactly —
    a drag can only reorder, never add or drop a widget — so a
    partial or foreign id list is a 400. Declared before the
    /{widget_id} routes so "order" is never read as a widget id."""
    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="Custom widget order must be a JSON object")
    ids = payload.get("ids")
    if not isinstance(ids, list) or not all(isinstance(i, str) for i in ids):
        raise HTTPException(status_code=400, detail="ids must be a list of custom widget ids")
    instances = _load_custom_widgets(db, user)
    current = [i["id"] for i in instances]
    if sorted(ids) != sorted(current) or len(ids) != len(set(ids)):
        raise HTTPException(
            status_code=400,
            detail="ids must list each of your custom widgets exactly once")
    by_id = {i["id"]: i for i in instances}
    _save_custom_widgets(db, user, [by_id[i] for i in ids])
    write_audit(db, action="custom_widgets_reordered", component="dashboard",
                description="Custom widget order changed",
                user=user, ip_address=_ip(request))
    return {"ids": ids}


@router.put("/dashboard/custom-widgets/{widget_id}")
def update_custom_widget(widget_id: str, payload: dict, request: Request,
                         db: Session = Depends(get_db),
                         user: User = Depends(require_permission("dashboard.customise"))):
    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="Custom widget must be a JSON object")
    instances, existing = _find_widget(db, user, widget_id)
    payload = {k: v for k, v in payload.items() if k != "id"}
    try:
        updated = validate_custom_widget_instance(payload, existing=existing)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    instances = [updated if i["id"] == existing["id"] else i for i in instances]
    _save_custom_widgets(db, user, instances)
    write_audit(db, action="custom_widget_updated", component="dashboard",
                description=f"Custom widget updated: {updated['type']} "
                            f"({updated['label']})",
                user=user, ip_address=_ip(request))
    return updated


@router.delete("/dashboard/custom-widgets/{widget_id}")
def delete_custom_widget(widget_id: str, request: Request,
                         db: Session = Depends(get_db),
                         user: User = Depends(require_permission("dashboard.customise"))):
    instances, existing = _find_widget(db, user, widget_id)
    remaining = [i for i in instances if i["id"] != existing["id"]]
    _save_custom_widgets(db, user, remaining)
    # Its feed-cache row dies with the widget (§4.7).
    db.query(DashboardFeedCache).filter(
        DashboardFeedCache.widget_id == existing["id"]).delete()
    db.commit()
    write_audit(db, action="custom_widget_deleted", component="dashboard",
                description=f"Custom widget deleted: {existing['type']} "
                            f"({existing['label']})",
                user=user, ip_address=_ip(request))
    return {"status": "deleted", "id": existing["id"]}


@router.get("/dashboard/custom-widgets/{widget_id}/feed")
def custom_widget_feed(widget_id: str, force: bool = False,
                       db: Session = Depends(get_db),
                       user: User = Depends(require_permission("dashboard.customise"))):
    """RSS items for one feed widget (§4.7). Serves the cache while
    fresh (age < refresh_minutes); fetches again only when stale. A
    forced refresh ("Refresh now") is limited to one per 60 seconds.
    A failed fetch serves the stale cache with an error badge, or a
    502 when there is no cache. The rest of the dashboard is never
    affected — this widget fails alone."""
    _instances, widget = _find_widget(db, user, widget_id)
    if widget["type"] != "rss":
        raise HTTPException(status_code=404, detail="Custom widget not found")
    config = widget["config"]
    refresh_minutes = int(config.get("refresh_minutes", 60))
    max_items = int(config.get("max_items", 5))
    now = datetime.utcnow()
    cache = (db.query(DashboardFeedCache)
             .filter(DashboardFeedCache.widget_id == widget["id"]).first())
    if cache is not None and cache.fetched_at is not None:
        age = (now - cache.fetched_at).total_seconds()
        if force and age < 60:
            # Minimum 60 s between forced refreshes (§4.7).
            return _feed_response(cache, stale=False,
                                  note="Refresh is limited to once a minute — "
                                       "showing the latest items",
                                  max_items=max_items)
        if not force and age < refresh_minutes * 60 and cache.status == "ok":
            return _feed_response(cache, stale=False, max_items=max_items)
    try:
        site_title, items = fetch_feed(config["url"])
    except FeedError as e:
        if cache is not None and cache.items_json:
            return _feed_response(cache, stale=True, error=str(e),
                                  max_items=max_items)
        if e.fetch_failed:
            raise HTTPException(
                status_code=502,
                detail=f"Couldn't load this feed — {e}")
        raise HTTPException(status_code=400, detail=str(e))
    items = items[:max_items]
    if cache is None:
        cache = DashboardFeedCache(widget_id=widget["id"])
        db.add(cache)
    cache.fetched_at = now
    cache.status = "ok"
    cache.items_json = {"site_title": site_title, "items": items}
    cache.error = None
    db.commit()
    return {"status": "ok", "stale": False, "site_title": site_title,
            "items": items, "fetched_at": now.isoformat() + "Z", "error": None}


def _feed_response(cache: DashboardFeedCache, *, stale: bool,
                   error: str | None = None, note: str | None = None,
                   max_items: int = 5) -> dict:
    payload = dict(cache.items_json or {})
    items = list(payload.get("items") or [])[:max_items]
    return {
        "status": "stale" if stale else "ok",
        "stale": stale,
        "site_title": payload.get("site_title"),
        "items": items,
        "fetched_at": (cache.fetched_at.isoformat() + "Z"
                       if cache.fetched_at else None),
        "error": error or cache.error,
        "note": note,
    }


def _features(db: Session) -> dict:
    """Feature availability (§7.2). Master Scan landed in 1.30.11:
    /master-scans route and masterscan.* keys exist — true (the
    masterscan_enabled setting still defaults off). NetBox lookup
    landed in 1.11.0 (POST /netbox/lookup exists): true, plus the
    kill-switch state so the widget can tell "deployed but off"
    from "not deployed"."""
    from ...models import Setting
    from ...permissions import ALL_PERMISSIONS
    master_scan = any(k.startswith("masterscan.") for k in ALL_PERMISSIONS)
    row = db.query(Setting).filter(
        Setting.key == "netbox_lookup_enabled").first()
    lookup_enabled = True if row is None else (
        str(row.value or "").strip().lower() != "false")
    return {"master_scan": bool(master_scan),
            "netbox_lookup": True,
            "netbox_lookup_enabled": lookup_enabled}


@router.get("/features")
def get_features(db: Session = Depends(get_db),
                 user: User = Depends(get_current_user)):
    return _features(db)
