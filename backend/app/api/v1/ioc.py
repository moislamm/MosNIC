"""Threat-intelligence IOC endpoints (MosNIC 1.23.0, misp-brief.md).

  GET  /ioc/lookup?ip=… | ?domain=… — one IP/domain against the LOCAL
         cache only (findings.view). No per-lookup call to any
         provider. Private addresses are never matched; the response
         carries a top-level "note" (string or null) saying why when
         there is something to note.
  GET  /ioc/cve-watch/feed — the CVE watch cache, newest first,
         with this user's unread state (findings.view; 1.30.13;
         advanced filters + saved defaults 1.35.6).
         Independent of ioc_enabled.
  PUT  /ioc/cve-watch/filter-defaults — save/clear this user's
         default filters (findings.view; 1.35.6).
  POST /ioc/cve-watch/read — mark the feed read for this user
         (findings.view; 1.30.13).
  GET  /ioc/status — enabled flag, cache age, one row per feed
         (settings.view).
  GET  /ioc/summary — dashboard-widget summary: enabled flag,
         total indicators, cache age/fetched-at, one safe row per
         feed (findings.view; 1.30.20). No notes/errors/token.
  POST /ioc/rotate-token — fresh blocklist token, returned ONCE,
         never logged (settings.edit).
  GET  /ioc/blocklist.txt | /blocklist-domains.txt | /suricata.rules
         — the static exports, token auth only (OPNsense is not a
         user): ?token= query param OR HTTP Basic with the token as
         the password. No/wrong token -> 401 with no hint; feature
         disabled -> 503. Served as-is from REPORTS_DIR.
"""
from __future__ import annotations

import base64
import binascii
import json
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import PlainTextResponse
from sqlalchemy.orm import Session

from ...database import get_db
from ...models import User, UserSetting
from ...permissions import require_permission
from ...services import ioc as ioc_svc
from ...services.audit import write_audit
from ...services.user_settings import get_user_setting

router = APIRouter()

_require_findings_view = require_permission("findings.view")
_require_settings_view = require_permission("settings.view")
_require_settings_edit = require_permission("settings.edit")


def _allowlist(db: Session) -> dict:
    raw = ioc_svc._get_setting(db, "ioc_allowlist", "") or ""
    return ioc_svc.parse_allowlist(raw)


@router.get("/ioc/lookup")
def lookup_ioc(ip: str | None = None, domain: str | None = None,
               db: Session = Depends(get_db),
               user: User = Depends(_require_findings_view)):
    if (ip and domain) or (not ip and not domain):
        raise HTTPException(
            status_code=400,
            detail="Give exactly one of ?ip= or ?domain=")
    cache = ioc_svc.load_cache()
    allowlist = _allowlist(db)
    if ip is not None:
        if ioc_svc.parse_ip(ip.strip()) is None:
            raise HTTPException(
                status_code=400,
                detail="ip must be a valid IPv4 or IPv6 address")
        return ioc_svc.lookup_ioc(cache, ip=ip.strip(),
                                  allowlist=allowlist)
    if ioc_svc.normalise_domain(domain) is None:
        raise HTTPException(
            status_code=400, detail="domain must be a valid domain name")
    return ioc_svc.lookup_ioc(cache, domain=domain.strip(),
                              allowlist=allowlist)


def _cve_watch_last_run(db: Session) -> tuple[dict | None, str | None]:
    """(safe last-run subset, last_checked_at) from the
    ``vuln_updates.last_run`` blob's ``cve_watch`` step. Only the
    named fields ever leave the server; anything missing or
    malformed is None, never an error."""
    try:
        raw = ioc_svc._get_setting(db, "vuln_updates.last_run", "") or ""
        parent = json.loads(raw) if raw.strip() else None
    except Exception:
        parent = None
    if not isinstance(parent, dict):
        return None, None
    step = parent.get("cve_watch")
    if not isinstance(step, dict):
        return None, None

    def _text(value, limit=500):
        return value[:limit] if isinstance(value, str) and value else None

    def _count(value):
        if isinstance(value, bool):
            return None
        if isinstance(value, int):
            return value
        if isinstance(value, float) and value.is_integer():
            return int(value)
        return None

    completed_at = _text(step.get("completed_at"))
    if ioc_svc.parse_cve_watch_timestamp(completed_at) is None:
        completed_at = None
    last_run = {
        "status": _text(step.get("status"), limit=100),
        "completed_at": completed_at,
        "new_cves": _count(step.get("new_cves")),
        "alerts_sent": _count(step.get("alerts_sent")),
        "rate_limited": (step["rate_limited"]
                         if isinstance(step.get("rate_limited"), bool)
                         else None),
        "error": _text(step.get("error")),
    }
    last_checked_at = completed_at
    if last_checked_at is None:
        finished = _text(parent.get("finished_at"))
        if ioc_svc.parse_cve_watch_timestamp(finished) is not None:
            last_checked_at = finished
    return last_run, last_checked_at


@router.get("/ioc/cve-watch/feed")
def cve_watch_feed(limit: int = Query(10, ge=1, le=100),
                   offset: int = Query(0, ge=0),
                   term: str | None = None,
                   severity: str | None = None,
                   severities: str | None = None,
                   q: str | None = None,
                   exclude: str | None = None,
                   date_preset: str | None = None,
                   published_from: str | None = None,
                   published_to: str | None = None,
                   cvss_min: float | None = None,
                   cvss_max: float | None = None,
                   read: str | None = None,
                   sort: str | None = None,
                   tz_offset_minutes: int = 0,
                   apply_defaults: bool = False,
                   db: Session = Depends(get_db),
                   user: User = Depends(_require_findings_view)):
    """CVE watch feed (advanced filters 1.35.6).

    Filters compose with the per-user vendor selection and apply
    server-side with offset/limit pagination. Date presets/custom
    range filter the NVD published time; 'today' and naive custom
    bounds use tz_offset_minutes (minutes east of UTC), bounds with
    an offset are honoured as given. With apply_defaults=1 and no
    explicit filter params, the user's saved default filters apply
    (header feed + first page load). unread_count always counts
    every unread CVE for the user's vendor selection, regardless of
    filters/defaults, so the badge never moves when filters change.
    Personal filters never affect alerts or nightly collection."""
    explicit = {k: v for k, v in {
        "term": term, "severity": severity, "severities": severities,
        "q": q, "exclude": exclude, "date_preset": date_preset,
        "published_from": published_from, "published_to": published_to,
        "cvss_min": cvss_min, "cvss_max": cvss_max, "read": read,
        "sort": sort}.items() if v is not None and v != ""}
    try:
        saved_defaults = ioc_svc.parse_cve_watch_filters(
            get_user_setting(db, user.id, "cve_watch_filter_defaults"),
            tz_offset_minutes)
        has_defaults = ioc_svc.cve_watch_filters_active(saved_defaults) \
            or saved_defaults["sort"] != "newest"
    except ValueError:
        saved_defaults = ioc_svc.default_cve_watch_filters()
        has_defaults = False
    defaults_applied = bool(apply_defaults and not explicit and has_defaults)
    try:
        filters = (saved_defaults if defaults_applied else
                   ioc_svc.parse_cve_watch_filters(explicit,
                                                   tz_offset_minutes))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    cache, cache_available = \
        ioc_svc._load_cve_watch_cache_with_availability()
    raw_last_read = get_user_setting(db, user.id, "cve_watch_last_read")
    last_read_at = raw_last_read if ioc_svc.parse_cve_watch_timestamp(
        raw_last_read) is not None else None
    items = ioc_svc.cve_watch_feed_items(cache, last_read_at)
    try:
        selection = ioc_svc.parse_cve_watch_selection(
            get_user_setting(db, user.id, "cve_watch_selection"))
    except ValueError:
        selection = {"configured": False, "catalogue": [], "custom": []}
    if selection["configured"]:
        items = [item for item in items
                 if ioc_svc.cve_watch_item_matches_selection(item, selection)]
    unread_count = sum(1 for item in items if item["unread"])
    total_all = len(items)
    if explicit and not defaults_applied and "sort" not in explicit:
        filters = {**filters, "sort": "legacy"}
    if explicit or defaults_applied:
        filtered = ioc_svc.apply_cve_watch_filters(
            items, filters, tz_offset_minutes)
    else:
        # No filters/defaults: legacy order (newest first_seen),
        # exactly as before 1.35.6.
        filtered = items

    try:
        terms = ioc_svc.parse_cve_watch_list(
            ioc_svc._get_setting(db, "cve_watch_list", ""))
    except ValueError:
        terms = []
    last_run, last_checked_at = _cve_watch_last_run(db)
    updated_at = cache.get("updated_at") if cache_available else None
    if not isinstance(updated_at, str) or not updated_at.strip():
        updated_at = None
    return {
        "items": filtered[offset:offset + limit],
        "total": len(filtered),
        "total_all": total_all,
        "offset": offset,
        "limit": limit,
        "unread_count": unread_count,
        "filtered_unread_count": sum(1 for i in filtered if i["unread"]),
        "filters": filters,
        "filter_defaults": saved_defaults if has_defaults else None,
        "defaults_applied": defaults_applied,
        "last_read_at": last_read_at,
        "updated_at": updated_at,
        "last_checked_at": last_checked_at,
        "terms_watched": len(terms),
        "terms": terms,
        "last_run": last_run,
        "cache_available": cache_available,
        "min_severity": ioc_svc.normalise_cve_watch_min_severity(
            ioc_svc._get_setting(db, "cve_watch_min_severity", "none")),
        "selection": selection,
        "catalogue": [
            {"id": e["id"], "label": e["label"], "category": e["category"]}
            for e in ioc_svc.CVE_WATCH_CATALOGUE],
    }


@router.put("/ioc/cve-watch/filter-defaults")
def cve_watch_put_filter_defaults(payload: dict,
                                  db: Session = Depends(get_db),
                                  user: User = Depends(_require_findings_view)):
    """Save (or clear, with {"filters": null}) this user's default
    CVE watch filters. Defaults shape the header list and the page's
    first load; they never change the unread badge count, alerts or
    nightly collection."""
    raw = payload.get("filters") if isinstance(payload, dict) else None
    if raw is None:
        filters = None
        value = ""
    else:
        try:
            filters = ioc_svc.parse_cve_watch_filters(raw)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
        value = json.dumps(filters, sort_keys=True)
    row = (db.query(UserSetting)
           .filter(UserSetting.user_id == user.id,
                   UserSetting.key == "cve_watch_filter_defaults").first())
    if row is not None:
        row.value = value
    else:
        db.add(UserSetting(user_id=user.id,
                           key="cve_watch_filter_defaults", value=value))
    db.commit()
    return {"filter_defaults": filters}


@router.put("/ioc/cve-watch/selection")
def cve_watch_put_selection(payload: dict,
                            db: Session = Depends(get_db),
                            user: User = Depends(_require_findings_view)):
    """Save this user's vendor/technology selection. Configured
    selections filter header/page/unread to related CVEs only and
    are collected nightly; global alerts are unchanged."""
    try:
        selection = ioc_svc.parse_cve_watch_selection(payload)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    value = json.dumps(selection, sort_keys=True)
    row = (db.query(UserSetting)
           .filter(UserSetting.user_id == user.id,
                   UserSetting.key == "cve_watch_selection").first())
    if row is not None:
        row.value = value
    else:
        db.add(UserSetting(user_id=user.id, key="cve_watch_selection",
                           value=value))
    db.commit()
    return {"selection": selection}

@router.post("/ioc/cve-watch/read")
def cve_watch_mark_read(db: Session = Depends(get_db),
                        user: User = Depends(_require_findings_view)):
    # Server time, but never before the newest cached first_seen —
    # a future-dated entry must not keep the badge lit after reading.
    mark = datetime.now(timezone.utc)
    cache, _available = ioc_svc._load_cve_watch_cache_with_availability()
    for item in ioc_svc.cve_watch_feed_items(cache):
        first_seen = ioc_svc.parse_cve_watch_timestamp(item["first_seen"])
        if first_seen is not None and first_seen > mark:
            mark = first_seen
    last_read_at = mark.isoformat()
    row = (db.query(UserSetting)
           .filter(UserSetting.user_id == user.id,
                   UserSetting.key == "cve_watch_last_read").first())
    if row is not None:
        row.value = last_read_at
    else:
        db.add(UserSetting(user_id=user.id, key="cve_watch_last_read",
                           value=last_read_at))
    db.commit()
    return {"last_read_at": last_read_at, "unread_count": 0}


@router.get("/ioc/status")
def ioc_status(db: Session = Depends(get_db),
               user: User = Depends(_require_settings_view)):
    enabled = str(ioc_svc._get_setting(db, "ioc_enabled", "false")
                  or "false").lower() == "true"
    cache = ioc_svc.load_cache()
    return {"enabled": enabled,
            "cache_age_seconds": ioc_svc.cache_age_seconds(cache),
            "feeds": ioc_svc.feed_statuses(cache)}


@router.get("/ioc/summary")
def ioc_summary(db: Session = Depends(get_db),
                user: User = Depends(_require_findings_view)):
    """Threat-feeds dashboard widget (1.30.20): the safe subset of
    /ioc/status for findings.view holders — enabled, total cached
    indicators, cache age and fetch time, and per-feed
    key/name/count/last-pull/status. Feed notes and errors (which
    can carry upstream detail) and any token never leave here.
    Honest off/never-fetched: enabled mirrors ioc_enabled, and a
    never-fetched cache reports fetched_at/cache_age_seconds null
    with never_run feeds, never fake freshness."""
    enabled = str(ioc_svc._get_setting(db, "ioc_enabled", "false")
                  or "false").lower() == "true"
    cache = ioc_svc.load_cache()
    fetched_at = cache.get("fetched_at") if hasattr(cache, "get") else None
    if not isinstance(fetched_at, str) or not fetched_at.strip():
        fetched_at = None
    try:
        total = len(cache)
    except TypeError:
        total = 0
    feeds = [{
        "key": row.get("key"),
        "name": row.get("label"),
        "count": row.get("count") if isinstance(row.get("count"), int) else 0,
        "last_pull": row.get("fetched_at"),
        "status": row.get("status"),
    } for row in ioc_svc.feed_statuses(cache)]
    return {"enabled": enabled,
            "total_indicators": int(total),
            "cache_age_seconds": ioc_svc.cache_age_seconds(cache),
            "fetched_at": fetched_at,
            "feeds": feeds}


@router.post("/ioc/rotate-token")
def rotate_token(request: Request, db: Session = Depends(get_db),
                 user: User = Depends(_require_settings_edit)):
    # The token value is returned ONCE here and never logged — the
    # audit row names the rotation, never the token.
    token = ioc_svc.rotate_blocklist_token(db)
    write_audit(db, action="ioc_blocklist_token_rotated",
                component="ioc",
                description="IOC blocklist token rotated",
                user=user,
                ip_address=request.client.host if request.client else None)
    return {"token": token}


def _request_token(request: Request) -> str | None:
    """Token from ?token= or HTTP Basic (token as the password).
    Returns None when neither is present."""
    token = request.query_params.get("token")
    if token:
        return token
    auth = request.headers.get("authorization") or ""
    if auth.lower().startswith("basic "):
        try:
            decoded = base64.b64decode(auth[6:].strip()).decode(
                "utf-8", errors="replace")
        except (binascii.Error, ValueError):
            return None
        if ":" in decoded:
            return decoded.split(":", 1)[1] or None
        return decoded or None
    return None


def _serve_export(request: Request, db: Session, filename: str):
    # Auth first (401, no hint), then the enabled gate (503) — an
    # unauthenticated caller learns nothing about the feature state.
    if not ioc_svc.token_matches(db, _request_token(request)):
        raise HTTPException(status_code=401, detail="Unauthorized")
    enabled = str(ioc_svc._get_setting(db, "ioc_enabled", "false")
                  or "false").lower() == "true"
    if not enabled:
        raise HTTPException(status_code=503,
                            detail="IOC feeds are disabled")
    import os
    path = ioc_svc.export_path(filename)
    if not os.path.exists(path):
        raise HTTPException(status_code=503,
                            detail="Blocklist not generated yet — "
                                   "run the vulnerability-data update")
    with open(path) as f:
        return PlainTextResponse(f.read(), media_type="text/plain")


@router.get("/ioc/blocklist.txt")
def blocklist_txt(request: Request, db: Session = Depends(get_db)):
    return _serve_export(request, db, ioc_svc.BLOCKLIST_FILENAME)


@router.get("/ioc/blocklist-domains.txt")
def blocklist_domains_txt(request: Request,
                          db: Session = Depends(get_db)):
    return _serve_export(request, db, ioc_svc.BLOCKLIST_DOMAINS_FILENAME)


@router.get("/ioc/suricata.rules")
def suricata_rules(request: Request, db: Session = Depends(get_db)):
    return _serve_export(request, db, ioc_svc.SURICATA_FILENAME)
