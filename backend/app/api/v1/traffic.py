"""Traffic (NetFlow) API (MosNIC 1.30.5, netflow-brief.md Rev. 2).

The Traffic pages read 5-minute / hourly ROLLUPS, never raw flow
records (brief §3.1) — the Flow page (/flow) is the raw-record view
and keeps its own flow.* keys. Two RBAC keys only: traffic.view
(all roles incl. junior — the per-engine view pattern) and
traffic.manage (superadmin only).

Delete discipline (brief §3.4/§6.1, the syslog A1 pattern):
explicit deletes only, no FK cascades into rollups (rollup rows
carry no FKs at all — the 0028 pattern), bulk delete needs
traffic.manage PLUS superadmin, ids or filter mode, BULK_MAX cap,
one audit entry, confirmation token "DELETE". Deleting a collector
deletes the collector row only — its rollups stay as history until
a rollup bulk-delete removes them explicitly.
"""
from __future__ import annotations

import copy
import csv
import io
import json
import logging
import time
import uuid
from datetime import datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from sqlalchemy.orm import Session

from ...database import get_db
from ...models import (Device, FlowRecord, TrafficCollector,
                       TrafficRollup5m, User)
from ...permissions import require_permission
from ...schemas import BulkActionIn
from ...services import audit as audit_svc
from ...services import traffic as traffic_svc
from ...services.bulk import BULK_MAX, require_superadmin, resolve_bulk_action
from ...services.dashboard_widgets import parse_range_params
from ._engine_factory import _setting

logger = logging.getLogger("mosnic.traffic")

router = APIRouter()

# 1.35.3: 60 s overview cache. Default (no explicit range) keys
# bucket the end to the minute so the page poll actually hits;
# explicit ranges key exactly. Enabled-check runs before lookup.
_OVERVIEW_CACHE: dict = {}
_OVERVIEW_CACHE_TTL = 60.0

TRAFFIC_OWNERSHIPS = ("internal", "outbound", "inbound", "unknown")
TRAFFIC_APP_SOURCES = ("port_guess", "suricata")
TRAFFIC_DOMAIN_SOURCES = ("dns", "sni")
COLLECTOR_KINDS = ("opnsense", "node", "agent")


def _parse_range(from_raw, to_raw):
    """`from`/`to` via the shared parse_range_params (date-filters
    brief D1): ISO 8601 UTC, from < to, span ≤ 365 days, missing
    to = now, missing from = unbounded. Invalid ranges are 400s
    with the shared wording."""
    try:
        return parse_range_params(from_raw, to_raw)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


def _parse_uuid(value, name: str) -> uuid.UUID:
    try:
        return uuid.UUID(str(value))
    except (ValueError, TypeError, AttributeError):
        raise HTTPException(status_code=400, detail=f"{name} must be a UUID")


def _ip(request: Request | None) -> str | None:
    return request.client.host if request and request.client else None


def _require_traffic_enabled(db: Session) -> None:
    if not traffic_svc.traffic_enabled(db):
        raise HTTPException(
            status_code=403,
            detail="traffic is disabled — enable it in Settings "
                   "(Traffic) first")


def _collector_out(c: TrafficCollector, *, token: str | None = None) -> dict:
    out = {"id": str(c.id), "name": c.name, "kind": c.kind,
           "status": c.status,
           "last_seen_at": c.last_seen_at.isoformat() if c.last_seen_at else None,
           "flows_received": int(c.flows_received or 0),
           "has_token": bool(c.token_hash),
           "created_at": c.created_at.isoformat() if c.created_at else None}
    if token is not None:
        # Shown once, at creation/rotation — the token itself is
        # never stored (only its SHA-256 hash, on the row).
        out["token"] = token
    return out


# --- status / overview ---------------------------------------------------------

@router.get("/traffic/status")
def traffic_status(db: Session = Depends(get_db),
                   user: User = Depends(require_permission("traffic.view"))):
    """Feature state: the single toggle, the listener state (the
    same toggle owns it — §6.2), flows in the last hour, rollup
    counts, last aggregation, disk guard, and the IOC gate (§5.1:
    flow matching runs only when the IOC feature is on)."""
    from ...services import ioc as ioc_svc
    enabled = traffic_svc.traffic_enabled(db)
    hour_ago = datetime.utcnow() - timedelta(hours=1)
    recent = db.query(FlowRecord).filter(
        FlowRecord.created_at >= hour_ago).count()
    rollups_5m = db.query(TrafficRollup5m).count()
    last_run = traffic_svc.get_meta(db, "last_run") or {}
    guard = traffic_svc.get_meta(db, "disk_guard") or {}
    ioc_on = str(ioc_svc._get_setting(db, "ioc_enabled", "false")
                 or "false").lower() == "true"
    matching_on = traffic_svc.get_traffic_bool(
        db, "traffic_ioc_matching", True)
    return {
        "enabled": enabled,
        "listener_on": enabled,
        "flows_last_hour": recent,
        "rollups_5m": rollups_5m,
        # last_aggregation is the ISO string of the last run, not
        # the whole run dict — the frontend formats it as a date.
        "last_aggregation": (last_run.get("at")
                             if isinstance(last_run, dict) else None),
        "disk_guard": {"level": int(guard.get("level") or 0)
                       if isinstance(guard, dict) else 0},
        "ioc_enabled": ioc_on,
        "ioc_matching": matching_on and ioc_on,
        "ioc_matching_note": (
            "Flow IOC matching runs (IOC feeds on, traffic matching on)."
            if ioc_on and matching_on else
            "Flow IOC matching is off — " +
            ("the IOC feeds are disabled in Settings (Threat intel)."
             if not ioc_on else
             "traffic_ioc_matching is off in Settings (Traffic).")),
        "ports": [p.strip() for p in
                  _setting(db, "flow_ports", "2055,6343,4739").split(",")
                  if p.strip()],
        "collector": "Point exporters at this MosNIC host — "
                     "NetFlow v5/v9 UDP 2055, sFlow UDP 6343, "
                     "IPFIX UDP 4739 (ports in Settings → Traffic).",
        "note": "Flows are OBSERVED traffic only. A flow never "
                "creates a device. Full URLs are never shown — HTTPS "
                "encrypts everything after the domain.",
    }


@router.get("/traffic/overview")
def traffic_overview(db: Session = Depends(get_db),
                     user: User = Depends(require_permission("traffic.view")),
                     from_dt: str | None = Query(None, alias="from"),
                     to_dt: str | None = Query(None, alias="to")):
    """Overview + the four dashboard widgets' data in one call:
    totals, top talkers / apps / domains, series, collectors."""
    _require_traffic_enabled(db)
    start, end = _parse_range(from_dt, to_dt)
    if start is None:
        end = end or datetime.utcnow()
        start = end - timedelta(hours=24)
    if from_dt is None and to_dt is None:
        bucket = end.replace(second=0, microsecond=0)
        cache_key = ("default24h", bucket.isoformat())
    else:
        cache_key = (start.isoformat(), end.isoformat() if end else None)
    hit = _OVERVIEW_CACHE.get(cache_key)
    if hit is not None and time.monotonic() - hit[0] < _OVERVIEW_CACHE_TTL:
        return copy.deepcopy(hit[1])
    out = traffic_svc.overview(db, start=start, end=end)
    # 1.35.3: true anti-join count (was len() of a 50-capped list
    # built from only the top-200 talkers).
    out["unidentified_count"] = traffic_svc.unidentified_count(
        db, start=start, end=end)
    out["from"] = start.isoformat()
    out["to"] = end.isoformat() if end else None
    if len(_OVERVIEW_CACHE) > 32:
        _OVERVIEW_CACHE.clear()
    _OVERVIEW_CACHE[cache_key] = (time.monotonic(), copy.deepcopy(out))
    return out


@router.post("/traffic/aggregate", status_code=202)
def run_aggregation(db: Session = Depends(get_db),
                    user: User = Depends(require_permission("traffic.manage"))):
    """Enqueue one aggregation tick on the worker (202). The tick
    runs with force=True (backfill after enabling), exactly as the
    manual in-process call did — only the process changes. The
    backend never runs a batch in-process any more: a 200k-row tick
    is worker memory, bounded by the chunked aggregator (1.30.9).
    If a beat tick is already running, the worker tick skips on its
    watermark lock — check the Traffic page's last-run record to
    see the tick finish."""
    task_id = None
    try:
        from worker.celery_app import celery_app
        result = celery_app.send_task(
            "worker.celery_app.aggregate_traffic",
            kwargs={"force": True}, queue="notifications")
        task_id = getattr(result, "id", None)
    except Exception:
        logger.exception("Failed to enqueue manual traffic aggregation")
        raise HTTPException(status_code=503,
                            detail="Aggregation could not be queued — "
                                   "the worker is unreachable; nothing ran, "
                                   "try again")
    audit_svc.write_audit(db, action="traffic_aggregated",
                          component="traffic",
                          description=f"Manual traffic aggregation queued "
                                      f"(task {task_id})",
                          user=user)
    return {"status": "queued", "task_id": task_id,
            "note": "Aggregation runs on the worker; watch the Traffic "
                    "page — the last-run record updates when the tick "
                    "finishes."}


@router.post("/traffic/purge-raw")
def purge_raw_now(db: Session = Depends(get_db),
                  user: User = Depends(require_permission("traffic.manage"))):
    """Run the raw-ring purge now (the enforce_retention() ring the
    aggregator tick also runs every 5 minutes). Returns counts —
    never a silent delete."""
    out = traffic_svc.purge_traffic_data(db, force=True)
    audit_svc.write_audit(db, action="traffic_raw_purged",
                          component="traffic",
                          description=f"Raw flow ring purged: "
                                      f"{out.get('raw_deleted_old', 0)} old + "
                                      f"{out.get('raw_deleted_over_max', 0)} over-cap, "
                                      f"{out.get('raw_remaining', '?')} remaining",
                          user=user)
    return out


# --- Flow Explorer -------------------------------------------------------------

@router.get("/traffic/explorer")
def list_explorer(response: Response, db: Session = Depends(get_db),
                  user: User = Depends(require_permission("traffic.view")),
                  from_dt: str | None = Query(None, alias="from"),
                  to_dt: str | None = Query(None, alias="to"),
                  src_ip: str | None = None,
                  dst_ip: str | None = None,
                  dst_port: int | None = None,
                  protocol: int | None = None,
                  ownership: str | None = None,
                  app: str | None = None,
                  domain: str | None = None,
                  collector_id: str | None = None,
                  device_id: str | None = None,
                  skip: int = Query(0, ge=0),
                  limit: int = Query(50, ge=1, le=500)):
    """The rollups, paginated 50/page with X-Total-Count and
    deterministic ordering (the 1.10.2 pagination lesson)."""
    _require_traffic_enabled(db)
    if ownership and ownership not in TRAFFIC_OWNERSHIPS:
        raise HTTPException(
            status_code=400,
            detail=f"ownership must be one of {', '.join(TRAFFIC_OWNERSHIPS)}")
    start, end = _parse_range(from_dt, to_dt)
    # No `from` given: last 24 hours (the overview default) — an
    # unbounded start would read the whole 5-minute table.
    if start is None:
        end = end or datetime.utcnow()
        start = end - timedelta(hours=24)
    rows, total = traffic_svc.list_rollups(
        db, start=start, end=end, src_ip=src_ip, dst_ip=dst_ip,
        dst_port=dst_port, protocol=protocol, ownership=ownership,
        app=app, domain=domain,
        collector_id=_parse_uuid(collector_id, "collector_id")
        if collector_id else None,
        device_id=_parse_uuid(device_id, "device_id")
        if device_id else None,
        limit=limit, offset=skip)
    response.headers["X-Total-Count"] = str(total)
    return rows


@router.get("/traffic/explorer/export")
def export_explorer(db: Session = Depends(get_db),
                    user: User = Depends(require_permission("traffic.view")),
                    from_dt: str | None = Query(None, alias="from"),
                    to_dt: str | None = Query(None, alias="to"),
                    src_ip: str | None = None,
                    dst_ip: str | None = None,
                    dst_port: int | None = None,
                    protocol: int | None = None,
                    ownership: str | None = None,
                    app: str | None = None,
                    domain: str | None = None,
                    collector_id: str | None = None,
                    device_id: str | None = None,
                    format: str = Query("csv", pattern="^(csv|json)$")):
    """Export exactly the filtered rows (the 1.10.6 rule): same
    filters as the Explorer, no pagination — the CSV is the filter,
    not a page of it."""
    _require_traffic_enabled(db)
    if ownership and ownership not in TRAFFIC_OWNERSHIPS:
        raise HTTPException(
            status_code=400,
            detail=f"ownership must be one of {', '.join(TRAFFIC_OWNERSHIPS)}")
    start, end = _parse_range(from_dt, to_dt)
    # Same default as the Explorer (last 24 hours) — the export is
    # the filter, not a page of it, so its range must match the
    # list's (the 1.10.6 rule).
    if start is None:
        end = end or datetime.utcnow()
        start = end - timedelta(hours=24)
    rows, total = traffic_svc.list_rollups(
        db, start=start, end=end, src_ip=src_ip, dst_ip=dst_ip,
        dst_port=dst_port, protocol=protocol, ownership=ownership,
        app=app, domain=domain,
        collector_id=_parse_uuid(collector_id, "collector_id")
        if collector_id else None,
        device_id=_parse_uuid(device_id, "device_id")
        if device_id else None,
        limit=10000, offset=0)
    if format == "json":
        return Response(content=json.dumps(rows, default=str),
                        media_type="application/json",
                        headers={"Content-Disposition":
                                 "attachment; filename=traffic-rollups.json"})
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=[
        "id", "collector_id", "bucket_5m", "src_ip", "dst_ip", "dst_port",
        "protocol", "src_device_id", "dst_device_id", "ownership",
        "app_label", "app_source", "domain", "domain_source",
        "bytes", "packets", "flow_count", "first_seen", "last_seen"])
    writer.writeheader()
    for row in rows:
        writer.writerow(row)
    return Response(content=buf.getvalue(), media_type="text/csv",
                    headers={"Content-Disposition":
                             "attachment; filename=traffic-rollups.csv"})


@router.post("/traffic/explorer/bulk-delete")
def bulk_delete_rollups(payload: BulkActionIn, request: Request,
                        db: Session = Depends(get_db),
                        user: User = Depends(require_permission("traffic.manage"))):
    """Bulk delete rollups (the syslog A1 pattern):
    traffic.manage plus superadmin-only, ids or filter mode,
    BULK_MAX cap, one audit entry, confirmation token "DELETE".
    Rollups only — raw flow_records are purged by the ring, never
    by this endpoint."""
    require_superadmin(db, user)
    mode, ids, filt = resolve_bulk_action(
        payload, delete=True,
        allowed_filter_keys={"src_ip", "dst_ip", "dst_port", "protocol",
                             "ownership", "app", "domain", "collector_id",
                             "device_id", "from", "to"})
    if mode == "noop":
        return {"deleted": 0, "ids": [], "skipped": []}
    if mode == "filter":
        start, end = _parse_range(filt.get("from"), filt.get("to"))
        rows, total = traffic_svc.list_rollups(
            db, start=start, end=end, src_ip=filt.get("src_ip"),
            dst_ip=filt.get("dst_ip"),
            dst_port=int(filt["dst_port"]) if filt.get("dst_port") is not None else None,
            protocol=int(filt["protocol"]) if filt.get("protocol") is not None else None,
            ownership=filt.get("ownership"), app=filt.get("app"),
            domain=filt.get("domain"),
            collector_id=_parse_uuid(filt["collector_id"], "collector_id")
            if filt.get("collector_id") else None,
            device_id=_parse_uuid(filt["device_id"], "device_id")
            if filt.get("device_id") else None,
            limit=BULK_MAX, offset=0)
        if total > BULK_MAX:
            raise HTTPException(
                status_code=400,
                detail=f"Bulk operations are capped at {BULK_MAX} rows per call "
                       f"({total} rollups match this filter) — refine the filter")
        done_ids = [uuid.UUID(r["id"]) for r in rows]
        db.query(TrafficRollup5m).filter(
            TrafficRollup5m.id.in_(done_ids)).delete(synchronize_session=False)
        db.commit()
        audit_svc.write_audit(db, action="traffic_rollups_bulk_deleted",
                              component="traffic",
                              description=f"Bulk-deleted {len(done_ids)} traffic rollup(s) "
                                          f"matching filter {filt}",
                              user=user, ip_address=_ip(request))
        return {"deleted": len(done_ids),
                "ids": [str(i) for i in done_ids], "skipped": [],
                "scope": "filter", "matched": total, "filter": filt}
    done, skipped = [], []
    for rid in ids:
        row = db.query(TrafficRollup5m).filter(
            TrafficRollup5m.id == _parse_uuid(rid, "id")).first()
        if not row:
            skipped.append({"id": str(rid), "reason": "not found"})
            continue
        db.delete(row)
        done.append(str(rid))
    db.commit()
    audit_svc.write_audit(db, action="traffic_rollups_bulk_deleted",
                          component="traffic",
                          description=f"Bulk-deleted {len(done)} traffic rollup(s)",
                          user=user, ip_address=_ip(request))
    return {"deleted": len(done), "ids": done, "skipped": skipped,
            "scope": "ids"}


# --- Applications / Domains ------------------------------------------------------

@router.get("/traffic/applications")
def list_applications(db: Session = Depends(get_db),
                      user: User = Depends(require_permission("traffic.view")),
                      from_dt: str | None = Query(None, alias="from"),
                      to_dt: str | None = Query(None, alias="to")):
    """Ranked by bytes, with the guess/observed label on every row
    (§4.2) and the share of traffic still 'Unknown' shown, not
    hidden."""
    _require_traffic_enabled(db)
    start, end = _parse_range(from_dt, to_dt)
    if start is None:
        end = end or datetime.utcnow()
        start = end - timedelta(hours=24)
    out = traffic_svc.overview(db, start=start, end=end)
    total = out["total_bytes"] or 0
    return {"from": start.isoformat(), "to": end.isoformat() if end else None,
            "total_bytes": total,
            "unknown_app_bytes": out["unknown_app_bytes"],
            "unknown_app_share": (out["unknown_app_bytes"] / total
                                  if total else 0.0),
            "applications": out["top_apps"]}


@router.get("/traffic/domains")
def list_domains(db: Session = Depends(get_db),
                 user: User = Depends(require_permission("traffic.view")),
                 from_dt: str | None = Query(None, alias="from"),
                 to_dt: str | None = Query(None, alias="to")):
    """Ranked by bytes over MATCHED flows only, with the learning
    method on every row (§4.3). A domain on a flow is a label, not
    a certainty — unmatched flows show the bare IP and never appear
    here. Full URLs are never shown (HTTPS encrypts everything
    after the domain)."""
    _require_traffic_enabled(db)
    start, end = _parse_range(from_dt, to_dt)
    if start is None:
        end = end or datetime.utcnow()
        start = end - timedelta(hours=24)
    out = traffic_svc.overview(db, start=start, end=end)
    return {"from": start.isoformat(), "to": end.isoformat() if end else None,
            "total_bytes": out["total_bytes"],
            "matched_only_note": "Domains only — ranked over flows where "
                                "a DNS answer or TLS SNI matched. Flows "
                                "with no match show the bare IP and are "
                                "not counted here.",
            "url_limit_note": "Full URLs are never shown: once a "
                             "connection is secure, everything after the "
                             "domain is encrypted.",
            "domains": out["top_domains"]}


# --- Unidentified devices (§5.2, review-first) ----------------------------------

@router.get("/traffic/unidentified")
def list_unidentified(db: Session = Depends(get_db),
                      user: User = Depends(require_permission("traffic.view")),
                      from_dt: str | None = Query(None, alias="from"),
                      to_dt: str | None = Query(None, alias="to"),
                      limit: int = Query(50, ge=1, le=200)):
    """IPs in flows that are not in inventory. Review-first: Mo
    confirms one as a known device, adds it to inventory, or
    ignores it. Nothing is auto-added to inventory — the ARP-sync
    rule."""
    _require_traffic_enabled(db)
    start, end = _parse_range(from_dt, to_dt)
    if start is None:
        end = end or datetime.utcnow()
        start = end - timedelta(days=7)
    return {"devices": traffic_svc.unidentified_devices(
        db, start=start, end=end, limit=limit)}


@router.post("/traffic/unidentified/{ip}/ignore")
def ignore_unidentified(ip: str, db: Session = Depends(get_db),
                        user: User = Depends(require_permission("traffic.manage"))):
    """Ignore one unidentified IP (stored in traffic_meta — it is a
    review decision, not inventory data)."""
    ignored = traffic_svc.get_ignored_ips(db)
    ignored.add(ip)
    traffic_svc.set_ignored_ips(db, ignored)
    audit_svc.write_audit(db, action="traffic_unidentified_ignored",
                          component="traffic",
                          description=f"Unidentified device {ip} ignored "
                                      f"(Traffic overview)",
                          user=user)
    return {"ignored": ip, "ignored_ips": sorted(ignored)}


@router.post("/traffic/unidentified/{ip}/unignore")
def unignore_unidentified(ip: str, db: Session = Depends(get_db),
                          user: User = Depends(require_permission("traffic.manage"))):
    ignored = traffic_svc.get_ignored_ips(db)
    ignored.discard(ip)
    traffic_svc.set_ignored_ips(db, ignored)
    audit_svc.write_audit(db, action="traffic_unidentified_unignored",
                          component="traffic",
                          description=f"Unidentified device {ip} un-ignored "
                                      f"(Traffic overview)",
                          user=user)
    return {"unignored": ip, "ignored_ips": sorted(ignored)}


# --- Per-host traffic (§5.2) ------------------------------------------------------

@router.get("/traffic/device/{device_id}")
def get_device_traffic(device_id: str, db: Session = Depends(get_db),
                       user: User = Depends(require_permission("traffic.view")),
                       from_dt: str | None = Query(None, alias="from"),
                       to_dt: str | None = Query(None, alias="to")):
    """The device page's Traffic section: top apps, top
    destinations (with domains where known), bytes in/out, series."""
    start, end = _parse_range(from_dt, to_dt)
    if start is None:
        end = end or datetime.utcnow()
        start = end - timedelta(days=7)
    out = traffic_svc.device_traffic(
        db, _parse_uuid(device_id, "device_id"), start=start, end=end)
    if not out.get("found"):
        raise HTTPException(status_code=404, detail="device not found")
    return out


# --- Collectors (§2.4) ------------------------------------------------------------

@router.get("/traffic/collectors")
def list_collectors(db: Session = Depends(get_db),
                    user: User = Depends(require_permission("traffic.view"))):
    collectors = db.query(TrafficCollector).order_by(
        TrafficCollector.name).all()
    return {"collectors": [_collector_out(c) for c in collectors]}


@router.post("/traffic/collectors", status_code=201)
def create_collector(payload: dict, request: Request,
                     db: Session = Depends(get_db),
                     user: User = Depends(require_permission("traffic.manage"))):
    """Create a collector and generate its token (shown once — only
    the SHA-256 hash is stored, the MISP blocklist-token pattern).
    The local OPNsense export is the default collector; a future
    node or agent feed is a second caller of the same endpoint."""
    name = str(payload.get("name") or "").strip()
    kind = str(payload.get("kind") or "opnsense").strip().lower()
    if not name:
        raise HTTPException(status_code=400, detail="name is required")
    if kind not in COLLECTOR_KINDS:
        raise HTTPException(
            status_code=400,
            detail=f"kind must be one of {', '.join(COLLECTOR_KINDS)}")
    if db.query(TrafficCollector).filter(
            TrafficCollector.name == name).first() is not None:
        raise HTTPException(status_code=400,
                            detail=f"a collector named {name!r} already exists")
    token = traffic_svc.new_collector_token()
    row = TrafficCollector(name=name, kind=kind,
                           token_hash=traffic_svc.hash_collector_token(token),
                           created_by=user.username)
    db.add(row)
    db.commit()
    db.refresh(row)
    audit_svc.write_audit(db, action="traffic_collector_created",
                          component="traffic",
                          description=f"Traffic collector {name} ({kind}) created",
                          user=user, ip_address=_ip(request))
    return _collector_out(row, token=token)


@router.post("/traffic/collectors/{collector_id}/rotate")
def rotate_collector_token(collector_id: str, request: Request,
                           db: Session = Depends(get_db),
                           user: User = Depends(require_permission("traffic.manage"))):
    """Rotate a collector's token (the old token stops working
    immediately). The new token is shown once."""
    row = db.query(TrafficCollector).filter(
        TrafficCollector.id == _parse_uuid(collector_id, "collector_id")).first()
    if row is None:
        raise HTTPException(status_code=404, detail="collector not found")
    token = traffic_svc.new_collector_token()
    row.token_hash = traffic_svc.hash_collector_token(token)
    db.commit()
    audit_svc.write_audit(db, action="traffic_collector_token_rotated",
                          component="traffic",
                          description=f"Traffic collector {row.name} token rotated",
                          user=user, ip_address=_ip(request))
    return _collector_out(row, token=token)


@router.delete("/traffic/collectors/{collector_id}")
def delete_collector(collector_id: str, request: Request,
                     db: Session = Depends(get_db),
                     user: User = Depends(require_permission("traffic.manage"))):
    """Delete a collector row only — its rollups stay as history
    (no FK cascade; the brief §3.4 delete discipline). Rollups are
    removed only through the explicit bulk-delete endpoint."""
    row = db.query(TrafficCollector).filter(
        TrafficCollector.id == _parse_uuid(collector_id, "collector_id")).first()
    if row is None:
        raise HTTPException(status_code=404, detail="collector not found")
    name = row.name
    db.delete(row)
    db.commit()
    audit_svc.write_audit(db, action="traffic_collector_deleted",
                          component="traffic",
                          description=f"Traffic collector {name} deleted "
                                      f"(its rollups were kept as history)",
                          user=user, ip_address=_ip(request))
    return {"deleted": str(collector_id), "name": name}


@router.post("/traffic/collect")
def collect_batch(payload: dict, request: Request,
                  db: Session = Depends(get_db)):
    """The collector API (§2.4): a batch of 5-minute rollup rows
    from an authenticated collector. Authentication is the
    per-collector token (Bearer), never a MosNIC user login — a
    remote node is not a user. A batch that fails validation is
    rejected whole with the offending row named, never partially
    applied. The local collector posts here over localhost; a
    future node posts over outbound HTTPS from the node. LAN-only,
    like the rest of the backend."""
    auth = request.headers.get("authorization") or ""
    token = None
    if auth.lower().startswith("bearer "):
        token = auth.split(None, 1)[1].strip()
    collector = traffic_svc.verify_collector_token(db, token)
    if collector is None:
        raise HTTPException(status_code=401,
                            detail="invalid or missing collector token")
    if collector.status == "disabled":
        raise HTTPException(status_code=403,
                            detail="collector is disabled")
    try:
        rows = traffic_svc.validate_collect_rows(payload.get("rows"))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    out = traffic_svc.apply_collect_batch(db, collector, rows)
    return out


# --- raw-ring purge is POST /traffic/purge-raw (above) ---------------------------
