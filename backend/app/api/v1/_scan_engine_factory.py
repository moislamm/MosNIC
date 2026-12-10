"""Router factory for the two scan-table engines (masscan, zmap).

Both reuse the `scans` table with scan_type='masscan'/'zmap', so they
get the whole scan lifecycle (cancel/restart/archive/delete, Celery
routing, MAX_CONCURRENT_SCANS accounting, live_output, audit) free.
Differences from the generic table-engine factory:
- create validates IP targets via scope.enforce (masscan/zmap take
  IPs only — names are expanded at creation, stored on
  expanded_targets, re-expanded for restarts). Expanded targets are
  filtered to IPv4 at creation (1.14.3: both tools are IPv4-only —
  an IPv6 target makes masscan 1.3.2 fail at startup demanding an
  IPv6 source address the scanner container does not have); the
  runner filters again as the safety net for legacy rows;
- restart dispatches to run_masscan / run_zmap (see also
  scans.restart_scan, which dispatches the same way);
- import/export work on the stored -oJ / -O json file;
- the Nmap handoff creates a service-detection scan of the found
  host:port pairs (hosts auto-appear in inventory via the upsert —
  no button for that).
"""
from __future__ import annotations

import csv
import io
import json
import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, Response, UploadFile, status
from sqlalchemy.orm import Session

from ...auth import get_current_user
from ...database import get_db
from ...engines import ENGINE_SPECS
from ...models import Scan, ScanStatus
from ...permissions import has_permission, require_permission
from ...ratelimit import limiter
from ...schemas import BulkActionIn, ScanValidateIn, ScanValidateOut
from ...services import audit as audit_svc
from ...services.bulk import (
    BULK_MAX, describe_filter, describe_ids,
    require_superadmin, resolve_bulk_action,
)
from ...services.dashboard_widgets import parse_range_params
from ...services.engine_graph import create_nmap_scan_for_ips
from ...services.owner_scope import (apply_owner_param, apply_owner_scope,
                                     owner_display, owner_usernames,
                                     require_visible)
from ...services.scope import (
    TargetValidationError, enforce, expand_targets, validate_preview,
)
from ._engine_factory import (
    _check_concurrency,
    _engine_enabled,
    _rename_run_endpoint,
    _require_enabled,
    _setting,
)

MAX_IMPORT_BYTES = 10 * 1024 * 1024


def _scan_out(scan: Scan, owner_username: str | None = None) -> dict:
    return {
        "id": str(scan.id), "scan_type": scan.scan_type,
        "targets": scan.targets or [], "ports": scan.ports,
        # Name targets (1.10.1): the IPs the typed targets resolved
        # to at creation time (CIDR/range verbatim, names replaced
        # by their resolved IPs). The run detail shows these next
        # to the names as typed. None on rows created before the
        # expansion was stored (legacy).
        "expanded_targets": scan.expanded_targets,
        "status": scan.status.value if hasattr(scan.status, "value") else str(scan.status),
        "stage": scan.stage, "progress_note": scan.progress_note,
        "hosts_discovered": scan.hosts_discovered, "ports_found": scan.ports_found,
        "error": scan.error, "raw_output_path": scan.raw_output_path,
        "masscan_rate": scan.masscan_rate, "masscan_banners": scan.masscan_banners,
        "created_by": str(scan.created_by) if scan.created_by else None,
        # Per-user visibility (1.21.0): the owner's display name
        # ("—" for NULL, "deleted user" where the id no longer resolves).
        "owner_username": owner_username,
        "started_at": scan.start_time.isoformat() if scan.start_time else None,
        "ended_at": scan.end_time.isoformat() if scan.end_time else None,
        "elapsed_seconds": scan.elapsed_seconds,
        "created_at": scan.created_at.isoformat() if scan.created_at else None,
        "archived": scan.archived,
    }


def _scan_out_for(db: Session, scan: Scan) -> dict:
    """_scan_out with the owner name resolved (one lookup)."""
    names = owner_usernames(db, [scan.created_by])
    return _scan_out(scan, owner_display(names, scan.created_by))


def _enqueue_scan_engine(slug: str, scan_id: uuid.UUID, db: Session) -> str | None:
    import logging
    logger = logging.getLogger("mosnic.engines")
    task = "worker.celery_app.run_masscan" if slug == "masscan" else "worker.celery_app.run_zmap"
    try:
        from worker.celery_app import celery_app
        result = celery_app.send_task(task, args=[str(scan_id)], queue="scans")
        task_id = getattr(result, "id", None)
        if task_id:
            scan = db.query(Scan).filter(Scan.id == scan_id).first()
            if scan is not None:
                scan.celery_task_id = task_id
                db.commit()
        return task_id
    except Exception:
        logger.exception("Failed to enqueue %s scan %s", slug, scan_id)
        return None


def _unlink_scan_engine_rows(db: Session, scan_id: uuid.UUID) -> None:
    """Clear nullable FKs pointing at a masscan/ZMap scan being
    deleted, so the dependent rows survive — exactly the scans.py
    helper (imported lazily: scans.py is a sibling router module).

    What db.delete(scan) would otherwise do on Postgres: NOTHING to
    devices/ports — Port/Device rows carry no scan FK at all, so a
    masscan delete can never remove inventory. But the delete would
    be REJECTED by the FK constraint when a finding, report or
    Metasploit session still references the scan (those FKs are
    nullable with no ON DELETE action). Unlinking keeps those rows
    with scan_id NULL, like a plain scan delete. The scan's own
    masscan_* columns live on the row itself and die with it, as
    intended."""
    from .scans import _unlink_scan_rows
    _unlink_scan_rows(db, scan_id)


# Bulk delete by filter (1.10.1, same A1 pattern as scans): the
# filter keys are the list endpoint's params (minus skip/limit).
# 1.22.0: from/to narrow the bulk set to runs started in range.
_SCAN_ENGINE_FILTER_KEYS = {"status", "search", "archived", "from", "to"}


def _filter_scan_runs_query(db: Session, slug: str, filt: dict, user=None):
    """Apply a bulk filter dict to a scan-engine runs query, scoped
    to this engine's scan_type. Archived defaults to False.
    Owner-scoped (1.21.0) — a no-op for the superadmin-only bulk
    delete today, but the scope is applied here so the rule holds
    if the gate ever changes. Date-scoped (1.22.0): from/to filter
    Scan.created_at, exactly as the list endpoint does."""
    from sqlalchemy import String, cast, or_
    archived = filt.get("archived", False)
    if not isinstance(archived, bool):
        raise HTTPException(status_code=400, detail="filter.archived must be true or false")
    try:
        range_from, range_to = parse_range_params(filt.get("from"), filt.get("to"))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    q = db.query(Scan).filter(Scan.scan_type == slug, Scan.archived == archived)
    if user is not None:
        q = apply_owner_scope(q, Scan, db, user)
    if range_from is not None:
        q = q.filter(Scan.created_at >= range_from)
    if range_to is not None:
        q = q.filter(Scan.created_at < range_to)
    if filt.get("status"):
        try:
            st = ScanStatus(filt["status"])
        except ValueError:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST,
                                detail=f"filter.status must be one of {[s.value for s in ScanStatus]}")
        q = q.filter(Scan.status == st)
    if filt.get("search"):
        like = f"%{filt['search']}%"
        q = q.filter(or_(
            cast(Scan.targets, String).ilike(like),
            cast(Scan.status, String).ilike(like),
            Scan.scan_type.ilike(like),
        ))
    return q


def create_scan_engine_run(db: Session, slug: str, targets: list[str],
                           user, *, ports: str | None = None,
                           rate=None, banners: bool = False,
                           exclude: list | None = None,
                           enqueue: bool = True,
                           ip_address: str | None = None) -> Scan:
    """Create (+ enqueue) one masscan/zmap run WITHOUT an HTTP request
    (1.30.11 Master Scan, brief §1.3): the exact body of the
    scan-engine factory's `create_run` endpoint, hoisted so the
    master-scan orchestrator can call the same validated path the
    API uses. Returns the Scan row."""
    from scanner.engine_common import ipv4_only_targets
    label = ENGINE_SPECS[slug]["label"]
    targets = [str(t).strip() for t in (targets or []) if str(t).strip()]
    if not targets:
        raise HTTPException(status_code=400, detail="targets are required")
    _require_enabled(db, slug)
    # Oversized public ranges are refused: the 1024-host cap
    # applies to masscan/zmap target expansion (brief §5).
    try:
        expanded, _parsed = expand_targets(targets, db=db)
        enforce(targets, db=db)
    except TargetValidationError as e:
        raise HTTPException(status_code=400, detail=str(e))
    # 1.14.3: masscan/ZMap are IPv4-only — an IPv6 address in the
    # expanded list makes the tool fail at startup (masscan 1.3.2
    # demands an IPv6 source address; the scanner container is
    # IPv4-only). Drop them at creation so stored
    # expanded_targets are IPv4-only from the start; the runner
    # still filters as the safety net for legacy rows and
    # restarts. An IPv6-only target is refused plainly here
    # instead of creating a run that would fail.
    expanded, dropped_v6 = ipv4_only_targets(expanded)
    if not expanded:
        raise HTTPException(
            status_code=400,
            detail=f"{', '.join(targets)} resolved only to IPv6 "
                   f"addresses; {label} scans IPv4 only")
    ports = str(ports or ("22" if slug == "zmap" else "1-1024")).strip()
    if rate is not None and rate != "":
        try:
            rate = float(rate)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="rate must be a number")
        if rate <= 0:
            raise HTTPException(status_code=400, detail="rate must be a positive number")
        # NO upper bound (user instruction): masscan/zmap's own
        # limits are the only bound. A blank rate falls back to
        # the engine's default rate in Settings.
    else:
        default_rate = {"masscan": "100", "zmap": "10000"}.get(slug, "100")
        rate = _setting(db, f"{slug}_default_rate", default_rate)
        try:
            rate = float(rate)
        except (TypeError, ValueError):
            rate = None
    banners = bool(banners) if slug == "masscan" else False
    exclude = [str(e).strip() for e in (exclude or []) if str(e).strip()]
    _check_concurrency(db)
    scan = Scan(scan_type=slug, targets=targets, expanded_targets=expanded,
                ports=ports, status=ScanStatus.PENDING,
                masscan_rate=rate, masscan_banners=banners,
                exclude=exclude or None, created_by=getattr(user, "id", None),
                progress_note=(
                    f"Skipped {dropped_v6} IPv6 address"
                    f"{'es' if dropped_v6 != 1 else ''} — {label} scans IPv4 only"
                    if dropped_v6 else None))
    db.add(scan)
    db.commit()
    db.refresh(scan)
    audit_svc.write_audit(db, action=f"{slug}_run_created", component=slug,
                          description=f"{label} run {scan.id} for {targets}",
                          user=user, ip_address=ip_address)
    if enqueue:
        _enqueue_scan_engine(slug, scan.id, db)
    return scan


def make_scan_engine_router(slug: str) -> APIRouter:
    spec = ENGINE_SPECS[slug]
    label = spec["label"]
    router = APIRouter()
    base = f"/{slug}-runs"
    task_name = "run_masscan" if slug == "masscan" else "run_zmap"

    def _get(scan_id: uuid.UUID, db: Session, user) -> Scan:
        scan = db.query(Scan).filter(Scan.id == scan_id,
                                      Scan.scan_type == slug).first()
        # 1.21.0: a run the user cannot see 404s with the same
        # wording as a missing run — it does not confirm the run exists.
        require_visible(db, scan, user, detail=f"{label} run not found")
        return scan

    @router.post(base, status_code=201)
    @limiter.limit("20/minute")
    @_rename_run_endpoint(slug)
    def create_run(payload: dict, request: Request,
                   db: Session = Depends(get_db),
                   user=Depends(require_permission(f"{slug}.run"))):
        # 1.30.11: the body lives in create_scan_engine_run() above so
        # the master-scan orchestrator can reuse this exact path.
        scan = create_scan_engine_run(
            db, slug, [str(t).strip() for t in (payload.get("targets") or [])
                       if str(t).strip()], user,
            ports=payload.get("ports"), rate=payload.get("rate"),
            banners=payload.get("banners", False),
            exclude=payload.get("exclude"),
            ip_address=request.client.host if request.client else None)
        return _scan_out(scan, user.username)

    @router.post(f"{base}/validate", response_model=ScanValidateOut)
    def validate_run_targets(payload: ScanValidateIn,
                             db: Session = Depends(get_db),
                             user=Depends(get_current_user)):
        """Dry-run target resolution for a scan engine (1.10.1).

        Same response contract as POST /api/v1/scans/validate —
        sends no packets, only parses/resolves/classifies via
        scope.validate_preview, so any authenticated role may call
        it (the engine itself must be enabled, like the rest of
        this router). The run form's Resolve button builds its
        preview from this: resolved IPs + host count per entry,
        unresolvable names reported with the entry named.
        `allowed` is False when any entry fails (unresolvable
        name, blocked range, over the 1024-host cap) — the run
        form blocks submit on that, and create refuses the same
        way."""
        _require_enabled(db, slug)
        return validate_preview(payload.targets, user=user,
                                public_confirmed=payload.public_confirmed,
                                db=db, exclude=payload.exclude or [])

    @router.post(f"/{slug}/runs/validate")
    def validate_list_targets(payload: dict,
                              db: Session = Depends(get_db),
                              user=Depends(get_current_user)):
        """Dry-run list validation for a scan engine (1.17.4).

        Same contract as the table engines' POST /{slug}/runs/validate:
        the engine page's Target list "Add selected" (watchlist) calls
        validateEngineTargets, which posts here for masscan/zmap — the
        preview above (/{slug}-runs/validate) answers a different
        question (per-entry resolution for the Resolve button) and
        returns a different shape, so it cannot serve the list. The
        verdict comes back as accepted + rejected lines with per-line
        reasons, masscan/zmap rules included (IPv6-only lines refused).
        Any authenticated role, no run created; the engine must be
        enabled, like the rest of this router.
        """
        _require_enabled(db, slug)
        targets = [str(t).strip() for t in (payload.get("targets") or [])
                   if str(t).strip()]
        from ...services.watchlist import (
            parse_target_lines, validate_target_lines_for_engine)
        lines = parse_target_lines("\n".join(targets))
        try:
            return validate_target_lines_for_engine(
                lines, slug, user=user, db=db)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

    @router.get(base)
    def list_runs(response: Response,
                  archived: bool = Query(False),
                  owner: str | None = Query(None, description="Superadmin only: a user id, or 'mine' for the caller's own runs. Ignored for anyone else"),
                  from_: str | None = Query(None, alias="from", description="Only runs started at or after this ISO 8601 UTC time"),
                  to: str | None = Query(None, description="Only runs started before this ISO 8601 UTC time"),
                  skip: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=500),
                  db: Session = Depends(get_db),
                  user=Depends(require_permission(f"{slug}.view"))):
        _require_enabled(db, slug)
        try:
            range_from, range_to = parse_range_params(from_, to)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
        q = apply_owner_scope(
            db.query(Scan).filter(Scan.scan_type == slug, Scan.archived == archived),
            Scan, db, user)
        q = apply_owner_param(q, Scan, db, user, owner)
        if range_from is not None:
            q = q.filter(Scan.created_at >= range_from)
        if range_to is not None:
            q = q.filter(Scan.created_at < range_to)
        total = q.count()
        rows = q.order_by(Scan.created_at.desc()).offset(skip).limit(limit).all()
        response.headers["X-Total-Count"] = str(total)
        names = owner_usernames(db, [r.created_by for r in rows])
        return [_scan_out(r, owner_display(names, r.created_by)) for r in rows]

    @router.post(f"{base}/bulk-delete")
    def bulk_delete_runs(payload: BulkActionIn, request: Request,
                         db: Session = Depends(get_db),
                         user=Depends(require_permission(f"{slug}.delete"))):
        """Bulk delete runs (1.10.1): the scans A1 pattern —
        {slug}.delete plus superadmin-only, ids or filter mode via
        resolve_bulk_action, BULK_MAX cap, one audit entry. Pending/
        running runs are skipped with a per-id reason (same refusal
        as the single delete — cancel first), never deleted
        mid-flight. Only the scan row itself is removed (plus its own
        masscan_* columns, which live on the row); findings/reports/
        sessions that reference it are unlinked (scan_id NULL) and
        devices/ports/other scans are untouched."""
        require_superadmin(db, user)
        mode, ids, filt = resolve_bulk_action(payload, delete=True,
                                              allowed_filter_keys=_SCAN_ENGINE_FILTER_KEYS)
        if mode == "noop":
            return {"deleted": 0, "ids": [], "skipped": []}
        if mode == "filter":
            q = _filter_scan_runs_query(db, slug, filt, user)
            total = q.count()
            if total > BULK_MAX:
                raise HTTPException(
                    status_code=400,
                    detail=f"Bulk operations are capped at {BULK_MAX} rows per call "
                           f"({total} runs match this filter) — refine the filter")
            done, skipped = [], []
            for scan in q.limit(BULK_MAX).all():
                if scan.status in (ScanStatus.PENDING, ScanStatus.RUNNING):
                    skipped.append({"id": str(scan.id),
                                    "reason": f"scan is {scan.status.value} — cancel the scan first"})
                    continue
                _unlink_scan_engine_rows(db, scan.id)
                db.delete(scan)
                done.append(str(scan.id))
            db.commit()
            audit_svc.write_audit(db, action=f"{slug}_runs_bulk_deleted", component=slug,
                                  description=f"Bulk-deleted {len(done)} {label} run(s) "
                                              f"matching filter {describe_filter(filt)}"
                                              + (f" (skipped {len(skipped)} running/pending)"
                                                 if skipped else ""),
                                  user=user,
                                  ip_address=request.client.host if request.client else None)
            return {"deleted": len(done), "ids": done, "skipped": skipped,
                    "scope": "filter", "matched": total, "filter": filt}
        done, skipped = [], []
        for sid in ids:
            scan = db.query(Scan).filter(Scan.id == sid, Scan.scan_type == slug).first()
            if not scan:
                skipped.append({"id": str(sid), "reason": "not found"})
                continue
            if scan.status in (ScanStatus.PENDING, ScanStatus.RUNNING):
                skipped.append({"id": str(sid),
                                "reason": f"scan is {scan.status.value} — cancel the scan first"})
                continue
            _unlink_scan_engine_rows(db, scan.id)
            db.delete(scan)
            done.append(str(sid))
        db.commit()
        audit_svc.write_audit(db, action=f"{slug}_runs_bulk_deleted", component=slug,
                              description=f"Bulk-deleted {len(done)} {label} run(s): "
                                          f"{describe_ids(done)}"
                                          + (f" (skipped {len(skipped)})" if skipped else ""),
                              user=user,
                              ip_address=request.client.host if request.client else None)
        return {"deleted": len(done), "ids": done, "skipped": skipped, "scope": "ids"}

    @router.get(f"{base}/{{scan_id}}")
    def get_run(scan_id: uuid.UUID, db: Session = Depends(get_db),
                user=Depends(require_permission(f"{slug}.view"))):
        _require_enabled(db, slug)
        return _scan_out_for(db, _get(scan_id, db, user))

    @router.post(f"{base}/{{scan_id}}/cancel")
    def cancel_run(scan_id: uuid.UUID, request: Request,
                   db: Session = Depends(get_db),
                   user=Depends(require_permission(f"{slug}.cancel"))):
        _require_enabled(db, slug)
        scan = _get(scan_id, db, user)
        if scan.status in (ScanStatus.COMPLETED, ScanStatus.FAILED, ScanStatus.CANCELLED):
            raise HTTPException(status_code=400, detail=f"Scan already {scan.status.value}")
        if scan.celery_task_id:
            try:
                from worker.celery_app import celery_app
                celery_app.control.revoke(scan.celery_task_id, terminate=False)
            except Exception:
                pass
        scan.status = ScanStatus.CANCELLED
        scan.stage = "cancelled"
        scan.end_time = datetime.utcnow()
        if scan.start_time:
            scan.elapsed_seconds = (scan.end_time - scan.start_time).total_seconds()
        db.commit()
        return {"status": "cancelled", "id": str(scan_id)}

    @router.post(f"{base}/{{scan_id}}/restart")
    def restart_run(scan_id: uuid.UUID, request: Request,
                    db: Session = Depends(get_db),
                    user=Depends(require_permission(f"{slug}.run"))):
        _require_enabled(db, slug)
        scan = _get(scan_id, db, user)
        if scan.status == ScanStatus.RUNNING:
            raise HTTPException(status_code=400, detail="Scan is running")
        scan.status = ScanStatus.PENDING
        scan.stage = "queued"
        scan.error = None
        scan.live_output = ""
        scan.start_time = None
        scan.end_time = None
        scan.elapsed_seconds = None
        db.commit()
        _enqueue_scan_engine(slug, scan.id, db)
        return _scan_out_for(db, scan)

    @router.post(f"{base}/{{scan_id}}/archive")
    def archive_run(scan_id: uuid.UUID, request: Request,
                    db: Session = Depends(get_db),
                    user=Depends(require_permission(f"{slug}.archive"))):
        scan = _get(scan_id, db, user)
        scan.archived = True
        scan.archived_at = datetime.utcnow()
        db.commit()
        return _scan_out_for(db, scan)

    @router.post(f"{base}/{{scan_id}}/restore")
    def restore_run(scan_id: uuid.UUID, request: Request,
                    db: Session = Depends(get_db),
                    user=Depends(require_permission(f"{slug}.archive"))):
        scan = _get(scan_id, db, user)
        scan.archived = False
        scan.archived_at = None
        db.commit()
        return _scan_out_for(db, scan)

    @router.delete(f"{base}/{{scan_id}}")
    def delete_run(scan_id: uuid.UUID, request: Request,
                   db: Session = Depends(get_db),
                   user=Depends(require_permission(f"{slug}.delete"))):
        scan = _get(scan_id, db, user)
        if scan.status in (ScanStatus.PENDING, ScanStatus.RUNNING):
            raise HTTPException(status_code=400,
                                detail="Cancel the run first — running/pending runs cannot be deleted")
        # Findings/reports/sessions that reference this scan survive
        # with scan_id NULL (scans.py single delete does the same);
        # without this Postgres rejects the delete on the FK.
        _unlink_scan_engine_rows(db, scan.id)
        db.delete(scan)
        db.commit()
        # Single delete is audited like the bulk delete (and like the
        # table-engine single delete): a masscan/ZMap run deleted here
        # left no audit row at all (found live on 1.10.3, Pass 2 —
        # `masscan_run_deleted` was absent after deleting 661f6779).
        audit_svc.write_audit(db, action=f"{slug}_run_deleted", component=slug,
                              description=f"{label} run {scan.id} deleted", user=user,
                              ip_address=request.client.host if request.client else None)
        return {"status": "deleted", "id": str(scan_id)}

    @router.get(f"{base}/{{scan_id}}/export")
    def export_run(scan_id: uuid.UUID, format: str = Query("json"),
                   db: Session = Depends(get_db),
                   user=Depends(require_permission(f"{slug}.export"))):
        _require_enabled(db, slug)
        scan = _get(scan_id, db, user)
        if format == "json":
            if scan.masscan_output:
                return Response(content=scan.masscan_output,
                                media_type="application/json",
                                headers={"Content-Disposition":
                                         f"attachment; filename={slug}-{scan_id}.json"})
            raise HTTPException(status_code=404, detail="stored output file is gone — the run's raw file is the source of truth")
        if format != "csv":
            raise HTTPException(status_code=400, detail="format must be json or csv")
        rows = _open_ports(db, scan)
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=["ip", "port", "proto", "status", "reason", "ttl", "service_name", "banner", "timestamp"])
        writer.writeheader()
        for r in rows:
            writer.writerow(r)
        return Response(content=buf.getvalue(), media_type="text/csv",
                        headers={"Content-Disposition":
                                 f"attachment; filename={slug}-{scan_id}.csv"})

    @router.post(f"{base}/import", status_code=201)
    async def import_file(request: Request, file: UploadFile = File(...),
                          db: Session = Depends(get_db),
                          user=Depends(require_permission(f"{slug}.import"))):
        _require_enabled(db, slug)
        data = await file.read()
        if len(data) > MAX_IMPORT_BYTES:
            raise HTTPException(status_code=400, detail="import file is too large (max 10 MB)")
        if not data.strip():
            raise HTTPException(status_code=400, detail="import file is empty")
        filename = (file.filename or "").lower()
        text = data.decode("utf-8", errors="replace")
        try:
            if filename.endswith(".json"):
                if slug == "masscan":
                    from scanner.masscan_runner import parse_masscan_json
                    ports_found = parse_masscan_json(text)
                else:
                    from scanner.zmap_runner import parse_zmap_json
                    ports_found = parse_zmap_json(text)
            elif filename.endswith(".xml") and slug == "masscan":
                from scanner.masscan_runner import parse_masscan_xml
                ports_found = parse_masscan_xml(text)
            else:
                raise HTTPException(status_code=400,
                                    detail="import must be a .json file" + (" or .xml (masscan only)" if slug == "masscan" else ""))
        except HTTPException:
            raise
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
        ips = sorted({p["ip"] for p in ports_found})
        if len(ips) > 1024:
            raise HTTPException(status_code=400,
                                detail=f"import covers {len(ips)} hosts, over the 1024-host cap")
        if ips:
            try:
                enforce(ips, db=db)
            except TargetValidationError as e:
                raise HTTPException(status_code=400, detail=f"import refused: {e}")
        scan = Scan(scan_type=slug, targets=ips, ports=None,
                    status=ScanStatus.COMPLETED, created_by=user.id,
                    start_time=datetime.utcnow(), end_time=datetime.utcnow(),
                    hosts_discovered=len(ips), ports_found=len(ports_found))
        if len(text) < 5 * 1024 * 1024:
            scan.masscan_output = text
        db.add(scan)
        db.commit()
        db.refresh(scan)
        # Upsert in masscan mode (add/confirm only — no closure, no
        # host_lost), exactly like a live run.
        from scanner.nmap_runner import _parse_ports_spec, _upsert_results
        hosts: dict[str, list[dict]] = {}
        for p in ports_found:
            hosts.setdefault(p["ip"], []).append({
                "port": p["port"], "protocol": p.get("proto", "tcp"),
                "state": "open", "service": p.get("service_name"),
                "banner": p.get("banner")})
        _upsert_results(db, scan, {"hosts": [{"ip": ip, "ports": ps} for ip, ps in hosts.items()]},
                        probed_ports=set(), close_ports=False, host_lost=False)
        db.commit()
        return _scan_out(scan, user.username)

    @router.get(f"{base}/{{scan_id}}/topology")
    def run_topology(scan_id: uuid.UUID,
                     db: Session = Depends(get_db),
                     user=Depends(require_permission(f"{slug}.view"))):
        """Per-run graph: host nodes + port nodes, host->port edges for
        ports THIS run found open. Same shape as GET /topology so
        ForceGraph is reused as-is."""
        _require_enabled(db, slug)
        scan = _get(scan_id, db, user)
        from backend.app.models import Device, Port
        ports = _open_ports(db, scan)
        nodes: list[dict] = []
        edges: list[dict] = []
        seen_hosts: set[str] = set()
        seen_ports: set[str] = set()
        for r in ports:
            ip = r["ip"]
            if ip not in seen_hosts:
                seen_hosts.add(ip)
                dev = db.query(Device).filter(Device.ip == ip).first()
                nodes.append({"id": f"host:{ip}", "kind": "host", "label": ip,
                              "sublabel": dev.hostname if dev else None,
                              "source": None, "device_type": "host",
                              "color": "#2563eb", "radius": 16})
            pid = f"port:{r['port']}/{r['proto']}"
            if pid not in seen_ports:
                seen_ports.add(pid)
                nodes.append({"id": pid, "kind": "port",
                              "label": f"{r['port']}/{r['proto']}",
                              "sublabel": r.get("service_name") or None,
                              "source": None, "device_type": "port",
                              "color": "#059669", "radius": 12})
            edges.append({"id": f"host:{ip}->{pid}", "from": f"host:{ip}",
                          "to": pid, "kind": "open-port",
                          "label": f"open {r['port']}/{r['proto']}"})
        return {"nodes": nodes[:200], "edges": edges,
                "total_nodes": len(nodes), "total_edges": len(edges),
                "truncated": len(nodes) > 200,
                "edge_meaning": "host → port: the port was found open by this run. No invented links."}

    @router.post(f"{base}/{{scan_id}}/handoff-nmap", status_code=201)
    def handoff_nmap(scan_id: uuid.UUID, payload: dict, request: Request,
                     db: Session = Depends(get_db),
                     user=Depends(require_permission(f"{slug}.run"))):
        """One-click Nmap service detection of the found host:port
        pairs. Body {host?: str} — a host scans exactly that host's
        open ports; omitted scans the whole run (union of ports, with
        the honest note that it probes every host on the union)."""
        _require_enabled(db, slug)
        scan = _get(scan_id, db, user)
        if not has_permission(user, "scans.create"):
            raise HTTPException(status_code=403, detail="Requires permission 'scans.create'")
        host = (payload or {}).get("host")
        ports = _open_ports(db, scan)
        if host:
            ports = [p for p in ports if p["ip"] == host]
        if not ports:
            raise HTTPException(status_code=400, detail="this run found no open ports to hand off")
        ips = sorted({p["ip"] for p in ports})
        port_nums = sorted({p["port"] for p in ports})
        try:
            new_scan = create_nmap_scan_for_ips(db, user, ips, ports=port_nums)
        except TargetValidationError as e:
            raise HTTPException(status_code=400, detail=str(e))
        return {"scan_id": str(new_scan.id), "targets": ips, "ports": port_nums,
                "note": ("Whole-run handoff probes every host on the union "
                         "of open ports (including ports closed on that host). "
                         "Pass {host} for an exact per-host handoff.") if not host else None}

    return router


def _open_ports(db: Session, scan: Scan) -> list[dict]:
    """Open ports for a masscan/zmap run, from the stored output when
    present, else from the inventory rows the run upserted (ports
    whose last_seen is within the run's window are approximated by
    the run's ports_found — the stored output is the authority)."""
    from backend.app.models import Device, Port
    rows: list[dict] = []
    if scan.masscan_output:
        try:
            if scan.scan_type == "masscan":
                from scanner.masscan_runner import parse_masscan_json
                for p in parse_masscan_json(scan.masscan_output):
                    rows.append({"ip": p["ip"], "port": p["port"], "proto": p["proto"],
                                 "status": p.get("status") or "open",
                                 "reason": p.get("reason"),
                                 "ttl": p.get("ttl"),
                                 "service_name": p.get("service_name"),
                                 "banner": p.get("banner"), "timestamp": None})
            else:
                from scanner.zmap_runner import parse_zmap_json
                for p in parse_zmap_json(scan.masscan_output):
                    rows.append({"ip": p["ip"], "port": p["port"], "proto": "tcp",
                                 "status": "open", "reason": p.get("classification"),
                                 "ttl": p.get("ttl"), "service_name": None,
                                 "banner": None, "timestamp": p.get("timestamp")})
            return rows
        except ValueError:
            pass
    # Fallback: inventory ports for the run's target IPs.
    for ip in (scan.targets or []):
        dev = db.query(Device).filter(Device.ip == ip).first()
        if not dev:
            continue
        for port in db.query(Port).filter(Port.device_id == dev.id,
                                           Port.state == "open").all():
            rows.append({"ip": ip, "port": port.port, "proto": port.protocol,
                         "status": "open", "reason": None, "ttl": None,
                         "service_name": port.service_name,
                         "banner": port.banner, "timestamp": None})
    return rows
