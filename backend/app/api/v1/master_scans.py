"""Master Scan API (1.30.11, master-scan-brief.md §3/§6/§8).

POST /master-scans, GET /master-scans, GET /{id}, POST /{id}/cancel,
POST /{id}/restart, DELETE /{id}, POST /master-scans/bulk-delete,
GET /{id}/graph, GET /{id}/report.

Gates: masterscan_enabled 403 ("Master Scan is disabled — enable it
in Settings first"), masterscan.* permissions, per-engine .run checks
at creation (the service names the missing key). Cancel/restart/
delete follow §6/§8.3: running runs cannot be deleted; delete reuses
_delete_run_rows + _unlink_scan_rows; reports' master_run_id is
nulled, not deleted.
"""
from __future__ import annotations

import logging
import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from sqlalchemy import or_, cast, String
from sqlalchemy.orm import Session

from ...auth import get_current_user
from ...database import get_db
from ...models import MasterRun, User
from ...permissions import refresh_role_permissions, require_permission
from ...ratelimit import limiter
from ...schemas import BulkActionIn
from ...services import audit as audit_svc
from ...services.bulk import (
    BULK_MAX, describe_filter, describe_ids,
    require_superadmin, resolve_bulk_action,
)
from ...services.master_scan import (
    build_master_funnel, build_master_graph, cancel_master_run,
    create_master_run, delete_master_run, enqueue_orchestrator,
    require_masterscan_enabled, resolve_master_run,
    restart_master_run, run_out, validate_plan,
)
from ...services.owner_scope import (
    apply_owner_param, apply_owner_scope, attach_owner_usernames,
    owner_display, owner_usernames, require_visible,
)
from ...services.dashboard_widgets import parse_range_params

logger = logging.getLogger("mosnic.master_scan")
router = APIRouter()

_MASTER_FILTER_KEYS = {"status", "mode", "search", "archived", "from", "to"}


def _ip(request: Request) -> str | None:
    return request.client.host if request.client else None


def _get_run(db: Session, run_id: uuid.UUID, user) -> MasterRun:
    try:
        run = resolve_master_run(db, run_id)
    except LookupError as e:
        raise HTTPException(status_code=404, detail=str(e))
    require_visible(db, run, user, detail="Master scan not found")
    return run


def _out_with_owner(db: Session, run: MasterRun) -> dict:
    out = run_out(db, run)
    names = owner_usernames(db, [run.created_by])
    out["owner_username"] = owner_display(names, run.created_by)
    return out


@router.post("/master-scans", status_code=201)
@limiter.limit("20/minute")
def create_master_scan(payload: dict, request: Request,
                       db: Session = Depends(get_db),
                       user: User = Depends(require_permission("masterscan.run"))):
    require_masterscan_enabled(db)
    plan = validate_plan(db, payload, user)
    run = create_master_run(db, plan, user,
                            name=str(payload.get("name") or "").strip() or None)
    audit_svc.write_audit(
        db, action="masterscan_created", component="master_scan",
        description=f"Master scan {run.id} created ({plan['mode']}: "
                    f"{', '.join(plan['engines'])}) for {plan['targets']}",
        user=user, ip_address=_ip(request))
    task_id = enqueue_orchestrator(run.id)
    if task_id:
        run.celery_task_id = task_id
        db.commit()
    db.refresh(run)
    return _out_with_owner(db, run)


@router.get("/master-scans")
def list_master_scans(response: Response,
                      archived: bool = Query(False),
                      owner: str | None = Query(None),
                      from_: str | None = Query(None, alias="from"),
                      to: str | None = Query(None),
                      skip: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=500),
                      db: Session = Depends(get_db),
                      user: User = Depends(require_permission("masterscan.view"))):
    require_masterscan_enabled(db)
    try:
        range_from, range_to = parse_range_params(from_, to)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    q = apply_owner_scope(
        db.query(MasterRun).filter(MasterRun.archived == archived),
        MasterRun, db, user)
    q = apply_owner_param(q, MasterRun, db, user, owner)
    if range_from is not None:
        q = q.filter(MasterRun.created_at >= range_from)
    if range_to is not None:
        q = q.filter(MasterRun.created_at < range_to)
    total = q.count()
    rows = q.order_by(MasterRun.created_at.desc()).offset(skip).limit(limit).all()
    response.headers["X-Total-Count"] = str(total)
    return [_out_with_owner(db, r) for r in rows]


@router.post("/master-scans/bulk-delete")
def bulk_delete_master_scans(payload: BulkActionIn, request: Request,
                             db: Session = Depends(get_db),
                             user: User = Depends(require_permission("masterscan.delete"))):
    require_masterscan_enabled(db)
    # Bulk delete is superadmin-only, on top of masterscan.delete
    # (the scans A1 pattern).
    require_superadmin(db, user)
    mode, ids, filt = resolve_bulk_action(payload, delete=True,
                                          allowed_filter_keys=_MASTER_FILTER_KEYS)
    if mode == "noop":
        return {"deleted": 0, "ids": [], "skipped": []}
    if mode == "filter":
        q = _filter_runs_query(db, filt, user)
        total = q.count()
        if total > BULK_MAX:
            raise HTTPException(
                status_code=400,
                detail=f"Bulk operations are capped at {BULK_MAX} rows per call "
                       f"({total} master scans match this filter) — refine the filter")
        done, skipped = [], []
        for run in q.limit(BULK_MAX).all():
            if run.status in ("pending", "running"):
                skipped.append({"id": str(run.id),
                                "reason": f"master scan is {run.status} — cancel the master scan first"})
                continue
            delete_master_run(db, run, user, ip_address=_ip(request))
            done.append(str(run.id))
        audit_svc.write_audit(
            db, action="master_scans_bulk_deleted", component="master_scan",
            description=f"Bulk-deleted {len(done)} master scan(s) matching "
                        f"filter {describe_filter(filt)}"
                        + (f" (skipped {len(skipped)} running/pending)" if skipped else ""),
            user=user, ip_address=_ip(request))
        return {"deleted": len(done), "ids": done, "skipped": skipped,
                "scope": "filter", "matched": total, "filter": filt}
    done, skipped = [], []
    for rid in ids:
        try:
            run = resolve_master_run(db, rid)
        except LookupError:
            skipped.append({"id": str(rid), "reason": "not found"})
            continue
        if run.status in ("pending", "running"):
            skipped.append({"id": str(rid),
                            "reason": f"master scan is {run.status} — cancel the master scan first"})
            continue
        delete_master_run(db, run, user, ip_address=_ip(request))
        done.append(str(rid))
    audit_svc.write_audit(
        db, action="master_scans_bulk_deleted", component="master_scan",
        description=f"Bulk-deleted {len(done)} master scan(s): {describe_ids(done)}"
                    + (f" (skipped {len(skipped)})" if skipped else ""),
        user=user, ip_address=_ip(request))
    return {"deleted": len(done), "ids": done, "skipped": skipped, "scope": "ids"}


def _filter_runs_query(db: Session, filt: dict, user):
    """Apply a bulk filter dict to a master-runs query (the list
    endpoint's params minus skip/limit)."""
    archived = filt.get("archived", False)
    if not isinstance(archived, bool):
        raise HTTPException(status_code=400, detail="filter.archived must be true or false")
    try:
        range_from, range_to = parse_range_params(filt.get("from"), filt.get("to"))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    q = apply_owner_scope(
        db.query(MasterRun).filter(MasterRun.archived == archived),
        MasterRun, db, user)
    if range_from is not None:
        q = q.filter(MasterRun.created_at >= range_from)
    if range_to is not None:
        q = q.filter(MasterRun.created_at < range_to)
    if filt.get("status"):
        if filt["status"] not in ("pending", "running", "completed", "failed", "cancelled"):
            raise HTTPException(status_code=400, detail=f"unknown status: {filt['status']!r}")
        q = q.filter(MasterRun.status == filt["status"])
    if filt.get("mode"):
        q = q.filter(MasterRun.mode == filt["mode"])
    if filt.get("search"):
        like = f"%{filt['search']}%"
        q = q.filter(or_(
            cast(MasterRun.name, String).ilike(like),
            cast(MasterRun.status, String).ilike(like),
            cast(MasterRun.targets, String).ilike(like),
        ))
    return q


@router.get("/master-scans/{run_id}")
def get_master_scan(run_id: uuid.UUID, db: Session = Depends(get_db),
                    user: User = Depends(require_permission("masterscan.view"))):
    require_masterscan_enabled(db)
    run = _get_run(db, run_id, user)
    out = _out_with_owner(db, run)
    out["funnel"] = build_master_funnel(db, run)
    return out


@router.post("/master-scans/{run_id}/cancel")
def cancel_master_scan(run_id: uuid.UUID, request: Request,
                       db: Session = Depends(get_db),
                       user: User = Depends(require_permission("masterscan.cancel"))):
    require_masterscan_enabled(db)
    run = _get_run(db, run_id, user)
    run = cancel_master_run(db, run, user, ip_address=_ip(request))
    return _out_with_owner(db, run)


@router.post("/master-scans/{run_id}/restart", status_code=201)
def restart_master_scan(run_id: uuid.UUID, request: Request,
                        db: Session = Depends(get_db),
                        user: User = Depends(require_permission("masterscan.restart"))):
    require_masterscan_enabled(db)
    run = _get_run(db, run_id, user)
    new_run = restart_master_run(db, run, user)
    audit_svc.write_audit(
        db, action="masterscan_restarted", component="master_scan",
        description=f"Master scan {run.id} restarted as {new_run.id}",
        user=user, ip_address=_ip(request))
    task_id = enqueue_orchestrator(new_run.id)
    if task_id:
        new_run.celery_task_id = task_id
        db.commit()
    db.refresh(new_run)
    return _out_with_owner(db, new_run)


@router.delete("/master-scans/{run_id}")
def delete_master_scan(run_id: uuid.UUID, request: Request,
                       db: Session = Depends(get_db),
                       user: User = Depends(require_permission("masterscan.delete"))):
    require_masterscan_enabled(db)
    run = _get_run(db, run_id, user)
    delete_master_run(db, run, user, ip_address=_ip(request))
    return {"status": "deleted", "id": str(run_id)}


@router.post("/master-scans/{run_id}/archive")
def archive_master_scan(run_id: uuid.UUID, request: Request,
                        db: Session = Depends(get_db),
                        user: User = Depends(require_permission("masterscan.archive"))):
    require_masterscan_enabled(db)
    run = _get_run(db, run_id, user)
    run.archived = True
    run.archived_at = datetime.utcnow()
    db.commit()
    audit_svc.write_audit(db, action="masterscan_archived",
                          component="master_scan",
                          description=f"Master scan {run.id} archived",
                          user=user, ip_address=_ip(request))
    return _out_with_owner(db, run)


@router.post("/master-scans/{run_id}/restore")
def restore_master_scan(run_id: uuid.UUID, request: Request,
                        db: Session = Depends(get_db),
                        user: User = Depends(require_permission("masterscan.archive"))):
    require_masterscan_enabled(db)
    run = _get_run(db, run_id, user)
    run.archived = False
    run.archived_at = None
    db.commit()
    audit_svc.write_audit(db, action="masterscan_restored",
                          component="master_scan",
                          description=f"Master scan {run.id} restored",
                          user=user, ip_address=_ip(request))
    return _out_with_owner(db, run)


@router.get("/master-scans/{run_id}/graph")
def master_scan_graph(run_id: uuid.UUID,
                      limit: int = Query(200, ge=1, le=1000),
                      db: Session = Depends(get_db),
                      user: User = Depends(require_permission("masterscan.view"))):
    require_masterscan_enabled(db)
    run = _get_run(db, run_id, user)
    graph = build_master_graph(db, run, limit=limit)
    return graph


@router.get("/master-scans/{run_id}/report")
def master_scan_report(run_id: uuid.UUID, request: Request,
                       tier: str = Query("senior"),
                       format: str = Query("pdf"),
                       db: Session = Depends(get_db),
                       user: User = Depends(require_permission("masterscan.view"))):
    """Generate the combined master report for this run (§7.1).

    This creates a Report of type "master" scoped to the run (the
    same flow as POST /reports with report_type="master" +
    master_run_id) and returns it — a GET here cannot carry a
    creation body, so the report is created on this call rather
    than redirecting to a POST the caller cannot make. Generation
    itself goes through the existing reports flow (Celery first,
    sync fallback) and needs reports.generate.
    """
    require_masterscan_enabled(db)
    run = _get_run(db, run_id, user)
    if "reports.generate" not in refresh_role_permissions(db, user):
        raise HTTPException(status_code=403,
                            detail="Requires permission 'reports.generate'")
    from ...models import Report
    from ...services.reports import generate_report_file, write_report_options
    fmt = (format or "pdf").lower()
    if fmt not in ("pdf", "csv"):
        raise HTTPException(status_code=400, detail="format must be pdf or csv")
    if tier not in ("executive", "senior", "junior"):
        raise HTTPException(status_code=400, detail="tier must be executive, senior or junior")
    report = Report(title=f"Master scan report — {run.name or run.id}",
                    report_type="master", master_run_id=run.id,
                    format=fmt, status="generating", created_by=user.id)
    db.add(report)
    db.commit()
    db.refresh(report)
    write_report_options(report, {"tier": tier, "scope": "all",
                                  "master_run_id": str(run.id)})
    queued = False
    try:
        from worker.celery_app import celery_app
        celery_app.send_task("worker.celery_app.generate_report",
                             args=[str(report.id)], queue="reports")
        queued = True
    except Exception:
        queued = False
    if not queued:
        try:
            generate_report_file(db, report)
        except Exception as e:
            report.status = "failed"
            db.commit()
            raise HTTPException(status_code=500,
                                detail=f"Report generation failed: {e}")
    return {"id": str(report.id), "title": report.title,
            "report_type": report.report_type, "format": report.format,
            "status": report.status, "master_run_id": str(run.id)}
