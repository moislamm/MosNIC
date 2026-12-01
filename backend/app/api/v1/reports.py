from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse
from sqlalchemy import or_
from sqlalchemy.orm import Session
import os
import uuid
from datetime import datetime, timedelta

from ...database import get_db
from ...permissions import refresh_role_permissions, require_permission
from ...models import Report, User
from ...schemas import (BulkActionIn, REPORT_TYPES, ReportIn, ReportOut,
                        ReportPurgeIn)
from ...services.audit import write_audit
from ...services.bulk import (BULK_MAX, describe_filter, describe_ids,
                              require_superadmin, resolve_bulk_action)
from ...services.reports import (
    CHART_KEYS, CHART_TITLES, _is_arp_type, build_report_context,
    generate_report_file, load_report_options, normalise_report_type,
    resolve_engine_run, write_report_options,
)

router = APIRouter()
# PDF and CSV ONLY (2026-11-28 rework): xlsx/json/xml exports were
# removed. Requests for them get a 400 with a clear message, not a
# silent fallback to another format.
FORMATS = {"pdf", "csv"}
MIME = {"pdf": "application/pdf", "csv": "text/csv"}


@router.get("/reports", response_model=list[ReportOut])
def list_reports(response: Response, skip: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=500),
                 archived: bool = Query(False, description="True lists only archived reports; default lists only non-archived"),
                 search: str | None = Query(None, description="Case-insensitive match against title or report type (1.17.0: the global search 'Show all' link lands here)"),
                 db: Session = Depends(get_db), user: User = Depends(require_permission("reports.view"))):
    q = db.query(Report).filter(Report.archived == archived)
    if search:
        like = f"%{search}%"
        q = q.filter(or_(Report.title.ilike(like), Report.report_type.ilike(like)))
    response.headers["X-Total-Count"] = str(q.count())
    return q.order_by(Report.created_at.desc()).offset(skip).limit(limit).all()


def _ip(request: Request) -> str | None:
    return request.client.host if request.client else None


def _require_arp_report_access(db: Session, user: User) -> None:
    """Dual gate (arp-reports-brief.md §6.4, D2): an ARP report is a
    second way to see ARP data, so it must not bypass the ARP
    visibility rule. A custom role with reports.generate but without
    arpsync.view gets a 403 naming the missing permission — it does
    not get an empty report, and it does not get a report with the
    ARP rows silently removed."""
    if "arpsync.view" not in refresh_role_permissions(db, user):
        raise HTTPException(status_code=403,
                            detail="Requires permission 'arpsync.view'")


def _delete_report_file(report: Report) -> None:
    """Remove the generated file for a report being deleted; a missing
    file (already cleaned up, or never generated) is not an error."""
    if report.file_path:
        try:
            if os.path.exists(report.file_path):
                os.remove(report.file_path)
        except OSError:
            pass


# --- Lifecycle: bulk + purge BEFORE the /{report_id} routes (see scans.py). ---

# Bulk archive/delete by filter (Round 2, workstream A1): GET /reports
# exposes only the archived flag as a filter, so that is the whole
# filter scope — archived=true is selective; archived=false alone is
# unscoped and is rejected by resolve_bulk_action.
_REPORT_FILTER_KEYS = {"archived"}


def _filter_reports_query(db: Session, filt: dict):
    archived = filt.get("archived", False)
    if not isinstance(archived, bool):
        raise HTTPException(status_code=400, detail="filter.archived must be true or false")
    return db.query(Report).filter(Report.archived == archived)


@router.post("/reports/bulk-archive")
def bulk_archive_reports(payload: BulkActionIn, request: Request, db: Session = Depends(get_db),
                         user: User = Depends(require_permission("reports.archive"))):
    mode, ids, filt = resolve_bulk_action(payload, delete=False, allowed_filter_keys=_REPORT_FILTER_KEYS)
    if mode == "noop":
        return {"archived": 0, "ids": [], "skipped": []}
    if mode == "filter":
        q = _filter_reports_query(db, filt)
        total = q.count()
        if total > BULK_MAX:
            raise HTTPException(status_code=400,
                                detail=f"Bulk operations are capped at {BULK_MAX} rows per call "
                                       f"({total} reports match this filter) — refine the filter")
        done = []
        for r in q.limit(BULK_MAX).all():
            r.archived = True
            r.archived_at = datetime.utcnow()
            done.append(str(r.id))
        db.commit()
        write_audit(db, action="reports_bulk_archived", component="reports",
                    description=f"Bulk-archived {len(done)} report(s) matching filter "
                                f"{describe_filter(filt)}",
                    user=user, ip_address=_ip(request))
        return {"archived": len(done), "ids": done, "skipped": [],
                "scope": "filter", "matched": total, "filter": filt}
    done, skipped = [], []
    for rid in ids:
        r = db.query(Report).filter(Report.id == rid).first()
        if not r:
            skipped.append({"id": str(rid), "reason": "not found"})
            continue
        r.archived = True
        r.archived_at = datetime.utcnow()
        done.append(str(rid))
    db.commit()
    write_audit(db, action="reports_bulk_archived", component="reports",
                description=f"Bulk-archived {len(done)} report(s): {describe_ids(done)}"
                            + (f" (skipped {len(skipped)})" if skipped else ""),
                user=user, ip_address=_ip(request))
    return {"archived": len(done), "ids": done, "skipped": skipped, "scope": "ids"}


@router.post("/reports/bulk-delete")
def bulk_delete_reports(payload: BulkActionIn, request: Request, db: Session = Depends(get_db),
                        user: User = Depends(require_permission("reports.delete"))):
    # Bulk delete is superadmin-only, on top of reports.delete.
    require_superadmin(db, user)
    mode, ids, filt = resolve_bulk_action(payload, delete=True, allowed_filter_keys=_REPORT_FILTER_KEYS)
    if mode == "noop":
        return {"deleted": 0, "ids": [], "skipped": []}
    if mode == "filter":
        q = _filter_reports_query(db, filt)
        total = q.count()
        if total > BULK_MAX:
            raise HTTPException(status_code=400,
                                detail=f"Bulk operations are capped at {BULK_MAX} rows per call "
                                       f"({total} reports match this filter) — refine the filter")
        done = []
        for r in q.limit(BULK_MAX).all():
            _delete_report_file(r)
            db.delete(r)
            done.append(str(r.id))
        db.commit()
        write_audit(db, action="reports_bulk_deleted", component="reports",
                    description=f"Bulk-deleted {len(done)} report(s) matching filter "
                                f"{describe_filter(filt)}",
                    user=user, ip_address=_ip(request))
        return {"deleted": len(done), "ids": done, "skipped": [],
                "scope": "filter", "matched": total, "filter": filt}
    done, skipped = [], []
    for rid in ids:
        r = db.query(Report).filter(Report.id == rid).first()
        if not r:
            skipped.append({"id": str(rid), "reason": "not found"})
            continue
        _delete_report_file(r)
        db.delete(r)
        done.append(str(rid))
    db.commit()
    write_audit(db, action="reports_bulk_deleted", component="reports",
                description=f"Bulk-deleted {len(done)} report(s): {describe_ids(done)}"
                            + (f" (skipped {len(skipped)})" if skipped else ""),
                user=user, ip_address=_ip(request))
    return {"deleted": len(done), "ids": done, "skipped": skipped, "scope": "ids"}


@router.post("/reports/purge")
def purge_reports(payload: ReportPurgeIn, request: Request, db: Session = Depends(get_db),
                  user: User = Depends(require_permission("purge.run"))):
    """Permanently delete reports matching the filters, including their
    files on disk. No filters deletes everything — the UI gates this
    with typed confirmation."""
    q = db.query(Report)
    if payload.archived_only:
        q = q.filter(Report.archived == True)  # noqa: E712
    if payload.older_than_days is not None:
        cutoff = datetime.utcnow() - timedelta(days=payload.older_than_days)
        q = q.filter(Report.created_at < cutoff)
    deleted = 0
    for r in q.all():
        _delete_report_file(r)
        db.delete(r)
        deleted += 1
    db.commit()
    write_audit(db, action="reports_purged", component="reports",
                description=(f"Purged {deleted} report(s)"
                             f" (older_than_days={payload.older_than_days}, "
                             f"archived_only={payload.archived_only})"),
                user=user, ip_address=_ip(request))
    return {"deleted": deleted}


@router.post("/reports/{report_id}/archive", response_model=ReportOut)
def archive_report(report_id: uuid.UUID, request: Request, db: Session = Depends(get_db),
                   user: User = Depends(require_permission("reports.archive"))):
    r = db.query(Report).filter(Report.id == report_id).first()
    if not r:
        raise HTTPException(status_code=404, detail="Report not found")
    r.archived = True
    r.archived_at = datetime.utcnow()
    db.commit()
    db.refresh(r)
    write_audit(db, action="report_archived", component="reports",
                description=f"Report {r.id} archived", user=user, ip_address=_ip(request))
    return r


@router.post("/reports/{report_id}/restore", response_model=ReportOut)
def restore_report(report_id: uuid.UUID, request: Request, db: Session = Depends(get_db),
                   user: User = Depends(require_permission("reports.archive"))):
    r = db.query(Report).filter(Report.id == report_id).first()
    if not r:
        raise HTTPException(status_code=404, detail="Report not found")
    r.archived = False
    r.archived_at = None
    db.commit()
    db.refresh(r)
    write_audit(db, action="report_restored", component="reports",
                description=f"Report {r.id} restored", user=user, ip_address=_ip(request))
    return r


@router.delete("/reports/{report_id}")
def delete_report(report_id: uuid.UUID, request: Request, db: Session = Depends(get_db),
                  user: User = Depends(require_permission("reports.delete"))):
    r = db.query(Report).filter(Report.id == report_id).first()
    if not r:
        raise HTTPException(status_code=404, detail="Report not found")
    _delete_report_file(r)
    db.delete(r)
    db.commit()
    write_audit(db, action="report_deleted", component="reports",
                description=f"Report {r.id} deleted", user=user, ip_address=_ip(request))
    return {"status": "deleted", "id": str(report_id)}


@router.post("/reports", response_model=ReportOut, status_code=201)
def create_report(payload: ReportIn, db: Session = Depends(get_db),
                  user: User = Depends(require_permission("reports.generate"))):
    fmt = payload.format.lower()
    if fmt not in FORMATS:
        raise HTTPException(
            status_code=400,
            detail=f"format must be one of {sorted(FORMATS)} — "
                   f"xlsx, json and xml exports were removed; use 'pdf' or 'csv'")
    report_type = normalise_report_type(payload.report_type)
    if report_type not in REPORT_TYPES:
        raise HTTPException(
            status_code=400,
            detail=f"report_type must be one of {sorted(REPORT_TYPES)}")
    # ARP reports (1.16.0): dual gate (reports.generate AND
    # arpsync.view), and no engine scope — an engine value on an ARP
    # report is a 400, same as on an inventory report.
    if _is_arp_type(report_type):
        _require_arp_report_access(db, user)
        if payload.engine:
            raise HTTPException(
                status_code=400,
                detail="ARP reports do not take an engine scope")
    # Engine scope (1.10.1): the run must exist and belong to that
    # engine — a masscan id passed as a zmap run, or a deleted run,
    # is a 404, never a report for another run's data.
    scan_id = payload.scan_id
    if payload.engine:
        try:
            engine_info = resolve_engine_run(db, payload.engine, payload.engine_run_id)
        except LookupError as e:
            raise HTTPException(status_code=404, detail=str(e))
        if engine_info["scan"] is not None:
            scan_id = engine_info["scan"].id
    report = Report(title=payload.title or f"{report_type} report",
                    report_type=report_type, scan_id=scan_id,
                    engine=payload.engine, engine_run_id=payload.engine_run_id,
                    format=fmt, status="generating", created_by=user.id)
    db.add(report)
    db.commit()
    db.refresh(report)
    # Options sidecar (no migration — see services/reports.py): written
    # BEFORE enqueueing, so the Celery worker (which only ever sees the
    # report id) reads the same options the caller asked for.
    write_report_options(report, {
        "tier": payload.tier, "scope": payload.scope,
        "device_id": payload.device_id, "scan_id": scan_id,
        "engine": payload.engine, "engine_run_id": payload.engine_run_id,
        "asset_class": payload.asset_class, "tag": payload.tag,
        "date_from": payload.date_from, "date_to": payload.date_to,
        "sections": payload.sections, "min_severity": payload.min_severity,
        "arp_source_ids": payload.arp_source_ids,
        "arp_interface": payload.arp_interface,
        "arp_stale_days": payload.arp_stale_days,
        "arp_no_mac_only": payload.arp_no_mac_only,
        "arp_unknown_vendor_only": payload.arp_unknown_vendor_only,
        "arp_group_by": payload.arp_group_by,
        "arp_sort_by": payload.arp_sort_by,
    })
    # Try Celery first; fall back to synchronous generation so the API
    # never returns a report that can never be produced.
    queued = False
    try:
        from worker.celery_app import celery_app
        celery_app.send_task("worker.celery_app.generate_report", args=[str(report.id)], queue="reports")
        queued = True
    except Exception:
        queued = False
    if not queued:
        try:
            generate_report_file(db, report)
        except Exception as e:
            report.status = "failed"
            db.commit()
            raise HTTPException(status_code=500, detail=f"Report generation failed: {e}")
    return report


@router.get("/reports/{report_id}/charts")
def report_charts(report_id: uuid.UUID, db: Session = Depends(get_db),
                  user: User = Depends(require_permission("reports.view"))):
    """Chart datasets for one report (1.17.16, report-charts-brief.md
    §4.6): recomputes build_report_context from the report's stored
    options — the same computation generation uses, never a second one
    that could disagree — and returns one entry per chart section the
    report's resolved sections include, in render order. Gated by
    reports.view (+ the ARP dual gate for ARP types), so a chart is
    never a second way to see data the user may not see."""
    report = db.query(Report).filter(Report.id == report_id).first()
    if not report:
        raise HTTPException(status_code=404, detail="Report not found")
    if _is_arp_type(report.report_type):
        _require_arp_report_access(db, user)
    ctx = build_report_context(db, report, load_report_options(report))
    charts = []
    for key in ctx.get("sections") or []:
        if key not in CHART_KEYS:
            continue
        ds = (ctx.get("charts") or {}).get(key)
        if ds is None:
            continue
        charts.append({"key": key, "title": CHART_TITLES.get(key, key),
                       "kind": ds["kind"], "labels": ds["labels"],
                       "values": ds["values"], "series": ds["series"],
                       "colours": ds["colours"],
                       "caption": ds["caption"], "empty": ds["empty"]})
    return {"report_id": str(report.id), "charts": charts}


@router.get("/reports/{report_id}/download")
def download_report(report_id: uuid.UUID, format: str | None = None,
                    db: Session = Depends(get_db), user: User = Depends(require_permission("reports.view"))):
    report = db.query(Report).filter(Report.id == report_id).first()
    if not report:
        raise HTTPException(status_code=404, detail="Report not found")
    # ARP reports: viewing / downloading needs reports.view AND
    # arpsync.view (the same dual gate as generation, brief §6.4).
    if _is_arp_type(report.report_type):
        _require_arp_report_access(db, user)
    if format:
        fmt = format.lower()
        if fmt not in FORMATS:
            raise HTTPException(
                status_code=400,
                detail=f"format must be one of {sorted(FORMATS)} — "
                       f"xlsx, json and xml exports were removed; use 'pdf' or 'csv'")
        if fmt != report.format or not report.file_path or not os.path.exists(report.file_path):
            # Generate the requested format on demand from the same data.
            # generate_report_file() reads the options sidecar, so a
            # re-generated CSV keeps the original report's options.
            report.format = fmt
            report.status = "generating"
            db.commit()
            generate_report_file(db, report)
    if not report.file_path or not os.path.exists(report.file_path):
        generate_report_file(db, report)
    return FileResponse(report.file_path, media_type=MIME.get(report.format, "application/octet-stream"),
                        filename=os.path.basename(report.file_path))
