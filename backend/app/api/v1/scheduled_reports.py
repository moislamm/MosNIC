"""Scheduled emailed reports (WS-C, Alembic 0013).

CRUD + send-now + delivery log. Manage (create/update/delete/send-now)
needs the ``reports.schedule`` permission (adopted into the roles
catalogue: senior, manager and superadmin hold it — the old ADMIN +
NETWORK_ADMIN access level); an API-key caller must also carry that
scope on the key.

OWNERSHIP (Alembic 0025): a scheduled report belongs to the user who
created it (created_by). List/read/update/delete/send-now/deliveries
are owner-scoped: a user sees only their own reports, and any other
user's id is a 404 (never a hint it exists) — including for a
superadmin. The scheduler/worker still runs every enabled report
whatever its owner (it resolves the owner's per-user report email
when no recipients are stored). A report created without recipients
or tier takes the owner's per-user defaults (report_email /
report_default_tier) at creation time.

Any authenticated user may list/read their own rows. Send-now runs the
generation + email synchronously and returns the delivery record, so
the caller sees the honest outcome (sent, or failed with the error —
e.g. SMTP not configured) instead of a queued promise.
"""
from __future__ import annotations

import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy.orm import Session

from ...auth import get_current_user
from ...database import get_db
from ...models import ReportDelivery, ScheduledReport, User
from ...permissions import refresh_role_permissions, require_permission
from ...schemas import (
    REPORT_TYPES, ScheduledReportIn, ScheduledReportOut, ScheduledReportUpdate,
)
from ...services.audit import write_audit
from ...services.reports import ALL_SECTIONS, _is_arp_type, resolve_engine_run
from ...services.scheduled_reports import run_scheduled_report
from .reports import _require_master_report_access
from ...services.user_settings import get_user_setting, report_email_for

router = APIRouter()

# Manage (create/update/delete/send-now) needs reports.schedule —
# the adopted catalogue key for scheduled reports (senior, manager
# and superadmin hold it). It preserves the old ADMIN +
# NETWORK_ADMIN access level exactly: reports.generate would let any
# junior schedule emailed reports to arbitrary recipients, and there
# is no reports.schedule scope on API keys otherwise. An API-key
# caller must ALSO carry the reports.schedule scope on the key.
MANAGE = require_permission("reports.schedule", scope="reports.schedule")


def _ip(request: Request) -> str | None:
    return request.client.host if request.client else None


def _require_arp_report_access(db: Session, user: User) -> None:
    """Dual gate (arp-reports-brief.md §6.4, D2): scheduling an ARP
    report needs reports.schedule AND arpsync.view — the same rule
    as on-demand generation, applied here so a schedule cannot be
    created for ARP data its owner may not see."""
    if "arpsync.view" not in refresh_role_permissions(db, user):
        raise HTTPException(status_code=403,
                            detail="Requires permission 'arpsync.view'")


def _require_syslog_report_access(db: Session, user: User) -> None:
    """Dual gate (1.18.3 — the ARP pattern): scheduling a syslog
    report needs reports.schedule AND syslog_ingest.view — the same
    rule as on-demand generation, applied here so a schedule cannot
    be created for syslog data its owner may not see."""
    if "syslog_ingest.view" not in refresh_role_permissions(db, user):
        raise HTTPException(status_code=403,
                            detail="Requires permission 'syslog_ingest.view'")


def _get_owned(sched_id: uuid.UUID, db: Session, user: User) -> ScheduledReport:
    """A scheduled report, only when it belongs to `user` — anyone
    else (including a superadmin) gets a 404, never a hint it exists.
    Rows with no owner (created before 0025's orphan re-assignment,
    or created_by NULL) belong to nobody and are visible to nobody
    via the API; the scheduler still runs them."""
    row = db.query(ScheduledReport).filter(ScheduledReport.id == sched_id).first()
    if not row or row.created_by != user.id:
        raise HTTPException(status_code=404, detail="Scheduled report not found")
    return row


@router.get("/scheduled-reports", response_model=list[ScheduledReportOut])
def list_scheduled_reports(db: Session = Depends(get_db),
                           user: User = Depends(get_current_user)):
    return (db.query(ScheduledReport)
            .filter(ScheduledReport.created_by == user.id)
            .order_by(ScheduledReport.created_at.desc()).all())


@router.post("/scheduled-reports", response_model=ScheduledReportOut, status_code=201)
def create_scheduled_report(payload: ScheduledReportIn, request: Request,
                            db: Session = Depends(get_db),
                            user: User = Depends(MANAGE)):
    if payload.report_type not in REPORT_TYPES:
        raise HTTPException(status_code=400,
                            detail=f"report_type must be one of {sorted(REPORT_TYPES)}")
    # ARP reports (1.16.0): dual gate, and no engine scope.
    if _is_arp_type(payload.report_type):
        _require_arp_report_access(db, user)
        if payload.engine:
            raise HTTPException(
                status_code=400,
                detail="ARP reports do not take an engine scope")
    # Syslog reports (1.18.3): dual gate, and no engine scope —
    # same as on-demand generation (reports.py).
    if payload.report_type == "syslog":
        _require_syslog_report_access(db, user)
        if payload.engine:
            raise HTTPException(
                status_code=400,
                detail="Syslog reports do not take an engine scope")
    # Master reports (1.30.11): dual gate (reports.schedule AND
    # masterscan.view), and no engine scope. A pinned run must
    # exist at creation time; NULL means "latest-master" at run time.
    if payload.report_type == "master":
        _require_master_report_access(db, user)
        if payload.engine:
            raise HTTPException(
                status_code=400,
                detail="Master reports do not take an engine scope")
        if payload.master_run_id is not None:
            from ...models import MasterRun
            if not db.query(MasterRun).filter(
                    MasterRun.id == payload.master_run_id).first():
                raise HTTPException(status_code=404,
                                    detail="Master scan not found")
    # Engine scope (1.10.1): the run must exist and belong to that
    # engine — a 404 here, at creation time, not a silently broken
    # schedule that fails on every run.
    if payload.engine:
        try:
            resolve_engine_run(db, payload.engine, payload.engine_run_id)
        except LookupError as e:
            raise HTTPException(status_code=404, detail=str(e))
    data = payload.model_dump()
    # Owner defaults (Alembic 0025): an omitted tier takes the
    # owner's per-user report_default_tier; omitted/empty recipients
    # take the owner's per-user report_email (else their account
    # email). A schedule with no reachable recipient is a 400 — it
    # would otherwise silently never send.
    if not data.get("tier"):
        data["tier"] = get_user_setting(db, user.id, "report_default_tier", user=user)
    if not data.get("recipients"):
        email = report_email_for(db, user)
        if not email:
            raise HTTPException(
                status_code=400,
                detail="recipients are required: set your report email in "
                       "My settings or pass recipients for this report")
        data["recipients"] = [email]
    if data.get("sections") is None:
        import json as _json
        try:
            sections = _json.loads(
                get_user_setting(db, user.id, "report_default_sections") or "[]")
        except ValueError:
            sections = []
        data["sections"] = sections or None
    row = ScheduledReport(**data, created_by=user.id)
    db.add(row)
    db.commit()
    db.refresh(row)
    write_audit(db, action="scheduled_report_created", component="scheduled_reports",
                description=f"Scheduled report {row.name} ({row.schedule_type}) created",
                user=user, ip_address=_ip(request))
    return row


@router.get("/scheduled-reports/{sched_id}", response_model=ScheduledReportOut)
def get_scheduled_report(sched_id: uuid.UUID, db: Session = Depends(get_db),
                         user: User = Depends(get_current_user)):
    return _get_owned(sched_id, db, user)


@router.put("/scheduled-reports/{sched_id}", response_model=ScheduledReportOut)
def update_scheduled_report(sched_id: uuid.UUID, payload: ScheduledReportUpdate,
                            request: Request, db: Session = Depends(get_db),
                            user: User = Depends(MANAGE)):
    row = _get_owned(sched_id, db, user)
    changes = payload.model_dump(exclude_unset=True)
    if "report_type" in changes and changes["report_type"] not in REPORT_TYPES:
        raise HTTPException(status_code=400,
                            detail=f"report_type must be one of {sorted(REPORT_TYPES)}")
    # ARP reports (1.16.0): the merged type decides the gate — a
    # schedule retargeted at an ARP type, or kept on one, needs
    # arpsync.view, and can never carry an engine scope.
    merged_type = changes.get("report_type", row.report_type)
    if _is_arp_type(merged_type):
        _require_arp_report_access(db, user)
    # Syslog reports (1.18.3): the merged type decides the gate —
    # same as the ARP block above.
    if merged_type == "syslog":
        _require_syslog_report_access(db, user)
    # Master reports (1.30.11): the merged type decides the gate.
    if merged_type == "master":
        _require_master_report_access(db, user)
    if "tier" in changes and changes["tier"] not in ("executive", "senior", "junior"):
        raise HTTPException(status_code=400, detail="tier must be executive, senior or junior")
    if "format" in changes and str(changes["format"]).lower() not in ("pdf", "csv"):
        raise HTTPException(status_code=400, detail="format must be pdf or csv")
    if "recipients" in changes:
        bad = [r for r in changes["recipients"] if "@" not in str(r)]
        if bad:
            raise HTTPException(status_code=400, detail=f"recipients must be email addresses: {bad}")
    if "sections" in changes and changes["sections"] is not None:
        bad = sorted(set(str(s) for s in changes["sections"]) - set(ALL_SECTIONS))
        if bad:
            raise HTTPException(status_code=400,
                                detail=f"sections: unknown section(s) {bad} "
                                       f"(valid: {', '.join(ALL_SECTIONS)})")
    # Engine scope (1.10.1): validate the merged pair, not just the
    # fields in this update — a partial update that sets only one
    # half of the pair, or pairs an engine with another run, is a
    # 400/404, never a schedule pointing at the wrong run.
    merged_engine = changes.get("engine", row.engine)
    merged_run = changes.get("engine_run_id", row.engine_run_id)
    if (merged_engine is None) != (merged_run is None):
        raise HTTPException(status_code=400,
                            detail="engine and engine_run_id must be given together")
    if merged_engine is not None:
        if _is_arp_type(merged_type):
            raise HTTPException(
                status_code=400,
                detail="ARP reports do not take an engine scope")
        try:
            resolve_engine_run(db, merged_engine, merged_run)
        except LookupError as e:
            raise HTTPException(status_code=404, detail=str(e))
    # Master scope (1.30.11): validate the merged pin, not just the
    # fields in this update — a master_run_id on a non-master type,
    # or a pin to a deleted run, is a 400/404.
    merged_master = changes.get("master_run_id", row.master_run_id)
    if merged_master is not None:
        if merged_type != "master":
            raise HTTPException(
                status_code=400,
                detail="master_run_id is only for report_type 'master'")
        if merged_engine is not None:
            raise HTTPException(
                status_code=400,
                detail="Master reports do not take an engine scope")
        from ...models import MasterRun
        if not db.query(MasterRun).filter(MasterRun.id == merged_master).first():
            raise HTTPException(status_code=404, detail="Master scan not found")
    # Re-validate the day field against the (possibly new) schedule type.
    stype = changes.get("schedule_type", row.schedule_type)
    dow = changes.get("day_of_week", row.day_of_week)
    dom = changes.get("day_of_month", row.day_of_month)
    if stype == "weekly" and (dow is None or not 0 <= dow <= 6):
        raise HTTPException(status_code=400, detail="weekly reports need day_of_week 0 (Mon) .. 6 (Sun)")
    if stype == "monthly" and (dom is None or not 1 <= dom <= 31):
        raise HTTPException(status_code=400, detail="monthly reports need day_of_month 1..31")
    for k, v in changes.items():
        setattr(row, k, v)
    db.commit()
    db.refresh(row)
    write_audit(db, action="scheduled_report_updated", component="scheduled_reports",
                description=f"Scheduled report {row.name} updated",
                user=user, ip_address=_ip(request))
    return row


@router.delete("/scheduled-reports/{sched_id}")
def delete_scheduled_report(sched_id: uuid.UUID, request: Request,
                            db: Session = Depends(get_db),
                            user: User = Depends(MANAGE)):
    row = _get_owned(sched_id, db, user)
    db.query(ReportDelivery).filter(
        ReportDelivery.scheduled_report_id == row.id).delete(synchronize_session=False)
    db.delete(row)
    db.commit()
    write_audit(db, action="scheduled_report_deleted", component="scheduled_reports",
                description=f"Scheduled report {row.name} deleted",
                user=user, ip_address=_ip(request))
    return {"status": "deleted", "id": str(sched_id)}


@router.post("/scheduled-reports/{sched_id}/send-now")
def send_now(sched_id: uuid.UUID, request: Request, db: Session = Depends(get_db),
             user: User = Depends(MANAGE)):
    """Generate + email this report now. Returns the delivery record:
    {"status": "sent"|"failed", "error": ...} — a failed send (SMTP not
    configured, generation error) is reported honestly as failed, with
    the delivery row visible under GET .../deliveries."""
    row = _get_owned(sched_id, db, user)
    # ARP reports: send-now generates the report, so the dual gate
    # applies here too (brief §6.4).
    if _is_arp_type(row.report_type):
        _require_arp_report_access(db, user)
    # Master reports: same dual gate at send-now time.
    if row.report_type == "master":
        _require_master_report_access(db, user)
    result = run_scheduled_report(db, row)
    write_audit(db, action="scheduled_report_sent", component="scheduled_reports",
                description=f"Scheduled report {row.name} send-now: {result['status']}"
                            + (f" ({result.get('error')})" if result.get("error") else ""),
                user=user, ip_address=_ip(request))
    return result


@router.get("/scheduled-reports/{sched_id}/deliveries")
def list_deliveries(sched_id: uuid.UUID, skip: int = Query(0, ge=0),
                    limit: int = Query(50, ge=1, le=500),
                    db: Session = Depends(get_db),
                    user: User = Depends(get_current_user)):
    _get_owned(sched_id, db, user)
    rows = (db.query(ReportDelivery)
            .filter(ReportDelivery.scheduled_report_id == sched_id)
            .order_by(ReportDelivery.sent_at.desc()).offset(skip).limit(limit).all())
    return [{
        "id": str(r.id), "scheduled_report_id": str(r.scheduled_report_id),
        "report_id": str(r.report_id) if r.report_id else None,
        "sent_at": r.sent_at.isoformat() if r.sent_at else None,
        "status": r.status, "error": r.error,
        "recipients": list(r.recipients or []),
    } for r in rows]
