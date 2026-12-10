"""Scheduled scans: CRUD + run-now + runs (scans created from a schedule
are linked by matching targets/profile; see worker run_scheduled_scan)."""
from __future__ import annotations

import sys
import uuid
from datetime import datetime, timedelta
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy.orm import Session

sys.path.insert(0, str(Path(__file__).resolve().parents[4]))
try:
    from scanner.nmap_runner import TargetValidationError, validate_targets  # type: ignore
except Exception:
    from scanner.nmap_runner import TargetValidationError, validate_targets  # type: ignore

from ...database import get_db
from ...permissions import require_permission
from ...models import Scan, ScanProfile, ScheduledScan, User
from ...schemas import BulkIdsIn, ScheduleIn, ScheduleOut
from ...services.audit import write_audit
from ...services.owner_scope import (apply_owner_scope,
                                     attach_owner_usernames)
from ...services.scope import http_status_for

router = APIRouter()

_INTERVALS = {"hourly": timedelta(hours=1), "daily": timedelta(days=1),
              "weekly": timedelta(weeks=1), "monthly": timedelta(days=30)}


def _next_run(schedule_type: str, interval_minutes: int | None = None,
              cron_expression: str | None = None, from_dt: datetime | None = None,
              run_time: str | None = None, timezone: str | None = None) -> datetime | None:
    """Next run after `from_dt` (default now) for a schedule type.

    Delegates to backend.app.services.schedule_time.next_run_for so the
    API and the scheduler compute the same instant: interval -> now +
    interval_minutes (default 60); cron/custom -> next croniter
    occurrence (a bad expression here is a 400, never a 500); once
    without run_time -> now (due immediately; the scheduler clears
    next_run after it fires so it runs exactly once); daily/weekly/
    monthly/once WITH run_time -> next occurrence of that local time
    in the schedule's timezone (default Europe/London), stored UTC.
    Without run_time the pre-A2 behaviour is unchanged."""
    from ...services.schedule_time import next_run_for
    try:
        return next_run_for(schedule_type, run_time=run_time, timezone_name=timezone,
                            interval_minutes=interval_minutes,
                            cron_expression=cron_expression, from_dt=from_dt)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.get("/schedules", response_model=list[ScheduleOut])
def list_schedules(archived: bool = Query(False, description="True lists only archived schedules; default lists only non-archived"),
                   db: Session = Depends(get_db), user: User = Depends(require_permission("schedules.manage"))):
    return (db.query(ScheduledScan).filter(ScheduledScan.archived == archived)
            .order_by(ScheduledScan.created_at.desc()).all())


def _ip(request: Request) -> str | None:
    return request.client.host if request.client else None


# --- Lifecycle: bulk BEFORE the /{schedule_id} routes (see scans.py).
# No purge endpoint for schedules (contract). ---

@router.post("/schedules/bulk-archive")
def bulk_archive_schedules(payload: BulkIdsIn, request: Request, db: Session = Depends(get_db),
                           user: User = Depends(require_permission("schedules.manage"))):
    done, skipped = [], []
    for sid in payload.ids:
        s = db.query(ScheduledScan).filter(ScheduledScan.id == sid).first()
        if not s:
            skipped.append({"id": str(sid), "reason": "not found"})
            continue
        s.archived = True
        s.archived_at = datetime.utcnow()
        done.append(str(sid))
    db.commit()
    write_audit(db, action="schedules_bulk_archived", component="schedules",
                description=f"Bulk-archived {len(done)} schedule(s): {', '.join(done)}"
                            + (f" (skipped {len(skipped)})" if skipped else ""),
                user=user, ip_address=_ip(request))
    return {"archived": len(done), "ids": done, "skipped": skipped}


@router.post("/schedules/bulk-delete")
def bulk_delete_schedules(payload: BulkIdsIn, request: Request, db: Session = Depends(get_db),
                          user: User = Depends(require_permission("schedules.manage"))):
    done, skipped = [], []
    for sid in payload.ids:
        s = db.query(ScheduledScan).filter(ScheduledScan.id == sid).first()
        if not s:
            skipped.append({"id": str(sid), "reason": "not found"})
            continue
        db.delete(s)
        done.append(str(sid))
    db.commit()
    write_audit(db, action="schedules_bulk_deleted", component="schedules",
                description=f"Bulk-deleted {len(done)} schedule(s): {', '.join(done)}"
                            + (f" (skipped {len(skipped)})" if skipped else ""),
                user=user, ip_address=_ip(request))
    return {"deleted": len(done), "ids": done, "skipped": skipped}


@router.post("/schedules/{schedule_id}/archive", response_model=ScheduleOut)
def archive_schedule(schedule_id: uuid.UUID, request: Request, db: Session = Depends(get_db),
                     user: User = Depends(require_permission("schedules.manage"))):
    s = db.query(ScheduledScan).filter(ScheduledScan.id == schedule_id).first()
    if not s:
        raise HTTPException(status_code=404, detail="Schedule not found")
    s.archived = True
    s.archived_at = datetime.utcnow()
    db.commit()
    db.refresh(s)
    write_audit(db, action="schedule_archived", component="schedules",
                description=f"Schedule {s.id} archived", user=user, ip_address=_ip(request))
    return s


@router.post("/schedules/{schedule_id}/restore", response_model=ScheduleOut)
def restore_schedule(schedule_id: uuid.UUID, request: Request, db: Session = Depends(get_db),
                     user: User = Depends(require_permission("schedules.manage"))):
    s = db.query(ScheduledScan).filter(ScheduledScan.id == schedule_id).first()
    if not s:
        raise HTTPException(status_code=404, detail="Schedule not found")
    s.archived = False
    s.archived_at = None
    db.commit()
    db.refresh(s)
    write_audit(db, action="schedule_restored", component="schedules",
                description=f"Schedule {s.id} restored", user=user, ip_address=_ip(request))
    return s


@router.post("/schedules", response_model=ScheduleOut, status_code=201)
def create_schedule(payload: ScheduleIn, db: Session = Depends(get_db),
                    user: User = Depends(require_permission("schedules.manage"))):
    # Same scope rules as a scan, at creation time (blocked ranges
    # + host cap — public checks removed 2026-11-29). The stored
    # public_confirmed value is inert, kept for compatibility.
    try:
        validate_targets(payload.targets, user=user,
                         public_confirmed=payload.public_confirmed, db=db)
    except TargetValidationError as e:
        raise HTTPException(status_code=http_status_for(e), detail=str(e))
    s = ScheduledScan(**payload.model_dump(), created_by=user.id,
                      next_run=_next_run(payload.schedule_type, payload.interval_minutes,
                                         payload.cron_expression,
                                         run_time=payload.run_time,
                                         timezone=payload.timezone))
    db.add(s)
    db.commit()
    db.refresh(s)
    # Watchlist use (SCAN-INPUT 2026-11-28): a schedule built from
    # watchlist targets is audit-logged (count only). The targets are
    # snapshotted into the schedule at creation; a later watchlist
    # refresh does not retroactively change existing schedules, and
    # the scheduler/worker re-validates the stored targets at run time.
    try:
        from ...services.watchlist import watchlist_targets_in
        wl_used = watchlist_targets_in(list(payload.targets or []), db)
    except Exception:
        wl_used = []
    if wl_used:
        write_audit(db, action="schedule_created_watchlist",
                    component="schedules",
                    description=f"Schedule {s.id} uses {len(wl_used)} "
                                f"target(s) from the external watchlist",
                    user=user)
    return s


@router.get("/schedules/{schedule_id}", response_model=ScheduleOut)
def get_schedule(schedule_id: uuid.UUID, db: Session = Depends(get_db),
                 user: User = Depends(require_permission("schedules.manage"))):
    s = db.query(ScheduledScan).filter(ScheduledScan.id == schedule_id).first()
    if not s:
        raise HTTPException(status_code=404, detail="Schedule not found")
    return s


@router.put("/schedules/{schedule_id}", response_model=ScheduleOut)
def update_schedule(schedule_id: uuid.UUID, payload: ScheduleIn, db: Session = Depends(get_db),
                    user: User = Depends(require_permission("schedules.manage"))):
    s = db.query(ScheduledScan).filter(ScheduledScan.id == schedule_id).first()
    if not s:
        raise HTTPException(status_code=404, detail="Schedule not found")
    # Update re-validates the (possibly new) targets against the current
    # scope — previously an update skipped validation entirely.
    try:
        validate_targets(payload.targets, user=user,
                         public_confirmed=payload.public_confirmed, db=db)
    except TargetValidationError as e:
        raise HTTPException(status_code=http_status_for(e), detail=str(e))
    for k, v in payload.model_dump().items():
        setattr(s, k, v)
    s.next_run = _next_run(payload.schedule_type, payload.interval_minutes, payload.cron_expression,
                           run_time=payload.run_time, timezone=payload.timezone)
    db.commit()
    db.refresh(s)
    return s


@router.delete("/schedules/{schedule_id}")
def delete_schedule(schedule_id: uuid.UUID, request: Request, db: Session = Depends(get_db),
                    user: User = Depends(require_permission("schedules.manage"))):
    s = db.query(ScheduledScan).filter(ScheduledScan.id == schedule_id).first()
    if not s:
        raise HTTPException(status_code=404, detail="Schedule not found")
    db.delete(s)
    db.commit()
    write_audit(db, action="schedule_deleted", component="schedules",
                description=f"Schedule {s.id} deleted", user=user, ip_address=_ip(request))
    return {"status": "deleted", "id": str(schedule_id)}


@router.post("/schedules/{schedule_id}/run-now")
def run_now(schedule_id: uuid.UUID, request: Request, db: Session = Depends(get_db),
            user: User = Depends(require_permission("schedules.manage"))):
    s = db.query(ScheduledScan).filter(ScheduledScan.id == schedule_id).first()
    if not s:
        raise HTTPException(status_code=404, detail="Schedule not found")
    # Re-validate at dispatch time: a schedule whose scope later became
    # disallowed must fail here, loudly, not queue an out-of-scope scan.
    try:
        validate_targets(list(s.targets or []), user=user,
                         public_confirmed=bool(
                             getattr(s, "public_confirmed", False)),
                         db=db)
    except TargetValidationError as e:
        raise HTTPException(status_code=http_status_for(e), detail=str(e))
    try:
        from worker.celery_app import celery_app
        celery_app.send_task("worker.celery_app.run_scheduled_scan", args=[str(s.id)], queue="scans")
        queued = True
    except Exception:
        queued = False
    # Synchronous fallback: create the scan row so the run is not lost.
    # Seed discovery toggles (Alembic 0022): copied from the schedule,
    # OR-ed with the profile's toggles (same rule as
    # worker/tasks.py run_scheduled_scan).
    _seed = {f: bool(getattr(s, f, False)) for f in (
        "snmp_discovery", "cdp_discovery", "lldp_discovery", "wmi_discovery")}
    if s.profile_id is not None:
        _prof = db.query(ScanProfile).filter(ScanProfile.id == s.profile_id).first()
        if _prof is not None:
            for _f in _seed:
                _seed[_f] = _seed[_f] or bool(getattr(_prof, _f, False))
    scan = Scan(scan_type="standard", targets=s.targets, profile_id=s.profile_id,
                status="pending", stage="queued",
                snmp_discovery=_seed["snmp_discovery"],
                cdp_discovery=_seed["cdp_discovery"],
                lldp_discovery=_seed["lldp_discovery"],
                wmi_discovery=_seed["wmi_discovery"],
                public_confirmed=bool(getattr(s, "public_confirmed", False)),
                nuclei_full_mode=False, nuclei_full_confirmed=False,
                created_by=user.id)
    db.add(scan)
    s.last_run = datetime.utcnow()
    s.last_status = "queued"
    db.commit()
    db.refresh(scan)
    if queued:
        try:
            from worker.celery_app import celery_app
            celery_app.send_task("worker.celery_app.run_scan", args=[str(scan.id)], queue="scans")
        except Exception:
            pass
    return {"status": "queued", "scan_id": str(scan.id), "celery_queued": queued}


@router.get("/schedules/{schedule_id}/runs")
def schedule_runs(schedule_id: uuid.UUID, db: Session = Depends(get_db),
                  user: User = Depends(require_permission("schedules.manage"))):
    s = db.query(ScheduledScan).filter(ScheduledScan.id == schedule_id).first()
    if not s:
        raise HTTPException(status_code=404, detail="Schedule not found")
    # NB: do not filter `Scan.targets == s.targets` in SQL — Postgres has
    # no `json = json` operator (see scheduler/scheduler.py). Compare in
    # Python after a cheap status/profile pre-filter.
    # 1.21.0: a schedule is shared config, but its RUNS are scoped —
    # a non-superadmin sees only the runs they created (the worker
    # attributes scheduled runs to the schedule's created_by, and
    # run-now attributes to the presser).
    q = apply_owner_scope(db.query(Scan), Scan, db, user)
    if s.profile_id:
        q = q.filter(Scan.profile_id == s.profile_id)
    rows = [r for r in q.order_by(Scan.created_at.desc()).limit(200).all()
            if r.targets == s.targets][:50]
    attach_owner_usernames(db, rows)
    return [{"id": str(r.id), "status": r.status.value, "scan_type": r.scan_type,
             "hosts_discovered": r.hosts_discovered, "ports_found": r.ports_found,
             "created_by": str(r.created_by) if r.created_by else None,
             "owner_username": r.owner_username,
             "created_at": r.created_at.isoformat() if r.created_at else None} for r in rows]
