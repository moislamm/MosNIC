"""DB-driven schedule checker.

Celery Beat (in the scheduler container, same celery_app) fires
check_schedules every 60s; this function does the work: for each enabled
schedule whose next_run has passed, dispatch run_scheduled_scan (unless
an overlapping run exists and allow_overlap is False), then advance
next_run by schedule_type / cron_expression.
"""
from __future__ import annotations

import logging
from datetime import datetime, timedelta

logger = logging.getLogger("mosnic.scheduler")

_INTERVALS = {"hourly": timedelta(hours=1), "daily": timedelta(days=1),
              "weekly": timedelta(weeks=1), "monthly": timedelta(days=30)}


def _advance(sched, now: datetime) -> datetime | None:
    """Next run after `now` for a due schedule, or None if it must never
    fire again (schedule_type "once" — previously this fell through to
    now + 1 day, so a one-off schedule re-fired daily).

    Delegates to backend.app.services.schedule_time.next_run_for — the
    same function the API uses at creation — so a daily schedule with
    run_time "02:00" in Europe/London advances to 02:00 local the next
    day (UTC in winter, UTC+1 in summer), not to now + 24h. "once"
    WITH a run_time still returns None: it fired, it must not re-fire.
    Any invalid stored data (bad timezone/run_time) falls back to the
    pre-A2 +1 day so one bad row can never wedge the whole check."""
    st = sched.schedule_type.value if hasattr(sched.schedule_type, "value") else str(sched.schedule_type)
    if st == "once":
        return None
    try:
        from backend.app.services.schedule_time import next_run_for
        return next_run_for(
            st,
            run_time=getattr(sched, "run_time", None),
            timezone_name=getattr(sched, "timezone", None),
            interval_minutes=getattr(sched, "interval_minutes", None),
            cron_expression=getattr(sched, "cron_expression", None),
            from_dt=now)
    except Exception:
        logger.warning("Could not compute next run for schedule %s; retrying in 1 day",
                       sched.id, exc_info=True)
        return now + timedelta(days=1)


def check_due_schedules() -> dict:
    from backend.app.database import SessionLocal
    from backend.app.models import Scan, ScanStatus, ScheduledScan, User
    from backend.app.services.scope import enforce
    from scanner.nmap_runner import TargetValidationError
    from worker.celery_app import celery_app

    db = SessionLocal()
    now = datetime.utcnow()
    dispatched: list[str] = []
    skipped: list[str] = []
    try:
        due = db.query(ScheduledScan).filter(
            ScheduledScan.enabled == True,  # noqa: E712
            ScheduledScan.next_run.isnot(None),
            ScheduledScan.next_run <= now).all()
        for sched in due:
            if not sched.allow_overlap:
                # NB: NEVER compare the JSON `targets` column in SQL —
                # Postgres has no `json = json` operator, so
                # `Scan.targets == sched.targets` raises ProgrammingError
                # and kills the whole check (no schedule ever fired live;
                # found 2026-11-28, Pass 2). SQLite accepts it, which is
                # why the tests never caught it. Compare in Python.
                running = db.query(Scan).filter(
                    Scan.status.in_([ScanStatus.PENDING, ScanStatus.RUNNING])).all()
                if any(s.targets == sched.targets for s in running):
                    sched.last_status = "skipped_overlap"
                    sched.next_run = _advance(sched, now)
                    skipped.append(str(sched.id))
                    continue
            # Scope re-validation at run time (2026-11-28): a schedule
            # whose targets have gone out of scope (allowlist narrowed,
            # public toggle turned off) must FAIL LOUDLY — last_status
            # "failed" + a scheduled_scan_failed notification — never
            # silently skip and never dispatch an out-of-scope scan.
            # next_run still advances, so a temporarily-bad scope does
            # not retry every minute forever.
            try:
                creator = None
                if sched.created_by is not None:
                    creator = db.query(User).filter(
                        User.id == sched.created_by).first()
                enforce(list(sched.targets or []), user=creator,
                        public_confirmed=bool(
                            getattr(sched, "public_confirmed", False)),
                        db=db)
            except TargetValidationError as e:
                logger.warning("Scheduled scan %s (%s) failed scope "
                               "re-validation, not dispatching: %s",
                               sched.id, sched.name, e)
                sched.last_status = "failed"
                sched.next_run = _advance(sched, now)
                skipped.append(str(sched.id))
                try:
                    celery_app.send_task(
                        "worker.celery_app.send_notification",
                        args=["scheduled_scan_failed", {
                            "schedule_name": sched.name, "name": sched.name,
                            "targets": list(sched.targets or []),
                            "error": f"scope validation failed: {e}"}],
                        queue="notifications")
                except Exception:
                    logger.warning("Could not notify scheduled-scan failure for %s", sched.id)
                continue
            try:
                celery_app.send_task("worker.celery_app.run_scheduled_scan",
                                     args=[str(sched.id)], queue="scans")
            except Exception as e:
                logger.warning("Could not enqueue scheduled scan %s: %s", sched.id, e)
                sched.last_status = "failed"
                skipped.append(str(sched.id))
                # The run never started: tell the user via the
                # scheduled_scan_failed notification (best-effort; a
                # broker/notification failure must not break the check).
                try:
                    celery_app.send_task(
                        "worker.celery_app.send_notification",
                        args=["scheduled_scan_failed", {
                            "schedule_name": sched.name, "name": sched.name,
                            "targets": list(sched.targets or []),
                            "error": f"could not enqueue scan: {e}"}],
                        queue="notifications")
                except Exception:
                    logger.warning("Could not notify scheduled-scan failure for %s", sched.id)
                continue
            sched.last_status = "queued"
            sched.next_run = _advance(sched, now)
            dispatched.append(str(sched.id))
        db.commit()
    finally:
        db.close()
    return {"dispatched": dispatched, "skipped": skipped, "checked_at": now.isoformat()}
