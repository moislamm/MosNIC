"""Scheduled emailed reports (WS-C, Alembic 0013).

A ScheduledReport is a report type + tier + format emailed weekly
(weekday, ~08:00 UTC) or monthly (day of month, ~08:00 UTC) to a JSON
list of recipients. Generation reuses the existing report generator
(services.reports.generate_report_file, via a Report row + the options
sidecar, exactly as POST /reports does); email goes through the
existing mail service (services.mail.send_mail) with the generated
file attached.

SMTP-missing is an honest failure: send_mail raises SmtpNotConfigured,
the attempt is logged in report_deliveries with status "failed" and
the error, the schedule's last_status becomes "failed", and nothing
is ever reported as sent. A generation failure is logged the same way.
"""
from __future__ import annotations

import calendar
import logging
import os
from datetime import datetime, timedelta

from .mail import SmtpNotConfigured, send_mail

logger = logging.getLogger("mosnic.scheduled_reports")

SEND_HOUR_UTC = 8
MIME = {"pdf": "application/pdf", "csv": "text/csv"}


# --------------------------------------------------------------------------
# Due calculation (pure functions — unit-tested in tests/test_integrations.py)
# --------------------------------------------------------------------------

def _occurrence_for_day(year: int, month: int, day: int) -> datetime:
    """The 08:00 occurrence on ``day`` of (year, month), clamped to the
    month's last day (so day_of_month=31 fires on 30 Apr, 28/29 Feb)."""
    last = calendar.monthrange(year, month)[1]
    return datetime(year, month, min(day, last), SEND_HOUR_UTC)


def last_scheduled_occurrence(sched, now: datetime) -> datetime | None:
    """The most recent scheduled 08:00 occurrence at or before ``now``,
    or None when the schedule has never come due (e.g. a monthly report
    created mid-month whose day is still ahead)."""
    stype = getattr(sched, "schedule_type", None)
    if stype == "weekly":
        dow = getattr(sched, "day_of_week", None)
        if dow is None:
            return None
        # Days since the last occurrence of that weekday (0 if today).
        days_back = (now.weekday() - int(dow)) % 7
        candidate = datetime(now.year, now.month, now.day, SEND_HOUR_UTC) - timedelta(days=days_back)
        if candidate > now:
            candidate -= timedelta(weeks=1)
        return candidate
    if stype == "monthly":
        dom = getattr(sched, "day_of_month", None)
        if dom is None:
            return None
        candidate = _occurrence_for_day(now.year, now.month, int(dom))
        if candidate > now:
            prev_year, prev_month = (now.year, now.month - 1) if now.month > 1 else (now.year - 1, 12)
            candidate = _occurrence_for_day(prev_year, prev_month, int(dom))
        return candidate
    return None


def is_due(sched, now: datetime | None = None) -> bool:
    """True when the schedule is enabled, today's 08:00 occurrence has
    passed, and it has not run since that occurrence. Only TODAY's
    occurrence ever fires — a missed week/month is skipped, never
    caught up late, and a schedule created after today's 08:00 waits
    for its next occurrence — so a beat tick every 15 minutes sends at
    most once per week/month."""
    now = now or datetime.utcnow()
    if not getattr(sched, "enabled", False):
        return False
    occurrence = last_scheduled_occurrence(sched, now)
    if occurrence is None or occurrence > now:
        return False
    if occurrence.date() != now.date():
        return False
    created_at = getattr(sched, "created_at", None)
    if created_at is not None and occurrence < created_at:
        return False
    last_run = getattr(sched, "last_run", None)
    return last_run is None or last_run < occurrence


def check_due_scheduled_reports(db, now: datetime | None = None) -> list:
    """Enabled scheduled reports due at ``now`` (checked in Python, one
    row at a time — the due rule needs calendar maths no SQL filter
    expresses)."""
    from ..models import ScheduledReport

    now = now or datetime.utcnow()
    rows = db.query(ScheduledReport).filter(ScheduledReport.enabled == True).all()  # noqa: E712
    return [r for r in rows if is_due(r, now)]


# --------------------------------------------------------------------------
# Running one scheduled report (worker task + send-now share this)
# --------------------------------------------------------------------------

def run_scheduled_report(db, sched, *, mail_sender=None, report_generator=None) -> dict:
    """Generate the report and email it to the schedule's recipients.

    ``mail_sender`` / ``report_generator`` are injectable for tests;
    the defaults are the real mail service and the real report
    generator. Returns {"status": "sent"|"failed", "error": ...,
    "delivery_id": ..., "report_id": ...}. Never raises for a mail or
    generation failure — the failure is logged in report_deliveries
    and on the schedule instead, so the caller can report it honestly.
    """
    from ..models import Report, ReportDelivery, User
    from .reports import (ARP_TYPES, generate_report_file, resolve_engine_run,
                          write_report_options)
    from .user_settings import report_email_for

    mail_sender = mail_sender or send_mail
    recipients = list(getattr(sched, "recipients", None) or [])
    if not recipients:
        # No recipients stored (e.g. a schedule created before 0025
        # made them optional): fall back to the OWNER's per-user
        # report email, else the owner's account email — never to
        # another user's address, and never guessed. The scheduler
        # runs this without a caller, so the owner is resolved from
        # the schedule itself.
        owner = None
        if getattr(sched, "created_by", None) is not None:
            owner = db.query(User).filter(User.id == sched.created_by).first()
        fallback = report_email_for(db, owner) if owner is not None else ""
        recipients = [fallback] if fallback else []
    now = datetime.utcnow()
    delivery = ReportDelivery(scheduled_report_id=sched.id, sent_at=now,
                              status="failed", recipients=recipients)
    db.add(delivery)
    try:
        if not recipients:
            raise ValueError("Scheduled report has no recipients — no email was sent")
        # Engine scope (1.10.1): the schedule's engine run, re-resolved
        # at run time — a run deleted since the schedule was created
        # fails honestly (logged as failed) instead of generating
        # another run's content. For masscan/zmap the run id IS the
        # scan id, so the generated Report carries it as scan_id too.
        engine = getattr(sched, "engine", None)
        engine_run_id = getattr(sched, "engine_run_id", None)
        scan_id = None
        if engine:
            if not engine_run_id:
                raise ValueError(f"Scheduled report {sched.id} has engine "
                                 f"{engine!r} but no engine_run_id")
            engine_info = resolve_engine_run(db, engine, engine_run_id)
            if engine_info["scan"] is not None:
                scan_id = engine_info["scan"].id
        # Master scope (1.30.11, brief §7.1): "latest-master" — a
        # master-type schedule with master_run_id NULL generates
        # from the most recent completed master run at run time; a
        # set value pins one run. A pinned run that was deleted, or
        # no completed run at all, fails honestly (logged as failed)
        # instead of generating another run's content.
        master_run_id = getattr(sched, "master_run_id", None)
        if sched.report_type == "master":
            from ..models import MasterRun
            if master_run_id is not None:
                run = db.query(MasterRun).filter(MasterRun.id == master_run_id).first()
                if run is None:
                    raise ValueError(f"Scheduled report {sched.id} pins master run "
                                     f"{master_run_id}, which no longer exists")
                master_run_id = run.id
            else:
                latest = (db.query(MasterRun)
                          .filter(MasterRun.status == "completed")
                          .order_by(MasterRun.created_at.desc()).first())
                if latest is None:
                    raise ValueError(f"Scheduled report {sched.id} is a master "
                                     f"report with no completed master run to report on")
                master_run_id = latest.id
        report = Report(
            title=f"{sched.name} — {now.strftime('%Y-%m-%d')}",
            report_type=sched.report_type, format=(sched.format or "pdf").lower(),
            scan_id=scan_id, engine=engine, engine_run_id=engine_run_id,
            master_run_id=master_run_id,
            status="generating", created_by=sched.created_by)
        db.add(report)
        db.commit()
        db.refresh(report)
        # Sections: the schedule's own list wins; else the owner's
        # per-user report_default_sections; else the type+tier
        # defaults (the generator resolves None that way).
        sections = getattr(sched, "sections", None)
        if sections is None:
            owner = None
            if getattr(sched, "created_by", None) is not None:
                owner = db.query(User).filter(User.id == sched.created_by).first()
            if owner is not None:
                from .user_settings import get_user_setting
                import json as _json
                try:
                    sections = _json.loads(
                        get_user_setting(db, owner.id, "report_default_sections") or "[]")
                except ValueError:
                    sections = None
                if not sections:
                    sections = None
        write_report_options(report, {"tier": sched.tier,
                                      "scope": "engine" if engine else "all",
                                      "scan_id": scan_id,
                                      "engine": engine,
                                      "engine_run_id": engine_run_id,
                                      "master_run_id": str(master_run_id) if master_run_id else None,
                                      "sections": sections})
        generate = report_generator or generate_report_file
        path = generate(db, report)
        if not path or not os.path.exists(path):
            raise ValueError(f"Report generation produced no file for {report.id}")
        with open(path, "rb") as f:
            data = f.read()
        filename = os.path.basename(path)
        mime = MIME.get((sched.format or "pdf").lower(), "application/octet-stream")
        # ARP reports (1.16.0, brief §4.5): the email states the
        # "data as of" line so a recipient can tell how fresh the
        # data is. A schedule carries no ARP scope filters, so the
        # newest sync across all enabled sources is the report's
        # as-of — the same value the report header carries.
        as_of_line = ""
        if sched.report_type in ARP_TYPES:
            from ..models import ArpSource
            newest = (db.query(ArpSource.last_sync_at)
                      .filter(ArpSource.enabled == True)  # noqa: E712
                      .order_by(ArpSource.last_sync_at.desc()).first())
            newest = newest[0] if newest else None
            as_of_line = (
                f"Data as of {newest.isoformat()} (newest ARP sync)"
                if newest is not None else
                "Data as of — no ARP source has synced yet")
        elif sched.report_type == "patch":
            from .patch import patch_summary
            as_of_line = ("Data as of "
                          + (patch_summary(db)["advisories_as_of"]
                             or "— no advisories fetched yet"))
        mail_sender(
            to=recipients,
            subject=f"MosNIC scheduled report: {sched.name}",
            body_text=(
                f"MosNIC scheduled report: {sched.name}\n\n"
                f"Report type: {sched.report_type} ({sched.tier} tier)\n"
                f"Generated: {now.isoformat()} UTC\n"
                + (f"{as_of_line}\n" if as_of_line else "")
                + f"The report is attached as {filename}.\n"),
            db=db,
            attachments=[(filename, data, mime)],
        )
        delivery.status = "sent"
        delivery.report_id = report.id
        sched.last_run = now
        sched.last_status = "sent"
        db.commit()
        logger.info("Scheduled report %s sent to %d recipient(s)", sched.id, len(recipients))
        return {"status": "sent", "delivery_id": str(delivery.id),
                "report_id": str(report.id), "recipients": recipients}
    except SmtpNotConfigured as e:
        # SMTP unconfigured: honest failure, never claimed as sent.
        error = str(e)
        logger.warning("Scheduled report %s not sent (SMTP not configured): %s", sched.id, error)
    except Exception as e:
        error = str(e)
        logger.warning("Scheduled report %s failed: %s", sched.id, error, exc_info=True)
    try:
        delivery.status = "failed"
        delivery.error = error
        sched.last_run = now
        sched.last_status = "failed"
        db.commit()
    except Exception:
        db.rollback()
    return {"status": "failed", "error": error,
            "delivery_id": str(delivery.id), "recipients": recipients}
