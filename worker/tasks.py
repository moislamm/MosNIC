"""Celery tasks: run_scan, run_scheduled_scan, generate_report,
send_notification, check_schedules (used by Beat every 60s)."""
from __future__ import annotations

import logging
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .celery_app import celery_app

logger = logging.getLogger("mosnic.worker")


def _ensure_project_root() -> None:
    """Make sure the project root (/app in the images) is on sys.path.

    Celery pool workers do NOT reliably inherit the main process's
    sys.path (observed live: every lazy `backend.*` / `scanner.*` /
    `scheduler.*` import inside a task raised ModuleNotFoundError even
    though the main process imported them fine and a forked child kept
    the path). Every task therefore re-asserts the path at execution
    time, derived from this file's own location — it cannot be wrong.
    """
    root = str(Path(__file__).resolve().parents[1])
    if root not in sys.path:
        sys.path.insert(0, root)


_ensure_project_root()


@celery_app.task(name="worker.celery_app.run_scan", bind=True, max_retries=0)
def run_scan(self, scan_id: str):
    _ensure_project_root()
    from backend.app.database import SessionLocal
    from backend.app.models import Scan, ScanStatus
    from scanner.nmap_runner import run_scan as _run_scan
    try:
        result = _run_scan(scan_id)
    except Exception as e:
        logger.exception("Scan %s failed: %s", scan_id, e)
        db = SessionLocal()
        try:
            scan = db.query(Scan).filter(Scan.id == scan_id).first()
            if scan and scan.status not in (ScanStatus.CANCELLED, ScanStatus.COMPLETED):
                scan.status = ScanStatus.FAILED
                scan.stage = "failed"
                scan.error = str(e)
                scan.end_time = datetime.utcnow()
                if scan.start_time:
                    scan.elapsed_seconds = (scan.end_time - scan.start_time).total_seconds()
                db.commit()
                # A failed scan that belongs to a schedule (same targets,
                # schedule left "queued" by run_scheduled_scan) is a
                # scheduled_scan_failed event. No schedule_id lives on the
                # scan row (no migration for this), so the link is the
                # targets + queued status — compared in Python, never in
                # SQL (Postgres has no json = json operator).
                _notify_scheduled_scan_failed(db, scan, str(e))
                # 1.12.0 syslog / SIEM: a real scan_failed producer
                # (brief §1.2). Today only scheduled failures notify;
                # a plain failed scan notifies nobody — this also
                # fixes the dead scan_failed email path (the email
                # copy already exists in build_event_email).
                try:
                    send_notification.delay("scan_failed", {
                        "scan_id": str(scan.id),
                        "scan_url": f"/scans/{scan.id}",
                        "targets": scan.targets or [],
                        "status": "failed", "error": str(e)})
                except Exception as _e:
                    logger.warning("Could not notify scan failure for %s: %s",
                                   scan_id, _e)
        finally:
            db.close()
        raise
    # A cancelled run returns {"cancelled": True} from the runner: it
    # is NOT a completion — no scan_completed / vulnerability_found
    # notifications, and the scan row already says CANCELLED (the
    # runner set it when it noticed the flag; see
    # scanner/nmap_runner._finish_cancelled).
    if isinstance(result, dict) and result.get("cancelled"):
        return result
    try:
        _notify_scan_completed(scan_id, result or {})
    except Exception as e:
        logger.warning("Scan %s completed but notifications failed: %s", scan_id, e)
    return result


def _notify_scan_completed(scan_id: str, result: dict) -> None:
    """Enqueue scan_completed + vulnerability_found notifications for a
    finished scan. Best-effort: any enqueue/delivery problem is logged
    by the caller, never raised into the scan."""
    _ensure_project_root()
    import uuid as _uuid_mod
    from backend.app.database import SessionLocal
    from backend.app.models import Scan
    db = SessionLocal()
    try:
        # UUID(as_uuid=True) columns need a uuid.UUID object to bind:
        # a plain str raises StatementError ("'str' object has no
        # attribute 'hex'") on SQLite (Postgres/psycopg2 coerces it,
        # which is why this only showed up in local verification).
        try:
            scan_uuid = _uuid_mod.UUID(str(scan_id))
        except (ValueError, TypeError, AttributeError):
            logger.warning("Cannot notify scan %r: not a valid UUID", scan_id)
            return
        scan = db.query(Scan).filter(Scan.id == scan_uuid).first()
        if scan is None:
            return
        base = {"scan_id": str(scan.id), "targets": scan.targets or [],
                "status": "completed",
                "hosts": scan.hosts_discovered, "ports": scan.ports_found,
                "scan_url": f"/scans/{scan.id}"}
        # The runner's returned summary wins for the counters: the DB
        # row is the fallback, not the authority (a runner that reports
        # counts without persisting them yet must not produce a "0 hosts
        # found" notification for a scan that found hosts).
        for k in ("hosts", "ports", "new_hosts"):
            if isinstance(result, dict) and k in result:
                base[k] = result[k]
        send_notification.delay("scan_completed", base)
        # Critical/high Nuclei findings persisted for this scan: one
        # vulnerability_found email per finding. If the Nuclei stage has
        # not run (or its table is absent), this is a silent no-op.
        try:
            from backend.app.models import VulnerabilityFinding
            findings = db.query(VulnerabilityFinding).filter(
                VulnerabilityFinding.scan_id == scan.id,
                VulnerabilityFinding.severity.in_(["critical", "high"])).all()
        except Exception:
            findings = []
        for f in findings:
            send_notification.delay("vulnerability_found", {
                "scan_id": str(scan.id), "scan_url": f"/scans/{scan.id}",
                "host": f.host, "port": f.port, "name": f.name,
                "severity": f.severity, "template_id": f.template_id,
                "reference": f.reference, "description": f.description})
            # 1.12.0 syslog / SIEM: pentest_finding (brief §1.2) —
            # the same call site as the vulnerability_found fan-out,
            # for ZAP / Metasploit findings only. Webhooks already
            # list pentest_finding as a subscribable event; this is
            # its first producer.
            if getattr(f, "source", None) in ("zap", "metasploit"):
                try:
                    send_notification.delay("pentest_finding", {
                        "scan_id": str(scan.id), "scan_url": f"/scans/{scan.id}",
                        "host": f.host, "port": f.port, "name": f.name,
                        "severity": f.severity, "template_id": f.template_id,
                        "reference": f.reference, "description": f.description,
                        "source": f.source, "module": getattr(f, "module", None)})
                except Exception as _e:
                    logger.warning("Could not notify pentest finding for %s: %s",
                                   scan_id, _e)
    finally:
        db.close()


def _notify_scheduled_scan_failed(db, scan, error: str) -> None:
    """If a failed scan was queued by a schedule, mark that schedule
    failed and enqueue a scheduled_scan_failed notification. ``db`` is
    the caller's open session (already committed the FAILED status)."""
    try:
        from backend.app.models import ScheduledScan
        scheds = db.query(ScheduledScan).filter(
            ScheduledScan.last_status == "queued").all()
        for sched in scheds:
            if sched.targets == (scan.targets or []):
                sched.last_status = "failed"
                db.commit()
                send_notification.delay("scheduled_scan_failed", {
                    "schedule_name": sched.name, "name": sched.name,
                    "targets": sched.targets or [], "error": error})
                return
    except Exception as e:
        logger.warning("Could not notify scheduled-scan failure: %s", e)


@celery_app.task(name="worker.celery_app.run_scheduled_scan", bind=True, max_retries=0)
def run_scheduled_scan(self, schedule_id: str):
    _ensure_project_root()
    from backend.app.database import SessionLocal
    from backend.app.models import Scan, ScanStatus, ScheduledScan
    db = SessionLocal()
    sched_name: str | None = None
    sched_targets: list = []
    try:
        # UUID(as_uuid=True) columns need a uuid.UUID object to bind: a
        # plain str raises StatementError ("'str' object has no attribute
        # 'hex'") on SQLite (Postgres/psycopg2 coerces it, which is why
        # this only shows up in local verification — same pattern as
        # _notify_scan_completed below).
        import uuid as _uuid_mod
        try:
            sched_uuid = _uuid_mod.UUID(str(schedule_id))
        except (ValueError, TypeError, AttributeError):
            return {"status": "skipped", "reason": "invalid schedule id"}
        sched = db.query(ScheduledScan).filter(ScheduledScan.id == sched_uuid).first()
        if not sched or not sched.enabled:
            return {"status": "skipped", "reason": "schedule missing or disabled"}
        sched_name = sched.name
        sched_targets = list(sched.targets or [])
        # Scope re-validation at run time (2026-11-28): a schedule whose
        # targets have gone out of scope (allowlist narrowed, public
        # toggle off) must FAIL LOUDLY here — no scan row is created.
        # The outer except marks the schedule failed, notifies, and
        # re-raises, so the failure is visible, never a silent skip.
        try:
            from backend.app.models import User as _User
            from backend.app.services.scope import enforce as _enforce
            from scanner.nmap_runner import TargetValidationError as _TVE
            creator = None
            if sched.created_by is not None:
                creator = db.query(_User).filter(
                    _User.id == sched.created_by).first()
            _enforce(sched_targets, user=creator,
                     public_confirmed=bool(
                         getattr(sched, "public_confirmed", False)),
                     db=db)
        except _TVE as e:
            raise RuntimeError(
                f"Scheduled scan {sched.name!r} failed scope validation: {e}")
        if not sched.allow_overlap:
            # NB: NEVER compare the JSON `targets` column in SQL — Postgres
            # has no `json = json` operator (same bug as
            # scheduler/scheduler.py; found live 2026-11-28, Pass 2).
            # Compare in Python.
            running = db.query(Scan).filter(
                Scan.status.in_([ScanStatus.PENDING, ScanStatus.RUNNING])).all()
            if any(s.targets == sched.targets for s in running):
                sched.last_status = "skipped_overlap"
                db.commit()
                return {"status": "skipped", "reason": "overlapping run in progress"}
        # Seed discovery (Alembic 0022): the schedule's toggles are
        # copied onto the scan it creates, OR-ed with the profile's
        # toggles when the schedule uses a profile — either source
        # turning a protocol on turns it on for the run (a schedule
        # stores plain booleans, so "not set" cannot be told apart
        # from "off"; the profile is the only inheritance source).
        _seed = {f: bool(getattr(sched, f, False)) for f in (
            "snmp_discovery", "cdp_discovery", "lldp_discovery", "wmi_discovery")}
        if sched.profile_id is not None:
            from backend.app.models import ScanProfile as _Profile
            _prof = db.query(_Profile).filter(
                _Profile.id == sched.profile_id).first()
            if _prof is not None:
                for _f in _seed:
                    _seed[_f] = _seed[_f] or bool(getattr(_prof, _f, False))
        scan = Scan(scan_type="standard", targets=sched.targets, profile_id=sched.profile_id,
                    status=ScanStatus.PENDING, stage="queued",
                    snmp_discovery=_seed["snmp_discovery"],
                    cdp_discovery=_seed["cdp_discovery"],
                    lldp_discovery=_seed["lldp_discovery"],
                    wmi_discovery=_seed["wmi_discovery"],
                    public_confirmed=bool(getattr(sched, "public_confirmed", False)),
                    nuclei_full_mode=False, nuclei_full_confirmed=False,
                    created_by=sched.created_by)
        db.add(scan)
        sched.last_run = datetime.utcnow()
        sched.last_status = "queued"
        db.commit()
        scan_id = str(scan.id)
    except Exception as e:
        # The scheduled run could not even be created/queued: mark the
        # schedule failed and notify. A notification failure must not
        # mask the original error, so both are best-effort + re-raise.
        try:
            import uuid as _uuid_mod
            db.rollback()
            try:
                sched_uuid = _uuid_mod.UUID(str(schedule_id))
            except (ValueError, TypeError, AttributeError):
                sched_uuid = None
            sched = (db.query(ScheduledScan).filter(ScheduledScan.id == sched_uuid).first()
                     if sched_uuid is not None else None)
            if sched is not None:
                sched.last_status = "failed"
                db.commit()
            send_notification.delay("scheduled_scan_failed", {
                "schedule_name": sched_name or str(schedule_id),
                "name": sched_name or str(schedule_id),
                "targets": sched_targets, "error": str(e)})
        except Exception:
            logger.warning("Could not notify scheduled-scan failure for %s", schedule_id)
        raise
    finally:
        db.close()
    try:
        run_scan.delay(scan_id)
    except Exception as e:
        try:
            send_notification.delay("scheduled_scan_failed", {
                "schedule_name": sched_name or str(schedule_id),
                "name": sched_name or str(schedule_id),
                "targets": sched_targets, "error": f"could not enqueue scan: {e}"})
        except Exception:
            logger.warning("Could not notify scheduled-scan failure for %s", schedule_id)
        raise
    return {"status": "queued", "scan_id": scan_id}


@celery_app.task(name="worker.celery_app.generate_report", bind=True, max_retries=0)
def generate_report(self, report_id: str):
    _ensure_project_root()
    from backend.app.database import SessionLocal
    from backend.app.models import Report
    from backend.app.services.reports import generate_report_file
    db = SessionLocal()
    try:
        report = db.query(Report).filter(Report.id == report_id).first()
        if not report:
            return {"status": "not_found"}
        path = generate_report_file(db, report)
        return {"status": "completed", "path": path}
    except Exception as e:
        logger.exception("Report %s failed: %s", report_id, e)
        # 1.30.0 audit (worker flakiness §4.5): never re-query on the
        # failed session — a desynced connection leaves the commit
        # unreached and the transaction open (idle-in-transaction
        # backend holding back VACUUM). Mark failed on a FRESH
        # session, and skip the marking entirely when the failure is
        # itself a DB error.
        from sqlalchemy.exc import DBAPIError
        if not isinstance(e, DBAPIError):
            try:
                fresh = SessionLocal()
                try:
                    fresh_report = fresh.query(Report).filter(
                        Report.id == report_id).first()
                    if fresh_report:
                        fresh_report.status = "failed"
                        fresh.commit()
                finally:
                    fresh.close()
            except Exception:
                pass
        raise
    finally:
        db.close()


@celery_app.task(name="worker.celery_app.send_notification", bind=True, max_retries=3)
def send_notification(self, event: str, payload: dict):
    """Deliver a notification for an event to enabled settings.
    Webhook: real httpx POST. Telegram: real Bot API POST. Email: via
    the settings-backed SMTP service (services.mail) — when SMTP is not
    configured the email is logged as skipped, never faked as
    delivered. Delivery lives in backend.app.services.notifications so
    the API and the worker share one path; a delivery failure never
    raises out of the helper (it is logged per row)."""
    _ensure_project_root()
    from backend.app.database import SessionLocal
    from backend.app.services.notifications import deliver_event_notifications
    db = SessionLocal()
    try:
        result = deliver_event_notifications(db, event, payload or {})
        return {"status": "ok", **result}
    finally:
        db.close()


@celery_app.task(name="worker.celery_app.check_netbox_writeback_schedule",
                 bind=True, max_retries=0)
def check_netbox_writeback_schedule(self):
    """Beat every 60s (1.35.9): fire the saved NetBox write-back
    schedule once when due. OFF/dry-run-only by default; the
    service enforces the auto-apply gates, run lock, catch-up-once
    missed policy and audit. No retries — a failure waits for the
    next occurrence."""
    _ensure_project_root()
    from backend.app.database import SessionLocal
    from backend.app.services.netbox_writeback import (
        check_due_writeback_schedule)
    db = SessionLocal()
    try:
        return check_due_writeback_schedule(db)
    finally:
        db.close()


@celery_app.task(name="worker.celery_app.check_schedules", bind=True)
def check_schedules(self):
    """Beat calls this every 60s; the scheduler package contains the same
    logic as a standalone checker. Due schedules are dispatched, next_run
    is advanced, and overlapping runs are skipped unless allow_overlap."""
    _ensure_project_root()
    from scheduler.scheduler import check_due_schedules
    return check_due_schedules()


# --- 1.30.11 Master Scan (brief §1.2) -------------------------------------
# Orchestrator + beat poller. The orchestrator does NO engine work:
# it drives the first poller pass (which creates + enqueues the first
# stage through the service) and returns. The poller is the state
# machine and the authority — if the orchestrator dies, the next
# beat tick re-drives the run. Both are idempotent.

@celery_app.task(name="worker.celery_app.run_master_scan", bind=True, max_retries=0)
def run_master_scan(self, master_run_id: str):
    """Start one master scan: one poller pass over the run (creates
    + enqueues the first stage via the service) and return. Never
    blocks waiting for a stage."""
    _ensure_project_root()
    import uuid as _uuid_mod
    from backend.app.database import SessionLocal
    from backend.app.models import MasterRun
    from backend.app.services.master_scan import poll_master_run
    db = SessionLocal()
    try:
        try:
            rid = _uuid_mod.UUID(str(master_run_id))
        except (ValueError, TypeError, AttributeError):
            logger.warning("run_master_scan: invalid master run id %r", master_run_id)
            return {"status": "not_found"}
        run = db.query(MasterRun).filter(MasterRun.id == rid).first()
        if run is None:
            return {"status": "not_found"}
        if run.status in ("completed", "failed", "cancelled"):
            return {"status": run.status, "run_id": str(run.id)}
        return poll_master_run(db, run)
    finally:
        db.close()


@celery_app.task(name="worker.celery_app.check_master_scans", bind=True, max_retries=0)
def check_master_scans(self):
    """Beat calls this every 60s (1.30.11, brief §1.2): the master-scan
    state machine. For each pending/running master run it reconciles
    the current stage(s) (terminal run row -> copy counts, fire the
    next rule/stage, or finish the run; gone Celery task -> stage
    failed; nothing to do -> left alone). Idempotent per pass."""
    _ensure_project_root()
    from backend.app.database import SessionLocal
    from backend.app.services.master_scan import poll_master_runs
    db = SessionLocal()
    try:
        return poll_master_runs(db)
    finally:
        db.close()


@celery_app.task(name="worker.celery_app.poll_discovery", bind=True)
def poll_discovery(self):
    """Beat calls this every 60s (1.27.0, brief §2.9): due discovery
    schedules fire (a run of that method is created + enqueued on the
    scans queue, next_run_at advances), and a run of the same method
    already live skips the tick. The flow listener is not scheduled —
    it is started and stopped explicitly."""
    _ensure_project_root()
    from backend.app.database import SessionLocal
    from backend.app.services.discovery_schedules import (
        check_due_discovery_schedules)
    db = SessionLocal()
    try:
        return check_due_discovery_schedules(db)
    finally:
        db.close()


# --- WS-C (Alembic 0013): scheduled emailed reports + webhooks ---------

@celery_app.task(name="worker.celery_app.check_scheduled_reports", bind=True)
def check_scheduled_reports(self):
    """Beat calls this every 15 minutes; due scheduled reports (weekly
    on their weekday ~08:00, monthly on their day ~08:00) are dispatched
    to send_scheduled_report. A report that already ran for its current
    occurrence is not re-sent (see services.scheduled_reports.is_due)."""
    _ensure_project_root()
    from backend.app.database import SessionLocal
    from backend.app.services.scheduled_reports import check_due_scheduled_reports
    db = SessionLocal()
    try:
        due = check_due_scheduled_reports(db)
        dispatched = []
        for sched in due:
            try:
                send_scheduled_report.delay(str(sched.id))
                dispatched.append(str(sched.id))
            except Exception as e:
                logger.warning("Could not enqueue scheduled report %s: %s", sched.id, e)
        return {"dispatched": dispatched, "checked_at": datetime.utcnow().isoformat()}
    finally:
        db.close()


@celery_app.task(name="worker.celery_app.send_scheduled_report", bind=True, max_retries=0)
def send_scheduled_report(self, scheduled_report_id: str):
    """Generate + email one scheduled report. A mail/generation failure
    is logged as a failed delivery by the service (never claimed sent)
    and never raises out of this task."""
    _ensure_project_root()
    from backend.app.database import SessionLocal
    from backend.app.models import ScheduledReport
    from backend.app.services.scheduled_reports import run_scheduled_report
    db = SessionLocal()
    try:
        sched = db.query(ScheduledReport).filter(
            ScheduledReport.id == scheduled_report_id).first()
        if not sched:
            return {"status": "not_found"}
        if not sched.enabled:
            return {"status": "skipped", "reason": "disabled"}
        return run_scheduled_report(db, sched)
    finally:
        db.close()


@celery_app.task(name="worker.celery_app.deliver_syslog", bind=True, max_retries=3)
def deliver_syslog(self, destination_id: str, delivery_id: str, event: str,
                   payload: dict, channel: str = "events",
                   category: str | None = None, user: str | None = None,
                   src_ip: str | None = None, audit_severity: str | None = None):
    """Send one syslog message to one destination, retrying up to 3
    times with backoff (30s, 60s, 120s) on failure — mirroring
    deliver_webhook. Every attempt updates the SyslogDelivery row
    (written as `queued` by dispatch); a final failure is logged,
    not raised, so a dead SIEM never poisons the queue. A TLS
    certificate failure is recorded distinctly (tls_verify_failed)
    and is never retried with verification off — the task never
    silently downgrades to plaintext."""
    _ensure_project_root()
    import uuid as _uuid_mod
    from backend.app.database import SessionLocal
    from backend.app.models import SyslogDelivery, SyslogDestination
    from backend.app.services.syslog import deliver_to_destination
    db = SessionLocal()
    try:
        try:
            dest_uuid = _uuid_mod.UUID(str(destination_id))
            deliv_uuid = _uuid_mod.UUID(str(delivery_id))
        except (ValueError, TypeError, AttributeError):
            return {"status": "skipped", "reason": "invalid ids"}
        dest = db.query(SyslogDestination).filter(
            SyslogDestination.id == dest_uuid).first()
        delivery = db.query(SyslogDelivery).filter(
            SyslogDelivery.id == deliv_uuid).first()
        if delivery is None:
            return {"status": "skipped", "reason": "delivery row missing"}
        if dest is None or not dest.enabled:
            delivery.status = "failed"
            delivery.error = "destination deleted or disabled"
            delivery.updated_at = datetime.now(timezone.utc)
            db.commit()
            return {"status": "skipped",
                    "reason": "destination deleted or disabled"}
        attempt = (self.request.retries or 0) + 1
        result = deliver_to_destination(
            db, dest, event, payload or {}, channel=channel,
            category=category, user=user, src_ip=src_ip,
            audit_severity=audit_severity, delivery=delivery,
            attempt=attempt)
        if result["status"] != "sent":
            from backend.app.services.syslog import MAX_ATTEMPTS
            if attempt < MAX_ATTEMPTS:
                raise self.retry(countdown=30 * (2 ** (attempt - 1)),
                                 max_retries=MAX_ATTEMPTS - 1)
        return result
    finally:
        db.close()


@celery_app.task(name="worker.celery_app.deliver_webhook", bind=True, max_retries=3)
def deliver_webhook(self, webhook_id: str, event: str, payload: dict):
    """POST one signed webhook delivery, retrying up to 3 times with
    backoff (30s, 60s, 120s) on failure. Every attempt is logged in
    webhook_deliveries by the service; a final failure is logged, not
    raised, so a dead endpoint never poisons the queue."""
    _ensure_project_root()
    from backend.app.database import SessionLocal
    from backend.app.models import Webhook
    from backend.app.services.webhooks import MAX_ATTEMPTS, post_webhook
    db = SessionLocal()
    try:
        hook = db.query(Webhook).filter(Webhook.id == webhook_id).first()
        if not hook or not hook.enabled:
            return {"status": "skipped", "reason": "webhook missing or disabled"}
        attempt = (self.request.retries or 0) + 1
        result = post_webhook(db, hook, event, payload or {}, attempt=attempt)
        if result["status"] != "sent" and attempt < MAX_ATTEMPTS:
            raise self.retry(countdown=30 * (2 ** (attempt - 1)),
                             max_retries=MAX_ATTEMPTS - 1)
        return result
    finally:
        db.close()


# --- Safe upgrades (workstream 1) -------------------------------------------
# Orchestration only: the heavy work (snapshot script, rebuild, DB
# restore, alembic migrate/downgrade, health checks, automatic
# rollback) lives in the upgrader sidecar + scripts/ (see
# UPGRADER_CONTRACT.md). This task: cancel running scans safely,
# snapshot when none was given, hand off to the upgrader, poll its
# status, record the outcome in upgrade_history + the audit log, and
# notify. If the upgrader is unreachable the task FAILS LOUDLY
# (history failed + audit + notification) — it never pretends success.

_UPGRADE_POLL_SECONDS = 10
_UPGRADE_POLL_MAX = 180  # 10s x 180 = 30 minutes max per operation


def _history_log(db, history, line: str) -> None:
    """Append one timestamped line to a history row's log (bounded)."""
    from datetime import datetime as _dt
    stamp = _dt.utcnow().isoformat(timespec="seconds") + "Z"
    history.log = ((history.log or "") + f"\n[{stamp}] {line}")[-20000:]
    db.commit()


def _notify_upgrade(event: str, payload: dict) -> None:
    """Best-effort notification via the existing dispatcher
    (services/notifications.py — webhook/Telegram/email rows). A
    notification failure is logged, never raised into the upgrade."""
    try:
        send_notification.delay(event, payload or {})
    except Exception as e:
        logger.warning("upgrade notification %s failed to enqueue: %s", event, e)


def _cancel_running_scans(db) -> int:
    """Cancel pending/running scans safely before an upgrade/rollback:
    mark CANCELLED + stage 'cancelled' and stamp end_time. Deliberately
    does NOT kill the worker process mid-write (no SIGTERM here — the
    API cancel endpoint does that for interactive cancels; an upgrade
    must not interrupt a scan mid-write). Returns how many were
    cancelled. NOTE: a scan runner already mid-write will finish its
    current write and then see CANCELLED on its next status check."""
    from datetime import datetime as _dt
    from backend.app.models import Scan, ScanStatus
    running = db.query(Scan).filter(
        Scan.status.in_([ScanStatus.PENDING, ScanStatus.RUNNING])).all()
    for scan in running:
        scan.status = ScanStatus.CANCELLED
        scan.stage = "cancelled"
        scan.end_time = _dt.utcnow()
    if running:
        db.commit()
    return len(running)


def _poll_upgrader(token: str, operation_id: str, db, history, kind: str):
    """Poll GET /status/{operation_id} until a terminal state.
    Mirrors progress into the upgrade state machine + history log.
    Returns the final upgrader status dict. Terminal states
    (UPGRADER_CONTRACT.md §1): succeeded, failed, auto_rolled_back,
    failed-rollback."""
    import time as _time
    from backend.app.services.upgrader_client import get_operation_status
    from backend.app.services.upgrade_state import set_state
    terminal = ("succeeded", "failed", "auto_rolled_back", "failed-rollback")
    last_seen_lines = 0
    result = {}
    for _ in range(_UPGRADE_POLL_MAX):
        _time.sleep(_UPGRADE_POLL_SECONDS)
        try:
            result = get_operation_status(token=token, operation_id=operation_id)
        except Exception as e:
            _history_log(db, history, f"status poll failed (will retry): {e}")
            continue
        up_state = str(result.get("state") or "")
        step = str(result.get("step") or "")
        lines = result.get("log_lines") or []
        for line in lines[last_seen_lines:]:
            _history_log(db, history, f"upgrader[{step}]: {line}")
        last_seen_lines = len(lines)
        # Map the upgrader's step onto our state machine for the
        # /upgrades/status view: health checks and rollback get
        # their own states, everything else is "upgrading".
        if up_state in terminal:
            break
        if step.startswith("rollback") or "rollback" in step:
            ui_state = "rolling_back"
        elif step in ("health_checks", "health_check"):
            ui_state = "health_checking"
        else:
            ui_state = "upgrading"
        try:
            set_state(ui_state, step=step or None, operation_id=operation_id,
                      log=f"upgrader step: {step}" if step else None)
        except Exception:
            pass  # state-store hiccups must not kill the poll loop
    else:
        result = {"state": "failed", "error": "timed out waiting for the upgrader"}
    return result


def _finish_history(db, history, *, status: str, error: str | None = None) -> None:
    from datetime import datetime as _dt
    history.status = status
    history.finished_at = _dt.utcnow()
    if error:
        history.error = error
    db.commit()


@celery_app.task(name="worker.celery_app.run_upgrade", bind=True, max_retries=0)
def run_upgrade(self, operation_id: str, history_id: str, target_version: str,
                bundle_path: str, snapshot_id: str | None, token: str):
    """Upgrade orchestration: (1) cancel running scans safely,
    (2) create a snapshot when none was given, (3) hand off to the
    upgrader sidecar, (4) poll until terminal, (5) record the outcome
    + notify. On failure the upgrader performs the automatic rollback
    itself (contract §3/§4); this task then records auto_rolled_back
    and notifies. Returns a small result dict (never raises for an
    upgrade failure — the failure is recorded, not retried)."""
    _ensure_project_root()
    import uuid as _uuid_mod
    from datetime import datetime as _dt
    from backend.app.database import SessionLocal
    from backend.app.models import UpgradeHistory
    from backend.app.services.audit import write_audit
    from backend.app.services.upgrade_state import set_state
    from backend.app.services.upgrader_client import (
        UpgraderError, UpgraderUnreachable, start_upgrade)
    from backend.app.version import get_app_version
    db = SessionLocal()
    try:
        history = db.query(UpgradeHistory).filter(
            UpgradeHistory.id == _uuid_mod.UUID(history_id)).first()
        if history is None:
            logger.error("run_upgrade %s: history row %s missing", operation_id, history_id)
            return {"status": "failed", "error": "history row missing"}
        current_version = get_app_version()
        base_payload = {"operation_id": operation_id, "from_version": current_version,
                        "to_version": target_version, "bundle_path": bundle_path}
        try:
            set_state("upgrading", step="cancel_scans", operation_id=operation_id,
                      target_version=target_version, log="upgrade started")
            # (1) Running scans: cancel/pause safely, record the count.
            cancelled = _cancel_running_scans(db)
            _history_log(db, history, f"cancelled {cancelled} running scan(s) before upgrade")
            # (2) Snapshot first when none was given.
            if not snapshot_id:
                set_state("snapshotting", step="snapshot", operation_id=operation_id,
                          target_version=target_version, log="creating pre-upgrade snapshot")
                from backend.app.models import User
                from backend.app.services.snapshots import create_snapshot
                initiator = None
                if history.initiated_by:
                    initiator = db.query(User).filter(User.id == history.initiated_by).first()
                # Pass 2 (2026-11-28): create_snapshot was never
                # imported here (NameError on every upgrade without a
                # snapshot_id), and the caller's token must be passed
                # so the snapshot routes through the upgrader sidecar
                # — the worker container has no project-dir mount and
                # no pg_dump (UPGRADER_CONTRACT.md §11.3).
                snap = create_snapshot(db, created_by=initiator, label=f"pre-upgrade {target_version}", token=token)
                snapshot_id = snap.name
                history.snapshot_id = snap.id
                db.commit()
                _history_log(db, history, f"snapshot {snapshot_id} created (verified={snap.verified})")
            set_state("upgrading", step="handoff", operation_id=operation_id,
                      target_version=target_version, log=f"handing off to upgrader (snapshot {snapshot_id})")
            # (3) Hand off to the upgrader sidecar.
            try:
                start_upgrade(token=token, bundle_path=bundle_path,
                              target_version=target_version, snapshot_id=snapshot_id,
                              operation_id=operation_id)
            except UpgraderUnreachable as e:
                msg = f"upgrader unreachable — upgrade NOT started: {e}"
                _history_log(db, history, msg)
                _finish_history(db, history, status="failed", error=msg)
                set_state("failed", step="handoff", operation_id=operation_id,
                          target_version=target_version, log=msg)
                write_audit(db, action="upgrade_failed", component="upgrades",
                            description=f"Upgrade {current_version} -> {target_version} failed: upgrader unreachable",
                            severity="error")
                _notify_upgrade("upgrade_failed", {**base_payload, "error": msg,
                                                   "snapshot_id": snapshot_id})
                return {"status": "failed", "error": msg}
            except UpgraderError as e:
                msg = f"upgrader refused the upgrade: {e}"
                _history_log(db, history, msg)
                _finish_history(db, history, status="failed", error=msg)
                set_state("failed", step="handoff", operation_id=operation_id,
                          target_version=target_version, log=msg)
                write_audit(db, action="upgrade_failed", component="upgrades",
                            description=f"Upgrade {current_version} -> {target_version} refused by upgrader: {e}",
                            severity="error")
                _notify_upgrade("upgrade_failed", {**base_payload, "error": msg,
                                                   "snapshot_id": snapshot_id})
                return {"status": "failed", "error": msg}
            # (4) Poll until terminal.
            final = _poll_upgrader(token, operation_id, db, history, "upgrade")
            up_state = str(final.get("state") or "failed")
            up_error = str(final.get("error") or "")
            if up_state == "succeeded":
                _finish_history(db, history, status="succeeded")
                set_state("done", step="done", operation_id=operation_id,
                          target_version=target_version, log="upgrade succeeded")
                write_audit(db, action="upgrade_succeeded", component="upgrades",
                            description=f"Upgrade {current_version} -> {target_version} succeeded "
                                        f"(operation {operation_id}, snapshot {snapshot_id})")
                _notify_upgrade("upgrade_succeeded", {**base_payload, "snapshot_id": snapshot_id})
                return {"status": "succeeded", "operation_id": operation_id}
            if up_state == "auto_rolled_back":
                msg = f"upgrade failed and was automatically rolled back: {up_error}"
                _history_log(db, history, msg)
                _finish_history(db, history, status="auto_rolled_back", error=up_error or msg)
                set_state("failed", step="rolling_back", operation_id=operation_id,
                          target_version=target_version, log=msg)
                write_audit(db, action="upgrade_rolled_back", component="upgrades",
                            description=f"Upgrade {current_version} -> {target_version} failed; "
                                        f"automatically rolled back to snapshot {snapshot_id}",
                            severity="error")
                _notify_upgrade("upgrade_rolled_back", {**base_payload, "error": up_error,
                                                        "snapshot_id": snapshot_id})
                return {"status": "auto_rolled_back", "error": up_error}
            msg = f"upgrade failed: {up_error or up_state}"
            _history_log(db, history, msg)
            _finish_history(db, history, status="failed", error=up_error or msg)
            set_state("failed", step="failed", operation_id=operation_id,
                      target_version=target_version, log=msg)
            write_audit(db, action="upgrade_failed", component="upgrades",
                        description=f"Upgrade {current_version} -> {target_version} failed: {up_error or up_state}",
                        severity="error")
            _notify_upgrade("upgrade_failed", {**base_payload, "error": up_error or up_state,
                                               "snapshot_id": snapshot_id})
            return {"status": "failed", "error": up_error or up_state}
        except Exception as e:
            # Anything unexpected inside orchestration: record failed
            # loudly, never pretend success, never retry blindly.
            msg = f"upgrade orchestration error: {e}"
            logger.exception("run_upgrade %s failed: %s", operation_id, e)
            try:
                _history_log(db, history, msg)
                _finish_history(db, history, status="failed", error=msg)
                set_state("failed", operation_id=operation_id,
                          target_version=target_version, log=msg)
                write_audit(db, action="upgrade_failed", component="upgrades",
                            description=f"Upgrade {current_version} -> {target_version} failed: {e}",
                            severity="error")
                _notify_upgrade("upgrade_failed", {**base_payload, "error": msg,
                                                   "snapshot_id": snapshot_id})
            except Exception:
                pass
            return {"status": "failed", "error": msg}
    finally:
        db.close()


@celery_app.task(name="worker.celery_app.run_rollback", bind=True, max_retries=0)
def run_rollback(self, operation_id: str, history_id: str, snapshot_id: str, token: str):
    """Rollback orchestration: cancel running scans safely, hand off
    to the upgrader (DB restore from the snapshot's db.sql + alembic
    downgrade to its recorded revision + image tags from its manifest
    + restart + health checks — contract §4), poll until terminal,
    record the outcome + notify. A failed rollback reports
    failed-rollback and does NOT loop — a human must intervene with
    scripts/restore.sh / the snapshot archive (contract §4 step 6)."""
    _ensure_project_root()
    import uuid as _uuid_mod
    from backend.app.database import SessionLocal
    from backend.app.models import UpgradeHistory
    from backend.app.services.audit import write_audit
    from backend.app.services.upgrade_state import set_state
    from backend.app.services.upgrader_client import (
        UpgraderError, UpgraderUnreachable, start_rollback)
    from backend.app.version import get_app_version
    db = SessionLocal()
    try:
        history = db.query(UpgradeHistory).filter(
            UpgradeHistory.id == _uuid_mod.UUID(history_id)).first()
        if history is None:
            logger.error("run_rollback %s: history row %s missing", operation_id, history_id)
            return {"status": "failed", "error": "history row missing"}
        current_version = get_app_version()
        base_payload = {"operation_id": operation_id, "from_version": current_version,
                        "snapshot_id": snapshot_id}
        try:
            set_state("rolling_back", step="cancel_scans", operation_id=operation_id,
                      target_version=history.to_version, log="rollback started")
            cancelled = _cancel_running_scans(db)
            _history_log(db, history, f"cancelled {cancelled} running scan(s) before rollback")
            try:
                start_rollback(token=token, snapshot_id=snapshot_id, operation_id=operation_id)
            except (UpgraderUnreachable, UpgraderError) as e:
                msg = f"upgrader could not start the rollback: {e}"
                _history_log(db, history, msg)
                _finish_history(db, history, status="failed", error=msg)
                set_state("failed", step="handoff", operation_id=operation_id,
                          target_version=history.to_version, log=msg)
                write_audit(db, action="rollback_failed", component="upgrades",
                            description=f"Rollback to snapshot {snapshot_id} failed: {e}",
                            severity="error")
                _notify_upgrade("upgrade_failed", {**base_payload, "error": msg})
                return {"status": "failed", "error": msg}
            final = _poll_upgrader(token, operation_id, db, history, "rollback")
            up_state = str(final.get("state") or "failed")
            up_error = str(final.get("error") or "")
            if up_state == "succeeded":
                _finish_history(db, history, status="rolled_back")
                set_state("done", step="done", operation_id=operation_id,
                          target_version=history.to_version, log="rollback succeeded")
                write_audit(db, action="rollback_succeeded", component="upgrades",
                            description=f"Rollback to snapshot {snapshot_id} succeeded "
                                        f"(operation {operation_id})")
                _notify_upgrade("upgrade_rolled_back", {**base_payload,
                                                        "to_version": history.to_version})
                return {"status": "rolled_back", "operation_id": operation_id}
            msg = f"rollback failed ({up_state}): {up_error or 'see upgrader log'}"
            _history_log(db, history, msg)
            _finish_history(db, history, status="failed", error=msg)
            set_state("failed", step="failed", operation_id=operation_id,
                      target_version=history.to_version, log=msg)
            write_audit(db, action="rollback_failed", component="upgrades",
                        description=f"Rollback to snapshot {snapshot_id} failed ({up_state}): {up_error}",
                        severity="error")
            _notify_upgrade("upgrade_failed", {**base_payload, "error": msg})
            return {"status": "failed", "error": msg}
        except Exception as e:
            msg = f"rollback orchestration error: {e}"
            logger.exception("run_rollback %s failed: %s", operation_id, e)
            try:
                _history_log(db, history, msg)
                _finish_history(db, history, status="failed", error=msg)
                set_state("failed", operation_id=operation_id,
                          target_version=history.to_version, log=msg)
                write_audit(db, action="rollback_failed", component="upgrades",
                            description=f"Rollback to snapshot {snapshot_id} failed: {e}",
                            severity="error")
                _notify_upgrade("upgrade_failed", {**base_payload, "error": msg})
            except Exception:
                pass
            return {"status": "failed", "error": msg}
    finally:
        db.close()


# ---------------------------------------------------------------------------
# Vulnerability-data updater (1.7.0) — see
# backend/app/services/vuln_updates.py for the full design.
# ---------------------------------------------------------------------------

@celery_app.task(name="worker.celery_app.refresh_nuclei_templates",
                 bind=True, max_retries=0)
def refresh_nuclei_templates(self):
    """Refresh Nuclei templates in place in the volume. Routed to the
    ``scans`` queue so this executes INSIDE the scanner container —
    the only container with the nuclei binary and the templates
    volume mounted. Success is judged by templates on disk, never by
    the exit code. Never wipes the volume on failure."""
    _ensure_project_root()
    from backend.app.services.vuln_updates import refresh_nuclei_templates as _refresh
    try:
        return _refresh()
    except Exception as e:
        logger.exception("Nuclei template refresh failed: %s", e)
        return {"status": "failed", "error": str(e)[:500]}


@celery_app.task(name="worker.celery_app.refresh_vuln_data",
                 bind=True, max_retries=0)
def refresh_vuln_data(self, *, trigger: str = "nightly",
                      username: str | None = None):
    """Nightly (Beat 03:00) or manual vulnerability-data refresh:
    Nuclei templates (via the scans queue), Metasploit reload +
    version check (msfrpc), CISA KEV feed, CVE/CVSS cache warming.
    NEVER runs while a scan is RUNNING — the service defers instead
    (audit-logged). One step failing never blocks the others."""
    _ensure_project_root()
    from backend.app.database import SessionLocal
    from backend.app.services.vuln_updates import is_running, run_refresh
    db = SessionLocal()
    try:
        if is_running(db):
            return {"status": "already_running",
                    "error": "a vulnerability-data update is already in progress"}
        return run_refresh(db, trigger=trigger, username=username)
    finally:
        db.close()


@celery_app.task(name="worker.celery_app.refresh_geo_data",
                 bind=True, max_retries=0)
def refresh_geo_data(self, *, trigger: str = "monthly",
                     username: str | None = None):
    """Monthly (Beat, 5th 04:00), manual (Updates page) or
    auto-download-if-missing (backend startup) DB-IP Lite location
    data refresh (1.30.14). Keyless HTTPS; the service downloads and
    validates all three editions before renaming any into place, so
    a failure keeps the previous edition. Never raises — the outcome
    dict and the geo status file carry the result."""
    _ensure_project_root()
    from backend.app.services.geo import download_geo_databases
    try:
        return download_geo_databases(trigger=trigger)
    except Exception as e:  # pragma: no cover — belt and braces
        logger.exception("Geo data refresh failed: %s", e)
        return {"status": "failed", "error": str(e)[:500]}


@celery_app.task(name="worker.celery_app.collect_config_drift",
                 bind=True, max_retries=0)
def collect_config_drift(self, *, run_id: str | None = None,
                         device_id: str | None = None,
                         triggered_by: str = "beat",
                         username: str | None = None):
    """Nightly (Beat 03:30) or manual config collection (1.29.0).

    The beat calls this with no run_id (the service starts the run
    inline — the already-running guard returns the running run).
    The manual API creates the run row synchronously (so the response
    can return the run id) and enqueues this task with run_id; the
    task executes that row. Routed to the ``reports`` queue (light
    I/O, must never occupy a scan slot — the ARP-sync routing).
    A collection failure for one device never stops the others and
    never raises out of this task — failures live on findings and
    the run row.
    """
    _ensure_project_root()
    from backend.app.database import SessionLocal
    from backend.app.models import ConfigDriftRun, User
    from backend.app.services import config_drift as drift_svc
    db = SessionLocal()
    try:
        if run_id:
            run = db.query(ConfigDriftRun).filter(ConfigDriftRun.id == run_id).first()
            if run is None:
                return {"status": "failed", "error": f"run {run_id} not found"}
            if run.status != "running":
                return {"status": run.status, "run_id": run_id}
            return drift_svc.execute_run(db, run)
        user = None
        if username:
            user = db.query(User).filter(User.username == username).first()
        import uuid as _uuid
        did = None
        if device_id:
            try:
                did = _uuid.UUID(str(device_id))
            except ValueError:
                return {"status": "failed", "error": f"bad device_id: {device_id}"}
        return drift_svc.run_nightly_collection(
            db, triggered_by=triggered_by, device_id=did, user=user)
    finally:
        db.close()


@celery_app.task(name="worker.celery_app.check_msf_image_update",
                 bind=True, max_retries=0)
def check_msf_image_update(self, *, token: str, trigger: str = "manual-msf-check",
                           username: str | None = None):
    """Manual Metasploit image check (POST /vuln-updates/msf-check):
    the same maybe_update_msf_image path the nightly run uses —
    check Docker Hub for a newer tag and, when one exists and no
    scan is RUNNING, update via the upgrader (contract §12). The
    caller's JWT arrives as a task parameter (never logged); it is
    the token the upgrader call authenticates with. Defers
    (audit-logged) while a scan is RUNNING. Returns the outcome
    dict; the outcome is also merged into the stored last-run blob
    so GET /vuln-updates/status surfaces it as msf_last_check."""
    _ensure_project_root()
    from backend.app.database import SessionLocal
    from backend.app.services.vuln_updates import maybe_update_msf_image
    db = SessionLocal()
    try:
        return maybe_update_msf_image(db, token=token, trigger=trigger,
                                      username=username)
    finally:
        db.close()


# ---------------------------------------------------------------------
# 1.10.0 engine tasks (backend/app/engines.py registry).
#
# Table-engines (harvester/amass/whatweb/nikto/gobuster/ffuf/snmp)
# run on their own run+results tables; masscan/zmap run on scans
# rows. All runners return a dict on success; a failure result is
# returned as a dict too — but the row is already FAILED by the
# runner, so the task raises RuntimeError (mirroring run_scan's
# exception handling) to keep the Celery outcome honest.
# A cancelled run returns {"cancelled": True}: the task returns
# as-is — no notifications.
# ---------------------------------------------------------------------
import importlib as _importlib  # noqa: E402

_ENGINE_RUNNER_FN = {
    "harvester": ("scanner.harvester_runner", "run_harvester_run"),
    "amass": ("scanner.amass_runner", "run_amass_run"),
    "whatweb": ("scanner.whatweb_runner", "run_whatweb_run"),
    "nikto": ("scanner.nikto_runner", "run_nikto_run"),
    "gobuster": ("scanner.gobuster_runner", "run_gobuster_run"),
    "ffuf": ("scanner.ffuf_runner", "run_ffuf_run"),
    "snmp": ("scanner.snmp_runner", "run_snmp_run"),
    # 1.27.0 Deep Discovery (brief §2): neighbours / WMI / sweep /
    # zeroconf / banner / firewall runners. The flow listener is a
    # session, not a run — it has its own task (run_flow_listener).
    "neighbours": ("scanner.neighbours_runner", "run_neighbours_run"),
    "wmi": ("scanner.wmi_runner", "run_wmi_run"),
    "sweep": ("scanner.sweep_runner", "run_sweep_run"),
    "zeroconf": ("scanner.zeroconf_runner", "run_zeroconf_run"),
    "banner": ("scanner.banner_runner", "run_banner_run"),
    "firewall": ("scanner.firewall_runner", "run_firewall_run"),
    # 1.28.0 authenticated deep scan: the SSH collector.
    "ssh": ("scanner.ssh_runner", "run_ssh_run"),
    # 1.14.0 engine pack.
    "prowler": ("scanner.prowler_runner", "run_prowler_run"),
    "massdns": ("scanner.massdns_runner", "run_massdns_run"),
    "subfinder": ("scanner.subfinder_runner", "run_subfinder_run"),
    # 1.32.0 NetExec: NOT run via run_engine_run (its runner
    # contract is run_netexec(run_id, target, options, credential)
    # — see the run_netexec task below). Listed so engine->runner
    # inventories stay complete.
    "netexec": ("scanner.netexec_runner", "run_netexec"),
    # 1.33.0 BloodHound: own task below (credential transient).
    "bloodhound": ("scanner.bloodhound_runner", "run_bloodhound"),
    "traceroute": ("scanner.traceroute_runner", "run_traceroute_run"),
}

_ENGINE_SCAN_RUNNER_FN = {
    "masscan": ("scanner.masscan_runner", "run_masscan_scan"),
    "zmap": ("scanner.zmap_runner", "run_zmap_scan"),
}


def _notify_engine_run(engine: str, run_id: str, *, status: str,
                       result: dict | None = None, error: str | None = None) -> None:
    """Enqueue engine_run_completed / engine_run_failed (1.12.0 syslog
    / SIEM, brief §1.2). Best-effort: a notification failure is logged
    by the caller, never raised into the engine run. The payload
    carries what the run row already has (target, counts, duration)
    — nothing is invented."""
    try:
        from backend.app.database import SessionLocal
        from backend.app.models import engine_run_model
        db = SessionLocal()
        try:
            payload: dict = {
                "engine": engine, "run_id": str(run_id), "status": status,
            }
            run = None
            try:
                model = engine_run_model(engine)
                import uuid as _uuid_mod
                run = db.query(model).filter(
                    model.id == _uuid_mod.UUID(str(run_id))).first()
            except Exception:
                run = None
            if run is None:
                # Scan-table engines (masscan/zmap): the "run" is a
                # scans row, and run_id IS the scan id.
                try:
                    from backend.app.models import Scan
                    import uuid as _uuid_mod
                    scan = db.query(Scan).filter(
                        Scan.id == _uuid_mod.UUID(str(run_id))).first()
                    if scan is not None:
                        if scan.targets:
                            payload_targets = list(scan.targets)
                            payload["targets"] = payload_targets
                            payload["target"] = payload_targets[0]
                        if getattr(scan, "elapsed_seconds", None) is not None:
                            payload["duration_s"] = scan.elapsed_seconds
                        if scan.hosts_discovered is not None:
                            payload["hosts"] = scan.hosts_discovered
                        if scan.ports_found is not None:
                            payload["ports"] = scan.ports_found
                        payload["scan_id"] = str(scan.id)
                        payload["scan_url"] = f"/scans/{scan.id}"
                except Exception:
                    pass
            if run is not None:
                if getattr(run, "target", None):
                    payload["target"] = run.target
                    payload["targets"] = [run.target]
                if getattr(run, "elapsed_seconds", None) is not None:
                    payload["duration_s"] = run.elapsed_seconds
                for key in ("hosts_found", "results_count", "emails_found",
                            "ips_found"):
                    value = getattr(run, key, None)
                    if value is not None:
                        payload[key] = value
            if isinstance(result, dict):
                for key in ("hosts", "ports", "results", "emails", "ips"):
                    if key in result:
                        payload[key] = result[key]
            if error:
                payload["error"] = str(error)
            event = ("engine_run_completed" if status == "completed"
                     else "engine_run_failed")
            send_notification.delay(event, payload)
        finally:
            db.close()
    except Exception as e:
        logger.warning("Could not notify engine run %s %s: %s", engine, run_id, e)


def run_engine_run(engine: str, run_id: str, secrets: dict | None = None) -> dict:
    """Generic table-engine task body: import the engine's runner
    module and run it. `secrets` (e.g. SNMP communities, Amass API
    keys) travel only as a transient Celery task argument — they are
    never stored on the run row or logged."""
    _ensure_project_root()
    module_name, fn_name = _ENGINE_RUNNER_FN[engine]
    module = _importlib.import_module(module_name)
    fn = getattr(module, fn_name)
    try:
        result = fn(run_id, secrets=secrets or {})
    except Exception as e:
        logger.exception("%s run %s failed: %s", engine, run_id, e)
        _notify_engine_run(engine, run_id, status="failed", error=str(e))
        raise
    if isinstance(result, dict) and result.get("cancelled"):
        return result
    if isinstance(result, dict) and result.get("status") in ("failed", "FAILED"):
        _notify_engine_run(engine, run_id, status="failed",
                           error=result.get("error") or f"{engine} run failed")
        raise RuntimeError(result.get("error") or f"{engine} run failed")
    _notify_engine_run(engine, run_id, status="completed", result=result or {})
    return result or {}


def run_scan_engine(engine: str, scan_id: str) -> dict:
    """Generic scan-table-engine task body (masscan/zmap): run the
    engine's scan runner on the scans row."""
    _ensure_project_root()
    module_name, fn_name = _ENGINE_SCAN_RUNNER_FN[engine]
    module = _importlib.import_module(module_name)
    fn = getattr(module, fn_name)
    try:
        result = fn(scan_id)
    except Exception as e:
        logger.exception("%s scan %s failed: %s", engine, scan_id, e)
        _notify_engine_run(engine, scan_id, status="failed", error=str(e))
        raise
    if isinstance(result, dict) and result.get("cancelled"):
        return result
    if isinstance(result, dict) and result.get("status") in ("failed", "FAILED"):
        _notify_engine_run(engine, scan_id, status="failed",
                           error=result.get("error") or f"{engine} scan failed")
        raise RuntimeError(result.get("error") or f"{engine} scan failed")
    _notify_engine_run(engine, scan_id, status="completed", result=result or {})
    return result or {}


@celery_app.task(name="worker.celery_app.run_harvester", bind=True, max_retries=0)
def run_harvester(self, run_id: str, secrets: dict | None = None):
    return run_engine_run("harvester", run_id, secrets=secrets)


@celery_app.task(name="worker.celery_app.run_amass", bind=True, max_retries=0)
def run_amass(self, run_id: str, secrets: dict | None = None):
    return run_engine_run("amass", run_id, secrets=secrets)


@celery_app.task(name="worker.celery_app.run_whatweb", bind=True, max_retries=0)
def run_whatweb(self, run_id: str):
    return run_engine_run("whatweb", run_id)


@celery_app.task(name="worker.celery_app.run_nikto", bind=True, max_retries=0)
def run_nikto(self, run_id: str):
    return run_engine_run("nikto", run_id)


@celery_app.task(name="worker.celery_app.run_gobuster", bind=True, max_retries=0)
def run_gobuster(self, run_id: str):
    return run_engine_run("gobuster", run_id)


@celery_app.task(name="worker.celery_app.run_ffuf", bind=True, max_retries=0)
def run_ffuf(self, run_id: str):
    return run_engine_run("ffuf", run_id)


@celery_app.task(name="worker.celery_app.run_snmp", bind=True, max_retries=0)
def run_snmp(self, run_id: str, secrets: dict | None = None):
    return run_engine_run("snmp", run_id, secrets=secrets)


# 1.27.0 Deep Discovery (brief §2): one thin wrapper per new method,
# same shape as run_snmp — the runner does the work, this task is
# only the Celery entry point the factory enqueues.
@celery_app.task(name="worker.celery_app.run_neighbours", bind=True, max_retries=0)
def run_neighbours(self, run_id: str, secrets: dict | None = None):
    return run_engine_run("neighbours", run_id, secrets=secrets)


@celery_app.task(name="worker.celery_app.run_wmi", bind=True, max_retries=0)
def run_wmi(self, run_id: str, secrets: dict | None = None):
    return run_engine_run("wmi", run_id, secrets=secrets)


@celery_app.task(name="worker.celery_app.run_sweep", bind=True, max_retries=0)
def run_sweep(self, run_id: str, secrets: dict | None = None):
    return run_engine_run("sweep", run_id, secrets=secrets)


@celery_app.task(name="worker.celery_app.run_zeroconf", bind=True, max_retries=0)
def run_zeroconf(self, run_id: str, secrets: dict | None = None):
    return run_engine_run("zeroconf", run_id, secrets=secrets)


@celery_app.task(name="worker.celery_app.run_banner", bind=True, max_retries=0)
def run_banner(self, run_id: str, secrets: dict | None = None):
    return run_engine_run("banner", run_id, secrets=secrets)


@celery_app.task(name="worker.celery_app.run_firewall", bind=True, max_retries=0)
def run_firewall(self, run_id: str, secrets: dict | None = None):
    return run_engine_run("firewall", run_id, secrets=secrets)


# 1.28.0 authenticated deep scan: the SSH collector — same shape as
# run_wmi, the runner does the work, this task is only the Celery
# entry point the factory enqueues.
@celery_app.task(name="worker.celery_app.run_ssh", bind=True, max_retries=0)
def run_ssh(self, run_id: str, secrets: dict | None = None):
    return run_engine_run("ssh", run_id, secrets=secrets)


@celery_app.task(name="worker.celery_app.run_flow_listener", bind=True, max_retries=0)
def run_flow_listener(self, session_id: str):
    """Run one flow listener session (1.27.0, brief §2.7): binds UDP
    2055/6343/4739, parses NetFlow v5/v9, sFlow and IPFIX into
    flow_records, and enriches each flow with the owning device
    (IP → device) and the IOC verdict. Runs until the session row is
    stopped (POST /flow/stop) — the runner re-reads the session row
    each loop, so a stop request takes effect without killing the
    task. The listener is a session, not a run: it has no run row,
    no run/result tables, and no entry in _ENGINE_RUNNER_FN."""
    _ensure_project_root()
    from scanner.flow_listener import run_flow_listener as _run
    return _run(session_id)


@celery_app.task(name="worker.celery_app.run_prowler", bind=True, max_retries=0)
def run_prowler(self, run_id: str, secrets: dict | None = None):
    return run_engine_run("prowler", run_id, secrets=secrets)


@celery_app.task(name="worker.celery_app.run_massdns", bind=True, max_retries=0)
def run_massdns(self, run_id: str, secrets: dict | None = None):
    return run_engine_run("massdns", run_id, secrets=secrets)


@celery_app.task(name="worker.celery_app.run_subfinder", bind=True, max_retries=0)
def run_subfinder(self, run_id: str, secrets: dict | None = None):
    return run_engine_run("subfinder", run_id, secrets=secrets)


@celery_app.task(name="worker.celery_app.run_traceroute", bind=True, max_retries=0)
def run_traceroute(self, run_id: str, secrets: dict | None = None):
    return run_engine_run("traceroute", run_id, secrets=secrets)


@celery_app.task(name="worker.celery_app.run_netexec", bind=True, max_retries=0)
def run_netexec(self, run_id: str, secrets: dict | None = None):
    """NetExec run (1.32.0): adapts the generic factory enqueue
    (run_id + transient secrets) to the scanner contract
    run_netexec(run_id, target, options, credential). The
    credential travels only as this task arg — it is never read
    from, or written to, the run row, and never logged."""
    _ensure_project_root()
    import uuid as _uuid
    from backend.app.database import SessionLocal
    from backend.app.models import engine_run_model
    credential = dict((secrets or {}).get("netexec_credential") or {})
    db = SessionLocal()
    try:
        model = engine_run_model("netexec")
        run = db.query(model).filter(
            model.id == _uuid.UUID(str(run_id))).first()
        if run is None:
            raise RuntimeError(f"netexec run {run_id} not found")
        target = run.target
        options = dict(run.options or {})
        # Runner contract: spray_passwords travels transiently in
        # options (policy re-validation requires it for P6); the
        # credential dict is {username, password, domain, local_auth}.
        _spray = credential.pop("spray_passwords", None)
        if _spray:
            options["spray_passwords"] = list(_spray)
    finally:
        db.close()
    from scanner.netexec_runner import run_netexec as _run_netexec
    try:
        result = _run_netexec(run_id, target, options, credential)
    except Exception as e:
        logger.exception("netexec run %s failed: %s", run_id, e)
        _notify_engine_run("netexec", run_id, status="failed", error=str(e))
        raise
    if isinstance(result, dict) and result.get("cancelled"):
        return result
    if isinstance(result, dict) and result.get("status") in ("failed", "FAILED"):
        _notify_engine_run("netexec", run_id, status="failed",
                           error=result.get("error") or "netexec run failed")
        raise RuntimeError(result.get("error") or "netexec run failed")
    _notify_engine_run("netexec", run_id, status="completed",
                       result=result or {})
    return result or {}


@celery_app.task(name="worker.celery_app.run_bloodhound", bind=True,
                 max_retries=0)
def run_bloodhound(self, run_id: str, secrets: dict | None = None):
    """BloodHound collect (1.33.0): adapts the factory enqueue to
    scanner.bloodhound_runner.run_bloodhound. The domain password
    travels only as this transient task arg — never stored on the
    run row, never logged."""
    _ensure_project_root()
    import uuid as _uuid
    from backend.app.database import SessionLocal
    from backend.app.models import engine_run_model
    credential = dict((secrets or {}).get("bloodhound_credential") or {})
    db = SessionLocal()
    try:
        model = engine_run_model("bloodhound")
        run = db.query(model).filter(
            model.id == _uuid.UUID(str(run_id))).first()
        if run is None:
            raise RuntimeError(f"bloodhound run {run_id} not found")
        target = run.target
        options = dict(run.options or {})
    finally:
        db.close()
    from scanner.bloodhound_runner import run_bloodhound as _run
    try:
        result = _run(run_id, target, options, credential)
    except Exception as e:
        logger.exception("bloodhound run %s failed: %s", run_id, e)
        _notify_engine_run("bloodhound", run_id, status="failed",
                           error=str(e))
        raise
    if isinstance(result, dict) and result.get("cancelled"):
        return result
    if isinstance(result, dict) and result.get("status") in (
            "failed", "FAILED"):
        _notify_engine_run(
            "bloodhound", run_id, status="failed",
            error=result.get("error") or "bloodhound run failed")
        raise RuntimeError(result.get("error") or "bloodhound run failed")
    _notify_engine_run("bloodhound", run_id, status="completed",
                       result=result or {})
    return result or {}


@celery_app.task(name="worker.celery_app.test_engine_credential",
                 bind=True, max_retries=0)
def test_engine_credential(self, credential_id: str):
    """Probe one engine credential (1.14.0): Prowler runs
    `prowler <provider> --list-checks` with the credential (it
    authenticates and lists — no checks run); subfinder makes a
    single known-good source call for that provider. The result is
    pass/fail only, recorded on the credential row as
    last_used_at/last_used_ok. Runs on the scans queue — only the
    scanner container holds the binaries."""
    _ensure_project_root()
    import uuid as _uuid
    from datetime import datetime
    from backend.app.database import SessionLocal
    from backend.app.models import EngineCredential
    db = SessionLocal()
    try:
        cred = db.query(EngineCredential).filter(
            EngineCredential.id == _uuid.UUID(str(credential_id))).first()
        if cred is None:
            raise RuntimeError(f"credential {credential_id} not found")
        if cred.kind.startswith("prowler_"):
            from scanner.prowler_runner import test_prowler_credential
            ok, error = test_prowler_credential(db, cred)
        elif cred.kind == "subfinder":
            from scanner.subfinder_runner import test_subfinder_credential
            ok, error = test_subfinder_credential(db, cred)
        else:
            raise RuntimeError(f"no test for credential kind {cred.kind!r}")
        cred.last_used_at = datetime.utcnow()
        cred.last_used_ok = bool(ok)
        db.commit()
        return {"status": "ok" if ok else "failed",
                "credential_id": str(cred.id), "error": error}
    finally:
        db.close()


@celery_app.task(name="worker.celery_app.run_masscan", bind=True, max_retries=0)
def run_masscan(self, scan_id: str):
    return run_scan_engine("masscan", scan_id)


@celery_app.task(name="worker.celery_app.run_zmap", bind=True, max_retries=0)
def run_zmap(self, scan_id: str):
    return run_scan_engine("zmap", scan_id)
