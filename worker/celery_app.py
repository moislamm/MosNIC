"""Celery app for MosNIC. Queues: scans (nmap), reports, notifications.
IMPORTANT (another service lesson): tasks must be imported here so Beat/worker
register them — an unregistered periodic task is silently discarded.
Broker/result backend are Redis; DATABASE_URL is postgresql+psycopg2://."""
from __future__ import annotations

import os
import sys
import logging
from pathlib import Path

logger = logging.getLogger("mosnic.worker")

_PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from celery import Celery
from celery.schedules import crontab

from backend.app.config import get_settings

settings = get_settings()

# Nightly vulnerability-data update time (VULN_UPDATE_HOUR /
# VULN_UPDATE_MINUTE in .env, defaults 03:00). Read at import — a
# change needs a scheduler restart. Mirrored in
# scheduler/beat_schedule.py — keep both in sync.
_VULN_UPDATE_HOUR = int(os.environ.get("VULN_UPDATE_HOUR", "3"))
_VULN_UPDATE_MINUTE = int(os.environ.get("VULN_UPDATE_MINUTE", "0"))

celery_app = Celery(
    "mosnic",
    broker=settings.CELERY_BROKER_URL,
    backend=settings.CELERY_RESULT_BACKEND,
    include=["worker.tasks"],
)
celery_app.conf.update(
    task_routes={
        "worker.celery_app.run_scan": {"queue": "scans"},
        "worker.celery_app.run_scheduled_scan": {"queue": "scans"},
        "worker.celery_app.generate_report": {"queue": "reports"},
        "worker.celery_app.send_notification": {"queue": "notifications"},
        "worker.celery_app.check_schedules": {"queue": "scans"},
        # WS-C: scheduled-report sends run on the reports queue (the
        # generic worker listens on reports,notifications); webhook
        # deliveries run on the notifications queue.
        "worker.celery_app.check_scheduled_reports": {"queue": "reports"},
        "worker.celery_app.send_scheduled_report": {"queue": "reports"},
        "worker.celery_app.deliver_webhook": {"queue": "notifications"},
        # 1.12.0 syslog / SIEM: deliveries run on the notifications
        # queue next to webhook deliveries (brief §4).
        "worker.celery_app.deliver_syslog": {"queue": "notifications"},
        # Safe upgrades (workstream 1): orchestration runs on the
        # generic worker (reports queue) — it only talks HTTP to the
        # upgrader sidecar, it never runs Docker commands itself.
        "worker.celery_app.run_upgrade": {"queue": "reports"},
        "worker.celery_app.run_rollback": {"queue": "reports"},
        # Vulnerability-data updater (1.7.0): the orchestrator runs
        # on the generic worker (reports queue); the Nuclei refresh
        # MUST run on the scans queue — only the scanner container
        # has the nuclei binary + the templates volume mounted.
        "worker.celery_app.refresh_vuln_data": {"queue": "reports"},
        "worker.celery_app.refresh_nuclei_templates": {"queue": "scans"},
        # Manual Metasploit image check (POST /vuln-updates/msf-check):
        # same queue as the nightly orchestrator (reports) — it only
        # talks HTTP to the upgrader, never Docker directly.
        "worker.celery_app.check_msf_image_update": {"queue": "reports"},
        # 1.10.0 engines: one task per engine, all on the scans queue
        # (the scanner container holds every engine binary). The
        # table-engines share one generic task body (worker/tasks.py
        # run_engine_run); masscan/zmap run on scans-table rows.
        "worker.celery_app.run_harvester": {"queue": "scans"},
        "worker.celery_app.run_amass": {"queue": "scans"},
        "worker.celery_app.run_whatweb": {"queue": "scans"},
        "worker.celery_app.run_nikto": {"queue": "scans"},
        "worker.celery_app.run_gobuster": {"queue": "scans"},
        "worker.celery_app.run_ffuf": {"queue": "scans"},
        "worker.celery_app.run_snmp": {"queue": "scans"},
        # 1.14.0 engine pack (table engines, all on the scans queue).
        "worker.celery_app.run_prowler": {"queue": "scans"},
        "worker.celery_app.run_massdns": {"queue": "scans"},
        "worker.celery_app.run_subfinder": {"queue": "scans"},
        # 1.14.0 credential test (needs the scanner binaries too).
        "worker.celery_app.test_engine_credential": {"queue": "scans"},
        "worker.celery_app.run_masscan": {"queue": "scans"},
        "worker.celery_app.run_zmap": {"queue": "scans"},
        # 1.10.7 ARP sync: light I/O, must NEVER occupy a scan slot —
        # routed to the generic worker's `reports` queue (the same
        # queue as the other orchestration tasks: refresh_vuln_data,
        # run_upgrade). NOTE on the brief's "default queue" wording
        # (§5.2): Celery's literal default queue is `celery`, and no
        # worker in docker-compose listens on it (scanner is -Q
        # scans, generic worker is -Q reports,notifications), so an
        # unrouted task would never run. `reports` is the queue that
        # is both consumed and scan-free; see the coordinator report.
        "worker.celery_app.sync_arp_tables": {"queue": "reports"},
    },
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    beat_schedule={
        # DB-driven schedules are checked every 60s (see scheduler/).
        "check-schedules-every-minute": {
            "task": "worker.celery_app.check_schedules",
            "schedule": 60.0,
        },
        # WS-C: due scheduled emailed reports, every 15 minutes
        # (weekly ~08:00 on their weekday, monthly ~08:00 on their day).
        # Mirrored in scheduler/beat_schedule.py — keep both in sync.
        "check-scheduled-reports-every-15-minutes": {
            "task": "worker.celery_app.check_scheduled_reports",
            "schedule": 900.0,
        },
        # Vulnerability-data updater (1.7.0): nightly refresh of
        # Nuclei templates (in place, no scanner restart), Metasploit
        # module-cache reload + version check, CVE/CVSS cache warming
        # and the CISA KEV feed. Never interrupts a running scan (the
        # task defers when one is RUNNING). Mirrored in
        # scheduler/beat_schedule.py — keep both in sync.
        "refresh-vuln-data-nightly": {
            "task": "worker.celery_app.refresh_vuln_data",
            "schedule": crontab(hour=_VULN_UPDATE_HOUR,
                                minute=_VULN_UPDATE_MINUTE),
        },
        # ARP sync (1.10.7): every 15 minutes (the default interval;
        # per-source interval_minutes overrides it, min 5 — the task
        # itself filters by due_sources). Mirrored in
        # scheduler/beat_schedule.py — keep both in sync.
        "sync-arp-tables-every-15-minutes": {
            "task": "worker.celery_app.sync_arp_tables",
            "schedule": 900.0,
        },
    },
)

# Import tasks so they register on this app (see module docstring).
from worker import tasks  # noqa: E402,F401


# ---------------------------------------------------------------------------
# 1.10.7 ARP sync beat task (brief §5.2).
#
# Defined here (not in worker/tasks.py) because this is the module
# the beat schedule lives in; the body is one thin call into
# services/arp_sync. Runs on the generic worker (see the `reports`
# route above — never the `scans` queue). A sync already running
# for a source is skipped by run_sync_for_source (it returns the
# running row instead of creating a second one), so a beat tick
# overlapping a slow source never queues it twice.
# ---------------------------------------------------------------------------

@celery_app.task(name="worker.celery_app.sync_arp_tables", bind=True, max_retries=0)
def sync_arp_tables(self):
    """Beat calls this every 15 minutes; sync every source whose
    interval has elapsed (default 15 min, per-source override min
    5). One source failing never stops the others and never raises
    out of this task — failures live on the source's run row."""
    from backend.app.database import SessionLocal
    from backend.app.services.arp_sync import due_sources, run_sync_for_source
    db = SessionLocal()
    try:
        results = []
        for source in due_sources(db):
            try:
                run = run_sync_for_source(db, source, triggered_by="beat")
                results.append({"source": source.name, "run_id": str(run.id),
                                "status": run.status})
            except Exception as e:  # pragma: no cover — belt and braces
                logger.warning("ARP sync for source %s failed in beat task: %s",
                               source.name, e)
                results.append({"source": source.name, "status": "error",
                                "error": str(e)[:200]})
        return {"status": "ok", "runs": results}
    finally:
        db.close()
