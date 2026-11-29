"""Celery app for MosNIC. Queues: scans (nmap), reports, notifications.
IMPORTANT: tasks must be imported here so Beat/worker
register them — an unregistered periodic task is silently discarded.
Broker/result backend are Redis; DATABASE_URL is postgresql+psycopg2://."""
from __future__ import annotations

import os
import sys
from pathlib import Path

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
    },
)

# Import tasks so they register on this app (see module docstring).
from worker import tasks  # noqa: E402,F401
