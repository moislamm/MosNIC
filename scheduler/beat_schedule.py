"""Beat schedule definition (single source of truth for periodic tasks).
Imported by worker.celery_app; kept here so the scheduler container and
the worker share the same schedule without duplication.
"""
import os

from celery.schedules import crontab

# Nightly vulnerability-data update time (VULN_UPDATE_HOUR /
# VULN_UPDATE_MINUTE in .env, defaults 03:00). Read at import — a
# change needs a scheduler restart. Mirrored in worker/celery_app.py
# (its inline beat_schedule is the live one) — keep both in sync.
_VULN_UPDATE_HOUR = int(os.environ.get("VULN_UPDATE_HOUR", "3"))
_VULN_UPDATE_MINUTE = int(os.environ.get("VULN_UPDATE_MINUTE", "0"))

BEAT_SCHEDULE = {
    "check-schedules-every-minute": {
        "task": "worker.celery_app.check_schedules",
        "schedule": 60.0,
    },
    # WS-C: due scheduled emailed reports are checked every 15 minutes
    # (weekly on their weekday ~08:00, monthly on their day ~08:00).
    # NOTE: the live Beat schedule is the inline beat_schedule in
    # worker/celery_app.py — this dict is not imported by it, so the
    # same entry is mirrored there; keep both in sync.
    "check-scheduled-reports-every-15-minutes": {
        "task": "worker.celery_app.check_scheduled_reports",
        "schedule": 900.0,
    },
    # Vulnerability-data updater (1.7.0): nightly refresh of Nuclei
    # templates (in place, no scanner restart), Metasploit module-cache
    # reload + version check, CVE/CVSS cache warming and the CISA KEV
    # feed. Never interrupts a running scan (the task defers when one
    # is RUNNING). Mirrored in worker/celery_app.py — keep both in sync.
    "refresh-vuln-data-nightly": {
        "task": "worker.celery_app.refresh_vuln_data",
        "schedule": crontab(hour=_VULN_UPDATE_HOUR,
                            minute=_VULN_UPDATE_MINUTE),
    },
    # ARP sync (1.10.7): every 15 minutes (the default interval;
    # per-source interval_minutes overrides it, min 5 — the task
    # itself filters by due_sources). Mirrored in
    # worker/celery_app.py — keep both in sync.
    "sync-arp-tables-every-15-minutes": {
        "task": "worker.celery_app.sync_arp_tables",
        "schedule": 900.0,
    },
}
