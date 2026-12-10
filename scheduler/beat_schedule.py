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


def _drift_schedule_time() -> tuple[int, int]:
    """Nightly config-drift time (1.29.0): CONFIG_DRIFT_HOUR /
    CONFIG_DRIFT_MINUTE in .env, defaults 03:30. Read at import — a
    change needs a scheduler restart.

    1.30.0 audit (worker flakiness): env-only, same pattern as
    _VULN_UPDATE_HOUR/_MINUTE above. The old settings-table read at
    import opened a Postgres connection in the Celery MainProcess
    before fork, which the prefork children then shared — the desync
    that wedged the worker on 2026-12-05. RULE: no DB access at
    import time in any module a Celery worker imports. Ever.
    Mirrored in worker/celery_app.py — keep both in sync."""
    try:
        hour = int(os.environ.get("CONFIG_DRIFT_HOUR", "3"))
        minute = int(os.environ.get("CONFIG_DRIFT_MINUTE", "30"))
    except ValueError:
        return 3, 30
    return max(0, min(23, hour)), max(0, min(59, minute))


_DRIFT_HOUR, _DRIFT_MINUTE = _drift_schedule_time()

BEAT_SCHEDULE = {
    "check-schedules-every-minute": {
        "task": "worker.celery_app.check_schedules",
        "schedule": 60.0,
    },
    # Deep Discovery polling (1.27.0, brief §2.9): due discovery
    # schedules fire every 60s. Mirrored in worker/celery_app.py —
    # keep both in sync.
    "poll-discovery-every-minute": {
        "task": "worker.celery_app.poll_discovery",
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
    # Syslog ingest aggregation (1.18.0): every 60 seconds. Mirrored
    # in worker/celery_app.py — keep both in sync.
    "aggregate-syslog-minutes-every-minute": {
        "task": "worker.celery_app.aggregate_syslog_minutes",
        "schedule": 60.0,
    },
    # NetFlow traffic aggregation (1.30.5): every 5 minutes — the
    # rollup grain. Mirrored in worker/celery_app.py — keep both
    # in sync.
    "aggregate-traffic-every-5-minutes": {
        "task": "worker.celery_app.aggregate_traffic",
        "schedule": 300.0,
    },
    # Config drift (1.29.0): nightly collection, 03:30 by default
    # (CONFIG_DRIFT_HOUR/MINUTE in .env; a change needs a
    # scheduler restart — the time is env-only since 1.30.0, see
    # _drift_schedule_time above). 03:00 is the vulnerability-data
    # updater's slot; 03:30 is free. Mirrored
    # in worker/celery_app.py — keep both in sync.
    "collect-config-drift-nightly": {
        "task": "worker.celery_app.collect_config_drift",
        "schedule": crontab(hour=_DRIFT_HOUR, minute=_DRIFT_MINUTE),
    },
    # Flow listener auto-resume (1.30.1 G19): every 5 minutes,
    # re-bind any "listening" session whose listener is not
    # actually bound. Mirrored in worker/celery_app.py — keep both
    # in sync.
    "resume-flow-listeners-every-5-minutes": {
        "task": "worker.celery_app.resume_flow_listeners",
        "schedule": 300.0,
    },
    # Master Scan poller (1.30.11, brief §1.2): every 60 seconds —
    # the state machine that advances master runs. Mirrored in
    # worker/celery_app.py — keep both in sync.
    "check-master-scans-every-minute": {
        "task": "worker.celery_app.check_master_scans",
        "schedule": 60.0,
    },
    # Geo location data (1.30.14): monthly DB-IP Lite download on
    # the 5th at 04:00 — editions are dated by month and appear
    # early in the month, so the 5th leaves margin; the task falls
    # back to the previous month on a 404. Mirrored in
    # worker/celery_app.py — keep both in sync.
    # NetBox write-back schedule (1.35.9): every 60s, OFF and
    # dry-run-only by default. Mirrored in worker/celery_app.py.
    "check-netbox-writeback-schedule-every-minute": {
        "task": "worker.celery_app.check_netbox_writeback_schedule",
        "schedule": 60.0,
    },
    "refresh-geo-data-monthly": {
        "task": "worker.celery_app.refresh_geo_data",
        "schedule": crontab(day_of_month=5, hour=4, minute=0),
    },
}
