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


def _drift_schedule_time() -> tuple[int, int]:
    """Nightly config-drift time (1.29.0): CONFIG_DRIFT_HOUR /
    CONFIG_DRIFT_MINUTE in .env, defaults 03:30. Read at import — a
    change needs a scheduler restart.

    1.30.0 audit (worker flakiness): this used to read the time from
    the settings table at import (a DB session + query). That opened
    a Postgres connection in the Celery MainProcess before fork, and
    the prefork children then shared one socket to one backend
    session — the desync that wedged the worker on 2026-12-05. Env
    only now, same pattern as _VULN_UPDATE_HOUR/_MINUTE above.
    RULE: no DB access at import time in any module a Celery worker
    imports. Ever. Mirrored in scheduler/beat_schedule.py — keep
    both in sync."""
    try:
        hour = int(os.environ.get("CONFIG_DRIFT_HOUR", "3"))
        minute = int(os.environ.get("CONFIG_DRIFT_MINUTE", "30"))
    except ValueError:
        return 3, 30
    return max(0, min(23, hour)), max(0, min(59, minute))


_DRIFT_HOUR, _DRIFT_MINUTE = _drift_schedule_time()

# 1.30.0 audit (worker flakiness): dispose any engine pool the
# MainProcess may have opened before fork, so the children inherit an
# empty pool even before the worker_process_init handler below runs.
# (The env-only schedule above no longer opens a connection at
# import; this is the belt-and-braces half — the handler is the
# other half.)
try:
    from backend.app.database import engine as _main_process_engine
    _main_process_engine.dispose()
except Exception:
    pass

def _positive_int_env(name: str, default: int) -> int:
    """Positive int from env, else default (never crash worker import
    on a typo'd recycle setting; <=0 would disable recycling)."""
    try:
        value = int(os.environ.get(name, ""))
    except ValueError:
        return default
    return value if value > 0 else default


# 1.35.3: recycle prefork children so leaked/fragmented RSS from
# report/scan tasks is returned instead of growing to the container
# cap. Defaults suit the generic worker (512 MiB, concurrency 2);
# docker-compose raises the memory bound for the scanner (2 GiB).
# Recycling happens between tasks, never mid-task, so long scans and
# the flow listener are not interrupted.
_WORKER_MAX_TASKS_PER_CHILD = _positive_int_env(
    "CELERY_WORKER_MAX_TASKS_PER_CHILD", 50)
_WORKER_MAX_MEMORY_PER_CHILD_KB = _positive_int_env(
    "CELERY_WORKER_MAX_MEMORY_PER_CHILD_KB", 262144)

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
        # 1.30.14 geo location data: the DB-IP Lite download runs on
        # the generic worker (reports queue) — it writes the shared
        # nnic_geo_data volume the backend reads.
        "worker.celery_app.refresh_geo_data": {"queue": "reports"},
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
        # 1.32.0 NetExec: scans queue (scanner container holds nxc).
        "worker.celery_app.run_netexec": {"queue": "scans"},
        # 1.33.0 BloodHound collect: scans queue (scanner container
        # holds bloodhound-ce-python). No separate bloodhound queue
        # — no worker consumes one, so collect stays on scans.
        "worker.celery_app.run_bloodhound": {"queue": "scans"},
        "worker.celery_app.run_traceroute": {"queue": "scans"},
        # 1.14.0 credential test (needs the scanner binaries too).
        "worker.celery_app.test_engine_credential": {"queue": "scans"},
        "worker.celery_app.run_masscan": {"queue": "scans"},
        "worker.celery_app.run_zmap": {"queue": "scans"},
        # 1.10.7 ARP sync: light I/O, must NEVER occupy a scan slot —\n        # routed to the generic worker's `reports` queue (the same\n        # queue as the other orchestration tasks: refresh_vuln_data,\n        # run_upgrade). NOTE on the brief's "default queue" wording
        # (§5.2): Celery's literal default queue is `celery`, and no
        # worker in docker-compose listens on it (scanner is -Q
        # scans, generic worker is -Q reports,notifications), so an
        # unrouted task would never run. `reports` is the queue that
        # is both consumed and scan-free; see the coordinator report.
        "worker.celery_app.sync_arp_tables": {"queue": "reports"},
        # 1.29.0 Config drift: light I/O (one device at a time, 30 s
        # cap each), must NEVER occupy a scan slot — routed to the
        # generic worker's `reports` queue, same as the ARP sync.
        "worker.celery_app.collect_config_drift": {"queue": "reports"},
        # 1.18.0 syslog ingest: the per-minute aggregator is light
        # I/O (DB only) — routed to the `notifications` queue, next
        # to the syslog/webhook deliveries (brief §11). Never a scan
        # slot.
        "worker.celery_app.aggregate_syslog_minutes": {"queue": "notifications"},
        # 1.30.7: the two Beat entries below had no route, so their
        # ticks landed on Celery's default `celery` queue, which no
        # worker consumes (scanner is -Q scans, generic worker is
        # -Q reports,notifications) — the aggregator never ran and
        # Deep Discovery never polled. Both are light DB-only work,
        # so they go to `notifications`, the same queue as the
        # syslog aggregator above.
        # Serves beat "aggregate-traffic-every-5-minutes" (1.30.5).
        "worker.celery_app.aggregate_traffic": {"queue": "notifications"},
        # Serves beat "poll-discovery-every-minute" (1.27.0).
        "worker.celery_app.poll_discovery": {"queue": "notifications"},
        # 1.30.1 G19: the flow-listener resume sweep MUST run on the
        # `scans` queue — it runs in the scanner container, the only
        # place its UDP bind probe can see whether the listener is
        # actually bound (the probe only sees sockets in its own
        # network namespace, and the listener binds in the scanner).
        "worker.celery_app.resume_flow_listeners": {"queue": "scans"},
        # 1.30.11 Master Scan (brief §1.2): the orchestrator starts
        # stages (which run on the scans queue — the scanner
        # container holds every engine binary) and the 60 s poller
        # is light DB-only work, so it goes to `notifications`
        # next to the other pollers (the 1.30.7 lesson: a beat task
        # with no route lands on the unconsumed `celery` queue and
        # silently never runs).
        "worker.celery_app.run_master_scan": {"queue": "scans"},
        "worker.celery_app.check_master_scans": {"queue": "notifications"},
        # 1.35.9 NetBox write-back schedule check: light when idle,
        # a full plan when due — reports queue (generic worker).
        "worker.celery_app.check_netbox_writeback_schedule": {"queue": "reports"},
    },
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    worker_max_tasks_per_child=_WORKER_MAX_TASKS_PER_CHILD,
    worker_max_memory_per_child=_WORKER_MAX_MEMORY_PER_CHILD_KB,
    # 1.30.0 audit (worker flakiness): bound the hang — a task that
    # blocks on a dead DB socket waited forever (no timeout anywhere
    # on the DB path). A soft limit raises in-task so `finally:
    # db.close()` runs; the hard limit kills the child (Celery
    # replaces it; with task_acks_late a killed unacked task is
    # redelivered — acceptable: these four are idempotent, and
    # collect_config_drift guards re-entry with its run row).
    # Drift is legitimately long (30 s/device cap) — do NOT give it
    # a 300 s limit or real collections will be killed.
    task_annotations={
        "worker.celery_app.generate_report": {
            "soft_time_limit": 120, "time_limit": 180},
        "worker.celery_app.aggregate_syslog_minutes": {
            "soft_time_limit": 120, "time_limit": 180},
        # 1.30.8: backlog batches take ~330-358 s against the old
        # 360 s hard limit (batch 1 was hard-killed at 360 s after
        # its writes landed). Soft 480 / hard 540 gives ~120 s
        # headroom over the worst observed batch. The hard limit
        # MUST stay under the 10-minute (600 s) watermark-lock TTL
        # in services/traffic.py aggregate_traffic: a task running
        # past the TTL could have the next tick take the lock and
        # run concurrently. 540 leaves 60 s of margin; steady-state
        # ticks are seconds. max_rows stays 200000 — the backlog is
        # a one-off (~1 batch), halving it would only spread the
        # same work over more 5-minute ticks.
        "worker.celery_app.aggregate_traffic": {
            "soft_time_limit": 480, "time_limit": 540},
        "worker.celery_app.sync_arp_tables": {
            "soft_time_limit": 300, "time_limit": 360},
        "worker.celery_app.collect_config_drift": {
            "soft_time_limit": 1800, "time_limit": 1920},
        # 1.30.14: ~73 MB gzipped over whatever link the server has —
        # the same generous bound as drift, never the 300 s default.
        "worker.celery_app.refresh_geo_data": {
            "soft_time_limit": 1800, "time_limit": 1920},
        # 1.35.9: hard limit stays under the 720s run-lock stale
        # window so a killed run cannot overlap its successor.
        "worker.celery_app.check_netbox_writeback_schedule": {
            "soft_time_limit": 600, "time_limit": 660},
    },
    beat_schedule={
        # DB-driven schedules are checked every 60s (see scheduler/).
        "check-schedules-every-minute": {
            "task": "worker.celery_app.check_schedules",
            "schedule": 60.0,
        },
        # Deep Discovery polling (1.27.0, brief §2.9): due discovery
        # schedules fire every 60s. Mirrored in
        # scheduler/beat_schedule.py — keep both in sync.
        "poll-discovery-every-minute": {
            "task": "worker.celery_app.poll_discovery",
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
        # Syslog ingest aggregation (1.18.0): every 60 seconds — the
        # per-minute rollups, hourly rollup, watermark, purge, alerts
        # and reviews all happen in this one task (services/
        # syslog_ingest.aggregate_syslog_minutes). Mirrored in
        # scheduler/beat_schedule.py — keep both in sync.
        "aggregate-syslog-minutes-every-minute": {
            "task": "worker.celery_app.aggregate_syslog_minutes",
            "schedule": 60.0,
        },
        # NetFlow traffic aggregation (1.30.5, netflow-brief.md §3.2):
        # every 5 minutes — the rollup grain — reading flow_records
        # since the watermark into 5-minute rollups, rolling the
        # previous hour into hourly rollups, purging (including the
        # raw ring via enforce_retention(), which had no Beat caller
        # before this build) and checking the disk guard. Same shape
        # as the syslog aggregator (services/traffic.aggregate_traffic),
        # same `notifications` queue. Mirrored in
        # scheduler/beat_schedule.py — keep both in sync.
        "aggregate-traffic-every-5-minutes": {
            "task": "worker.celery_app.aggregate_traffic",
            "schedule": 300.0,
        },
        # Config drift (1.29.0): nightly collection, 03:30 by default
        # (CONFIG_DRIFT_HOUR/MINUTE in .env; a change needs a
        # scheduler restart — the time is env-only since 1.30.0, see
        # _drift_schedule_time above). 03:00 is the
        # vulnerability-data updater's slot; 03:30 is free. Mirrored
        # in scheduler/beat_schedule.py — keep both in sync.
        "collect-config-drift-nightly": {
            "task": "worker.celery_app.collect_config_drift",
            "schedule": crontab(hour=_DRIFT_HOUR, minute=_DRIFT_MINUTE),
        },
        # Flow listener auto-resume (1.30.1 G19): every 5 minutes,
        # re-bind any "listening" session whose listener is not
        # actually bound (worker restart killed the task without
        # touching the row — the 03:49–07:20 silent outage). The
        # worker_ready hook below resumes immediately on a restart,
        # so this is the backstop for a listener that dies without
        # one. 5 minutes bounds the silent gap; the sweep itself is
        # one query + a bind probe per listening session and skips
        # a live listener. Mirrored in scheduler/beat_schedule.py
        # — keep both in sync.
        "resume-flow-listeners-every-5-minutes": {
            "task": "worker.celery_app.resume_flow_listeners",
            "schedule": 300.0,
        },
        # Master Scan poller (1.30.11, brief §1.2): every 60 seconds
        # — the state machine that advances master runs (reconciles
        # stage rows, fires handoff rules, starts the next stage,
        # finishes runs). Mirrored in scheduler/beat_schedule.py —
        # keep both in sync. Routed to `notifications` above (the
        # 1.30.7 lesson: an unrouted beat task silently never runs).
        "check-master-scans-every-minute": {
            "task": "worker.celery_app.check_master_scans",
            "schedule": 60.0,
        },
        # Geo location data (1.30.14): monthly DB-IP Lite download
        # on the 5th at 04:00 — editions are dated by month and
        # appear early in the month, so the 5th leaves margin; the
        # task falls back to the previous month on a 404. Mirrored
        # in scheduler/beat_schedule.py — keep both in sync.
        # NetBox write-back schedule (1.35.9): checked every 60s;
        # OFF/dry-run-only by default, saved snapshot + gates in
        # services/netbox_writeback.py. Mirrored in
        # scheduler/beat_schedule.py — keep both in sync.
        "check-netbox-writeback-schedule-every-minute": {
            "task": "worker.celery_app.check_netbox_writeback_schedule",
            "schedule": 60.0,
        },
        "refresh-geo-data-monthly": {
            "task": "worker.celery_app.refresh_geo_data",
            "schedule": crontab(day_of_month=5, hour=4, minute=0),
        },
    },
)

# Import tasks so they register on this app (see module docstring).
from worker import tasks  # noqa: E402,F401


# ---------------------------------------------------------------------------
# 1.30.0 audit (worker flakiness): fork-boundary pool disposal.
#
# Prefork children inherit the parent's engine/pool (and any live
# socket in it) across fork. Dispose in each child so no child ever
# reuses a connection opened before fork. This one handler covers
# BOTH workers (generic + scanner) because both import this same app
# module. SQLAlchemy 2.0.51 has no fork invalidation of its own.
# ---------------------------------------------------------------------------
from celery.signals import worker_process_init, worker_ready  # noqa: E402


@worker_process_init.connect
def _dispose_db_pool_on_fork(**kwargs):
    """Dispose the inherited engine pool in each forked child."""
    try:
        from backend.app.database import engine
        engine.dispose()
    except Exception:
        pass


# ---------------------------------------------------------------------------
# 1.30.1 G19: flow-listener auto-resume on worker (re)start.
#
# The listener is a long-running task started ONLY by POST
# /flow/sessions. When the worker restarts, the task dies with it
# but the session row keeps status="listening" — the 03:49–07:20
# silent outage (and the 01:09–02:17 one before it). The moment a
# worker is ready, re-queue the resume sweep for every "listening"
# session whose UDP ports are not actually bound. This fires in the
# MainProcess of EACH worker (generic + scanner) — that is fine:
# the sweep itself is idempotent (bind probe + the listener's
# already_bound exit), so a duplicate enqueue is harmless. The
# handler only talks to the broker (send_task, Redis) — it opens
# NO database session in the MainProcess (1.30.0 flakiness rule:
# no DB access in MainProcess code paths that fork). The 5-minute
# beat sweep is the backstop for a listener that dies without a
# worker restart.
# ---------------------------------------------------------------------------
@worker_ready.connect
def _resume_flow_listeners_on_worker_start(**kwargs):
    """On worker (re)start, enqueue the flow-listener resume sweep."""
    try:
        celery_app.send_task("worker.celery_app.resume_flow_listeners",
                             queue="scans")
    except Exception:
        logger.warning("flow: could not enqueue resume_flow_listeners "
                       "on worker start", exc_info=True)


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


# ---------------------------------------------------------------------------
# 1.18.0 syslog ingest aggregation beat task (brief §3.2).
#
# Defined here (not in worker/tasks.py) because this is the module the
# beat schedule lives in; the body is one thin call into
# services/syslog_ingest. Runs on the generic worker (see the
# `notifications` route above — never the `scans` queue). A tick that
# finds the watermark lock held skips (the service logs it), so a
# beat tick overlapping a slow aggregation never piles up. A final
# failure is logged, never raised — a dead aggregator must never
# poison the queue (the deliver_webhook shape).
# ---------------------------------------------------------------------------

@celery_app.task(name="worker.celery_app.aggregate_syslog_minutes", bind=True, max_retries=0)
def aggregate_syslog_minutes(self, force: bool = False):
    """Beat calls this every 60 seconds; aggregate the staged syslog
    lines into minute rollups (parse, classify, upsert, hourly roll,
    watermark, purge, alerts, reviews, disk guard). The manual
    endpoint dispatches here with force=True (backfill while the
    engine is disabled); beat passes nothing."""
    from backend.app.database import SessionLocal
    from backend.app.services.syslog_ingest import aggregate_syslog_minutes as _aggregate
    db = SessionLocal()
    try:
        return _aggregate(db, force=force)
    except Exception as e:  # pragma: no cover — belt and braces
        logger.warning("Syslog aggregation failed in beat task: %s", e)
        # 1.30.0 audit (worker flakiness §4.4): the aggregation lock
        # is set on this tick's session and cleared in a `finally` on
        # that SAME session — when the session itself is the failure
        # (desynced connection), the clear never lands and every tick
        # skips for 10 minutes. Clear it on a FRESH session here; the
        # 10-minute expiry stays as a backstop.
        try:
            from backend.app.services.syslog_ingest import set_meta as _clear_meta
            fresh = SessionLocal()
            try:
                _clear_meta(fresh, "aggregation_lock", None)
            finally:
                fresh.close()
        except Exception:
            pass
        return {"status": "failed", "error": str(e)[:500]}
    finally:
        db.close()


# ---------------------------------------------------------------------------
# 1.30.5 NetFlow traffic aggregation beat task (brief §3.2).
#
# Defined here (not in worker/tasks.py) because this is the module
# the beat schedule lives in; the body is one thin call into
# services/traffic. Runs on the generic worker (the `notifications`
# route — never the `scans` queue, like the syslog aggregator). A
# tick that finds the watermark lock held skips (the service logs
# it), so a beat tick overlapping a slow aggregation never piles
# up. A final failure is logged, never raised — a dead aggregator
# must never poison the queue (the deliver_webhook shape). The
# lock-clear-on-fresh-session shape is the 1.30.0 audit fix from
# the syslog aggregator above.
# ---------------------------------------------------------------------------

@celery_app.task(name="worker.celery_app.aggregate_traffic", bind=True, max_retries=0)
def aggregate_traffic(self, force: bool = False):
    """Beat calls this every 5 minutes; aggregate flow_records into
    5-minute rollups (ownership / device / app / domain computed and
    stored), roll the previous hour into hourly rollups, purge
    (including the raw ring) and check the disk guard. The manual
    endpoint dispatches here with force=True (backfill while the
    engine is disabled); beat passes nothing."""
    from backend.app.database import SessionLocal
    from backend.app.services.traffic import aggregate_traffic as _aggregate
    db = SessionLocal()
    try:
        return _aggregate(db, force=force)
    except Exception as e:  # pragma: no cover — belt and braces
        logger.warning("Traffic aggregation failed in beat task: %s", e)
        try:
            from backend.app.services.traffic import set_meta as _clear_meta
            fresh = SessionLocal()
            try:
                _clear_meta(fresh, "aggregation_lock", None)
            finally:
                fresh.close()
        except Exception:
            pass
        return {"status": "failed", "error": str(e)[:500]}
    finally:
        db.close()


# ---------------------------------------------------------------------------
# 1.30.1 G19: flow-listener auto-resume sweep (beat, every 5 min,
# plus the worker_ready hook above on every worker start).
#
# Defined here (not in worker/tasks.py) because this is the module
# the beat schedule lives in; the body is one thin call into
# scanner/flow_listener.resume_stale_flow_listeners. Runs on the
# SCANS queue — it must execute in the scanner container, where the
# UDP bind probe can see the listener's sockets. A failure is
# logged, never raised — a dead sweep must never poison the queue
# (the deliver_webhook shape). The sweep never creates a session
# and never touches records_received: it only re-queues
# run_flow_listener for a "listening" row whose ports are free.
# ---------------------------------------------------------------------------

@celery_app.task(name="worker.celery_app.resume_flow_listeners", bind=True, max_retries=0)
def resume_flow_listeners(self):
    """Beat calls this every 5 minutes; re-bind any "listening" flow
    session whose listener is not actually bound (worker restart
    killed the task without touching the row)."""
    from backend.app.database import SessionLocal
    from scanner.flow_listener import resume_stale_flow_listeners
    db = SessionLocal()
    try:
        def _enqueue(session_id: str) -> None:
            celery_app.send_task(
                "worker.celery_app.run_flow_listener",
                args=[session_id], queue="scans")
        return resume_stale_flow_listeners(db, enqueue=_enqueue)
    except Exception as e:  # pragma: no cover — belt and braces
        logger.warning("Flow listener resume sweep failed: %s", e)
        return {"status": "failed", "error": str(e)[:500]}
    finally:
        db.close()
