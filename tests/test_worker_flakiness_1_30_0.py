"""Worker flakiness regression (1.30.0 audit, worker-flakiness-report).

The 2026-12-05 incident: a Postgres connection opened in the Celery
MainProcess before fork (the import-time Settings-table read in
`_drift_schedule_time`) was inherited, live, by both prefork children,
which then shared one socket to one backend session — producing
NoSuchColumnError / PGRES_TUPLES_OK / lost-synchronisation errors the
moment two tasks overlapped, and one task hung forever in poll()
because nothing bounded the wait.

These tests pin the fix:
1. `_drift_schedule_time` is env-only — no DB access at import time
   (source-level: no SessionLocal/Setting reference; behavioural:
   env values win, bad env falls back to 03:30).
2. The fork-boundary disposal exists: a `worker_process_init`
   handler that disposes the engine pool in each child, plus a
   MainProcess dispose at import.
3. The hang is bounded: per-task soft/hard time limits for the four
   long tasks, and `pool_recycle=1800` on the shared engine.
4. The report-failure marking no longer re-queries on the failed
   session (fresh session, skipped on DB errors) — source-level pin
   on worker/tasks.py generate_report.
"""
from __future__ import annotations

import importlib
import inspect
import os

import pytest


def _reload_celery_app(monkeypatch, hour="5", minute="45"):
    monkeypatch.setenv("CONFIG_DRIFT_HOUR", hour)
    monkeypatch.setenv("CONFIG_DRIFT_MINUTE", minute)
    import worker.celery_app as ca
    return importlib.reload(ca)


def test_drift_schedule_time_is_env_only(monkeypatch):
    ca = _reload_celery_app(monkeypatch, "5", "45")
    assert (ca._DRIFT_HOUR, ca._DRIFT_MINUTE) == (5, 45)
    # No DB access at import time: the function source must not
    # reference a session or the Setting model at all (the docstring
    # is worded to avoid the literal token, so this is a real pin).
    src = inspect.getsource(ca._drift_schedule_time)
    assert "SessionLocal" not in src
    assert "Setting" not in src
    assert "database" not in src


def test_drift_schedule_time_bad_env_falls_back(monkeypatch):
    ca = _reload_celery_app(monkeypatch, "not-a-number", "99")
    assert (ca._DRIFT_HOUR, ca._DRIFT_MINUTE) == (3, 30)
    ca2 = _reload_celery_app(monkeypatch, "25", "-1")
    assert (ca2._DRIFT_HOUR, ca2._DRIFT_MINUTE) == (23, 0)


def test_beat_schedule_mirror_is_env_only():
    import scheduler.beat_schedule as bs
    src = inspect.getsource(bs._drift_schedule_time)
    assert "SessionLocal" not in src
    assert "Setting" not in src
    # The two mirrors agree on the defaults (env unset in tests).
    assert (bs._DRIFT_HOUR, bs._DRIFT_MINUTE) == (3, 30)


def test_task_time_limits_bound_the_hang(monkeypatch):
    ca = _reload_celery_app(monkeypatch)
    ann = ca.celery_app.conf.task_annotations
    assert ann["worker.celery_app.generate_report"] == {
        "soft_time_limit": 120, "time_limit": 180}
    assert ann["worker.celery_app.aggregate_syslog_minutes"] == {
        "soft_time_limit": 120, "time_limit": 180}
    # 1.30.8: backlog batches take ~330-358 s; the old 300/360 killed
    # batch 1 at the hard limit. 480/540 gives ~120 s headroom.
    assert ann["worker.celery_app.aggregate_traffic"] == {
        "soft_time_limit": 480, "time_limit": 540}
    assert ann["worker.celery_app.sync_arp_tables"] == {
        "soft_time_limit": 300, "time_limit": 360}
    # Drift is legitimately long (30 s/device cap) — never a 300 s limit.
    assert ann["worker.celery_app.collect_config_drift"] == {
        "soft_time_limit": 1800, "time_limit": 1920}


def test_aggregate_traffic_limit_fits_watermark_lock(monkeypatch):
    """1.30.8: the hard limit must stay under the watermark-lock TTL
    in services/traffic.py aggregate_traffic — a tick that finds the
    lock older than the TTL assumes the previous run died and takes
    over, so a task running past the TTL could run concurrently with
    the next tick. The lock TTL is 10 minutes (600 s); the hard limit
    is 540 s, leaving 60 s of margin, and the soft limit sits 60 s
    below the hard limit so the in-task SoftTimeLimitExceeded path
    (finally: db.close()) runs before the child is killed."""
    import backend.app.services.traffic as traffic_svc

    lock_src = inspect.getsource(traffic_svc.aggregate_traffic)
    assert "timedelta(minutes=10)" in lock_src
    ca = _reload_celery_app(monkeypatch)
    ann = ca.celery_app.conf.task_annotations[
        "worker.celery_app.aggregate_traffic"]
    assert ann["soft_time_limit"] < ann["time_limit"] < 600
    assert ann["time_limit"] - ann["soft_time_limit"] >= 60


def test_engine_pool_recycle_set():
    from backend.app.database import engine
    # QueuePool (file SQLite in tests, Postgres live) honours recycle;
    # 1800 s refreshes idle pooled connections.
    assert engine.pool._recycle == 1800


def test_worker_process_init_handler_disposes_pool(monkeypatch):
    ca = _reload_celery_app(monkeypatch)
    # The handler exists, is connected to worker_process_init, and
    # disposes without error (a fresh engine has nothing pooled — the
    # call itself is the pin: a child that never disposes reuses the
    # inherited socket).
    assert callable(ca._dispose_db_pool_on_fork)
    ca._dispose_db_pool_on_fork()
    from celery.signals import worker_process_init
    connected = [r for r in worker_process_init.receivers
                 if "dispose_db_pool_on_fork" in str(r)]
    assert connected, "worker_process_init handler not connected"


def test_generate_report_marks_failed_on_fresh_session():
    import worker.tasks as tasks
    src = inspect.getsource(tasks.generate_report)
    # The old code re-queried on the failed session (db.query(Report)
    # inside the except); the fix opens a fresh SessionLocal and
    # skips the marking entirely on DB errors.
    assert "DBAPIError" in src
    assert "fresh" in src.lower()
    # No `db.query(Report)` after the except — the only Report query
    # on the task's own session is the initial lookup.
    after_except = src.split("except Exception", 1)[1]
    assert "db.query(Report)" not in after_except


def test_aggregation_lock_cleared_on_fresh_session():
    import worker.celery_app as ca
    src = inspect.getsource(ca.aggregate_syslog_minutes)
    assert "aggregation_lock" in src
    assert "fresh" in src.lower()
