"""A2 scheduled-scan time-of-day + A3 MAC -> manufacturer (Round 2).

Covers: schedule_time next-run math (daily/weekly/monthly/once,
DST-aware London times, invalid inputs), ScheduleIn validation,
the OUI lookup (known prefixes, separators/case, unknown/random
OUIs -> None), the scanner vendor helper, and migration 0019
upgrade/downgrade on SQLite (same _run pattern as
test_migrations_downgrade.py).
"""
from __future__ import annotations

import importlib.util
from datetime import datetime
from pathlib import Path

import pytest
from sqlalchemy import create_engine, inspect, text
from alembic.operations import Operations
from alembic.runtime.migration import MigrationContext

from backend.app.services.schedule_time import (
    next_run_for, next_run_local_iso, validate_run_time, validate_timezone)
from backend.app.services.oui import lookup_vendor, normalise_prefix, oui_stats
from backend.app.schemas import ScheduleIn

ROOT = Path(__file__).resolve().parents[1]
VERSIONS = ROOT / "backend" / "alembic" / "versions"


# --- A2: schedule_time -------------------------------------------------------

def test_daily_next_run_london_winter():
    # 2026-11-28 is a Saturday in GMT (UTC+0). "Tomorrow" 02:00 London
    # is 02:00 UTC; a 01:00 creation the same day fires at 02:00 today.
    from_dt = datetime(2026, 11, 28, 1, 0, 0)
    nxt = next_run_for("daily", run_time="02:00", timezone_name="Europe/London", from_dt=from_dt)
    assert nxt == datetime(2026, 11, 28, 2, 0, 0)


def test_daily_next_run_already_passed_goes_tomorrow():
    from_dt = datetime(2026, 11, 28, 3, 0, 0)  # after 02:00
    nxt = next_run_for("daily", run_time="02:00", timezone_name="Europe/London", from_dt=from_dt)
    assert nxt == datetime(2026, 11, 29, 2, 0, 0)


def test_daily_next_run_london_summer_is_bst():
    # 2026-07-01: London is BST (UTC+1), so 02:00 local = 01:00 UTC.
    from_dt = datetime(2026, 7, 1, 0, 30, 0)
    nxt = next_run_for("daily", run_time="02:00", timezone_name="Europe/London", from_dt=from_dt)
    assert nxt == datetime(2026, 7, 1, 1, 0, 0)


def test_daily_next_run_other_timezone():
    # 09:30 in New York (EST, UTC-5 in January) = 14:30 UTC.
    from_dt = datetime(2026, 1, 15, 12, 0, 0)
    nxt = next_run_for("daily", run_time="09:30", timezone_name="America/New_York", from_dt=from_dt)
    assert nxt == datetime(2026, 1, 15, 14, 30, 0)


def test_weekly_advances_seven_days_at_run_time():
    # Fired Monday 2026-11-30 02:00 London; next is Monday 2026-12-07 02:00.
    from_dt = datetime(2026, 11, 30, 2, 0, 30)
    nxt = next_run_for("weekly", run_time="02:00", timezone_name="Europe/London", from_dt=from_dt)
    assert nxt == datetime(2026, 12, 7, 2, 0, 0)


def test_monthly_clamps_to_last_day():
    # Fired 31 Jan 02:00; February has 28 days in 2026 -> 28 Feb 02:00.
    from_dt = datetime(2026, 1, 31, 2, 0, 30)
    nxt = next_run_for("monthly", run_time="02:00", timezone_name="Europe/London", from_dt=from_dt)
    assert nxt == datetime(2026, 2, 28, 2, 0, 0)


def test_monthly_this_month_when_still_ahead():
    from_dt = datetime(2026, 1, 10, 1, 0, 0)
    nxt = next_run_for("monthly", run_time="02:00", timezone_name="Europe/London", from_dt=from_dt)
    assert nxt == datetime(2026, 1, 10, 2, 0, 0)


def test_once_with_run_time_next_occurrence():
    from_dt = datetime(2026, 11, 28, 3, 0, 0)
    nxt = next_run_for("once", run_time="02:00", timezone_name="Europe/London", from_dt=from_dt)
    assert nxt == datetime(2026, 11, 29, 2, 0, 0)


def test_once_without_run_time_is_now():
    from_dt = datetime(2026, 11, 28, 3, 0, 0)
    assert next_run_for("once", from_dt=from_dt) == from_dt


def test_no_run_time_keeps_pre_a2_behaviour():
    from_dt = datetime(2026, 11, 28, 12, 0, 0)
    assert next_run_for("daily", from_dt=from_dt) == datetime(2026, 11, 29, 12, 0, 0)
    assert next_run_for("weekly", from_dt=from_dt) == datetime(2026, 12, 5, 12, 0, 0)
    assert next_run_for("monthly", from_dt=from_dt) == datetime(2026, 12, 28, 12, 0, 0)
    assert next_run_for("interval", interval_minutes=30, from_dt=from_dt) == datetime(2026, 11, 28, 12, 30, 0)
    assert next_run_for("hourly", from_dt=from_dt) == datetime(2026, 11, 28, 13, 0, 0)


def test_next_run_local_iso_renders_offset():
    # 02:00 UTC in July London is 03:00 BST (+01:00).
    iso = next_run_local_iso(datetime(2026, 7, 1, 2, 0, 0), "Europe/London")
    assert iso == "2026-07-01T03:00:00+01:00"
    assert next_run_local_iso(None, "Europe/London") is None


def test_validate_run_time_and_timezone():
    assert validate_run_time("09:30") == "09:30"
    assert validate_run_time(None) is None
    assert validate_run_time("") is None
    for bad in ("9:30", "24:00", "12:60", "noon", "02:00:00"):
        with pytest.raises(ValueError):
            validate_run_time(bad)
    assert validate_timezone("Europe/London") == "Europe/London"
    assert validate_timezone(None) == "Europe/London"
    with pytest.raises(ValueError):
        validate_timezone("Mars/Olympus")


# --- A2: ScheduleIn validation ----------------------------------------------

def test_schedule_in_accepts_daily_with_time_and_defaults_london():
    s = ScheduleIn(name="nightly", targets=["192.168.1.17"], schedule_type="daily",
                   run_time="02:00")
    assert s.run_time == "02:00"
    assert s.timezone == "Europe/London"


def test_schedule_in_rejects_run_time_for_interval_and_cron():
    with pytest.raises(ValueError):
        ScheduleIn(name="x", targets=["192.168.1.17"], schedule_type="interval",
                   interval_minutes=30, run_time="02:00")
    with pytest.raises(ValueError):
        ScheduleIn(name="x", targets=["192.168.1.17"], schedule_type="cron",
                   cron_expression="0 2 * * *", run_time="02:00")


def test_schedule_in_rejects_bad_time_and_timezone():
    with pytest.raises(ValueError):
        ScheduleIn(name="x", targets=["192.168.1.17"], schedule_type="daily",
                   run_time="25:00")
    with pytest.raises(ValueError):
        ScheduleIn(name="x", targets=["192.168.1.17"], schedule_type="daily",
                   run_time="02:00", timezone="Nowhere/Special")


# --- A3: OUI lookup ----------------------------------------------------------

def test_oui_stats_bundled_file_present():
    stats = oui_stats()
    assert stats["count"] >= 10000
    assert stats["source"] and "ieee.org" in stats["source"]


def test_oui_known_vendors():
    assert lookup_vendor("E8:0A:B9:12:34:56") == "Cisco Systems, Inc"
    assert lookup_vendor("00:1B:63:AA:BB:CC") == "Apple, Inc."
    assert lookup_vendor("B8-27-EB-00-11-22") == "Raspberry Pi Foundation"
    assert lookup_vendor("d850e6aabbcc") == "ASUSTek COMPUTER INC."


def test_oui_unknown_and_random_return_none_not_crash():
    assert lookup_vendor("DE:AD:BE:EF:00:01") is None  # unassigned OUI
    assert lookup_vendor("02:00:00:00:00:01") is None  # locally administered
    assert lookup_vendor("not-a-mac") is None
    assert lookup_vendor("") is None
    assert lookup_vendor(None) is None


def test_normalise_prefix():
    assert normalise_prefix("e8-0a-b9-12-34-56") == "E80AB9"
    assert normalise_prefix("E80AB9") == "E80AB9"
    assert normalise_prefix("short") is None
    assert normalise_prefix(None) is None


def test_scanner_vendor_helper_prefers_xml_then_oui_then_none():
    from scanner.nmap_runner import _vendor_for
    assert _vendor_for("E8:0A:B9:12:34:56", "Nmap Vendor") == "Nmap Vendor"
    assert _vendor_for("E8:0A:B9:12:34:56", None) == "Cisco Systems, Inc"
    assert _vendor_for("DE:AD:BE:EF:00:01", None) is None
    assert _vendor_for(None, None) is None


# --- Migration 0019 ----------------------------------------------------------

def _load_module(path: Path):
    spec = importlib.util.spec_from_file_location(f"mig_{path.stem}", str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _run(mod, direction: str, engine):
    from alembic import op as real_op
    with engine.connect() as conn:
        ctx = MigrationContext.configure(conn)
        with ctx.begin_transaction(_per_migration=True):
            with Operations.context(ctx):
                getattr(mod, direction)()


def test_migration_0019_up_down_up_on_sqlite():
    mod = _load_module(VERSIONS / "0019_schedule_time_oui.py")
    assert mod.revision == "0019"
    assert mod.down_revision == "0017"
    engine = create_engine("sqlite://")
    with engine.begin() as conn:
        conn.execute(text("CREATE TABLE scheduled_scans (id CHAR(32) PRIMARY KEY)"))
    _run(mod, "upgrade", engine)
    cols = {c["name"] for c in inspect(engine).get_columns("scheduled_scans")}
    assert "run_time" in cols and "timezone" in cols
    _run(mod, "downgrade", engine)
    cols = {c["name"] for c in inspect(engine).get_columns("scheduled_scans")}
    assert "run_time" not in cols and "timezone" not in cols
    _run(mod, "upgrade", engine)
    cols = {c["name"] for c in inspect(engine).get_columns("scheduled_scans")}
    assert "run_time" in cols and "timezone" in cols
