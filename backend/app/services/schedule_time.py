"""Time-of-day scheduling for scheduled scans (A2, Round 2).

A scheduled scan may carry a ``run_time`` ("HH:MM", 24-hour clock) and
a ``timezone`` (IANA name, default ``Europe/London``) alongside its
``schedule_type`` (daily / weekly / monthly / once). ``next_run`` is
always stored in UTC (naive, as every other timestamp in the app);
the schedule's timezone only decides *which* UTC instant a given
local time means, and the API also returns ``next_run_local`` — the
same instant rendered in the schedule's timezone — for display.

Rules:
- daily: the next occurrence of run_time strictly after ``from_dt``.
- weekly: run_time on the same weekday 7 days after the last run's
  date (anchor = the date ``from_dt`` falls on in the schedule's
  timezone, so a schedule created/fired on a Monday keeps firing on
  Mondays at run_time).
- monthly: run_time on the same day-of-month in the next calendar
  month, clamped to that month's last day (31 Jan -> 28 Feb; the
  anchor then becomes the 28th — documented, predictable).
- once: the next occurrence of run_time (today if still ahead, else
  tomorrow); without run_time, ``from_dt`` itself (due immediately).
- hourly / interval / cron: run_time is rejected at the API layer, so
  these paths never see one; they keep their pre-A2 behaviour
  (hourly +1h, interval +N min, croniter next occurrence, all UTC).
- A schedule without run_time keeps its pre-A2 behaviour exactly
  (daily +24h, weekly +7d, monthly +30d from ``from_dt``).

All computation uses stdlib :mod:`zoneinfo` (Python 3.9+). The
``tzdata`` package is a declared backend dependency so the zone
database exists even in slim images without /usr/share/zoneinfo.
DST gaps/overlaps resolve the way zoneinfo resolves them (fold=0);
a run_time inside a spring-forward gap fires at the post-gap wall
time — documented here rather than silently shifted by an hour.
"""
from __future__ import annotations

import calendar
import re
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

DEFAULT_TIMEZONE = "Europe/London"

_TIME_RE = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")


def validate_run_time(value: str | None) -> str | None:
    """Normalise "HH:MM" (or None/"" -> None); ValueError when malformed."""
    if value is None or (isinstance(value, str) and not value.strip()):
        return None
    if not isinstance(value, str) or not _TIME_RE.match(value.strip()):
        raise ValueError(f"run_time must be 'HH:MM' (24-hour), got {value!r}")
    return value.strip()


def validate_timezone(name: str | None) -> str:
    """Normalise an IANA timezone name (None/"" -> default); ValueError when unknown."""
    if name is None or (isinstance(name, str) and not name.strip()):
        return DEFAULT_TIMEZONE
    tz = str(name).strip()
    try:
        ZoneInfo(tz)
    except (ZoneInfoNotFoundError, ValueError, KeyError):
        raise ValueError(f"Unknown timezone: {tz!r}")
    return tz


def _to_aware_utc(dt: datetime | None) -> datetime:
    if dt is None:
        dt = datetime.utcnow()
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _at_local_time(day, hh: int, mm: int, tz: ZoneInfo) -> datetime:
    """Aware UTC instant for ``day`` at HH:MM in ``tz``."""
    local = datetime(day.year, day.month, day.day, hh, mm, tzinfo=tz)
    return local.astimezone(timezone.utc)


def _next_daily(from_dt: datetime, hh: int, mm: int, tz: ZoneInfo) -> datetime:
    local_now = from_dt.astimezone(tz)
    candidate = _at_local_time(local_now.date(), hh, mm, tz)
    if candidate <= from_dt:
        candidate = _at_local_time(local_now.date() + timedelta(days=1), hh, mm, tz)
    return candidate


def _next_weekly(from_dt: datetime, hh: int, mm: int, tz: ZoneInfo) -> datetime:
    local_now = from_dt.astimezone(tz)
    return _at_local_time(local_now.date() + timedelta(days=7), hh, mm, tz)


def _next_monthly(from_dt: datetime, hh: int, mm: int, tz: ZoneInfo) -> datetime:
    local_now = from_dt.astimezone(tz)
    year, month = local_now.year, local_now.month
    # If this month's run day (same day-of-month as from_dt) at run_time
    # is still ahead, take it; otherwise the same day next month.
    day = min(local_now.day, calendar.monthrange(year, month)[1])
    candidate = _at_local_time(local_now.date().replace(day=day), hh, mm, tz)
    if candidate > from_dt:
        return candidate
    month += 1
    if month > 12:
        month, year = 1, year + 1
    day = min(local_now.day, calendar.monthrange(year, month)[1])
    return _at_local_time(datetime(year, month, day).date(), hh, mm, tz)


def next_run_for(schedule_type: str, *, run_time: str | None = None,
                 timezone_name: str | None = None,
                 interval_minutes: int | None = None,
                 cron_expression: str | None = None,
                 from_dt: datetime | None = None) -> datetime | None:
    """Next run (naive UTC) after ``from_dt`` (default now), or None.

    ``schedule_type`` is the stored value ("once"/"hourly"/"daily"/
    "weekly"/"monthly"/"interval"/"cron"/"custom"). ``run_time`` /
    ``timezone_name`` are validated when given (ValueError otherwise).
    "once" without run_time returns ``from_dt`` (due immediately, as
    before); "once" with run_time returns its next occurrence.
    """
    now = _to_aware_utc(from_dt)
    st = getattr(schedule_type, "value", schedule_type)
    st = str(st)
    rt = validate_run_time(run_time)
    tz_name = validate_timezone(timezone_name)
    tz = ZoneInfo(tz_name)

    if st == "once":
        if rt is None:
            return now.replace(tzinfo=None)
        hh, mm = int(rt[:2]), int(rt[3:])
        return _next_daily(now, hh, mm, tz).replace(tzinfo=None)
    if st == "interval":
        return (now + timedelta(minutes=interval_minutes or 60)).replace(tzinfo=None)
    if st in ("cron", "custom") and cron_expression:
        from croniter import croniter
        return croniter(cron_expression, now.replace(tzinfo=None)).get_next(datetime)
    if rt is not None:
        hh, mm = int(rt[:2]), int(rt[3:])
        if st == "daily":
            return _next_daily(now, hh, mm, tz).replace(tzinfo=None)
        if st == "weekly":
            return _next_weekly(now, hh, mm, tz).replace(tzinfo=None)
        if st == "monthly":
            return _next_monthly(now, hh, mm, tz).replace(tzinfo=None)
        # hourly with a run_time is rejected at the API layer; fall back
        # to the pre-A2 behaviour rather than guessing.
        return (now + timedelta(hours=1)).replace(tzinfo=None)
    # No run_time: pre-A2 behaviour, unchanged.
    deltas = {"hourly": timedelta(hours=1), "daily": timedelta(days=1),
              "weekly": timedelta(weeks=1), "monthly": timedelta(days=30)}
    delta = deltas.get(st)
    return (now + delta).replace(tzinfo=None) if delta else (now + timedelta(days=1)).replace(tzinfo=None)


def next_run_local_iso(next_run_utc: datetime | None, timezone_name: str | None = None) -> str | None:
    """``next_run`` rendered as ISO-8601 in the schedule's timezone (with offset), or None."""
    if next_run_utc is None:
        return None
    tz = ZoneInfo(validate_timezone(timezone_name))
    aware = _to_aware_utc(next_run_utc).astimezone(tz)
    return aware.isoformat()
