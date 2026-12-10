"""NetBox write-back 1.35.9: per-run slug overrides + schedule.

Slugs: tag/tenant/role apply to every candidate; manufacturer/
device-type/platform set placeholders only (discovered evidence is
never overwritten); untouched = configured settings; explicit
clashes queue unresolved, nothing renamed; choices bind into the
scope/diff hash/run snapshot. Schedule: OFF + dry-run-only by
default, snapshot semantics, auto-apply gates (review/strict never
auto-apply), run lock/overlap skip, catch-up-once, audit entries.
Mock NetBox only — live NetBox data/settings are never touched.
"""
import json
from datetime import datetime, timedelta

import pytest

from backend.app.models import AuditLog, Setting
from backend.app.services.netbox_writeback import (
    Planner, WritebackBusy, check_due_writeback_schedule,
    claim_writeback_lock, compute_schedule_next, diff_hash,
    fetch_snapshot, load_writeback_schedule, parse_scope,
    parse_slug_overrides, persist_dry_run, preview_scope,
    release_writeback_lock, run_scheduled_writeback,
    save_writeback_schedule, schedule_out, scoped_config,
    slug_overrides_label, validate_schedule,
)
from tests.test_netbox_writeback_1_35_0 import MockNetBox, candidate, config

HOME = {"site": [{"id": 5, "name": "Home", "slug": "home"}]}


def plan(session, cfg, mock, slugs=None, candidates=None, site=None):
    scope = parse_scope({"candidate_source": "discovery",
                         "site": site or {"mode": "auto"},
                         "slugs": slugs or {}})
    planner = Planner(session, scoped_config(cfg, scope),
                      fetch_snapshot(mock), site_override=scope["site"],
                      slug_overrides=scope["slugs"])
    return planner.plan(candidates or [candidate()]), scope


def item(items, kind):
    return next(i for i in items if i["object_type"] == kind)


def test_parse_slug_overrides_validation():
    out = parse_slug_overrides({"role": {"name": "Core Switch"},
                                "save_as_defaults": True})
    assert out["role"] == {"name": "Core Switch", "slug": "core-switch"}
    assert out["tag"] is None and out["save_as_defaults"] is True
    assert parse_slug_overrides(None)["tenant"] is None
    for bad in ({"role": {"slug": "x"}}, {"role": {"name": "x" * 101}},
                {"role": {"name": "Ok", "slug": "Not Slug!"}},
                {"site": {"name": "Home"}}, {"bogus": {}}, "role"):
        with pytest.raises(ValueError):
            parse_slug_overrides(bad)
    assert "Role Core Switch (core-switch)" in slug_overrides_label(out)
    assert slug_overrides_label(parse_slug_overrides(None)) == \
        "Configured defaults"


def test_tag_tenant_role_override_all_candidates(db):
    from backend.app.database import SessionLocal
    session = SessionLocal()
    try:
        mock = MockNetBox(HOME)
        items, scope = plan(session, config(), mock, slugs={
            "tag": {"name": "MosNIC sync", "slug": "mosnic-sync"},
            "tenant": {"name": "Household"},
            "role": {"name": "Core switch", "slug": "core-sw"}})
        assert item(items, "tag")["mosnic_key"] == "tag:mosnic-sync"
        assert item(items, "tag")["action"] == "create"
        tenant = item(items, "tenant")
        assert tenant["payload"]["slug"] == "household"
        assert tenant["evidence"]["source"] == \
            "selected_on_writeback_page"
        role = item(items, "role")  # overrides the Switch hint
        assert role["mosnic_key"] == "role:core-sw"
        device = item(items, "device")
        assert device["payload"]["tenant"] == {"$ref": "tenant:household"}
        assert device["payload"]["role"] == {"$ref": "role:core-sw"}
        assert {"name": "MosNIC sync", "slug": "mosnic-sync"} in \
            device["payload"]["tags"]
        # Bound into diff hash: different slugs, different hash.
        items2, scope2 = plan(session, config(), MockNetBox(HOME))
        assert diff_hash(items, scoped_config(config(), scope),
                         scope=scope) != \
            diff_hash(items2, scoped_config(config(), scope2),
                      scope=scope2)
        run = persist_dry_run(session, config(), items, scope=scope)
        assert run.config_snapshot["scope"]["slugs"]["role"]["slug"] \
            == "core-sw"
        assert "Core switch" in \
            run.config_snapshot["scope_summary"]["slugs_label"]
        assert all(c[0] == "GET" for c in mock.calls)
    finally:
        session.close()


def test_untouched_slugs_preserve_settings(db):
    from backend.app.database import SessionLocal
    session = SessionLocal()
    try:
        items, _ = plan(session, config(), MockNetBox(HOME))
        assert item(items, "tag")["mosnic_key"] == \
            "tag:mosnic-discovered"
        assert item(items, "role")["mosnic_key"] == "role:switch"
        assert not [i for i in items if i["object_type"] == "tenant"]
    finally:
        session.close()


def test_placeholder_slugs_only_without_evidence(db):
    from backend.app.database import SessionLocal
    session = SessionLocal()
    try:
        slugs = {"manufacturer": {"name": "Generic OEM",
                                  "slug": "generic-oem"},
                 "device_type": {"name": "Generic box",
                                 "slug": "generic-box"},
                 "platform": {"name": "Generic OS",
                              "slug": "generic-os"}}
        unknown = candidate(manufacturer=None, model=None,
                            platform=None, modules=[])
        items, _ = plan(session, config(), MockNetBox(HOME),
                        slugs=slugs, candidates=[unknown])
        assert item(items, "manufacturer")["mosnic_key"] == \
            "manufacturer:generic-oem"
        dtype = item(items, "device_type")
        assert dtype["payload"]["slug"] == "generic-box"
        assert item(items, "platform")["mosnic_key"] == \
            "platform:generic-os"
        # Discovered evidence wins over placeholders.
        items, _ = plan(session, config(), MockNetBox(HOME), slugs=slugs)
        assert item(items, "manufacturer")["mosnic_key"] == \
            "manufacturer:cisco"
        assert item(items, "platform")["mosnic_key"] == "platform:ios"
    finally:
        session.close()


def test_explicit_slug_clash_queues_never_renames(db):
    from backend.app.database import SessionLocal
    session = SessionLocal()
    try:
        seed = dict(HOME)
        seed["role"] = [{"id": 7, "name": "Switch", "slug": "core-sw"}]
        seed["tenant"] = [{"id": 8, "name": "Other", "slug": "household"}]
        seed["tag"] = [{"id": 9, "name": "Other tag",
                        "slug": "mosnic-sync"}]
        items, _ = plan(session, config(), MockNetBox(seed), slugs={
            "tag": {"name": "MosNIC sync", "slug": "mosnic-sync"},
            "tenant": {"name": "Household"},
            "role": {"name": "Core switch", "slug": "core-sw"}})
        for kind in ("tag", "tenant", "role"):
            row = item(items, kind)
            assert row["action"] == "unresolved", kind
            assert row["reason_code"] == f"ambiguous_{kind}"
        # Exact match is a no-op.
        seed["role"] = [{"id": 7, "name": "Core switch",
                         "slug": "core-sw"}]
        items, _ = plan(session, config(), MockNetBox(seed), slugs={
            "role": {"name": "Core switch", "slug": "core-sw"}})
        assert item(items, "role")["action"] == "noop"
        # Strict: missing explicit tenant queues, never creates.
        items, _ = plan(session, config(mode="strict"),
                        MockNetBox(HOME),
                        slugs={"tenant": {"name": "Household"}})
        tenant = item(items, "tenant")
        assert tenant["action"] == "unresolved"
        assert tenant["reason_code"] == "missing_tenant"
    finally:
        session.close()


def test_preview_shows_slugs(db):
    from backend.app.database import SessionLocal
    session = SessionLocal()
    try:
        scope = parse_scope({
            "candidate_source": "scan_inventory",
            "slugs": {"role": {"name": "Core switch"}}})
        out = preview_scope(session, scope)
        assert "core-switch" in out["summary"]["slugs_label"]
        assert any("Slugs for this run" in w for w in out["warnings"])
    finally:
        session.close()


# --- schedule ---------------------------------------------------------------

def _schedule(**kw):
    base = {"enabled": True, "frequency": "daily", "run_time": "02:00",
            "timezone": "Europe/London", "auto_apply": False,
            "scope": {"candidate_source": "discovery",
                      "site": {"mode": "auto"},
                      "slugs": {"role": {"name": "Core switch"}}}}
    base.update(kw)
    return base


def test_schedule_defaults_off_dry_run_only(db):
    from backend.app.database import SessionLocal
    session = SessionLocal()
    try:
        schedule = load_writeback_schedule(session)
        assert schedule["enabled"] is False
        assert schedule["auto_apply"] is False
        assert schedule["scope"] is None
        assert check_due_writeback_schedule(session)["status"] == "idle"
        with pytest.raises(ValueError):
            validate_schedule({"enabled": True})  # no snapshot yet
        with pytest.raises(ValueError):
            validate_schedule(_schedule(frequency="cron",
                                        cron_expression="not cron"))
        with pytest.raises(ValueError):
            validate_schedule(_schedule(timezone="Nowhere/Special"))
        with pytest.raises(ValueError):
            validate_schedule(_schedule(interval_minutes=1,
                                        frequency="interval"))
    finally:
        session.close()


def test_schedule_next_run_timezones_and_presets():
    # Daily 02:00 Europe/London in summer = 01:00 UTC.
    nxt = compute_schedule_next(
        {"frequency": "daily", "run_time": "02:00",
         "timezone": "Europe/London"},
        from_dt=datetime(2026, 7, 1, 0, 0))
    assert nxt == datetime(2026, 7, 1, 1, 0)
    # Weekly Monday 09:30 UTC from a Wednesday.
    nxt = compute_schedule_next(
        {"frequency": "weekly", "run_time": "09:30",
         "timezone": "UTC", "weekday": 0},
        from_dt=datetime(2026, 7, 1, 12, 0))  # Wednesday
    assert nxt == datetime(2026, 7, 6, 9, 30)
    # Monthly clamps 31 -> Feb 28.
    nxt = compute_schedule_next(
        {"frequency": "monthly", "run_time": "03:00",
         "timezone": "UTC", "day_of_month": 31},
        from_dt=datetime(2026, 1, 31, 4, 0))
    assert nxt == datetime(2026, 2, 28, 3, 0)
    # Cron in timezone, interval, hourly.
    nxt = compute_schedule_next(
        {"frequency": "cron", "cron_expression": "30 2 * * *",
         "timezone": "Europe/London"},
        from_dt=datetime(2026, 7, 1, 0, 0))
    assert nxt == datetime(2026, 7, 1, 1, 30)
    assert compute_schedule_next(
        {"frequency": "interval", "interval_minutes": 90},
        from_dt=datetime(2026, 7, 1)) == datetime(2026, 7, 1, 1, 30)
    assert compute_schedule_next(
        {"frequency": "hourly", "run_time": "00:15",
         "timezone": "UTC"},
        from_dt=datetime(2026, 7, 1, 0, 20)) == \
        datetime(2026, 7, 1, 1, 15)
    out = schedule_out({**_schedule(), "next_run": "2026-07-01T01:00:00"})
    assert out["next_run_utc"] == "2026-07-01T01:00:00Z"
    assert out["next_run_local"].startswith("2026-07-01T02:00:00+01:00")
    assert "core-switch" in out["scope_summary"]["slugs_label"]


def _seed_config(session, **kw):
    values = {"netbox_writeback_enabled": "true",
              "netbox_writeback_mode": "review",
              "netbox_write_url": "http://netbox.test:8000",
              "netbox_write_token": "tok",
              "netbox_writeback_default_site_name": "Home",
              "netbox_writeback_default_site_slug": "home",
              "netbox_writeback_use_default_site": "true",
              "netbox_writeback_auto_apply": "false"}
    values.update(kw)
    for key, value in values.items():
        row = session.query(Setting).filter(Setting.key == key).first()
        if row is None:
            session.add(Setting(key=key, value=value))
        else:
            row.value = value
    session.commit()


def test_scheduled_run_dry_run_gates_and_audit(db):
    from backend.app.database import SessionLocal
    session = SessionLocal()
    try:
        _seed_config(session)  # review mode: never auto-apply
        save_writeback_schedule(session, _schedule(auto_apply=True))
        mock = MockNetBox(HOME)
        result = run_scheduled_writeback(session, trigger="scheduled",
                                         client=mock)
        assert result["status"] == "dry_run"
        assert result["applied"] is False
        assert result["gates"]["mode_assisted"] is False
        assert all(c[0] == "GET" for c in mock.calls)  # no writes
        schedule = load_writeback_schedule(session)
        assert schedule["last_status"] == "dry_run"
        assert schedule["last_run_id"] == result["run"]["id"]
        assert schedule["next_run"]  # advanced, no retry storm
        actions = [r.action for r in session.query(AuditLog).all()]
        assert "netbox_writeback_schedule_enable" in actions
        assert "netbox_writeback_schedule_run" in actions
    finally:
        session.close()


def test_scheduled_auto_apply_only_when_all_gates_on(db):
    from backend.app.database import SessionLocal
    session = SessionLocal()
    try:
        _seed_config(session, netbox_writeback_mode="assisted",
                     netbox_writeback_auto_apply="true")
        save_writeback_schedule(session, _schedule(auto_apply=True))
        mock = MockNetBox(HOME)
        result = run_scheduled_writeback(session, trigger="scheduled",
                                         client=mock)
        assert result["applied"] is True
        assert result["status"] in ("applied", "partial")
        assert any(c[0] == "POST" for c in mock.calls)
        assert not any(c[0] == "DELETE" for c in mock.calls)
        # Run now without confirmation stays dry-run.
        mock2 = MockNetBox(HOME)
        result = run_scheduled_writeback(
            session, trigger="schedule_run_now", client=mock2,
            confirm_auto=False)
        assert result["applied"] is False
        assert all(c[0] == "GET" for c in mock2.calls)
    finally:
        session.close()


def test_schedule_overlap_skip_and_lock(db):
    from backend.app.database import SessionLocal
    session = SessionLocal()
    try:
        _seed_config(session)
        save_writeback_schedule(session, _schedule())
        token = claim_writeback_lock(session, "manual_dry_run")
        try:
            with pytest.raises(WritebackBusy):
                claim_writeback_lock(session, "manual_apply")
            result = run_scheduled_writeback(
                session, trigger="scheduled", client=MockNetBox(HOME))
            assert result["status"] == "skipped_overlap"
            schedule = load_writeback_schedule(session)
            assert schedule["last_status"] == "skipped_overlap"
            assert schedule["next_run"]  # skipped occurrence advances
            actions = [r.action for r in session.query(AuditLog).all()]
            assert "netbox_writeback_schedule_skip" in actions
        finally:
            release_writeback_lock(session, token)
        # Lock free again.
        token = claim_writeback_lock(session, "manual_dry_run")
        release_writeback_lock(session, token)
    finally:
        session.close()


def test_schedule_catch_up_once_and_failure_advances(db):
    from backend.app.database import SessionLocal
    session = SessionLocal()
    try:
        _seed_config(session)
        save_writeback_schedule(session, _schedule())
        # next_run far in the past: one catch-up run, next from now.
        schedule = load_writeback_schedule(session)
        schedule["next_run"] = (datetime.utcnow()
                                - timedelta(days=9)).isoformat()
        row = session.query(Setting).filter(
            Setting.key == "netbox_writeback_schedule").first()
        row.value = json.dumps(schedule)
        session.commit()
        result = check_due_writeback_schedule(
            session, now=datetime.utcnow())
        # No client injected: NetBox unreachable in tests -> failed
        # is recorded and next_run still advances (no retry storm).
        assert result["status"] in ("failed", "dry_run")
        schedule = load_writeback_schedule(session)
        assert datetime.fromisoformat(schedule["next_run"]) > \
            datetime.utcnow() - timedelta(minutes=5)
        if result["status"] == "failed":
            actions = [r.action for r in session.query(AuditLog).all()]
            assert "netbox_writeback_schedule_fail" in actions
    finally:
        session.close()
