"""NetBox write-back per-run site selection (Write-back page).

Auto preserves legacy resolution (configured default included);
existing/new choices override mapping/prefix/default, bind into
scope + diff hash + run snapshot, create only on approved apply in
review/assisted, queue in strict, and queue on clash/stale picks.
Mock NetBox only — live NetBox data is never touched.
"""
import pytest

from backend.app.services.netbox_writeback import (
    Planner, diff_hash, fetch_snapshot, list_netbox_sites, make_plan,
    parse_scope, parse_site_selection, persist_dry_run, preview_scope,
    scope_summary,
)
from tests.test_netbox_writeback_1_35_0 import MockNetBox, candidate, config


def plan_with_site(session, cfg, mock, site, candidates=None):
    scope = parse_scope({"candidate_source": "discovery", "site": site})
    planner = Planner(session, cfg, fetch_snapshot(mock),
                      site_override=scope["site"])
    return planner.plan(candidates or [candidate()]), scope


def site_item(items):
    return next(i for i in items if i["object_type"] == "site")


def test_parse_site_selection_validation():
    assert parse_site_selection(None)["mode"] == "auto"
    assert parse_site_selection({"mode": "auto"})["name"] is None
    new = parse_site_selection({"mode": "new", "name": "Branch Office"})
    assert new["slug"] == "branch-office"
    assert new["netbox_id"] is None
    existing = parse_site_selection(
        {"mode": "existing", "netbox_id": 7, "name": "Home",
         "slug": "home", "save_as_default": True})
    assert existing["netbox_id"] == 7
    assert existing["save_as_default"] is True
    for bad in ({"mode": "guess"},
                {"mode": "new"},
                {"mode": "new", "name": "x" * 101},
                {"mode": "new", "name": "Home", "slug": "Not A Slug!"},
                {"mode": "existing", "name": "Home", "slug": "home"},
                {"mode": "existing", "netbox_id": 0, "name": "Home",
                 "slug": "home"},
                "home"):
        with pytest.raises(ValueError):
            parse_site_selection(bad)
    # Scope canonicalisation carries the choice; summary labels it.
    scope = parse_scope({"site": {"mode": "new", "name": "Lab"}})
    assert scope["site"]["slug"] == "lab"
    assert "Lab (lab, new site)" in scope_summary(scope)["site_label"]
    assert scope_summary(parse_scope({}))["scoped"] is False


def test_auto_preserves_configured_default(db):
    from backend.app.database import SessionLocal
    session = SessionLocal()
    try:
        mock = MockNetBox({"site": [
            {"id": 5, "name": "Home", "slug": "home"}]})
        items, _scope = plan_with_site(
            session, config(), mock, {"mode": "auto"})
        site = site_item(items)
        assert site["action"] == "noop"
        assert site["name"] == "Home"
        assert site["evidence"]["source"] == "configured_default_site"
    finally:
        session.close()


def test_existing_site_overrides_default(db):
    from backend.app.database import SessionLocal
    session = SessionLocal()
    try:
        mock = MockNetBox({"site": [
            {"id": 5, "name": "Home", "slug": "home"},
            {"id": 9, "name": "Office", "slug": "office"}]})
        items, _scope = plan_with_site(
            session, config(), mock,
            {"mode": "existing", "netbox_id": 9, "name": "Office",
             "slug": "office"})
        site = site_item(items)
        assert site["action"] == "noop"
        assert site["netbox_id"] == 9
        assert site["evidence"]["source"] == \
            "selected_on_writeback_page"
        device = next(i for i in items if i["object_type"] == "device")
        assert device["payload"]["site"] == {"$ref": "site:office"}
    finally:
        session.close()


def test_existing_site_missing_or_renamed_queues(db):
    from backend.app.database import SessionLocal
    session = SessionLocal()
    try:
        mock = MockNetBox({"site": [
            {"id": 9, "name": "HQ", "slug": "hq"}]})
        items, _ = plan_with_site(
            session, config(), mock,
            {"mode": "existing", "netbox_id": 42, "name": "Office",
             "slug": "office"})
        site = site_item(items)
        assert site["action"] == "unresolved"
        assert site["reason_code"] == "selected_site_missing"
        items, _ = plan_with_site(
            session, config(), mock,
            {"mode": "existing", "netbox_id": 9, "name": "Office",
             "slug": "office"})
        site = site_item(items)
        assert site["action"] == "unresolved"
        assert site["reason_code"] == "ambiguous_site"
        assert site["candidates"][0]["name"] == "HQ"
    finally:
        session.close()


def test_new_site_create_review_queue_strict(db):
    from backend.app.database import SessionLocal
    session = SessionLocal()
    try:
        mock = MockNetBox({"site": [
            {"id": 5, "name": "Home", "slug": "home"}]})
        items, _ = plan_with_site(
            session, config(mode="review"), mock,
            {"mode": "new", "name": "Branch Office"})
        site = site_item(items)
        assert site["action"] == "create"
        assert site["payload"]["name"] == "Branch Office"
        assert site["payload"]["slug"] == "branch-office"
        # Nothing written during planning.
        assert all(c[0] == "GET" for c in mock.calls)

        items, _ = plan_with_site(
            session, config(mode="strict"), mock,
            {"mode": "new", "name": "Branch Office"})
        site = site_item(items)
        assert site["action"] == "unresolved"
        assert site["reason_code"] == "missing_site"

        # Exact existing match is a no-op, not a duplicate create.
        items, _ = plan_with_site(
            session, config(mode="strict"), mock,
            {"mode": "new", "name": "Home", "slug": "home"})
        assert site_item(items)["action"] == "noop"
    finally:
        session.close()


def test_new_site_clash_queues(db):
    from backend.app.database import SessionLocal
    session = SessionLocal()
    try:
        mock = MockNetBox({"site": [
            {"id": 5, "name": "Home", "slug": "home"}]})
        for site in ({"mode": "new", "name": "House", "slug": "home"},
                     {"mode": "new", "name": "Home", "slug": "house"}):
            items, _ = plan_with_site(session, config(), mock, site)
            item = site_item(items)
            assert item["action"] == "unresolved"
            assert item["reason_code"] == "ambiguous_site"
    finally:
        session.close()


def test_site_bound_into_diff_hash_and_snapshot(db):
    from backend.app.database import SessionLocal
    session = SessionLocal()
    try:
        cfg = config()
        mock = MockNetBox({"site": [
            {"id": 5, "name": "Home", "slug": "home"},
            {"id": 9, "name": "Office", "slug": "office"}]})
        hashes = {}
        for label, site in (
                ("auto", {"mode": "auto"}),
                ("office", {"mode": "existing", "netbox_id": 9,
                            "name": "Office", "slug": "office"})):
            items, scope = plan_with_site(session, cfg, mock, site)
            hashes[label] = diff_hash(items, cfg, scope=scope)
        assert hashes["auto"] != hashes["office"]

        scope = parse_scope({
            "candidate_source": "scan_inventory",
            "site": {"mode": "new", "name": "Lab",
                     "save_as_default": True}})
        items, _c, _s = make_plan(session, cfg, mock, scope=scope)
        run = persist_dry_run(session, cfg, items, scope=scope)
        assert run.config_snapshot["scope"]["site"]["name"] == "Lab"
        assert "Lab (lab, new site)" in \
            run.config_snapshot["scope_summary"]["site_label"]
        # Apply re-plan with the stored scope reproduces the hash.
        items2, _c, _s = make_plan(
            session, cfg, mock,
            scope=run.config_snapshot["scope"])
        assert diff_hash(items2, cfg,
                         scope=run.config_snapshot["scope"]) == \
            run.diff_hash
    finally:
        session.close()


def test_list_sites_and_preview_label(db):
    from backend.app.database import SessionLocal
    session = SessionLocal()
    try:
        mock = MockNetBox({"site": [
            {"id": 9, "name": "Office", "slug": "office"},
            {"id": 5, "name": "Home", "slug": "home"}]})
        sites = list_netbox_sites(mock)
        assert [s["name"] for s in sites] == ["Home", "Office"]
        assert all(c[0] == "GET" for c in mock.calls)
        scope = parse_scope({
            "candidate_source": "scan_inventory",
            "site": {"mode": "existing", "netbox_id": 9,
                     "name": "Office", "slug": "office"}})
        preview = preview_scope(session, scope)
        assert "Office (office, existing NetBox site)" in \
            preview["summary"]["site_label"]
        assert any("Site for this run: Office" in w
                   for w in preview["warnings"])
    finally:
        session.close()
