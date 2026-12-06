"""Multi-dashboard tabs (MosNIC 1.17.7, multi-dashboard-tabs-brief.md).

Covers:
- the `dashboard_tabs` envelope (default, validation, scope gate,
  corrupt stored value, empty layout means empty);
- GET /dashboard/widgets?tab= (Global default, engine tab layout,
  unknown tab -> 400, scope on every entry);
- GET /dashboard/engine/{slug}/summary per engine family (scan
  engines, finding engines, found/kinds/provider/latest-results
  sections, range filtering, archived exclusion, 403 without the
  view key, 403 when the engine is off, unknown slug -> 400);
- GET /dashboard/tabs (visible rows only, running dot, critical
  since `seen`, null badge for non-finding engines);
- the custom widget `tab` field (create/move/default/bad value);
- reset deletes dashboard_tabs;
- parse_layout keeps widgets added to the registry after a layout
  was saved hidden (the 13 summary widgets never appear on a
  pre-1.17.7 saved layout).

Seeds use the ORM directly — no engine runs, no network.
"""
import json
from datetime import datetime, timedelta

import pytest

from backend.app.database import SessionLocal
from backend.app.models import (
    Scan, ScanStatus, VulnerabilityFinding, engine_result_model,
    engine_run_model,
)
from backend.app.services.dashboard_widgets import (
    TAB_ORDER, WIDGET_BY_KEY, parse_layout,
)


def _login(client, username, password="Str0ngPass!"):
    r = client.post("/api/v1/auth/login",
                    data={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _make_user(client, admin_headers, username, role="junior"):
    r = client.post("/api/v1/users",
                    json={"username": username, "email": f"{username}@example.com",
                          "password": "Str0ngPass!", "role": role},
                    headers=admin_headers)
    assert r.status_code == 201, r.text
    return _login(client, username)


def _make_role_user(client, admin_headers, username, permissions):
    r = client.post("/api/v1/roles", json={
        "name": f"role-{username}", "permissions": permissions},
        headers=admin_headers)
    assert r.status_code == 201, r.text
    role_id = r.json()["id"]
    r = client.post("/api/v1/users", json={
        "username": username, "email": f"{username}@example.com",
        "password": "Str0ngPass!", "role_id": role_id}, headers=admin_headers)
    assert r.status_code == 201, r.text
    return _login(client, username)


def _enable_engine(client, auth_headers, slug):
    r = client.put("/api/v1/settings", json={f"{slug}_enabled": True},
                   headers=auth_headers)
    assert r.status_code == 200, r.text


def _tab_layout(*visible_keys):
    """A tab layout with exactly `visible_keys` showing (everything
    else hidden) — the shape the frontend saves for a tab."""
    return {"hidden": sorted(set(WIDGET_BY_KEY) - set(visible_keys)),
            "sizes": {}, "labels": {}, "order": []}


def _seed_scan(scan_type, status, **kw):
    db = SessionLocal()
    try:
        s = Scan(scan_type=scan_type, targets=["192.168.1.10"],
                 status=status, **kw)
        db.add(s)
        db.commit()
        return s.id
    finally:
        db.close()


def _seed_run(slug, status="completed", **kw):
    db = SessionLocal()
    try:
        model = engine_run_model(slug)
        run = model(target=kw.pop("target", "example.com"),
                    status=status, **kw)
        db.add(run)
        db.commit()
        return run.id
    finally:
        db.close()


def _seed_result(slug, run_id, kind, value, extra=None):
    db = SessionLocal()
    try:
        model = engine_result_model(slug)
        row = model(run_id=run_id, kind=kind, value=value,
                    extra=extra or {})
        db.add(row)
        db.commit()
        return row.id
    finally:
        db.close()


def _seed_finding(source, severity, created_at=None, archived=False):
    db = SessionLocal()
    try:
        f = VulnerabilityFinding(
            host="192.168.1.10", template_id=f"{source}-test",
            name=f"{source} test finding", severity=severity,
            source=source, matched_at="http://192.168.1.10/",
            created_at=created_at or datetime.utcnow(), archived=archived)
        db.add(f)
        db.commit()
        return f.id
    finally:
        db.close()


# --- dashboard_tabs envelope ------------------------------------------------

def test_tabs_default_is_global_empty(client, auth_headers):
    r = client.get("/api/v1/my-settings", headers=auth_headers)
    assert r.status_code == 200, r.text
    tabs = json.loads(r.json()["dashboard_tabs"])
    assert tabs == {"active": "global", "tabs": {}, "seen": {}}


def test_tabs_validation(client, auth_headers):
    # Unknown active tab.
    r = client.put("/api/v1/my-settings",
                   json={"dashboard_tabs": {"active": "zap", "tabs": {}, "seen": {}}},
                   headers=auth_headers)
    assert r.status_code == 400, r.text
    # Unknown tab inside tabs.
    r = client.put("/api/v1/my-settings",
                   json={"dashboard_tabs": {"active": "global",
                                            "tabs": {"zap": {"layout": {}}},
                                            "seen": {}}},
                   headers=auth_headers)
    assert r.status_code == 400, r.text
    # A KPI visible on an engine tab is a 400 (scope gate).
    r = client.put("/api/v1/my-settings",
                   json={"dashboard_tabs": {
                       "active": "masscan",
                       "tabs": {"masscan": {"layout": _tab_layout("kpi-scans")}},
                       "seen": {}}},
                   headers=auth_headers)
    assert r.status_code == 400, r.text
    assert "does not belong" in r.text
    # Another engine's summary widget visible on this tab is a 400.
    r = client.put("/api/v1/my-settings",
                   json={"dashboard_tabs": {
                       "active": "masscan",
                       "tabs": {"masscan": {"layout": _tab_layout("engine-nikto-summary")}},
                       "seen": {}}},
                   headers=auth_headers)
    assert r.status_code == 400, r.text
    # A bad seen timestamp is a 400.
    r = client.put("/api/v1/my-settings",
                   json={"dashboard_tabs": {"active": "global", "tabs": {},
                                            "seen": {"masscan": "not-a-date"}}},
                   headers=auth_headers)
    assert r.status_code == 400, r.text
    # A valid save round-trips: own summary + one shared widget.
    r = client.put("/api/v1/my-settings",
                   json={"dashboard_tabs": {
                       "active": "masscan",
                       "tabs": {"masscan": {
                           "layout": _tab_layout("engine-masscan-summary",
                                                 "activity-feed"),
                           "range": {"preset": "7d", "from": None, "to": None}}},
                       "seen": {"masscan": "2026-12-01T09:00:00Z"}}},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    tabs = json.loads(r.json()["dashboard_tabs"])
    assert tabs["active"] == "masscan"
    assert "engine-masscan-summary" not in tabs["tabs"]["masscan"]["layout"]["hidden"]
    assert tabs["seen"] == {"masscan": "2026-12-01T09:00:00Z"}


def test_tabs_empty_layout_means_empty(client, auth_headers):
    # A tab entry with a missing/empty layout stores the empty
    # default — a tab with no entry starts EMPTY.
    r = client.put("/api/v1/my-settings",
                   json={"dashboard_tabs": {
                       "active": "global",
                       "tabs": {"nikto": {"layout": {}}},
                       "seen": {}}},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    tabs = json.loads(r.json()["dashboard_tabs"])
    assert len(tabs["tabs"]["nikto"]["layout"]["hidden"]) == len(WIDGET_BY_KEY)


def test_tabs_corrupt_stored_value_defaults(client, auth_headers):
    # GET /my-settings returns the stored string verbatim (like
    # dashboard_layout) — the tolerance lives at the use sites:
    # a corrupt stored value must still read as the empty defaults
    # wherever the tabs state is actually consumed.
    db = SessionLocal()
    try:
        from backend.app.models import User, UserSetting
        user = db.query(User).filter(User.username == "admin").first()
        row = (db.query(UserSetting)
               .filter(UserSetting.user_id == user.id,
                       UserSetting.key == "dashboard_tabs").first())
        if row is None:
            row = UserSetting(user_id=user.id, key="dashboard_tabs",
                              value="not json at all")
            db.add(row)
        else:
            row.value = "not json at all"
        db.commit()
    finally:
        db.close()
    r = client.get("/api/v1/dashboard/widgets?tab=masscan", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert not any(w["visible"] for w in r.json()["widgets"])
    r = client.get("/api/v1/dashboard/tabs", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["tabs"][0]["slug"] == "global"


# --- GET /dashboard/widgets?tab= --------------------------------------------

def test_widgets_tab_param(client, auth_headers):
    _enable_engine(client, auth_headers, "masscan")
    r = client.get("/api/v1/dashboard/widgets", headers=auth_headers)
    assert r.status_code == 200, r.text
    widgets = {w["key"]: w for w in r.json()["widgets"]}
    assert len(widgets) == 42  # 25 built-ins (1.30.0 adds 3) + 13 engine-summary + 4 traffic (1.30.5)
    assert widgets["kpi-scans"]["scope"] == "global"
    assert widgets["activity-feed"]["scope"] == "all"
    assert widgets["engine-masscan-summary"]["scope"] == "masscan"
    assert widgets["engine-masscan-summary"]["permission"] == "masscan.view"
    assert widgets["engine-nmap-summary"]["permission"] == "scans.create"
    # No saved tab: the Masscan tab starts EMPTY.
    r = client.get("/api/v1/dashboard/widgets?tab=masscan", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert not any(w["visible"] for w in r.json()["widgets"])
    # Save a Masscan tab layout, then it applies only on that tab.
    client.put("/api/v1/my-settings",
               json={"dashboard_tabs": {
                   "active": "masscan",
                   "tabs": {"masscan": {"layout": _tab_layout("engine-masscan-summary")}},
                   "seen": {}}},
               headers=auth_headers)
    r = client.get("/api/v1/dashboard/widgets?tab=masscan", headers=auth_headers)
    visible = [w["key"] for w in r.json()["widgets"] if w["visible"]]
    assert visible == ["engine-masscan-summary"]
    r = client.get("/api/v1/dashboard/widgets", headers=auth_headers)
    visible = [w["key"] for w in r.json()["widgets"] if w["visible"]]
    assert "engine-masscan-summary" not in visible
    # Unknown tab is a 400.
    r = client.get("/api/v1/dashboard/widgets?tab=zap", headers=auth_headers)
    assert r.status_code == 400, r.text


# --- GET /dashboard/engine/{slug}/summary -----------------------------------

def test_summary_masscan_scan_engine(client, auth_headers):
    _enable_engine(client, auth_headers, "masscan")
    _seed_scan("masscan", ScanStatus.COMPLETED,
               hosts_discovered=3, ports_found=5)
    _seed_scan("masscan", ScanStatus.COMPLETED,
               hosts_discovered=2, ports_found=1)
    _seed_scan("masscan", ScanStatus.RUNNING)
    _seed_scan("masscan", ScanStatus.FAILED)
    _seed_scan("zmap", ScanStatus.COMPLETED,
               hosts_discovered=99, ports_found=99)
    r = client.get("/api/v1/dashboard/engine/masscan/summary",
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["slug"] == "masscan" and body["label"] == "Masscan"
    assert body["runs"] == {"completed": 2, "running": 1, "failed": 1,
                            "total": 4}
    assert len(body["latest"]) == 4
    assert body["scan_totals"] == {"hosts_discovered": 5, "ports_found": 6}
    assert body["findings"] is None
    assert body["found"] is None
    assert body["results_by_kind"] is None
    assert body["provider_checks"] is None
    assert body["latest_results"] is None


def test_summary_nmap_covers_all_scan_types(client, auth_headers):
    _seed_scan("standard", ScanStatus.COMPLETED,
               hosts_discovered=1, ports_found=2)
    _seed_scan("full", ScanStatus.COMPLETED,
               hosts_discovered=4, ports_found=8)
    _seed_scan("masscan", ScanStatus.COMPLETED,
               hosts_discovered=50, ports_found=50)
    r = client.get("/api/v1/dashboard/engine/nmap/summary",
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["runs"]["total"] == 2
    assert r.json()["scan_totals"] == {"hosts_discovered": 5,
                                       "ports_found": 10}


def test_summary_whatweb_findings_and_range(client, auth_headers):
    _enable_engine(client, auth_headers, "whatweb")
    _seed_run("whatweb", "completed", results_count=2)
    _seed_run("whatweb", "running")
    _seed_run("whatweb", "failed")
    _seed_finding("whatweb", "critical")
    _seed_finding("whatweb", "critical")
    _seed_finding("whatweb", "high")
    _seed_finding("whatweb", "critical", archived=True)
    _seed_finding("nikto", "critical")
    old = datetime.utcnow() - timedelta(days=40)
    _seed_finding("whatweb", "critical", created_at=old)
    r = client.get("/api/v1/dashboard/engine/whatweb/summary",
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["runs"] == {"completed": 1, "running": 1, "failed": 1,
                            "total": 3}
    # Archived rows and other sources are excluded; the 40-day-old
    # row is inside the all-time default.
    assert body["findings"] == {"critical": 3, "high": 1, "medium": 0,
                                "low": 0, "total": 4}
    assert body["found"] is None
    # A 7-day range drops the old row.
    since = (datetime.utcnow() - timedelta(days=7)).isoformat() + "Z"
    r = client.get(f"/api/v1/dashboard/engine/whatweb/summary?from={since}",
                   headers=auth_headers)
    assert r.json()["findings"] == {"critical": 2, "high": 1, "medium": 0,
                                    "low": 0, "total": 3}


def test_summary_massdns_kinds_and_snmp_latest(client, auth_headers):
    _enable_engine(client, auth_headers, "massdns")
    _enable_engine(client, auth_headers, "snmp")
    run = _seed_run("massdns", "completed", results_count=4)
    _seed_result("massdns", run, "a", "example.com")
    _seed_result("massdns", run, "a", "www.example.com")
    _seed_result("massdns", run, "nxdomain", "ghost.example.com")
    _seed_result("massdns", run, "timeout", "slow.example.com")
    r = client.get("/api/v1/dashboard/engine/massdns/summary",
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["results_by_kind"] == {"a": 2, "nxdomain": 1,
                                           "timeout": 1}
    srun = _seed_run("snmp", "completed", results_count=2)
    _seed_result("snmp", srun, "community", "public")
    _seed_result("snmp", srun, "oid", "1.3.6.1.2.1.1.1.0")
    r = client.get("/api/v1/dashboard/engine/snmp/summary",
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["results_by_kind"] == {"community": 1, "oid": 1}
    assert len(body["latest_results"]) == 2
    assert {row["kind"] for row in body["latest_results"]} == {
        "community", "oid"}
    assert body["findings"] == {"critical": 0, "high": 0, "medium": 0,
                                "low": 0, "total": 0}


def test_summary_subfinder_found_counts(client, auth_headers):
    _enable_engine(client, auth_headers, "subfinder")
    _seed_run("subfinder", "completed", hosts_found=5, ips_found=7)
    _seed_run("subfinder", "completed", hosts_found=2, ips_found=3)
    _seed_run("subfinder", "running", hosts_found=99, ips_found=99)
    r = client.get("/api/v1/dashboard/engine/subfinder/summary",
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    # Only completed runs count towards `found`.
    assert r.json()["found"] == {"emails": 0, "hosts": 7, "ips": 10}


def test_summary_prowler_failed_by_provider_only(client, auth_headers):
    _enable_engine(client, auth_headers, "prowler")
    run = _seed_run("prowler", "completed", target="aws:123456789012")
    _seed_result("prowler", run, "finding", "check-1",
                 {"status": "FAIL", "provider": "aws",
                  "account_id": "123456789012"})
    _seed_result("prowler", run, "finding", "check-2",
                 {"status": "MANUAL", "provider": "aws",
                  "account_id": "123456789012"})
    _seed_result("prowler", run, "finding", "check-3",
                 {"status": "PASS", "provider": "aws",
                  "account_id": "123456789012"})
    r = client.get("/api/v1/dashboard/engine/prowler/summary",
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    # PASS rows are never counted (no pass counts are stored
    # anywhere queryable); only the FAIL/MANUAL rows appear.
    assert body["provider_checks"] == {
        "aws": {"failed": 2, "accounts": ["123456789012"]}}
    assert body["findings"] is None


def test_summary_gates(client, auth_headers):
    # Unknown slug is a 400.
    r = client.get("/api/v1/dashboard/engine/zap/summary",
                   headers=auth_headers)
    assert r.status_code == 400, r.text
    # Engine off is a 403 naming the engine.
    r = client.get("/api/v1/dashboard/engine/masscan/summary",
                   headers=auth_headers)
    assert r.status_code == 403, r.text
    assert "Masscan is disabled" in r.text
    # A user without the view key is a 403 naming the permission.
    _enable_engine(client, auth_headers, "masscan")
    narrow = _make_role_user(client, auth_headers, "narrow",
                             ["dashboard.view"])
    r = client.get("/api/v1/dashboard/engine/masscan/summary",
                   headers=narrow)
    assert r.status_code == 403, r.text
    assert "masscan.view" in r.text
    # Anonymous is a 401.
    r = client.get("/api/v1/dashboard/engine/masscan/summary")
    assert r.status_code == 401, r.text


# --- GET /dashboard/tabs ------------------------------------------------------

def test_tabs_badges_and_running(client, auth_headers):
    _enable_engine(client, auth_headers, "whatweb")
    _enable_engine(client, auth_headers, "masscan")
    _seed_run("whatweb", "running")
    old = datetime.utcnow() - timedelta(days=10)
    _seed_finding("whatweb", "critical", created_at=old)
    _seed_finding("whatweb", "critical")
    _seed_finding("nikto", "critical")
    _seed_finding("whatweb", "high")
    # Mark whatweb as seen 5 days ago: only the newer critical counts.
    seen = (datetime.utcnow() - timedelta(days=5)).isoformat() + "Z"
    client.put("/api/v1/my-settings",
               json={"dashboard_tabs": {"active": "global", "tabs": {},
                                        "seen": {"whatweb": seen}}},
               headers=auth_headers)
    r = client.get("/api/v1/dashboard/tabs", headers=auth_headers)
    assert r.status_code == 200, r.text
    rows = {t["slug"]: t for t in r.json()["tabs"]}
    assert rows["global"]["label"] == "Global"
    assert rows["global"]["running"] is True
    # Global counts every source's critical findings (3).
    assert rows["global"]["critical_since_seen"] == 3
    assert rows["whatweb"]["running"] is True
    assert rows["whatweb"]["critical_since_seen"] == 1
    # Nikto is off, so it has no row at all.
    assert "nikto" not in rows
    # Masscan is on but produces no findings: null badge.
    assert rows["masscan"]["critical_since_seen"] is None
    assert rows["masscan"]["running"] is False
    # A user with only dashboard.view + masscan.view sees Global and
    # Masscan, and nothing else.
    narrow = _make_role_user(client, auth_headers, "tabnarrow",
                             ["dashboard.view", "masscan.view"])
    r = client.get("/api/v1/dashboard/tabs", headers=narrow)
    assert r.status_code == 200, r.text
    assert [t["slug"] for t in r.json()["tabs"]] == ["global", "masscan"]


def test_tabs_seen_all_time_when_never_seen(client, auth_headers):
    _enable_engine(client, auth_headers, "whatweb")
    _seed_finding("whatweb", "critical")
    _seed_finding("whatweb", "critical")
    r = client.get("/api/v1/dashboard/tabs", headers=auth_headers)
    rows = {t["slug"]: t for t in r.json()["tabs"]}
    assert rows["whatweb"]["critical_since_seen"] == 2


# --- Custom widget tab ---------------------------------------------------------

def test_custom_widget_tab(client, auth_headers):
    r = client.post("/api/v1/dashboard/custom-widgets",
                    json={"type": "note", "label": "Masscan notes",
                          "config": {"text": "remember the rate"},
                          "tab": "masscan"},
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    assert r.json()["tab"] == "masscan"
    wid = r.json()["id"]
    # No tab means Global, as before.
    r = client.post("/api/v1/dashboard/custom-widgets",
                    json={"type": "note", "label": "Global note",
                          "config": {"text": "hello"}},
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    assert r.json()["tab"] == "global"
    # A bad tab is a 400.
    r = client.post("/api/v1/dashboard/custom-widgets",
                    json={"type": "note", "label": "Bad",
                          "config": {"text": "x"}, "tab": "zap"},
                    headers=auth_headers)
    assert r.status_code == 400, r.text
    # Moving the widget to Global works.
    r = client.put(f"/api/v1/dashboard/custom-widgets/{wid}",
                   json={"tab": "global"}, headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["tab"] == "global"


# --- Reset ---------------------------------------------------------------------

def test_reset_deletes_tabs(client, auth_headers):
    client.put("/api/v1/my-settings",
               json={"dashboard_tabs": {
                   "active": "masscan",
                   "tabs": {"masscan": {"layout": _tab_layout("engine-masscan-summary")}},
                   "seen": {"masscan": "2026-12-01T09:00:00Z"}}},
               headers=auth_headers)
    r = client.delete("/api/v1/my-settings/dashboard", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["dashboard_tabs"] == {"active": "global", "tabs": {},
                                          "seen": {}}
    r = client.get("/api/v1/my-settings", headers=auth_headers)
    assert json.loads(r.json()["dashboard_tabs"]) == {
        "active": "global", "tabs": {}, "seen": {}}


# --- parse_layout: new registry keys stay hidden --------------------------------

def test_parse_layout_hides_new_registry_keys():
    # A layout saved before 1.17.7 (order covers the 21 old keys
    # only): the 13 engine-summary widgets must stay hidden, not
    # suddenly appear visible.
    old_keys = [k for k in WIDGET_BY_KEY
                if not k.startswith("engine-") or k == "engine-status"]
    stored = {"hidden": [k for k in old_keys if k != "activity-feed"],
              "sizes": {}, "labels": {}, "order": old_keys}
    parsed = parse_layout(stored)
    visible = sorted(set(WIDGET_BY_KEY) - set(parsed["hidden"]))
    assert visible == ["activity-feed"]


# --- Frontend route bug (found live in 1.17.7 verification) --------------------

def test_dashboard_reads_tab_from_pathname():
    """Regression: the App routes are explicit paths
    (/dashboard/masscan, ...) with no :slug param, so route params
    are always empty. Dashboard.tsx originally read the tab from
    useParams, which returned undefined on every tab route — the
    strip changed the URL but the dashboard always rendered Global:
    adds went to the Global layout, dashboard_tabs was never
    written, `seen` was never marked for engine tabs, and a custom
    widget moved to an engine tab never rendered. The tab must come
    from the pathname, and /dashboard (Global) must exist as a
    route — the strip navigates there when Global is picked."""
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    dash = (root / "frontend/src/pages/Dashboard.tsx").read_text()
    assert "useLocation" in dash
    assert "pathname" in dash
    assert "useParams" not in dash, (
        "Dashboard must not read the tab from route params — "
        "the App routes declare no :slug param")
    assert "TAB_SLUGS.has(slug)" in dash
    app = (root / "frontend/src/App.tsx").read_text()
    assert 'path="/dashboard"' in app, (
        "the /dashboard route (Global) is missing — the strip "
        "navigates there when Global is picked")
    assert app.count('path="/dashboard/') == 14  # 13 engine tabs + the Deep Discovery group tab (1.30.1 D2)
