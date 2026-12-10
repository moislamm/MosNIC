"""MosNIC 1.30.20 dashboard widgets (backend half).

Registry 42 -> 51 (seven Deep Discovery methods + threat feeds +
network map), master-scan-progress enabled, per-widget chart types
with layout `chart_type` silent-drop validation, MAX_HIDDEN 100,
GET /ioc/summary (findings.view) and GET /flow/series (flow.view).
No new RBAC keys (219 stays), no migration.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

from backend.app.database import SessionLocal
from backend.app.models import FlowRecord
from backend.app.services import ioc as ioc_svc
from backend.app.services.dashboard_widgets import (
    DEEP_DISCOVERY_ENGINES, DEEP_DISCOVERY_PERMISSIONS,
    DEEP_DISCOVERY_WIDGETS, MAX_HIDDEN, WIDGET_BY_KEY, WIDGETS,
    default_layout, parse_layout, validate_layout, widget_available,
    widget_chart_types, widget_default_chart_type,
    widget_default_display, widget_modes, widget_permitted,
    widget_scope,
)

NEW_DD = {
    "neighbours-summary": "neighbours.view",
    "firewall-summary": "firewall.view",
    "sweep-summary": "sweep.view",
    "wmi-summary": "wmi.view",
    "zeroconf-summary": "zeroconf.view",
    "banner-summary": "banner.view",
    "correlation-summary": "correlation.view",
}

CHART_MATRIX = {
    "posture": (["trend", "line", "bar"], "trend"),
    "chart-hosts-discovered": (["trend", "line", "bar"], "trend"),
    "chart-top-ports": (["bar", "pie"], "bar"),
    "chart-os": (["pie", "bar"], "pie"),
    "chart-scan-outcomes": (["pie", "bar"], "pie"),
    "chart-severity-donut": (["pie", "bar"], "pie"),
    "chart-top-services": (["bar", "pie"], "bar"),
    "patch-status": (["pie", "bar"], "pie"),
    "config-drift-summary": (["pie", "bar"], "pie"),
    "syslog-ingest": (["trend", "line", "bar"], "trend"),
    "flow-summary": (["trend", "line", "bar"], "trend"),
    "traffic-top-talkers": (["bar", "pie"], "bar"),
    "traffic-top-apps": (["bar", "pie"], "bar"),
    "traffic-top-domains": (["bar", "pie"], "bar"),
    "traffic-over-time": (["trend", "line", "bar"], "line"),
}


def _login(client, username, password="Str0ngPass!"):
    r = client.post("/api/v1/auth/login",
                    data={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _role_user(client, admin_headers, username, permissions):
    r = client.post("/api/v1/roles", json={
        "name": f"role-{username}", "permissions": permissions},
        headers=admin_headers)
    assert r.status_code == 201, r.text
    r = client.post("/api/v1/users", json={
        "username": username, "email": f"{username}@example.com",
        "password": "Str0ngPass!", "role_id": r.json()["id"]},
        headers=admin_headers)
    assert r.status_code == 201, r.text
    return _login(client, username)


# --- Registry ---------------------------------------------------------------

def test_registry_51_new_widgets_scopes_permissions():
    assert len(WIDGETS) == 57
    assert len(WIDGET_BY_KEY) == 57
    for key, perm in NEW_DD.items():
        w = WIDGET_BY_KEY[key]
        assert w["permission"] == perm, key
        assert widget_scope(w) == "deep-discovery", key
        assert w["kind"] == "current-state", key
        assert w["default"] == "off", key
        assert w["sizes"] == [[2, 2], [3, 2], [3, 3]], key
        assert w["default_size"] == [3, 2], key
    for key, perm in (("ioc-summary", "findings.view"),
                      ("topology-summary", "inventory.view")):
        w = WIDGET_BY_KEY[key]
        assert w["permission"] == perm, key
        assert widget_scope(w) == "all", key
        assert w["kind"] == "current-state", key
        assert w["default"] == "off", key
        assert w["sizes"] == [[2, 2], [3, 2], [3, 3]], key
        assert w["default_size"] == [3, 2], key
    # Every widget permission is a real catalogue key; RBAC stays 219.
    from backend.app.permissions import ALL_PERMISSIONS
    assert len(ALL_PERMISSIONS) == 263
    for w in WIDGETS:
        assert w["permission"] in ALL_PERMISSIONS, w["key"]


def test_deep_discovery_tuples_ten_and_consistent():
    assert len(DEEP_DISCOVERY_WIDGETS) == 10
    assert len(DEEP_DISCOVERY_ENGINES) == 10
    assert len(DEEP_DISCOVERY_PERMISSIONS) == 10
    assert sorted(w["key"] for w in WIDGETS
                  if widget_scope(w) == "deep-discovery") == \
        sorted(DEEP_DISCOVERY_WIDGETS)
    for key, perm in zip(DEEP_DISCOVERY_WIDGETS,
                         DEEP_DISCOVERY_PERMISSIONS):
        assert WIDGET_BY_KEY[key]["permission"] == perm, key


def test_master_scan_progress_enabled_and_gated():
    w = WIDGET_BY_KEY["master-scan-progress"]
    assert "available" not in w
    assert w["feature"] == "master_scan"
    assert widget_available(w) is True
    assert widget_permitted(w, []) is False
    assert widget_permitted(w, ["masterscan.view"]) is True


def test_chart_metadata_matrix_and_preserved_defaults():
    for key, (types, default) in CHART_MATRIX.items():
        w = WIDGET_BY_KEY[key]
        assert widget_chart_types(w) == types, key
        assert widget_default_chart_type(w) == default, key
        assert widget_modes(w) == ["stats", "graphical", "both"], key
    # Newly chartable summaries keep the stats default; existing
    # display defaults are preserved.
    for key in ("patch-status", "config-drift-summary",
                "syslog-ingest", "flow-summary"):
        assert widget_default_display(WIDGET_BY_KEY[key]) == "stats", key
    assert widget_default_display(WIDGET_BY_KEY["posture"]) == "both"
    assert widget_default_display(
        WIDGET_BY_KEY["traffic-over-time"]) == "graphical"
    # Non-chartable widgets offer no choice.
    for key in ("kpi-scans", "neighbours-summary", "ioc-summary",
                "topology-summary", "vuln-summary"):
        assert widget_chart_types(WIDGET_BY_KEY[key]) == [], key
        assert widget_default_chart_type(WIDGET_BY_KEY[key]) is None, key


def test_widgets_endpoint_exposes_chart_metadata(client, auth_headers):
    r = client.get("/api/v1/dashboard/widgets", headers=auth_headers)
    assert r.status_code == 200, r.text
    widgets = {w["key"]: w for w in r.json()["widgets"]}
    assert len(widgets) == 57
    for key, (types, default) in CHART_MATRIX.items():
        assert widgets[key]["chart_types"] == types, key
        assert widgets[key]["default_chart_type"] == default, key
    assert widgets["kpi-scans"]["chart_types"] == []
    assert widgets["kpi-scans"]["default_chart_type"] is None
    assert widgets["master-scan-progress"]["available"] is True
    assert widgets["neighbours-summary"]["scope"] == "deep-discovery"
    assert widgets["ioc-summary"]["scope"] == "all"


# --- Layout chart_type --------------------------------------------------------

def test_layout_chart_type_drops_and_keeps():
    layout = {"hidden": sorted(WIDGET_BY_KEY), "chart_type": {
        "chart-os": "bar",            # kept (non-default, offered)
        "chart-top-ports": "bar",     # dropped: the default
        "posture": "pie",             # dropped: not offered
        "kpi-scans": "pie",           # dropped: no chart choice
        "no-such-widget": "pie",      # dropped: unknown widget
        "chart-severity-donut": "bogus",  # dropped: unknown value
        "flow-summary": 42,           # dropped: non-string value
    }}
    out = json.loads(validate_layout(layout, []))
    assert out["chart_type"] == {"chart-os": "bar"}
    parsed = parse_layout(json.dumps(layout))
    assert parsed["chart_type"] == {"chart-os": "bar"}


def test_layout_chart_type_non_dict_is_400_like_display():
    with pytest.raises(ValueError):
        validate_layout({"hidden": sorted(WIDGET_BY_KEY),
                         "chart_type": "bar"}, [])
    # parse tolerates a corrupt stored value instead of crashing.
    parsed = parse_layout({"hidden": [], "order": [],
                           "chart_type": "bar"})
    assert parsed["chart_type"] == {}


def test_default_layout_and_max_hidden():
    assert MAX_HIDDEN == 100
    layout = default_layout()
    assert layout["chart_type"] == {}
    assert len(layout["hidden"]) == 57
    # The empty default (51 hidden) validates; 101 entries do not.
    out = json.loads(validate_layout(
        {"hidden": sorted(WIDGET_BY_KEY)}, []))
    assert len(out["hidden"]) == 57
    with pytest.raises(ValueError):
        validate_layout({"hidden": ["x"] * 101}, [])


def test_parse_layout_chart_type_marks_widget_known():
    # A stored layout whose only mention of chart-os is chart_type:
    # chart-os is known (not force-hidden as a later addition).
    parsed = parse_layout({"hidden": [], "order": [],
                           "chart_type": {"chart-os": "bar"}})
    assert "chart-os" not in parsed["hidden"]
    assert "kpi-scans" in parsed["hidden"]


# --- GET /ioc/summary ---------------------------------------------------------

@pytest.fixture()
def _ioc_cache(tmp_path, monkeypatch):
    monkeypatch.setenv("IOC_CACHE_PATH", str(tmp_path / "ioc_cache.json"))
    ioc_svc._CACHE = None
    yield tmp_path
    ioc_svc._CACHE = None


def _write_ioc_cache(tmp_path, *, fetched_at, indicators, feeds):
    cache = {
        "version": 1, "fetched_at": fetched_at, "feeds": feeds,
        "warning_lists": {"fetched_at": None, "ips": [], "cidrs": [],
                          "domains": [], "counts": {}, "errors": {},
                          "note": ""},
        "indicators": indicators,
        "suppressed_count": 0, "size_bytes": 0}
    (tmp_path / "ioc_cache.json").write_text(json.dumps(cache))
    ioc_svc._CACHE = None


def test_ioc_summary_never_fetched_off(client, auth_headers, _ioc_cache):
    r = client.get("/api/v1/ioc/summary", headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["enabled"] is False
    assert body["total_indicators"] == 0
    assert body["fetched_at"] is None
    assert body["cache_age_seconds"] is None
    assert {f["key"] for f in body["feeds"]} == {
        "circl", "botvrij", "drop"}
    for feed in body["feeds"]:
        assert set(feed) == {"key", "name", "count", "last_pull",
                             "status"}
        assert feed["status"] == "never_run"
        assert feed["count"] == 0
        assert feed["last_pull"] is None


def test_ioc_summary_shape_and_no_unsafe_fields(
        client, auth_headers, _ioc_cache):
    ts = datetime.now(timezone.utc).isoformat()
    indicator = {"value": "203.0.113.9", "type": "ip",
                 "feeds": ["circl"], "first_seen": "2026-12-01",
                 "last_seen": "2026-12-01", "context": {},
                 "c2_or_botnet": False}
    _write_ioc_cache(
        _ioc_cache, fetched_at=ts,
        indicators={"203.0.113.9": indicator},
        feeds={"circl": {"fetched_at": ts, "count": 1,
                         "error": "upstream detail must not leak"}})
    r = client.put("/api/v1/settings", json={"ioc_enabled": "true"},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    r = client.get("/api/v1/ioc/summary", headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["enabled"] is True
    assert body["total_indicators"] == 1
    assert body["fetched_at"] == ts
    assert body["cache_age_seconds"] is not None
    assert body["cache_age_seconds"] >= 0
    circl = next(f for f in body["feeds"] if f["key"] == "circl")
    assert circl["count"] == 1
    assert circl["last_pull"] == ts
    assert circl["name"]
    assert "upstream detail" not in r.text
    assert "note" not in r.text and "error" not in r.text
    assert "token" not in r.text.lower()


def test_ioc_summary_permission(client, auth_headers, _ioc_cache):
    # findings.view alone is enough; without it, 403.
    ok = _role_user(client, auth_headers, "iocok", ["findings.view"])
    assert client.get("/api/v1/ioc/summary",
                      headers=ok).status_code == 200
    no = _role_user(client, auth_headers, "iocno", ["dashboard.view"])
    assert client.get("/api/v1/ioc/summary",
                      headers=no).status_code == 403
    assert client.get("/api/v1/ioc/summary").status_code in (401, 403)


# --- GET /flow/series ---------------------------------------------------------

def _seed_flows(rows):
    db = SessionLocal()
    try:
        for created_at, byte_count in rows:
            db.add(FlowRecord(src_ip="192.0.2.1", dst_ip="198.51.100.2",
                              bytes=byte_count, packets=1,
                              created_at=created_at))
        db.commit()
    finally:
        db.close()


def test_flow_series_buckets_zero_filled(client, auth_headers):
    base = datetime(2026, 12, 1, 10, 0, 0)
    _seed_flows([
        (base + timedelta(minutes=5), 100),
        (base + timedelta(minutes=50), 50),
        (base + timedelta(hours=2, minutes=1), None),
        (base - timedelta(hours=1), 999),   # before range: excluded
        (base + timedelta(hours=4), 999),   # at end: excluded
    ])
    r = client.get("/api/v1/flow/series", headers=auth_headers, params={
        "from": "2026-12-01T10:00:00Z", "to": "2026-12-01T14:00:00Z"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["bucket_hours"] == 1
    assert body["series"] == [
        {"bucket": "2026-12-01T10:00:00Z", "flows": 2, "bytes": 150},
        {"bucket": "2026-12-01T11:00:00Z", "flows": 0, "bytes": 0},
        {"bucket": "2026-12-01T12:00:00Z", "flows": 1, "bytes": 0},
        {"bucket": "2026-12-01T13:00:00Z", "flows": 0, "bytes": 0},
    ]


def test_flow_series_default_range_and_widening(client, auth_headers):
    r = client.get("/api/v1/flow/series", headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["bucket_hours"] == 1
    assert 24 <= len(body["series"]) <= 25
    # 30 days widens past hourly and stays within the 168 cap.
    r = client.get("/api/v1/flow/series", headers=auth_headers, params={
        "from": "2026-11-01T00:00:00Z", "to": "2026-12-01T00:00:00Z",
        "bucket": "hour"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["bucket_hours"] > 1
    assert len(body["series"]) <= 168
    assert sum(s["flows"] for s in body["series"]) == 0
    # A full year still caps at 168 buckets.
    r = client.get("/api/v1/flow/series", headers=auth_headers, params={
        "from": "2026-01-01T00:00:00Z", "to": "2027-01-01T00:00:00Z"})
    assert r.status_code == 200, r.text
    assert len(r.json()["series"]) <= 168


def test_flow_series_validation_and_permission(client, auth_headers):
    for params in (
            {"bucket": "day"},
            {"from": "not-a-date"},
            {"to": "2026-13-01T00:00:00Z"},
            {"from": "2026-12-02T00:00:00Z",
             "to": "2026-12-01T00:00:00Z"},
            {"from": "2026-12-01T00:00:00Z",
             "to": "2026-12-01T00:00:00Z"},
            {"from": "2025-01-01T00:00:00Z",
             "to": "2026-06-01T00:00:00Z"},  # > 365 days
    ):
        r = client.get("/api/v1/flow/series", headers=auth_headers,
                       params=params)
        assert r.status_code == 400, (params, r.text)
    ok = _role_user(client, auth_headers, "flowok", ["flow.view"])
    assert client.get("/api/v1/flow/series",
                      headers=ok).status_code == 200
    no = _role_user(client, auth_headers, "flowno", ["dashboard.view"])
    assert client.get("/api/v1/flow/series",
                      headers=no).status_code == 403
    assert client.get("/api/v1/flow/series").status_code in (401, 403)
