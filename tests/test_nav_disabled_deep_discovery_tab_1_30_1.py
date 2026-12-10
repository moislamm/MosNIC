"""MosNIC 1.30.1 audit follow-up — D1 (one nav rule) + D2 (one Deep
Discovery dashboard tab).

D1 (Mo 2026-12-05: "greyed out"): off engines show GREYED OUT with a
disabled banner everywhere — NOT hide-when-off. Layout.tsx carries
disabledWhenOff / disabledWhenSettingOff instead of hideWhenOff /
hideWhenSettingOff; isVisible() is permission-only; the page behind
a greyed-out row shows the 1.10.0 disabled banner (EnginePage /
ConfigDrift / PatchTracking already did; Correlation and Flow gain
it here). Global search never hides a page for being off.

D2 (Mo 2026-12-05: "Single"): ONE dashboard tab labelled "Deep
Discovery" holding the scoped summary widgets — no per-method tabs.
Originally the three 1.30.0 widgets; 1.30.5 added four traffic
widgets (scope "all", NOT deep-discovery) and 1.30.20 added the
seven remaining Deep Discovery methods plus threat-feeds/network-map
(scope "all"), so the tab holds ten widgets and the registry is 51.
"""
import json
import re
from pathlib import Path

from backend.app.api.v1.settings import DEFAULT_SETTINGS
from backend.app.engines import ENGINE_SETTINGS, ENGINE_SPECS
from backend.app.services.dashboard_widgets import (
    DEEP_DISCOVERY_ENGINES, DEEP_DISCOVERY_PERMISSIONS,
    DEEP_DISCOVERY_WIDGETS, TAB_LABELS, TAB_ORDER, WIDGET_BY_KEY, WIDGETS,
)

ROOT = Path(__file__).resolve().parent.parent


def _read(rel):
    return (ROOT / rel).read_text()


def _nav_rows():
    """{route: {disabled_when_off, disabled_when_setting_off}} parsed
    from Layout.tsx NAV_ITEMS (same single-line shape the parity test
    in test_global_search_1_17_0.py relies on)."""
    src = _read("frontend/src/components/Layout.tsx")
    out = {}
    for line in src.splitlines():
        m = re.search(r"\{\s*to:\s*'([^']+)',\s*label:\s*'([^']+)'", line)
        if not m:
            continue
        off = re.search(r"disabledWhenOff:\s*'([^']+)'", line)
        off_setting = re.search(r"disabledWhenSettingOff:\s*'([^']+)'", line)
        out[m.group(1)] = {
            "disabled_when_off": off.group(1) if off else None,
            "disabled_when_setting_off": (off_setting.group(1) if off_setting else None),
        }
    return out


def _tab_layout(*visible_keys):
    """A tab layout with exactly `visible_keys` showing (everything
    else hidden) — the shape the frontend saves for a tab."""
    return {"hidden": sorted(set(WIDGET_BY_KEY) - set(visible_keys)),
            "sizes": {}, "labels": {}, "order": []}


def _enable(client, auth_headers, key, value=True):
    r = client.put("/api/v1/settings", json={key: value}, headers=auth_headers)
    assert r.status_code == 200, r.text


# --- D1: the nav rule -------------------------------------------------------

def test_nav_has_no_hide_behaviour_left():
    nav = _read("frontend/src/components/Layout.tsx")
    assert "hideWhenOff" not in nav
    assert "hideWhenSettingOff" not in nav
    # The single rule is implemented, not just renamed away: a
    # disabled-state helper + the greyed-out rendering.
    assert "const isDisabled" in nav
    assert "aria-disabled" in nav
    assert "opacity-50" in nav
    assert re.search(r">\s*Off\s*<", nav) is not None


def test_nav_disabled_rows_name_real_toggles():
    rows = _nav_rows()
    assert len(rows) >= 40, f"NAV_ITEMS shrank to {len(rows)}"
    # Every engine toggle names a real engine spec; every settings
    # kill-switch names a real settings default.
    for route, flags in rows.items():
        slug = flags["disabled_when_off"]
        if slug is not None:
            assert slug in ENGINE_SPECS, (route, slug)
        key = flags["disabled_when_setting_off"]
        if key is not None:
            assert key in DEFAULT_SETTINGS or key in ENGINE_SETTINGS, (route, key)
    # The two settings-gated rows, and the engines that used to hide.
    assert rows["/correlation"]["disabled_when_setting_off"] == "correlation_enabled"
    assert rows["/patches"]["disabled_when_setting_off"] == "patch_tracking_enabled"
    for route, slug in {
            "/neighbours": "neighbours", "/wmi": "wmi", "/ssh": "ssh",
            "/sweep": "sweep", "/zeroconf": "zeroconf", "/banner": "banner",
            "/flow": "flow", "/firewall": "firewall",
            "/prowler": "prowler", "/massdns": "massdns",
            "/subfinder": "subfinder", "/config-drift": "config_drift",
            "/syslog-ingest": "syslog_ingest",
            "/harvester": "harvester", "/masscan": "masscan",
            "/amass": "amass", "/whatweb": "whatweb", "/nikto": "nikto",
            "/gobuster": "gobuster", "/ffuf": "ffuf", "/snmp": "snmp",
            "/zmap": "zmap"}.items():
        assert rows[route]["disabled_when_off"] == slug, route
    # Nmap has no engine toggle, so it carries neither flag.
    assert rows["/nmap"]["disabled_when_off"] is None
    assert rows["/nmap"]["disabled_when_setting_off"] is None


def test_search_never_hides_off_engine_pages(client, auth_headers):
    # All engines off (fresh test DB has no *_enabled rows): the
    # pages are still searchable — D1 killed the hiding rule.
    def _page_titles(q):
        r = client.get("/api/v1/search", params={"q": q}, headers=auth_headers)
        assert r.status_code == 200, r.text
        groups = {g["kind"]: g for g in r.json()["groups"]}
        return {row["title"] for row in groups.get("page", {}).get("results", [])}

    assert "massdns" in _page_titles("massdns")
    assert "Prowler" in _page_titles("prowler")
    # Enabling the engine keeps the page present (no flip-flop).
    _enable(client, auth_headers, "massdns_enabled")
    assert "massdns" in _page_titles("massdns")


def test_correlation_and_flow_pages_show_disabled_banner():
    corr = _read("frontend/src/pages/Correlation.tsx")
    assert "Correlation is off" in corr
    assert "/settings#section-discovery-correlation" in corr
    flow = _read("frontend/src/pages/Flow.tsx")
    assert "Flow is off" in flow
    # The off state comes from GET /flow/status — via the
    # getFlowStatus() helper (shared with the G19 staleness warning).
    assert "getFlowStatus()" in flow
    assert "/settings#section-traffic" in flow


# --- D2: the single Deep Discovery tab --------------------------------------

def test_deep_discovery_tab_in_registry():
    assert TAB_ORDER[-1] == "deep-discovery"
    assert TAB_LABELS["deep-discovery"] == "Deep Discovery"
    assert len(TAB_ORDER) == 17
    # No engine-deep-discovery-summary widget was invented for the
    # group tab. 1.30.20: registry is 51 and the tab holds ten
    # scoped widgets (the three 1.30.0 + seven methods).
    assert len(WIDGETS) == 57
    assert "engine-deep-discovery-summary" not in WIDGET_BY_KEY
    assert set(DEEP_DISCOVERY_WIDGETS) == {
        "config-drift-summary", "syslog-ingest", "flow-summary",
        "neighbours-summary", "firewall-summary", "sweep-summary",
        "wmi-summary", "zeroconf-summary", "banner-summary",
        "correlation-summary"}
    for key in DEEP_DISCOVERY_WIDGETS:
        assert WIDGET_BY_KEY[key]["scope"] == "deep-discovery", key
    assert sorted(w["key"] for w in WIDGETS
                  if w.get("scope") == "deep-discovery") == sorted(DEEP_DISCOVERY_WIDGETS)
    # The tab's engines/permissions are the ten widgets' engines.
    assert DEEP_DISCOVERY_ENGINES == (
        "config_drift", "syslog_ingest", "flow", "neighbours",
        "firewall", "sweep", "wmi", "zeroconf", "banner", "correlation")
    assert DEEP_DISCOVERY_PERMISSIONS == (
        "config_drift.view", "syslog_ingest.view", "flow.view",
        "neighbours.view", "firewall.view", "sweep.view", "wmi.view",
        "zeroconf.view", "banner.view", "correlation.view")


def test_frontend_tab_and_widget_scopes():
    dash = _read("frontend/src/api/dashboard.ts")
    assert "{ slug: 'deep-discovery', label: 'Deep Discovery', perm: 'dashboard.view' }" in dash
    for key in DEEP_DISCOVERY_WIDGETS:
        m = re.search(r"\{\s*key:\s*'" + re.escape(key) + r"'[^}]*\}", dash)
        assert m is not None, key
        assert "scope: 'deep-discovery'" in m.group(0), key
    app = _read("frontend/src/App.tsx")
    assert '/dashboard/deep-discovery' in app
    assert 'perm="dashboard.view" what="the Deep Discovery dashboard"' in app


def test_deep_discovery_widgets_visible_on_its_tab(client, auth_headers):
    # Save a tab layout showing exactly the ten widgets, then the
    # widgets endpoint for the tab lists them visible — and a KPI
    # (Global scope) can never render there.
    r = client.put("/api/v1/my-settings", json={"dashboard_tabs": {
        "active": "deep-discovery",
        "tabs": {"deep-discovery": {
            "layout": _tab_layout(*DEEP_DISCOVERY_WIDGETS),
            "range": {"preset": "24h", "from": None, "to": None}}},
        "seen": {}}}, headers=auth_headers)
    assert r.status_code == 200, r.text
    r = client.get("/api/v1/dashboard/widgets",
                   params={"tab": "deep-discovery"}, headers=auth_headers)
    assert r.status_code == 200, r.text
    widgets = {w["key"]: w for w in r.json()["widgets"]}
    assert len(widgets) == 57  # 1.30.20 registry
    for key in DEEP_DISCOVERY_WIDGETS:
        assert widgets[key]["visible"] is True, key
        assert widgets[key]["scope"] == "deep-discovery", key
    assert widgets["kpi-scans"]["visible"] is False
    assert widgets["engine-masscan-summary"]["visible"] is False


def test_deep_discovery_tab_rejects_other_widgets_layout(client, auth_headers):
    # A KPI visible on the Deep Discovery tab is a 400 (scope gate),
    # exactly like a KPI on an engine tab.
    r = client.put("/api/v1/my-settings", json={"dashboard_tabs": {
        "active": "deep-discovery",
        "tabs": {"deep-discovery": {
            "layout": _tab_layout("kpi-scans", *DEEP_DISCOVERY_WIDGETS)}},
        "seen": {}}}, headers=auth_headers)
    assert r.status_code == 400, r.text
    assert "does not belong" in r.text


def test_deep_discovery_tab_row_in_dashboard_tabs(client, auth_headers):
    # All ten engines off: no Deep Discovery row (only Global).
    # 1.30.5: the flow engine's toggle is traffic_enabled, not the
    # dormant flow_enabled row (one-toggle reconciliation).
    for key in ("config_drift_enabled", "syslog_ingest_enabled",
                "traffic_enabled", "neighbours_enabled",
                "firewall_enabled", "sweep_enabled", "wmi_enabled",
                "zeroconf_enabled", "banner_enabled",
                "correlation_enabled"):
        _enable(client, auth_headers, key, False)
    r = client.get("/api/v1/dashboard/tabs", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert "deep-discovery" not in {t["slug"] for t in r.json()["tabs"]}
    # One engine on (config drift): the row appears, with no running
    # dot and no critical badge — the tab has no runs of its own.
    _enable(client, auth_headers, "config_drift_enabled", True)
    r = client.get("/api/v1/dashboard/tabs", headers=auth_headers)
    assert r.status_code == 200, r.text
    row = next((t for t in r.json()["tabs"] if t["slug"] == "deep-discovery"), None)
    assert row is not None, r.json()["tabs"]
    assert row["label"] == "Deep Discovery"
    assert row["running"] is False
    assert row["critical_since_seen"] is None
    # Back off again: the row goes away.
    _enable(client, auth_headers, "config_drift_enabled", False)
    _enable(client, auth_headers, "traffic_enabled", True)
    r = client.get("/api/v1/dashboard/tabs", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert "deep-discovery" in {t["slug"] for t in r.json()["tabs"]}


def test_deep_discovery_has_no_engine_summary(client, auth_headers):
    r = client.get("/api/v1/dashboard/engine/deep-discovery/summary",
                   headers=auth_headers)
    assert r.status_code == 400, r.text
    assert "no engine summary" in r.text
