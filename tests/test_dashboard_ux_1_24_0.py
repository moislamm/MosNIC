"""Dashboard UX (1.24.0, dashboard-ux-brief.md §2–§6).

Backend items: registry display-mode capability + KPI Wide sizes,
validate_layout / parse_layout for the two new layout maps (bad
values dropped, never a whole-save 400), GET /dashboard/widgets
carrying modes + default_display, custom-widget text_size, and the
PUT /my-settings round-trip. The drag state machine itself is
frontend — it is proven in the browser passes with synthetic
pointer events (the repo has no JS test runner); the pure geometry
helper computeDropTarget is exercised live there too.
"""
from __future__ import annotations

import json

import pytest

from backend.app.permissions import ALL_PERMISSIONS
from backend.app.services.dashboard_widgets import (
    WIDGET_BY_KEY,
    default_layout,
    parse_layout,
    validate_custom_widget_instance,
    validate_layout,
    widget_default_display,
    widget_modes,
)

CHART_KEYS = [
    "chart-hosts-discovered", "chart-top-ports", "chart-os",
    "chart-scan-outcomes", "chart-severity-donut", "chart-top-services",
    # 1.30.5 NetFlow: the four traffic widgets render charts (bar/line
    # via the standard chart components — Dashboard.tsx/Traffic.tsx
    # chartBody), so they ARE chart widgets: all three modes, default
    # showing the chart. They are NOT stats-only — forcing ['stats']
    # would hide the chart the frontend implements and contradict
    # brief §5.3. Defaults are both (numbers + chart) except
    # traffic-over-time, which is graphical.
    "traffic-top-talkers", "traffic-top-apps",
    "traffic-over-time", "traffic-top-domains",
    # 1.30.20: patch/drift/syslog/flow gain a chart (all three
    # modes) but keep the stats default — dashboards do not change
    # uninvited.
    "patch-status", "config-drift-summary", "syslog-ingest",
    "flow-summary",
]
KPI_KEYS = [
    "kpi-total-devices", "kpi-active-hosts", "kpi-open-ports",
    "kpi-services", "kpi-scans", "kpi-vulnerabilities",
    "kpi-unknown-devices",
]
# The superadmin holds every permission in the catalogue — built
# from ALL_PERMISSIONS, never a hand-kept list: a hand-kept list
# goes stale the moment a new key lands (1.28.0's patch.view did
# exactly that, and every validate_layout test 400'd on the new
# 'Patch status' widget). A superadmin must be able to show every
# widget, so the fixture must track the catalogue by construction.
SUPERADMIN_PERMS = list(ALL_PERMISSIONS)


def _login(client, username, password="<redacted>"):
    r = client.post("/api/v1/auth/login",
                    data={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _base_layout(**overrides):
    layout = {"hidden": [], "sizes": {}, "labels": {}, "order": []}
    layout.update(overrides)
    return layout


# --- Registry: modes + KPI sizes -------------------------------------------

def test_registry_chart_widgets_offer_all_three_modes():
    for key in CHART_KEYS:
        assert widget_modes(WIDGET_BY_KEY[key]) == ["stats", "graphical", "both"]
        # 1.24.0 chart widgets default to graphical; 1.30.5 traffic
        # widgets default to both (numbers + chart) or graphical —
        # the default must show the chart, never stats-only. The
        # "both" default is deliberate: top talkers/apps/domains pair
        # their numbers (device links, bytes) with the chart, and a
        # graphical-only default would hide the numbers the widget
        # exists for. The 1.30.20 four keep stats (see CHART_KEYS).
        if key in ("patch-status", "config-drift-summary",
                   "syslog-ingest", "flow-summary"):
            assert widget_default_display(WIDGET_BY_KEY[key]) == "stats"
        else:
            assert widget_default_display(
                WIDGET_BY_KEY[key]) in ("graphical", "both")


def test_registry_posture_offers_all_three_modes_default_both():
    assert widget_modes(WIDGET_BY_KEY["posture"]) == ["stats", "graphical", "both"]
    assert widget_default_display(WIDGET_BY_KEY["posture"]) == "both"


def test_registry_everything_else_is_stats_only():
    for key, widget in WIDGET_BY_KEY.items():
        if key in CHART_KEYS or key == "posture":
            continue
        assert widget_modes(widget) == ["stats"], key
        assert widget_default_display(widget) == "stats", key


def test_registry_kpis_offer_compact_and_wide():
    for key in KPI_KEYS:
        assert [1, 1] in WIDGET_BY_KEY[key]["sizes"]
        assert [2, 1] in WIDGET_BY_KEY[key]["sizes"]


def test_widgets_endpoint_carries_modes_and_default_display(client, auth_headers):
    r = client.get("/api/v1/dashboard/widgets", headers=auth_headers)
    assert r.status_code == 200, r.text
    by_key = {w["key"]: w for w in r.json()["widgets"]}
    assert by_key["chart-os"]["modes"] == ["stats", "graphical", "both"]
    assert by_key["chart-os"]["default_display"] == "graphical"
    assert by_key["posture"]["modes"] == ["stats", "graphical", "both"]
    assert by_key["posture"]["default_display"] == "both"
    assert by_key["kpi-scans"]["modes"] == ["stats"]
    assert by_key["vuln-summary"]["modes"] == ["stats"]
    assert [2, 1] in by_key["kpi-scans"]["sizes"]


# --- validate_layout: the two new maps -------------------------------------

def test_validate_layout_stores_non_default_display_and_text_size():
    out = json.loads(validate_layout(
        _base_layout(display={"chart-top-ports": "stats",
                              "chart-os": "both",
                              "posture": "stats"},
                     text_size={"chart-top-ports": 16,
                                "posture": 12}),
        SUPERADMIN_PERMS))
    assert out["display"] == {"chart-os": "both",
                              "chart-top-ports": "stats",
                              "posture": "stats"}
    assert out["text_size"] == {"chart-top-ports": 16,
                                "posture": 12}


def test_validate_layout_maps_legacy_text_size_names():
    # 1.26.0: a layout saved under 1.24.0/1.25.x carries S/M/L —
    # it maps (S→12, M→14, L→16) and re-stores as numbers, never a 400.
    out = json.loads(validate_layout(
        _base_layout(text_size={"chart-top-ports": "large",
                                "posture": "small",
                                "chart-os": "medium"}),
        SUPERADMIN_PERMS))
    assert out["text_size"] == {"chart-top-ports": 16,
                                "posture": 12}


def test_validate_layout_drops_default_values():
    # A default choice is implicit, not stored — exactly like the
    # frontend only writes non-default choices.
    out = json.loads(validate_layout(
        _base_layout(display={"chart-os": "graphical",
                              "posture": "both"},
                     text_size={"posture": 14}),
        SUPERADMIN_PERMS))
    assert out["display"] == {}
    assert out["text_size"] == {}


def test_validate_layout_drops_bad_display_entries_never_400():
    # Unknown widget key, unknown value, and a mode the widget does
    # not offer are all dropped — the save still succeeds.
    out = json.loads(validate_layout(
        _base_layout(display={"chart-os": "banana",
                              "kpi-scans": "graphical",
                              "ghost-widget": "stats",
                              "chart-top-ports": "stats"}),
        SUPERADMIN_PERMS))
    assert out["display"] == {"chart-top-ports": "stats"}


def test_validate_layout_drops_bad_text_size_entries_never_400():
    out = json.loads(validate_layout(
        _base_layout(text_size={"posture": "huge",
                                "ghost-widget": 12,
                                "chart-os": "small"}),
        SUPERADMIN_PERMS))
    assert out["text_size"] == {"chart-os": 12}


def test_validate_layout_non_dict_maps_still_400():
    with pytest.raises(ValueError, match="display must be an object"):
        validate_layout(_base_layout(display=["chart-os"]), SUPERADMIN_PERMS)
    with pytest.raises(ValueError, match="text_size must be an object"):
        validate_layout(_base_layout(text_size="large"), SUPERADMIN_PERMS)


def test_validate_layout_unknown_top_level_field_still_400():
    with pytest.raises(ValueError, match="unknown field"):
        validate_layout(_base_layout(font="big"), SUPERADMIN_PERMS)


def test_validate_layout_kpi_wide_size_accepted():
    out = json.loads(validate_layout(
        _base_layout(sizes={"kpi-scans": [2, 1]}), SUPERADMIN_PERMS))
    assert out["sizes"] == {"kpi-scans": [2, 1]}


def test_default_layout_carries_empty_new_maps():
    layout = default_layout()
    assert layout["display"] == {}
    assert layout["text_size"] == {}


# --- parse_layout: tolerant reads ------------------------------------------

def test_parse_layout_drops_bad_new_map_entries():
    parsed = parse_layout(_base_layout(
        display={"chart-os": "bogus", "chart-top-ports": "both",
                 "kpi-scans": "graphical"},
        text_size={"posture": "huge", "chart-os": "small"}))
    assert parsed["display"] == {"chart-top-ports": "both"}
    assert parsed["text_size"] == {"chart-os": 12}


def test_parse_layout_keeps_valid_entries_and_drops_defaults():
    parsed = parse_layout(_base_layout(
        display={"chart-os": "stats"},
        text_size={"chart-os": 20, "posture": 14}))
    assert parsed["display"] == {"chart-os": "stats"}
    assert parsed["text_size"] == {"chart-os": 20}


# --- PUT /my-settings round-trip -------------------------------------------

def test_layout_put_round_trips_display_and_text_size(client, auth_headers):
    layout = _base_layout(
        hidden=[k for k in WIDGET_BY_KEY if k != "chart-os"],
        display={"chart-os": "stats"},
        text_size={"chart-os": 18})
    r = client.put("/api/v1/my-settings", json={"dashboard_layout": layout},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    r = client.get("/api/v1/my-settings", headers=auth_headers)
    assert r.status_code == 200, r.text
    stored = json.loads(r.json()["dashboard_layout"])
    assert stored["display"] == {"chart-os": "stats"}
    assert stored["text_size"] == {"chart-os": 18}


def test_layout_put_with_bad_display_value_still_saves(client, auth_headers):
    # A bad display value in the PUT must not lose the whole layout.
    layout = _base_layout(
        hidden=[k for k in WIDGET_BY_KEY if k != "chart-os"],
        display={"chart-os": "banana"})
    r = client.put("/api/v1/my-settings", json={"dashboard_layout": layout},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    r = client.get("/api/v1/my-settings", headers=auth_headers)
    stored = json.loads(r.json()["dashboard_layout"])
    assert stored["display"] == {}


# --- Custom widgets: text_size ---------------------------------------------

def test_custom_widget_text_size_defaults_14_and_round_trips():
    # 1.26.0: the default is 14 (today's sizes); a legacy "large"
    # maps to 16.
    inst = validate_custom_widget_instance(
        {"type": "note", "label": "N", "config": {"text": "hi"}})
    assert inst["text_size"] == 14
    inst = validate_custom_widget_instance(
        {"type": "note", "label": "N", "config": {"text": "hi"},
         "text_size": "large"})
    assert inst["text_size"] == 16


def test_custom_widget_text_size_invalid_is_400(client, auth_headers):
    r = client.post("/api/v1/dashboard/custom-widgets",
                    json={"type": "note", "label": "N",
                          "config": {"text": "hi"}, "text_size": "huge"},
                    headers=auth_headers)
    assert r.status_code == 400, r.text


def test_custom_widget_text_size_saved_via_api(client, auth_headers):
    r = client.post("/api/v1/dashboard/custom-widgets",
                    json={"type": "note", "label": "Sized",
                          "config": {"text": "hi"}, "text_size": 12},
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    assert r.json()["text_size"] == 12
    widget_id = r.json()["id"]
    r = client.put(f"/api/v1/dashboard/custom-widgets/{widget_id}",
                   json={"text_size": "large"}, headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["text_size"] == 16
    client.delete(f"/api/v1/dashboard/custom-widgets/{widget_id}",
                  headers=auth_headers)
