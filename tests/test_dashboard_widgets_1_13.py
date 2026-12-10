"""Dashboard widgets + profile + date/time range (1.13.0, brief §9).

Backend items 1–6, 9–13 as applicable: layout/range/custom-widget
validation, save-time permission gating, reset, username change,
avatar, RSS SSRF guards + parsing + cache, range reconciliation,
and the 0033 migration up/down on SQLite.
"""
from __future__ import annotations

import json
import os
import uuid
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from sqlalchemy import text

from backend.app.database import SessionLocal
from backend.app.models import (
    DashboardFeedCache, Device, Port, Scan, ScanStatus, UserSetting,
    VulnerabilityFinding,
)

ROOT = Path(__file__).resolve().parents[1]
VERSIONS = ROOT / "backend" / "alembic" / "versions"


def _login(client, username, password="Str0ngPass!"):
    r = client.post("/api/v1/auth/login",
                    data={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _make_user(client, admin_headers, username, role="junior"):
    r = client.post("/api/v1/users", json={
        "username": username, "email": f"{username}@example.com",
        "password": "Str0ngPass!", "role": role}, headers=admin_headers)
    assert r.status_code == 201, r.text
    return r.json()["id"], _login(client, username)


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
    return r.json()["id"], _login(client, username)


def _db():
    return SessionLocal()


def _seed_range_rows():
    """Findings/scans/devices/ports with known timestamps: one inside
    a 2026-11-20..2026-11-25 window, one outside (2026-11-01)."""
    db = _db()
    try:
        inside = datetime(2026, 11, 22, 12, 0, 0)
        outside = datetime(2026, 11, 1, 12, 0, 0)
        dev_in = Device(ip="192.168.1.10", hostname="in-range",
                        status="active", first_seen=inside, last_seen=inside)
        dev_out = Device(ip="192.168.1.11", hostname="out-range",
                         status="active", first_seen=outside, last_seen=outside)
        db.add_all([dev_in, dev_out])
        db.flush()
        db.add_all([
            Port(device_id=dev_in.id, port=80, protocol="tcp", state="open",
                 service_name="http", first_seen=inside, last_seen=inside),
            Port(device_id=dev_out.id, port=22, protocol="tcp", state="open",
                 service_name="ssh", first_seen=outside, last_seen=outside),
        ])
        scan_in = Scan(scan_type="standard", targets=["192.168.1.10"],
                       status=ScanStatus.COMPLETED, created_at=inside)
        scan_out = Scan(scan_type="standard", targets=["192.168.1.11"],
                        status=ScanStatus.COMPLETED, created_at=outside)
        db.add_all([scan_in, scan_out])
        db.flush()
        db.add_all([
            VulnerabilityFinding(scan_id=scan_in.id, device_id=dev_in.id,
                                 host="192.168.1.10", template_id="t1",
                                 name="In range finding", severity="high",
                                 created_at=inside),
            VulnerabilityFinding(scan_id=scan_out.id, device_id=dev_out.id,
                                 host="192.168.1.11", template_id="t2",
                                 name="Out of range finding", severity="low",
                                 created_at=outside),
        ])
        db.commit()
        return str(dev_in.id)
    finally:
        db.close()


# --- Registry / features ---------------------------------------------------

def test_widgets_registry_21_and_defaults(client, auth_headers):
    r = client.get("/api/v1/dashboard/widgets", headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    # 38 since 1.30.0, + 4 traffic (1.30.5), + 9 in 1.30.20,
    # + NetExec/BloodHound summaries, + Traceroute summary (1.34.0).
    assert len(body["widgets"]) == 57  # + radius-server (placeholder)
    keys = [w["key"] for w in body["widgets"]]
    assert "kpi-total-devices" in keys and "engine-status" in keys
    assert "master-scan-progress" in keys and "upcoming-scans" in keys
    assert "chart-severity-donut" in keys and "netbox-lookup" in keys
    assert "engine-masscan-summary" in keys and "engine-nmap-summary" in keys
    # 1.28.0 patch tracking: the patch-status widget, gated by
    # patch.view, default off.
    assert "patch-status" in keys
    patch = [w for w in body["widgets"] if w["key"] == "patch-status"][0]
    assert patch["permission"] == "patch.view"
    assert patch["default"] == "off"
    # 1.30.0 audit G10 (widgets only — NO tab changes): the three
    # engines the audit found with no dashboard presence, each
    # gated by its engine's .view permission, default off, and
    # current-state (not range-aware).
    for key, perm in (("config-drift-summary", "config_drift.view"),
                      ("syslog-ingest", "syslog_ingest.view"),
                      ("flow-summary", "flow.view")):
        assert key in keys, key
        entry = [w for w in body["widgets"] if w["key"] == key][0]
        assert entry["permission"] == perm, entry
        assert entry["default"] == "off", entry
        assert entry["kind"] == "current-state", entry
        assert entry["available"] is not False, entry
    # The frontend fallback registry (dashboard.ts, used when the
    # endpoint is unreachable) carries the same three widgets with
    # the same permissions — otherwise the dashboard would offer a
    # widget the backend never listed.
    from pathlib import Path
    import re
    fallback = (Path(__file__).resolve().parents[1]
                / "frontend" / "src" / "api" / "dashboard.ts").read_text()
    for key, perm in (("config-drift-summary", "config_drift.view"),
                      ("syslog-ingest", "syslog_ingest.view"),
                      ("flow-summary", "flow.view")):
        assert re.search(rf"key: '{key}', title: '[^']+', permission: '{perm}'",
                         fallback), key
    # Fresh user (§2.6, 1.15.0): the dashboard starts EMPTY — every
    # widget hidden, default "off" for all 51; default sizes, registry
    # titles.
    assert all(not w["visible"] for w in body["widgets"])
    assert all(w["default"] == "off" for w in body["widgets"])
    assert all(w["label"] == w["title"] for w in body["widgets"])
    assert body["custom_widgets"] == []
    master = [w for w in body["widgets"] if w["key"] == "master-scan-progress"][0]
    # 1.30.20: Master Scan landed (1.30.11) — the widget is available.
    assert master["available"] is True


def test_features_master_scan_true_netbox_true(client, auth_headers):
    r = client.get("/api/v1/features", headers=auth_headers)
    assert r.status_code == 200, r.text
    # 1.30.11: Master Scan has landed (still off by default via the
    # masterscan_enabled setting; the feature itself exists).
    assert r.json()["master_scan"] is True
    assert r.json()["netbox_lookup"] is True


def test_rbac_catalogue_219_and_new_keys_everywhere():
    from backend.app.permissions import ALL_PERMISSIONS, BASE_ROLES
    assert len(ALL_PERMISSIONS) == 263
    assert "dashboard.customise" in ALL_PERMISSIONS
    assert "profile.edit" in ALL_PERMISSIONS
    assert "inventory.customise" in ALL_PERMISSIONS
    # 1.14.0 adds 21 engine keys (3 engines x 7): junior gains the
    # 3 .view keys (22 -> 25); senior gains those 3 (inherited) plus
    # the 18 run-tier keys (93 -> 114); manager likewise (103 -> 124);
    # superadmin gains all 21 (106 -> 127).
    # 1.17.12 adds inventory.customise to every role (127 -> 128):
    # junior 25 -> 26, senior 114 -> 115, manager 124 -> 125,
    # superadmin 127 -> 128.
    # 1.18.0 adds 9 syslog ingest keys (128 -> 137): junior gains
    # only .view (26 -> 27); senior/manager/superadmin gain all 9
    # (115 -> 124, 125 -> 134, 128 -> 137).
    # 1.27.0 adds 56 Deep Discovery keys (137 -> 193): junior gains
    # the 8 .view keys (27 -> 35); senior gains 47 (124 -> 171);
    # manager gains 49 (134 -> 183); superadmin gains all 56
    # (137 -> 193). Delete stays superadmin-only.
    # 1.28.0 adds 7 ssh keys + 1 patch.view (193 -> 201): junior
    # gains ssh.view + patch.view (35 -> 37); senior gains those
    # plus the 5 ssh run-tier keys (171 -> 178); manager likewise
    # (183 -> 190); superadmin gains all 8 (193 -> 201).
    # ssh.delete stays superadmin-only.
    # 1.29.0 adds 8 config drift keys (201 -> 209): junior gains
    # config_drift.view (37 -> 38); senior gains those plus the 5 run-tier
    # keys (178 -> 184); manager gains those plus config.approve
    # (190 -> 197); superadmin gains all 8 (201 -> 209).
    # config_drift.delete stays superadmin-only.
    # 1.30.0 adds updates.manage (209 -> 210, superadmin-only) and
    # catalogues masterscan.view as UNGRANTED (not in ALL_PERMISSIONS
    # and in no BASE_ROLES set — Master Scan has not landed).
    # junior/senior/manager unchanged (38/184/197); superadmin 209 -> 210.
    # 1.30.11 adds the 7 Master Scan keys (212 -> 219): junior gains
    # masterscan.view (39 -> 40); senior gains all 7 (185 -> 192);
    # manager likewise (198 -> 205); superadmin gains all 7 (212 -> 219).
    # 1.34.0 adds the 8 traceroute keys (240 -> 248): junior gains
    # view+run (43 -> 45); senior gains 7 (212 -> 219, no delete);
    # manager/superadmin gain all 8 (226 -> 234 / 240 -> 248).
    assert len(BASE_ROLES["junior"]["permissions"]) == 48
    assert len(BASE_ROLES["senior"]["permissions"]) == 225
    assert len(BASE_ROLES["manager"]["permissions"]) == 246
    assert len(BASE_ROLES["superadmin"]["permissions"]) == 263


# --- Layout validation (§2.1/§7.1) ------------------------------------------

def test_layout_save_400s(client, auth_headers):
    base = {"hidden": [], "sizes": {}, "labels": {}}
    cases = [
        ({"hidden": ["no-such-widget"]}, "unknown widget"),
        ({"hidden": [], "sizes": {"chart-os": [1, 1]}},
         "size not offered"),
        ({"hidden": [], "sizes": {"chart-os": [7, 1]}}, "cols > 6"),
        ({"hidden": [], "sizes": {"chart-os": [3, 4]}}, "rows > 3"),
        ({"hidden": [], "labels": {"chart-os": "x" * 61}}, "61-char label"),
        ({"hidden": [], "sizes": {"no-such-widget": [2, 2]}}, "unknown size key"),
        ({"hidden": ["x"] * 101}, "too many hidden"),
    ]
    for layout, _why in cases:
        body = dict(base)
        body.update(layout)
        r = client.put("/api/v1/my-settings",
                       json={"dashboard_layout": body}, headers=auth_headers)
        assert r.status_code == 400, (layout, r.text)


def test_layout_save_ok_and_empty_label_restores(client, auth_headers):
    layout = {"hidden": ["chart-os"],
              "sizes": {"chart-top-ports": [6, 1]},
              "labels": {"chart-os": "Operating systems"}}
    r = client.put("/api/v1/my-settings",
                   json={"dashboard_layout": layout}, headers=auth_headers)
    assert r.status_code == 200, r.text
    stored = json.loads(r.json()["dashboard_layout"])
    assert stored["hidden"] == ["chart-os"]
    assert stored["sizes"] == {"chart-top-ports": [6, 1]}
    # Empty label deletes the override.
    layout["labels"]["chart-os"] = ""
    r = client.put("/api/v1/my-settings",
                   json={"dashboard_layout": layout}, headers=auth_headers)
    assert r.status_code == 200, r.text
    assert json.loads(r.json()["dashboard_layout"])["labels"] == {}
    # Per-user isolation: another user still sees the registry title.
    r = client.get("/api/v1/dashboard/widgets", headers=auth_headers)
    os_widget = [w for w in r.json()["widgets"] if w["key"] == "chart-os"][0]
    assert os_widget["visible"] is False  # hidden by the admin above
    assert os_widget["label"] == "OS distribution"


def test_layout_save_time_gating_forbidden_widget_visible(client, auth_headers):
    # A role holding only dashboard.view: saving a layout that leaves
    # the findings-gated widgets visible must 400 naming one.
    _uid, headers = _make_role_user(
        client, auth_headers, "gateduser", ["dashboard.view",
                                            "dashboard.customise"])
    r = client.put("/api/v1/my-settings",
                   json={"dashboard_layout": {"hidden": [], "sizes": {},
                                              "labels": {}}},
                   headers=headers)
    assert r.status_code == 400, r.text
    assert "Vulnerabilities" in r.text or "Findings" in r.text
    # Hiding every widget they lack the permission for saves fine.
    # Computed from the registry (1.17.7: the 13 engine-summary
    # widgets are forbidden to this role too), not a literal list.
    from backend.app.services.dashboard_widgets import (
        WIDGETS, widget_permitted)
    hidden = [w["key"] for w in WIDGETS if not widget_permitted(
        w, ["dashboard.view", "dashboard.customise"])]
    r = client.put("/api/v1/my-settings",
                   json={"dashboard_layout": {"hidden": hidden, "sizes": {},
                                              "labels": {}}},
                   headers=headers)
    assert r.status_code == 200, r.text
    # And the registry response never lists them as visible.
    r = client.get("/api/v1/dashboard/widgets", headers=headers)
    assert r.status_code == 200, r.text
    visible = {w["key"] for w in r.json()["widgets"] if w["visible"]}
    assert not (set(hidden) & visible)


# --- Range validation (§2.1) ------------------------------------------------

def test_range_save_400s(client, auth_headers):
    cases = [
        {"preset": "custom", "from": "2026-11-20T00:00:00Z",
         "to": "2026-11-10T00:00:00Z"},  # from > to
        {"preset": "custom", "from": "2025-01-01T00:00:00Z",
         "to": "2026-06-01T00:00:00Z"},  # span > 365 days
        {"preset": "custom", "from": "not-a-date",
         "to": "2026-11-20T00:00:00Z"},  # bad ISO
        {"preset": "custom", "from": "2026-11-20T00:00:00Z"},  # missing to
        {"preset": "last-year"},  # unknown preset
    ]
    for rng in cases:
        r = client.put("/api/v1/my-settings",
                       json={"dashboard_range": rng}, headers=auth_headers)
        assert r.status_code == 400, (rng, r.text)


def test_range_save_ok(client, auth_headers):
    r = client.put("/api/v1/my-settings", json={
        "dashboard_range": {"preset": "custom",
                            "from": "2026-11-12T00:00:00Z",
                            "to": "2026-11-19T00:00:00Z"}},
        headers=auth_headers)
    assert r.status_code == 200, r.text
    assert json.loads(r.json()["dashboard_range"])["preset"] == "custom"


# --- Reset (§2.1/§9.11) ------------------------------------------------------

def test_reset_returns_to_empty_and_keeps_custom_widgets(client, auth_headers):
    client.put("/api/v1/my-settings", json={
        "dashboard_layout": {"hidden": ["chart-os", "posture"],
                             "sizes": {"chart-os": [6, 1]},
                             "labels": {"chart-os": "Renamed"}},
        "dashboard_range": {"preset": "7d", "from": None, "to": None}},
        headers=auth_headers)
    r = client.post("/api/v1/dashboard/custom-widgets",
                    json={"type": "note", "label": "Keep me",
                          "size": [3, 2], "config": {"text": "do not delete"}},
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    r = client.delete("/api/v1/my-settings/dashboard", headers=auth_headers)
    assert r.status_code == 200, r.text
    # Reset returns to EMPTY (§2.6): every widget hidden, range 24h;
    # the custom widget survives. (1.17.4: the empty default carries
    # the order field too — [] means registry order.)
    from backend.app.services.dashboard_widgets import WIDGETS
    expected_hidden = sorted(w["key"] for w in WIDGETS)
    assert r.json()["dashboard_layout"] == {"hidden": expected_hidden,
                                            "sizes": {}, "labels": {},
                                            "order": [], "display": {},
                                            "text_size": {},
                                            "chart_type": {}}
    assert r.json()["dashboard_range"]["preset"] == "24h"
    r = client.get("/api/v1/dashboard/widgets", headers=auth_headers)
    assert len(r.json()["custom_widgets"]) == 1
    assert r.json()["custom_widgets"][0]["label"] == "Keep me"
    assert all(not w["visible"] for w in r.json()["widgets"])


# --- Empty by default (§2.6, 1.15.0) ----------------------------------------

def test_empty_default_for_fresh_user(client, auth_headers):
    """§15: a brand-new user gets the empty default — every widget
    hidden, in both /my-settings and /dashboard/widgets."""
    _uid, headers = _make_user(client, auth_headers, "freshuser")
    from backend.app.services.dashboard_widgets import WIDGETS
    expected_hidden = sorted(w["key"] for w in WIDGETS)
    r = client.get("/api/v1/my-settings", headers=headers)
    assert r.status_code == 200, r.text
    assert json.loads(r.json()["dashboard_layout"])["hidden"] == expected_hidden
    r = client.get("/api/v1/dashboard/widgets", headers=headers)
    assert r.status_code == 200, r.text
    assert len(r.json()["widgets"]) == len(WIDGETS)
    assert all(not w["visible"] for w in r.json()["widgets"])
    assert all(w["default"] == "off" for w in r.json()["widgets"])


def test_add_builtin_from_empty_default(client, auth_headers):
    """§17: from the empty default, un-hiding one widget shows it at
    its default size with no sizes entry written."""
    _uid, headers = _make_user(client, auth_headers, "adderuser")
    from backend.app.services.dashboard_widgets import WIDGETS
    all_keys = sorted(w["key"] for w in WIDGETS)
    hidden = [k for k in all_keys if k != "chart-os"]
    r = client.put("/api/v1/my-settings",
                   json={"dashboard_layout": {"hidden": hidden, "sizes": {},
                                              "labels": {}}},
                   headers=headers)
    assert r.status_code == 200, r.text
    stored = json.loads(r.json()["dashboard_layout"])
    assert stored["hidden"] == hidden
    assert stored["sizes"] == {}
    r = client.get("/api/v1/dashboard/widgets", headers=headers)
    visible = [w for w in r.json()["widgets"] if w["visible"]]
    assert [w["key"] for w in visible] == ["chart-os"]
    assert visible[0]["size"] == [3, 2]  # default_size, no override


def test_no_full_dashboard_default_literal():
    """§19: no `hidden: []` literal default remains in the backend or
    frontend dashboard code — a stored row may still carry it, only
    the defaults are gone."""
    files = [
        ROOT / "backend" / "app" / "services" / "dashboard_widgets.py",
        ROOT / "backend" / "app" / "api" / "v1" / "my_settings.py",
        ROOT / "frontend" / "src" / "api" / "dashboard.ts",
        ROOT / "frontend" / "src" / "pages" / "Dashboard.tsx",
        ROOT / "frontend" / "src" / "pages" / "MySettings.tsx",
    ]
    for path in files:
        text = path.read_text()
        assert '{"hidden": [], "sizes": {}, "labels": {}}' not in text, path
        assert "{ hidden: [], sizes: {}, labels: {} }" not in text, path


# --- Custom widgets (§4.6–§4.8) ----------------------------------------------

def test_custom_widget_crud_and_caps(client, auth_headers):
    # Client-supplied id -> 400; ids are server-generated.
    r = client.post("/api/v1/dashboard/custom-widgets",
                    json={"id": "abc", "type": "note", "label": "x",
                          "size": [3, 2], "config": {"text": "hi"}},
                    headers=auth_headers)
    assert r.status_code == 400, r.text
    # Unknown type -> 400.
    r = client.post("/api/v1/dashboard/custom-widgets",
                    json={"type": "weather", "label": "x",
                          "size": [3, 2], "config": {}},
                    headers=auth_headers)
    assert r.status_code == 400, r.text
    # Note over the 5,000-char cap -> 400.
    r = client.post("/api/v1/dashboard/custom-widgets",
                    json={"type": "note", "label": "long",
                          "size": [3, 2], "config": {"text": "x" * 5001}},
                    headers=auth_headers)
    assert r.status_code == 400, r.text
    # Non-http link URL -> 400.
    r = client.post("/api/v1/dashboard/custom-widgets",
                    json={"type": "links", "label": "links",
                          "size": [2, 1],
                          "config": {"links": [{"label": "a",
                                                "url": "ftp://example.com"}]}},
                    headers=auth_headers)
    assert r.status_code == 400, r.text
    # 21 links -> 400 (max 20).
    r = client.post("/api/v1/dashboard/custom-widgets",
                    json={"type": "links", "label": "links",
                          "size": [2, 1],
                          "config": {"links": [{"label": f"l{i}",
                                                "url": "https://example.com"}
                                               for i in range(21)]}},
                    headers=auth_headers)
    assert r.status_code == 400, r.text
    # Happy path: create, partial update (note autosave), delete.
    r = client.post("/api/v1/dashboard/custom-widgets",
                    json={"type": "note", "label": "Shopping",
                          "size": [3, 2], "config": {"text": "milk"}},
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    wid = r.json()["id"]
    assert uuid.UUID(wid)
    r = client.put(f"/api/v1/dashboard/custom-widgets/{wid}",
                   json={"config": {"text": "milk, eggs"}},
                   headers=auth_headers)
    assert r.status_code == 200 and r.json()["config"]["text"] == "milk, eggs", r.text
    r = client.delete(f"/api/v1/dashboard/custom-widgets/{wid}",
                      headers=auth_headers)
    assert r.status_code == 200, r.text
    r = client.get("/api/v1/dashboard/widgets", headers=auth_headers)
    assert r.json()["custom_widgets"] == []


def test_custom_widget_other_user_404_and_isolation(client, auth_headers):
    r = client.post("/api/v1/dashboard/custom-widgets",
                    json={"type": "note", "label": "Mine",
                          "size": [3, 2], "config": {"text": "secret"}},
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    wid = r.json()["id"]
    _uid, other = _make_user(client, auth_headers, "otheruser")
    # Another user sees neither the widget nor its id.
    r = client.get("/api/v1/dashboard/widgets", headers=other)
    assert r.json()["custom_widgets"] == []
    r = client.put(f"/api/v1/dashboard/custom-widgets/{wid}",
                   json={"config": {"text": "pwned"}}, headers=other)
    assert r.status_code == 404, r.text
    r = client.delete(f"/api/v1/dashboard/custom-widgets/{wid}", headers=other)
    assert r.status_code == 404, r.text
    r = client.get(f"/api/v1/dashboard/custom-widgets/{wid}/feed", headers=other)
    assert r.status_code == 404, r.text


def test_custom_widget_max_20(client, auth_headers):
    for i in range(20):
        r = client.post("/api/v1/dashboard/custom-widgets",
                        json={"type": "note", "label": f"n{i}",
                              "size": [3, 2], "config": {"text": "x"}},
                        headers=auth_headers)
        assert r.status_code == 201, r.text
    r = client.post("/api/v1/dashboard/custom-widgets",
                    json={"type": "note", "label": "n20",
                          "size": [3, 2], "config": {"text": "x"}},
                    headers=auth_headers)
    assert r.status_code == 400, r.text


# --- Username change (§5.2/§5.3) ----------------------------------------------

def test_username_change_flow(client, auth_headers):
    _uid, headers = _make_user(client, auth_headers, "renamee")
    # Wrong current password -> 400.
    r = client.put("/api/v1/my-profile",
                   json={"username": "renamed",
                         "current_password": "WrongPass!"},
                   headers=headers)
    assert r.status_code == 400, r.text
    # Clash, case-insensitive -> 409.
    r = client.put("/api/v1/my-profile",
                   json={"username": "ADMIN",
                         "current_password": "Str0ngPass!"},
                   headers=headers)
    assert r.status_code == 409, r.text
    # Happy path: rename works, old token 401s, new name logs in.
    r = client.put("/api/v1/my-profile",
                   json={"username": "renamed",
                         "current_password": "Str0ngPass!"},
                   headers=headers)
    assert r.status_code == 200, r.text
    assert r.json()["username_changed"] is True
    assert r.json()["username"] == "renamed"
    assert client.get("/api/v1/my-profile", headers=headers).status_code == 401
    r = client.post("/api/v1/auth/login",
                    data={"username": "renamed", "password": "Str0ngPass!"})
    assert r.status_code == 200, r.text
    # Audit: the row written after the rename carries the new name;
    # the pre-rename rows keep the old name (frozen, D7).
    db = _db()
    try:
        rows = db.execute(
            text("SELECT username, action FROM audit_logs "
                 "WHERE action = 'profile_updated' ORDER BY created_at")).fetchall()
    finally:
        db.close()
    assert rows and rows[-1][0] == "renamed"


def test_profile_get_and_email_clash(client, auth_headers):
    _uid, headers = _make_user(client, auth_headers, "profilee")
    r = client.get("/api/v1/my-profile", headers=headers)
    assert r.status_code == 200, r.text
    assert r.json()["username"] == "profilee"
    assert r.json()["role"] == "junior"
    assert r.json()["avatar_url"] is None
    assert r.json()["totp_enabled"] is False
    # Email clash (case-insensitive) -> 409; display name saves.
    r = client.put("/api/v1/my-profile",
                   json={"email": "ADMIN@EXAMPLE.COM"}, headers=headers)
    assert r.status_code == 409, r.text
    r = client.put("/api/v1/my-profile",
                   json={"display_name": "Prof Eilee"}, headers=headers)
    assert r.status_code == 200, r.text
    assert r.json()["display_name"] == "Prof Eilee"


# --- Avatar (§2.3) -------------------------------------------------------------

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 100
JPG = b"\xff\xd8\xff\xe0" + b"\x00" * 100


def _avatar_cleanup(user_id):
    from backend.app.api.v1.profile import avatar_dir
    directory = avatar_dir()
    if os.path.isdir(directory):
        for name in os.listdir(directory):
            if name.startswith(f"avatar-{user_id}."):
                try:
                    os.remove(os.path.join(directory, name))
                except OSError:
                    pass


def test_avatar_upload_replace_delete(client, auth_headers):
    uid, headers = _make_user(client, auth_headers, "avataruser")
    try:
        # SVG -> 400 (PNG/JPG only).
        r = client.post("/api/v1/my-profile/avatar",
                        files={"file": ("pic.svg", b"<svg xmlns='http://www.w3.org/2000/svg'/>",
                                       "image/svg+xml")}, headers=headers)
        assert r.status_code == 400, r.text
        # 2 MB PNG -> 400.
        r = client.post("/api/v1/my-profile/avatar",
                        files={"file": ("big.png", b"\x89PNG\r\n\x1a\n" + b"\x00" * (2 * 1024 * 1024),
                                       "image/png")}, headers=headers)
        assert r.status_code == 400, r.text
        # PNG upload -> 200, served at both endpoints.
        r = client.post("/api/v1/my-profile/avatar",
                        files={"file": ("pic.png", PNG, "image/png")},
                        headers=headers)
        assert r.status_code == 200, r.text
        assert r.json()["avatar_url"] == "/api/v1/my-profile/avatar"
        r = client.get("/api/v1/my-profile/avatar", headers=headers)
        assert r.status_code == 200 and r.content == PNG, r.text
        assert r.headers.get("cache-control") == "private, max-age=3600"
        r = client.get(f"/api/v1/users/{uid}/avatar", headers=auth_headers)
        assert r.status_code == 200 and r.content == PNG
        # JPG replaces it; the old PNG file is gone from disk.
        r = client.post("/api/v1/my-profile/avatar",
                        files={"file": ("pic.jpg", JPG, "image/jpeg")},
                        headers=headers)
        assert r.status_code == 200, r.text
        from backend.app.api.v1.profile import avatar_dir
        names = os.listdir(avatar_dir())
        assert not [n for n in names if n.startswith(f"avatar-{uid}.png")]
        assert [n for n in names if n.startswith(f"avatar-{uid}.jpg")]
        # DELETE removes the file and NULLs the column.
        r = client.delete("/api/v1/my-profile/avatar", headers=headers)
        assert r.status_code == 200, r.text
        assert r.json()["avatar_url"] is None
        assert client.get("/api/v1/my-profile/avatar", headers=headers).status_code == 404
        assert client.get(f"/api/v1/users/{uid}/avatar",
                          headers=auth_headers).status_code == 404
    finally:
        _avatar_cleanup(uid)


# --- RSS (§4.7) -----------------------------------------------------------------

RSS_BYTES = b"""<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel><title>Example Feed</title>
<item><title>First &amp; best</title><link>https://example.com/1</link>
<pubDate>Mon, 24 Nov 2026 10:00:00 GMT</pubDate>
<description><![CDATA[<p>Hello <script>alert(1)</script> world</p>]]></description></item>
<item><title>Second</title><link>javascript:alert(1)</link>
<pubDate>Tue, 25 Nov 2026 10:00:00 GMT</pubDate>
<description>Plain text</description></item>
</channel></rss>"""


def test_rss_parse_plain_text_only():
    from backend.app.services.feed_fetch import parse_feed
    title, items = parse_feed(RSS_BYTES)
    assert title == "Example Feed"
    assert len(items) == 2
    assert items[0]["title"] == "First & best"
    assert "<script>" not in items[0]["description"]
    assert "alert(1)" in items[0]["description"]
    assert items[0]["link"] == "https://example.com/1"
    # A non-http(s) link is dropped from the item.
    assert items[1]["link"] is None


def test_rss_ssrf_rejections(client, auth_headers):
    bad_urls = [
        "ftp://example.com/feed.xml",                    # non-http scheme
        "http://user:pass@example.com/feed.xml",         # userinfo
        "http://example.com:8080/feed.xml",              # non-80/443 port
        "http://127.0.0.1/feed.xml",                     # loopback literal
        "http://localhost/feed.xml",                     # resolves to loopback
        "http://10.0.0.5/feed.xml",                      # RFC1918
    ]
    for url in bad_urls:
        if url.startswith("ftp://"):
            r = client.post("/api/v1/dashboard/custom-widgets",
                            json={"type": "rss", "label": "feed",
                                  "size": [3, 2],
                                  "config": {"url": url}},
                            headers=auth_headers)
            assert r.status_code == 400, (url, r.text)
            continue
        r = client.post("/api/v1/dashboard/custom-widgets",
                        json={"type": "rss", "label": "feed",
                              "size": [3, 2],
                              "config": {"url": url}},
                        headers=auth_headers)
        assert r.status_code == 201, (url, r.text)
        wid = r.json()["id"]
        r = client.get(f"/api/v1/dashboard/custom-widgets/{wid}/feed",
                       headers=auth_headers)
        assert r.status_code == 400, (url, r.text)
        client.delete(f"/api/v1/dashboard/custom-widgets/{wid}",
                      headers=auth_headers)


def test_rss_feed_cache_and_stale_on_failure(client, auth_headers, monkeypatch):
    import backend.app.api.v1.dashboard_widgets as widgets_api
    import backend.app.services.feed_fetch as feed_mod

    r = client.post("/api/v1/dashboard/custom-widgets",
                    json={"type": "rss", "label": "feed",
                          "size": [3, 2],
                          "config": {"url": "https://example.com/feed.xml",
                                     "refresh_minutes": 60, "max_items": 5}},
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    wid = r.json()["id"]
    calls = {"n": 0}

    def _fake_fetch(url, **kwargs):
        calls["n"] += 1
        return feed_mod.parse_feed(RSS_BYTES)

    monkeypatch.setattr(widgets_api, "fetch_feed", _fake_fetch)
    r = client.get(f"/api/v1/dashboard/custom-widgets/{wid}/feed",
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "ok"
    assert len(r.json()["items"]) == 2
    assert calls["n"] == 1
    # Second call serves the fresh cache — no second fetch.
    r = client.get(f"/api/v1/dashboard/custom-widgets/{wid}/feed",
                   headers=auth_headers)
    assert r.status_code == 200 and calls["n"] == 1
    # Age the cache past refresh_minutes, then fail the fetch: the
    # stale cache is served with an error badge.
    db = _db()
    try:
        row = db.query(DashboardFeedCache).filter(
            DashboardFeedCache.widget_id == wid).first()
        assert row is not None
        row.fetched_at = datetime.utcnow() - timedelta(hours=2)
        db.commit()
    finally:
        db.close()

    def _failing_fetch(url, **kwargs):
        raise feed_mod.FeedError("Could not reach the feed",
                                 fetch_failed=True)

    monkeypatch.setattr(widgets_api, "fetch_feed", _failing_fetch)
    r = client.get(f"/api/v1/dashboard/custom-widgets/{wid}/feed",
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "stale"
    assert len(r.json()["items"]) == 2
    assert "Could not reach" in (r.json()["error"] or "")
    # Deleting the widget deletes its feed-cache row.
    r = client.delete(f"/api/v1/dashboard/custom-widgets/{wid}",
                      headers=auth_headers)
    assert r.status_code == 200, r.text
    db = _db()
    try:
        assert db.query(DashboardFeedCache).filter(
            DashboardFeedCache.widget_id == wid).first() is None
    finally:
        db.close()


def test_rss_no_cache_failure_is_502(client, auth_headers, monkeypatch):
    import backend.app.api.v1.dashboard_widgets as widgets_api
    import backend.app.services.feed_fetch as feed_mod

    r = client.post("/api/v1/dashboard/custom-widgets",
                    json={"type": "rss", "label": "feed",
                          "size": [3, 2],
                          "config": {"url": "https://example.com/feed.xml"}},
                    headers=auth_headers)
    wid = r.json()["id"]

    def _failing_fetch(url, **kwargs):
        raise feed_mod.FeedError("Could not reach the feed",
                                 fetch_failed=True)

    monkeypatch.setattr(widgets_api, "fetch_feed", _failing_fetch)
    r = client.get(f"/api/v1/dashboard/custom-widgets/{wid}/feed",
                   headers=auth_headers)
    assert r.status_code == 502, r.text


# --- Range reconciliation (§6.2/§9.4) -------------------------------------------

def test_range_reconciliation_and_stats(client, auth_headers):
    dev_id = _seed_range_rows()
    frm, to = "2026-11-20T00:00:00Z", "2026-11-25T00:00:00Z"
    r = client.get(f"/api/v1/findings/summary?from={frm}&to={to}",
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["total"] == 1
    assert r.json()["high"] == 1
    r = client.get(f"/api/v1/findings?from={frm}&to={to}",
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.headers["X-Total-Count"] == "1"
    assert len(r.json()) == 1
    # Stats: range-aware counts use the range; current-state counts do not.
    r = client.get(f"/api/v1/dashboard/stats?from={frm}&to={to}",
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["completed_scans"] == 1
    assert body["total_devices"] == 2  # current-state: ignores the range
    assert body["range_applied_to"] == [
        "completed_scans", "failed_scans", "running_scans",
        "recent_scans", "discovery_trend"]
    assert len(body["recent_scans"]) == 1
    # discovery_trend is HOSTS DISCOVERED: devices by first_seen per
    # day over the range (§3) — one device first seen 2026-11-22, the
    # other 2026-11-01 (outside the range).
    assert sum(b["count"] for b in body["discovery_trend"]) == 1
    assert {b["date"]: b["count"] for b in body["discovery_trend"]
            }["2026-11-22"] == 1
    # Devices/ports filter on first_seen; history filters on created_at.
    r = client.get(f"/api/v1/devices?from={frm}&to={to}", headers=auth_headers)
    assert r.headers["X-Total-Count"] == "1"
    r = client.get(f"/api/v1/ports?from={frm}&to={to}", headers=auth_headers)
    assert r.headers["X-Total-Count"] == "1"
    r = client.get(f"/api/v1/scans?from={frm}&to={to}", headers=auth_headers)
    assert r.headers["X-Total-Count"] == "1"
    # Bad ranges -> 400 on every ranged endpoint.
    for url in (f"/api/v1/findings/summary?from={to}&to={frm}",
                "/api/v1/findings/summary?from=banana",
                "/api/v1/findings/summary?from=2025-01-01T00:00:00Z&to=2026-06-01T00:00:00Z",
                f"/api/v1/dashboard/stats?from={to}&to={frm}",
                f"/api/v1/devices?from={to}&to={frm}"):
        r = client.get(url, headers=auth_headers)
        assert r.status_code == 400, (url, r.text)
    # No range params: behaviour unchanged (all rows).
    r = client.get("/api/v1/findings/summary", headers=auth_headers)
    assert r.json()["total"] == 2
    r = client.get("/api/v1/dashboard/stats", headers=auth_headers)
    assert r.json()["range_applied_to"] == []
    assert r.json()["completed_scans"] == 2


# --- Migration 0033 up/down/up (SQLite) ----------------------------------------

def test_migration_0033_up_down_up():
    from sqlalchemy import create_engine, inspect, text
    engine = create_engine("sqlite://")
    # Load the revision module directly and drive it through
    # alembic's MigrationContext so op.* binds to this engine.
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "mig0033", VERSIONS / "0033_dashboard_widgets_1_13.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.revision == "0033" and mod.down_revision == "0032"
    # The executed guard: create the pre-0033 schema pieces the
    # migration touches (users + roles + user_settings + devices +
    # ports), run upgrade, check, run downgrade, check, run upgrade.
    with engine.begin() as conn:
        conn.execute(text(
            "CREATE TABLE users (id CHAR(36) PRIMARY KEY, username VARCHAR(100), "
            "email VARCHAR(255))"))
        conn.execute(text(
            "CREATE TABLE roles (id CHAR(36) PRIMARY KEY, name VARCHAR(100), "
            "permissions JSON)"))
        conn.execute(text(
            "CREATE TABLE user_settings (user_id CHAR(36), key VARCHAR(100), "
            "value TEXT, PRIMARY KEY (user_id, key))"))
        conn.execute(text(
            "CREATE TABLE devices (id CHAR(36) PRIMARY KEY, first_seen DATETIME)"))
        conn.execute(text(
            "CREATE TABLE ports (id CHAR(36) PRIMARY KEY, first_seen DATETIME)"))
        conn.execute(text(
            "INSERT INTO roles VALUES ('00000000-0000-0000-0000-000000000001', "
            "'junior', '[\"dashboard.view\"]')"))
        conn.execute(text(
            "INSERT INTO user_settings VALUES "
            "('00000000-0000-0000-0000-000000000002', 'dashboard_layout', '{}'), "
            "('00000000-0000-0000-0000-000000000002', 'dashboard_range', '{}')"))
    # Drive the migration through alembic's MigrationContext so op.*
    # binds to this engine.
    from alembic.runtime.migration import MigrationContext
    from alembic.operations import Operations
    with engine.begin() as conn:
        ctx = MigrationContext.configure(conn)
        op = Operations(ctx)
        mod.op = op  # the module calls op.* at module level
        mod.upgrade()
        insp = inspect(conn)
        user_cols = {c["name"] for c in insp.get_columns("users")}
        assert "display_name" in user_cols and "avatar_path" in user_cols
        assert "dashboard_feed_cache" in insp.get_table_names()
        assert "ix_devices_first_seen" in {i["name"] for i in insp.get_indexes("devices")}
        assert "ix_ports_first_seen" in {i["name"] for i in insp.get_indexes("ports")}
        perms = json.loads(conn.execute(text(
            "SELECT permissions FROM roles WHERE name='junior'")).scalar())
        assert "dashboard.customise" in perms and "profile.edit" in perms
        mod.downgrade()
        insp = inspect(conn)
        user_cols = {c["name"] for c in insp.get_columns("users")}
        assert "display_name" not in user_cols and "avatar_path" not in user_cols
        assert "dashboard_feed_cache" not in insp.get_table_names()
        remaining = conn.execute(text(
            "SELECT key FROM user_settings")).fetchall()
        assert remaining == []
        perms = json.loads(conn.execute(text(
            "SELECT permissions FROM roles WHERE name='junior'")).scalar())
        assert "dashboard.customise" not in perms
        mod.upgrade()
        assert "dashboard_feed_cache" in inspect(conn).get_table_names()
