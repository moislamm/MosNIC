"""Inventory selectable columns (1.17.12, inventory-columns-brief.md §9).

Tests 1–9 from the brief: registry validation, the retired `mac`
import mapping, defaults, availability, aggregates correctness and
0/null rules, export, saved views, RBAC, and sorting.

Test devices use 192.168.99.x — RFC1918 test IPs, never the real
inventory. The `db` fixture drops/creates every table per test, so
nothing here touches real data.
"""
from __future__ import annotations

import json

import pytest

from backend.app.database import SessionLocal
from backend.app.models import Device, Setting, VulnerabilityFinding
from backend.app.permissions import ALL_PERMISSIONS, BASE_ROLES

ALL_23 = ["ip", "hostname", "first_seen", "notes", "os", "mac_address",
          "mac_vendor", "mac_source", "arp_last_seen", "arp_interface",
          "snmp", "wmi", "findings", "resolved_names", "subdomains",
          "score", "status", "trusted", "type", "class", "tags",
          "open_ports", "last_seen"]
DEFAULT_12 = ["ip", "hostname", "type", "class", "os", "mac_address",
              "mac_vendor", "status", "open_ports", "score", "last_seen",
              "tags"]
FIXED_EXPORT_HEADER = ("ip,hostname,mac_address,mac_vendor,os_name,"
                       "device_type,asset_class,suggested_asset_class,"
                       "tags,status,trusted,open_ports,first_seen,last_seen")


# --- helpers ---------------------------------------------------------------

def _db():
    return SessionLocal()


def _mk_device(ip, **kw):
    s = _db()
    d = Device(ip=ip, status="active", **kw)
    s.add(d)
    s.commit()
    s.refresh(d)
    s.close()
    return d


def _set_setting(key, value):
    s = _db()
    row = s.query(Setting).filter(Setting.key == key).first()
    if row is None:
        s.add(Setting(key=key, value=value))
    else:
        row.value = value
    s.commit()
    s.close()


def _login(client, username, password="Str0ngPass!"):
    r = client.post("/api/v1/auth/login",
                    data={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _mk_role_user(client, admin_h, name, permissions):
    """A custom role with exactly `permissions`, plus a user on it."""
    r = client.post("/api/v1/roles",
                    json={"name": name, "permissions": permissions},
                    headers=admin_h)
    assert r.status_code == 201, r.text
    role_id = r.json()["id"]
    r = client.post("/api/v1/users", json={
        "username": f"u_{name}", "email": f"{name}@example.com",
        "password": "Str0ngPass!", "role_id": role_id}, headers=admin_h)
    assert r.status_code == 201, r.text
    return _login(client, f"u_{name}")


def _put_columns(client, headers, columns):
    return client.put("/api/v1/my-settings",
                      json={"inventory_columns": {"columns": columns}},
                      headers=headers)


def _get_columns(client, headers):
    r = client.get("/api/v1/my-settings", headers=headers)
    assert r.status_code == 200, r.text
    # /my-settings returns the raw stored JSON string for object-valued
    # keys (the same contract as dashboard_layout) — parse it.
    raw = r.json()["inventory_columns"]
    if isinstance(raw, str):
        raw = json.loads(raw)
    return raw["columns"]


# --- 1. Registry validation ------------------------------------------------

def test_1_validation(client, auth_headers):
    # Unknown key -> 400 naming it.
    r = _put_columns(client, auth_headers, ["ip", "nope"])
    assert r.status_code == 400, r.text
    assert "nope" in r.text
    # `ip` is required — the IP column is always shown.
    r = _put_columns(client, auth_headers, ["hostname"])
    assert r.status_code == 400, r.text
    assert "ip" in r.text
    # Dupes are removed, order kept.
    r = _put_columns(client, auth_headers,
                     ["ip", "hostname", "ip", "tags", "hostname"])
    assert r.status_code == 200, r.text
    assert _get_columns(client, auth_headers) == ["ip", "hostname", "tags"]
    # All 23 keys save; a permission-gated key the caller lacks -> 400
    # naming it (a fresh role below), and a duplicate-heavy list still
    # dedupes to at most 23.
    r = _put_columns(client, auth_headers, ALL_23)
    assert r.status_code == 200, r.text
    assert _get_columns(client, auth_headers) == ALL_23
    r = _put_columns(client, auth_headers, ["ip"] * 24)
    assert r.status_code == 200, r.text
    assert _get_columns(client, auth_headers) == ["ip"]


def test_1_permission_gated_column_rejected(client, auth_headers):
    # A role that may view inventory but not findings cannot save a
    # list naming `findings` — 400 naming the missing permission.
    h = _mk_role_user(client, auth_headers, "colview",
                      ["inventory.view", "inventory.customise"])
    r = _put_columns(client, h, ["ip", "findings"])
    assert r.status_code == 400, r.text
    assert "findings" in r.text
    assert "findings.view" in r.text


# --- 2. The retired `mac` key maps to its two halves ------------------------

def test_2_mac_import_mapping(client, auth_headers):
    r = _put_columns(client, auth_headers, ["ip", "mac", "hostname"])
    assert r.status_code == 200, r.text
    # `mac` expands in place — between ip and hostname.
    assert _get_columns(client, auth_headers) == [
        "ip", "mac_address", "mac_vendor", "hostname"]
    # A bare `mac` alone still satisfies the `ip` rule after expansion.
    r = _put_columns(client, auth_headers, ["mac"])
    assert r.status_code == 400, r.text  # no ip before expansion
    assert "ip" in r.text


# --- 3. Defaults ------------------------------------------------------------

def test_3_defaults(client, auth_headers):
    # No saved row -> the 12-key default (today's 11 through the split).
    assert _get_columns(client, auth_headers) == DEFAULT_12
    # The registry endpoint agrees with the default.
    r = client.get("/api/v1/inventory/columns", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["default_columns"] == DEFAULT_12
    assert len(r.json()["columns"]) == 23
    assert [c["key"] for c in r.json()["columns"]] == ALL_23


# --- 4. Availability ---------------------------------------------------------

def test_4_availability(client, auth_headers):
    # Fresh test DB: every engine toggle is off (missing row = off).
    r = client.get("/api/v1/inventory/columns", headers=auth_headers)
    by_key = {c["key"]: c for c in r.json()["columns"]}
    # snmp / massdns-gated columns are greyed with a reason.
    assert by_key["snmp"]["available"] is False
    assert "snmp" in (by_key["snmp"]["unavailable_reason"] or "")
    assert by_key["resolved_names"]["available"] is False
    assert "massdns" in (by_key["resolved_names"]["unavailable_reason"] or "")
    assert by_key["subdomains"]["available"] is False
    assert "massdns" in (by_key["subdomains"]["unavailable_reason"] or "")
    # The ARP columns need only arpsync.view — available even with no
    # ARP source ever synced (brief §4.3); WMI is plain device data.
    assert by_key["mac_source"]["available"] is True
    assert by_key["arp_last_seen"]["available"] is True
    assert by_key["arp_interface"]["available"] is True
    assert by_key["wmi"]["available"] is True
    # subfinder on + massdns off -> subdomains unavailable with the
    # massdns reason (the extra dependency, not subfinder).
    _set_setting("subfinder_enabled", "true")
    r = client.get("/api/v1/inventory/columns", headers=auth_headers)
    by_key = {c["key"]: c for c in r.json()["columns"]}
    assert by_key["subdomains"]["available"] is False
    assert "massdns" in (by_key["subdomains"]["unavailable_reason"] or "")
    assert by_key["resolved_names"]["available"] is False
    # massdns on -> both DNS columns become available.
    _set_setting("massdns_enabled", "true")
    r = client.get("/api/v1/inventory/columns", headers=auth_headers)
    by_key = {c["key"]: c for c in r.json()["columns"]}
    assert by_key["resolved_names"]["available"] is True
    assert by_key["subdomains"]["available"] is True
    assert by_key["subdomains"]["unavailable_reason"] is None
    # A caller without findings.view never sees `findings` offered,
    # and the aggregates endpoint returns null for it (see test 5).
    h = _mk_role_user(client, auth_headers, "nofind",
                      ["inventory.view", "inventory.customise",
                       "arpsync.view", "massdns.view", "subfinder.view",
                       "snmp.view"])
    r = client.get("/api/v1/inventory/columns", headers=h)
    assert r.status_code == 200, r.text
    keys = [c["key"] for c in r.json()["columns"]]
    assert "findings" not in keys
    assert len(keys) == 22


# --- 5. Aggregates -----------------------------------------------------------

def test_5_aggregates(client, auth_headers):
    d1 = _mk_device("192.168.99.41", hostname="web-01")
    d2 = _mk_device("192.168.99.42", hostname="db-01")
    s = _db()
    s.add(VulnerabilityFinding(device_id=d1.id, host="192.168.99.41",
                               name="Critical one", severity="critical",
                               source="nuclei", template_id="t-crit"))
    s.add(VulnerabilityFinding(device_id=d1.id, host="192.168.99.41",
                               name="High one", severity="high",
                               source="nuclei", template_id="t-high"))
    s.add(VulnerabilityFinding(device_id=d1.id, host="192.168.99.41",
                               name="Low one", severity="low",
                               source="nuclei", template_id="t-low"))
    s.commit()
    s.close()
    r = client.get(f"/api/v1/devices/aggregates?ids={d1.id},{d2.id}",
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    by_id = {row["device_id"]: row for row in r.json()}
    # Counts match a direct DB count; worst severity is the highest rank.
    assert by_id[str(d1.id)]["findings_total"] == 3
    assert by_id[str(d1.id)]["findings_worst"] == "critical"
    # 0 is a real zero; no findings -> total 0, worst null.
    assert by_id[str(d2.id)]["findings_total"] == 0
    assert by_id[str(d2.id)]["findings_worst"] is None
    # No massdns runs -> resolved names / subdomains are real zeros
    # once the engine is on; with the engine off they are null ("—").
    assert by_id[str(d1.id)]["resolved_names"] is None
    assert by_id[str(d1.id)]["subdomains"] is None
    _set_setting("massdns_enabled", "true")
    _set_setting("subfinder_enabled", "true")
    r = client.get(f"/api/v1/devices/aggregates?ids={d1.id},{d2.id}",
                   headers=auth_headers)
    by_id = {row["device_id"]: row for row in r.json()}
    assert by_id[str(d1.id)]["resolved_names"] == 0
    assert by_id[str(d1.id)]["subdomains"] == 0
    # A caller without findings.view gets null for findings (never a
    # count they may not see); the DNS fields are still visible.
    h = _mk_role_user(client, auth_headers, "nofind2",
                      ["inventory.view", "massdns.view", "subfinder.view"])
    r = client.get(f"/api/v1/devices/aggregates?ids={d1.id}", headers=h)
    assert r.status_code == 200, r.text
    assert r.json()[0]["findings_total"] is None
    assert r.json()[0]["findings_worst"] is None
    assert r.json()[0]["resolved_names"] == 0
    # ids cap: 101 ids -> 400; a malformed id -> 400.
    many = ",".join(str(d1.id) for _ in range(101))
    assert client.get(f"/api/v1/devices/aggregates?ids={many}",
                      headers=auth_headers).status_code == 400
    assert client.get("/api/v1/devices/aggregates?ids=not-a-uuid",
                      headers=auth_headers).status_code == 400


# --- 6. Export ----------------------------------------------------------------

def test_6_export(client, auth_headers):
    _mk_device("192.168.99.41", hostname="web-01")
    _mk_device("192.168.99.42", hostname="db-01")
    # Absent `columns` -> today's fixed set, byte-identical header.
    r = client.get("/api/v1/devices/export", headers=auth_headers)
    assert r.status_code == 200, r.text
    lines = r.text.splitlines()
    assert lines[0] == FIXED_EXPORT_HEADER
    assert len(lines) == 3  # header + 2 devices
    # `columns` -> exactly the requested columns; order kept except
    # `ip`, which §8 always puts first even when requested later.
    r = client.get("/api/v1/devices/export?columns=tags,hostname,ip",
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    lines = r.text.splitlines()
    assert lines[0] == "ip,tags,hostname"
    # The rows carry the requested columns' values in that order.
    assert lines[1].split(",")[0].startswith("192.168.99.")
    r = client.get("/api/v1/devices/export?columns=hostname,tags",
                   headers=auth_headers)
    assert r.text.splitlines()[0] == "ip,hostname,tags"
    # Unknown column -> 400 naming it.
    r = client.get("/api/v1/devices/export?columns=ip,nope", headers=auth_headers)
    assert r.status_code == 400, r.text
    assert "nope" in r.text
    # A permission-gated column the caller lacks -> 400.
    h = _mk_role_user(client, auth_headers, "noexp",
                      ["inventory.view"])
    r = client.get("/api/v1/devices/export?columns=ip,findings", headers=h)
    assert r.status_code == 400, r.text
    assert "findings" in r.text


# --- 7. Saved views -----------------------------------------------------------

def test_7_saved_views(client, auth_headers):
    # New keys are accepted and stored as-is.
    r = client.post("/api/v1/inventory/views", json={
        "name": "wide", "filters": {}, "columns": ["ip", "first_seen", "wmi", "trusted"],
        "density": "comfortable", "page_size": 25}, headers=auth_headers)
    assert r.status_code == 201, r.text
    assert r.json()["columns"] == ["ip", "first_seen", "wmi", "trusted"]
    # The retired `mac` key expands to its two halves in place and
    # the view still applies.
    r = client.post("/api/v1/inventory/views", json={
        "name": "legacy", "filters": {}, "columns": ["ip", "mac", "tags"],
        "density": "comfortable", "page_size": 25}, headers=auth_headers)
    assert r.status_code == 201, r.text
    assert r.json()["columns"] == ["ip", "mac_address", "mac_vendor", "tags"]
    # A genuinely unknown column is still a 400.
    r = client.post("/api/v1/inventory/views", json={
        "name": "bad", "filters": {}, "columns": ["ip", "nope"],
        "density": "comfortable", "page_size": 25}, headers=auth_headers)
    assert r.status_code == 400, r.text
    assert "nope" in r.text


# --- 8. RBAC -------------------------------------------------------------------

def test_8_rbac(client, auth_headers):
    # The catalogue grew by nine keys: the syslog ingest group
    # (1.18.0) on top of inventory.customise (1.17.12) — and by 56
    # more in 1.27.0 (Deep Discovery), and by 7 ssh keys + 1 patch.view
    # in 1.28.0 (authenticated deep scan), and by 8 config
    # drift keys in 1.29.0, and by 7 Master Scan keys in 1.30.11.
    assert len(ALL_PERMISSIONS) == 263
    assert "inventory.customise" in ALL_PERMISSIONS
    assert "syslog_ingest.view" in ALL_PERMISSIONS
    assert len(BASE_ROLES["junior"]["permissions"]) == 48  # + traffic.view (1.30.5), masterscan.view (1.30.11)
    assert len(BASE_ROLES["senior"]["permissions"]) == 225  # + traffic.view (1.30.5), masterscan.* (1.30.11)
    assert len(BASE_ROLES["manager"]["permissions"]) == 246  # + traffic.view (1.30.5), masterscan.* (1.30.11)
    assert len(BASE_ROLES["superadmin"]["permissions"]) == 263
    r = client.get("/api/v1/roles/permissions", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert len(r.json()["all_permissions"]) == 263
    # A role without inventory.customise cannot save columns — the
    # denial names the missing key — but can still view with the
    # default (GET /devices works, GET /my-settings returns default).
    h = _mk_role_user(client, auth_headers, "nocust", ["inventory.view"])
    r = _put_columns(client, h, ["ip", "hostname"])
    assert r.status_code == 403, r.text
    assert "inventory.customise" in r.text
    assert client.get("/api/v1/devices", headers=h).status_code == 200
    assert _get_columns(client, h) == DEFAULT_12
    # Junior (which holds inventory.customise, like dashboard.customise)
    # can save its own columns.
    r = client.post("/api/v1/roles",
                    json={"name": "juniorlike", "permissions":
                          BASE_ROLES["junior"]["permissions"]},
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    r = client.post("/api/v1/users", json={
        "username": "u_juniorlike", "email": "jl@example.com",
        "password": "Str0ngPass!", "role_id": r.json()["id"]},
        headers=auth_headers)
    assert r.status_code == 201, r.text
    hj = _login(client, "u_juniorlike")
    r = _put_columns(client, hj, ["ip", "hostname", "notes"])
    assert r.status_code == 200, r.text
    assert _get_columns(client, hj) == ["ip", "hostname", "notes"]


# --- 9. Sorting ------------------------------------------------------------------

def test_9_sorting(client, auth_headers):
    _mk_device("192.168.99.41", hostname="b-host", mac_vendor="Zebra")
    _mk_device("192.168.99.42", hostname="a-host", mac_vendor="Alpha")
    r = client.get("/api/v1/devices?sort=mac_vendor&limit=50", headers=auth_headers)
    assert r.status_code == 200, r.text
    vendors = [d["mac_vendor"] for d in r.json()]
    assert vendors == sorted(vendors), vendors
    r = client.get("/api/v1/devices?sort=first_seen&limit=50", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert len(r.json()) == 2
    # An unknown sort is still a 400.
    assert client.get("/api/v1/devices?sort=nope",
                      headers=auth_headers).status_code == 400
