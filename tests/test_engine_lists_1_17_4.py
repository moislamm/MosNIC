"""Engine lists + dashboard UX (MosNIC 1.17.4, brief §2–§3).

Part 1 — one shared scan list + watchlist on every target-taking
page, validated with each engine's own rules:
- POST /scans/targets/upload gains ?engine= (+ ?mode= for Gobuster);
  Prowler and unknown engines are 400s; no engine keeps today's rules.
- POST /{slug}-runs/validate for the ten table engines (any
  authenticated role, no run created): accepted/rejected lines with
  per-line reasons, the shape the page's watchlist "Add selected"
  consumes. Prowler is a 400; a disabled engine is a 403; anonymous
  is a 401. The two scan engines (masscan/zmap) have the same route
  at POST /{slug}/runs/validate — the list page calls it for every
  engine, and the scan-engine preview (/{slug}-runs/validate) returns
  a different shape.

Parts 2–4 — dashboard:
- dashboard_layout gains an `order` array (unknown keys dropped,
  missing appended in registry order, duplicates a 400).
- dashboard_columns {desktop, tablet, phone}, each 1–12 (0/13/"six"
  are 400s naming the range); reset-to-empty leaves the columns alone.
- PUT /dashboard/custom-widgets/order reorders the caller's own
  custom widgets; a partial/foreign id list is a 400.

DNS is stubbed throughout — no real network is touched (same
pattern as test_masscan_zmap_ipv6_1_14_3.py).
"""
import json
import socket

import pytest

import backend.app.services.scope as scope_mod
from backend.app.services.dashboard_widgets import WIDGET_BY_KEY, parse_layout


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


def _enable_engine(client, auth_headers, slug):
    r = client.put("/api/v1/settings", json={f"{slug}_enabled": True},
                   headers=auth_headers)
    assert r.status_code == 200, r.text


def _upload(client, auth_headers, text, engine=None, mode=None):
    qs = ""
    if engine:
        qs = f"?engine={engine}"
        if mode:
            qs += f"&mode={mode}"
    return client.post(f"/api/v1/scans/targets/upload{qs}",
                       files={"file": ("list.txt", text.encode())},
                       headers=auth_headers)


# --- DNS stub ------------------------------------------------------------

_STUB = {
    "ipv6only.example": ["2600:9000::1", "2600:9000::2"],
    "mixed.example": ["192.168.1.10", "2600:9000::1"],
    "web.example": ["192.168.1.10"],
}


@pytest.fixture()
def stub_dns(monkeypatch):
    """getaddrinfo stub: one IPv6-only name, one mixed name, one
    plain LAN name, one unresolvable name. Unknown hosts fall
    through to the real resolver."""
    real_getaddrinfo = socket.getaddrinfo

    def _fake_getaddrinfo(host, port, *args, **kwargs):
        if host in ("ghost.example", "definitely-not-real-xyz123.corp.example"):
            raise socket.gaierror("Name or service not known")
        if host in _STUB:
            out = []
            for ip in _STUB[host]:
                family = socket.AF_INET6 if ":" in ip else socket.AF_INET
                sockaddr = (ip, 0, 0, 0) if family == socket.AF_INET6 else (ip, 0)
                out.append((family, socket.SOCK_STREAM, 6, "", sockaddr))
            return out
        return real_getaddrinfo(host, port, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo)
    monkeypatch.setattr(scope_mod, "system_search_domains", lambda: [])
    monkeypatch.setattr(scope_mod, "fetch_ct_subdomains",
                        lambda domain, timeout=15.0: [])


# --- Part 1: upload ?engine= ----------------------------------------------

def test_upload_engine_masscan_accepts_and_rejects(client, auth_headers, stub_dns):
    r = _upload(client, auth_headers,
                "192.168.1.10\n# comment\n127.0.0.1\n", engine="masscan")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["accepted"] == ["192.168.1.10"]
    assert len(body["rejected"]) == 1
    assert body["rejected"][0]["input"] == "127.0.0.1"
    assert "loopback" in body["rejected"][0]["reason"]
    assert body["total_hosts"] == 1
    assert body["allowed"] is False  # a rejection makes allowed false


def test_upload_engine_masscan_ipv6_only_hostname_rejected(client, auth_headers, stub_dns):
    r = _upload(client, auth_headers, "ipv6only.example\n", engine="masscan")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["accepted"] == []
    assert len(body["rejected"]) == 1
    assert "resolved only to IPv6 addresses" in body["rejected"][0]["reason"]
    assert "Masscan scans IPv4 only" in body["rejected"][0]["reason"]


def test_upload_engine_masscan_mixed_hostname_accepted(client, auth_headers, stub_dns):
    r = _upload(client, auth_headers, "mixed.example\n", engine="zmap")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["accepted"] == ["mixed.example"]
    assert body["total_hosts"] == 1  # only the IPv4 address counts


def test_upload_engine_massdns_unresolvable_accepted_invalid_rejected(client, auth_headers, stub_dns):
    # An unresolvable HOSTNAME is accepted (massdns records NXDOMAIN
    # evidence — the 1.14.1 rule); a bare unresolvable domain is
    # refused by the create path too, so it is refused here as well.
    r = _upload(client, auth_headers,
                "definitely-not-real-xyz123.corp.example\nbad!!name\n127.0.0.1\n", engine="massdns")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["accepted"] == ["definitely-not-real-xyz123.corp.example"]
    rejected = {x["input"]: x["reason"] for x in body["rejected"]}
    assert "bad!!name" in rejected
    assert "not a valid name" in rejected["bad!!name"]
    assert "127.0.0.1" in rejected


def test_upload_engine_gobuster_mode_aware(client, auth_headers, stub_dns):
    r = _upload(client, auth_headers, "web.example\n", engine="gobuster", mode="dns")
    assert r.status_code == 200, r.text
    assert r.json()["accepted"] == ["web.example"]
    r = _upload(client, auth_headers, "http://192.168.1.10/\n", engine="gobuster", mode="dir")
    assert r.status_code == 200, r.text
    assert r.json()["accepted"] == ["http://192.168.1.10/"]


def test_upload_engine_ffuf_requires_fuzz(client, auth_headers, stub_dns):
    r = _upload(client, auth_headers, "http://192.168.1.10/\n", engine="ffuf")
    assert r.status_code == 200, r.text
    assert r.json()["accepted"] == []
    assert "FUZZ" in r.json()["rejected"][0]["reason"]
    r = _upload(client, auth_headers, "http://192.168.1.10/FUZZ\n", engine="ffuf")
    assert r.status_code == 200, r.text
    assert r.json()["accepted"] == ["http://192.168.1.10/FUZZ"]


def test_upload_engine_prowler_and_unknown_are_400(client, auth_headers, stub_dns):
    r = _upload(client, auth_headers, "192.168.1.10\n", engine="prowler")
    assert r.status_code == 400, r.text
    assert "Prowler takes a provider:account" in r.json()["detail"]
    r = _upload(client, auth_headers, "192.168.1.10\n", engine="nosuchengine")
    assert r.status_code == 400, r.text
    assert "Unknown engine" in r.json()["detail"]


def test_upload_no_engine_keeps_todays_rules(client, auth_headers, stub_dns):
    r = _upload(client, auth_headers, "192.168.1.10\n")
    assert r.status_code == 200, r.text
    assert r.json()["accepted"] == ["192.168.1.10"]


# --- Part 1: POST /{slug}-runs/validate ------------------------------------

# (slug, valid target, options, invalid target, invalid reason fragment)
_VALIDATE_CASES = [
    ("harvester", "web.example", {}, "127.0.0.1", "loopback"),
    ("amass", "web.example", {}, "127.0.0.1", "loopback"),
    ("subfinder", "web.example", {}, "127.0.0.1", "loopback"),
    ("snmp", "192.168.1.10", {}, "127.0.0.1", "loopback"),
    ("whatweb", "http://192.168.1.10/", {}, "http://", "no host"),
    ("nikto", "http://192.168.1.10/", {}, "http://", "no host"),
    ("gobuster", "http://192.168.1.10/", {}, "http://", "no host"),
    ("gobuster", "web.example", {"mode": "dns"}, "127.0.0.1", "loopback"),
    ("ffuf", "http://192.168.1.10/FUZZ", {}, "http://192.168.1.10/", "FUZZ"),
    ("massdns", "definitely-not-real-xyz123.corp.example", {}, "bad!!name", "not a valid name"),
]


@pytest.mark.parametrize("slug,valid,options,invalid,reason", _VALIDATE_CASES)
def test_table_engine_validate_accepts_and_rejects(client, auth_headers, stub_dns,
                                                   slug, valid, options, invalid, reason):
    _enable_engine(client, auth_headers, slug)
    r = client.post(f"/api/v1/{slug}/runs/validate",
                    json={"targets": [valid], "options": options},
                    headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["accepted"] == [valid]
    r = client.post(f"/api/v1/{slug}/runs/validate",
                    json={"targets": [invalid], "options": options},
                    headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["accepted"] == []
    assert len(body["rejected"]) == 1
    assert reason in body["rejected"][0]["reason"]


def test_table_engine_validate_prowler_is_400(client, auth_headers, stub_dns):
    _enable_engine(client, auth_headers, "prowler")
    r = client.post("/api/v1/prowler/runs/validate",
                    json={"targets": ["aws:123456789012"]},
                    headers=auth_headers)
    assert r.status_code == 400, r.text
    assert "Prowler takes a provider:account" in r.json()["detail"]


def test_table_engine_validate_disabled_is_403(client, auth_headers, stub_dns):
    # harvester is disabled by default in tests (no enable call).
    r = client.post("/api/v1/harvester/runs/validate",
                    json={"targets": ["web.example"]},
                    headers=auth_headers)
    assert r.status_code == 403, r.text
    assert "disabled" in r.json()["detail"]


def test_table_engine_validate_anonymous_is_401(client, stub_dns):
    r = client.post("/api/v1/harvester/runs/validate",
                    json={"targets": ["web.example"]})
    assert r.status_code == 401, r.text


def test_table_engine_validate_junior_without_run_permission(client, auth_headers, stub_dns):
    # Any authenticated role may validate (it creates nothing) — the
    # junior role holds the .view keys but not .run.
    junior_headers = _make_user(client, auth_headers, "junior-val")
    _enable_engine(client, auth_headers, "harvester")
    r = client.post("/api/v1/harvester/runs/validate",
                    json={"targets": ["web.example"]},
                    headers=junior_headers)
    assert r.status_code == 200, r.text
    assert r.json()["accepted"] == ["web.example"]


# --- Part 1b: POST /{slug}/runs/validate for the scan engines ----------
# (found live 2026-12-01: the list page's watchlist "Add selected"
# calls validateEngineTargets for every engine, but masscan/zmap had
# no /{slug}/runs/validate route — only the /{slug}-runs/validate
# preview, which returns a different shape. The list call 404'd.)

@pytest.mark.parametrize("slug", ["masscan", "zmap"])
def test_scan_engine_list_validate_accepts_and_rejects(client, auth_headers, stub_dns, slug):
    _enable_engine(client, auth_headers, slug)
    r = client.post(f"/api/v1/{slug}/runs/validate",
                    json={"targets": ["192.168.1.10"]},
                    headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["accepted"] == ["192.168.1.10"]
    r = client.post(f"/api/v1/{slug}/runs/validate",
                    json={"targets": ["ipv6only.example"]},
                    headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["accepted"] == []
    assert len(body["rejected"]) == 1
    assert "resolved only to IPv6 addresses" in body["rejected"][0]["reason"]
    r = client.post(f"/api/v1/{slug}/runs/validate",
                    json={"targets": ["127.0.0.1"]},
                    headers=auth_headers)
    assert r.status_code == 200, r.text
    assert "loopback" in r.json()["rejected"][0]["reason"]


@pytest.mark.parametrize("slug", ["masscan", "zmap"])
def test_scan_engine_list_validate_disabled_is_403(client, auth_headers, stub_dns, slug):
    # masscan/zmap are disabled by default in tests (no enable call).
    r = client.post(f"/api/v1/{slug}/runs/validate",
                    json={"targets": ["192.168.1.10"]},
                    headers=auth_headers)
    assert r.status_code == 403, r.text
    assert "disabled" in r.json()["detail"]


def test_scan_engine_list_validate_anonymous_is_401(client, stub_dns):
    r = client.post("/api/v1/masscan/runs/validate",
                    json={"targets": ["192.168.1.10"]})
    assert r.status_code == 401, r.text


def test_duplicate_lines_validated_once_each(client, auth_headers, stub_dns):
    # Live finding 2026-12-01: 51 identical domain lines stalled the
    # backend for minutes — enforce() fetches crt.sh + DNS per line
    # and the upload endpoint runs it on the event loop. Each distinct
    # token is now validated once; duplicates reuse the verdict.
    r = _upload(client, auth_headers, "web.example\n" * 51, engine="subfinder")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["accepted"] == ["web.example"] * 51
    assert body["rejected"] == []
    assert body["total_hosts"] == 51
    r = _upload(client, auth_headers, "192.168.1.10\n" * 51, engine="masscan")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["accepted"] == ["192.168.1.10"] * 51
    assert body["total_hosts"] == 1  # identical intervals merge


# --- Parts 2–4: dashboard order + columns + custom order -------------------

def test_layout_order_normalised_and_duplicates_rejected(client, auth_headers):
    layout = {"hidden": [], "sizes": {}, "labels": {},
              "order": ["kpi-open-ports", "kpi-total-devices"]}
    r = client.put("/api/v1/my-settings", json={"dashboard_layout": layout},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    saved = json.loads(r.json()["dashboard_layout"])
    assert saved["order"][:2] == ["kpi-open-ports", "kpi-total-devices"]
    assert len(saved["order"]) == len(WIDGET_BY_KEY)
    assert len(set(saved["order"])) == len(WIDGET_BY_KEY)  # every key exactly once
    # Unknown keys dropped, missing appended in registry order.
    r = client.put("/api/v1/my-settings",
                   json={"dashboard_layout": {**layout, "order": ["kpi-open-ports", "nope"]}},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    saved = json.loads(r.json()["dashboard_layout"])
    assert saved["order"][0] == "kpi-open-ports"
    assert "nope" not in saved["order"]
    # Duplicates are a 400.
    r = client.put("/api/v1/my-settings",
                   json={"dashboard_layout": {**layout, "order": ["kpi-open-ports", "kpi-open-ports"]}},
                   headers=auth_headers)
    assert r.status_code == 400, r.text
    assert "repeats widget" in r.json()["detail"]


def test_parse_layout_order_tolerant():
    parsed = parse_layout({"hidden": [], "order": ["kpi-open-ports", "nope", "kpi-open-ports"]})
    assert parsed["order"][0] == "kpi-open-ports"
    assert "nope" not in parsed["order"]
    assert len(parsed["order"]) == len(WIDGET_BY_KEY)
    assert len(set(parsed["order"])) == len(WIDGET_BY_KEY)
    # No order at all → registry order.
    assert parse_layout({"hidden": [], "sizes": {}, "labels": {}})["order"][0] == "kpi-total-devices"


def test_dashboard_columns_valid_and_invalid(client, auth_headers):
    # Default for a fresh user is 6/3/1.
    r = client.get("/api/v1/my-settings", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert json.loads(r.json()["dashboard_columns"]) == {"desktop": 6, "phone": 1, "tablet": 3}
    r = client.put("/api/v1/my-settings",
                   json={"dashboard_columns": {"desktop": 4, "tablet": 3, "phone": 1}},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    assert json.loads(r.json()["dashboard_columns"]) == {"desktop": 4, "phone": 1, "tablet": 3}
    for bad in (0, 13, "six"):
        r = client.put("/api/v1/my-settings",
                       json={"dashboard_columns": {"desktop": bad}},
                       headers=auth_headers)
        assert r.status_code == 400, r.text
        assert "from 1 to 12" in r.json()["detail"]


def test_dashboard_columns_survive_reset(client, auth_headers):
    r = client.put("/api/v1/my-settings",
                   json={"dashboard_columns": {"desktop": 4, "tablet": 3, "phone": 1}},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    r = client.delete("/api/v1/my-settings/dashboard", headers=auth_headers)
    assert r.status_code == 200, r.text
    r = client.get("/api/v1/my-settings", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert json.loads(r.json()["dashboard_columns"])["desktop"] == 4


def _create_custom(client, auth_headers, label):
    r = client.post("/api/v1/dashboard/custom-widgets",
                    json={"type": "note", "label": label,
                          "size": [3, 2], "config": {"text": label}},
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    return r.json()["id"]


def test_custom_widgets_order_endpoint(client, auth_headers):
    a = _create_custom(client, auth_headers, "First")
    b = _create_custom(client, auth_headers, "Second")
    r = client.put("/api/v1/dashboard/custom-widgets/order",
                   json={"ids": [b, a]}, headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["ids"] == [b, a]
    r = client.get("/api/v1/dashboard/widgets", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert [w["id"] for w in r.json()["custom_widgets"]] == [b, a]
    # A partial list is a 400; a foreign id is a 400.
    r = client.put("/api/v1/dashboard/custom-widgets/order",
                   json={"ids": [a]}, headers=auth_headers)
    assert r.status_code == 400, r.text
    r = client.put("/api/v1/dashboard/custom-widgets/order",
                   json={"ids": [a, "no-such-id"]}, headers=auth_headers)
    assert r.status_code == 400, r.text
    # Another user reordering the admin's ids gets a 400 too — the
    # ids must match THEIR OWN set (junior holds dashboard.customise,
    # so this is a 400, not a 403).
    junior_headers = _make_user(client, auth_headers, "junior-order")
    r = client.put("/api/v1/dashboard/custom-widgets/order",
                   json={"ids": [b, a]}, headers=junior_headers)
    assert r.status_code == 400, r.text
    assert "exactly once" in r.json()["detail"]
    # A role without dashboard.customise at all gets a 403.
    r = client.post("/api/v1/roles",
                    json={"name": "role-no-customise",
                          "permissions": ["dashboard.view"]},
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    role_id = r.json()["id"]
    r = client.post("/api/v1/users",
                    json={"username": "nocustom", "email": "nocustom@example.com",
                          "password": "Str0ngPass!", "role_id": role_id},
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    no_custom_headers = _login(client, "nocustom")
    r = client.put("/api/v1/dashboard/custom-widgets/order",
                   json={"ids": [b, a]}, headers=no_custom_headers)
    assert r.status_code == 403, r.text
