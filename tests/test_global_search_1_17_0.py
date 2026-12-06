"""Global search tests (1.17.0, global-search-brief.md).

Covers: the endpoint contract (missing q -> 400, 1-char q -> empty
groups, >100 chars -> 400, unauthenticated -> 401), per-kind results
and caps with honest totals and show_all links, archived-row
exclusion, the CVE branch for findings, the settings deep-link
anchors, the no-secret-leak rule, per-role group omission (builtin
junior and custom roles), engine-off page hiding, the new ?search=
filter on GET /reports, the rate-limit decorator, and the parity
tests that keep the backend registries in sync with the frontend
(NAV_ITEMS / SECTION_KEYS / My Settings cards).

The seed below is a small search world: a Home Assistant host, a
printer, six numbered nodes (so one query matches more than the
5-per-kind cap), one archived row of each data kind, a completed
masscan and a completed nmap scan, a finding with a CVE in its
reference, and two reports. The live phase (brief §8) runs the same
checks against the real data on the server.
"""
import re
from pathlib import Path

import pytest

from backend.app.database import SessionLocal
from backend.app.models import (
    Device, Report, Scan, ScanStatus, Setting, VulnerabilityFinding,
)
from backend.app.services.search import (
    PAGE_REGISTRY, SETTINGS_REGISTRY,
)

ROOT = Path(__file__).resolve().parents[1]
NOW_FMT = "%d %b %Y"


def _seed(owner_id=None):
    """Small search world. Returns the ids the tests need.
    `owner_id` (a user id) attributes the seeded scans/reports to
    that user — 1.21.0: NULL-created_by rows are superadmin-only,
    so a test that asserts a junior SEES the seeded scan/report
    must seed them owned by that junior."""
    db = SessionLocal()
    try:
        ha = Device(ip="192.168.1.18", hostname="homeassistant.corp.example",
                    status="active", mac_address="AA:BB:CC:DD:EE:02",
                    mac_vendor="Raspberry Pi Foundation")
        printer = Device(ip="192.168.4.15", hostname="printer",
                         status="active", mac_address="00:11:22:33:44:55",
                         mac_vendor="Epson")
        nodes = [Device(ip=f"192.168.1.2{i}", hostname=f"node-0{i}.corp.example",
                        status="active", mac_address=None, mac_vendor=None)
                 for i in range(1, 7)]
        ghost = Device(ip="192.168.1.99", hostname="ghost-box",
                       status="active", mac_address=None, mac_vendor=None,
                       archived=True)
        db.add_all([ha, printer, ghost, *nodes])
        db.flush()
        masscan = Scan(scan_type="masscan", targets=["192.168.1.0/24"],
                       status=ScanStatus.COMPLETED, created_by=owner_id)
        nmap = Scan(scan_type="nmap", targets=["192.168.1.18"],
                    status=ScanStatus.COMPLETED, created_by=owner_id)
        archived_scan = Scan(scan_type="masscan", targets=["10.0.0.0/24"],
                             status=ScanStatus.COMPLETED, archived=True,
                             created_by=owner_id)
        db.add_all([masscan, nmap, archived_scan])
        db.flush()
        nginx = VulnerabilityFinding(
            template_id="http/technologies/nginx-detect",
            name="Nginx version detected", host="192.168.1.18",
            severity="medium",
            reference="CVE-2021-23017, CWE-476",
            description="Nginx 1.18.0 has a resolver flaw (CVE-2021-23017).",
            matched_at="http://192.168.1.18/")
        archived_finding = VulnerabilityFinding(
            template_id="archived-template", name="Archived finding",
            host="192.168.1.99", severity="low", archived=True)
        db.add_all([nginx, archived_finding])
        db.flush()
        rep = Report(title="Scan results — Team leads", report_type="scan",
                     format="pdf", status="completed", created_by=owner_id)
        archived_rep = Report(title="Old archived report",
                              report_type="inventory", format="csv",
                              status="completed", archived=True,
                              created_by=owner_id)
        db.add_all([rep, archived_rep])
        db.commit()
        return {"ha_id": str(ha.id), "masscan_id": str(masscan.id),
                "nmap_id": str(nmap.id)}
    finally:
        db.close()


def _search(client, headers, q):
    return client.get("/api/v1/search", params={"q": q}, headers=headers)


def _groups(client, headers, q):
    r = _search(client, headers, q)
    assert r.status_code == 200, r.text
    return {g["kind"]: g for g in r.json()["groups"]}


def _kinds_in_order(client, headers, q):
    r = _search(client, headers, q)
    assert r.status_code == 200, r.text
    return [g["kind"] for g in r.json()["groups"]]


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
    r = client.post("/api/v1/auth/login",
                    data={"username": username, "password": "Str0ngPass!"})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _make_user(client, admin_headers, username, role):
    r = client.post("/api/v1/users", json={
        "username": username, "email": f"{username}@example.com",
        "password": "Str0ngPass!", "role": role}, headers=admin_headers)
    assert r.status_code == 201, r.text
    r = client.post("/api/v1/auth/login",
                    data={"username": username, "password": "Str0ngPass!"})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _user_id(client, admin_headers, username):
    """Look up a user's UUID via the admin users list."""
    import uuid

    r = client.get("/api/v1/users?limit=500", headers=admin_headers)
    assert r.status_code == 200, r.text
    for u in r.json():
        if u["username"] == username:
            return uuid.UUID(u["id"])
    raise AssertionError(f"user {username} not found")


# --- Endpoint contract ------------------------------------------------------

def test_no_q_is_400(client, auth_headers):
    r = client.get("/api/v1/search", headers=auth_headers)
    assert r.status_code == 400, r.text
    assert "q is required" in r.json()["detail"]


def test_short_q_returns_empty_groups(client, auth_headers):
    _seed()
    r = _search(client, auth_headers, "a")
    assert r.status_code == 200, r.text
    assert r.json() == {"query": "a", "groups": []}


def test_long_q_is_400(client, auth_headers):
    r = _search(client, auth_headers, "x" * 101)
    assert r.status_code == 400, r.text


def test_unauthenticated_is_401(client):
    r = client.get("/api/v1/search", params={"q": "192.168.1.18"})
    assert r.status_code == 401, r.text


def test_rate_limit_decorator_present():
    """The 60/minute limit cannot be exercised live in the suite —
    MOSNIC_DISABLE_RATE_LIMITS=1 turns slowapi off for every test
    (tests/conftest.py), so no request ever 429s here. What the suite
    can pin down is that the decorator is on the route with the
    brief's value and that the function name is unique (the 1.14.1
    lesson: a shared name stacks the limit across endpoints)."""
    src = (ROOT / "backend/app/api/v1/search.py").read_text()
    assert '@limiter.limit("60/minute")' in src
    assert "def search_global(" in src
    # No other route in the tree may share the name.
    hits = []
    for path in (ROOT / "backend").rglob("*.py"):
        if "def search_global(" in path.read_text():
            hits.append(str(path))
    assert hits == [str(ROOT / "backend/app/api/v1/search.py")], hits


# --- Devices ----------------------------------------------------------------

def test_device_by_ip(client, auth_headers):
    ids = _seed()
    groups = _groups(client, auth_headers, "192.168.1.18")
    dev = groups["device"]
    assert dev["total"] == 1
    assert dev["results"][0]["title"] == "homeassistant.corp.example"
    assert dev["results"][0]["to"] == f"/devices/{ids['ha_id']}"
    assert "192.168.1.18" in dev["results"][0]["subtitle"]
    assert "show_all" not in dev


def test_device_by_hostname_case_insensitive(client, auth_headers):
    _seed()
    groups = _groups(client, auth_headers, "HOMEASSISTANT")
    assert groups["device"]["total"] == 1
    assert groups["device"]["results"][0]["title"] == "homeassistant.corp.example"


def test_device_by_mac_case_insensitive(client, auth_headers):
    _seed()
    groups = _groups(client, auth_headers, "aa:bb:cc:dd:ee:02")
    assert groups["device"]["total"] == 1
    groups = _groups(client, auth_headers, "AA:BB:CC:DD:EE:02")
    assert groups["device"]["total"] == 1


def test_device_by_vendor(client, auth_headers):
    _seed()
    groups = _groups(client, auth_headers, "epson")
    assert groups["device"]["total"] == 1
    assert groups["device"]["results"][0]["title"] == "printer"


def test_device_cap_five_and_show_all(client, auth_headers):
    _seed()
    groups = _groups(client, auth_headers, "192.168.1.")
    dev = groups["device"]
    # HA + six nodes = 7 matches; the ghost is archived, the printer
    # is on another subnet so it does not match.
    assert dev["total"] == 7
    assert len(dev["results"]) == 5
    assert dev["show_all"] == {
        "label": "Show all 7 devices",
        "to": "/inventory?search=192.168.1."}


# --- Scans ------------------------------------------------------------------

def test_scan_by_target_status_type(client, auth_headers):
    ids = _seed()
    groups = _groups(client, auth_headers, "masscan")
    assert groups["scan"]["total"] == 1
    assert groups["scan"]["results"][0]["to"] == f"/scans/{ids['masscan_id']}"
    assert "masscan" in groups["scan"]["results"][0]["subtitle"]
    groups = _groups(client, auth_headers, "completed")
    assert groups["scan"]["total"] == 2
    groups = _groups(client, auth_headers, "192.168.1.18")
    assert groups["scan"]["total"] == 1
    assert groups["scan"]["results"][0]["to"] == f"/scans/{ids['nmap_id']}"


# --- Findings ---------------------------------------------------------------

def test_finding_by_template_id(client, auth_headers):
    _seed()
    groups = _groups(client, auth_headers, "nginx-detect")
    assert groups["finding"]["total"] == 1
    row = groups["finding"]["results"][0]
    assert row["title"] == "Nginx version detected"
    assert "CVE-2021-23017" in row["subtitle"]
    assert "192.168.1.18" in row["subtitle"]
    assert row["to"] == "/vulnerabilities?search=http/technologies/nginx-detect"


def test_finding_by_cve_uses_cve_landing_page(client, auth_headers):
    _seed()
    groups = _groups(client, auth_headers, "CVE-2021-23017")
    assert groups["finding"]["total"] == 1
    row = groups["finding"]["results"][0]
    assert row["to"] == "/vulnerabilities?cve=CVE-2021-23017"
    # The same CVE in lower case still finds it.
    groups = _groups(client, auth_headers, "cve-2021-23017")
    assert groups["finding"]["total"] == 1


# --- Reports ---------------------------------------------------------------

def test_report_by_title_and_type(client, auth_headers):
    _seed()
    groups = _groups(client, auth_headers, "Team leads")
    assert groups["report"]["total"] == 1
    row = groups["report"]["results"][0]
    assert row["title"] == "Scan results — Team leads"
    assert row["to"] == "/reports?search=Scan%20results%20%E2%80%94%20Team%20leads"
    groups = _groups(client, auth_headers, "scan")
    assert groups["report"]["total"] == 1


def test_reports_list_search_filter(client, auth_headers):
    """The new ?search= on GET /reports (brief §4.3) — the Reports
    page's show_all link lands on a filtered list."""
    _seed()
    r = client.get("/api/v1/reports", params={"search": "Team"},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    assert [x["title"] for x in r.json()] == ["Scan results — Team leads"]
    r = client.get("/api/v1/reports", params={"search": "zzz-no-such"},
                   headers=auth_headers)
    assert r.json() == []
    r = client.get("/api/v1/reports", params={"search": "scan"},
                   headers=auth_headers)
    assert [x["title"] for x in r.json()] == ["Scan results — Team leads"]


# --- Pages and settings ------------------------------------------------------

def test_page_by_label_and_group(client, auth_headers):
    _seed()
    groups = _groups(client, auth_headers, "invent")
    assert groups["page"]["total"] == 1
    assert groups["page"]["results"][0] == {
        "title": "Inventory", "subtitle": "Discovery", "to": "/inventory"}
    groups = _groups(client, auth_headers, "profile")
    titles = {r["title"] for r in groups["page"]["results"]}
    assert "Profile" in titles
    assert "Scan Profiles" in titles


def test_setting_by_title_key_and_keyword(client, auth_headers):
    _seed()
    groups = _groups(client, auth_headers, "smtp")
    assert groups["setting"]["total"] == 1
    row = groups["setting"]["results"][0]
    assert row["title"] == "Email / SMTP"
    assert row["to"] == "/settings"
    assert row["anchor"] == "email"
    assert "smtp_provider" in row["subtitle"]
    groups = _groups(client, auth_headers, "radius")
    assert groups["setting"]["results"][0]["title"] == "RADIUS authentication"
    groups = _groups(client, auth_headers, "yahoo")
    assert groups["setting"]["results"][0]["title"] == "Email / SMTP"
    groups = _groups(client, auth_headers, "smtp_password")
    assert groups["setting"]["results"][0]["title"] == "Email / SMTP"


def test_setting_values_never_leak(client, auth_headers):
    """A query for a secret key name returns the section, never the
    value — the response must not contain the stored secret."""
    db = SessionLocal()
    try:
        db.add(Setting(key="smtp_password", value="s3cr3t-yahoo-pass"))
        db.add(Setting(key="smtp_host", value="smtp.mail.yahoo.com"))
        db.commit()
    finally:
        db.close()
    r = _search(client, auth_headers, "smtp")
    assert r.status_code == 200, r.text
    assert "s3cr3t-yahoo-pass" not in r.text
    assert "smtp.mail.yahoo.com" not in r.text
    assert "Email / SMTP" in r.text


def test_group_order_is_fixed(client, auth_headers):
    """Whatever groups a query returns, they are always in the fixed
    order Pages, Settings, Devices, Scans, Findings, Reports,
    Config drift (1.29.0 — the drift kind is last, after the
    original six, so the six-kind order is untouched)."""
    _seed()
    fixed = ["page", "setting", "device", "scan", "finding", "report", "drift_finding"]
    for q in ("192.168.1.18", "scan", "smtp", "192.168.1.", "Team leads",
              "nginx", "masscan"):
        kinds = _kinds_in_order(client, auth_headers, q)
        assert kinds == sorted(kinds, key=fixed.index), (q, kinds)


def test_no_results_every_group_absent(client, auth_headers):
    _seed()
    r = _search(client, auth_headers, "zzzznotreal")
    assert r.status_code == 200, r.text
    assert r.json() == {"query": "zzzznotreal", "groups": []}


# --- Archived rows ----------------------------------------------------------

def test_archived_rows_excluded(client, auth_headers):
    _seed()
    for q in ("ghost", "192.168.1.99"):
        assert "device" not in _groups(client, auth_headers, q), q
    assert "scan" not in _groups(client, auth_headers, "10.0.0.0")
    assert "finding" not in _groups(client, auth_headers, "Archived finding")
    assert "report" not in _groups(client, auth_headers, "Old archived")


# --- RBAC: per-kind gating ---------------------------------------------------

def test_junior_builtin_omissions(client, auth_headers):
    """The builtin junior has no settings.view, users.view,
    roles.manage or updates.manage — those groups/pages must be
    absent, never shown empty. Junior DOES have inventory/scans/
    findings/reports view, so those groups appear. 1.21.0: the
    seeded scan/report are owned by the junior, so their groups
    appear for them (an admin-owned seed would be invisible)."""
    headers = _make_user(client, auth_headers, "gs_junior", "junior")
    junior_id = _user_id(client, auth_headers, "gs_junior")
    _seed(owner_id=junior_id)
    groups = _groups(client, headers, "settings")
    assert "setting" not in groups
    page_titles = {r["title"] for r in groups["page"]["results"]}
    assert "System settings" not in page_titles
    groups = _groups(client, headers, "users")
    assert "User Management" not in {
        r["title"] for r in groups.get("page", {}).get("results", [])}
    groups = _groups(client, headers, "roles")
    assert "Roles" not in {
        r["title"] for r in groups.get("page", {}).get("results", [])}
    groups = _groups(client, headers, "updates")
    assert "Updates" not in {
        r["title"] for r in groups.get("page", {}).get("results", [])}
    # The kinds junior CAN see still work.
    groups = _groups(client, headers, "192.168.1.18")
    assert {"device", "scan", "finding"} <= set(groups)
    groups = _groups(client, headers, "Team leads")
    assert "report" in groups


def test_custom_role_group_gating(client, auth_headers):
    """Each kind is gated before its query runs: a role with only
    dashboard.view + inventory.view sees the Inventory page and the
    Devices group and nothing else — no group, no count, for the
    kinds it lacks. (A query that matches no page label at all, like
    an IP, returns only the data groups the role can see.)"""
    _seed()
    headers = _make_role_user(
        client, auth_headers, "gs_inv_only",
        ["dashboard.view", "inventory.view"])
    assert set(_groups(client, headers, "inventory")) == {"page"}
    assert set(_groups(client, headers, "192.168.1.18")) == {"device"}
    assert _groups(client, headers, "smtp") == {}
    headers = _make_role_user(
        client, auth_headers, "gs_settings_only",
        ["dashboard.view", "settings.view"])
    assert set(_groups(client, headers, "dashboard")) == {"page", "setting"}
    assert _groups(client, headers, "192.168.1.18") == {}


def test_no_view_keys_gets_empty_groups(client, auth_headers):
    """A user with no view key at all gets no groups — the endpoint
    never 403s, it just returns nothing (brief §4.1). "dashboard"
    matches the Dashboard page label and the My Settings Dashboard
    card, so both would appear for a user with dashboard.view; here
    neither may."""
    _seed()
    headers = _make_role_user(client, auth_headers, "gs_nothing",
                              ["dashboard.customise"])
    r = _search(client, headers, "dashboard")
    assert r.status_code == 200, r.text
    assert r.json() == {"query": "dashboard", "groups": []}


def test_engine_off_hiding(client, auth_headers):
    """1.30.1 D1: off engines grey out in the nav, they never hide —
    so search never hides their pages either. With no settings rows
    (all engines off) massdns/prowler/subfinder pages are still
    present; enabling one keeps them present."""
    _seed()
    groups = _groups(client, auth_headers, "massdns")
    assert "massdns" in {
        r["title"] for r in groups.get("page", {}).get("results", [])}
    db = SessionLocal()
    try:
        db.add(Setting(key="massdns_enabled", value="true"))
        db.commit()
    finally:
        db.close()
    groups = _groups(client, auth_headers, "massdns")
    assert "massdns" in {r["title"] for r in groups["page"]["results"]}
    groups = _groups(client, auth_headers, "prowler")
    assert "Prowler" in {
        r["title"] for r in groups.get("page", {}).get("results", [])}


# --- Parity: registries vs the frontend --------------------------------------

def _read_frontend(rel):
    return (ROOT / "frontend/src" / rel).read_text()


def _nav_items():
    """Every NAV_ITEMS row, parsed from Layout.tsx as text."""
    src = _read_frontend("components/Layout.tsx")
    entries = []
    for line in src.splitlines():
        m = re.search(r"\{\s*to:\s*'([^']+)',\s*label:\s*'([^']+)'", line)
        if not m:
            continue
        perm = re.search(r"perm:\s*'([^']+)'", line)
        hide = re.search(r"disabledWhenOff:\s*'([^']+)'", line)
        hide_setting = re.search(r"disabledWhenSettingOff:\s*'([^']+)'", line)
        entries.append({
            "to": m.group(1), "label": m.group(2),
            "perm": perm.group(1) if perm else None,
            "disabled_when_off": hide.group(1) if hide else None,
            "disabled_when_setting_off": hide_setting.group(1) if hide_setting else None,
            "admin_only": "adminOnly: true" in line})
    return entries


def _dashboard_tabs():
    """[{slug, label, perm, hide_when_off}] from DASHBOARD_TABS in
    api/dashboard.ts — the frontend's tab strip definitions (1.17.7).
    Field order in the file is slug, label, perm, hideWhenOff."""
    src = _read_frontend("api/dashboard.ts")
    block = src.split("DASHBOARD_TABS", 1)[1].split("];", 1)[0]
    out = []
    for m in re.finditer(
            r"\{\s*slug:\s*'([^']+)',\s*label:\s*'([^']+)',\s*perm:\s*'([^']+)'"
            r"(?:,\s*hideWhenOff:\s*'([^']+)')?\s*\}", block):
        out.append({"slug": m.group(1), "label": m.group(2),
                    "perm": m.group(3), "hide_when_off": m.group(4)})
    return out


def _nav_group_paths():
    """{route: group label} from NAV_GROUP_DEFS paths."""
    src = _read_frontend("components/Layout.tsx")
    out = {}
    for m in re.finditer(
            r"label:\s*'([^']+)',\s*icon:\s*'[^']*',\s*paths:\s*\[([^\]]+)\]",
            src):
        for route in re.findall(r"'([^']+)'", m.group(2)):
            out[route] = m.group(1)
    return out


def _section_keys():
    """{section id: [backend keys]} from SECTION_KEYS in Settings.tsx."""
    src = _read_frontend("pages/Settings.tsx")
    block = src.split("const SECTION_KEYS", 1)[1].split("\n}\n", 1)[0]
    out = {}
    # Keys are quoted ('scan-defaults') or bare (radius, email) — both
    # forms occur in the file.
    for m in re.finditer(r"['\"]?([^'\":\s]+)['\"]?\s*:\s*\[([^\]]*)\]", block):
        out[m.group(1)] = [k.strip().strip("'\"")
                           for k in m.group(2).split(",") if k.strip()]
    return out


def _section_cards():
    """{section id: title} from the SectionCard usages in Settings.tsx.
    Two forms occur: the single-line {...sectionProps('id')} form
    (10 sections) and the multi-line form with an explicit id="..."
    prop (ARP sources, whose Save persists a draft instead of PUT
    /settings). Both flow through the same SectionCard id prop, so
    both get the section-<id> anchor.
    1.17.13: the 12 engine sections are EngineRows, not SectionCards.
    The row carries the same id (via engineRowProps) and the bare
    engine name as its title, so the parity holds the same way —
    the search registry titles were synced to the bare names too.
    1.25.0: the TOTP card is a plain Card, not a SectionCard — the
    merged card (policy half + own-setup half, brief D1) carries
    id="section-totp" and its title in an <h2>. The Engines
    container is a plain Card too, but it is NOT a section (no
    SECTION_KEYS entry, no registry row), so only the totp Card
    is captured here."""
    src = _read_frontend("pages/Settings.tsx")
    out = {m.group(2): m.group(1) for m in re.finditer(
        r"<SectionCard\s+title=\"([^\"]+)\"\s+\{\.\.\.sectionProps\('([^']+)'\)\}",
        src)}
    for m in re.finditer(
            r"<SectionCard\s*\n\s*title=\"([^\"]+)\"\s*\n\s*id=\"([^\"]+)\"",
            src):
        out[m.group(2)] = m.group(1)
    for m in re.finditer(
            r"<EngineRow \{\.\.\.engineRowProps\(\{ id: '([^']+)', name: '([^']+)'",
            src):
        out[m.group(1)] = m.group(2)
    for m in re.finditer(
            r"<Card id=\"section-totp\"[^>]*>[\s\S]{0,1500}?<h2[^>]*>([^<]+)</h2>",
            src):
        out["totp"] = m.group(1)
    return out


def _my_settings_cards():
    """{card id: title} from the anchored Cards in MySettings.tsx."""
    src = _read_frontend("pages/MySettings.tsx")
    out = {}
    for m in re.finditer(
            r"<Card\s+id=\"section-([^\"]+)\"[^>]*>\s*<CardHeader\s*\n?\s*title=\"([^\"]+)\"",
            src):
        out[m.group(1)] = m.group(2)
    return out


def test_parity_pages():
    nav = _nav_items()
    assert len(nav) >= 40, f"NAV_ITEMS shrank to {len(nav)} — check the parse"
    registry = {e["to"]: e for e in PAGE_REGISTRY}
    group_paths = _nav_group_paths()
    # Every nav item is in the registry with the same label, perm,
    # disabledWhenOff / disabledWhenSettingOff and adminOnly flag.
    for item in nav:
        assert item["to"] in registry, f"{item['to']} missing from PAGE_REGISTRY"
        reg = registry[item["to"]]
        assert reg["label"] == item["label"], item
        assert reg["perm"] == item["perm"], item
        assert reg.get("disabled_when_off") == item["disabled_when_off"], item
        assert reg.get("disabled_when_setting_off") == item["disabled_when_setting_off"], item
        assert bool(reg.get("admin_only")) == item["admin_only"], item
        # The group subtitle comes from the nav group definition;
        # '/', '/my-settings' and '/help' are top-level, not in any group.
        if item["to"] in group_paths:
            assert reg["group"] == group_paths[item["to"]], item
        else:
            assert item["to"] in ("/", "/my-settings", "/help"), item
    # No extra entries except /profile (not in NAV_ITEMS by design)
    # and the 14 dashboard-tab routes (1.17.7 + 1.30.1 D2, reached from
    # the tab strip, not the nav). Each tab route's label, perm and
    # hide_when_off must match the frontend's DASHBOARD_TABS, and the
    # backend TAB_ORDER must list the same slugs in the same order.
    from backend.app.services.dashboard_widgets import TAB_ORDER
    tabs = _dashboard_tabs()
    assert len(tabs) == 14, tabs
    assert [t["slug"] for t in tabs] == TAB_ORDER, tabs
    tab_routes = {f"/dashboard/{t['slug']}" for t in tabs}
    extra = set(registry) - {i["to"] for i in nav}
    assert extra == {"/profile"} | tab_routes, extra
    for t in tabs:
        reg = registry[f"/dashboard/{t['slug']}"]
        assert reg["label"] == f"{t['label']} dashboard", t
        assert reg["perm"] == t["perm"], t
        assert reg.get("hide_when_off") == t["hide_when_off"], t
        assert reg["group"] == "Dashboard", t


def test_parity_settings():
    section_keys = _section_keys()
    cards = _section_cards()
    # Every SECTION_KEYS id has a SectionCard with the same id, and
    # every card is in SECTION_KEYS (since 1.17.11 the purge section
    # is in both — it gained its first key, arp_runs_keep_last).
    assert set(section_keys) == set(cards), (
        set(section_keys) ^ set(cards))
    registry = {e["id"]: e for e in SETTINGS_REGISTRY
                if e["page"] == "/settings"}
    assert set(registry) == set(section_keys), (
        set(registry) ^ set(section_keys))
    for sid, keys in section_keys.items():
        reg = registry[sid]
        assert set(reg["keys"]) == set(keys), sid
        assert reg["title"] == cards[sid], sid
        assert reg["perm"] == "settings.view", sid
    # My Settings cards: registry ids, titles and anchors all match.
    # 1.27.0 adds the Appearance card (theme + topology icon set) —
    # the sixth card.
    my_cards = _my_settings_cards()
    assert len(my_cards) == 6, my_cards
    my_registry = {e["id"]: e for e in SETTINGS_REGISTRY
                   if e["page"] == "/my-settings"}
    assert set(my_registry) == set(my_cards), (
        set(my_registry) ^ set(my_cards))
    for cid, title in my_cards.items():
        assert my_registry[cid]["title"] == title, cid
        assert my_registry[cid]["perm"] == "dashboard.view", cid
    # The anchor contract: Settings.tsx puts id="section-<id>" on
    # every SectionCard, MySettings.tsx on every card.
    assert "id={`section-${id}`}" in _read_frontend("pages/Settings.tsx")
    for cid in my_cards:
        assert f'id="section-{cid}"' in _read_frontend(
            "pages/MySettings.tsx"), cid


def _nav_descs():
    """{route: (desc, subgroup)} for NAV_ITEMS rows that carry them."""
    src = _read_frontend("components/Layout.tsx")
    out = {}
    for line in src.splitlines():
        m = re.search(r"\{\s*to:\s*'([^']+)',\s*label:\s*'([^']+)'", line)
        if not m:
            continue
        desc = re.search(r"desc:\s*'([^']*)'", line)
        sub = re.search(r"subgroup:\s*'([^']*)'", line)
        if desc or sub:
            out[m.group(1)] = (desc.group(1) if desc else None,
                               sub.group(1) if sub else None)
    return out


def test_nav_engine_subgroups():
    """1.17.3: every subgrouped nav row has a short plain-language
    desc, and the subgroups are exactly the five in the brief — a
    typo in a subgroup name would silently create a sixth heading.
    1.27.0: Deep Discovery adds a sixth subgroup (its eight methods)
    — the count moves 14 -> 22.
    1.28.0: /ssh (SSH collector, Deep Discovery subgroup) and
    /patches (Patch tracking, Discovery group, no subgroup — the same
    carve-out as /syslog-ingest) bring the count 22 -> 24.
    1.29.0: /config-drift (Config drift, Discovery group, no subgroup
    — the /patches carve-out again) brings the count 24 -> 25.
    1.30.5: /traffic (Traffic, Logs group, no subgroup — the
    /syslog-ingest carve-out again) brings the count 25 -> 26."""
    descs = _nav_descs()
    # 1.18.0: the Syslog ingest row (Logs group) is the 14th.
    # 1.27.0: the eight Deep Discovery rows are the 15th-22nd.
    # 1.28.0: /ssh is the 23rd, /patches the 24th.
    # 1.29.0: /config-drift is the 25th.
    # 1.30.5: /traffic is the 26th.
    assert len(descs) == 26, descs
    assert set(descs) == {
        "/nmap", "/masscan", "/zmap", "/amass", "/subfinder", "/massdns",
        "/harvester", "/whatweb", "/nikto", "/gobuster", "/ffuf", "/snmp",
        "/prowler", "/syslog-ingest",
        "/neighbours", "/wmi", "/sweep", "/zeroconf", "/banner", "/flow",
        "/correlation", "/firewall", "/ssh", "/patches", "/config-drift",
        "/traffic"}
    # Rows without a subgroup are excluded: 1.18.0 /syslog-ingest is a
    # top-level Logs page, not a subgrouped engine row.
    assert {s for _, s in descs.values() if s is not None} == {
        "Port scanning", "DNS & domains", "Web", "Network", "Cloud",
        "Deep Discovery"}
    for route, (desc, sub) in descs.items():
        assert desc, route
        assert 0 < len(desc) <= 80, (route, desc)
        assert "'" not in desc, (route, desc)
        # /syslog-ingest, /patches, /config-drift and /traffic carry a
        # desc but no subgroup: they are top-level/group pages, not
        # subgrouped engine rows.
        if route not in ("/syslog-ingest", "/patches", "/config-drift",
                         "/traffic"):
            assert sub, route
