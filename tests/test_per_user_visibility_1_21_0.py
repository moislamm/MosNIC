"""Per-user scan visibility (1.21.0, per-user-scans-brief.md).

Rule (D1): a non-superadmin sees ONLY the runs/scans they created;
a superadmin sees all. Detail views for another user's run 404
(not 403). D2: created_by NULL rows are superadmin-only. D3:
findings follow their owning scan; unattributed findings (scan_id
NULL) are visible to all findings viewers. D4: owner_username is
enriched in responses; superadmins get the `owner` filter (user id
or 'mine'). D5: one shared helper (services/owner_scope.py),
applied in the factories and list endpoints — the enumeration test
below asserts EVERY run-listing route applies the scope. D6: no new
RBAC key (137). D7: no migration.

Known v1 gap (§10, recorded not fixed): dashboard KPI counts are
NOT scoped — test_dashboard_kpi_unscoped_known_gap pins the current
global behaviour so a future scoping change fails loudly here.
"""
from __future__ import annotations

import uuid

from backend.app.database import SessionLocal
from backend.app.models import (Report, Scan, ScanStatus,
                                VulnerabilityFinding, engine_run_model)

PASSWORD = "Str0ngPass!"

TABLE_ENGINES = ["harvester", "amass", "whatweb", "nikto", "gobuster",
                 "ffuf", "snmp", "prowler", "massdns", "subfinder"]
SCAN_ENGINES = ["masscan", "zmap"]
ALL_RUN_ROUTES = [(f"/{slug}/runs", slug) for slug in TABLE_ENGINES] + \
    [(f"/{slug}-runs", slug) for slug in SCAN_ENGINES]


def _make_user(client, admin_headers, username, role):
    """Create a user via the API and log in. Returns (headers, id)."""
    r = client.post("/api/v1/users",
                    json={"username": username, "email": f"{username}@example.com",
                          "password": PASSWORD, "role": role},
                    headers=admin_headers)
    assert r.status_code == 201, r.text
    uid = r.json()["id"]
    r = client.post("/api/v1/auth/login",
                    data={"username": username, "password": PASSWORD})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}, uid


def _users(client, admin_headers):
    """username -> (headers, id) for the four test users."""
    out = {}
    for username, role in (("junior-a", "junior"), ("junior-b", "junior"),
                           ("senior-a", "senior"), ("senior-b", "senior")):
        out[username] = _make_user(client, admin_headers, username, role)
    return out


def _create_scan(client, headers, targets=None):
    r = client.post("/api/v1/scans",
                    json={"targets": targets or ["192.168.1.1"], "scan_type": "quick"},
                    headers=headers)
    assert r.status_code == 201, r.text
    return r.json()


def _seed_scan(created_by, scan_type="standard", targets=None):
    """A scan row straight into the DB (lets tests set created_by
    NULL or a scan_type the API would not create here)."""
    s = SessionLocal()
    try:
        row = Scan(scan_type=scan_type, targets=targets or ["192.168.1.1"],
                   status=ScanStatus.COMPLETED, created_by=created_by)
        s.add(row)
        s.commit()
        s.refresh(row)
        return str(row.id)
    finally:
        s.close()


def _seed_finding(scan_id=None, host="192.168.1.1"):
    s = SessionLocal()
    try:
        row = VulnerabilityFinding(
            host=host, template_id="http-missing-security-headers",
            name="Missing security headers", severity="medium",
            scan_id=scan_id)
        s.add(row)
        s.commit()
        s.refresh(row)
        return str(row.id)
    finally:
        s.close()


def _seed_report(created_by, title="inventory report"):
    s = SessionLocal()
    try:
        row = Report(title=title, report_type="inventory", format="pdf",
                     status="completed", created_by=created_by)
        s.add(row)
        s.commit()
        s.refresh(row)
        return str(row.id)
    finally:
        s.close()


def _enable_engine(client, admin_headers, slug):
    """Engines are OFF by default in a fresh test DB — the list and
    create endpoints 403 until the toggle is on."""
    r = client.put("/api/v1/settings", json={f"{slug}_enabled": True},
                   headers=admin_headers)
    assert r.status_code == 200, r.text


def _ids(rows):
    return {str(r["id"]) for r in rows}


# ---------------------------------------------------------------------------
# Helper (D5) — the shared module itself
# ---------------------------------------------------------------------------

def test_owner_scope_helper_unit(db):
    """parse_owner_param / owner_display are pure; is_superadmin
    re-reads the role from the DB (a role change applies to the next
    request, never the JWT)."""
    from fastapi import HTTPException

    from backend.app.services.owner_scope import (
        is_superadmin, owner_display, owner_usernames, parse_owner_param)
    s = SessionLocal()
    try:
        from backend.app.models import Role, User

        def _user(username, role_name):
            role = s.query(Role).filter(Role.name == role_name).first()
            if role is None:
                role = Role(name=role_name, permissions=[])
                s.add(role)
                s.commit()
            u = User(username=username, email=f"{username}@example.com",
                     hashed_password="x", role_id=role.id)
            s.add(u)
            s.commit()
            return u

        admin = _user("admin", "superadmin")
        junior = _user("junior-x", "junior")
        assert is_superadmin(s, admin) is True
        assert is_superadmin(s, junior) is False
        assert parse_owner_param(s, admin, str(admin.id)) == admin.id
        assert parse_owner_param(s, admin, "mine") == admin.id
        assert parse_owner_param(s, admin, None) is None
        # A non-superadmin ignores the param entirely (their scope
        # is already only-theirs).
        assert parse_owner_param(s, junior, str(admin.id)) is None
        try:
            parse_owner_param(s, admin, "not-a-uuid")
        except HTTPException as e:
            assert e.status_code == 400
        else:
            raise AssertionError("bad owner must raise 400")
        assert owner_display({}, None) == "—"
        assert owner_display({}, uuid.uuid4()) == "deleted user"
        assert owner_display({str(admin.id): "admin"}, admin.id) == "admin"
        names = owner_usernames(s, [admin.id, None, uuid.uuid4()])
        assert names[str(admin.id)] == "admin"
        assert None not in names  # NULL/deleted ids are absent; owner_display renders them
    finally:
        s.close()


# ---------------------------------------------------------------------------
# D1/D2: scans
# ---------------------------------------------------------------------------

def test_junior_sees_only_own_scans(client, auth_headers):
    u = _users(client, auth_headers)
    a_h, a_id = u["junior-a"]
    b_h, _ = u["junior-b"]
    scan = _create_scan(client, a_h, ["192.168.1.10"])
    sid = scan["id"]
    assert scan["created_by"] == a_id
    assert scan["owner_username"] == "junior-a"

    # B's list does not contain A's scan; B's detail 404s; B's
    # cancel 404s (junior holds scans.cancel, so a 403 here would
    # mean the visibility check ran after — or not at all).
    r = client.get("/api/v1/scans", headers=b_h)
    assert r.status_code == 200 and sid not in _ids(r.json())
    r = client.get(f"/api/v1/scans/{sid}", headers=b_h)
    assert r.status_code == 404, r.text
    r = client.post(f"/api/v1/scans/{sid}/cancel", headers=b_h)
    assert r.status_code == 404, r.text
    r = client.get(f"/api/v1/scans/{sid}/output", headers=b_h)
    assert r.status_code == 404, r.text

    # A sees their own scan; the superadmin sees it too.
    r = client.get(f"/api/v1/scans/{sid}", headers=a_h)
    assert r.status_code == 200 and r.json()["owner_username"] == "junior-a"
    r = client.get("/api/v1/scans", headers=auth_headers)
    assert sid in _ids(r.json())


def test_null_created_by_scan_is_superadmin_only(client, auth_headers):
    u = _users(client, auth_headers)
    a_h, _ = u["junior-a"]
    b_h, _ = u["junior-b"]
    sid = _seed_scan(created_by=None)
    r = client.get("/api/v1/scans", headers=a_h)
    assert sid not in _ids(r.json())
    r = client.get("/api/v1/scans", headers=b_h)
    assert sid not in _ids(r.json())
    r = client.get(f"/api/v1/scans/{sid}", headers=a_h)
    assert r.status_code == 404
    r = client.get(f"/api/v1/scans/{sid}", headers=auth_headers)
    assert r.status_code == 200
    assert r.json()["owner_username"] == "—"
    assert r.json()["created_by"] is None


def test_owner_filter_superadmin_only(client, auth_headers):
    u = _users(client, auth_headers)
    a_h, a_id = u["junior-a"]
    b_h, b_id = u["junior-b"]
    sa = _create_scan(client, a_h, ["192.168.1.11"])
    sb = _create_scan(client, b_h, ["192.168.1.12"])
    own = _create_scan(client, auth_headers, ["192.168.1.13"])

    # Superadmin narrows to A only.
    r = client.get(f"/api/v1/scans?owner={a_id}", headers=auth_headers)
    assert _ids(r.json()) == {sa["id"]}
    # 'mine' = the superadmin's own scans only.
    r = client.get("/api/v1/scans?owner=mine", headers=auth_headers)
    assert _ids(r.json()) == {own["id"]}
    # A bad owner value is a 400, not an empty list.
    r = client.get("/api/v1/scans?owner=not-a-uuid", headers=auth_headers)
    assert r.status_code == 400
    # A non-superadmin passing another owner's id gets their OWN
    # list, not an error and not the other owner's rows.
    r = client.get(f"/api/v1/scans?owner={b_id}", headers=a_h)
    assert r.status_code == 200 and _ids(r.json()) == {sa["id"]}
    # No filter: the superadmin sees all three.
    r = client.get("/api/v1/scans", headers=auth_headers)
    assert {sa["id"], sb["id"], own["id"]} <= _ids(r.json())


# ---------------------------------------------------------------------------
# D1: engine runs (table engines + scan engines)
# ---------------------------------------------------------------------------

def test_table_engine_run_scoped(client, auth_headers):
    u = _users(client, auth_headers)
    sa_h, sa_id = u["senior-a"]
    sb_h, _ = u["senior-b"]
    _enable_engine(client, auth_headers, "harvester")
    # The run is seeded straight into the run table: creating one
    # via the API would resolve "example.com" through the sandbox
    # DNS, which classifies it blocked here — the LIST/detail
    # routes are what this test proves, not run creation (the
    # masscan test covers the create path).
    s = SessionLocal()
    try:
        model = engine_run_model("harvester")
        row = model(target="example.com", status="completed",
                    created_by=uuid.UUID(sa_id))
        s.add(row)
        s.commit()
        s.refresh(row)
        rid = str(row.id)
    finally:
        s.close()
    # Senior A sees their own run, with the owner name.
    r = client.get(f"/api/v1/harvester/runs/{rid}", headers=sa_h)
    assert r.status_code == 200, r.text
    assert r.json()["owner_username"] == "senior-a"
    # Senior B must not see it.
    r = client.get("/api/v1/harvester/runs", headers=sb_h)
    assert rid not in _ids(r.json())
    r = client.get(f"/api/v1/harvester/runs/{rid}", headers=sb_h)
    assert r.status_code == 404
    # Senior B holds harvester.cancel, so a cancel on A's run must
    # 404 (visibility), not 403 (permission) and not 200.
    r = client.post(f"/api/v1/harvester/runs/{rid}/cancel", headers=sb_h)
    assert r.status_code == 404, r.text
    r = client.get(f"/api/v1/harvester/runs/{rid}/results", headers=sb_h)
    assert r.status_code == 404
    r = client.get(f"/api/v1/harvester/runs/{rid}/export", headers=sb_h)
    assert r.status_code == 404
    # The superadmin sees it, with the owner filter narrowing to A.
    r = client.get("/api/v1/harvester/runs", headers=auth_headers)
    assert rid in _ids(r.json())
    _, a_id = u["senior-a"]
    r = client.get(f"/api/v1/harvester/runs?owner={a_id}", headers=auth_headers)
    assert _ids(r.json()) == {rid}


def test_scan_engine_run_scoped(client, auth_headers):
    u = _users(client, auth_headers)
    sa_h, _ = u["senior-a"]
    b_h, _ = u["junior-b"]
    _enable_engine(client, auth_headers, "masscan")
    r = client.post("/api/v1/masscan-runs",
                    json={"targets": ["192.168.1.20"], "ports": "22"},
                    headers=sa_h)
    assert r.status_code == 201, r.text
    run = r.json()
    assert run["owner_username"] == "senior-a"
    rid = run["id"]
    r = client.get("/api/v1/masscan-runs", headers=b_h)
    assert rid not in _ids(r.json())
    r = client.get(f"/api/v1/masscan-runs/{rid}", headers=b_h)
    assert r.status_code == 404
    r = client.get("/api/v1/masscan-runs", headers=auth_headers)
    assert rid in _ids(r.json())


def test_every_run_listing_route_applies_scope(client, auth_headers):
    """D5: enumerate every run-listing route and assert each one
    applies the scope — a route added later without the helper
    fails here first. Rows are seeded straight into each engine's
    run table (owned by senior-a); the LIST routes are what is
    under test, not run creation."""
    u = _users(client, auth_headers)
    _, a_id = u["senior-a"]
    b_h, _ = u["junior-b"]
    # Every engine's list route is behind its own toggle.
    for slug in TABLE_ENGINES + SCAN_ENGINES:
        _enable_engine(client, auth_headers, slug)
    s = SessionLocal()
    seeded: dict[str, str] = {}
    try:
        for slug in TABLE_ENGINES:
            model = engine_run_model(slug)
            row = model(target="192.168.1.30", status="completed",
                        created_by=uuid.UUID(a_id))
            s.add(row)
            s.flush()
            seeded[slug] = str(row.id)
        for slug in SCAN_ENGINES:
            row = Scan(scan_type=slug, targets=["192.168.1.30"],
                       status=ScanStatus.COMPLETED,
                       created_by=uuid.UUID(a_id))
            s.add(row)
            s.flush()
            seeded[slug] = str(row.id)
        s.commit()
    finally:
        s.close()
    for path, slug in ALL_RUN_ROUTES:
        r = client.get(f"/api/v1{path}", headers=b_h)
        assert r.status_code == 200, (path, r.text)
        assert seeded[slug] not in _ids(r.json()), f"{path} leaks {slug} runs"
        r = client.get(f"/api/v1{path}", headers=auth_headers)
        assert seeded[slug] in _ids(r.json()), f"{path} hides {slug} from superadmin"


# ---------------------------------------------------------------------------
# D3: findings follow their owning scan
# ---------------------------------------------------------------------------

def test_findings_follow_owning_scan(client, auth_headers):
    u = _users(client, auth_headers)
    a_h, _ = u["junior-a"]
    b_h, _ = u["junior-b"]
    scan_a = _create_scan(client, a_h, ["192.168.1.40"])
    f_a = _seed_finding(scan_id=uuid.UUID(scan_a["id"]))
    f_none = _seed_finding(scan_id=None, host="192.168.1.41")

    # A's finding: visible to A + superadmin, invisible to B.
    r = client.get("/api/v1/findings", headers=b_h)
    assert f_a not in _ids(r.json())
    r = client.get(f"/api/v1/findings/{f_a}", headers=b_h)
    assert r.status_code == 404
    r = client.get("/api/v1/findings", headers=a_h)
    assert f_a in _ids(r.json())
    r = client.get(f"/api/v1/findings/{f_a}", headers=a_h)
    assert r.status_code == 200
    r = client.get("/api/v1/findings", headers=auth_headers)
    assert f_a in _ids(r.json())
    # Unattributed finding: visible to everyone with findings.view.
    for h in (a_h, b_h, auth_headers):
        r = client.get("/api/v1/findings", headers=h)
        assert f_none in _ids(r.json()), h
        r = client.get(f"/api/v1/findings/{f_none}", headers=h)
        assert r.status_code == 200
    # The scan's own findings route 404s for B on A's scan.
    r = client.get(f"/api/v1/scans/{scan_a['id']}/findings", headers=b_h)
    assert r.status_code == 404
    r = client.get(f"/api/v1/scans/{scan_a['id']}/findings", headers=a_h)
    assert r.status_code == 200 and f_a in _ids(r.json())
    # Findings summary is scoped the same way.
    r = client.get("/api/v1/findings/summary", headers=b_h)
    assert r.status_code == 200
    assert r.json()["total"] == 1  # only the unattributed one


# ---------------------------------------------------------------------------
# D3/D4: reports follow their own created_by
# ---------------------------------------------------------------------------

def test_reports_follow_created_by(client, auth_headers):
    u = _users(client, auth_headers)
    a_h, a_id = u["junior-a"]
    b_h, _ = u["junior-b"]
    scan_a = _create_scan(client, a_h, ["192.168.1.50"])
    rep_a = _seed_report(created_by=uuid.UUID(a_id))
    rep_none = _seed_report(created_by=None, title="legacy report")

    r = client.get("/api/v1/reports", headers=b_h)
    assert rep_a not in _ids(r.json())
    assert rep_none not in _ids(r.json())  # NULL created_by: superadmin-only
    r = client.get(f"/api/v1/reports/{rep_a}/download", headers=b_h)
    assert r.status_code == 404
    r = client.get("/api/v1/reports", headers=a_h)
    assert rep_a in _ids(r.json()) and rep_none not in _ids(r.json())
    r = client.get("/api/v1/reports", headers=auth_headers)
    assert rep_a in _ids(r.json()) and rep_none in _ids(r.json())
    # A junior may not generate a report for another user's scan —
    # the scan guard 404s with the same wording as a missing scan.
    r = client.post("/api/v1/reports",
                    json={"report_type": "inventory", "format": "pdf",
                          "scan_id": scan_a["id"]},
                    headers=b_h)
    assert r.status_code == 404, r.text
    # ... but may for their own scan.
    r = client.post("/api/v1/reports",
                    json={"report_type": "inventory", "format": "pdf",
                          "scan_id": scan_a["id"]},
                    headers=a_h)
    assert r.status_code == 201, r.text
    assert r.json()["owner_username"] == "junior-a"


# ---------------------------------------------------------------------------
# Scheduled runs: attribution + scoped run list
# ---------------------------------------------------------------------------

def test_schedule_runs_scoped_and_run_now_attributes_to_presser(client, auth_headers):
    u = _users(client, auth_headers)
    sa_h, sa_id = u["senior-a"]
    sb_h, sb_id = u["senior-b"]
    r = client.post("/api/v1/schedules",
                    json={"name": "nightly", "targets": ["192.168.1.60"],
                          "schedule_type": "daily"},
                    headers=sa_h)
    assert r.status_code == 201, r.text
    sched_id = r.json()["id"]
    # Senior B presses run-now on A's schedule: the run is B's.
    r = client.post(f"/api/v1/schedules/{sched_id}/run-now", headers=sb_h)
    assert r.status_code == 200, r.text
    run_id = r.json()["scan_id"]
    r = client.get(f"/api/v1/scans/{run_id}", headers=sb_h)
    assert r.status_code == 200 and r.json()["created_by"] == sb_id
    # The schedule's run list is scoped: A does not see B's run,
    # B does, the superadmin does.
    r = client.get(f"/api/v1/schedules/{sched_id}/runs", headers=sa_h)
    assert run_id not in _ids(r.json())
    r = client.get(f"/api/v1/schedules/{sched_id}/runs", headers=sb_h)
    assert run_id in _ids(r.json())
    assert r.json()[0]["owner_username"] == "senior-b"
    r = client.get(f"/api/v1/schedules/{sched_id}/runs", headers=auth_headers)
    assert run_id in _ids(r.json())


# ---------------------------------------------------------------------------
# Bulk actions respect the scope
# ---------------------------------------------------------------------------

def test_bulk_archive_scoped(client, auth_headers):
    # Bulk archive needs scans.archive — juniors do not hold it, so
    # the scope check runs as two seniors (the permission gate is
    # not what is under test here).
    u = _users(client, auth_headers)
    a_h, _ = u["senior-a"]
    b_h, _ = u["senior-b"]
    sa = _create_scan(client, a_h, ["192.168.1.70"])
    sb = _create_scan(client, b_h, ["192.168.1.71"])
    # B bulk-archives by ids, naming A's scan too: A's row is
    # skipped as "not found", never archived.
    r = client.post("/api/v1/scans/bulk-archive",
                    json={"ids": [sa["id"], sb["id"]]}, headers=b_h)
    assert r.status_code == 200, r.text
    assert r.json()["archived"] == 1 and r.json()["ids"] == [sb["id"]]
    assert {"id": sa["id"], "reason": "not found"} in r.json()["skipped"]
    r = client.get(f"/api/v1/scans/{sa['id']}", headers=a_h)
    assert r.status_code == 200 and r.json()["archived"] is False
    # Filter mode archives only the caller's own matching rows.
    r = client.post("/api/v1/scans/bulk-archive",
                    json={"filter": {"status": "pending"}, "confirmation": "ARCHIVE"},
                    headers=a_h)
    assert r.status_code == 200, r.text
    assert sa["id"] in r.json()["ids"]


# ---------------------------------------------------------------------------
# Back doors: global search + timeline
# ---------------------------------------------------------------------------

def test_search_and_timeline_scoped(client, auth_headers):
    u = _users(client, auth_headers)
    a_h, _ = u["junior-a"]
    b_h, _ = u["junior-b"]
    scan = _create_scan(client, a_h, ["192.168.1.80"])
    # Global search must not surface A's scan to B (the result
    # links straight to the scan).
    r = client.get("/api/v1/search?q=192.168.1.80", headers=b_h)
    assert r.status_code == 200
    kinds = {g["kind"]: g for g in r.json()["groups"]}
    assert "scan" not in kinds
    r = client.get("/api/v1/search?q=192.168.1.80", headers=a_h)
    assert "scan" in {g["kind"] for g in r.json()["groups"]}
    # Timeline: no scan_created entry for A's scan in B's feed.
    r = client.get("/api/v1/timeline?type=scan_created", headers=b_h)
    assert r.status_code == 200
    assert all(scan["id"] not in e.get("scan_id", "")
               for e in r.json()["entries"])
    r = client.get("/api/v1/timeline?type=scan_created", headers=a_h)
    assert any(scan["id"] in (e.get("scan_id") or "")
               for e in r.json()["entries"])


# ---------------------------------------------------------------------------
# Regression: single-user (superadmin) behaviour unchanged
# ---------------------------------------------------------------------------

def test_regression_superadmin_view_unchanged(client, auth_headers):
    """The one live user is a superadmin and sees everything as
    before; inventory is shared state and unchanged by the scope."""
    u = _users(client, auth_headers)
    a_h, _ = u["junior-a"]
    _create_scan(client, a_h, ["192.168.1.90"])
    _seed_scan(created_by=None)
    r = client.get("/api/v1/scans", headers=auth_headers)
    assert r.status_code == 200 and len(r.json()) == 2
    # Inventory is NOT scoped: a junior sees the same devices.
    r = client.get("/api/v1/devices", headers=a_h)
    assert r.status_code == 200
    r2 = client.get("/api/v1/devices", headers=auth_headers)
    assert r.json() == r2.json()
    # RBAC catalogue: 229 keys (1.27.0 added 56 Deep Discovery keys
    # on top of the 137 at 1.18.0; 1.28.0 adds 7 ssh keys + 1 patch.view;
    # 1.29.0 adds 8 config drift keys; 1.30.0 adds updates.manage;
    # 1.30.5 adds 2 traffic keys; 1.30.11 adds 7 Master Scan keys).
    from backend.app.permissions import ALL_PERMISSIONS
    assert len(ALL_PERMISSIONS) == 263
    # Scheduled reports are untouched by this build: the superadmin
    # can still list them.
    r = client.get("/api/v1/scheduled-reports", headers=auth_headers)
    assert r.status_code == 200


def test_dashboard_kpi_unscoped_known_gap(client, auth_headers):
    """§10 known gap, pinned honestly: dashboard KPI counts are NOT
    per-user scoped. A junior with no scans of their own still sees
    the GLOBAL scan counts (and recent scans) on the dashboard,
    while their own scan list is empty. If this test starts failing
    because the KPIs became scoped, that is the gap being closed —
    update the test and the brief, do not just delete it."""
    u = _users(client, auth_headers)
    _, a_id = u["junior-a"]
    b_h, _ = u["junior-b"]
    # Completed scans (seeded, owned by A): the KPI counts bucket
    # by status, and a pending scan lands in no bucket.
    _seed_scan(created_by=uuid.UUID(a_id))
    _seed_scan(created_by=uuid.UUID(a_id))
    r = client.get("/api/v1/scans", headers=b_h)
    assert r.json() == []
    r = client.get("/api/v1/dashboard/stats", headers=b_h)
    assert r.status_code == 200
    body = r.json()
    assert body.get("completed_scans", 0) >= 2, body
    recent_ids = {s["id"] for s in body.get("recent_scans", [])}
    assert len(recent_ids) >= 2
