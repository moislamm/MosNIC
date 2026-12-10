"""RBAC tests: the permission matrix, role CRUD, the 000X migration
mapping, JWT freshness (DB role change applies without re-login),
RADIUS resolve_role, and /auth/me.

The HTTP tests share ONE module-scoped app + DB (function-scoped
conftest fixtures rebuild the schema per test, which is far too slow
for a matrix this wide). Mutating checks seed their own row per role,
so one role's mutation can never change another role's expected
status. Scan creation is rate-limited (20/min per TestClient IP),
so the scan-create tier checks are kept to one small test.
"""
import importlib.util
import uuid
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

from backend.app.database import Base, SessionLocal, engine
from backend.app.models import (
    Device, NotificationSetting, Report, Role, Scan, ScanProfile,
    ScanStatus, ScheduledScan, User, VulnerabilityFinding,
)
from backend.app.permissions import (
    ALL_PERMISSIONS, BASE_ROLES, LEGACY_ROLE_MAP, PERMISSION_GROUPS,
    has_permission,
)
from backend.app.services.radius import resolve_role
from backend.app.services.seed import seed_profiles

ROOT = Path(__file__).resolve().parents[1]
MIGRATION_PATH = ROOT / "backend" / "alembic" / "versions" / "000X_roles_rbac.py"


def _load_migration():
    spec = importlib.util.spec_from_file_location("mig_000X_roles_rbac", MIGRATION_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _db():
    return SessionLocal()


def _headers_for(client, username, password="Str0ngPass!"):
    r = client.post("/api/v1/auth/login", data={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


@pytest.fixture(scope="module")
def rbac():
    """One fresh schema + app + four base-role users for the module."""
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    s = SessionLocal()
    seed_profiles(s)
    s.close()
    from fastapi.testclient import TestClient

    from backend.app.main import app

    with TestClient(app) as client:
        r = client.post("/api/v1/setup", json={
            "username": "admin", "email": "admin@example.com", "password": "Str0ngPass!"})
        assert r.status_code in (200, 201), r.text
        admin_headers = _headers_for(client, "admin")
        # The setup wizard's first admin is a superadmin.
        me = client.get("/api/v1/auth/me", headers=admin_headers)
        assert me.json()["role"]["name"] == "superadmin"
        assert set(me.json()["permissions"]) == set(ALL_PERMISSIONS)

        headers = {"superadmin": admin_headers}
        user_ids = {}
        for role in ("junior", "senior", "manager"):
            username = f"rbac_{role}"
            r = client.post("/api/v1/users", json={
                "username": username, "email": f"{username}@example.com",
                "password": "Str0ngPass!", "role": role}, headers=admin_headers)
            assert r.status_code == 201, r.text
            user_ids[role] = r.json()["id"]
            headers[role] = _headers_for(client, username)

        # Shared parents for seeded rows.
        s = _db()
        dev = Device(ip="192.168.1.10", hostname="rbac.local", status="active")
        scan = Scan(scan_type="quick", targets=["127.0.0.1"], status=ScanStatus.COMPLETED)
        s.add_all([dev, scan])
        s.flush()
        ids = {"device_id": str(dev.id), "scan_id": str(scan.id),
               "user_ids": user_ids}
        s.commit()
        s.close()
        yield {"client": client, "headers": headers, "ids": ids}
    Base.metadata.drop_all(bind=engine)


def _seed_scan(status=ScanStatus.COMPLETED, created_by=None):
    s = _db()
    row = Scan(scan_type="quick", targets=["127.0.0.1"], status=status,
               created_by=created_by)
    s.add(row)
    s.commit()
    sid = str(row.id)
    s.close()
    return sid


def _seed_device():
    s = _db()
    # A (practically) unique 10.x address: devices.ip is unique.
    n = uuid.uuid4().int
    row = Device(ip=f"10.{(n >> 16) % 250 + 1}.{(n >> 8) % 250 + 1}.{n % 250 + 1}",
                 hostname="rbac-seed.local", status="active")
    s.add(row)
    s.commit()
    did = str(row.id)
    s.close()
    return did


def _seed_report(created_by=None):
    s = _db()
    row = Report(title="rbac report", report_type="inventory", format="csv",
                 status="completed", created_by=created_by)
    s.add(row)
    s.commit()
    rid = str(row.id)
    s.close()
    return rid


def _seed_finding(device_id, scan_id=None):
    s = _db()
    row = VulnerabilityFinding(
        scan_id=uuid.UUID(scan_id) if scan_id else None,
        device_id=uuid.UUID(device_id),
        host="192.168.1.10", port=8080, protocol="http",
        template_id="http/cves/2021/CVE-2021-44228",
        name="Apache Log4j2 RCE", severity="critical",
        description="test finding",
        matched_at="http://192.168.1.10:8080/?x=1")
    s.add(row)
    s.commit()
    fid = str(row.id)
    s.close()
    return fid


def _seed_schedule():
    s = _db()
    row = ScheduledScan(name=f"rbac-{uuid.uuid4().hex[:8]}",
                        targets=["192.168.1.0/24"], schedule_type="daily")
    s.add(row)
    s.commit()
    sid = str(row.id)
    s.close()
    return sid


def _seed_profile():
    s = _db()
    row = ScanProfile(name=f"rbac-{uuid.uuid4().hex[:8]}", scan_type="quick")
    s.add(row)
    s.commit()
    pid = str(row.id)
    s.close()
    return pid


# --- 1. Permission catalogue + base-role matrix (unit) -----------------------

def test_catalogue_has_34_contract_keys_plus_two_adopted():
    keys = [p["key"] for group in PERMISSION_GROUPS for p in group["permissions"]]
    # 36 pre-1.10.0 keys + 84 engine keys (12 engines x 7 actions:
    # 9 from 1.10.0 + Prowler/massdns/subfinder in 1.14.0)
    # + 3 ARP sync keys (1.10.7) + 2 syslog / SIEM keys (1.12.0)
    # + 2 dashboard/profile keys (1.13.0)
    # + 1 inventory.customise key (1.17.12)
    # + 9 syslog ingest keys (1.18.0)
    # + 56 Deep Discovery keys (1.27.0)
    # + 7 ssh keys (1.28.0 authenticated deep scan)
    # + 1 patch.view key (1.28.0, parallel matching-engine build)
    # + 8 config drift keys (1.29.0)
    # + 1 updates.manage key (1.30.0, superadmin-only)
    # + 1 masterscan.view key (1.30.0, then catalogued but UNGRANTED).
    # + 2 traffic keys (1.30.5, NetFlow: traffic.view + traffic.manage).
    # + 6 further masterscan keys (1.30.11 Master Scan), and
    # masterscan.view is now granted — no ungranted keys remain.
    assert len(keys) == len(set(keys)) == 263
    assert set(ALL_PERMISSIONS) == set(keys)
    # The 34 contract keys are all present.
    contract = {
        "dashboard.view", "system.view", "audit.view",
        "scans.view", "scans.create", "scans.cancel", "scans.restart",
        "scans.archive", "scans.delete", "scans.purge",
        "inventory.view", "inventory.edit", "inventory.rescan",
        "inventory.archive", "inventory.delete",
        "findings.view", "vuln.run", "pentest.zap", "pentest.metasploit.check",
        "pentest.metasploit.prove", "pentest.metasploit.full",
        "reports.view", "reports.generate", "reports.archive", "reports.delete",
        "schedules.manage", "profiles.manage", "notifications.manage",
        "settings.view", "settings.edit",
        "users.view", "users.manage", "roles.manage", "purge.run",
    }
    assert contract <= set(ALL_PERMISSIONS)
    # Adopted WS-C keys (scheduled reports / webhooks) round out the 36.
    assert {"reports.schedule", "integrations.manage"} <= set(ALL_PERMISSIONS)
    # 1.10.0 + 1.14.0 + 1.18.0 engine keys: 13 engines x 7 actions,
    # uniform across engines (syslog_ingest is the 13th spec).
    # 1.27.0 Deep Discovery: 22 specs x 7 actions = 154 — except
    # correlation, which is a service, not a table engine: it has
    # view/review/merge/export only, so its run/cancel/import/
    # archive/delete keys do not exist and must never be invented.
    # 1.29.0 Config drift: a 23rd spec (+7) — 161 total.
    # 1.32.0 NetExec: a 24th spec (+7 uniform) — 168 total; its 3
    # pentest.netexec.* tier keys sit outside the uniform actions.
    from backend.app.engines import ENGINE_ACTIONS, ENGINE_SPECS
    engine_keys = {f"{slug}.{a}" for slug in ENGINE_SPECS for a in ENGINE_ACTIONS}
    assert len(engine_keys) == 182
    corr_non_actions = {"correlation.run", "correlation.cancel",
                        "correlation.import", "correlation.archive",
                        "correlation.delete"}
    assert not (corr_non_actions & set(ALL_PERMISSIONS))
    assert (engine_keys - corr_non_actions) <= set(ALL_PERMISSIONS)
    # 1.10.7 ARP sync keys: view for all roles, manage/sync at senior.
    assert {"arpsync.view", "arpsync.manage", "arpsync.sync"} <= set(ALL_PERMISSIONS)
    # 1.12.0 syslog / SIEM keys: view for all roles, manage at senior.
    assert {"syslog.view", "syslog.manage"} <= set(ALL_PERMISSIONS)


def test_base_role_default_sets_match_contract():
    # 1.10.0 engine keys in the tier defaults (harvester-brief pattern):
    # junior gets every engine's .view only; senior/manager get all 7
    # per engine (manager inherits senior's set below). 1.10.7 ARP sync
    # follows the same tiers: junior gets arpsync.view only, senior
    # gets manage/sync too. 1.12.0 syslog / SIEM follows them too:
    # junior gets syslog.view only, senior gets syslog.manage.
    from backend.app.engines import ENGINE_ACTIONS, ENGINE_SPECS
    engine_view = {f"{slug}.view" for slug in ENGINE_SPECS}
    engine_all = {f"{slug}.{a}" for slug in ENGINE_SPECS for a in ENGINE_ACTIONS}
    # 1.27.0 Deep Discovery: delete is superadmin-only for the new
    # methods (brief §8.1), so senior never holds their .delete keys;
    # 1.28.0 ssh follows the same rule (brief §6, the 0038 precedent).
    # 1.29.0 config drift follows it too (brief §8.2, same precedent).
    # correlation is a service (view/review/merge/export only) and
    # has no run/cancel/import/archive/delete keys at all.
    dd_delete = {f"{s}.delete" for s in (
        "neighbours", "wmi", "sweep", "zeroconf", "banner", "flow",
        "firewall", "ssh", "config_drift", "traceroute")}
    corr_non_actions = {"correlation.run", "correlation.cancel",
                        "correlation.import", "correlation.archive",
                        "correlation.delete"}
    assert set(BASE_ROLES["junior"]["permissions"]) == {
        "dashboard.view", "dashboard.customise", "profile.edit",
        "system.view", "scans.view", "scans.create",
        "scans.cancel", "findings.view", "reports.view", "reports.generate",
        "inventory.view", "inventory.customise", "arpsync.view", "syslog.view",
        # 1.28.0 patch tracking: patch.view for all roles incl. junior.
        "patch.view",
        # 1.30.5 NetFlow: traffic.view for all roles incl. junior
        # (brief §6.1 — all roles that can view findings);
        # traffic.manage is superadmin-only (narrowest grant: the
        # brief left manager open pending Mo's answer, none came).
        "traffic.view",
        # 1.30.11 Master Scan: masterscan.view for all roles incl.
        # junior; run-tier keys start at senior (below).
        "masterscan.view",
        # 1.32.0 NetExec: junior holds the Check tier key only
        # (netexec.view arrives via engine_view).
        "pentest.netexec.check",
        # 1.34.0 Traceroute: junior private/LAN run (view via engine_view).
        "traceroute.run",
        # 1.35.0 NetBox write-back: junior view only.
        "netbox.view",
        # RADIUS server (1.37.0): junior view only.
        "radius_server.view",
        # TACACS+ server (1.38.0): junior view only.
        "tacacs.view",
    } | engine_view
    assert set(BASE_ROLES["senior"]["permissions"]) == (
        set(BASE_ROLES["junior"]["permissions"]) | {
            "scans.restart", "scans.archive", "scans.delete",
            "inventory.edit", "inventory.rescan", "inventory.archive",
            "reports.archive", "vuln.run", "pentest.zap",
            "pentest.metasploit.check", "schedules.manage", "profiles.manage",
            "reports.schedule", "integrations.manage",
            "arpsync.manage", "arpsync.sync", "syslog.manage",
            # 1.18.0 syslog ingest: manage + review sit outside the
            # 7 engine actions (view is in engine_view for junior).
            "syslog_ingest.manage", "syslog_ingest.review",
            # 1.27.0 Deep Discovery: senior reviews correlations and
            # sees firewall rules, and manages discovery credentials.
            "correlation.review", "discovery.credentials",
            "firewall.rules",
            # 1.30.11 Master Scan run tier (delete included at senior,
            # unlike the Deep Discovery methods).
            "masterscan.run", "masterscan.cancel", "masterscan.restart",
            "masterscan.export", "masterscan.archive", "masterscan.delete",
            # 1.32.0 NetExec Prove/Full tier keys start at senior
            # (uniform netexec.* arrive via engine_all).
            "pentest.netexec.prove", "pentest.netexec.full",
            # 1.33.0 BloodHound extra keys start at senior
            # (uniform bloodhound.* arrive via engine_all).
            "bloodhound.collect.scoped", "bloodhound.collect.full",
            "bloodhound.query.sensitive",
            # 1.34.0 Traceroute public key starts at senior.
            "traceroute.run.public",
            # 1.35.0 NetBox write-back sync starts at senior.
            "netbox.sync",
            # RADIUS server (1.37.0): test starts at senior.
            "radius_server.test",
            # TACACS+ server (1.38.0): accounting view starts at senior.
            "tacacs.view_accounting",
        } | (engine_all - engine_view - dd_delete - corr_non_actions))
    assert set(BASE_ROLES["manager"]["permissions"]) == (
        set(BASE_ROLES["senior"]["permissions"]) | {
            "reports.delete", "inventory.delete", "notifications.manage",
            "users.view", "users.manage", "purge.run", "scans.purge",
            "pentest.metasploit.prove", "pentest.metasploit.full", "settings.view",
            # 1.33.1 Nuclei Full starts at manager.
            "vuln.nuclei.full",
            # 1.27.0 Deep Discovery: manager merges duplicate devices
            # and manages discovery polling.
            "correlation.merge", "discovery.polling",
            # 1.29.0 Config drift: baseline approval is a manager
            # decision (brief §8.2); delete stays superadmin-only.
            "config.approve",
            # 1.34.0 Traceroute delete starts at manager.
            "traceroute.delete",
            # 1.35.0 NetBox write-back resolve starts at manager
            # (configure is superadmin-only).
            "netbox.resolve",
            # RADIUS server (1.37.0): manage starts at manager
            # (secrets is superadmin-only).
            "radius_server.manage",
            # TACACS+ server (1.38.0): manage users/clients/policies +
            # export start at manager (manage_service superadmin-only).
            "tacacs.manage_users", "tacacs.manage_clients",
            "tacacs.manage_policies", "tacacs.export_accounting",
        })
    assert set(BASE_ROLES["superadmin"]["permissions"]) == set(ALL_PERMISSIONS)
    assert set(BASE_ROLES) == {"junior", "senior", "manager", "superadmin"}


def test_permission_matrix_every_key_times_every_role():
    """Every permission key x the four base roles (209 x 4 = 836
    assertions — 36 pre-1.10.0 keys + 91 engine keys + 3 ARP sync keys
    + 2 syslog / SIEM keys + 2 dashboard/profile keys (1.13.0)
    + 1 inventory.customise key (1.17.12) + 2 syslog ingest keys
    (1.18.0: manage + review — the other 7 are engine actions)
    + 56 Deep Discovery keys (1.27.0: 42 table-engine actions,
    7 flow actions, 4 correlation service keys, firewall.rules,
    discovery.credentials + discovery.polling — the 5 correlation
    non-actions do not exist))
    + 7 ssh keys (1.28.0) + 1 patch.view key (1.28.0, parallel build)
    + 8 config drift keys (1.29.0: 7 engine actions + config.approve),
    via the same has_permission() the endpoints use."""
    for role_name, spec in BASE_ROLES.items():
        user = SimpleNamespace(role=SimpleNamespace(permissions=list(spec["permissions"])))
        for key in ALL_PERMISSIONS:
            assert has_permission(user, key) == (key in spec["permissions"]), \
                f"{role_name} vs {key}"
    # The key allow/deny cases from the brief, spelled out:
    junior = SimpleNamespace(role=SimpleNamespace(permissions=BASE_ROLES["junior"]["permissions"]))
    senior = SimpleNamespace(role=SimpleNamespace(permissions=BASE_ROLES["senior"]["permissions"]))
    manager = SimpleNamespace(role=SimpleNamespace(permissions=BASE_ROLES["manager"]["permissions"]))
    superadmin = SimpleNamespace(role=SimpleNamespace(permissions=BASE_ROLES["superadmin"]["permissions"]))
    for key in ("scans.delete", "scans.purge", "users.manage", "roles.manage",
                "pentest.metasploit.full", "purge.run", "settings.edit", "audit.view"):
        assert not has_permission(junior, key), f"junior must not have {key}"
    for key in ("scans.archive", "scans.delete", "vuln.run", "schedules.manage"):
        assert has_permission(senior, key) and not has_permission(junior, key)
    for key in ("scans.purge", "purge.run", "users.manage"):
        assert not has_permission(senior, key) and has_permission(manager, key)
    assert not has_permission(manager, "roles.manage")
    assert not has_permission(manager, "settings.edit")
    assert has_permission(manager, "settings.view")
    for key in ALL_PERMISSIONS:
        assert has_permission(superadmin, key)


# --- 2. HTTP allow/deny matrix ----------------------------------------------

# (method, path-template, json body, {role: expected status})
# Paths with {id} get a freshly seeded row per role, so a mutation by
# one role never changes the next role's expected outcome.
HTTP_MATRIX = [
    ("GET", "/api/v1/dashboard/stats", None,
     {"junior": 200, "senior": 200, "manager": 200, "superadmin": 200}),
    ("GET", "/api/v1/system/health", None,
     {"junior": 200, "senior": 200, "manager": 200, "superadmin": 200}),
    ("GET", "/api/v1/logs", None,
     {"junior": 403, "senior": 403, "manager": 403, "superadmin": 200}),
    ("GET", "/api/v1/scans", None,
     {"junior": 200, "senior": 200, "manager": 200, "superadmin": 200}),
    ("GET", "/api/v1/devices", None,
     {"junior": 200, "senior": 200, "manager": 200, "superadmin": 200}),
    ("GET", "/api/v1/findings", None,
     {"junior": 200, "senior": 200, "manager": 200, "superadmin": 200}),
    ("GET", "/api/v1/reports", None,
     {"junior": 200, "senior": 200, "manager": 200, "superadmin": 200}),
    ("GET", "/api/v1/exposure", None,
     {"junior": 200, "senior": 200, "manager": 200, "superadmin": 200}),
    ("GET", "/api/v1/posture", None,
     {"junior": 200, "senior": 200, "manager": 200, "superadmin": 200}),
    ("GET", "/api/v1/profiles", None,
     {"junior": 200, "senior": 200, "manager": 200, "superadmin": 200}),
    ("GET", "/api/v1/schedules", None,
     {"junior": 403, "senior": 200, "manager": 200, "superadmin": 200}),
    ("GET", "/api/v1/settings", None,
     {"junior": 403, "senior": 403, "manager": 200, "superadmin": 200}),
    ("GET", "/api/v1/users", None,
     {"junior": 403, "senior": 403, "manager": 200, "superadmin": 200}),
    ("GET", "/api/v1/roles", None,
     {"junior": 403, "senior": 403, "manager": 200, "superadmin": 200}),
    ("GET", "/api/v1/roles/permissions", None,
     {"junior": 200, "senior": 200, "manager": 200, "superadmin": 200}),
    ("PUT", "/api/v1/settings", {"scan_retention_days": "30"},
     {"junior": 403, "senior": 403, "manager": 403, "superadmin": 200}),
    ("POST", "/api/v1/scans/purge", {"older_than_days": 0, "archived_only": True},
     {"junior": 403, "senior": 403, "manager": 200, "superadmin": 200}),
    ("POST", "/api/v1/devices/purge", {"older_than_days": 0, "archived_only": True},
     {"junior": 403, "senior": 403, "manager": 200, "superadmin": 200}),
    ("POST", "/api/v1/reports/purge", {"older_than_days": 0, "archived_only": True},
     {"junior": 403, "senior": 403, "manager": 200, "superadmin": 200}),
    ("POST", "/api/v1/findings/purge", {"older_than_days": 0, "archived_only": True},
     {"junior": 403, "senior": 403, "manager": 200, "superadmin": 200}),
    ("POST", "/api/v1/logs/purge", {"older_than_days": 365},
     {"junior": 403, "senior": 403, "manager": 200, "superadmin": 200}),
    ("POST", "/api/v1/notifications/test",
     {"channel": "email", "config": {"to": "a@example.com"}},
     # No SMTP is configured: allowed roles get an honest 400, never a
     # fake "sent" — the 403/400 split is what proves the gate.
     {"junior": 403, "senior": 403, "manager": 400, "superadmin": 400}),
    ("POST", "/api/v1/profiles", {"name": "rbac-profile-x", "scan_type": "quick"},
     {"junior": 403, "senior": 201, "manager": 201, "superadmin": 201}),
    ("POST", "/api/v1/schedules",
     {"name": "rbac-sched-x", "targets": ["192.168.1.10"], "schedule_type": "daily"},
     {"junior": 403, "senior": 201, "manager": 201, "superadmin": 201}),
]


@pytest.mark.parametrize("method,path,body,expected", HTTP_MATRIX,
                         ids=[f"{m} {p}" for m, p, _b, _e in HTTP_MATRIX])
def test_http_matrix_reads_and_writes(rbac, method, path, body, expected):
    client, headers = rbac["client"], rbac["headers"]
    # The two POSTs that create rows use a unique name per role so a
    # 201 by one role does not 400 the next on a duplicate name.
    for role, want in expected.items():
        payload = dict(body) if isinstance(body, dict) else body
        if isinstance(payload, dict) and payload.get("name") in ("rbac-profile-x", "rbac-sched-x"):
            payload["name"] = f"{payload['name']}-{role}"
        r = client.request(method, path, json=payload, headers=headers[role])
        assert r.status_code == want, \
            f"{method} {path} as {role}: got {r.status_code} ({r.text[:200]}), want {want}"
        if want == 403:
            assert "Requires permission" in r.json().get("detail", ""), r.text


def test_http_matrix_scan_lifecycle(rbac):
    """Archive / cancel / restart / delete, one fresh row per role.

    1.21.0: each row is seeded OWNED BY the acting role (NULL
    created_by rows are superadmin-only, so an unowned row would
    404 for every non-superadmin and the matrix would test
    ownership instead of permissions)."""
    client, headers = rbac["client"], rbac["headers"]
    user_ids = rbac["ids"]["user_ids"]
    for role in ("junior", "senior", "manager", "superadmin"):
        owner = uuid.UUID(user_ids[role]) if role in user_ids else None
        # Archive + delete (completed scan).
        sid = _seed_scan(created_by=owner)
        r = client.post(f"/api/v1/scans/{sid}/archive", headers=headers[role])
        want = 200 if role != "junior" else 403
        assert r.status_code == want, f"archive as {role}: {r.status_code} {r.text[:150]}"
        sid = _seed_scan(created_by=owner)
        r = client.delete(f"/api/v1/scans/{sid}", headers=headers[role])
        assert r.status_code == want, f"delete as {role}: {r.status_code} {r.text[:150]}"
        # Cancel (running scan) and restart (completed scan).
        sid = _seed_scan(status=ScanStatus.RUNNING, created_by=owner)
        r = client.post(f"/api/v1/scans/{sid}/cancel", headers=headers[role])
        assert r.status_code == 200, f"cancel as {role}: {r.status_code} {r.text[:150]}"
        sid = _seed_scan(created_by=owner)
        r = client.post(f"/api/v1/scans/{sid}/restart", headers=headers[role])
        want = 200 if role != "junior" else 403
        assert r.status_code == want, f"restart as {role}: {r.status_code} {r.text[:150]}"
        if want == 200:
            # A restart leaves the scan PENDING (it counts against the
            # concurrency cap); cancel it so later tests are unaffected.
            c = client.post(f"/api/v1/scans/{sid}/cancel", headers=headers[role])
            assert c.status_code == 200, c.text


def test_http_matrix_inventory_findings_reports(rbac):
    """1.21.0: findings are seeded UNATTRIBUTED (scan_id NULL —
    visible to all findings viewers) and reports owned by the
    acting role, so the matrix tests the permission gate (vuln.run
    / reports.archive / reports.delete), not ownership. Devices
    and schedules are shared state and need no owner."""
    client, headers, ids = rbac["client"], rbac["headers"], rbac["ids"]
    user_ids = ids["user_ids"]
    for role in ("junior", "senior", "manager", "superadmin"):
        senior_plus = role != "junior"
        manager_plus = role in ("manager", "superadmin")
        owner = uuid.UUID(user_ids[role]) if role in user_ids else None
        did = _seed_device()
        r = client.patch(f"/api/v1/devices/{did}", json={"notes": "rbac"},
                         headers=headers[role])
        assert r.status_code == (200 if senior_plus else 403), \
            f"device patch as {role}: {r.status_code} {r.text[:150]}"
        did = _seed_device()
        r = client.post(f"/api/v1/devices/{did}/archive", headers=headers[role])
        assert r.status_code == (200 if senior_plus else 403), \
            f"device archive as {role}: {r.status_code} {r.text[:150]}"
        did = _seed_device()
        r = client.delete(f"/api/v1/devices/{did}", headers=headers[role])
        assert r.status_code == (200 if manager_plus else 403), \
            f"device delete as {role}: {r.status_code} {r.text[:150]}"
        fid = _seed_finding(ids["device_id"], None)
        r = client.post(f"/api/v1/findings/{fid}/archive", headers=headers[role])
        assert r.status_code == (200 if senior_plus else 403), \
            f"finding archive as {role}: {r.status_code} {r.text[:150]}"
        fid = _seed_finding(ids["device_id"], None)
        r = client.delete(f"/api/v1/findings/{fid}", headers=headers[role])
        assert r.status_code == (200 if senior_plus else 403), \
            f"finding delete as {role}: {r.status_code} {r.text[:150]}"
        rid = _seed_report(created_by=owner)
        r = client.post(f"/api/v1/reports/{rid}/archive", headers=headers[role])
        assert r.status_code == (200 if senior_plus else 403), \
            f"report archive as {role}: {r.status_code} {r.text[:150]}"
        rid = _seed_report(created_by=owner)
        r = client.delete(f"/api/v1/reports/{rid}", headers=headers[role])
        assert r.status_code == (200 if manager_plus else 403), \
            f"report delete as {role}: {r.status_code} {r.text[:150]}"
        sid = _seed_schedule()
        r = client.post(f"/api/v1/schedules/{sid}/archive", headers=headers[role])
        assert r.status_code == (200 if senior_plus else 403), \
            f"schedule archive as {role}: {r.status_code} {r.text[:150]}"
        sid = _seed_schedule()
        r = client.delete(f"/api/v1/schedules/{sid}", headers=headers[role])
        assert r.status_code == (200 if senior_plus else 403), \
            f"schedule delete as {role}: {r.status_code} {r.text[:150]}"
        pid = _seed_profile()
        r = client.post(f"/api/v1/profiles/{pid}/archive", headers=headers[role])
        assert r.status_code == (200 if senior_plus else 403), \
            f"profile archive as {role}: {r.status_code} {r.text[:150]}"
        pid = _seed_profile()
        r = client.delete(f"/api/v1/profiles/{pid}", headers=headers[role])
        assert r.status_code == (200 if senior_plus else 403), \
            f"profile delete as {role}: {r.status_code} {r.text[:150]}"


def test_scan_create_tiers(rbac):
    """vuln / ZAP / Metasploit tiers are gated inside scan creation,
    and the 403 names the missing permission."""
    client, headers = rbac["client"], rbac["headers"]
    base = {"targets": ["192.168.1.10"], "scan_type": "quick"}
    cases = [
        ("junior", {**base}, 201),
        ("junior", {**base, "vulnerability_scan": True}, 403),
        ("senior", {**base, "vulnerability_scan": True}, 201),
        ("junior", {**base, "zap_scan": True}, 403),
        ("senior", {**base, "zap_scan": True}, 201),
        ("junior", {**base, "metasploit_checks": True, "metasploit_mode": "check"}, 403),
        ("senior", {**base, "metasploit_checks": True, "metasploit_mode": "check"}, 201),
        ("senior", {**base, "metasploit_checks": True, "metasploit_mode": "prove", "metasploit_confirmed": True, "metasploit_confirm_target": "192.168.1.10"}, 403),
        ("manager", {**base, "metasploit_checks": True, "metasploit_mode": "prove", "metasploit_confirmed": True, "metasploit_confirm_target": "192.168.1.10"}, 201),
        ("senior", {**base, "metasploit_checks": True, "metasploit_mode": "full", "metasploit_confirmed": True, "metasploit_confirm_target": "192.168.1.10"}, 403),
        ("manager", {**base, "metasploit_checks": True, "metasploit_mode": "full", "metasploit_confirmed": True, "metasploit_confirm_target": "192.168.1.10"}, 201),
    ]
    for role, payload, want in cases:
        r = client.post("/api/v1/scans", json=payload, headers=headers[role])
        assert r.status_code == want, \
            f"scan create as {role} {payload}: {r.status_code} {r.text[:200]}"
        if want == 403:
            assert "Requires permission" in r.json()["detail"], r.text
        else:
            # Free the concurrency slot: the cap (MAX_CONCURRENT_SCANS,
            # env var, default 3) counts pending/running scans, and no
            # worker runs in tests to finish them.
            sid = r.json()["id"]
            c = client.post(f"/api/v1/scans/{sid}/cancel", headers=headers[role])
            assert c.status_code == 200, c.text


# --- 3. Role CRUD ------------------------------------------------------------

def test_roles_catalogue_endpoint(rbac):
    r = rbac["client"].get("/api/v1/roles/permissions",
                           headers=rbac["headers"]["junior"])
    assert r.status_code == 200, r.text
    body = r.json()
    # 36 pre-1.10.0 keys + 84 engine keys (12 engines x 7 actions)
    # + 3 ARP sync keys (1.10.7) + 2 syslog / SIEM keys (1.12.0)
    # + 2 dashboard/profile keys (1.13.0)
    # + 1 inventory.customise key (1.17.12)
    # + 9 syslog ingest keys (1.18.0)
    # + 56 Deep Discovery keys (1.27.0)
    # + 7 ssh keys (1.28.0) + 1 patch.view key (1.28.0, parallel build)
    # + 8 config drift keys (1.29.0)
    # + 2 traffic keys (1.30.5, NetFlow: traffic.view + traffic.manage)
    # + 7 Master Scan keys (1.30.11, migration 0048).
    assert len(body["all_permissions"]) == 263
    assert set(body["all_permissions"]) == set(ALL_PERMISSIONS)
    assert {g["group"] for g in body["groups"]} >= {
        "Dashboard & System", "Scans", "Inventory",
        "Vulnerabilities & pen testing", "Reports", "Schedules & profiles",
        "Notifications", "Settings", "Users & roles", "Integrations",
        "ARP sync", "SIEM / syslog",
    }
    for group in body["groups"]:
        for perm in group["permissions"]:
            assert set(perm) == {"key", "label", "description"}
    # The seeded built-in roles carry the contract default sets.
    r = rbac["client"].get("/api/v1/roles", headers=rbac["headers"]["superadmin"])
    assert r.status_code == 200, r.text
    by_name = {row["name"]: row for row in r.json()}
    assert set(by_name["junior"]["permissions"]) == set(BASE_ROLES["junior"]["permissions"])
    assert set(by_name["superadmin"]["permissions"]) == set(ALL_PERMISSIONS)


def test_role_crud_rules(rbac):
    client, admin = rbac["client"], rbac["headers"]["superadmin"]
    junior_h = rbac["headers"]["junior"]
    # List: manager/superadmin only (users.view or roles.manage).
    assert client.get("/api/v1/roles", headers=junior_h).status_code == 403
    r = client.get("/api/v1/roles", headers=admin)
    assert r.status_code == 200 and len(r.json()) == 4, r.text
    builtin = {row["name"]: row for row in r.json()}
    assert all(row["is_builtin"] for row in builtin.values())
    # Only roles.manage may create; junior is denied.
    r = client.post("/api/v1/roles",
                    json={"name": "auditor", "permissions": ["dashboard.view", "audit.view"]},
                    headers=junior_h)
    assert r.status_code == 403
    # Create a custom role (clone_from senior), then list shows it.
    r = client.post("/api/v1/roles",
                    json={"name": "auditor", "description": "Read-only auditor",
                          "clone_from": builtin["senior"]["id"]},
                    headers=admin)
    assert r.status_code == 201, r.text
    auditor = r.json()
    assert auditor["is_builtin"] is False
    assert set(auditor["permissions"]) == set(BASE_ROLES["senior"]["permissions"])
    # Duplicate name -> 400; unknown permission -> 400; bad name -> 400.
    assert client.post("/api/v1/roles", json={"name": "auditor", "permissions": []},
                       headers=admin).status_code == 400
    assert client.post("/api/v1/roles",
                       json={"name": "bad-perm", "permissions": ["nope.key"]},
                       headers=admin).status_code == 400
    assert client.post("/api/v1/roles",
                       json={"name": "Bad Name!", "permissions": []},
                       headers=admin).status_code == 400
    # Clone endpoint copies the source's permissions.
    r = client.post(f"/api/v1/roles/{auditor['id']}/clone",
                    json={"name": "auditor2"}, headers=admin)
    assert r.status_code == 201, r.text
    assert set(r.json()["permissions"]) == set(auditor["permissions"])
    auditor2_id = r.json()["id"]
    # Built-in roles cannot be deleted (400) but can be edited.
    r = client.delete(f"/api/v1/roles/{builtin['junior']['id']}", headers=admin)
    assert r.status_code == 400, r.text
    r = client.put(f"/api/v1/roles/{builtin['junior']['id']}",
                   json={"description": "Edited junior"}, headers=admin)
    assert r.status_code == 200 and r.json()["description"] == "Edited junior"
    # Assign the custom role to a user, then delete is blocked (409).
    r = client.post("/api/v1/users", json={
        "username": "rbac_auditee", "email": "auditee@example.com",
        "password": "Str0ngPass!", "role_id": auditor["id"]}, headers=admin)
    assert r.status_code == 201, r.text
    assert r.json()["role"]["name"] == "auditor"
    r = client.delete(f"/api/v1/roles/{auditor['id']}", headers=admin)
    assert r.status_code == 409, r.text
    # Unassign (back to junior) and the delete succeeds.
    uid = client.get("/api/v1/users", headers=admin).json()
    auditee = [u for u in uid if u["username"] == "rbac_auditee"][0]
    r = client.put(f"/api/v1/users/{auditee['id']}",
                   json={"role_id": builtin["junior"]["id"]}, headers=admin)
    assert r.status_code == 200 and r.json()["role"]["name"] == "junior"
    assert client.delete(f"/api/v1/roles/{auditor['id']}", headers=admin).status_code == 200
    assert client.delete(f"/api/v1/roles/{auditor2_id}", headers=admin).status_code == 200


def test_users_role_id_and_legacy_names(rbac):
    client, admin = rbac["client"], rbac["headers"]["superadmin"]
    # Legacy role names still work on create/update (translated).
    r = client.post("/api/v1/users", json={
        "username": "rbac_legacy", "email": "legacy@example.com",
        "password": "Str0ngPass!", "role": "network_admin"}, headers=admin)
    assert r.status_code == 201, r.text
    assert r.json()["role"]["name"] == "senior"
    uid = r.json()["id"]
    r = client.put(f"/api/v1/users/{uid}", json={"role": "readonly"}, headers=admin)
    assert r.status_code == 200 and r.json()["role"]["name"] == "junior"
    # Unknown role name -> 400; unknown role_id -> 400.
    assert client.put(f"/api/v1/users/{uid}", json={"role": "superuser"},
                      headers=admin).status_code == 400
    assert client.put(f"/api/v1/users/{uid}", json={"role_id": str(uuid.uuid4())},
                      headers=admin).status_code == 400
    # Default role for a new user is junior.
    r = client.post("/api/v1/users", json={
        "username": "rbac_default", "email": "default@example.com",
        "password": "Str0ngPass!"}, headers=admin)
    assert r.status_code == 201 and r.json()["role"]["name"] == "junior"


# --- 4. /auth/me + JWT freshness ---------------------------------------------

def test_auth_me_returns_role_object_and_permissions(rbac):
    client, headers = rbac["client"], rbac["headers"]
    for role, spec in BASE_ROLES.items():
        r = client.get("/api/v1/auth/me", headers=headers[role])
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["role"]["name"] == role
        assert body["role"]["id"]
        assert set(body["permissions"]) == set(spec["permissions"])
        assert body["role"]["permissions"] == spec["permissions"]


def test_jwt_freshness_role_change_applies_without_relogin(rbac):
    """Change a user's role_id in the DB; the SAME token must see the
    new permissions on the next request (permissions are DB-backed
    per request, never taken from the JWT)."""
    client, headers, admin = rbac["client"], rbac["headers"], rbac["headers"]["superadmin"]
    r = client.post("/api/v1/users", json={
        "username": "rbac_fresh", "email": "fresh@example.com",
        "password": "Str0ngPass!", "role": "junior"}, headers=admin)
    assert r.status_code == 201, r.text
    token_headers = _headers_for(client, "rbac_fresh")
    # Junior cannot list users.
    assert client.get("/api/v1/users", headers=token_headers).status_code == 403
    # Promote in the DB directly (no new login, same token).
    s = _db()
    user = s.query(User).filter(User.username == "rbac_fresh").first()
    manager = s.query(Role).filter(Role.name == "manager").first()
    user.role_id = manager.id
    s.commit()
    s.close()
    # Same token: manager can now list users, and /me shows manager.
    assert client.get("/api/v1/users", headers=token_headers).status_code == 200
    me = client.get("/api/v1/auth/me", headers=token_headers).json()
    assert me["role"]["name"] == "manager"
    assert "users.manage" in me["permissions"]
    # Demote back in the DB: the same token loses access again.
    s = _db()
    user = s.query(User).filter(User.username == "rbac_fresh").first()
    junior = s.query(Role).filter(Role.name == "junior").first()
    user.role_id = junior.id
    s.commit()
    s.close()
    assert client.get("/api/v1/users", headers=token_headers).status_code == 403


# --- 5. Migration mapping + real SQLite upgrade ------------------------------

def test_migration_map_old_role():
    mig = _load_migration()
    assert mig.revision == "000X" and mig.down_revision == "0006"  # rebased by coordinator 2026-11-28
    assert mig.map_old_role("admin") == "superadmin"
    assert mig.map_old_role("ADMIN") == "superadmin"
    assert mig.map_old_role("network_admin") == "senior"
    assert mig.map_old_role("NETWORK_ADMIN") == "senior"
    assert mig.map_old_role("readonly") == "junior"
    assert mig.map_old_role("READONLY") == "junior"
    assert mig.map_old_role("superuser") == "junior"
    assert mig.map_old_role(None) == "junior"
    assert mig.map_old_role("") == "junior"


def test_migration_upgrade_on_sqlite(tmp_path):
    """Build the OLD schema (users.role VARCHAR, no roles table),
    run the migration's upgrade() against it, and verify the seed +
    backfill + drop. Uses a throwaway SQLite file, not the app DB."""
    import uuid as uuid_mod

    from sqlalchemy import Column, MetaData, String, Table, create_engine, text
    from sqlalchemy.dialects import postgresql
    from alembic.operations import Operations
    from alembic.runtime.migration import MigrationContext

    mig = _load_migration()
    db_path = tmp_path / "mig_test.db"
    eng = create_engine(f"sqlite:///{db_path}")
    # The OLD schema as the app created it: UUID-typed id, plain
    # VARCHAR role (the pre-RBAC enum column).
    meta = MetaData()
    users_old = Table("users", meta,
                      Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
                      Column("username", String(255)),
                      Column("role", String(20)))
    meta.create_all(eng)
    with eng.begin() as conn:
        conn.execute(users_old.insert().values([
            {"id": uuid_mod.UUID("a1111111-1111-4111-8111-11111111111a"),
             "username": "old_admin", "role": "admin"},
            {"id": uuid_mod.UUID("b2222222-2222-4222-8222-22222222222b"),
             "username": "old_net", "role": "network_admin"},
            {"id": uuid_mod.UUID("c3333333-3333-4333-8333-33333333333c"),
             "username": "old_ro", "role": "readonly"},
            {"id": uuid_mod.UUID("d4444444-4444-4444-8444-44444444444d"),
             "username": "old_weird", "role": "superuser"},
            {"id": uuid_mod.UUID("e5555555-5555-4555-8555-55555555555e"),
             "username": "old_null", "role": None},
        ]))
    with eng.begin() as conn:
        ctx = MigrationContext.configure(conn)
        with Operations.context(ctx):
            mig.upgrade()
    with eng.connect() as conn:
        roles = {row[0]: row[1] for row in conn.execute(
            text("SELECT name, permissions FROM roles")).fetchall()}
        assert set(roles) == {"junior", "senior", "manager", "superadmin"}
        import json
        # The migration seeds its OWN snapshot of the role defaults
        # (BUILTIN_ROLES, duplicated in 000X on purpose — migrations
        # must never import live code). It predates the 1.10.0 engine
        # keys, so the seeded sets are the 36-key snapshot, NOT the
        # live ALL_PERMISSIONS (99 keys); migration 0027 backfills
        # the engine keys onto existing roles afterwards. Assert
        # against the snapshot the migration actually carries.
        snapshot = {name: set(perms)
                    for name, _desc, perms in mig.BUILTIN_ROLES}
        assert set(json.loads(roles["superadmin"])) == snapshot["superadmin"]
        assert set(json.loads(roles["junior"])) == snapshot["junior"]
        users = {row[0]: row[1] for row in conn.execute(text(
            "SELECT u.username, r.name FROM users u JOIN roles r ON r.id = u.role_id"))}
        assert users == {"old_admin": "superadmin", "old_net": "senior",
                         "old_ro": "junior", "old_weird": "junior",
                         "old_null": "junior"}
        cols = [row[1] for row in conn.execute(text("PRAGMA table_info(users)"))]
        assert "role" not in cols and "role_id" in cols
    # Idempotent: running upgrade() again must not fail or duplicate.
    with eng.begin() as conn:
        ctx = MigrationContext.configure(conn)
        with Operations.context(ctx):
            mig.upgrade()
    with eng.connect() as conn:
        count = conn.execute(text("SELECT COUNT(*) FROM roles")).scalar()
        assert count == 4


# --- 6. RADIUS resolve_role (new + legacy names) -----------------------------

def test_radius_resolve_role_new_and_legacy():
    assert resolve_role({"Filter-Id": ["senior"]}, {}) == "senior"
    assert resolve_role({"Filter-Id": ["superadmin"]}, {}) == "superadmin"
    assert resolve_role({"Filter-Id": ["manager"]}, {}) == "manager"
    assert resolve_role({"Filter-Id": ["junior"]}, {}) == "junior"
    # Legacy names translate wherever they appear.
    assert resolve_role({"Filter-Id": ["admin"]}, {}) == "superadmin"
    assert resolve_role({"Filter-Id": ["network_admin"]}, {}) == "senior"
    assert resolve_role({"Filter-Id": ["readonly"]}, {}) == "junior"
    assert resolve_role({"Filter-Id": ["NetAdmins"]},
                        {"NetAdmins": "network_admin"}) == "senior"
    assert resolve_role({"Filter-Id": ["Admins"]}, {"Admins": "admin"}) == "superadmin"
    # Custom role names map directly when they are valid roles.
    assert resolve_role({"Filter-Id": ["auditor"]}, {},
                        valid_roles={"auditor", "junior"}) == "auditor"
    assert resolve_role({"Filter-Id": ["auditor"]}, {}) == "junior"
    # Filter-Id wins over Class; unknown / missing defaults to junior.
    assert resolve_role({"Filter-Id": ["senior"], "Class": ["junior"]}, {}) == "senior"
    assert resolve_role({"Filter-Id": [], "Class": ["manager"]}, {}) == "manager"
    assert resolve_role({"Filter-Id": ["Nope"]}, {}) == "junior"
    assert resolve_role({}, {}) == "junior"
    # LEGACY_ROLE_MAP is the single source of the translation.
    assert LEGACY_ROLE_MAP == {"admin": "superadmin",
                               "network_admin": "senior",
                               "readonly": "junior"}


def test_delete_user_with_history_unlinks_instead_of_500(rbac):
    """Deleting a user who has logged in and created things must not
    500 on a ForeignKeyViolation (found live 2026-11-28 during RBAC
    verification: DELETE /users/{id} raised IntegrityError on
    audit_logs_user_id_fkey). History rows are kept with the user
    reference cleared."""
    client, headers = rbac["client"], rbac["headers"]
    r = client.post("/api/v1/users", json={
        "username": "rbac_delete_me", "email": "rbac_delete_me@example.com",
        "password": "Str0ngPass!", "role": "junior"}, headers=headers["superadmin"])
    assert r.status_code == 201, r.text
    uid = r.json()["id"]
    _headers_for(client, "rbac_delete_me")  # login -> audit rows
    s = _db()
    scan = Scan(scan_type="quick", targets=["127.0.0.1"],
                status=ScanStatus.COMPLETED, created_by=uuid.UUID(uid))
    s.add(scan)
    s.commit()
    scan_id = scan.id
    s.close()
    r = client.delete(f"/api/v1/users/{uid}", headers=headers["superadmin"])
    assert r.status_code == 200, r.text
    s = _db()
    assert s.query(User).filter(User.id == uuid.UUID(uid)).first() is None
    kept = s.query(Scan).filter(Scan.id == scan_id).first()
    assert kept is not None and kept.created_by is None
    s.close()
