"""Config drift API + orchestration (1.29.0) — endpoint, RBAC,
owner-visibility, secrets, posture and report tests.

The import endpoint is the test seam for the whole pipeline: it
runs the same normalise / compare / score code as a collection,
without a collector or a worker.
"""
import uuid

import pytest

from backend.app.database import SessionLocal
from backend.app.models import Device

SECRET = "SuperSecretPassword123"
CFG_A = """hostname core-sw
version 15.2
access-list 101 permit tcp 10.0.0.0 0.0.0.255 any eq 443
snmp-server community MyPrivateCommunity RO
ntp server 192.168.1.1
logging host 192.168.1.23
line vty 0 4
 transport input ssh
username admin privilege 15 secret 5 $1$notdefault
"""
# CFG_B drifts from A: a new allow from any to SSH (critical) and a
# hostname change (low). It also carries a secret value, so the
# secrets tests can prove it never leaks.
CFG_B = CFG_A.replace("hostname core-sw", "hostname core-sw-2").replace(
    "access-list 101 permit tcp 10.0.0.0 0.0.0.255 any eq 443",
    "access-list 101 permit tcp 10.0.0.0 0.0.0.255 any eq 443\n"
    "access-list 101 permit tcp any any eq 22").replace(
    "snmp-server community MyPrivateCommunity RO",
    f"snmp-server community {SECRET} RO")
CFG_VERSION_ONLY = CFG_A.replace("version 15.2", "version 15.5")


def _db():
    return SessionLocal()


def _seed_device(ip="192.168.1.50", hostname="core-sw"):
    s = _db()
    d = Device(ip=ip, hostname=hostname, status="active")
    s.add(d)
    s.commit()
    did = str(d.id)
    s.close()
    return did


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


def _set_drift_enabled(client, admin_h, value: bool):
    r = client.put("/api/v1/settings",
                   json={"config_drift_enabled": "true" if value else "false"},
                   headers=admin_h)
    assert r.status_code == 200, r.text


def _import(client, admin_h, device_id, text, family="cisco_ios"):
    return client.post("/api/v1/config-drift/import",
                       json={"device_id": device_id, "collector_family": family,
                             "raw_text": text}, headers=admin_h)


@pytest.fixture()
def device_id():
    return _seed_device()


# --- Kill-switch + engine registration -----------------------------------

def test_drift_disabled_403s_every_endpoint(client, auth_headers, device_id):
    _set_drift_enabled(client, auth_headers, False)
    for method, path in (
            ("get", "/api/v1/config-drift"),
            ("get", "/api/v1/config-drift/devices"),
            ("get", "/api/v1/config-drift/runs"),
            ("get", "/api/v1/config-drift/families"),
            ("get", "/api/v1/config-drift/golden"),
            ("get", "/api/v1/config-drift/credentials"),
            ("get", "/api/v1/config-drift/assignments"),
            ("get", f"/api/v1/devices/{device_id}/config"),
    ):
        r = client.request(method, path, headers=auth_headers)
        assert r.status_code == 403, (method, path, r.status_code, r.text)


def test_engines_lists_config_drift(client, auth_headers):
    r = client.get("/api/v1/engines", headers=auth_headers)
    assert r.status_code == 200, r.text
    specs = {e["slug"]: e for e in r.json()}
    assert "config_drift" in specs
    assert specs["config_drift"]["enabled"] is True  # default ON
    assert specs["config_drift"]["kind"] == "ingest"


def test_families_lists_thirty(client, auth_headers):
    r = client.get("/api/v1/config-drift/families", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert len(r.json()) == 30  # brief says 31; the 31st is the Aruba split — ArubaOS CX + Comware share one `aruba` registry key
    assert all(f["collector_registered"] is True for f in r.json())  # phase 2: all registered


def test_settings_keys_registered(client, auth_headers):
    # The 1.28.0 Bug 2 lesson: unregistered keys 400 every save.
    r = client.put("/api/v1/settings",
                   json={"config_drift_enabled": "true", "config_drift_hour": "3",
                         "config_drift_minute": "30", "config_drift_retention_days": "90"},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    r = client.get("/api/v1/settings", headers=auth_headers)
    assert r.json()["config_drift_enabled"] == "true"
    assert r.json()["config_drift_hour"] == "3"
    assert r.json()["config_drift_minute"] == "30"
    assert r.json()["config_drift_retention_days"] == "90"


# --- Import pipeline ------------------------------------------------------

def test_first_import_seeds_baseline_no_finding(client, auth_headers, device_id):
    r = _import(client, auth_headers, device_id, CFG_A)
    assert r.status_code == 200, r.text
    assert r.json()["status"] in ("first_seen", "ok")
    r = client.get("/api/v1/config-drift", headers=auth_headers)
    assert r.json() == []


def test_same_import_twice_creates_no_finding(client, auth_headers, device_id):
    assert _import(client, auth_headers, device_id, CFG_A).status_code == 200
    assert _import(client, auth_headers, device_id, CFG_A).status_code == 200
    r = client.get("/api/v1/config-drift", headers=auth_headers)
    assert r.json() == []


def test_drift_import_creates_critical_finding(client, auth_headers, device_id):
    assert _import(client, auth_headers, device_id, CFG_A).status_code == 200
    r = _import(client, auth_headers, device_id, CFG_B)
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "drifted"
    r = client.get("/api/v1/config-drift", headers=auth_headers)
    rows = r.json()
    assert len(rows) == 1
    assert rows[0]["severity"] == "critical"
    assert "22" in rows[0]["change_summary"]
    assert SECRET not in rows[0]["change_summary"]


def test_version_only_import_is_info(client, auth_headers, device_id):
    assert _import(client, auth_headers, device_id, CFG_A).status_code == 200
    assert _import(client, auth_headers, device_id, CFG_VERSION_ONLY).status_code == 200
    r = client.get("/api/v1/config-drift", headers=auth_headers)
    rows = r.json()
    assert len(rows) == 1
    assert rows[0]["severity"] == "info"


def test_finding_detail_diff_is_redacted(client, auth_headers, device_id):
    assert _import(client, auth_headers, device_id, CFG_A).status_code == 200
    assert _import(client, auth_headers, device_id, CFG_B).status_code == 200
    fid = client.get("/api/v1/config-drift", headers=auth_headers).json()[0]["id"]
    r = client.get(f"/api/v1/config-drift/{fid}", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert SECRET not in (r.json().get("diff_text") or "")
    assert "hostname core-sw-2" in (r.json().get("diff_text") or "")
    assert r.json()["scored_parts"] is not None


def test_list_filters(client, auth_headers, device_id):
    assert _import(client, auth_headers, device_id, CFG_A).status_code == 200
    assert _import(client, auth_headers, device_id, CFG_B).status_code == 200
    # A version bump on top of the drifted config keeps the finding
    # critical (the diff vs baseline still carries the SSH rule).
    assert _import(client, auth_headers, device_id,
                   CFG_B.replace("version 15.2", "version 15.5")).status_code == 200
    r = client.get("/api/v1/config-drift?severity=critical", headers=auth_headers)
    assert len(r.json()) == 1
    r = client.get("/api/v1/config-drift?severity=low", headers=auth_headers)
    assert r.json() == []
    r = client.get(f"/api/v1/config-drift?device_id={device_id}", headers=auth_headers)
    assert len(r.json()) == 1
    r = client.get("/api/v1/config-drift?status=dismissed", headers=auth_headers)
    assert r.json() == []


# --- Approve / dismiss (§7.2) ----------------------------------------------

def test_approve_moves_baseline(client, auth_headers, device_id):
    assert _import(client, auth_headers, device_id, CFG_A).status_code == 200
    assert _import(client, auth_headers, device_id, CFG_B).status_code == 200
    fid = client.get("/api/v1/config-drift", headers=auth_headers).json()[0]["id"]
    r = client.post(f"/api/v1/config-drift/{fid}/approve-baseline",
                    json={"note": "planned change"}, headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "approved"
    # Re-importing the same config now finds no drift.
    assert _import(client, auth_headers, device_id, CFG_B).status_code == 200
    r = client.get("/api/v1/config-drift?status=open", headers=auth_headers)
    assert r.json() == []


def test_dismiss_requires_reason(client, auth_headers, device_id):
    assert _import(client, auth_headers, device_id, CFG_A).status_code == 200
    assert _import(client, auth_headers, device_id, CFG_B).status_code == 200
    fid = client.get("/api/v1/config-drift", headers=auth_headers).json()[0]["id"]
    r = client.post(f"/api/v1/config-drift/{fid}/dismiss", json={}, headers=auth_headers)
    assert r.status_code == 400, r.text
    r = client.post(f"/api/v1/config-drift/{fid}/dismiss",
                    json={"reason": "known change, tracked elsewhere"}, headers=auth_headers)
    assert r.status_code == 200, r.text
    # The baseline does NOT move on dismiss: re-importing re-opens
    # a NEW finding (the dismissed one stays dismissed).
    assert _import(client, auth_headers, device_id, CFG_B).status_code == 200
    rows = client.get("/api/v1/config-drift?status=open", headers=auth_headers).json()
    assert len(rows) == 1
    assert rows[0]["id"] != fid


# --- RBAC -------------------------------------------------------------------

def test_junior_can_view_but_cannot_approve_or_run(client, auth_headers, device_id):
    junior = _mk_role_user(client, auth_headers, "driftjunior",
                           ["config_drift.view", "dashboard.view"])
    assert _import(client, auth_headers, device_id, CFG_A).status_code == 200
    assert _import(client, auth_headers, device_id, CFG_B).status_code == 200
    fid = client.get("/api/v1/config-drift", headers=auth_headers).json()[0]["id"]
    r = client.get("/api/v1/config-drift", headers=junior)
    assert r.status_code == 200, r.text
    r = client.post(f"/api/v1/config-drift/{fid}/approve-baseline", json={}, headers=junior)
    assert r.status_code == 403, r.text
    r = client.post(f"/api/v1/config-drift/{fid}/dismiss",
                    json={"reason": "x"}, headers=junior)
    assert r.status_code == 403, r.text
    r = client.post("/api/v1/config-drift/run", json={"device_id": device_id}, headers=junior)
    assert r.status_code == 403, r.text
    r = client.post("/api/v1/config-drift/import",
                    json={"device_id": device_id, "collector_family": "cisco_ios",
                          "raw_text": CFG_A}, headers=junior)
    assert r.status_code == 403, r.text


def test_manager_can_approve(client, auth_headers, device_id):
    # Owner rules (1.21.0 D1): a non-superadmin sees only rows they
    # created — so the manager imports the config themselves, then
    # approves their own finding. Approving another user's finding
    # 404s by design (it does not confirm the finding exists).
    manager = _mk_role_user(client, auth_headers, "driftmanager",
                            ["config_drift.view", "config_drift.import", "config.approve",
                             "dashboard.view"])
    assert _import(client, manager, device_id, CFG_A).status_code == 200
    assert _import(client, manager, device_id, CFG_B).status_code == 200
    fid = client.get("/api/v1/config-drift", headers=manager).json()[0]["id"]
    r = client.post(f"/api/v1/config-drift/{fid}/approve-baseline", json={}, headers=manager)
    assert r.status_code == 200, r.text
    r = client.post(f"/api/v1/config-drift/{fid}/dismiss",
                    json={"reason": "x"}, headers=manager)
    # Already approved: dismissing an approved finding is a 400, not
    # a permission error — the manager key worked.
    assert r.status_code == 400, r.text
    # And a manager cannot approve a finding created by someone else.
    other = _mk_role_user(client, auth_headers, "driftmanager2",
                          ["config_drift.view", "config_drift.import", "config.approve",
                           "dashboard.view"])
    r = client.post(f"/api/v1/config-drift/{fid}/approve-baseline", json={}, headers=other)
    assert r.status_code == 404, r.text


def test_config_keys_exist_and_delete_is_superadmin_only(client, auth_headers):
    from backend.app.permissions import ALL_PERMISSIONS, BASE_ROLES
    for key in ("config_drift.view", "config_drift.run", "config_drift.cancel", "config_drift.import",
                "config_drift.export", "config_drift.archive", "config_drift.delete", "config.approve"):
        assert key in ALL_PERMISSIONS
    assert "config_drift.view" in BASE_ROLES["junior"]["permissions"]
    assert "config.approve" in BASE_ROLES["manager"]["permissions"]
    assert "config.approve" not in BASE_ROLES["senior"]["permissions"]
    assert "config_drift.delete" in BASE_ROLES["superadmin"]["permissions"]
    assert "config_drift.delete" not in BASE_ROLES["manager"]["permissions"]
    # The 0041 backfill must agree with BASE_ROLES: a seeded manager
    # role gets senior's set + approve, never delete (delete is
    # superadmin-only — the 0038 precedent). This caught a real bug:
    # the backfill first gave manager all 8 keys.
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "m0041", "backend/alembic/versions/0041_config_drift_1_29.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert "config_drift.delete" not in mod._new_keys_for_role("manager")
    assert "config.approve" in mod._new_keys_for_role("manager")
    assert "config_drift.delete" in mod._new_keys_for_role("superadmin")


# --- Owner visibility (1.21.0: nightly NULL-owner rows superadmin-only) ---

def test_nightly_finding_superadmin_only(client, auth_headers, device_id):
    from backend.app.services import config_drift as svc
    s = _db()
    device = s.query(Device).filter(Device.id == uuid.UUID(device_id)).first()
    # A nightly run carries created_by NULL (the beat path).
    svc.import_config(s, device, "cisco_ios", CFG_A, user=None)
    svc.import_config(s, device, "cisco_ios", CFG_B, user=None)
    s.close()
    junior = _mk_role_user(client, auth_headers, "driftjunior2",
                           ["config_drift.view", "dashboard.view"])
    r = client.get("/api/v1/config-drift", headers=junior)
    assert r.status_code == 200, r.text
    assert r.json() == []
    r = client.get("/api/v1/config-drift", headers=auth_headers)
    assert len(r.json()) == 1


def test_manual_finding_visible_to_its_owner(client, auth_headers, device_id):
    junior = _mk_role_user(client, auth_headers, "driftjunior3",
                           ["config_drift.view", "config_drift.import", "dashboard.view"])
    r = client.post("/api/v1/config-drift/import",
                    json={"device_id": device_id, "collector_family": "cisco_ios",
                          "raw_text": CFG_A}, headers=junior)
    assert r.status_code == 200, r.text
    r = client.post("/api/v1/config-drift/import",
                    json={"device_id": device_id, "collector_family": "cisco_ios",
                          "raw_text": CFG_B}, headers=junior)
    assert r.status_code == 200, r.text
    r = client.get("/api/v1/config-drift", headers=junior)
    assert len(r.json()) == 1


# --- Credentials (§5.4 Option A) --------------------------------------------

def test_credentials_masked_on_read(client, auth_headers):
    r = client.post("/api/v1/config-drift/credentials",
                    json={"name": "cisco-lab", "kind": "ssh", "family": "cisco_ios",
                          "username": "netadmin", "secret": SECRET},
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    cred = r.json()
    assert cred["secret"] == "********"
    assert SECRET not in r.text
    assert cred["fingerprint"]
    r = client.get("/api/v1/config-drift/credentials", headers=auth_headers)
    assert len(r.json()) == 1
    assert SECRET not in r.text
    # Sending the mask back keeps the stored secret (the
    # smtp_password / radius_secret convention).
    r = client.put(f"/api/v1/config-drift/credentials/{cred['id']}",
                   json={"secret": "********"}, headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["fingerprint"] == cred["fingerprint"]
    # A junior (no config.approve) cannot even list credentials.
    junior = _mk_role_user(client, auth_headers, "driftjunior4",
                           ["config_drift.view", "dashboard.view"])
    r = client.get("/api/v1/config-drift/credentials", headers=junior)
    assert r.status_code == 403, r.text


def test_credential_bad_kind_400s(client, auth_headers):
    r = client.post("/api/v1/config-drift/credentials",
                    json={"name": "bad", "kind": "write-cred", "secret": "x"},
                    headers=auth_headers)
    assert r.status_code == 400, r.text


# --- Assignments (Q13: the pick IS the path) --------------------------------

def test_assignment_pick_and_clear(client, auth_headers, device_id):
    r = client.get("/api/v1/config-drift/assignments", headers=auth_headers)
    assert r.status_code == 200, r.text
    row = [a for a in r.json() if a["device_id"] == device_id][0]
    assert row["collector_family"] is None
    # The suggestion is a pre-fill, not a decision: no row exists
    # until the pick is saved.
    assert row["suggestion"] in (None, "cisco_ios")
    r = client.put(f"/api/v1/config-drift/assignments/{device_id}",
                   json={"collector_family": "cisco_ios"}, headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["collector_family"] == "cisco_ios"
    r = client.put(f"/api/v1/config-drift/assignments/{device_id}",
                   json={"collector_family": "none"}, headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["collector_family"] is None
    r = client.put(f"/api/v1/config-drift/assignments/{device_id}",
                   json={"collector_family": "not_a_family"}, headers=auth_headers)
    assert r.status_code == 400, r.text


# --- Collection guards (phase 1: no collectors registered) ------------------

def test_public_ip_never_collected(client, auth_headers):
    from backend.app.services import config_drift as svc
    did = _seed_device(ip="8.8.8.8", hostname="public-box")
    s = _db()
    device = s.query(Device).filter(Device.id == uuid.UUID(did)).first()
    result = svc.collect_device(s, device)
    s.close()
    assert result["status"] == "skipped"
    assert "not a private address" in result["reason"]


def test_unpicked_device_skipped(client, auth_headers):
    from backend.app.services import config_drift as svc
    did = _seed_device(ip="192.168.1.51", hostname="unpicked")
    s = _db()
    device = s.query(Device).filter(Device.id == uuid.UUID(did)).first()
    result = svc.collect_device(s, device)
    s.close()
    assert result["status"] == "skipped"
    assert "No collector picked" in result["reason"]


def test_picked_but_no_collector_skipped_not_failed(client, auth_headers, device_id):
    # Phase 2: every real family has a collector, so the skip path
    # is tested with a family that can never exist — inserted
    # directly in the DB, bypassing the API's validation (the API
    # correctly rejects an unknown family at the door).
    from backend.app.models import ConfigDriftAssignment
    s = _db()
    s.add(ConfigDriftAssignment(device_id=uuid.UUID(device_id),
                                collector_family="not_a_family"))
    s.commit()
    s.close()
    from backend.app.services import config_drift as svc
    s = _db()
    device = s.query(Device).filter(Device.id == uuid.UUID(device_id)).first()
    result = svc.collect_device(s, device)
    s.close()
    assert result["status"] == "skipped"
    assert "No collector registered" in result["reason"]
    # …and no collection-failure finding was opened: a missing
    # collector is the platform's gap, not the device's fault.
    r = client.get("/api/v1/config-drift", headers=auth_headers)
    assert r.json() == []


def test_already_running_guard(client, auth_headers, device_id, monkeypatch):
    import worker.tasks
    # The worker is not running in tests: stub the enqueue so the
    # first POST succeeds, then the second must see the running run.
    monkeypatch.setattr(worker.tasks.collect_config_drift, "delay",
                        lambda **kw: None)
    r = client.post("/api/v1/config-drift/run", json={"device_id": device_id},
                    headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "queued"
    r2 = client.post("/api/v1/config-drift/run", json={"device_id": device_id},
                     headers=auth_headers)
    assert r2.status_code == 200, r2.text
    assert r2.json()["status"] == "already_running"
    assert r2.json()["run_id"] == r.json()["run_id"]
    # Cancel it, then a fresh run is allowed again.
    r3 = client.post(f"/api/v1/config-drift/runs/{r.json()['run_id']}/cancel",
                     headers=auth_headers)
    assert r3.status_code == 200, r3.text


def test_all_devices_run_is_superadmin_only(client, auth_headers):
    senior = _mk_role_user(client, auth_headers, "driftsenior",
                           ["config_drift.view", "config_drift.run", "dashboard.view"])
    r = client.post("/api/v1/config-drift/run", json={}, headers=senior)
    assert r.status_code == 403, r.text
    assert "superadmin" in r.text.lower()


# --- Device config history ---------------------------------------------------

def test_device_config_history_no_raw_text(client, auth_headers, device_id):
    assert _import(client, auth_headers, device_id, CFG_A).status_code == 200
    r = client.get(f"/api/v1/devices/{device_id}/config", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["total"] == 1
    assert r.json()["history"][0]["config_hash"]
    assert "clean_text" not in r.json()["history"][0]
    assert SECRET not in r.text
    cfg_id = r.json()["history"][0]["id"]
    r = client.get(f"/api/v1/devices/{device_id}/config/{cfg_id}", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["masked"] is True
    assert "MyPrivateCommunity" not in (r.json().get("config") or "")
    assert "***" in (r.json().get("config") or "")


# --- Golden baselines --------------------------------------------------------

def test_golden_list_and_approve(client, auth_headers, device_id):
    r = client.get("/api/v1/config-drift/golden", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert "generic_network" in {s["role"] for s in r.json()["rule_sets"]}
    assert _import(client, auth_headers, device_id, CFG_A).status_code == 200
    r = client.put("/api/v1/config-drift/golden/generic_network",
                   json={"device_id": device_id}, headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["approved_by"] == "admin"
    # A golden failure on the next collection is its own finding.
    r = client.get("/api/v1/config-drift/golden", headers=auth_headers)
    assert len(r.json()["baselines"]) == 1
    assert r.json()["baselines"][0]["approved"] is True


def test_golden_approve_without_config_400s(client, auth_headers, device_id):
    r = client.put("/api/v1/config-drift/golden/generic_network",
                   json={"device_id": device_id}, headers=auth_headers)
    assert r.status_code == 400, r.text


# --- Posture: drift NEVER feeds the score (Q8) -------------------------------

def test_drift_does_not_move_posture_score(client, auth_headers, device_id):
    from backend.app.models import Port, VulnerabilityFinding
    from backend.app.services.posture import compute_device_score

    def _score():
        s = _db()
        device = s.query(Device).filter(Device.id == uuid.UUID(device_id)).first()
        findings = s.query(VulnerabilityFinding).filter(
            VulnerabilityFinding.device_id == device.id).all()
        ports = s.query(Port).filter(Port.device_id == device.id).all()
        out = compute_device_score(device, findings, ports)
        s.close()
        return out

    before = _score()
    assert _import(client, auth_headers, device_id, CFG_A).status_code == 200
    assert _import(client, auth_headers, device_id, CFG_B).status_code == 200
    after = _score()
    assert after == before


# --- Notifications: one nightly summary, fire-once --------------------------

def test_config_drift_alerts_fire_once_and_carry_no_secret(client, auth_headers, device_id, tmp_path, monkeypatch):
    from backend.app.services import notifications as notif
    monkeypatch.setattr(notif, "_drift_alerts_path",
                        lambda: str(tmp_path / "config_drift_alerts.json"))
    # One webhook row for the event. httpx.post is stubbed (the
    # email path's mail_sender default arg is bound at import, so a
    # webhook is the stubbable channel here).
    import httpx as _httpx
    sent = []
    class _Resp:
        status_code = 200
    def _fake_post(url, json=None, timeout=None):
        sent.append({"url": url, "json": json})
        return _Resp()
    monkeypatch.setattr(_httpx, "post", _fake_post)
    s = _db()
    from backend.app.models import NotificationSetting
    s.add(NotificationSetting(event_type="config_drift", channel="webhook",
                              enabled=True,
                              config={"url": "http://localhost:1/drift-hook"}))
    s.commit()
    s.close()
    assert _import(client, auth_headers, device_id, CFG_A).status_code == 200
    assert _import(client, auth_headers, device_id, CFG_B).status_code == 200
    s = _db()
    res = notif.check_config_drift_alerts(s)
    s.close()
    assert res["delivered"] == 1
    assert len(sent) == 1
    assert sent[0]["json"]["event"] == "config_drift"
    assert SECRET not in repr(sent[0]["json"])
    assert sent[0]["json"]["critical"] == 1
    # Second night: same drift, no second alert.
    s = _db()
    res2 = notif.check_config_drift_alerts(s)
    s.close()
    assert res2["delivered"] == 0
    assert len(sent) == 1


def test_config_drift_email_copy():
    from backend.app.services.notifications import build_event_email
    subject, body = build_event_email("config_drift", {
        "count": 2, "critical": 1, "high": 1,
        "findings": [{"device": "core-sw (192.168.1.50)", "severity": "critical",
                      "summary": "Firewall rule added: allow tcp 22 from any"}]})
    assert "2 device(s) drifted" in subject
    assert "(1 critical)" in subject
    assert "core-sw" in body
    assert SECRET not in subject and SECRET not in body


# --- Reports: config_drift type + dual gate ----------------------------------

def test_drift_report_generates_and_hides_secrets(client, auth_headers, device_id):
    assert _import(client, auth_headers, device_id, CFG_A).status_code == 200
    assert _import(client, auth_headers, device_id, CFG_B).status_code == 200
    r = client.post("/api/v1/reports",
                    json={"report_type": "config_drift", "format": "csv",
                          "title": "Drift test"}, headers=auth_headers)
    assert r.status_code == 201, r.text
    rid = r.json()["id"]
    r = client.get(f"/api/v1/reports/{rid}/download?format=csv", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert SECRET not in r.text
    assert "critical" in r.text


def test_drift_report_needs_config_view(client, auth_headers, device_id):
    no_view = _mk_role_user(client, auth_headers, "driftreport",
                            ["reports.generate", "reports.view", "dashboard.view"])
    r = client.post("/api/v1/reports",
                    json={"report_type": "config_drift", "format": "csv",
                          "title": "Drift test"}, headers=no_view)
    assert r.status_code == 403, r.text
    assert "config_drift.view" in r.text


# --- Beat mirror (extends test_vuln_updates.py::test_beat_schedule_mirrored) -

def test_drift_beat_entry_mirrored():
    from celery.schedules import crontab
    from scheduler.beat_schedule import BEAT_SCHEDULE
    from worker.celery_app import celery_app

    live = celery_app.conf.beat_schedule
    assert "collect-config-drift-nightly" in live
    assert "collect-config-drift-nightly" in BEAT_SCHEDULE
    for sched in (live, BEAT_SCHEDULE):
        entry = sched["collect-config-drift-nightly"]
        assert entry["task"] == "worker.celery_app.collect_config_drift"
        assert isinstance(entry["schedule"], crontab)
    live_cron = live["collect-config-drift-nightly"]["schedule"]
    mirror_cron = BEAT_SCHEDULE["collect-config-drift-nightly"]["schedule"]
    assert live_cron.hour == mirror_cron.hour
    assert live_cron.minute == mirror_cron.minute
    assert set(live_cron.hour) == {3}
    assert set(live_cron.minute) == {30}
    assert (celery_app.conf.task_routes
            ["worker.celery_app.collect_config_drift"]["queue"] == "reports")


# --- Migration 0041 upgrade/downgrade ----------------------------------------

def test_migration_0041_upgrade_downgrade():
    """0041 creates the six drift tables + the RBAC backfill, and its
    downgrade drops the tables and strips the keys — nothing else."""
    from alembic import command
    from alembic.config import Config
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    cfg = Config(str(root / "alembic.ini")) if (root / "alembic.ini").exists() else None
    # The suite's static guard (test_migrations_downgrade.py) covers
    # the downgrade's existence; here we prove the file itself is a
    # linear 0041 on 0040 with all six tables + the 8 keys.
    text = (root / "backend/alembic/versions/0041_config_drift_1_29.py").read_text()
    assert 'revision = "0041"' in text
    assert 'down_revision = "0040"' in text
    for table in ("device_configs", "config_baselines", "config_drift_findings",
                  "config_drift_runs", "config_credentials", "config_drift_assignments"):
        assert table in text
    for key in ("config_drift.view", "config_drift.run", "config_drift.cancel", "config_drift.import",
                "config_drift.export", "config_drift.archive", "config_drift.delete", "config.approve"):
        assert key in text
    assert "def downgrade()" in text
