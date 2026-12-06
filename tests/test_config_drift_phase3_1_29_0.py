"""Config drift phase 3 (1.29.0) — audit surfaces: topology drift
signal, global-search drift kind, inventory drift filter + grouping.

Also covers the phase-1 owner-scope gap fixed here: GET
/config-drift/devices open_counts are owner-scoped (Q11), like the
findings list. Nightly findings (created_by NULL) are superadmin-only
everywhere — topology, search, inventory filter/groups, devices list.
"""
import uuid

from backend.app.database import SessionLocal
from backend.app.models import ConfigDriftFinding, Device, User


def _db():
    return SessionLocal()


def _seed_device(ip, hostname=None):
    s = _db()
    d = Device(ip=ip, hostname=hostname, status="active")
    s.add(d)
    s.commit()
    did = d.id
    s.close()
    return did


def _seed_finding(device_id, severity, summary, created_by=None, status="open"):
    s = _db()
    f = ConfigDriftFinding(device_id=device_id, severity=severity,
                           change_summary=summary, status=status,
                           created_by=created_by)
    s.add(f)
    s.commit()
    fid = f.id
    s.close()
    return fid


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
    s = _db()
    uid = s.query(User).filter(User.username == f"u_{name}").first().id
    s.close()
    return _login(client, f"u_{name}"), uid


def _nodes(client, headers):
    r = client.get("/api/v1/topology", headers=headers)
    assert r.status_code == 200, r.text
    return {n["ip"]: n for n in r.json()["nodes"]}


def _seed_three():
    """A critical device, a medium device, a clean device."""
    a = _seed_device("192.168.1.50", "core-sw")
    b = _seed_device("192.168.1.51", "edge-sw")
    c = _seed_device("192.168.1.52", "clean-host")
    _seed_finding(a, "critical", "Firewall rule added: allow any to SSH")
    _seed_finding(a, "high", "New admin user created")
    _seed_finding(a, "critical", "Old approved change", status="approved")
    _seed_finding(b, "medium", "VLAN moved to another port")
    return a, b, c


# --- Topology ------------------------------------------------------------

def test_topology_carries_drift_open_and_worst(client, auth_headers):
    a, b, c = _seed_three()
    nodes = _nodes(client, auth_headers)
    assert nodes["192.168.1.50"]["drift_open"] == 2
    assert nodes["192.168.1.50"]["drift_worst"] == "critical"
    assert nodes["192.168.1.51"]["drift_open"] == 1
    assert nodes["192.168.1.51"]["drift_worst"] == "medium"
    assert nodes["192.168.1.52"]["drift_open"] == 0
    assert nodes["192.168.1.52"]["drift_worst"] is None
    # Q8: drift never feeds the posture score — the drifted device
    # scores exactly like the clean device (same ports, no vuln
    # findings on either).
    assert nodes["192.168.1.50"]["score"] == nodes["192.168.1.52"]["score"]


def test_topology_omits_drift_without_perm(client, auth_headers):
    _seed_three()
    headers, _uid = _mk_role_user(client, auth_headers, "invonly",
                                  ["inventory.view"])
    nodes = _nodes(client, headers)
    for n in nodes.values():
        assert "drift_open" not in n
        assert "drift_worst" not in n


def test_topology_junior_sees_only_own_drift(client, auth_headers):
    a, _b, _c = _seed_three()
    headers, uid = _mk_role_user(client, auth_headers, "driftjunior",
                                 ["inventory.view", "config_drift.view"])
    # The nightly findings above are invisible to the junior; one
    # finding of their own is visible.
    _seed_finding(a, "low", "Junior's own low drift", created_by=uid)
    nodes = _nodes(client, headers)
    assert nodes["192.168.1.50"]["drift_open"] == 1
    assert nodes["192.168.1.50"]["drift_worst"] == "low"
    assert nodes["192.168.1.51"]["drift_open"] == 0
    assert nodes["192.168.1.51"]["drift_worst"] is None


# --- Global search -------------------------------------------------------

def test_search_drift_findings_kind(client, auth_headers):
    a, _b, _c = _seed_three()
    r = client.get("/api/v1/search", params={"q": "Firewall rule"},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    groups = {g["kind"]: g for g in r.json()["groups"]}
    assert "drift_finding" in groups
    g = groups["drift_finding"]
    assert g["label"] == "Config drift"
    assert g["total"] == 1
    res = g["results"][0]
    assert res["title"] == "Firewall rule added: allow any to SSH"
    assert "core-sw" in res["subtitle"] and "critical" in res["subtitle"]
    assert res["to"] == f"/config-drift?device={a}"
    # Kind order: drift is last, after the original six.
    kinds = [g["kind"] for g in r.json()["groups"]]
    assert kinds.index("drift_finding") == len(kinds) - 1


def test_search_drift_no_match_no_group(client, auth_headers):
    _seed_three()
    r = client.get("/api/v1/search", params={"q": "zzzznotreal"},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json() == {"query": "zzzznotreal", "groups": []}


def test_search_drift_findings_owner_scoped(client, auth_headers):
    a, _b, _c = _seed_three()
    headers, uid = _mk_role_user(client, auth_headers, "searchjunior",
                                 ["inventory.view", "findings.view",
                                  "config_drift.view"])
    # Nightly findings are hidden from the junior …
    r = client.get("/api/v1/search", params={"q": "Firewall rule"},
                   headers=headers)
    assert r.status_code == 200, r.text
    assert "drift_finding" not in {g["kind"] for g in r.json()["groups"]}
    # … their own finding is visible.
    _seed_finding(a, "high", "Junior firewall rule note", created_by=uid)
    r = client.get("/api/v1/search", params={"q": "Junior firewall"},
                   headers=headers)
    assert r.status_code == 200, r.text
    groups = {g["kind"]: g for g in r.json()["groups"]}
    assert groups["drift_finding"]["total"] == 1


def test_search_drift_hidden_without_perm(client, auth_headers):
    _seed_three()
    headers, _uid = _mk_role_user(client, auth_headers, "noperm",
                                  ["inventory.view", "findings.view"])
    r = client.get("/api/v1/search", params={"q": "Firewall rule"},
                   headers=headers)
    assert r.status_code == 200, r.text
    assert "drift_finding" not in {g["kind"] for g in r.json()["groups"]}


# --- Inventory filter + grouping -----------------------------------------

def test_inventory_drift_state_filter(client, auth_headers):
    _seed_three()
    r = client.get("/api/v1/devices", params={"drift_state": "critical"},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    assert [d["ip"] for d in r.json()] == ["192.168.1.50"]
    assert r.headers["X-Total-Count"] == "1"
    r = client.get("/api/v1/devices", params={"drift_state": "medium"},
                   headers=auth_headers)
    assert [d["ip"] for d in r.json()] == ["192.168.1.51"]
    r = client.get("/api/v1/devices", params={"drift_state": "none"},
                   headers=auth_headers)
    assert [d["ip"] for d in r.json()] == ["192.168.1.52"]
    r = client.get("/api/v1/devices", params={"drift_state": "bogus"},
                   headers=auth_headers)
    assert r.status_code == 400


def test_inventory_drift_state_filter_owner_scoped(client, auth_headers):
    a, _b, _c = _seed_three()
    headers, uid = _mk_role_user(client, auth_headers, "invjunior",
                                 ["inventory.view", "config_drift.view"])
    # Nightly critical is invisible: the filter finds nothing …
    r = client.get("/api/v1/devices", params={"drift_state": "critical"},
                   headers=headers)
    assert r.status_code == 200, r.text
    assert r.json() == []
    # … until the junior has a finding of their own.
    _seed_finding(a, "high", "Junior high drift", created_by=uid)
    r = client.get("/api/v1/devices", params={"drift_state": "high"},
                   headers=headers)
    assert [d["ip"] for d in r.json()] == ["192.168.1.50"]


def test_inventory_group_by_drift(client, auth_headers):
    _seed_three()
    r = client.get("/api/v1/devices/groups",
                   params={"group_by": "drift"}, headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["total"] == 3
    by_key = {g["key"]: g for g in body["groups"]}
    assert by_key["critical"]["count"] == 1
    assert by_key["critical"]["label"] == "Critical drift"
    assert by_key["medium"]["count"] == 1
    assert by_key["medium"]["label"] == "Medium drift"
    assert by_key["none"]["count"] == 1
    assert by_key["none"]["label"] == "No drift"


def test_inventory_group_by_drift_filter(client, auth_headers):
    _seed_three()
    r = client.get("/api/v1/devices",
                   params={"group_by": "drift", "group": "critical"},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    assert [d["ip"] for d in r.json()] == ["192.168.1.50"]
    r = client.get("/api/v1/devices",
                   params={"group_by": "drift", "group": "none"},
                   headers=auth_headers)
    assert [d["ip"] for d in r.json()] == ["192.168.1.52"]
    r = client.get("/api/v1/devices",
                   params={"group_by": "drift", "group": "bogus"},
                   headers=auth_headers)
    assert r.status_code == 400


def test_inventory_drift_subgroup_labels(client, auth_headers):
    _seed_three()
    r = client.get("/api/v1/devices/groups",
                   params={"group_by": "status", "subgroup_by": "drift"},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["total"] == 3
    active = [g for g in body["groups"] if g["key"] == "active"][0]
    sub = {s["key"]: s for s in active["subgroups"]}
    assert sub["critical"]["label"] == "Critical drift"
    assert sub["none"]["label"] == "No drift"


def test_inventory_export_respects_drift_state(client, auth_headers):
    _seed_three()
    r = client.get("/api/v1/devices/export",
                   params={"drift_state": "critical"}, headers=auth_headers)
    assert r.status_code == 200, r.text
    assert "192.168.1.50" in r.text
    assert "192.168.1.51" not in r.text
    assert "192.168.1.52" not in r.text


# --- /config-drift/devices open_counts owner-scope ----------------------

def test_drift_devices_open_counts_owner_scoped(client, auth_headers):
    a, _b, _c = _seed_three()
    r = client.get("/api/v1/config-drift/devices", headers=auth_headers)
    assert r.status_code == 200, r.text
    by_ip = {d["ip"]: d for d in r.json()}
    assert by_ip["192.168.1.50"]["open_counts"] == {"critical": 1, "high": 1}
    assert by_ip["192.168.1.51"]["open_counts"] == {"medium": 1}
    assert by_ip["192.168.1.52"]["open_counts"] == {}
    headers, uid = _mk_role_user(client, auth_headers, "devjunior",
                                 ["inventory.view", "config_drift.view"])
    r = client.get("/api/v1/config-drift/devices", headers=headers)
    assert r.status_code == 200, r.text
    by_ip = {d["ip"]: d for d in r.json()}
    assert by_ip["192.168.1.50"]["open_counts"] == {}
    assert by_ip["192.168.1.51"]["open_counts"] == {}
    _seed_finding(a, "low", "Junior low drift", created_by=uid)
    r = client.get("/api/v1/config-drift/devices", headers=headers)
    by_ip = {d["ip"]: d for d in r.json()}
    assert by_ip["192.168.1.50"]["open_counts"] == {"low": 1}
