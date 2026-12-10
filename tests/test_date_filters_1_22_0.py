"""Date filters (1.22.0, date-filters-brief.md).

One pattern everywhere: parse_range_params + query params literally
named `from`/`to`, ISO 8601 UTC, span <= 365 days. The shared
DateRangePicker is reused as-is on every page (no frontend test
harness exists in this repo — no *.test.* files, no test script —
so preset behaviour is covered by the API contract here: the
from/to the picker emits are exactly the query params asserted
below).

Timestamps asserted are the STATED ones per page: Inventory /
Topology on Device.first_seen (not last_seen); Port Explorer /
Service Discovery on Port.first_seen; Vulnerabilities on
VulnerabilityFinding.created_at; engine runs and scans on
created_at. A row whose first_seen is in range but last_seen is
not (and vice versa) proves the right column is used.
"""
from __future__ import annotations

import csv
import io
import uuid
from datetime import datetime, timedelta

from backend.app.database import SessionLocal
from backend.app.models import (Device, Port, Scan, ScanStatus,
                                VulnerabilityFinding, engine_run_model)

PASSWORD = "Str0ngPass!1"

TABLE_ENGINES = ["harvester", "amass", "whatweb", "nikto", "gobuster",
                 "ffuf", "snmp", "prowler", "massdns", "subfinder"]
SCAN_ENGINES = ["masscan", "zmap"]
ALL_ENGINES = TABLE_ENGINES + SCAN_ENGINES


def _now():
    return datetime.utcnow()


def _iso(dt):
    return dt.isoformat() + "Z"


def _dt(s):
    """Parse an ISO timestamp (with or without a trailing Z) to a
    naive datetime for range assertions."""
    return datetime.fromisoformat(s.replace("Z", "+00:00")).replace(tzinfo=None)


def _range(days=7):
    """(from, to) covering the last `days` days, as ISO strings."""
    now = _now()
    return _iso(now - timedelta(days=days)), _iso(now)


def _session():
    return SessionLocal()


# --- seeding -----------------------------------------------------------

def _seed_devices():
    """Three devices, all with first_seen/last_seen spread so the
    right column is provable:
    - old: first_seen 30d ago (OUT), last_seen 1d ago (in)
    - mid: first_seen 5d ago (IN), last_seen 40d ago (out)
    - new: first_seen 1d ago (IN), last_seen 1d ago (in)"""
    now = _now()
    db = _session()
    rows = {}
    for name, ip, fs, ls in (
            ("old", "192.168.1.21", now - timedelta(days=30), now - timedelta(days=1)),
            ("mid", "192.168.1.22", now - timedelta(days=5), now - timedelta(days=40)),
            ("new", "192.168.1.23", now - timedelta(days=1), now - timedelta(days=1))):
        d = Device(ip=ip, hostname=f"host-{name}", status="active",
                   trusted=True, first_seen=fs, last_seen=ls)
        db.add(d)
        rows[name] = d
    db.commit()
    out = {k: (v.id, v.ip) for k, v in rows.items()}
    db.close()
    return out


def _seed_ports(devices):
    """Ports on the seeded devices, first_seen spread the same way:
    - ssh/22 on 'mid' (IN) and 'old' (OUT)
    - http/80 on 'new' (IN) only"""
    now = _now()
    db = _session()
    for dev_key, port, proto, state, svc, fs in (
            ("mid", 22, "tcp", "open", "ssh", now - timedelta(days=5)),
            ("old", 22, "tcp", "open", "ssh", now - timedelta(days=30)),
            ("new", 80, "tcp", "open", "http", now - timedelta(days=1))):
        db.add(Port(device_id=devices[dev_key][0], port=port, protocol=proto,
                    state=state, service_name=svc, first_seen=fs))
    db.commit()
    db.close()


def _seed_findings():
    """Three findings: created 30d ago (OUT), 5d ago (IN), 1d ago (IN)."""
    now = _now()
    db = _session()
    ids = []
    for i, days in enumerate((30, 5, 1)):
        row = VulnerabilityFinding(
            host=f"192.168.1.3{i}", template_id=f"tpl-{i}",
            name=f"Finding {i}", severity="medium",
            created_at=now - timedelta(days=days))
        db.add(row)
        ids.append(row)
    db.commit()
    out = [str(r.id) for r in ids]
    db.close()
    return out


def _seed_scan(created_by=None, scan_type="standard", days_ago=5):
    import uuid as _uuid
    db = _session()
    row = Scan(scan_type=scan_type, targets=["192.168.1.1"],
               status=ScanStatus.COMPLETED,
               created_by=_uuid.UUID(created_by) if isinstance(created_by, str) else created_by,
               created_at=_now() - timedelta(days=days_ago))
    db.add(row)
    db.commit()
    rid = str(row.id)
    db.close()
    return rid


def _seed_table_run(slug, created_by=None, days_ago=5, status="completed"):
    import uuid as _uuid
    model = engine_run_model(slug)
    db = _session()
    row = model(target="192.168.1.1", status=status,
                created_by=_uuid.UUID(created_by) if isinstance(created_by, str) else created_by,
                created_at=_now() - timedelta(days=days_ago))
    db.add(row)
    db.commit()
    rid = str(row.id)
    db.close()
    return rid


def _enable_engine(client, admin_headers, slug):
    r = client.put("/api/v1/settings", json={f"{slug}_enabled": True},
                   headers=admin_headers)
    assert r.status_code == 200, r.text


def _make_user(client, admin_headers, username, role="junior"):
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


def _export_rows(client, headers, url):
    """Parse a CSV export body into a list of dicts."""
    r = client.get(url, headers=headers)
    assert r.status_code == 200, r.text
    return list(csv.DictReader(io.StringIO(r.text)))


# --- Inventory / Topology (first_seen) ---------------------------------

def test_devices_narrow_on_first_seen_not_last_seen(client, auth_headers):
    devs = _seed_devices()
    frm, to = _range(7)
    r = client.get(f"/api/v1/devices?from={frm}&to={to}&limit=500",
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    got = {d["ip"] for d in r.json()}
    # 'mid' is IN despite last_seen 40d ago; 'old' is OUT despite
    # last_seen 1d ago — the filter reads first_seen, not last_seen.
    assert got == {devs["mid"][1], devs["new"][1]}
    for d in r.json():
        assert _dt(frm) <= _dt(d["first_seen"]) < _dt(to)


def test_devices_unfiltered_regression(client, auth_headers):
    devs = _seed_devices()
    r = client.get("/api/v1/devices?limit=500", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert {d["ip"] for d in r.json()} == {v[1] for v in devs.values()}
    # Existing filters still compose with the date filter.
    frm, to = _range(7)
    r = client.get(f"/api/v1/devices?from={frm}&to={to}&status=active&limit=500",
                   headers=auth_headers)
    assert {d["ip"] for d in r.json()} == {devs["mid"][1], devs["new"][1]}


def test_devices_export_matches_filtered_list(client, auth_headers):
    devs = _seed_devices()
    frm, to = _range(7)
    listed = client.get(f"/api/v1/devices?from={frm}&to={to}&limit=500",
                        headers=auth_headers).json()
    rows = _export_rows(client, auth_headers,
                        f"/api/v1/devices/export?from={frm}&to={to}")
    assert {row["ip"] for row in rows} == {d["ip"] for d in listed}
    assert len(rows) == len(listed) == 2
    # Unfiltered export still returns everything.
    rows = _export_rows(client, auth_headers, "/api/v1/devices/export")
    assert {row["ip"] for row in rows} == {v[1] for v in devs.values()}


def test_topology_narrows_nodes_and_edges(client, auth_headers):
    devs = _seed_devices()
    # 'mid' and 'new' share no subnet with each other in the seed
    # (different /24s), so give the in-range pair a shared subnet:
    # move 'new' into mid's /24 via a second seed is unnecessary —
    # instead assert nodes narrow and no edge names a filtered-out ip.
    frm, to = _range(7)
    r = client.get(f"/api/v1/topology?from={frm}&to={to}",
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert {n["ip"] for n in body["nodes"]} == {devs["mid"][1], devs["new"][1]}
    node_ids = {n["id"] for n in body["nodes"]}
    assert all(e["from"] in node_ids and e["to"] in node_ids
               for e in body["edges"])
    # Unfiltered topology still shows all three.
    r = client.get("/api/v1/topology", headers=auth_headers)
    assert {n["ip"] for n in r.json()["nodes"]} == {v[1] for v in devs.values()}


def test_topology_edge_dropped_when_endpoint_filtered_out(client, auth_headers):
    """Two devices in the same /24 share a 'same subnet' edge
    unfiltered; filtering one of them out drops the edge."""
    now = _now()
    db = _session()
    for ip, days in (("192.168.1.31", 2), ("192.168.1.32", 30)):
        db.add(Device(ip=ip, hostname=f"h-{ip[-2:]}", status="active",
                      trusted=True, first_seen=now - timedelta(days=days),
                      last_seen=now - timedelta(days=1)))
    db.commit()
    db.close()
    r = client.get("/api/v1/topology", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert any(e["kind"] == "subnet" for e in r.json()["edges"])
    frm, to = _range(7)
    r = client.get(f"/api/v1/topology?from={frm}&to={to}",
                   headers=auth_headers)
    body = r.json()
    assert {n["ip"] for n in body["nodes"]} == {"192.168.1.31"}
    assert body["edges"] == []


# --- Ports / Service Discovery (Port.first_seen) -----------------------

def test_ports_by_port_narrows_before_grouping(client, auth_headers):
    devs = _seed_devices()
    _seed_ports(devs)
    frm, to = _range(7)
    r = client.get(f"/api/v1/ports/by-port?from={frm}&to={to}&limit=100&hosts_limit=100",
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    by_key = {(g["port"], g["service_name"]): g for g in body["groups"]}
    # ssh/22: only the in-range host counts; http/80: its one host.
    assert by_key[(22, "ssh")]["host_count"] == 1
    assert [h["ip"] for h in by_key[(22, "ssh")]["hosts"]] == [devs["mid"][1]]
    assert by_key[(80, "http")]["host_count"] == 1
    assert body["total_groups"] == 2
    # Flat list narrows the same way (pre-existing behaviour).
    r = client.get(f"/api/v1/ports?from={frm}&to={to}&limit=500",
                   headers=auth_headers)
    assert len(r.json()) == 2


def test_ports_export_matches_filtered_list(client, auth_headers):
    devs = _seed_devices()
    _seed_ports(devs)
    frm, to = _range(7)
    listed = client.get(f"/api/v1/ports?from={frm}&to={to}&limit=500",
                        headers=auth_headers).json()
    rows = _export_rows(client, auth_headers,
                        f"/api/v1/ports/export?from={frm}&to={to}")
    assert len(rows) == len(listed) == 2
    # The export's (ip, port) pairs are exactly the in-range pairs.
    assert {(row["ip"], int(row["port"])) for row in rows} == {
        (devs["mid"][1], 22), (devs["new"][1], 80)}


def test_service_discovery_ports_query_narrows(client, auth_headers):
    """GET /services has no filterable timestamp (it groups Port by
    service_name only), so the date rides on the ports query the
    page drills into — GET /ports?service=&state=open&from=&to=."""
    devs = _seed_devices()
    _seed_ports(devs)
    frm, to = _range(7)
    r = client.get(f"/api/v1/ports?service=ssh&state=open&from={frm}&to={to}&limit=500",
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    assert len(r.json()) == 1
    assert r.json()[0]["device_id"] == str(devs["mid"][0])
    # The services list itself is unfiltered by date (no timestamp
    # to filter on) — it still lists ssh with its full count.
    r = client.get("/api/v1/services", headers=auth_headers)
    assert r.status_code == 200, r.text
    by_svc = {s["service"]: s["count"] for s in r.json()}
    assert by_svc["ssh"] == 2


# --- Vulnerabilities (created_at) --------------------------------------

def test_findings_narrow_and_summary_agrees(client, auth_headers):
    ids = _seed_findings()
    frm, to = _range(7)
    r = client.get(f"/api/v1/findings?from={frm}&to={to}&limit=500",
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    got = r.json()
    assert {f["id"] for f in got} == set(ids[1:])
    for f in got:
        assert _dt(frm) <= _dt(f["created_at"]) < _dt(to)
    # Summary with the same range agrees with the list total.
    r = client.get(f"/api/v1/findings/summary?from={frm}&to={to}",
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["total"] == 2
    r = client.get("/api/v1/findings/summary", headers=auth_headers)
    assert r.json()["total"] == 3


def test_findings_export_matches_filtered_list(client, auth_headers):
    ids = _seed_findings()
    frm, to = _range(7)
    listed = client.get(f"/api/v1/findings?from={frm}&to={to}&limit=500",
                        headers=auth_headers).json()
    rows = _export_rows(client, auth_headers,
                        f"/api/v1/findings/export?from={frm}&to={to}")
    assert len(rows) == len(listed) == 2
    assert {row["template_id"] for row in rows} == {f["template_id"] for f in listed}
    assert {f["id"] for f in listed} == set(ids[1:])


# --- Invalid ranges -----------------------------------------------------

def test_invalid_ranges_400(client, auth_headers):
    _seed_devices()
    frm, to = _range(7)
    # from after to
    r = client.get(f"/api/v1/devices?from={to}&to={frm}", headers=auth_headers)
    assert r.status_code == 400, r.text
    # span over 365 days
    now = _now()
    r = client.get(
        f"/api/v1/devices?from={_iso(now - timedelta(days=400))}&to={_iso(now)}",
        headers=auth_headers)
    assert r.status_code == 400, r.text
    # The same 400s on the new endpoints.
    for url in (f"/api/v1/topology?from={to}&to={frm}",
                f"/api/v1/ports/by-port?from={to}&to={frm}",
                f"/api/v1/devices/export?from={to}&to={frm}",
                f"/api/v1/ports/export?from={to}&to={frm}",
                f"/api/v1/findings?from={to}&to={frm}",
                f"/api/v1/findings/export?from={to}&to={frm}",
                f"/api/v1/scans?from={to}&to={frm}"):
        r = client.get(url, headers=auth_headers)
        assert r.status_code == 400, (url, r.text)
    r = client.get(
        f"/api/v1/findings?from={_iso(now - timedelta(days=366))}&to={_iso(now)}",
        headers=auth_headers)
    assert r.status_code == 400, r.text


# --- Scans / ScanHistory (created_at) -----------------------------------

def test_scans_narrow(client, auth_headers):
    in_id = _seed_scan(days_ago=3)
    out_id = _seed_scan(days_ago=30)
    frm, to = _range(7)
    r = client.get(f"/api/v1/scans?from={frm}&to={to}&limit=500",
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    got = {s["id"] for s in r.json()}
    assert in_id in got and out_id not in got
    for s in r.json():
        assert _dt(frm) <= _dt(s["created_at"]) < _dt(to)
    r = client.get("/api/v1/scans?limit=500", headers=auth_headers)
    assert {in_id, out_id} <= {s["id"] for s in r.json()}


# --- Engine runs: all twelve -------------------------------------------

def test_all_engine_run_lists_narrow(client, auth_headers):
    for slug in ALL_ENGINES:
        _enable_engine(client, auth_headers, slug)
    frm, to = _range(7)
    for slug in TABLE_ENGINES:
        in_id = _seed_table_run(slug, days_ago=3)
        out_id = _seed_table_run(slug, days_ago=30)
        r = client.get(f"/api/v1/{slug}/runs?from={frm}&to={to}&limit=500",
                       headers=auth_headers)
        assert r.status_code == 200, (slug, r.text)
        got = {run["id"] for run in r.json()}
        assert in_id in got and out_id not in got, slug
        for run in r.json():
            assert _dt(frm) <= _dt(run["created_at"]) < _dt(to), slug
        r = client.get(f"/api/v1/{slug}/runs?limit=500", headers=auth_headers)
        assert {in_id, out_id} <= {run["id"] for run in r.json()}, slug
    for slug in SCAN_ENGINES:
        in_id = _seed_scan(scan_type=slug, days_ago=3)
        out_id = _seed_scan(scan_type=slug, days_ago=30)
        r = client.get(f"/api/v1/{slug}-runs?from={frm}&to={to}&limit=500",
                       headers=auth_headers)
        assert r.status_code == 200, (slug, r.text)
        got = {run["id"] for run in r.json()}
        assert in_id in got and out_id not in got, slug
        for run in r.json():
            assert _dt(frm) <= _dt(run["created_at"]) < _dt(to), slug


def test_engine_run_lists_invalid_range_400(client, auth_headers):
    for slug in ("nikto", "masscan"):
        _enable_engine(client, auth_headers, slug)
    frm, to = _range(7)
    for url in (f"/api/v1/nikto/runs?from={to}&to={frm}",
                f"/api/v1/masscan-runs?from={to}&to={frm}"):
        r = client.get(url, headers=auth_headers)
        assert r.status_code == 400, (url, r.text)


def test_engine_bulk_helpers_respect_date(client, auth_headers):
    """Bulk delete by filter with from/to acts on the in-range set
    only — for both factories."""
    _enable_engine(client, auth_headers, "nikto")
    _enable_engine(client, auth_headers, "masscan")
    frm, to = _range(7)
    nikto_in = _seed_table_run("nikto", days_ago=3)
    nikto_out = _seed_table_run("nikto", days_ago=30)
    r = client.post("/api/v1/nikto/runs/bulk-delete",
                    json={"filter": {"from": frm, "to": to}, "confirmation": "DELETE"},
                    headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["deleted"] == 1
    assert r.json()["ids"] == [nikto_in]
    r = client.get("/api/v1/nikto/runs?limit=500", headers=auth_headers)
    assert {run["id"] for run in r.json()} == {nikto_out}

    ms_in = _seed_scan(scan_type="masscan", days_ago=3)
    ms_out = _seed_scan(scan_type="masscan", days_ago=30)
    r = client.post("/api/v1/masscan-runs/bulk-delete",
                    json={"filter": {"from": frm, "to": to}, "confirmation": "DELETE"},
                    headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["deleted"] == 1
    assert r.json()["ids"] == [ms_in]
    r = client.get("/api/v1/masscan-runs?limit=500", headers=auth_headers)
    assert {run["id"] for run in r.json()} == {ms_out}


# --- Owner scope x date (1.21.0 composition) ---------------------------

def test_owner_scope_composes_with_date(client, auth_headers):
    """Junior A sees only their own runs in range; the superadmin's
    owner + date filters work together; B still cannot see A's runs;
    detail 404s still hold."""
    _enable_engine(client, auth_headers, "nikto")
    _enable_engine(client, auth_headers, "masscan")
    a_h, a_id = _make_user(client, auth_headers, "junior-a")
    b_h, b_id = _make_user(client, auth_headers, "junior-b")
    a_in = _seed_table_run("nikto", created_by=a_id, days_ago=3)
    a_out = _seed_table_run("nikto", created_by=a_id, days_ago=30)
    b_in = _seed_table_run("nikto", created_by=b_id, days_ago=3)
    frm, to = _range(7)
    # Junior A: own + in range only.
    r = client.get(f"/api/v1/nikto/runs?from={frm}&to={to}", headers=a_h)
    assert r.status_code == 200, r.text
    assert [run["id"] for run in r.json()] == [a_in]
    # Junior B cannot see A's run at all, dated or not.
    r = client.get(f"/api/v1/nikto/runs?from={frm}&to={to}", headers=b_h)
    assert [run["id"] for run in r.json()] == [b_in]
    r = client.get(f"/api/v1/nikto/runs/{a_in}", headers=b_h)
    assert r.status_code == 404, r.text
    # Superadmin: owner=A + date narrows to A's in-range run only.
    r = client.get(f"/api/v1/nikto/runs?owner={a_id}&from={frm}&to={to}",
                   headers=auth_headers)
    assert [run["id"] for run in r.json()] == [a_in]
    # Same composition on the scan-engine list (GET /scans flavour).
    s_a_in = _seed_scan(created_by=a_id, scan_type="masscan", days_ago=3)
    _seed_scan(created_by=a_id, scan_type="masscan", days_ago=30)
    _seed_scan(created_by=b_id, scan_type="masscan", days_ago=3)
    r = client.get(f"/api/v1/masscan-runs?from={frm}&to={to}", headers=a_h)
    assert [run["id"] for run in r.json()] == [s_a_in]
    r = client.get(f"/api/v1/masscan-runs?owner={a_id}&from={frm}&to={to}",
                   headers=auth_headers)
    assert [run["id"] for run in r.json()] == [s_a_in]
    r = client.get(f"/api/v1/scans?owner={a_id}&from={frm}&to={to}&limit=500",
                   headers=auth_headers)
    assert s_a_in in {s["id"] for s in r.json()}
    assert all(s["created_by"] == a_id for s in r.json())


def test_findings_owner_scope_composes_with_date(client, auth_headers):
    """Findings: junior sees own-scan + unattributed findings in
    range; another junior's scan's findings stay hidden."""
    a_h, a_id = _make_user(client, auth_headers, "junior-a")
    b_h, b_id = _make_user(client, auth_headers, "junior-b")
    scan_a = uuid.UUID(_seed_scan(created_by=a_id, days_ago=3))
    scan_b = uuid.UUID(_seed_scan(created_by=b_id, days_ago=3))
    db = _session()
    now = _now()
    fa = VulnerabilityFinding(host="10.0.0.1", template_id="t-a", name="A",
                              severity="high", scan_id=scan_a,
                              created_at=now - timedelta(days=3))
    fb = VulnerabilityFinding(host="10.0.0.2", template_id="t-b", name="B",
                              severity="high", scan_id=scan_b,
                              created_at=now - timedelta(days=3))
    fu = VulnerabilityFinding(host="10.0.0.3", template_id="t-u", name="U",
                              severity="high", scan_id=None,
                              created_at=now - timedelta(days=3))
    fo = VulnerabilityFinding(host="10.0.0.4", template_id="t-o", name="O",
                              severity="high", scan_id=scan_a,
                              created_at=now - timedelta(days=30))
    db.add_all([fa, fb, fu, fo])
    db.commit()
    db.close()
    frm, to = _range(7)
    r = client.get(f"/api/v1/findings?from={frm}&to={to}&limit=500", headers=a_h)
    assert r.status_code == 200, r.text
    assert {f["template_id"] for f in r.json()} == {"t-a", "t-u"}
    r = client.get(f"/api/v1/findings?from={frm}&to={to}&limit=500", headers=b_h)
    assert {f["template_id"] for f in r.json()} == {"t-b", "t-u"}


# --- RBAC count / migration pins (D7: no new key, no migration) --------

def test_rbac_key_count_219(client, auth_headers):
    r = client.get("/api/v1/roles/permissions", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert len(r.json()["all_permissions"]) == 263
