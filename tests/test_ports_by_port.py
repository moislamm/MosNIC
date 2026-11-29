"""A5: Ports Explorer regroup — server-side grouping by port.

GET /ports/by-port groups by (port, protocol, service_name) with the
hosts nested underneath; GET /ports/summary must agree with it (same
helper, same key). The flat GET /ports endpoint also sets
X-Total-Count now (coordinator wave fix — it previously omitted it).
"""
from backend.app.database import SessionLocal


def _session():
    return SessionLocal()


def _seed():
    """3 devices: 22/tcp ssh on d1+d2, 80/tcp http on d1+d3,
    443/tcp https (closed) on d2. Flat open rows: 4."""
    from backend.app.models import Device, Port
    db = _session()
    devs = []
    for ip in ("192.168.1.11", "192.168.1.12", "192.168.1.13"):
        d = Device(ip=ip, hostname=f"host-{ip[-2:]}", status="active", trusted=True)
        db.add(d)
        devs.append(d)
    db.commit()
    ids = [d.id for d in devs]  # UUID objects: Port.device_id is UUID-typed
    rows = [
        (ids[0], 22, "tcp", "open", "ssh"),
        (ids[1], 22, "tcp", "open", "ssh"),
        (ids[0], 80, "tcp", "open", "http"),
        (ids[2], 80, "tcp", "open", "http"),
        (ids[1], 443, "tcp", "closed", "https"),
    ]
    for dev_id, port, proto, state, svc in rows:
        db.add(Port(device_id=dev_id, port=port, protocol=proto,
                    state=state, service_name=svc))
    db.commit()
    db.close()
    return ids


def test_flat_ports_sets_x_total_count(client, auth_headers):
    """Coordinator wave fix: the flat GET /ports list previously
    omitted X-Total-Count (every other list endpoint sets it), so the
    Ports Explorer could not paginate by total. Total ignores skip/limit
    and honours filters."""
    _seed()
    r = client.get("/api/v1/ports?limit=1", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.headers["X-Total-Count"] == "5"
    assert len(r.json()) == 1
    r = client.get("/api/v1/ports?state=open&limit=500", headers=auth_headers)
    assert r.headers["X-Total-Count"] == "4"


def test_by_port_groups_hosts_and_counts_match_flat(client, auth_headers):
    ids = _seed()
    flat = client.get("/api/v1/ports?limit=500", headers=auth_headers).json()
    assert len(flat) == 5
    r = client.get("/api/v1/ports/by-port?limit=100&hosts_limit=100",
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["total_groups"] == 3
    assert r.headers["X-Total-Count"] == "3"
    by_key = {(g["port"], g["protocol"], g["service_name"]): g for g in body["groups"]}
    ssh = by_key[(22, "tcp", "ssh")]
    assert ssh["host_count"] == 2
    assert sorted(h["ip"] for h in ssh["hosts"]) == ["192.168.1.11", "192.168.1.12"]
    assert all(h["hostname"] for h in ssh["hosts"])
    assert all(h["state"] == "open" for h in ssh["hosts"])
    http = by_key[(80, "tcp", "http")]
    assert http["host_count"] == 2
    https = by_key[(443, "tcp", "https")]
    assert https["host_count"] == 1
    assert https["hosts"][0]["state"] == "closed"
    # Sum of host counts across groups == flat row count (no dupes, none missing).
    assert sum(g["host_count"] for g in body["groups"]) == len(flat)
    # Every flat row's device appears exactly once in its group.
    seen = [(g["port"], h["device_id"]) for g in body["groups"] for h in g["hosts"]]
    assert len(seen) == len(set(seen)) == 5
    assert sorted(d for _, d in seen) == sorted(str(i) for i in ids + [ids[0], ids[1]])


def test_by_port_paginates_groups_and_caps_hosts(client, auth_headers):
    _seed()
    # 1 group per page, hosts-desc: 22 and 80 tie at 2 hosts, port asc breaks it.
    r = client.get("/api/v1/ports/by-port?limit=1&skip=0", headers=auth_headers)
    assert r.json()["total_groups"] == 3
    assert len(r.json()["groups"]) == 1
    assert r.json()["groups"][0]["port"] == 22
    r2 = client.get("/api/v1/ports/by-port?limit=1&skip=1", headers=auth_headers)
    assert r2.json()["groups"][0]["port"] == 80
    # hosts_limit caps the nested list but host_count stays full.
    r3 = client.get("/api/v1/ports/by-port?port=22&hosts_limit=1",
                    headers=auth_headers)
    g = r3.json()["groups"][0]
    assert g["host_count"] == 2 and len(g["hosts"]) == 1


def test_by_port_filters_and_sort(client, auth_headers):
    _seed()
    r = client.get("/api/v1/ports/by-port?state=open", headers=auth_headers)
    assert r.json()["total_groups"] == 2  # 443 closed excluded
    assert sum(g["host_count"] for g in r.json()["groups"]) == 4
    r = client.get("/api/v1/ports/by-port?port=80", headers=auth_headers)
    assert r.json()["total_groups"] == 1
    assert r.json()["groups"][0]["hosts"][0]["ip"] in ("192.168.1.11", "192.168.1.13")
    r = client.get("/api/v1/ports/by-port?search=ssh", headers=auth_headers)
    assert [g["port"] for g in r.json()["groups"]] == [22]
    r = client.get("/api/v1/ports/by-port?sort=port-desc", headers=auth_headers)
    assert [g["port"] for g in r.json()["groups"]] == [443, 80, 22]
    r = client.get("/api/v1/ports/by-port?protocol=udp", headers=auth_headers)
    assert r.json()["total_groups"] == 0


def test_summary_agrees_with_by_port_open(client, auth_headers):
    _seed()
    summary = client.get("/api/v1/ports/summary", headers=auth_headers).json()
    by_port = client.get("/api/v1/ports/by-port?state=open&hosts_limit=100",
                         headers=auth_headers).json()
    assert {(s["port"], s["protocol"], s["service_name"]): s["count"]
            for s in summary} == {
        (g["port"], g["protocol"], g["service_name"]): g["host_count"]
        for g in by_port["groups"]}
    for s in summary:
        assert len(s["hosts"]) == s["count"]
    # Flat /ports still works for its other consumer (ServiceDiscovery).
    flat = client.get("/api/v1/ports?service=ssh&state=open",
                      headers=auth_headers).json()
    assert len(flat) == 2


def test_by_port_requires_auth(client):
    assert client.get("/api/v1/ports/by-port").status_code == 401
