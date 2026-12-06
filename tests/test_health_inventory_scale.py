"""Health (Docker stats) + Inventory-at-scale tests.

Covers:
  * docker_stats pure functions (CPU % from one-shot stats, memory,
    MosNIC-only container filtering, started-at parsing) and
    collect_docker_containers() against a FAKE Docker API served over
    a real Unix socket — proving the code only issues GETs, only
    inspects/stats MosNIC containers, and never names otherapp/netbox.
  * inventory_grouping pure functions over 2,000 synthetic devices
    (grouping by subnet/vendor/os/status + pagination).
  * The live API (SQLite test DB): GET /devices/groups counts,
    GET /devices with group_by+group / vendor / subnet / new sort
    keys, 400s for bad group_by/subnet/sort, exact X-Total-Count,
    and GET /system/docker (200 with available=False when the socket
    is absent; 401 without auth; 403 is covered by the system.view
    gate — the setup admin is a superadmin, so it gets 200).
"""
import json
import os
import socket
import threading
from datetime import datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from backend.app.database import SessionLocal
from backend.app.models import Device
from backend.app.services import docker_stats as ds
from backend.app.services.inventory_grouping import (
    filter_devices_by_group,
    group_devices,
    group_key,
    paginate,
    subnet_of,
)

ROOT = Path(__file__).resolve().parents[1]


# ---------------------------------------------------------------- docker ---

def _stats_payload(cpu_total=200, precpu_total=100, system=1000, presystem=500,
                   online=2, mem_usage=100 * 1024 * 1024, mem_limit=512 * 1024 * 1024):
    return {
        "cpu_stats": {
            "cpu_usage": {"total_usage": cpu_total, "percpu_usage": [0] * online},
            "system_cpu_usage": system, "online_cpus": online},
        "precpu_stats": {
            "cpu_usage": {"total_usage": precpu_total},
            "system_cpu_usage": presystem},
        "memory_stats": {"usage": mem_usage, "limit": mem_limit},
    }


def test_cpu_percent_from_one_shot_stats():
    # (200-100)/(1000-500) * 2 cpus * 100 = 40.0%
    assert ds.cpu_percent(_stats_payload()) == 40.0
    assert ds.cpu_percent(_stats_payload(system=500, presystem=500)) is None  # zero delta
    assert ds.cpu_percent({}) is None


def test_memory_usage():
    usage, limit, pct = ds.memory_usage(_stats_payload())
    assert usage == 100 * 1024 * 1024
    assert limit == 512 * 1024 * 1024
    assert pct == 19.5
    assert ds.memory_usage({}) == (None, None, None)


def test_is_mosnic_container_filter():
    assert ds.is_mosnic_container("/mosnic-backend")
    assert ds.is_mosnic_container("/mosnic-metasploit")
    assert ds.is_mosnic_container("mosnic-nginx")
    assert ds.is_mosnic_container("/nnic-zap")
    assert not ds.is_mosnic_container("/otherapp")
    assert not ds.is_mosnic_container("/netbox")
    assert not ds.is_mosnic_container("/nnic-backend")  # old name: not surfaced
    assert not ds.is_mosnic_container("/mosnic")
    assert not ds.is_mosnic_container(None)
    assert not ds.is_mosnic_container("")


def test_parse_started_at():
    started, uptime = ds.parse_started_at("2026-11-28T10:00:00.123456789Z")
    assert started == "2026-11-28T10:00:00.123456789Z"
    assert uptime is not None and uptime > 0
    assert ds.parse_started_at(None) == (None, None)
    assert ds.parse_started_at("not-a-date")[1] is None


def test_build_container_row():
    row = ds.build_container_row(
        {"Id": "abcdef1234567890", "Names": ["/mosnic-backend"], "Image": "mosnic-backend:1.0",
         "State": "running", "Status": "Up 2 hours"},
        {"State": {"StartedAt": "2026-11-28T10:00:00Z", "RestartCount": 3}},
        _stats_payload())
    assert row["name"] == "mosnic-backend"
    assert row["id"] == "abcdef123456"
    assert row["cpu_percent"] == 40.0
    assert row["restart_count"] == 3
    assert row["uptime_seconds"] is not None and row["uptime_seconds"] > 0
    # This Docker daemon's inspect State has NO RestartCount key at all
    # (verified live 2026-11-28) — a missing key falls back to 0, not
    # None, so the UI shows a real count instead of "—" for every row.
    row_no_key = ds.build_container_row(
        {"Id": "abcdef1234567890", "Names": ["/mosnic-backend"], "Image": "mosnic-backend:1.0",
         "State": "running", "Status": "Up 2 hours"},
        {"State": {"StartedAt": "2026-11-28T10:00:00Z"}},
        _stats_payload())
    assert row_no_key["restart_count"] == 0
    # No inspect payload at all stays unknown (None), not a made-up 0.
    row_no_inspect = ds.build_container_row(
        {"Id": "abcdef1234567890", "Names": ["/mosnic-backend"], "Image": "mosnic-backend:1.0",
         "State": "running", "Status": "Up 2 hours"},
        None, _stats_payload())
    assert row_no_inspect["restart_count"] is None


def test_collect_missing_socket_is_honest_empty_state(tmp_path):
    res = ds.collect_docker_containers(str(tmp_path / "no-such.sock"))
    assert res["available"] is False
    assert res["socket_present"] is False
    assert res["containers"] == []
    assert res["error"]


class _FakeDockerHandler(BaseHTTPRequestHandler):
    """Canned Docker API. Records every request path + method so the
    test can prove the client only ever issues GETs, and only ever
    inspects/stats MosNIC containers."""
    seen: list = []

    def log_message(self, *args):  # silence
        pass

    def _send(self, payload):
        body = json.dumps(payload).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        type(self).seen.append(("GET", self.path))
        if self.path == "/containers/json?all=1":
            self._send([
                {"Id": "mosnic1", "Names": ["/mosnic-backend"], "Image": "mosnic-backend:1.0",
                 "State": "running", "Status": "Up 2 hours"},
                {"Id": "zap1", "Names": ["/nnic-zap"], "Image": "zaproxy/zap-bare",
                 "State": "running", "Status": "Up 1 hour"},
                {"Id": "scope1", "Names": ["/otherapp"], "Image": "otherapp:latest",
                 "State": "running", "Status": "Up 5 days"},
                {"Id": "box1", "Names": ["/netbox"], "Image": "netbox:latest",
                 "State": "running", "Status": "Up 5 days"},
            ])
        elif self.path.startswith("/containers/mosnic1/json"):
            self._send({"State": {"StartedAt": "2026-11-28T10:00:00Z", "RestartCount": 1}})
        elif self.path.startswith("/containers/zap1/json"):
            # No RestartCount key — mirrors the real daemon (verified
            # live 2026-11-28); the row must still report 0, not None.
            self._send({"State": {"StartedAt": "2026-11-28T11:00:00Z"}})
        elif self.path.startswith("/containers/mosnic1/stats"):
            self._send(_stats_payload())
        elif self.path.startswith("/containers/zap1/stats"):
            self._send(_stats_payload(cpu_total=150, precpu_total=100, system=1000,
                                      presystem=500, online=1, mem_usage=50 * 1024 * 1024))
        else:
            self.send_response(404)
            self.end_headers()

    # Any non-GET method would 501 via BaseHTTPRequestHandler — but
    # record the attempt explicitly so a regression is loud.
    def do_POST(self):  # pragma: no cover - must never happen
        type(self).seen.append(("POST", self.path))
        self.send_response(405)
        self.end_headers()


@pytest.fixture()
def fake_docker_sock(tmp_path):
    """A fake Docker daemon on a Unix socket; yields its path."""
    sock_path = str(tmp_path / "docker.sock")

    class UnixServer(ThreadingHTTPServer):
        address_family = socket.AF_UNIX

        def server_bind(self):
            socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.socket.bind(sock_path)

    _FakeDockerHandler.seen = []
    server = UnixServer(("localhost", 0), _FakeDockerHandler)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    yield sock_path
    server.shutdown()
    server.server_close()


def test_collect_against_fake_docker_only_gets_mosnic(fake_docker_sock):
    res = ds.collect_docker_containers(fake_docker_sock)
    assert res["available"] is True
    assert res["error"] is None
    names = [c["name"] for c in res["containers"]]
    assert names == ["mosnic-backend", "nnic-zap"]  # sorted; otherapp/netbox absent
    backend = res["containers"][0]
    assert backend["cpu_percent"] == 40.0
    assert backend["restart_count"] == 1
    assert backend["memory_usage_bytes"] == 100 * 1024 * 1024
    zap = res["containers"][1]
    assert zap["cpu_percent"] == 10.0  # (150-100)/(1000-500) * 1 * 100
    assert zap["restart_count"] == 0
    # Every request was a GET, and no inspect/stats call ever touched
    # the otherapp or netbox container ids.
    methods = {m for m, _ in _FakeDockerHandler.seen}
    assert methods == {"GET"}
    touched = " ".join(p for _, p in _FakeDockerHandler.seen)
    assert "scope1" not in touched and "box1" not in touched
    assert "otherapp" not in touched and "netbox" not in touched


# ------------------------------------------------------- inventory grouping ---

def _synthetic_devices(n=2000):
    """2,000 devices across 8 /24s, 4 vendors, 3 OSes, 2 statuses."""
    vendors = ["Cisco", "HP", "Dell", "Unknown-vendor"]
    oses = ["Linux", "Windows", "macOS"]
    out = []
    for i in range(n):
        subnet = i % 8
        host = (i // 8) % 250 + 1
        out.append({
            "ip": f"192.168.{subnet}.{host}",
            "hostname": f"host-{i}",
            "mac_vendor": vendors[i % 4] if i % 7 else None,
            "os_name": oses[i % 3] if i % 5 else None,
            "status": "active" if i % 2 == 0 else "inactive",
        })
    return out


def test_grouping_2000_synthetic_devices():
    devices = _synthetic_devices(2000)
    for group_by in ("subnet", "vendor", "os", "status"):
        groups = group_devices(devices, group_by)
        assert sum(g["count"] for g in groups) == 2000
        assert groups == sorted(groups, key=lambda g: (-g["count"], g["label"]))
    assert len(group_devices(devices, "subnet")) == 8
    assert {g["key"] for g in group_devices(devices, "subnet")} == {
        f"192.168.{s}.0/24" for s in range(8)}
    assert len(group_devices(devices, "status")) == 2
    # Unknown buckets exist for the None vendor / OS rows.
    assert any(g["key"] == "Unknown" for g in group_devices(devices, "vendor"))
    assert any(g["key"] == "Unknown" for g in group_devices(devices, "os"))
    # Group filter is the server filter's mirror: subnet slice is 250.
    assert len(filter_devices_by_group(devices, "subnet", "192.168.3.0/24")) == 250
    assert len(filter_devices_by_group(devices, "status", "active")) == 1000
    with pytest.raises(ValueError):
        group_devices(devices, "nope")
    assert subnet_of("192.168.1.17") == "192.168.1.0/24"
    assert subnet_of("not-an-ip") == "Unknown"
    assert subnet_of(None) == "Unknown"
    assert group_key({"ip": "10.0.0.5"}, "subnet") == "10.0.0.0/24"


def test_pagination_over_2000_devices():
    devices = _synthetic_devices(2000)
    page1, total, pages = paginate(devices, 1, 25)
    assert len(page1) == 25 and total == 2000 and pages == 80
    page80, _, _ = paginate(devices, 80, 25)
    assert len(page80) == 25
    # Out-of-range pages clamp; oversized page_size caps at 500.
    page_last, _, _ = paginate(devices, 999, 25)
    assert len(page_last) == 25
    _, _, pages500 = paginate(devices, 1, 9999)
    assert pages500 == 4
    assert paginate([], 1, 25) == ([], 0, 1)


# ---------------------------------------------------------------- API ---

def _seed_devices(n, **kw):
    s = SessionLocal()
    ids = []
    # last_seen defaults to "now" per row; pass a fixed datetime to
    # force exact ties (the pagination-stability test below).
    fixed_last_seen = kw.get("last_seen")
    for i in range(n):
        row = Device(ip=kw.get("ip_prefix", "192.168.1.") + str(i + 1),
                     hostname=f"host-{i}", os_name=kw.get("os_name", "Linux"),
                     mac_vendor=kw.get("mac_vendor", "Cisco"),
                     status=kw.get("status", "active"),
                     first_seen=datetime.utcnow() - timedelta(days=1),
                     last_seen=fixed_last_seen if fixed_last_seen is not None else datetime.utcnow())
        s.add(row)
        s.flush()
        ids.append(row.id)
    s.commit()
    s.close()
    return ids


def test_devices_default_sort_pagination_stable_with_last_seen_ties(client, auth_headers):
    """Regression (found live 2026-11-28): default sort is last_seen
    DESC with no tiebreaker, and seeded rows — and same-scan devices
    in real data — share one last_seen, so Postgres top-N heapsort
    with ties returned OVERLAPPING pages (19/25 rows shared between
    pages 1 and 2 live). Seed 30 rows with one identical last_seen,
    fetch the default-sorted pages, and assert no overlap and a
    deterministic order (id DESC, same direction as last_seen DESC);
    the group counts must still match the list total.
    NOTE: SQLite's sorter happens to be stable for this shape, so the
    no-overlap half of this test passes even pre-fix on this backend —
    the discriminating half is the exact id-DESC order, which the old
    single-column ORDER BY did not produce (verified: this test FAILS
    with the tiebreaker reverted). The live Postgres overlap is the
    original reproduction; this test pins the fix."""
    fixed = datetime(2026, 11, 28, 12, 0, 0)
    seeded = _seed_devices(30, ip_prefix="192.168.1.", last_seen=fixed)
    expected = sorted((str(i) for i in seeded), reverse=True)  # id DESC
    p1 = client.get("/api/v1/devices?limit=25", headers=auth_headers)
    assert p1.status_code == 200, p1.text
    assert p1.headers["x-total-count"] == "30"
    assert len(p1.json()) == 25
    p2 = client.get("/api/v1/devices?limit=25&skip=25", headers=auth_headers)
    assert p2.status_code == 200, p2.text
    assert len(p2.json()) == 5
    ids1 = [d["id"] for d in p1.json()]
    ids2 = [d["id"] for d in p2.json()]
    assert not set(ids1) & set(ids2), "pages 1 and 2 overlap on tied last_seen"
    assert len(set(ids1) | set(ids2)) == 30
    # Exact deterministic order: the tiebreaker pins it.
    assert ids1 == expected[:25]
    assert ids2 == expected[25:]
    # Same ordering on a repeat fetch (stable, not heapsort luck).
    p1b = client.get("/api/v1/devices?limit=25", headers=auth_headers)
    assert [d["id"] for d in p1b.json()] == ids1
    # Groups endpoint counts still match the list.
    g = client.get("/api/v1/devices/groups?group_by=subnet", headers=auth_headers)
    assert g.status_code == 200 and g.json()["total"] == 30
    assert {x["key"]: x["count"] for x in g.json()["groups"]} == {"192.168.1.0/24": 30}


def test_devices_groups_api(client, auth_headers):
    _seed_devices(6, ip_prefix="192.168.1.")
    _seed_devices(4, ip_prefix="192.168.13.", os_name="Windows", mac_vendor="HP")
    r = client.get("/api/v1/devices/groups?group_by=subnet", headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["group_by"] == "subnet" and body["total"] == 10
    by_key = {g["key"]: g["count"] for g in body["groups"]}
    assert by_key == {"192.168.1.0/24": 6, "192.168.13.0/24": 4}
    r = client.get("/api/v1/devices/groups?group_by=os", headers=auth_headers)
    assert {g["key"]: g["count"] for g in r.json()["groups"]} == {"Linux": 6, "Windows": 4}
    r = client.get("/api/v1/devices/groups?group_by=vendor", headers=auth_headers)
    assert {g["key"]: g["count"] for g in r.json()["groups"]} == {"Cisco": 6, "HP": 4}
    # Group counts respect the list filters.
    r = client.get("/api/v1/devices/groups?group_by=subnet&os_name=Windows", headers=auth_headers)
    assert r.json()["groups"] == [{"key": "192.168.13.0/24", "label": "192.168.13.0/24", "count": 4}]
    assert client.get("/api/v1/devices/groups?group_by=nope", headers=auth_headers).status_code == 400
    assert client.get("/api/v1/devices/groups", headers=auth_headers).status_code == 422
    assert client.get("/api/v1/devices/groups?group_by=os").status_code == 401


def test_devices_list_group_filter_sort_and_total(client, auth_headers):
    _seed_devices(30, ip_prefix="192.168.1.")
    _seed_devices(30, ip_prefix="192.168.13.", os_name="Windows", mac_vendor="HP")
    # Exact total via X-Total-Count (the UI's Pagination now uses it).
    r = client.get("/api/v1/devices?limit=25", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.headers["x-total-count"] == "60"
    assert len(r.json()) == 25
    r = client.get("/api/v1/devices?limit=25&skip=25", headers=auth_headers)
    assert len(r.json()) == 25
    # Server-side group filter.
    r = client.get("/api/v1/devices?group_by=subnet&group=192.168.13.0/24&limit=500",
                   headers=auth_headers)
    assert r.headers["x-total-count"] == "30"
    assert all(d["ip"].startswith("192.168.13.") for d in r.json())
    r = client.get("/api/v1/devices?group_by=vendor&group=HP&limit=500", headers=auth_headers)
    assert r.headers["x-total-count"] == "30"
    # Vendor + subnet substring filters, new sort keys.
    r = client.get("/api/v1/devices?vendor=HP&limit=500", headers=auth_headers)
    assert r.headers["x-total-count"] == "30"
    r = client.get("/api/v1/devices?subnet=192.168.1.0/24&limit=500", headers=auth_headers)
    assert r.headers["x-total-count"] == "30"
    r = client.get("/api/v1/devices?subnet=192.168.1.&limit=500", headers=auth_headers)
    assert r.headers["x-total-count"] == "30"
    r = client.get("/api/v1/devices?sort=os_name&order=asc&limit=500", headers=auth_headers)
    assert r.status_code == 200
    assert [d["os_name"] for d in r.json()] == sorted(d["os_name"] for d in r.json())
    # 400s for bad inputs (never a silent wrong superset).
    assert client.get("/api/v1/devices?group_by=nope", headers=auth_headers).status_code == 400
    assert client.get("/api/v1/devices?group_by=subnet", headers=auth_headers).status_code == 400
    assert client.get("/api/v1/devices?group=192.168.1.0/24", headers=auth_headers).status_code == 400
    assert client.get("/api/v1/devices?sort=nope", headers=auth_headers).status_code == 400
    assert client.get("/api/v1/devices?subnet=192.168.1.0/25", headers=auth_headers).status_code == 400
    assert client.get("/api/v1/devices?subnet=banana", headers=auth_headers).status_code == 400
    assert client.get("/api/v1/devices").status_code == 401


def test_system_docker_endpoint(client, auth_headers):
    r = client.get("/api/v1/system/docker", headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert set(body) >= {"available", "socket_present", "containers", "error"}
    assert isinstance(body["containers"], list)
    # Every surfaced container (if any) is a MosNIC container.
    for c in body["containers"]:
        assert c["name"].startswith("mosnic-") or c["name"] == "nnic-zap"
    # This build environment has no Docker socket, so the honest answer is
    # available=False; on a host WITH a socket the endpoint still
    # returns 200 with the real list — assert consistently either way.
    if not os.path.exists("/var/run/docker.sock"):
        assert body["available"] is False
        assert body["containers"] == []
        assert body["error"]
    assert client.get("/api/v1/system/docker").status_code == 401
