"""Masscan/ZMap IPv6 target filter (MosNIC 1.14.3).

Masscan 1.3.2 hard-fails at startup when handed any IPv6 target: it
demands an IPv6 source address on the adapter, and the scanner
container's eth0 is IPv4-only. Hostname targets resolve to A + AAAA
and the mixed list was passed through unfiltered, so a masscan of
www.example.com (4x IPv4 + 8x IPv6) and www.cisco.com (1x IPv4 + 2x IPv6)
failed in 0s with "masscan exited 1: [-] FAIL: failed to detect IPv6
address of interface eth0" (2026-11-30). ZMap is IPv4-only too.

The fix filters targets to IPv4 at creation (stored
expanded_targets are IPv4-only; an IPv6-only target is refused 400
with a plain-language error) and again in the runner (the safety net
for legacy rows and restarts, with the dropped count on the run's
progress note; an IPv6-only run fails plainly instead of with the
tool's cryptic exit).

DNS is stubbed throughout — no real network is touched.
"""
import os
import socket
import sys
import uuid
from pathlib import Path

import pytest

import backend.app.services.scope as scope_mod
from backend.app.database import SessionLocal
from backend.app.models import Scan, ScanStatus
from scanner.engine_common import ipv4_only_targets
from scanner.masscan_runner import run_masscan_scan
from scanner.zmap_runner import run_zmap_scan


def _write_script(path: Path, text: str) -> str:
    path.write_text(text)
    os.chmod(path, 0o755)
    return str(path)


def _make_scan(targets, expanded, ports, scan_type="masscan"):
    db = SessionLocal()
    try:
        scan = Scan(scan_type=scan_type, targets=list(targets), ports=ports,
                    status=ScanStatus.PENDING, masscan_rate=100.0,
                    masscan_banners=False, expanded_targets=list(expanded))
        db.add(scan)
        db.commit()
        return str(scan.id)
    finally:
        db.close()


def _get_scan(scan_id):
    s = SessionLocal()
    try:
        return s.query(Scan).filter(Scan.id == uuid.UUID(scan_id)).first()
    finally:
        s.close()


# --- the filter itself -----------------------------------------------------

def test_ipv4_only_targets_mixed_list():
    kept, dropped = ipv4_only_targets(
        ["192.168.1.10", "2600:9000:2553::1", "80.195.187.87",
         "2a02:26f0:1c80::1"])
    assert kept == ["192.168.1.10", "80.195.187.87"]
    assert dropped == 2


def test_ipv4_only_targets_keeps_cidr_and_range():
    kept, dropped = ipv4_only_targets(
        ["192.168.1.0/24", "192.168.1.1-10", "2001:db8::/32"])
    assert kept == ["192.168.1.0/24", "192.168.1.1-10"]
    assert dropped == 1


def test_ipv4_only_targets_ipv6_only_and_empty():
    kept, dropped = ipv4_only_targets(["2600:9000::1", "fe80::1"])
    assert kept == [] and dropped == 2
    assert ipv4_only_targets([]) == ([], 0)


# --- runner level: IPv6-only fails plainly, no binary invoked -------------

def test_masscan_run_ipv6_only_fails_plainly(db):
    scan_id = _make_scan(["ipv6only.example"],
                         ["2600:9000::1", "2600:9000::2"], "22")
    out = run_masscan_scan(scan_id, db_factory=SessionLocal)
    assert out["status"] == "failed", out
    scan = _get_scan(scan_id)
    assert scan.error and "resolved only to IPv6 addresses" in scan.error
    assert "masscan scans IPv4 only" in scan.error


def test_zmap_run_ipv6_only_fails_plainly(db):
    scan_id = _make_scan(["ipv6only.example"],
                         ["2600:9000::1", "2600:9000::2"], "22",
                         scan_type="zmap")
    out = run_zmap_scan(scan_id, db_factory=SessionLocal)
    assert out["status"] == "failed", out
    scan = _get_scan(scan_id)
    assert scan.error and "resolved only to IPv6 addresses" in scan.error
    assert "ZMap scans IPv4 only" in scan.error


# --- runner level: mixed targets scan IPv4 only ---------------------------

FAKE_MASSCAN_RECORD = '''#!/usr/bin/env python3
import json, sys
argv = sys.argv[1:]
out = argv[argv.index("-oJ") + 1]
with open(out + ".argv", "w") as f:
    f.write(" ".join(argv))
data = [{"ip": "192.168.1.10", "timestamp": "1", "ports": [
    {"port": 22, "proto": "tcp", "status": "open", "reason": "syn-ack", "ttl": 64}]}]
with open(out, "w") as f:
    json.dump(data, f)
'''

FAKE_ZMAP_RECORD = '''#!/usr/bin/env python3
import json, sys
argv = sys.argv[1:]
out = argv[argv.index("-o") + 1]
with open(out + ".argv", "w") as f:
    f.write(" ".join(argv))
row = {"success": 1, "saddr": "192.168.1.10", "sport": 22,
       "daddr": "192.168.1.10", "ttl": 64,
       "classification": "tcp_synack",
       "timestamp-str": "2026-11-30T00:00:00Z"}
with open(out, "w") as f:
    f.write(json.dumps(row) + chr(10))
'''


def test_masscan_run_mixed_targets_scans_ipv4_only(db, tmp_path, monkeypatch):
    fake = _write_script(tmp_path / "fake-masscan", FAKE_MASSCAN_RECORD)
    monkeypatch.setenv("MASSCAN_PATH", fake)
    monkeypatch.setenv("SCAN_OUTPUT_DIR", str(tmp_path))
    scan_id = _make_scan(["www.example.com"],
                         ["192.168.1.10", "2600:9000::1"], "22")
    out = run_masscan_scan(scan_id, db_factory=SessionLocal)
    assert out["status"] == "completed", out
    argv = (tmp_path / f"{scan_id}.masscan.json.argv").read_text()
    assert "192.168.1.10" in argv
    assert "2600:9000::1" not in argv
    scan = _get_scan(scan_id)
    assert scan.progress_note and "Skipped 1 IPv6 address" in scan.progress_note


def test_zmap_run_mixed_targets_scans_ipv4_only(db, tmp_path, monkeypatch):
    fake = _write_script(tmp_path / "fake-zmap", FAKE_ZMAP_RECORD)
    monkeypatch.setenv("ZMAP_PATH", fake)
    monkeypatch.setenv("SCAN_OUTPUT_DIR", str(tmp_path))
    scan_id = _make_scan(["www.example.com"],
                         ["192.168.1.10", "2600:9000::1"], "22",
                         scan_type="zmap")
    out = run_zmap_scan(scan_id, db_factory=SessionLocal)
    assert out["status"] == "completed", out
    argv = (tmp_path / f"{scan_id}.zmap.json.argv").read_text()
    assert "192.168.1.10" in argv
    assert "2600:9000::1" not in argv
    scan = _get_scan(scan_id)
    assert scan.progress_note and "Skipped 1 IPv6 address" in scan.progress_note


# --- creation path: API refuses IPv6-only, stores IPv4-only ---------------

_IPV6_ONLY = {"ipv6only.example": ["2600:9000::1", "2600:9000::2"]}
_MIXED = {"mixed.example": ["192.168.1.10", "2600:9000::1"]}


@pytest.fixture()
def stub_dns_v6(monkeypatch):
    """getaddrinfo stub: one IPv6-only name, one mixed name. Unknown
    hosts fall through to the real resolver (unlike the 1.10.1 name
    tests, which raise — the app must keep working for anything
    else)."""
    real_getaddrinfo = socket.getaddrinfo

    def _fake_getaddrinfo(host, port, *args, **kwargs):
        table = {**_IPV6_ONLY, **_MIXED}
        if host in table:
            out = []
            for ip in table[host]:
                family = socket.AF_INET6 if ":" in ip else socket.AF_INET
                sockaddr = (ip, 0, 0, 0) if family == socket.AF_INET6 else (ip, 0)
                out.append((family, socket.SOCK_STREAM, 6, "", sockaddr))
            return out
        return real_getaddrinfo(host, port, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo)
    monkeypatch.setattr(scope_mod, "system_search_domains", lambda: [])
    monkeypatch.setattr(scope_mod, "fetch_ct_subdomains",
                        lambda domain, timeout=15.0: [])


@pytest.mark.parametrize("slug", ["masscan", "zmap"])
def test_create_run_rejects_ipv6_only_hostname(client, auth_headers,
                                               stub_dns_v6, slug):
    r = client.put("/api/v1/settings", json={f"{slug}_enabled": True},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    r = client.post(f"/api/v1/{slug}-runs",
                    json={"targets": ["ipv6only.example"], "ports": "22"},
                    headers=auth_headers)
    assert r.status_code == 400, r.text
    assert "resolved only to IPv6 addresses" in r.json()["detail"]
    assert "scans IPv4 only" in r.json()["detail"]


@pytest.mark.parametrize("slug", ["masscan", "zmap"])
def test_create_run_mixed_hostname_stores_ipv4_only(client, auth_headers,
                                                    stub_dns_v6, slug):
    r = client.put("/api/v1/settings", json={f"{slug}_enabled": True},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    r = client.post(f"/api/v1/{slug}-runs",
                    json={"targets": ["mixed.example"], "ports": "22"},
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["expanded_targets"] == ["192.168.1.10"]
    assert body["progress_note"] and "Skipped 1 IPv6 address" in body["progress_note"]
    # No cleanup delete here: the run is PENDING and the delete
    # endpoint refuses pending runs (cancel first). The conftest db
    # fixture drops all tables at teardown, so the test's own row
    # never survives the test; and its Celery enqueue failed
    # harmlessly in tests (no broker), so no task exists.
