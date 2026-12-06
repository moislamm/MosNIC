"""Inventory patch filter / group-by, server-side (1.30.0 audit G1).

Before 1.30.0 the Inventory patch filter sent `patch_state` on every
list fetch and the backend silently ignored it (no such parameter on
list_devices), so picking a patch state returned the unfiltered list;
"Group by patch status" 400d (no `patch` in GROUP_BY_KEYS). The
client-side patchMap join (GET /patch/devices, capped at 1000 rows)
mis-grouped and mis-chipped beyond that.

These tests pin the server-side fix, mirroring the drift pattern:
- `?patch_state=` filters the list, the groups and the export.
- `group_by=patch` groups (single + two-level) with state keys and
  display labels, and drills into a group.
- Rows carry `patch_state` for patch.view holders (the chip +
  group bookkeeping) — no client-side join any more.
- An unknown `patch_state` / patch group is a 400 naming the value.

Seeding mirrors tests/test_patch_tracking_1_28_2.py: one device with
an SSH run carrying openssh-server 9.6p1 + a scratch NVD cache entry
covering < 9.8 (vulnerable), one device with no signals (unknown).
Test IPs are 192.168.99.x — RFC1918, never the real inventory.
"""
from __future__ import annotations

import time
import uuid

import pytest

from backend.app.database import SessionLocal
from backend.app.models import Device
from backend.app.services import patch as patch_svc

VULN_IP = "192.168.99.10"
UNKNOWN_IP = "192.168.99.11"
HIGH_CVE = "CVE-2024-90002"


def _db():
    return SessionLocal()


@pytest.fixture(autouse=True)
def _scratch_cache(monkeypatch, tmp_path):
    """Scratch patch cache (never the live REPORTS_DIR cache) + a
    fresh schema, mirroring test_patch_tracking_1_28_2.py."""
    monkeypatch.setenv("PATCH_CACHE_PATH", str(tmp_path / "patch_cache.json"))
    monkeypatch.setenv("PATCH_ALERTS_PATH", str(tmp_path / "patch_alerts.json"))
    monkeypatch.setenv("KEV_CACHE_PATH", str(tmp_path / "kev_cache.json"))
    from backend.app.database import Base, engine
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    yield


def _seed_device(ip, hostname):
    s = _db()
    d = Device(ip=ip, hostname=hostname, status="active")
    s.add(d)
    s.commit()
    did = str(d.id)
    s.close()
    return did


def _seed_vulnerable_device():
    """Device + completed SSH run (Ubuntu 24.04, openssh-server
    9.6p1) + an open-port banner (OpenSSH 8.9p1) + a cache entry
    whose CVE range covers it. The banner signal is what judges
    vulnerable here (the SSH distro signal alone is "unknown — no
    distro fix data", the 1.28.2 test's shape exactly)."""
    from backend.app.models import Port, engine_result_model, engine_run_model
    did = _seed_device(VULN_IP, "vuln-test.local")
    s = _db()
    s.add(Port(device_id=uuid.UUID(did), port=22, state="open",
               service_name="ssh", service_product="openssh",
               service_version="OpenSSH_8.9p1"))
    s.commit()
    s.close()
    s = _db()
    run = engine_run_model("ssh")(target=VULN_IP, options={}, status="completed")
    s.add(run)
    s.commit()
    result_model = engine_result_model("ssh")
    s.add(result_model(
        run_id=run.id, kind="os", value="Ubuntu 24.04.1 LTS",
        source="ssh",
        extra={"host": VULN_IP, "os_release": {
            "ID": "ubuntu", "VERSION_ID": "24.04",
            "PRETTY_NAME": "Ubuntu 24.04.1 LTS"}}))
    s.add(result_model(
        run_id=run.id, kind="package",
        value="openssh-server 1:9.6p1-3ubuntu13.20", source="ssh",
        extra={"host": VULN_IP, "name": "openssh-server",
               "version": "1:9.6p1-3ubuntu13.20",
               "distro_family": "debian"}))
    s.commit()
    s.close()
    cache = {"products": {"openssh": {
        "product": "openssh", "fetched_at": time.time(),
        "status": "ok", "total_results": 1, "stored": 1,
        "truncated": False,
        "cves": [{"id": HIGH_CVE, "published": "2024-01-01T00:00:00.000",
                  "lastModified": "2024-01-02T00:00:00.000",
                  "ranges": [{"cpe": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
                              "version": "*",
                              "versionStartIncluding": "8.0",
                              "versionEndExcluding": "9.8"}],
                  "score": 9.8, "band": "critical"}]}}}
    patch_svc.save_patch_cache(cache)
    return did


def _seed_both():
    vuln = _seed_vulnerable_device()
    unknown = _seed_device(UNKNOWN_IP, "unknown-test.local")
    return vuln, unknown


def _ips(rows):
    return sorted(r["ip"] for r in rows)


def test_patch_state_filter_lists_only_matching(client, auth_headers):
    _seed_both()
    r = client.get("/api/v1/devices?patch_state=vulnerable", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert _ips(r.json()) == [VULN_IP]
    r = client.get("/api/v1/devices?patch_state=unknown", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert _ips(r.json()) == [UNKNOWN_IP]
    r = client.get("/api/v1/devices?patch_state=ok", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json() == []
    # No filter: both rows, each carrying its state (the chip source).
    r = client.get("/api/v1/devices", headers=auth_headers)
    assert r.status_code == 200, r.text
    by_ip = {row["ip"]: row.get("patch_state") for row in r.json()}
    assert by_ip == {VULN_IP: "vulnerable", UNKNOWN_IP: "unknown"}


def test_patch_state_filter_rejects_unknown_value(client, auth_headers):
    _seed_both()
    r = client.get("/api/v1/devices?patch_state=bogus", headers=auth_headers)
    assert r.status_code == 400
    assert "patch_state must be one of" in r.text


def test_patch_group_by_counts_and_drills(client, auth_headers):
    _seed_both()
    r = client.get("/api/v1/devices/groups?group_by=patch", headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["total"] == 2
    by_key = {g["key"]: g for g in body["groups"]}
    assert by_key["vulnerable"]["count"] == 1
    assert by_key["unknown"]["count"] == 1
    assert by_key["vulnerable"]["label"] == "Vulnerable"
    # Drill into a group: the list shows exactly that group's rows.
    r = client.get("/api/v1/devices?group_by=patch&group=vulnerable",
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    assert _ips(r.json()) == [VULN_IP]
    # The group filter and the state filter agree.
    r = client.get("/api/v1/devices/groups?group_by=patch&patch_state=vulnerable",
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["total"] == 1
    assert r.json()["groups"] == [
        {"key": "vulnerable", "label": "Vulnerable", "count": 1}]
    # An unknown patch group is a 400 naming the value.
    r = client.get("/api/v1/devices?group_by=patch&group=bogus",
                   headers=auth_headers)
    assert r.status_code == 400
    assert "Unknown patch group" in r.text


def test_patch_group_by_two_levels(client, auth_headers):
    _seed_both()
    r = client.get("/api/v1/devices/groups?group_by=patch&subgroup_by=status",
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["total"] == 2
    for g in r.json()["groups"]:
        assert sum(sg["count"] for sg in g["subgroups"]) == g["count"]
    r = client.get("/api/v1/devices/groups?group_by=status&subgroup_by=patch",
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["total"] == 2
    subs = r.json()["groups"][0]["subgroups"]
    assert {sg["key"] for sg in subs} == {"vulnerable", "unknown"}


def test_patch_state_filter_applies_to_export(client, auth_headers):
    _seed_both()
    r = client.get("/api/v1/devices/export?patch_state=vulnerable",
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    assert VULN_IP in r.text
    assert UNKNOWN_IP not in r.text
    r = client.get("/api/v1/devices/export?patch_state=bogus",
                   headers=auth_headers)
    assert r.status_code == 400


def test_grouping_service_knows_patch():
    from backend.app.services.inventory_grouping import (
        GROUP_BY_KEYS, group_devices, group_key)
    assert "patch" in GROUP_BY_KEYS
    assert group_key({"patch_state": "vulnerable"}, "patch") == "vulnerable"
    # A dict without a state groups under "unknown" — the same state
    # the patch rollup assigns a device with no version data.
    assert group_key({}, "patch") == "unknown"
    groups = group_devices([{"patch_state": "vulnerable"},
                            {"patch_state": "unknown"},
                            {"patch_state": "vulnerable"}], "patch")
    assert [(g["key"], g["count"]) for g in groups] == [
        ("vulnerable", 2), ("unknown", 1)]
