"""Patch tracking 1.28.2 fixes — the list-vs-detail state mismatch
and the Debian epoch version parse.

Bug (found live in 1.28.1): GET /patch/devices said 192.168.1.20
was vulnerable (7 signals) while GET /patch/devices/{id} said
unknown (2 signals). Root cause: the detail endpoint called
compute_device_patch_state with NO engine_signals, while the bulk
path gathers them — so the detail view only ever saw Device/Port
signals and understated devices whose verdict comes from SSH/WMI/
WhatWeb runs. The HostDetail patch card renders the detail
endpoint, so it understated the same device.

Also fixed here: the version parser choked on a dpkg epoch prefix
("1:9.6p1-3ubuntu13.20" → "could not parse", version None) — the
bare-version fallback regexes in parse_openssh / parse_openssl
were anchored at the string start and the epoch "1:" blocked them.

Every test runs against a scratch patch cache (PATCH_CACHE_PATH /
PATCH_ALERTS_PATH / KEV_CACHE_PATH env overrides) so the live
REPORTS_DIR cache is never touched. Network is never used.
"""
import time
import uuid

import pytest

from backend.app.database import SessionLocal
from backend.app.models import Device, Port
from backend.app.services import patch as patch_svc

DEVICE_IP = "192.168.99.10"
HIGH_CVE = "CVE-2024-90002"


# --- helpers ---------------------------------------------------------------

def _db():
    return SessionLocal()


@pytest.fixture(autouse=True)
def _scratch_cache(monkeypatch, tmp_path):
    """Scratch cache/alerts/KEV files for every test, plus a schema
    for the pure-DB tests (mirrors test_patch_tracking_1280.py)."""
    monkeypatch.setenv("PATCH_CACHE_PATH", str(tmp_path / "patch_cache.json"))
    monkeypatch.setenv("PATCH_ALERTS_PATH", str(tmp_path / "patch_alerts.json"))
    monkeypatch.setenv("KEV_CACHE_PATH", str(tmp_path / "kev_cache.json"))
    from backend.app.database import Base, engine
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    yield


def _seed_device(ip=DEVICE_IP, hostname="patch-test.local"):
    s = _db()
    d = Device(ip=ip, hostname=hostname, status="active")
    s.add(d)
    s.commit()
    did = str(d.id)
    s.close()
    return did


def _seed_port(device_id, port=22, service_product=None,
               service_version=None, service_name=None):
    s = _db()
    p = Port(device_id=uuid.UUID(device_id), port=port, state="open",
             service_name=service_name or service_product,
             service_product=service_product,
             service_version=service_version)
    s.add(p)
    s.commit()
    s.close()


def _seed_ssh_run(ip=DEVICE_IP, package_version="1:9.6p1-3ubuntu13.20"):
    """A completed SSH run for the device: an os row (Ubuntu 24.04)
    plus one openssh-server package row carrying a dpkg epoch
    version. Mirrors tests/test_ssh_1280.py's seeding shape."""
    from backend.app.models import engine_result_model, engine_run_model
    s = _db()
    run = engine_run_model("ssh")(target=ip, options={},
                                  status="completed")
    s.add(run)
    s.commit()
    result_model = engine_result_model("ssh")
    s.add(result_model(
        run_id=run.id, kind="os", value="Ubuntu 24.04.1 LTS",
        source="ssh",
        extra={"host": ip, "os_release": {
            "ID": "ubuntu", "VERSION_ID": "24.04",
            "PRETTY_NAME": "Ubuntu 24.04.1 LTS"}}))
    s.add(result_model(
        run_id=run.id, kind="package",
        value=f"openssh-server {package_version}", source="ssh",
        extra={"host": ip, "name": "openssh-server",
               "version": package_version,
               "distro_family": "debian"}))
    s.commit()
    s.close()


def _cache_entry(cves, fetched_at=None):
    return {"product": "openssh",
            "fetched_at": fetched_at if fetched_at is not None else time.time(),
            "status": "ok", "total_results": len(cves),
            "stored": len(cves), "truncated": False, "cves": cves}


def _cve_record(cve_id, start_incl=None, end_excl=None, end_incl=None,
                score=9.8, band="critical"):
    rng = {"cpe": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
           "version": "*"}
    if start_incl is not None:
        rng["versionStartIncluding"] = start_incl
    if end_excl is not None:
        rng["versionEndExcluding"] = end_excl
    if end_incl is not None:
        rng["versionEndIncluding"] = end_incl
    return {"id": cve_id, "published": "2024-01-01T00:00:00.000",
            "lastModified": "2024-01-02T00:00:00.000",
            "ranges": [rng], "score": score, "band": band}


def _write_cache(products=None):
    cache = {}
    if products is not None:
        cache["products"] = products
    patch_svc.save_patch_cache(cache)
    return cache


# --- 1. epoch-prefixed versions parse --------------------------------------

def test_parsers_dpkg_epoch_prefix():
    # The live 1.28.1 case: a dpkg epoch version came back "could not
    # parse" with version None in the detail signal.
    assert patch_svc.parse_openssh("1:9.6p1-3ubuntu13.20")[0] == "9.6p1"
    assert patch_svc.parse_openssh("1:8.9p1-3ubuntu0.4")[0] == "8.9p1"
    assert patch_svc.parse_openssh("1:10.3-1ubuntu1")[0] == "10.3"
    assert patch_svc.parse_openssl("1:3.0.2-0ubuntu1")[0] == "3.0.2"
    # Previously-passing shapes still parse (no regression).
    assert patch_svc.parse_openssh(
        "OpenSSH_8.9p1 Ubuntu-3ubuntu0.1")[0] == "8.9p1"
    assert patch_svc.parse_openssh("OpenSSH_9.6p1 Ubuntu-3ubuntu13.16")[0] == "9.6p1"
    assert patch_svc.parse_openssh("OpenSSH_10.3")[0] == "10.3"
    assert patch_svc.parse_openssh("8.9p1")[0] == "8.9p1"
    assert patch_svc.parse_openssl("OpenSSL 1.1.1f  31 Mar 2020")[0] == "1.1.1f"
    assert patch_svc.parse_openssl("3.0.2")[0] == "3.0.2"
    # Junk still parses to None.
    assert patch_svc.parse_openssh("garbage with no version") is None
    assert patch_svc.parse_openssl("garbage with no version") is None


# --- 2. list and detail agree ----------------------------------------------

def test_list_and_detail_agree_with_engine_signals(client, auth_headers):
    did = _seed_device()
    _seed_port(did, port=22, service_product="openssh",
               service_version="OpenSSH_8.9p1", service_name="ssh")
    _seed_ssh_run()
    _write_cache(products={"openssh": _cache_entry([
        _cve_record(HIGH_CVE, start_incl="8.0", end_excl="9.8")])})

    r = client.get("/api/v1/patch/devices", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["total"] == 1
    row = r.json()["devices"][0]
    assert row["state"] == "vulnerable"

    r = client.get(f"/api/v1/patch/devices/{did}", headers=auth_headers)
    assert r.status_code == 200, r.text
    detail = r.json()
    # Same verdict in both views (1.28.1: list vulnerable, detail unknown).
    assert detail["state"] == row["state"] == "vulnerable"
    # Same signals in both views, keyed by (source, product, parsed).
    def _sigkey(s):
        return (s.get("source"), s.get("product"), s.get("parsed"))
    assert sorted(map(_sigkey, detail["signals"])) == sorted(
        map(_sigkey, row["signals"]))
    assert len(detail["signals"]) == len(row["signals"])
    # The SSH engine signal is present in the detail view, parsed —
    # not "could not parse" with version None (the epoch bug).
    ssh_sigs = [s for s in detail["signals"]
                if s.get("source") == "ssh"
                and s.get("product") == "openssh"]
    assert len(ssh_sigs) == 1, detail["signals"]
    assert ssh_sigs[0]["parsed"] == "9.6p1"
    assert "could not parse" not in (ssh_sigs[0].get("reason") or "")
    assert ssh_sigs[0]["distro_version"] == "1:9.6p1-3ubuntu13.20"
