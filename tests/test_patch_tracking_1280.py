"""Patch tracking (1.28.0 authenticated deep scan) — version
matching, distro-tracker join, posture score component, RBAC,
kill-switch, report tiers, vault rule, KEV alert suppression.

Every test runs against a scratch patch cache (PATCH_CACHE_PATH /
PATCH_ALERTS_PATH / KEV_CACHE_PATH env overrides) so the live
REPORTS_DIR cache is never touched. Network is never used: NVD and
OSV payloads are canned and injected via the fetcher hooks.
"""
import json
import os
import re
import shutil
import subprocess
import time
import uuid
from pathlib import Path

import pytest

from backend.app.auth import hash_password
from backend.app.database import SessionLocal
from backend.app.models import (Device, Port, PostureHistory, Report,
                                Role, Setting, User,
                                VulnerabilityFinding)
from backend.app.services import patch as patch_svc
from backend.app.services import notifications as notif_svc
from backend.app.services.posture import compute_device_score
from backend.app.services.reports import generate_report_file

pdftotext = shutil.which("pdftotext")

# --- canned CVE ids (fictional, never real NVD records) --------------------
KEV_CVE = "CVE-2024-90001"
HIGH_CVE = "CVE-2024-90002"
TRACKER_CVE = "CVE-2023-38408"
DEVICE_IP = "192.168.99.10"


# --- helpers ---------------------------------------------------------------

def _db():
    return SessionLocal()


def _set_setting(key, value):
    s = _db()
    row = s.query(Setting).filter(Setting.key == key).first()
    if row is None:
        s.add(Setting(key=key, value=value))
    else:
        row.value = value
    s.commit()
    s.close()


def _seed_device(ip=DEVICE_IP, hostname="patch-test.local", os_name=None,
                 sysdescr=None, wmi_os_name=None, wmi_os_build=None):
    s = _db()
    d = Device(ip=ip, hostname=hostname, os_name=os_name,
               snmp_sysdescr=sysdescr, wmi_os_name=wmi_os_name,
               status="active")
    if wmi_os_build is not None:
        d.wmi_os_build = wmi_os_build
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


def _write_cache(products=None, distro=None):
    cache = {}
    if products is not None:
        cache["products"] = products
    if distro is not None:
        cache["distro"] = distro
    patch_svc.save_patch_cache(cache)
    return cache


def _nvd_vuln(cve_id, start_incl, end_excl, score=9.8):
    return {"cve": {
        "id": cve_id, "published": "2024-01-01T00:00:00.000",
        "configurations": [{"nodes": [{"cpeMatch": [{
            "criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
            "vulnerable": True,
            "versionStartIncluding": start_incl,
            "versionEndExcluding": end_excl}]}]}],
        "metrics": {"cvssMetricV31": [{"cvssData": {
            "baseScore": score, "baseSeverity": "CRITICAL"}}]}}}


def _nvd_fetcher(cves):
    def fetch(url):
        return {"totalResults": len(cves), "vulnerabilities": cves}
    return fetch


def _pdf_text(pdf_bytes):
    return subprocess.run([pdftotext, "-", "-"], input=pdf_bytes,
                          capture_output=True, check=True).stdout.decode()


@pytest.fixture(autouse=True)
def _scratch_cache(monkeypatch, tmp_path):
    """Scratch cache/alerts/KEV files for every test, plus a schema
    for the pure-DB tests (the conftest `db` fixture only creates
    one when a test requests it)."""
    monkeypatch.setenv("PATCH_CACHE_PATH", str(tmp_path / "patch_cache.json"))
    monkeypatch.setenv("PATCH_ALERTS_PATH", str(tmp_path / "patch_alerts.json"))
    monkeypatch.setenv("KEV_CACHE_PATH", str(tmp_path / "kev_cache.json"))
    from backend.app.database import Base, engine
    # Fresh schema per test (mirrors conftest's `db` fixture, which
    # only runs when a test requests it — pure-DB tests here would
    # otherwise see the previous test's rows, e.g. a duplicate IP).
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    yield


# --- 1. parsers ------------------------------------------------------------

def test_parsers_real_strings():
    # OpenSSH banner with an Ubuntu backport revision: the upstream
    # version is what NVD judges; the revision is the tracker's job.
    parsed, _key = patch_svc.parse_openssh(
        "OpenSSH_8.9p1 Ubuntu-3ubuntu0.1, OpenSSL 3.0.2 15 Mar 2022")
    assert parsed == "8.9p1"
    parsed, _key = patch_svc.parse_openssh("OpenSSH_9.6p1 Ubuntu-3ubuntu13.16")
    assert parsed == "9.6p1"
    parsed, _key = patch_svc.parse_openssh("OpenSSH_10.3p1")
    assert parsed == "10.3p1"
    # nginx / apache / openssl banners.
    assert patch_svc.parse_nginx("nginx/1.18.0")[0] == "1.18.0"
    assert patch_svc.parse_nginx("nginx 1.18.0")[0] == "1.18.0"
    assert patch_svc.parse_apache("Apache/2.4.41 (Ubuntu)")[0] == "2.4.41"
    assert patch_svc.parse_openssl("OpenSSL 1.1.1f  31 Mar 2020")[0] == "1.1.1f"
    # OS + kernel.
    assert patch_svc.parse_ubuntu_os("Ubuntu 22.04.5 LTS")[0] == "22.04"
    assert patch_svc.parse_debian_os("Debian GNU/Linux 11 (bullseye)")[0] == "11"
    assert patch_svc.parse_kernel("5.15.0-91-generic")[0] == "5.15.0-91"
    # Windows needs caption + build.
    parsed, _key, edition = patch_svc.parse_windows(
        "Microsoft Windows 10 Pro", 19045)
    assert parsed == "10.0.19045" and edition == "windows_10"
    assert patch_svc.parse_windows("Microsoft Windows 10 Pro") is None
    # OPNsense sysDescr.
    assert patch_svc.parse_opnsense("OPNsense 24.7.1")[0] == "24.7.1"


def test_parsers_unparseable():
    # A Nmap OS-guess range never parses — unknown, never a guess.
    assert patch_svc.parse_ubuntu_os("Linux 3.10 - 4.11") is None
    assert patch_svc.parse_debian_os("Linux 3.10 - 4.11") is None
    # Empty / junk parses to None for every parser.
    for fn in (patch_svc.parse_openssh, patch_svc.parse_nginx,
               patch_svc.parse_apache, patch_svc.parse_openssl,
               patch_svc.parse_ubuntu_os, patch_svc.parse_debian_os,
               patch_svc.parse_kernel, patch_svc.parse_opnsense):
        assert fn("") is None, fn.__name__
        assert fn(None) is None, fn.__name__
        assert fn("garbage with no version") is None, fn.__name__
    # A Cisco sysDescr is honestly not-covered: no OPNsense token,
    # never force-fitted to a product.
    assert patch_svc.parse_opnsense(
        "Cisco IOS Software, C3560 Software (C3560-IPBASEK9-M), "
        "Version 15.0(2)SE, RELEASE SOFTWARE") is None


def test_cisco_sysdescr_is_not_covered():
    did = _seed_device(
        sysdescr="Cisco IOS Software, C3560 Software (C3560-IPBASEK9-M), "
                 "Version 15.0(2)SE, RELEASE SOFTWARE")
    s = _db()
    d = s.query(Device).filter(Device.id == uuid.UUID(did)).first()
    signals = patch_svc.gather_device_signals(s, d)
    s.close()
    assert len(signals) == 1
    assert signals[0]["product"] is None
    assert signals[0]["source"] == "snmp"
    st = patch_svc.compute_device_patch_state(_db(), d, allow_fetch=False)
    assert st["state"] == "not-covered"


# --- 2. the backport case --------------------------------------------------

def test_dpkg_compare_backport():
    # Same upstream 8.9p1; the distro revision decides.
    assert patch_svc.dpkg_compare("8.9p1-3ubuntu0.1", "8.9p1-3ubuntu0.4") == -1
    assert patch_svc.dpkg_compare("8.9p1-3ubuntu0.4", "8.9p1-3ubuntu0.1") == 1
    assert patch_svc.dpkg_compare("8.9p1-3ubuntu0.4", "8.9p1-3ubuntu0.4") == 0
    assert patch_svc.dpkg_compare("1:8.9p1-3ubuntu0.1", "8.9p1-3ubuntu0.4") == 1
    assert patch_svc.upstream_of_distro_version("8.9p1-3ubuntu0.1") == "8.9p1"
    assert patch_svc.upstream_of_distro_version("2.4.41-4ubuntu3") == "2.4.41"


def _distro_signal(installed, package="openssh-server", release="22.04"):
    parsed, vkey = patch_svc.parse_openssh(f"OpenSSH_{installed}")
    return {"product": "openssh", "label": "OpenSSH", "raw": installed,
            "parsed": parsed, "version_key": vkey, "source": "ssh",
            "distro": "ubuntu", "distro_version": installed,
            "package": package, "release": release}


def _tracker_entry(fixed, cve_id=TRACKER_CVE):
    return {"package": "openssh-server", "ecosystem": "Ubuntu:22.04:LTS",
            "fetched_at": time.time(), "status": "ok",
            "vulns": [{"id": f"UBUNTU-{cve_id}", "upstream_cves": [cve_id],
                       "fixed": fixed, "fixed_all": [fixed],
                       "affected_versions": []}]}


def test_backport_tracker_wins_over_nvd():
    """Installed 8.9p1-3ubuntu0.1 is BELOW the tracker fix
    8.9p1-3ubuntu0.4 → vulnerable with the tracker fixed-in. Installed
    AT the fix → ok, and the reason says the tracker overruled NVD's
    upstream range (which still lists 8.9p1 as affected)."""
    nvd = _cache_entry([_cve_record(
        TRACKER_CVE, start_incl="8.0", end_excl="9.0")])
    # Installed below the fix.
    _write_cache(products={"openssh": nvd},
                 distro={"openssh-server|Ubuntu:22.04:LTS":
                         _tracker_entry("8.9p1-3ubuntu0.4")})
    cache = patch_svc.load_patch_cache()
    sig = _distro_signal("8.9p1-3ubuntu0.1")
    patch_svc.evaluate_signal(sig, cache, kev_cves=set(), allow_fetch=False)
    assert sig["state"] == "vulnerable"
    assert sig["fixed_in"] == "8.9p1-3ubuntu0.4"
    assert sig["cves"][0]["id"] == TRACKER_CVE
    # Installed at the fix: the tracker says fixed even though NVD's
    # upstream range still covers 8.9p1 — the tracker wins.
    sig = _distro_signal("8.9p1-3ubuntu0.4")
    patch_svc.evaluate_signal(sig, cache, kev_cves=set(), allow_fetch=False)
    assert sig["state"] == "ok"
    assert "Fixed in 8.9p1-3ubuntu0.4 per the Ubuntu tracker" in sig["reason"]


def test_distro_signal_no_tracker_data_is_unknown():
    """Only NVD data for a distro package → unknown with reason
    'no distro fix data' — NVD's upstream range must NOT judge a
    distro package on its own."""
    nvd = _cache_entry([_cve_record(
        TRACKER_CVE, start_incl="8.0", end_excl="9.0")])
    _write_cache(products={"openssh": nvd})  # no distro entry at all
    cache = patch_svc.load_patch_cache()
    sig = _distro_signal("8.9p1-3ubuntu0.1")
    patch_svc.evaluate_signal(sig, cache, kev_cves=set(), allow_fetch=False)
    assert sig["state"] == "unknown"
    assert "no distro fix data" in sig["reason"]


# --- 3. NVD range evaluation -----------------------------------------------

def test_nvd_range_evaluation():
    vkey = patch_svc.version_key("8.9p1")
    # versionEndExcluding present → fixed-in returned.
    cve = _cve_record(HIGH_CVE, start_incl="8.0", end_excl="9.0")
    affected, fixed = patch_svc.cve_range_match(cve, vkey)
    assert affected is True and fixed == "9.0"
    # Only versionEndIncluding → affected, but no fixed version
    # published (never an invented one).
    cve = _cve_record(HIGH_CVE, start_incl="8.0", end_incl="8.9p1")
    affected, fixed = patch_svc.cve_range_match(cve, vkey)
    assert affected is True and fixed is None
    # Outside the range → no match.
    affected, fixed = patch_svc.cve_range_match(
        cve, patch_svc.version_key("9.0"))
    assert affected is False and fixed is None
    # Exact-version criteria matches only that version.
    cve = {"id": HIGH_CVE, "ranges": [
        {"cpe": "cpe:2.3:a:openbsd:openssh:8.9p1:*:*:*:*:*:*:*",
         "version": "8.9p1"}]}
    assert patch_svc.cve_range_match(cve, vkey)[0] is True
    assert patch_svc.cve_range_match(
        cve, patch_svc.version_key("9.6p1"))[0] is False


def test_upstream_signal_evaluation():
    """A port/banner signal (no distro) is judged on NVD ranges:
    vulnerable with fixed-in from versionEndExcluding; a version
    outside every range is ok; an unavailable NVD with no cache is
    unknown, never a 500."""
    nvd = _cache_entry([
        _cve_record(HIGH_CVE, start_incl="8.0", end_excl="9.0"),
        _cve_record("CVE-2024-90003", start_incl="8.0", end_incl="8.9p1",
                    score=8.5, band="high"),
    ])
    _write_cache(products={"openssh": nvd})
    cache = patch_svc.load_patch_cache()
    parsed, vkey = patch_svc.parse_openssh("OpenSSH_8.9p1")
    sig = {"product": "openssh", "label": "OpenSSH", "raw": "OpenSSH_8.9p1",
           "parsed": parsed, "version_key": vkey, "source": "nmap"}
    patch_svc.evaluate_signal(sig, cache, kev_cves=set(), allow_fetch=False)
    assert sig["state"] == "vulnerable"
    assert sig["fixed_in"] == "9.0"
    assert sig["cves"][0]["id"] == HIGH_CVE
    # The versionEndIncluding-only CVE is also listed, with no
    # fixed version published.
    assert any(c["id"] == "CVE-2024-90003" and c["fixed_in"] is None
               for c in sig["cves"])
    # 9.6p1 is outside both ranges → ok.
    parsed, vkey = patch_svc.parse_openssh("OpenSSH_9.6p1")
    sig2 = {"product": "openssh", "label": "OpenSSH", "raw": "OpenSSH_9.6p1",
            "parsed": parsed, "version_key": vkey, "source": "nmap"}
    patch_svc.evaluate_signal(sig2, cache, kev_cves=set(), allow_fetch=False)
    assert sig2["state"] == "ok"
    # No cache at all → unknown, not a 500.
    patch_svc.save_patch_cache({})
    sig3 = {"product": "openssh", "label": "OpenSSH", "raw": "OpenSSH_8.9p1",
            "parsed": "8.9p1", "version_key": patch_svc.version_key("8.9p1"),
            "source": "nmap"}
    patch_svc.evaluate_signal(sig3, patch_svc.load_patch_cache(),
                              kev_cves=set(), allow_fetch=False)
    assert sig3["state"] == "unknown"
    assert "unavailable" in sig3["reason"]


# --- 4. state roll-up ------------------------------------------------------

def test_state_rollup_worst_wins():
    def sig(state):
        return {"state": state, "label": "OpenSSH", "parsed": "8.9p1",
                "raw": "OpenSSH_8.9p1", "cves": []}
    state, _r = patch_svc._rollup_state(
        [sig("ok"), sig("vulnerable"), sig("unknown")])
    assert state == "vulnerable"
    state, _r = patch_svc._rollup_state([sig("vulnerable"), sig("vulnerable-kev")])
    assert state == "vulnerable-kev"
    state, _r = patch_svc._rollup_state([sig("ok"), sig("not-covered")])
    assert state == "ok"
    state, _r = patch_svc._rollup_state([sig("unknown"), sig("not-covered")])
    assert state == "unknown"
    # Only not-covered stays not-covered.
    state, reason = patch_svc._rollup_state([sig("not-covered")])
    assert state == "not-covered"
    # No signals at all is unknown, never ok.
    state, _r = patch_svc._rollup_state([])
    assert state == "unknown"


# --- 5. cache TTL ----------------------------------------------------------

def test_cache_ttl():
    def boom(url):
        raise AssertionError("must not fetch on a fresh cache")
    fresh = _cache_entry([_cve_record(HIGH_CVE, "8.0", "9.0")])
    _write_cache(products={"openssh": fresh})
    entry, cached = patch_svc.ensure_product_advisories(
        "openssh", fetcher=boom)
    assert cached is True and entry["status"] == "ok"
    # Stale (25 h) → refetch with the injected fetcher.
    stale = _cache_entry([_cve_record(HIGH_CVE, "8.0", "9.0")],
                         fetched_at=time.time() - 25 * 3600)
    _write_cache(products={"openssh": stale})
    entry, cached = patch_svc.ensure_product_advisories(
        "openssh", fetcher=_nvd_fetcher(
            [_nvd_vuln(KEV_CVE, "8.0", "9.0")]))
    assert cached is False
    assert entry["status"] == "ok"
    assert [c["id"] for c in entry["cves"]] == [KEV_CVE]
    # Failure cached 1 h: a 30-minute-old failure is served, not refetched.
    failed = {"product": "openssh", "fetched_at": time.time() - 1800,
              "status": "unavailable", "cves": [], "error": "boom"}
    _write_cache(products={"openssh": failed})
    entry, cached = patch_svc.ensure_product_advisories(
        "openssh", fetcher=boom)
    assert cached is True and entry["status"] == "unavailable"
    # Failure older than 1 h → refetch.
    failed_old = dict(failed, fetched_at=time.time() - 3700)
    _write_cache(products={"openssh": failed_old})
    entry, cached = patch_svc.ensure_product_advisories(
        "openssh", fetcher=_nvd_fetcher(
            [_nvd_vuln(KEV_CVE, "8.0", "9.0")]))
    assert cached is False and entry["status"] == "ok"


# --- 6. API ----------------------------------------------------------------

def _seed_vulnerable_device():
    did = _seed_device()
    _seed_port(did, port=22, service_product="openssh",
               service_version="OpenSSH_8.9p1", service_name="ssh")
    _write_cache(products={"openssh": _cache_entry([
        _cve_record(HIGH_CVE, start_incl="8.0", end_excl="9.0")])})
    return did


def test_api_summary_and_devices(client, auth_headers):
    did = _seed_vulnerable_device()
    r = client.get("/api/v1/patch/summary", headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["counts"]["vulnerable"] == 1
    assert body["devices_total"] == 1
    assert body["status"] == "ok"
    assert body["products_covered"] == sorted(patch_svc.PRODUCTS.keys())
    r = client.get("/api/v1/patch/devices", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.headers.get("x-total-count") == "1"
    assert r.json()["total"] == 1
    row = r.json()["devices"][0]
    assert row["state"] == "vulnerable"
    assert row["ip"] == DEVICE_IP
    assert row["signals"][0]["product"] == "openssh"
    assert row["signals"][0]["source"] == "nmap"
    # Pagination + state filter.
    r = client.get("/api/v1/patch/devices?state=ok", headers=auth_headers)
    assert r.headers.get("x-total-count") == "0"
    r = client.get("/api/v1/patch/devices?skip=1", headers=auth_headers)
    assert r.json()["devices"] == []
    # Detail + 404.
    r = client.get(f"/api/v1/patch/devices/{did}", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["state"] == "vulnerable"
    r = client.get(f"/api/v1/patch/devices/{uuid.uuid4()}", headers=auth_headers)
    assert r.status_code == 404


def test_api_summary_cold_cache_is_unavailable_not_500(client, auth_headers):
    _seed_device()
    r = client.get("/api/v1/patch/summary", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "unavailable"
    assert r.json()["counts"]["unknown"] == 1
    r = client.get("/api/v1/patch/devices", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["devices"][0]["state"] == "unknown"


def test_api_refresh(client, auth_headers):
    _seed_vulnerable_device()
    # Unknown product → 400.
    r = client.post("/api/v1/patch/refresh", json={"products": ["nope"]},
                    headers=auth_headers)
    assert r.status_code == 400, r.text
    # Fresh cache → the refresh is served from cache, no network.
    r = client.post("/api/v1/patch/refresh", json={"products": ["openssh"]},
                    headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["products"]["openssh"]["status"] == "ok"
    assert body["products"]["openssh"]["cached"] is True
    assert body["devices_covered"].get("openssh") == 1


# --- 7. RBAC gates ---------------------------------------------------------

def _user_headers(client, admin_headers, username, role_name, permissions):
    s = _db()
    role = s.query(Role).filter(Role.name == role_name).first()
    if role is None:
        role = Role(name=role_name, permissions=permissions)
        s.add(role)
        s.commit()
    else:
        role.permissions = permissions
        s.commit()
    u = User(username=username, email=f"{username}@example.com",
             hashed_password=hash_password("Str0ngPass!"), role_id=role.id)
    s.add(u)
    s.commit()
    s.close()
    r = client.post("/api/v1/auth/login",
                    data={"username": username, "password": "Str0ngPass!"})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def test_rbac_no_patch_view_is_403(client, auth_headers):
    _seed_vulnerable_device()
    headers = _user_headers(client, auth_headers, "nopatch-user",
                            "nopatch-role", ["dashboard.view"])
    r = client.get("/api/v1/patch/summary", headers=headers)
    assert r.status_code == 403, r.text
    assert "patch.view" in r.json().get("detail", "")
    r = client.get("/api/v1/patch/devices", headers=headers)
    assert r.status_code == 403
    # The Patch page is hidden from global search for that user.
    r = client.get("/api/v1/search?q=patch", headers=headers)
    assert r.status_code == 200, r.text
    pages = [p for g in r.json().get("groups", [])
             for p in g.get("results", []) if p.get("to") == "/patches"]
    assert pages == []
    # ...and visible to a user who holds patch.view.
    r = client.get("/api/v1/search?q=patch", headers=auth_headers)
    assert r.status_code == 200, r.text
    pages = [p for g in r.json().get("groups", [])
             for p in g.get("results", []) if p.get("to") == "/patches"]
    assert len(pages) == 1


def test_rbac_junior_has_patch_view(client, auth_headers):
    _seed_vulnerable_device()
    headers = _user_headers(client, auth_headers, "junior-patch",
                            "junior", ["dashboard.view", "patch.view",
                                       "inventory.view"])
    r = client.get("/api/v1/patch/summary", headers=headers)
    assert r.status_code == 200, r.text


# --- 8. kill-switch ----------------------------------------------------------

def test_kill_switch(client, auth_headers):
    _seed_vulnerable_device()
    _set_setting("patch_tracking_enabled", "false")
    r = client.get("/api/v1/patch/summary", headers=auth_headers)
    assert r.status_code == 403, r.text
    assert "Patch tracking is off" in r.json().get("detail", "")
    r = client.post("/api/v1/patch/refresh", json={"products": ["openssh"]},
                    headers=auth_headers)
    assert r.status_code == 403
    # The nightly step records "skipped", never raises.
    out = patch_svc.refresh_patch_advisories(_db())
    assert out["status"] == "skipped"
    assert out["products"] == {}
    # Back on: the page works again.
    _set_setting("patch_tracking_enabled", "true")
    r = client.get("/api/v1/patch/summary", headers=auth_headers)
    assert r.status_code == 200, r.text


# --- 9. posture score (Q4) ---------------------------------------------------

def test_patch_score_deductions():
    device = {"last_seen": None}
    # No patch state → no deduction, backward compatible.
    r = compute_device_score(device, [], [])
    assert r["score"] == 100 and r["breakdown"] == []
    # vulnerable-kev → -25 with the CVE named.
    r = compute_device_score(
        device, [], [],
        patch_state={"state": "vulnerable-kev", "top_cve": KEV_CVE,
                     "vulnerable_count": 1})
    assert r["score"] == 75
    assert any(b["points"] == -25
               and b["reason"] == f"patch: vulnerable-kev ({KEV_CVE})"
               for b in r["breakdown"])
    # vulnerable → -15 with the count named.
    r = compute_device_score(
        device, [], [],
        patch_state={"state": "vulnerable", "top_cve": HIGH_CVE,
                     "vulnerable_count": 2})
    assert r["score"] == 85
    assert any(b["points"] == -15
               and b["reason"] == "patch: vulnerable (2 CVEs)"
               for b in r["breakdown"])
    # ok / unknown / not-covered → 0.
    for state in ("ok", "unknown", "not-covered"):
        r = compute_device_score(device, [], [], patch_state={"state": state})
        assert r["score"] == 100, state
        assert not any(b["reason"].startswith("patch:")
                       for b in r["breakdown"]), state
    # The patch deduction sits OUTSIDE the -60 findings cap: findings
    # at the cap (60) plus a vulnerable patch state is 100-60-15=25,
    # not 100-60.
    findings = [{"severity": "critical", "name": f"crit-{i}"}
                for i in range(4)]  # 4 x 20 = 80, capped at 60
    r = compute_device_score(device, findings, [],
                             patch_state={"state": "vulnerable",
                                          "vulnerable_count": 1})
    assert r["score"] == 25
    # Plain-string patch_state also works.
    r = compute_device_score(device, [], [], patch_state="vulnerable-kev")
    assert r["score"] == 75


def test_patch_score_no_findings_created_and_setting_gates():
    did = _seed_vulnerable_device()
    s = _db()
    assert s.query(VulnerabilityFinding).count() == 0
    # Matching never creates findings — the states are computed on
    # read and the posture recompute writes history only.
    states = patch_svc.compute_patch_states(s, allow_fetch=False)
    assert states[did]["state"] == "vulnerable"
    assert s.query(VulnerabilityFinding).count() == 0
    from backend.app.services.posture import record_all_posture
    out = record_all_posture(s)
    assert out is not None
    row = (s.query(PostureHistory)
           .filter(PostureHistory.device_id == uuid.UUID(did))
           .order_by(PostureHistory.computed_at.desc()).first())
    assert row is not None
    assert any(b["reason"] == "patch: vulnerable (1 CVEs)"
               or b["reason"].startswith("patch: vulnerable")
               for b in (row.breakdown or []))
    # 100 - 15 (patch vulnerable) - 1 (one other open port: 22) = 84.
    assert row.score == 84
    # patch_score_enabled=false → the same recompute drops the patch
    # component (score back to 99, no patch line).
    _set_setting("patch_score_enabled", "false")
    out = record_all_posture(s)
    row = (s.query(PostureHistory)
           .filter(PostureHistory.device_id == uuid.UUID(did))
           .order_by(PostureHistory.computed_at.desc()).first())
    assert row.score == 99
    assert not any(b["reason"].startswith("patch:")
                   for b in (row.breakdown or []))
    s.close()


def test_patch_score_live_read_api(client, auth_headers):
    did = _seed_vulnerable_device()
    r = client.get(f"/api/v1/devices/{did}/posture", headers=auth_headers)
    assert r.status_code == 200, r.text
    # 100 - 15 (patch vulnerable) - 1 (open port 22) = 84.
    assert r.json()["score"] == 84
    assert any(b["reason"].startswith("patch: vulnerable")
               for b in r.json()["breakdown"])
    _set_setting("patch_score_enabled", "false")
    r = client.get(f"/api/v1/devices/{did}/posture", headers=auth_headers)
    assert r.json()["score"] == 99
    assert not any(b["reason"].startswith("patch:")
                   for b in r.json()["breakdown"])


# --- 10. report tiers ------------------------------------------------------

def _make_report(fmt="pdf"):
    s = _db()
    rep = Report(title="patch test report", report_type="patch",
                 format=fmt, status="completed")
    s.add(rep)
    s.commit()
    rid = str(rep.id)
    s.close()
    return rid


def _report_obj(rid):
    s = _db()
    rep = s.query(Report).filter(Report.id == uuid.UUID(rid)).first()
    return s, rep


def test_report_tiers_executive_has_no_ips_versions_or_cves():
    pytest.importorskip("reportlab")
    if not pdftotext:
        pytest.skip("pdftotext not installed")
    _seed_vulnerable_device()
    # Executive PDF: counts + sentences only.
    rid = _make_report("pdf")
    s, rep = _report_obj(rid)
    path = generate_report_file(s, rep, {"tier": "executive"})
    s.close()
    text = _pdf_text(Path(path).read_bytes())
    assert DEVICE_IP not in text
    assert "8.9p1" not in text
    assert "CVE-2024-90002" not in text
    assert "CVE-" not in text
    assert "Vulnerable" in text or "vulnerable" in text
    # Senior PDF: the full rows ARE there.
    rid = _make_report("pdf")
    s, rep = _report_obj(rid)
    path = generate_report_file(s, rep, {"tier": "senior"})
    s.close()
    text = _pdf_text(Path(path).read_bytes())
    assert DEVICE_IP in text
    assert "8.9p1" in text
    assert "CVE-2024-90002" in text
    # Executive CSV: same rule.
    rid = _make_report("csv")
    s, rep = _report_obj(rid)
    path = generate_report_file(s, rep, {"tier": "executive"})
    s.close()
    csv_text = Path(path).read_text()
    assert DEVICE_IP not in csv_text
    assert "8.9p1" not in csv_text
    assert "CVE-2024-90002" not in csv_text
    # Senior CSV: full rows.
    rid = _make_report("csv")
    s, rep = _report_obj(rid)
    path = generate_report_file(s, rep, {"tier": "senior"})
    s.close()
    csv_text = Path(path).read_text()
    assert DEVICE_IP in csv_text
    assert "CVE-2024-90002" in csv_text
    assert "Data as of" in csv_text


# --- 11. vault rule ----------------------------------------------------------

def test_vault_rule_credential_never_in_artefacts(client, auth_headers):
    from backend.app.services.credentials import create_discovery_credential
    sentinel = "SENTINEL-SECRET-9f3a7b- patch-vault-test"
    s = _db()
    create_discovery_credential(
        s, name="patch-vault-ssh", kind="ssh", secret=sentinel,
        identifiers={"username": "vaultuser"})
    s.close()
    did = _seed_vulnerable_device()
    # The credential exists; the patch endpoints and reports must
    # never surface its value.
    for url in ("/api/v1/patch/summary", "/api/v1/patch/devices",
                f"/api/v1/patch/devices/{did}"):
        r = client.get(url, headers=auth_headers)
        assert r.status_code == 200, r.text
        assert sentinel not in r.text
    rid = _make_report("pdf")
    s, rep = _report_obj(rid)
    pdf_path = generate_report_file(s, rep, {"tier": "senior"})
    s.close()
    rid = _make_report("csv")
    s, rep = _report_obj(rid)
    csv_path = generate_report_file(s, rep, {"tier": "senior"})
    s.close()
    artefacts = [Path(pdf_path).read_bytes(), Path(csv_path).read_bytes(),
                 Path(patch_svc.cache_path()).read_bytes(),
                 Path(patch_svc.alerts_path()).read_bytes()
                 if os.path.exists(patch_svc.alerts_path()) else b""]
    for blob in artefacts:
        assert sentinel.encode() not in blob
    # The stored row holds the value encrypted, never in plaintext.
    s = _db()
    from backend.app.models import EngineCredential
    row = s.query(EngineCredential).filter(
        EngineCredential.name == "patch-vault-ssh").first()
    assert row is not None
    assert sentinel not in (row.secret_encrypted or "")
    s.close()


# --- 12. KEV alert suppression ----------------------------------------------

def _write_kev_cache(cves):
    path = os.environ["KEV_CACHE_PATH"]
    with open(path, "w") as f:
        json.dump({"cves": list(cves), "fetched_at": time.time()}, f)


def test_alert_suppression_second_run_sends_nothing(monkeypatch):
    did = _seed_device()
    _seed_port(did, port=22, service_product="openssh",
               service_version="OpenSSH_8.9p1", service_name="ssh")
    _write_cache(products={"openssh": _cache_entry([
        _cve_record(KEV_CVE, start_incl="8.0", end_excl="9.0")])})
    _write_kev_cache([KEV_CVE])
    calls = []

    def fake_deliver(db, event, payload, **kwargs):
        calls.append((event, payload))
        return {"delivered": 1, "event": event}

    monkeypatch.setattr(notif_svc, "deliver_event_notifications",
                        fake_deliver)
    s = _db()
    first = notif_svc.check_patch_kev_alerts(s)
    assert first["delivered"] == 1, first
    assert len(calls) == 1
    assert calls[0][0] == "patch_kev"
    assert calls[0][1]["cve"] == KEV_CVE
    assert calls[0][1]["device_ip"] == DEVICE_IP
    assert calls[0][1]["fixed_in"] == "9.0"
    # The pair is recorded in patch_alerts.json.
    alerted = patch_svc.load_alerted()
    assert len(alerted) == 1
    assert alerted[0]["device_id"] == did
    assert alerted[0]["cve_id"] == KEV_CVE
    # Second nightly run with the same KEV CVE sends nothing.
    second = notif_svc.check_patch_kev_alerts(s)
    assert second["delivered"] == 0, second
    assert len(calls) == 1
    s.close()


def test_alert_suppression_only_marks_delivered(monkeypatch):
    """A pair is recorded only when delivery succeeded — a failed
    delivery retries the next night instead of being lost."""
    did = _seed_device()
    _seed_port(did, port=22, service_product="openssh",
               service_version="OpenSSH_8.9p1", service_name="ssh")
    _write_cache(products={"openssh": _cache_entry([
        _cve_record(KEV_CVE, start_incl="8.0", end_excl="9.0")])})
    _write_kev_cache([KEV_CVE])

    def fake_fail(db, event, payload, **kwargs):
        return {"delivered": 0, "event": event}

    monkeypatch.setattr(notif_svc, "deliver_event_notifications", fake_fail)
    s = _db()
    out = notif_svc.check_patch_kev_alerts(s)
    assert out["delivered"] == 0
    assert patch_svc.load_alerted() == []
    s.close()


# --- 13. nightly refresh -----------------------------------------------------

def test_nightly_refresh_records_products_and_coverage():
    did = _seed_vulnerable_device()
    # The cache starts empty; the injected NVD fetcher warms it.
    patch_svc.save_patch_cache({})
    fetcher = _nvd_fetcher([_nvd_vuln(HIGH_CVE, "8.0", "9.0")])
    s = _db()
    out = patch_svc.refresh_patch_advisories(s, fetcher=fetcher)
    assert out["status"] == "ok", out
    assert out["products"]["openssh"]["status"] == "ok"
    assert out["products"]["openssh"]["cached"] is False
    assert out["products"]["openssh"]["cves"] == 1
    assert out["devices_covered"].get("openssh") == 1
    assert out["devices_covered_total"] == 1
    # The state changed (unknown → vulnerable), so posture history
    # was recomputed.
    assert out["posture_recomputed"] is True
    assert out["devices_changed"] == 1
    row = (s.query(PostureHistory)
           .filter(PostureHistory.device_id == uuid.UUID(did))
           .order_by(PostureHistory.computed_at.desc()).first())
    # 100 - 15 (patch vulnerable) - 1 (open port 22) = 84.
    assert row is not None and row.score == 84
    s.close()


def test_nightly_refresh_unavailable_upstream_never_500():
    # No fetcher and no network in tests: every NVD product records
    # "unavailable" and the run is "partial" (linux-kernel is
    # tracker-only, so its trivial "ok" entry is the one success) —
    # and no exception escapes: the job reports, never 500s.
    # (The fetcher here raises immediately so the test stays fast.)
    def boom(url):
        raise RuntimeError("network down in test")
    s = _db()
    out = patch_svc.refresh_patch_advisories(s, fetcher=boom)
    assert out["status"] == "partial", out
    assert out["products"]["openssh"]["status"] == "unavailable"
    assert out["products"]["linux-kernel"]["status"] == "ok"
    s.close()


# --- 14. product map + dashboard widget --------------------------------------

def test_product_map_covers_the_brief():
    assert set(patch_svc.PRODUCTS.keys()) == {
        "openssh", "nginx", "apache-httpd", "openssl",
        "ubuntu", "debian", "linux-kernel", "windows", "opnsense"}
    assert patch_svc.PRODUCTS["linux-kernel"].get("tracker_only") is True
    assert patch_svc.PRODUCTS["windows"]["cpes"]  # 5 edition CPEs
    assert len(patch_svc.PRODUCTS["windows"]["cpes"]) == 5


def test_patch_status_widget_registered(client, auth_headers):
    from backend.app.services.dashboard_widgets import (
        WIDGET_BY_KEY, default_layout)
    w = WIDGET_BY_KEY["patch-status"]
    assert w["title"] == "Patch status"
    assert w["permission"] == "patch.view"
    assert w["default"] == "off"
    # Not in any default layout: the default hides every widget.
    assert "patch-status" in default_layout()["hidden"]
    # The widget list endpoint serves it to a patch.view holder.
    r = client.get("/api/v1/dashboard/widgets", headers=auth_headers)
    assert r.status_code == 200, r.text
    keys = [x["key"] for x in r.json().get("widgets", [])]
    assert "patch-status" in keys
