"""Patch tracking 1.28.1 fixes — NVD keywordSearch fetch, the distro
false-ok, the OSV no-ecosystem skip, the p-less OpenSSH parse, and
the /patch/devices vendor + asset-class filters (bug 4).

Every test runs against a scratch patch cache (PATCH_CACHE_PATH /
PATCH_ALERTS_PATH / KEV_CACHE_PATH env overrides) so the live
REPORTS_DIR cache is never touched. Network is never used: NVD and
OSV payloads are canned and injected via the fetcher hooks.
"""
import time
import uuid

import pytest

from backend.app.database import SessionLocal
from backend.app.models import AssetClass, Device
from backend.app.services import patch as patch_svc

DEVICE_IP = "192.168.99.10"


# --- helpers ---------------------------------------------------------------

def _db():
    return SessionLocal()


def _seed_device(ip=DEVICE_IP, hostname="patch-test.local", mac_vendor=None,
                 asset_class_id=None):
    s = _db()
    d = Device(ip=ip, hostname=hostname, mac_vendor=mac_vendor,
               status="active")
    if asset_class_id is not None:
        d.asset_class_id = asset_class_id
    s.add(d)
    s.commit()
    did = str(d.id)
    s.close()
    return did


def _seed_class(name):
    s = _db()
    c = AssetClass(name=name)
    s.add(c)
    s.commit()
    cid = c.id
    s.close()
    return cid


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


def _distro_signal(installed, package="openssh-server", release="22.04",
                   distro="ubuntu"):
    parsed, vkey = patch_svc.parse_openssh(f"OpenSSH_{installed}")
    return {"product": "openssh", "label": "OpenSSH", "raw": installed,
            "parsed": parsed, "version_key": vkey, "source": "ssh",
            "distro": distro, "distro_version": installed,
            "package": package, "release": release}


def _tracker_entry(fixed, cve_id="CVE-2024-6387"):
    return {"package": "openssh-server", "ecosystem": "Ubuntu:22.04:LTS",
            "fetched_at": time.time(), "status": "ok",
            "vulns": [{"id": f"UBUNTU-{cve_id}", "upstream_cves": [cve_id],
                       "fixed": fixed, "fixed_all": [fixed],
                       "affected_versions": []}]}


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


# --- 1. NVD fetch: keywordSearch, not a wildcard CPE -----------------------

def test_nvd_query_is_keyword_search_not_wildcard_cpe():
    """Bug 1: the 1.28.0 fetch built ?cpeName=<wildcard CPE> and NVD
    answered HTTP 404 for every product. The 1.28.1 fetch must use
    ?keywordSearch=<product keyword> — no cpeName, no wildcard CPE
    anywhere in the URL — and the canned CVE-2024-6387 response must
    judge 8.9p1 vulnerable."""
    seen_urls = []

    def fetch(url):
        seen_urls.append(url)
        return {"totalResults": 1,
                "vulnerabilities": [
                    _nvd_vuln("CVE-2024-6387", "8.5", "9.8p1", score=8.1)]}

    entry = patch_svc.fetch_product_advisories("openssh", fetcher=fetch)
    assert len(seen_urls) == 1
    url = seen_urls[0]
    assert "keywordSearch=openssh" in url
    assert "cpeName=" not in url
    assert "cpe%3A2.3" not in url and "cpe:2.3" not in url
    assert entry["status"] == "ok"
    assert [c["id"] for c in entry["cves"]] == ["CVE-2024-6387"]
    # The canned response judges the vulnerable version vulnerable.
    _write_cache(products={"openssh": entry})
    cache = patch_svc.load_patch_cache()
    parsed, vkey = patch_svc.parse_openssh("OpenSSH_8.9p1")
    sig = {"product": "openssh", "label": "OpenSSH", "raw": "OpenSSH_8.9p1",
           "parsed": parsed, "version_key": vkey, "source": "nmap",
           "cves": [], "lower_cves": []}
    patch_svc.evaluate_signal(sig, cache, kev_cves=set(), allow_fetch=False)
    assert sig["state"] == "vulnerable"
    assert sig["cves"][0]["id"] == "CVE-2024-6387"
    assert sig["fixed_in"] == "9.8p1"


def test_every_mapped_product_has_an_nvd_keyword():
    """Every product with CPEs needs its keywordSearch phrase, or
    the fetch records a map error instead of querying NVD."""
    for key, spec in patch_svc.PRODUCTS.items():
        if spec.get("cpes"):
            assert spec.get("nvd_keyword"), key


# --- 2. distro signal + unavailable advisory data → unknown, never ok -----

def test_distro_signal_nvd_clear_but_tracker_down_is_unknown():
    """Bug 3, the live case: OpenSSH 8.9p1 on Ubuntu was reported
    "ok" because NVD's upstream range was clear while the distro
    tracker was unreachable. An upstream-clear NVD says nothing
    about a backport — the state must be unknown."""
    nvd = _cache_entry([_cve_record(
        "CVE-2024-90002", start_incl="9.0", end_excl="9.6")])
    _write_cache(products={"openssh": nvd})  # no distro entry at all
    cache = patch_svc.load_patch_cache()
    sig = _distro_signal("8.9p1-3ubuntu0.1")
    patch_svc.evaluate_signal(sig, cache, kev_cves=set(), allow_fetch=False)
    assert sig["state"] == "unknown"
    assert "no distro fix data" in sig["reason"]
    assert "unavailable" in sig["reason"].lower()


def test_distro_signal_no_advisory_data_at_all_is_unknown():
    """Tracker down AND NVD empty: unknown, never ok."""
    patch_svc.save_patch_cache({})
    cache = patch_svc.load_patch_cache()
    sig = _distro_signal("8.9p1-3ubuntu0.1")
    patch_svc.evaluate_signal(sig, cache, kev_cves=set(), allow_fetch=False)
    assert sig["state"] == "unknown"
    assert "unavailable" in sig["reason"].lower()


def test_rhel_signal_no_tracker_data_is_unknown():
    """Same rule on the RHEL branch (no tracker in v1): no NVD
    match is not a clean bill of health for a distro package."""
    nvd = _cache_entry([_cve_record(
        "CVE-2024-90002", start_incl="9.0", end_excl="9.6")])
    _write_cache(products={"openssh": nvd})
    cache = patch_svc.load_patch_cache()
    sig = _distro_signal("8.9p1-3.el9", package="openssh-server",
                         release=None, distro="rhel")
    patch_svc.evaluate_signal(sig, cache, kev_cves=set(), allow_fetch=False)
    assert sig["state"] == "unknown"
    assert "no distro fix data" in sig["reason"]


# --- 3. 8.9p1 with CVE-2024-6387 in the advisory data → vulnerable --------

def test_distro_signal_89p1_with_cve_2024_6387_is_vulnerable():
    """The tracker says installed 8.9p1-3ubuntu0.1 is below the fix
    8.9p1-3ubuntu0.4 for CVE-2024-6387 → vulnerable, with the
    tracker fixed-in — never the 1.28.0 "ok"."""
    nvd = _cache_entry([_cve_record(
        "CVE-2024-6387", start_incl="8.5", end_excl="9.8p1",
        score=8.1, band="high")])
    _write_cache(products={"openssh": nvd},
                 distro={"openssh-server|Ubuntu:22.04:LTS":
                         _tracker_entry("8.9p1-3ubuntu0.4")})
    cache = patch_svc.load_patch_cache()
    sig = _distro_signal("8.9p1-3ubuntu0.1")
    patch_svc.evaluate_signal(sig, cache, kev_cves=set(), allow_fetch=False)
    assert sig["state"] == "vulnerable"
    assert sig["cves"][0]["id"] == "CVE-2024-6387"
    assert sig["fixed_in"] == "8.9p1-3ubuntu0.4"


# --- 4. OSV query skipped when the ecosystem is None -----------------------

def test_osv_query_skipped_when_ecosystem_is_none():
    """Minor (a): OSV answers HTTP 400 to a query with no ecosystem,
    so fetch_distro_data must not send the query at all — the entry
    stays "unavailable" and the fetcher is never called."""
    def boom(body):
        raise AssertionError("OSV query must not be sent without an ecosystem")

    entry = patch_svc.fetch_distro_data("openssh-server", None, fetcher=boom)
    assert entry["status"] == "unavailable"
    assert "skipped" in entry.get("error", "")
    entry, _cached = patch_svc.ensure_distro_data(
        "openssh-server", None, fetcher=boom, allow_fetch=True)
    assert entry["status"] == "unavailable"


def test_osv_query_sent_when_ecosystem_known():
    """Positive control: with an ecosystem the query goes out and
    the fixed version is parsed."""
    def fetch(body):
        assert body == {"package": {"name": "openssh-server",
                                    "ecosystem": "Ubuntu:22.04:LTS"}}
        return {"vulns": [{"id": "UBUNTU-CVE-2024-6387",
                           "upstream": ["CVE-2024-6387"],
                           "affected": [{"package": {
                               "name": "openssh-server",
                               "ecosystem": "Ubuntu:22.04:LTS"},
                               "ranges": [{"type": "ECOSYSTEM", "events": [
                                   {"introduced": "0"},
                                   {"fixed": "8.9p1-3ubuntu0.4"}]}],
                               "versions": []}]}]}

    entry = patch_svc.fetch_distro_data(
        "openssh-server", "Ubuntu:22.04:LTS", fetcher=fetch)
    assert entry["status"] == "ok"
    assert entry["vulns"][0]["fixed"] == "8.9p1-3ubuntu0.4"
    assert entry["vulns"][0]["upstream_cves"] == ["CVE-2024-6387"]


# --- 5. OpenSSH "10.3" with no p-suffix parses ------------------------------

def test_parse_openssh_10_3_no_p_suffix():
    """Minor (b): the live 192.168.1.18 banner "OpenSSH_10.3" has
    no p-suffix — it must parse to 10.3, not unknown."""
    parsed, _key = patch_svc.parse_openssh("OpenSSH_10.3")
    assert parsed == "10.3"
    parsed, _key = patch_svc.parse_openssh(
        "OpenSSH_10.3, OpenSSL 3.0.2 15 Mar 2022")
    assert parsed == "10.3"
    # Regression: the p-suffixed forms still parse exactly as before.
    assert patch_svc.parse_openssh("OpenSSH_8.9p1")[0] == "8.9p1"
    assert patch_svc.parse_openssh(
        "OpenSSH_8.9p1 Ubuntu-3ubuntu0.1")[0] == "8.9p1"
    assert patch_svc.parse_openssh("OpenSSH_10.3p1")[0] == "10.3p1"


# --- 6. GET /patch/devices vendor + asset-class filters (bug 4) -------------

def test_api_patch_devices_vendor_filter(client, auth_headers):
    _seed_device("192.168.99.11", "dell-host", mac_vendor="Dell Inc.")
    _seed_device("192.168.99.12", "hp-host", mac_vendor="Hewlett Packard")
    _seed_device("192.168.99.13", "no-vendor-host")
    r = client.get("/api/v1/patch/devices", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["total"] == 3
    rows = {row["ip"]: row for row in r.json()["devices"]}
    # Every entry carries the vendor fields (client-side filtering).
    assert rows["192.168.99.11"]["vendor"] == "Dell Inc."
    assert rows["192.168.99.11"]["mac_vendor"] == "Dell Inc."
    assert rows["192.168.99.13"]["vendor"] is None
    # Substring match, like GET /devices.
    r = client.get("/api/v1/patch/devices?vendor=dell", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["total"] == 1
    assert r.json()["devices"][0]["ip"] == "192.168.99.11"
    # Case-insensitive.
    r = client.get("/api/v1/patch/devices?vendor=HEWLETT", headers=auth_headers)
    assert r.json()["total"] == 1
    assert r.json()["devices"][0]["ip"] == "192.168.99.12"
    # No match → empty list, not an error.
    r = client.get("/api/v1/patch/devices?vendor=NoSuchVendor",
                   headers=auth_headers)
    assert r.json()["total"] == 0
    assert r.json()["devices"] == []


def test_api_patch_devices_asset_class_filter(client, auth_headers):
    # Names must not collide with the seeded defaults ("server",
    # "endpoint", ...) — ilike() name lookup would match both rows.
    server_id = _seed_class("Lab Server")
    ws_id = _seed_class("Lab Workstation")
    _seed_device("192.168.99.21", "srv", mac_vendor="Dell Inc.",
                 asset_class_id=server_id)
    _seed_device("192.168.99.22", "ws", asset_class_id=ws_id)
    _seed_device("192.168.99.23", "noclass")
    r = client.get("/api/v1/patch/devices", headers=auth_headers)
    assert r.status_code == 200, r.text
    rows = {row["ip"]: row for row in r.json()["devices"]}
    assert rows["192.168.99.21"]["asset_class"] == "Lab Server"
    assert rows["192.168.99.21"]["asset_class_id"] == str(server_id)
    assert rows["192.168.99.23"]["asset_class"] is None
    assert rows["192.168.99.23"]["asset_class_id"] is None
    # By class name (what the /patches dropdown sends).
    r = client.get("/api/v1/patch/devices?asset_class=Lab%20Server",
                   headers=auth_headers)
    assert [d["ip"] for d in r.json()["devices"]] == ["192.168.99.21"]
    # By class id.
    r = client.get(f"/api/v1/patch/devices?asset_class={ws_id}",
                   headers=auth_headers)
    assert [d["ip"] for d in r.json()["devices"]] == ["192.168.99.22"]
    # Unclassified = no class set.
    r = client.get("/api/v1/patch/devices?asset_class=Unclassified",
                   headers=auth_headers)
    assert [d["ip"] for d in r.json()["devices"]] == ["192.168.99.23"]
    # Unknown class → 400, like GET /devices.
    r = client.get("/api/v1/patch/devices?asset_class=NoSuchClass",
                   headers=auth_headers)
    assert r.status_code == 400, r.text
    # Combined vendor + class filters narrow together.
    r = client.get("/api/v1/patch/devices?vendor=dell&asset_class=Lab%20Server",
                   headers=auth_headers)
    assert [d["ip"] for d in r.json()["devices"]] == ["192.168.99.21"]
    r = client.get("/api/v1/patch/devices?vendor=dell&asset_class=Lab%20Workstation",
                   headers=auth_headers)
    assert r.json()["total"] == 0
