"""Vulnerability-data updater (1.7.0): Nuclei refresh judging, KEV
badging, CVE warming with NVD rate-limit behaviour, Beat schedule
mirroring, and the status/trigger API (superadmin-only trigger)."""
import json
import subprocess
import urllib.error

import pytest

from backend.app.services import cvss as _cvss
from backend.app.services import vuln_updates as vu


# ---------------------------------------------------------------------------
# (a) Nuclei template judging (disk, never exit code)
# ---------------------------------------------------------------------------

def test_template_stats_counts_yaml_and_newest(tmp_path):
    (tmp_path / "http").mkdir()
    (tmp_path / "http" / "a.yaml").write_text("id: a\n")
    (tmp_path / "b.yaml").write_text("id: b\n")
    (tmp_path / "notes.txt").write_text("not a template\n")
    stats = vu.nuclei_template_stats(str(tmp_path))
    assert stats["count"] == 2
    assert stats["newest_mtime"] is not None


def test_template_stats_empty_dir(tmp_path):
    stats = vu.nuclei_template_stats(str(tmp_path))
    assert stats == {"count": 0, "newest_mtime": None}


def test_refresh_nuclei_judges_by_disk_not_exit_code(tmp_path, monkeypatch):
    """nuclei exits 0 but writes nothing -> failed; exits 1 but
    templates exist -> ok (the real binary exits 0 on failure, so
    the exit code proves nothing either way)."""
    calls = []

    class FakeProc:
        def __init__(self, rc, out=""):
            self.returncode = rc
            self.stdout = out
            self.stderr = ""

    def fake_run(argv, **kwargs):
        calls.append(argv)
        if argv[1] == "-version":
            return FakeProc(0, "Nuclei Engine Version: v3.11.1\n")
        if argv[1] == "-update-templates":
            return FakeProc(0, "")  # exit 0, writes nothing
        if argv[0] == "nmap" and argv[1] == "--version":
            return FakeProc(0, "Nmap version 7.95\n")
        if argv[0] == "nmap" and argv[1] == "--datadir":
            return FakeProc(0, "/nonexistent\n")
        raise AssertionError(argv)

    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setenv("NUCLEI_TEMPLATES_DIR", str(tmp_path))
    result = vu.refresh_nuclei_templates()
    assert result["status"] == "failed"
    assert result["after"]["count"] == 0
    assert "no templates" in result["error"]

    # Now templates exist on disk even though the update "failed".
    (tmp_path / "x.yaml").write_text("id: x\n")

    def fake_run_rc1(argv, **kwargs):
        if argv[1] == "-update-templates":
            return FakeProc(1, "some error")
        return fake_run(argv, **kwargs)

    monkeypatch.setattr(subprocess, "run", fake_run_rc1)
    result = vu.refresh_nuclei_templates()
    assert result["status"] == "ok"
    assert result["after"]["count"] == 1
    assert result["before"]["count"] == 1


# ---------------------------------------------------------------------------
# (d) CISA KEV cache + finding badge
# ---------------------------------------------------------------------------

def test_kev_cache_load_and_badge(tmp_path, monkeypatch):
    kev_file = tmp_path / "kev_cache.json"
    kev_file.write_text(json.dumps({
        "fetched_at": "2026-11-28T00:00:00+00:00",
        "count": 2,
        "cves": ["CVE-2021-44228", "CVE-2011-3192"]}))
    monkeypatch.setattr(_cvss, "kev_cache_path", lambda: str(kev_file))
    _cvss._KEV_CACHE = None
    assert _cvss.load_kev_cves() == {"CVE-2021-44228", "CVE-2011-3192"}
    assert _cvss.is_kev_exploited("cve-2021-44228") is True
    assert _cvss.is_kev_exploited("CVE-1999-0001") is False

    finding = {"reference": "CVE-2021-44228, https://example.invalid/x",
               "description": "", "template_id": "log4j",
               "name": "Log4Shell", "host": "192.168.1.1", "port": 8080}
    _cvss.enrich_finding(finding, db=None, allow_fetch=False)
    assert finding["kev_exploited"] is True
    assert finding["cve_ids"] == ["CVE-2021-44228"]

    finding2 = {"reference": "no cve here", "description": "",
                "template_id": "t", "name": "n", "host": "192.168.1.1",
                "port": 80}
    _cvss.enrich_finding(finding2, db=None, allow_fetch=False)
    assert finding2["kev_exploited"] is False


def test_kev_cache_missing_is_empty_not_error(tmp_path, monkeypatch):
    monkeypatch.setattr(_cvss, "kev_cache_path",
                        lambda: str(tmp_path / "nope.json"))
    _cvss._KEV_CACHE = None
    assert _cvss.load_kev_cves() == set()
    assert _cvss.is_kev_exploited("CVE-2021-44228") is False


# ---------------------------------------------------------------------------
# (c) CVE warming: fetches uncached, stops cleanly on NVD rate limit
# ---------------------------------------------------------------------------

def _seed_findings(db):
    from backend.app.database import SessionLocal
    from backend.app.models import VulnerabilityFinding
    s = SessionLocal()
    try:
        s.add(VulnerabilityFinding(
            host="192.168.1.1", template_id="t1", name="n1",
            severity="high", reference="CVE-2021-44228"))
        s.add(VulnerabilityFinding(
            host="192.168.1.2", template_id="t2", name="n2",
            severity="medium", reference="CVE-2011-3192, CVE-2021-44228"))
        s.add(VulnerabilityFinding(
            host="192.168.1.3", template_id="t3", name="n3",
            severity="low", reference="nothing here"))
        s.commit()
    finally:
        s.close()


def test_warm_fetches_uncached_and_skips_cached(db, tmp_path, monkeypatch):
    from backend.app.database import SessionLocal
    _seed_findings(db)
    cache_file = tmp_path / "cvss_cache.json"
    cache_file.write_text(json.dumps({
        "CVE-2011-3192": {"score": 7.5, "severity": "high",
                          "fetched_at": 9999999999}}))
    monkeypatch.setattr(_cvss, "cache_path", lambda: str(cache_file))
    monkeypatch.setattr(vu.time, "sleep", lambda s: None)

    def fake_fetch(cve, api_key=None):
        assert cve == "CVE-2021-44228"
        return {"vulnerabilities": [{"cve": {"metrics": {"cvssMetricV31": [
            {"cvssData": {"baseScore": 10.0}}]}}}]}
    monkeypatch.setattr(_cvss, "_fetch_nvd_json", fake_fetch)

    s = SessionLocal()
    try:
        result = vu.warm_cve_cache(s, api_key=None)
    finally:
        s.close()
    assert result["distinct_cves"] == 2
    assert result["already_cached"] == 1
    assert result["fetched"] == 1
    assert result["rate_limited"] is False
    cache = json.loads(cache_file.read_text())
    assert cache["CVE-2021-44228"]["score"] == 10.0
    assert cache["CVE-2021-44228"]["severity"] == "critical"


def test_warm_stops_on_nvd_rate_limit_without_caching(db, tmp_path, monkeypatch):
    from backend.app.database import SessionLocal
    _seed_findings(db)
    cache_file = tmp_path / "cvss_cache.json"
    cache_file.write_text("{}")
    monkeypatch.setattr(_cvss, "cache_path", lambda: str(cache_file))
    monkeypatch.setattr(vu.time, "sleep", lambda s: None)

    def fake_fetch_429(cve, api_key=None):
        raise urllib.error.HTTPError(
            "https://services.nvd.nist.gov/", 429, "Too Many Requests",
            {}, None)
    monkeypatch.setattr(_cvss, "_fetch_nvd_json", fake_fetch_429)

    s = SessionLocal()
    try:
        result = vu.warm_cve_cache(s, api_key=None)
    finally:
        s.close()
    assert result["rate_limited"] is True
    assert result["fetched"] == 0
    # A rate limit is NOT cached as "no score" — the CVE stays
    # uncached so the next run retries it.
    assert json.loads(cache_file.read_text()) == {}


# ---------------------------------------------------------------------------
# (b) Metasploit: msfrpc-only refresh (fake client)
# ---------------------------------------------------------------------------

def test_refresh_metasploit_uses_rpc_and_verifies_after(monkeypatch):
    calls = []

    class FakeClient:
        def _call(self, method, params=None, authed=True):
            calls.append(method)
            if method == "core.version":
                return {"version": "6.5.13"}
            if method == "core.module_stats":
                return {"exploits": 100, "auxiliary": 50, "payloads": 10}
            raise AssertionError(method)

        # msfrpc console (reload_all goes through here — the direct
        # core.reload_all_modules RPC does NOT exist in 6.5.13).
        def console_create(self):
            return "0"

        def console_write(self, console_id, data):
            calls.append(("console.write", data))

        def console_read(self, console_id):
            return {"data": "[*] Reloading modules from all module paths...\n",
                    "busy": False}

        def console_destroy(self, console_id):
            calls.append("console.destroy")

    monkeypatch.setattr(vu, "_make_msf_client", FakeClient)
    monkeypatch.setattr(vu, "check_msf_image_update",
                        lambda: {"pinned": "6.5.13", "newest_tag": "6.5.13",
                                 "update_available": False, "error": None})
    result = vu.refresh_metasploit()
    assert result["status"] == "ok"
    assert result["before"]["version"] == "6.5.13"
    assert result["before"]["module_total"] == 160
    assert result["after"]["module_total"] == 160
    assert result["rpc_ok_after"] is True
    assert result["reloaded"] is True
    assert result["reload_method"] == "console reload_all"
    assert ("console.write", "reload_all\n") in calls
    assert "recreated from a newer tag" in result["note"]
    # version + stats read twice (before + after verification).
    assert calls.count("core.version") == 2


def test_refresh_metasploit_reload_failure_does_not_fail_step(monkeypatch):
    """A reload that errors is recorded; version/counts/rpc checks
    still decide the step outcome."""

    class FlakyClient:
        def _call(self, method, params=None, authed=True):
            if method == "core.version":
                return {"version": "6.5.13"}
            if method == "core.module_stats":
                return {"exploits": 1}
            raise AssertionError(method)

        def console_create(self):
            raise RuntimeError("console busy")

        def console_write(self, console_id, data):
            raise AssertionError("no console")

        def console_read(self, console_id):
            raise AssertionError("no console")

        def console_destroy(self, console_id):
            pass

    monkeypatch.setattr(vu, "_make_msf_client", FlakyClient)
    monkeypatch.setattr(vu, "check_msf_image_update",
                        lambda: {"pinned": "6.5.13", "newest_tag": None,
                                 "update_available": None, "error": None})
    result = vu.refresh_metasploit()
    assert result["status"] == "ok"
    assert result["reloaded"] is False
    assert "console busy" in result["reload_error"]
    assert result["error"] is None
    assert result["rpc_ok_after"] is True


def test_refresh_metasploit_unreachable_is_a_reported_failure(monkeypatch):
    class DeadClient:
        def _call(self, method, params=None, authed=True):
            raise RuntimeError("connection refused")

    monkeypatch.setattr(vu, "_make_msf_client", DeadClient)
    monkeypatch.setattr(vu, "check_msf_image_update",
                        lambda: {"pinned": "6.5.13", "newest_tag": None,
                                 "update_available": None,
                                 "error": "no network"})
    result = vu.refresh_metasploit()
    assert result["status"] == "failed"
    assert "connection refused" in result["error"]
    assert result["rpc_ok_after"] is False


# ---------------------------------------------------------------------------
# Beat schedule mirrored in both files
# ---------------------------------------------------------------------------

def test_beat_schedule_mirrored():
    from celery.schedules import crontab
    from scheduler.beat_schedule import BEAT_SCHEDULE
    from worker.celery_app import celery_app

    live = celery_app.conf.beat_schedule
    assert "refresh-vuln-data-nightly" in live
    assert "refresh-vuln-data-nightly" in BEAT_SCHEDULE
    for sched in (live, BEAT_SCHEDULE):
        entry = sched["refresh-vuln-data-nightly"]
        assert entry["task"] == "worker.celery_app.refresh_vuln_data"
        assert isinstance(entry["schedule"], crontab)
    live_cron = live["refresh-vuln-data-nightly"]["schedule"]
    mirror_cron = BEAT_SCHEDULE["refresh-vuln-data-nightly"]["schedule"]
    assert live_cron.hour == mirror_cron.hour
    assert live_cron.minute == mirror_cron.minute
    assert set(live_cron.hour) == {3}
    assert set(live_cron.minute) == {0}
    routes = celery_app.conf.task_routes
    assert routes["worker.celery_app.refresh_vuln_data"]["queue"] == "reports"
    assert routes["worker.celery_app.refresh_nuclei_templates"]["queue"] == "scans"
    # 1.29.0 Config drift: nightly 03:30 (config_drift_hour/minute in
    # Settings, read at import; a change needs a scheduler restart),
    # on the reports queue — never a scan slot. Mirrored in both
    # files, same as the vuln updater above.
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
    assert routes["worker.celery_app.collect_config_drift"]["queue"] == "reports"


# ---------------------------------------------------------------------------
# API: status readable, trigger superadmin-only, NVD key masked
# ---------------------------------------------------------------------------

def test_status_and_trigger_api(client, auth_headers, monkeypatch):
    r = client.get("/api/v1/vuln-updates/status", headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["schedule"] == "03:00"
    assert body["nvd_api_key_configured"] is False
    assert body["running"] is False
    assert body["last_run"] is None
    assert any("Metasploit" in n for n in body["notes"])

    queued = {}

    def fake_delay(*args, **kwargs):
        queued["args"] = args
        queued["kwargs"] = kwargs

    import worker.tasks as _tasks
    monkeypatch.setattr(_tasks.refresh_vuln_data, "delay", fake_delay)
    r = client.post("/api/v1/vuln-updates/refresh", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "queued"
    assert queued["kwargs"] == {"trigger": "manual", "username": "admin"}


def test_trigger_forbidden_for_junior(client, auth_headers):
    r = client.post("/api/v1/users", json={
        "username": "jun", "email": "jun@example.com",
        "password": "Str0ngPass!", "role": "junior"}, headers=auth_headers)
    assert r.status_code == 201, r.text
    r = client.post("/api/v1/auth/login",
                    data={"username": "jun", "password": "Str0ngPass!"})
    assert r.status_code == 200, r.text
    junior = {"Authorization": f"Bearer {r.json()['access_token']}"}
    # Junior CAN read the status (system.view) but CANNOT trigger.
    r = client.get("/api/v1/vuln-updates/status", headers=junior)
    assert r.status_code == 200, r.text
    r = client.post("/api/v1/vuln-updates/refresh", headers=junior)
    assert r.status_code == 403, r.text


def test_nvd_api_key_masked_in_settings(client, auth_headers):
    r = client.put("/api/v1/settings", json={"nvd_api_key": "test-key-123"},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["nvd_api_key"] == "********"
    r = client.get("/api/v1/settings", headers=auth_headers)
    assert r.json()["nvd_api_key"] == "********"
    # Sending the mask back keeps the stored key (status still says
    # a key is configured).
    r = client.put("/api/v1/settings", json={"nvd_api_key": "********"},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    r = client.get("/api/v1/vuln-updates/status", headers=auth_headers)
    assert r.json()["nvd_api_key_configured"] is True


def test_refresh_defers_while_scan_running(db, monkeypatch):
    """The orchestrator never interrupts a RUNNING scan."""
    from backend.app.database import SessionLocal
    from backend.app.models import Scan, ScanStatus
    s = SessionLocal()
    try:
        scan = Scan(scan_type="quick", targets=["192.168.1.1"],
                    status=ScanStatus.RUNNING, stage="scanning")
        s.add(scan)
        s.commit()
        result = vu.run_refresh(s, trigger="manual", username="admin")
    finally:
        s.close()
    assert result["status"] == "deferred"
    assert "RUNNING" in result["error"]
    assert result["nuclei"] is None  # no step even started

def test_findings_api_exposes_kev_badge(client, auth_headers, monkeypatch,
                                         tmp_path):
    """GET /findings carries kev_exploited from the cached KEV feed:
    True for a finding whose CVE is in KEV, False otherwise."""
    from backend.app.database import SessionLocal
    from backend.app.models import VulnerabilityFinding
    kev_file = tmp_path / "kev_cache.json"
    kev_file.write_text(json.dumps({
        "fetched_at": "2026-11-28T00:00:00+00:00",
        "count": 1, "cves": ["CVE-2021-44228"]}))
    monkeypatch.setattr(_cvss, "kev_cache_path", lambda: str(kev_file))
    _cvss._KEV_CACHE = None
    s = SessionLocal()
    try:
        s.add(VulnerabilityFinding(
            host="192.168.1.1", template_id="t1", name="n1",
            severity="high", reference="CVE-2021-44228"))
        s.add(VulnerabilityFinding(
            host="192.168.1.2", template_id="t2", name="n2",
            severity="low", reference="CVE-1999-0001"))
        s.commit()
    finally:
        s.close()
    r = client.get("/api/v1/findings?skip=0&limit=100",
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    by_host = {f["host"]: f for f in r.json()}
    assert by_host["192.168.1.1"]["kev_exploited"] is True
    assert by_host["192.168.1.1"]["cve_ids"] == ["CVE-2021-44228"]
    assert by_host["192.168.1.2"]["kev_exploited"] is False
