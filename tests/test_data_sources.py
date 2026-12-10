"""Data & engine updates table (1.8.0; rebrand 1.8.1).

GET /vuln-updates/status returns a ``sources`` list — one row per
data source / engine (Metasploit, Nuclei, service scripts, CVE/CVSS
cache, CISA KEV, OUI database, ZAP, the app itself) with a recorded
last-updated time, version/count and status (current /
update_available / partial / failed / never_run). Image-pinned
sources (service scripts, ZAP) report the image build time from the
Docker daemon and say plainly they change only on rebuild. A failed
step shows "failed" with its error, never green.

No real network or Docker is touched: the Docker socket is stubbed
or absent, the OUI row reads the real bundled file (its
``generated_at`` is the recorded refresh time).
"""
import json

import pytest

import backend.app.services.docker_stats as ds
from backend.app.services import vuln_updates as vu
from backend.app.services.vuln_updates import (
    _data_sources, image_info_for_container, read_status, run_refresh,
    set_setting,
)
from tests.test_scope import _db_session

_LAST_RUN = {
    "started_at": "2026-11-29T00:00:00+00:00",
    "finished_at": "2026-11-29T00:05:00+00:00",
    "trigger": "nightly",
    "status": "success",
    "nuclei": {
        "status": "ok",
        "before": {"count": 14484, "newest_mtime": "2026-11-28T00:00:00+00:00"},
        "after": {"count": 14484, "newest_mtime": "2026-11-28T00:00:00+00:00"},
        "nuclei_version": "Nuclei Engine Version: v3.11.1",
        "nmap": {"version": "Nmap version 7.95",
                 "nse_script_count": 612},
        "completed_at": "2026-11-29T00:01:00+00:00",
    },
    "metasploit": {
        "status": "ok",
        "before": {"version": "6.5.13-dev", "module_total": 7276},
        "after": {"version": "6.5.13-dev", "module_total": 7276},
        "rpc_ok_after": True,
        "image": {"pinned": "6.5.13", "newest_tag": "6.5.13",
                  "update_available": False},
        "update": {"checked_at": "2026-11-29T00:02:00+00:00",
                   "running_tag": "6.5.13", "newest_tag": "6.5.13",
                   "action": "already_latest"},
        "completed_at": "2026-11-29T00:02:30+00:00",
    },
    "cve_cache": {
        "status": "ok", "distinct_cves": 40, "fetched": 5,
        "already_cached": 35, "failed": 0, "cache_entries": 120,
        "cache_scored": 100, "rate_limited": False,
        "completed_at": "2026-11-29T00:04:00+00:00",
    },
    "kev": {
        "status": "ok", "count": 1808,
        "fetched_at": "2026-11-29T00:03:00+00:00",
        "completed_at": "2026-11-29T00:03:00+00:00",
    },
}
_MSF_LAST_CHECK = _LAST_RUN["metasploit"]["update"]


def _rows(monkeypatch, last_run=_LAST_RUN, msf_check=_MSF_LAST_CHECK):
    """_data_sources with the Docker image lookups stubbed."""
    images = {
        "mosnic-scanner": {"image": "mosnic-scanner:latest",
                           "created": "2026-11-28T22:30:00+00:00",
                           "repo_tags": ["mosnic-scanner:latest"]},
        "nnic-zap": {"image": "owasp/zap2docker-stable:2.17.0",
                     "created": "2026-11-28T10:00:00+00:00",
                     "repo_tags": ["owasp/zap2docker-stable:2.17.0"]},
        "mosnic-backend": {"image": "mosnic-backend:latest",
                           "created": "2026-11-28T22:45:00+00:00",
                           "repo_tags": ["mosnic-backend:latest"]},
    }
    monkeypatch.setattr(
        vu, "image_info_for_container",
        lambda name: images.get(name))
    return {r["key"]: r for r in _data_sources(last_run, msf_check)}


# --- the table ---------------------------------------------------------

def test_sources_covers_every_source_with_recorded_facts(monkeypatch):
    rows = _rows(monkeypatch)
    assert set(rows) == {"metasploit", "nuclei", "nmap_nse", "cve_cache",
                         "kev", "oui", "zap",
                         # 1.10.0 engines: one row per engine, rendered
                         # from the last-run blob's "engines" dict.
                         "harvester", "masscan", "amass", "whatweb",
                         "nikto", "gobuster", "ffuf", "snmp", "zmap",
                         # 1.14.0 engines: same pattern.
                         "prowler", "massdns", "subfinder", "netexec", "bloodhound",
                         "traceroute",
                         # 1.18.0 syslog ingest: the receiver row.
                         "syslog_ingest",
                         # 1.23.0 IOC threat-intel feeds (one row per
                         # feed) + the CVE-watch row (D11 merge).
                         "ioc_circl", "ioc_botvrij", "ioc_drop",
                         "cve_watch",
                         # 1.27.0 Deep Discovery: one row per method,
                         # from the generic engine section (no deep_*
                         # rows — those would duplicate these).
                         "neighbours", "wmi", "sweep", "zeroconf",
                         "banner", "flow", "firewall", "correlation",
                         # 1.28.0: the patch-advisories row (nightly
                         # step (c2), after kev) and the SSH collector
                         # row (generic engine section, between wmi
                         # and sweep in ENGINE_SPECS order).
                         "patch", "ssh",
                         "app"}

    # 1.14.0 engines with no run yet: never_run, detail is the
    # pinned version (the blob has no "engines" dict here).
    for key, version in (("prowler", "5.53.0"), ("massdns", "1.1.0"),
                         ("subfinder", "2.17.0")):
        assert rows[key]["status"] == "never_run"
        assert rows[key]["detail"] == version
        assert "No " in rows[key]["note"] and "run yet" in rows[key]["note"]

    # 1.27.0 Deep Discovery methods with no run yet: never_run,
    # detail is the build version (1.27.0 — the generic engine
    # section renders the ENGINE_SPECS version, not a pinned tool).
    for key in ("neighbours", "wmi", "sweep", "zeroconf", "banner",
                "flow", "firewall", "correlation"):
        assert rows[key]["status"] == "never_run", key
        assert rows[key]["detail"] == "1.27.0", key
        assert "No " in rows[key]["note"] and "run yet" in rows[key]["note"], key

    # 1.28.0: the SSH collector row, same pattern, version 1.28.0.
    assert rows["ssh"]["status"] == "never_run"
    assert rows["ssh"]["detail"] == "1.28.0"
    assert "No " in rows["ssh"]["note"] and "run yet" in rows["ssh"]["note"]

    # 1.28.0: the patch-advisories row with no run yet — never_run,
    # no detail (the last-run blob here has no "patch" step).
    assert rows["patch"]["status"] == "never_run"
    assert rows["patch"]["detail"] == "—"
    assert "No refresh has run yet" in rows["patch"]["note"]

    msf = rows["metasploit"]
    assert msf["status"] == "current"
    assert msf["last_updated"] == "2026-11-29T00:02:30+00:00"
    assert "6.5.13-dev" in msf["detail"] and "7,276 modules" in msf["detail"]
    assert "already on latest" in msf["note"]

    nuc = rows["nuclei"]
    assert nuc["status"] == "current"
    assert nuc["last_updated"] == "2026-11-29T00:01:00+00:00"
    assert "14,484 templates" in nuc["detail"]
    assert "v3.11.1" in nuc["detail"]

    nse = rows["nmap_nse"]
    assert nse["status"] == "current"
    assert nse["last_updated"] == "2026-11-28T22:30:00+00:00"
    assert nse["label"] == "Service scripts"
    assert "612 service scripts" in nse["detail"]
    assert "Scanner engine 7.95" in nse["detail"]
    assert "Nmap" not in nse["detail"] and "nmap.org" not in nse["detail"]
    assert "only when the image is rebuilt" in nse["note"]

    cve = rows["cve_cache"]
    assert cve["status"] == "current"
    assert cve["last_updated"] == "2026-11-29T00:04:00+00:00"
    assert "120 CVEs cached (100 with scores)" in cve["detail"]

    kev = rows["kev"]
    assert kev["status"] == "current"
    assert kev["last_updated"] == "2026-11-29T00:03:00+00:00"
    assert "1,808 known exploited CVEs" in kev["detail"]

    oui = rows["oui"]
    assert oui["status"] == "current"
    # The bundled file records its own generation time — the row
    # reports exactly what the file says, whenever it was refreshed.
    from backend.app.services.oui import oui_stats
    stats = oui_stats()
    assert oui["last_updated"] == stats["generated_at"]
    assert f"{stats['count']:,} prefixes" in oui["detail"]
    assert "then redeploy" in oui["note"]

    zap = rows["zap"]
    assert zap["status"] == "current"
    assert zap["last_updated"] == "2026-11-28T10:00:00+00:00"
    assert zap["detail"] == "owasp/zap2docker-stable:2.17.0"
    assert "Pinned image" in zap["note"]

    app = rows["app"]
    assert app["status"] == "current"
    assert app["last_updated"] == "2026-11-28T22:45:00+00:00"
    from backend.app.config import get_settings
    assert app["detail"] == f"Version {get_settings().APP_VERSION}"


def test_sources_no_run_yet_is_never_run_not_a_guess(monkeypatch):
    rows = _rows(monkeypatch, last_run=None, msf_check=None)
    for key in ("metasploit", "nuclei", "cve_cache", "kev"):
        assert rows[key]["status"] == "never_run"
        assert rows[key]["last_updated"] is None
        assert rows[key]["detail"] == "—"
    # Image-pinned rows still report the image build time (a real
    # fact), and the OUI row still reports the bundled file.
    assert rows["nmap_nse"]["status"] == "current"
    assert rows["nmap_nse"]["last_updated"] == "2026-11-28T22:30:00+00:00"
    assert rows["zap"]["status"] == "current"
    assert rows["oui"]["status"] == "current"


def test_sources_failed_step_shows_failed_with_error(monkeypatch):
    import copy
    run = copy.deepcopy(_LAST_RUN)
    run["nuclei"]["status"] = "failed"
    run["nuclei"]["error"] = "nuclei -update-templates timed out after 600s"
    run["kev"]["status"] = "failed"
    run["kev"]["error"] = "connection refused"
    rows = _rows(monkeypatch, last_run=run)
    assert rows["nuclei"]["status"] == "failed"
    assert rows["nuclei"]["error"] == "nuclei -update-templates timed out after 600s"
    assert rows["kev"]["status"] == "failed"
    assert rows["kev"]["error"] == "connection refused"
    # The other rows stay green — one failure does not taint them.
    assert rows["metasploit"]["status"] == "current"
    assert rows["cve_cache"]["status"] == "current"


def test_sources_msf_update_available_and_hub_check_failed(monkeypatch):
    import copy
    run = copy.deepcopy(_LAST_RUN)
    run["metasploit"]["image"] = {"pinned": "6.5.13",
                                  "newest_tag": "6.5.14",
                                  "update_available": True}
    rows = _rows(monkeypatch, last_run=run)
    assert rows["metasploit"]["status"] == "update_available"
    assert "6.5.14" in rows["metasploit"]["note"]

    run2 = copy.deepcopy(_LAST_RUN)
    check = dict(_MSF_LAST_CHECK, action="check_failed",
                 error="Docker Hub tags API timed out")
    rows2 = _rows(monkeypatch, last_run=run2, msf_check=check)
    assert rows2["metasploit"]["status"] == "failed"
    assert "Docker Hub tags API timed out" in rows2["metasploit"]["note"]
    assert "module cache itself reloaded OK" in rows2["metasploit"]["note"]


def test_sources_cve_partial_on_rate_limit(monkeypatch):
    import copy
    run = copy.deepcopy(_LAST_RUN)
    run["cve_cache"]["status"] = "partial"
    run["cve_cache"]["rate_limited"] = True
    run["cve_cache"]["error"] = ("NVD rate-limited (HTTP 429) after "
                                 "5 fetches; remaining CVEs wait")
    rows = _rows(monkeypatch, last_run=run)
    assert rows["cve_cache"]["status"] == "partial"
    assert "rate-limited" in rows["cve_cache"]["note"]


def test_sources_docker_unreachable_leaves_image_rows_honest(monkeypatch):
    monkeypatch.setattr(vu, "image_info_for_container", lambda name: None)
    rows = {r["key"]: r for r in _data_sources(_LAST_RUN, _MSF_LAST_CHECK)}
    assert rows["nmap_nse"]["last_updated"] is None
    assert "612 service scripts" in rows["nmap_nse"]["detail"]
    assert "Nmap" not in rows["nmap_nse"]["detail"]
    assert "Docker socket not reachable" in rows["nmap_nse"]["note"]
    assert rows["zap"]["status"] == "never_run"
    assert rows["zap"]["detail"] == "—"
    assert rows["app"]["last_updated"] is None


# --- read_status carries the table --------------------------------------

def test_read_status_includes_sources(db, monkeypatch):
    s = _db_session()
    try:
        set_setting(s, vu.LAST_RUN_KEY, json.dumps(_LAST_RUN))
        monkeypatch.setattr(vu, "image_info_for_container",
                            lambda name: None)
        body = read_status(s)
    finally:
        s.close()
    assert body["schedule"] == "03:00"
    assert body["last_run"]["status"] == "success"
    assert [r["key"] for r in body["sources"]] == [
        "metasploit", "nuclei", "nmap_nse", "cve_cache", "kev",
        # 1.28.0 patch advisories: after kev, before the IOC rows
        # (the nightly step order — patch is step (c2)).
        "patch",
        # 1.23.0 IOC threat-intel feeds (one row per feed, FEED_ORDER)
        # + the CVE-watch row (D11 merge) — all after kev, before oui.
        "ioc_circl", "ioc_botvrij", "ioc_drop", "cve_watch", "oui",
        "zap", "harvester", "amass", "whatweb", "nikto",
        "gobuster", "ffuf", "snmp",
        # 1.27.0 Deep Discovery: one row per method, after snmp,
        # before masscan (generic engine-section order) — with the
        # 1.28.0 SSH collector row between wmi and sweep.
        "neighbours", "wmi", "ssh", "sweep", "zeroconf", "banner", "flow",
        "firewall", "correlation",
        "masscan", "zmap",
        "prowler", "massdns", "subfinder", "netexec", "bloodhound", "traceroute", "app", "syslog_ingest"]
    assert body["sources"][0]["status"] == "current"


def test_status_api_exposes_sources(client, auth_headers, monkeypatch):
    monkeypatch.setattr(vu, "image_info_for_container",
                        lambda name: None)
    r = client.get("/api/v1/vuln-updates/status", headers=auth_headers)
    assert r.status_code == 200, r.text
    keys = [row["key"] for row in r.json()["sources"]]
    assert keys == ["metasploit", "nuclei", "nmap_nse", "cve_cache",
                    "kev",
                    # 1.28.0 patch advisories (see the
                    # test_read_status_includes_sources order note).
                    "patch",
                    "ioc_circl", "ioc_botvrij", "ioc_drop",
                    "cve_watch", "oui", "zap", "harvester", "amass", "whatweb",
                    "nikto", "gobuster", "ffuf", "snmp",
                    # 1.27.0 Deep Discovery rows (see the
                    # test_read_status_includes_sources order note),
                    # with the 1.28.0 SSH collector row between wmi
                    # and sweep.
                    "neighbours", "wmi", "ssh", "sweep", "zeroconf", "banner",
                    "flow", "firewall", "correlation",
                    "masscan", "zmap",
                    "prowler", "massdns", "subfinder", "netexec", "bloodhound", "traceroute", "app", "syslog_ingest"]


# --- run_refresh stamps per-step completion times -----------------------

def test_run_refresh_stamps_completed_at_per_step(db, monkeypatch):
    """Each step records when IT finished, not just the run's end."""
    import sys
    import types

    from backend.app.database import SessionLocal

    def _ok_step(**kw):
        return dict(status="ok", **kw)

    fake_celery = types.SimpleNamespace()
    fake_result = types.SimpleNamespace(
        get=lambda timeout=None, disable_sync_subtasks=False:
        {"status": "ok", "after": {"count": 10}, "nmap": {}})
    fake_celery.send_task = lambda *a, **k: fake_result
    fake_app = types.SimpleNamespace(send_task=fake_celery.send_task)
    fake_celery_mod = types.ModuleType("worker.celery_app")
    fake_celery_mod.celery_app = fake_app
    monkeypatch.setitem(sys.modules, "worker.celery_app", fake_celery_mod)

    monkeypatch.setattr(vu, "refresh_metasploit",
                        lambda: _ok_step(after={"version": "6.5.13-dev",
                                                "module_total": 1},
                                         image={"update_available": False},
                                         update={"checked_at": "x",
                                                 "action": "already_latest"}))
    monkeypatch.setattr(vu, "maybe_update_msf_image",
                        lambda db, token, trigger, username: None)
    monkeypatch.setattr(vu, "fetch_kev_feed",
                        lambda: _ok_step(count=3,
                                         fetched_at="2026-11-29T00:00:00+00:00"))
    monkeypatch.setattr(vu, "warm_cve_cache",
                        lambda db, api_key=None: _ok_step(cache_entries=5))
    # 1.28.0 patch advisories: a real run fetches NVD per product,
    # so stub it like every other network step above — otherwise
    # the sandbox's unreachable NVD makes the step "failed" and the
    # whole run "partial".
    from backend.app.services import patch as _patch_svc
    monkeypatch.setattr(_patch_svc, "refresh_patch_advisories",
                        lambda db: _ok_step(products={},
                                            devices_covered_total=0))

    s = SessionLocal()
    try:
        summary = run_refresh(s, trigger="manual", username="admin")
    finally:
        s.close()
    assert summary["status"] == "success"
    for step in ("nuclei", "metasploit", "kev", "cve_cache", "patch"):
        assert summary[step]["completed_at"], step
    # And the stored blob carries the stamps for the next status read.
    s2 = SessionLocal()
    try:
        stored = json.loads(vu.get_setting(s2, vu.LAST_RUN_KEY))
    finally:
        s2.close()
    for step in ("nuclei", "metasploit", "kev", "cve_cache", "patch"):
        assert stored[step]["completed_at"], step


# --- image_info_for_container (docker_stats) ----------------------------

def test_image_info_rejects_non_mosnic_names_without_socket(monkeypatch):
    calls = []
    monkeypatch.setattr(ds, "docker_get",
                        lambda path, url, timeout=3.0: calls.append(url))
    assert image_info_for_container("netbox") is None
    assert image_info_for_container("mosnic-backend; rm -rf /") is None
    assert calls == []


def test_image_info_returns_partial_when_inspect_fails(monkeypatch):
    monkeypatch.setattr("os.path.exists", lambda p: True)

    def fake_get(path, url, timeout=3.0):
        if url == "/containers/json?all=1":
            return [{"Id": "abc", "Names": ["/nnic-zap"],
                     "Image": "owasp/zap2docker-stable:2.17.0"}]
        raise ValueError("Docker API /images/x/json returned HTTP 404")

    monkeypatch.setattr(ds, "docker_get", fake_get)
    info = image_info_for_container("nnic-zap")
    assert info == {"image": "owasp/zap2docker-stable:2.17.0",
                    "created": None, "repo_tags": None}


def test_image_info_reports_created_and_tags(monkeypatch):
    monkeypatch.setattr("os.path.exists", lambda p: True)

    def fake_get(path, url, timeout=3.0):
        if url == "/containers/json?all=1":
            return [{"Id": "abc", "Names": ["/mosnic-scanner"],
                     "Image": "mosnic-scanner:latest"}]
        if url.startswith("/images/"):
            return {"Created": "2026-11-28T22:30:00.000000000Z",
                    "RepoTags": ["mosnic-scanner:latest"]}
        raise AssertionError(url)

    monkeypatch.setattr(ds, "docker_get", fake_get)
    info = image_info_for_container("mosnic-scanner")
    assert info["created"] == "2026-11-28T22:30:00.000000000Z"
    assert info["repo_tags"] == ["mosnic-scanner:latest"]


def test_image_info_missing_socket_is_none(monkeypatch):
    monkeypatch.setattr("os.path.exists", lambda p: False)
    assert image_info_for_container("mosnic-backend") is None
