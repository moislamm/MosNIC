"""MISP light IOC feeds (1.23.0): MISP event parsing against a CANNED
REAL CIRCL event fixture (tests/fixtures/circl_event_maltrail.json —
fetched live from the CIRCL OSINT feed 2026-12-03, unmodified),
Spamhaus DROP parsing, warning-list suppression, recency filter,
incremental manifest handling, stale-cache labelling, and the
never-wipe-on-failure rule."""
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest

from backend.app.services import ioc

FIXTURE = Path(__file__).parent / "fixtures" / "circl_event_maltrail.json"


@pytest.fixture(autouse=True)
def _isolated_cache(tmp_path, monkeypatch):
    """Point the IOC cache + exports at tmp (never the real REPORTS_DIR)."""
    monkeypatch.setenv("IOC_CACHE_PATH", str(tmp_path / "ioc_cache.json"))
    monkeypatch.setenv("IOC_EXPORT_DIR", str(tmp_path / "exports"))
    monkeypatch.setenv("CVE_WATCH_CACHE_PATH",
                       str(tmp_path / "cve_watch_cache.json"))
    ioc._CACHE = None
    yield
    ioc._CACHE = None


def _real_event():
    return json.loads(FIXTURE.read_text())


def _fake_opener(mapping):
    """opener(request, timeout) -> response serving canned bytes for
    known URLs, raising for anything else (no real network)."""
    class Resp:
        def __init__(self, data):
            self._data = data

        def read(self, *a):
            return self._data

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def opener(request, timeout):
        url = request.full_url if hasattr(request, "full_url") else str(request)
        if url in mapping:
            return Resp(mapping[url])
        raise AssertionError(f"unexpected fetch: {url}")

    return opener


# ---------------------------------------------------------------------------
# MISP event parsing (canned REAL CIRCL event)
# ---------------------------------------------------------------------------

def test_parse_real_circl_event_fixture():
    """The Maltrail event (2026-08-14): 25 attributes — 7 ip-dst,
    7 domain, 11 url (decomposed to hostnames)."""
    parsed = ioc.parse_misp_event(_real_event(), "circl")
    assert parsed["hash_dropped"] == 0
    assert parsed["skipped_other"] == 0
    assert parsed["no_indicators"] is False
    by_type = {}
    for value, ioc_type, *_ in parsed["indicators"]:
        by_type.setdefault(ioc_type, []).append(value)
    assert len(by_type["ip"]) == 7
    assert "176.120.22.24" in by_type["ip"]
    assert "193.24.123.69" in by_type["ip"]
    assert "shinyhunters.group" in by_type["domain"]
    assert "shinyhunters.red" in by_type["domain"]
    # URLs decompose to hostnames, never matched whole.
    assert "api.github.com" in by_type["domain"]
    assert "x.com" in by_type["domain"]
    assert not any(v.startswith("http") for v, *_ in parsed["indicators"])
    # First-seen is the event date (2026-08-13; the info line says
    # "Maltrail IOC for 2026-08-14", the date field says 2026-08-13).
    assert all(first == "2026-08-13"
               for _, _, first, _, _, _ in parsed["indicators"])


def test_parse_event_drops_hashes_and_skips_other_types():
    event = {"Event": {
        "info": "test", "date": "2026-01-02", "timestamp": 1767225600,
        "Tag": [{"name": 'misp-galaxy:threat-actor="Locky"'},
                {"name": 'malware_classification:malware-category="Ransomware"'}],
        "Attribute": [
            {"type": "md5", "value": "d41d8cd98f00b204e9800998ecf8427e"},
            {"type": "sha256", "value": "e3b0" * 16},
            {"type": "ip-dst", "value": "45.33.32.156"},
            {"type": "domain", "value": "evil.example.com"},
            {"type": "email-src", "value": "a@example.com"},
            {"type": "domain|ip", "value": "pair.example.com|45.33.32.157"},
            {"type": "ip-dst", "value": "192.168.1.5"},
            {"type": "url", "value": "https://bad.example.com/path?q=1"},
        ]}}
    parsed = ioc.parse_misp_event(event, "circl")
    assert parsed["hash_dropped"] == 2
    # Skipped: the email address + the LAN address in the event.
    assert parsed["skipped_other"] == 2
    values = {(v, t) for v, t, *_ in parsed["indicators"]}
    assert ("45.33.32.156", "ip") in values
    assert ("evil.example.com", "domain") in values
    assert ("pair.example.com", "domain") in values
    assert ("45.33.32.157", "ip") in values
    assert ("bad.example.com", "domain") in values
    # A LAN address inside an event is never an indicator.
    assert ("192.168.1.5", "ip") not in values
    # Threat-actor galaxy becomes the campaign, in plain words.
    ctx = parsed["indicators"][0][4]
    assert ctx["campaign"] == "Locky"
    assert ctx["family"] == "Ransomware"


def test_parse_event_with_no_indicators_is_skipped_not_failed():
    parsed = ioc.parse_misp_event(
        {"Event": {"info": "notes only", "date": "2026-01-02",
                   "timestamp": 1767225600, "Tag": [],
                   "Attribute": [{"type": "comment", "value": "hi"}]}},
        "circl")
    assert parsed["no_indicators"] is True
    assert parsed["indicators"] == []


# ---------------------------------------------------------------------------
# Spamhaus DROP parsing
# ---------------------------------------------------------------------------

DROP_SAMPLE = """; Spamhaus DROP List 2026/12/02 - (c) 2026 The Spamhaus Project SLU
; https://www.spamhaus.org/drop/drop.txt
; Last-Modified: Tue, 02 Dec 2026 13:09:10 GMT
1.10.16.0/20 ; SBL256894
45.33.32.0/24 ; SBL000000
192.168.0.0/16 ; SBL000001
not-a-range ; SBL000002
203.0.113.0/24 ; SBL000003
"""


def test_parse_drop_text():
    parsed = ioc.parse_drop_text(DROP_SAMPLE)
    assert parsed["lines"] == 5
    assert parsed["cidrs"] == ["1.10.16.0/20", "45.33.32.0/24"]
    # Private + documentation ranges and junk lines are skipped.
    assert parsed["skipped"] == 3


# ---------------------------------------------------------------------------
# Warning-list suppression
# ---------------------------------------------------------------------------

def test_warning_lists_suppress_and_count():
    """The pinned lists suppress public DNS (built-in set), RFC1918
    ranges, a Google domain and a top site — and a failure in one
    list never fails the others."""
    mapping = {
        f"{ioc.WARNINGLIST_BASE}/rfc1918/list.json": json.dumps(
            {"list": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]}).encode(),
        f"{ioc.WARNINGLIST_BASE}/cloudflare/list.json": json.dumps(
            {"list": ["103.21.244.0/22"]}).encode(),
        f"{ioc.WARNINGLIST_BASE}/google/list.json": json.dumps(
            {"list": [".google.com", ".google.co.uk"]}).encode(),
        f"{ioc.WARNINGLIST_BASE}/cisco_top1000/list.json": json.dumps(
            {"list": ["widely-used.example"]}).encode(),
    }
    sets, summary = ioc.refresh_warning_lists(opener=_fake_opener(mapping))
    assert summary["errors"] == {}
    assert summary["counts"]["rfc1918"] == 3
    assert ioc.is_suppressed("8.8.8.8", "ip", sets) is True
    assert ioc.is_suppressed("1.1.1.1", "ip", sets) is True
    assert ioc.is_suppressed("10.1.2.3", "ip", sets) is True
    assert ioc.is_suppressed("103.21.244.5", "ip", sets) is True
    assert ioc.is_suppressed("mail.google.com", "domain", sets) is True
    assert ioc.is_suppressed("widely-used.example", "domain", sets) is True
    assert ioc.is_suppressed("45.33.32.156", "ip", sets) is False
    assert ioc.is_suppressed("evil.example.com", "domain", sets) is False
    # A v4 range against a v6 suppression range must not raise
    # (ipaddress subnet_of raises on mixed versions).
    sets6 = {"ips": set(), "cidrs": ["2400:cb00::/32"],
             "domains": set()}
    assert ioc.is_suppressed("1.10.16.0/20", "cidr", sets6) is False
    assert ioc.is_suppressed("1.2.3.4", "ip", sets6) is False


def test_warning_list_failure_is_recorded_not_fatal():
    """One list 404ing is an error entry; the other lists still load."""
    def opener(request, timeout):
        url = request.full_url
        if "rfc1918" in url:
            raise IOError("connection reset")
        class Resp:
            def __init__(self, data):
                self._data = data

            def read(self, *a):
                return self._data

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False
        return Resp(json.dumps({"list": ["103.21.244.0/22"]}).encode())
    sets, summary = ioc.refresh_warning_lists(opener=opener)
    assert "rfc1918" in summary["errors"]
    assert "cloudflare" in summary["counts"]
    assert ioc.is_suppressed("103.21.244.5", "ip", sets) is True


# ---------------------------------------------------------------------------
# Recency + incremental manifest handling
# ---------------------------------------------------------------------------

def _manifest_event(ts, info="test event"):
    return {"info": info, "date": "2026-01-02", "timestamp": ts,
            "threat_level_id": 2}


def test_misp_refresh_is_incremental_and_recency_filtered():
    """Old events are skipped and counted; only newer-than-watermark
    events are fetched; the watermark advances to the oldest event
    actually processed (so capped events are retried next run)."""
    now = time.time()
    recent_ts = int(now - 86400)
    old_ts = int(now - 800 * 86400)  # ~800 days ago: outside 730d
    manifest = {
        "uuid-new": _manifest_event(recent_ts),
        "uuid-old": _manifest_event(old_ts),
    }
    event_new = {"Event": {
        "info": "new event", "date": "2026-12-02", "timestamp": recent_ts,
        "Tag": [], "Attribute": [
            {"type": "ip-dst", "value": "45.33.32.156"},
            {"type": "domain", "value": "fresh.example.com"}]}}
    mapping = {
        ioc.FEEDS["circl"]["manifest"]: json.dumps(manifest).encode(),
        ioc.FEEDS["circl"]["event_url"].format(uuid="uuid-new"):
            json.dumps(event_new).encode(),
    }
    cache = ioc._empty_cache()
    suppression = {"ips": set(), "cidrs": [], "domains": set()}
    result = ioc.refresh_misp_feed("circl", cache, 730, suppression,
                                   opener=_fake_opener(mapping), now_ts=now)
    assert result["status"] == "ok"
    assert result["events_imported"] == 1
    assert result["events_skipped_old"] == 1
    assert result["events_failed"] == 0
    assert "45.33.32.156" in cache["indicators"]
    assert "fresh.example.com" in cache["indicators"]
    assert cache["feeds"]["circl"]["last_event_timestamp"] == recent_ts
    # Second run fetches nothing new (watermark) — but still ok.
    result2 = ioc.refresh_misp_feed("circl", cache, 730, suppression,
                                    opener=_fake_opener(mapping), now_ts=now)
    assert result2["events_imported"] == 0
    assert result2["status"] == "ok"


def test_misp_refresh_failure_never_wipes_cache():
    """A manifest fetch failure records the error and leaves every
    previously cached indicator in place."""
    cache = ioc._empty_cache()
    cache["indicators"]["45.33.32.156"] = {
        "value": "45.33.32.156", "type": "ip", "feeds": ["circl"],
        "first_seen": "2026-01-01", "last_seen": "2026-01-01",
        "context": {"family": None, "campaign": None, "event_info": None},
        "c2_or_botnet": False}
    cache["feeds"]["circl"] = {"fetched_at": "2026-12-01T00:00:00+00:00",
                               "count": 1, "error": None,
                               "last_event_timestamp": 1000}

    def failing_opener(request, timeout):
        raise IOError("network down")

    suppression = {"ips": set(), "cidrs": [], "domains": set()}
    result = ioc.refresh_misp_feed("circl", cache, 730, suppression,
                                   opener=failing_opener)
    assert result["status"] == "failed"
    assert "manifest fetch failed" in result["error"]
    assert "45.33.32.156" in cache["indicators"]
    assert cache["feeds"]["circl"]["fetched_at"] == "2026-12-01T00:00:00+00:00"


def test_evict_old_indicators():
    cache = ioc._empty_cache()
    cache["indicators"]["45.33.32.156"] = {
        "value": "45.33.32.156", "type": "ip", "feeds": ["circl"],
        "first_seen": "2019-01-01", "last_seen": "2019-01-01",
        "context": {}, "c2_or_botnet": False}
    cache["indicators"]["1.10.16.0/20"] = {
        "value": "1.10.16.0/20", "type": "cidr", "feeds": ["drop"],
        "first_seen": "2026-12-02", "last_seen": "2026-12-02",
        "context": {}, "c2_or_botnet": False}
    evicted = ioc._evict_old_indicators(cache, 730)
    assert evicted == 1
    assert "45.33.32.156" not in cache["indicators"]
    assert "1.10.16.0/20" in cache["indicators"]  # DROP ranges stay


# ---------------------------------------------------------------------------
# Stale-cache labelling
# ---------------------------------------------------------------------------

def test_stale_cache_labelled_with_age():
    cache = ioc._empty_cache()
    cache["fetched_at"] = "2026-11-30T00:00:00+00:00"
    cache["feeds"]["circl"] = {"fetched_at": "2026-11-30T00:00:00+00:00",
                               "count": 5, "error": None}
    rows = ioc.feed_statuses(cache)
    circl = next(r for r in rows if r["key"] == "circl")
    assert circl["status"] == "partial"
    assert "old" in circl["note"]
    assert ioc.cache_age_seconds(cache) is not None
    assert ioc.cache_age_seconds(cache) > ioc.STALE_AFTER_SECONDS


def test_never_fetched_cache_age_is_none():
    assert ioc.cache_age_seconds(ioc._empty_cache()) is None
    rows = ioc.feed_statuses(ioc._empty_cache())
    assert all(r["status"] == "never_run" for r in rows)


# ---------------------------------------------------------------------------
# Updater step wiring (run_refresh records ioc + cve_watch)
# ---------------------------------------------------------------------------

def _fake_run_refresh(monkeypatch, ioc_result, cve_result):
    """Stub every other run_refresh step to ok so the IOC/CVE-watch
    outcomes alone decide the overall status."""
    from backend.app.services import vuln_updates as vu

    class FakeRes:
        def get(self, timeout=None, disable_sync_subtasks=None):
            return {"status": "ok", "before": {"count": 1},
                    "after": {"count": 1}}

    class FakeCelery:
        def send_task(self, *a, **k):
            return FakeRes()

    import worker.celery_app as _celery_app
    monkeypatch.setattr(_celery_app, "celery_app", FakeCelery())
    monkeypatch.setattr(vu, "refresh_metasploit",
                        lambda: {"status": "ok"})
    monkeypatch.setattr(vu, "maybe_update_msf_image",
                        lambda *a, **k: {"action": "already_latest"})
    monkeypatch.setattr(vu, "fetch_kev_feed",
                        lambda: {"status": "ok", "count": 1})
    monkeypatch.setattr(vu, "warm_cve_cache",
                        lambda db, api_key=None: {"status": "ok"})
    monkeypatch.setattr(vu, "check_engine_versions", lambda installed: {})
    # 1.28.0 patch advisories: a real run fetches NVD per product,
    # so stub it like the other steps — otherwise the sandbox's
    # unreachable NVD makes the step fail and the run "partial".
    from backend.app.services import patch as _patch_svc
    monkeypatch.setattr(_patch_svc, "refresh_patch_advisories",
                        lambda db: {"status": "ok"})
    monkeypatch.setattr(ioc, "run_ioc_step", lambda db, **k: ioc_result)
    monkeypatch.setattr(ioc, "run_cve_watch_step",
                        lambda db, **k: cve_result)


def test_run_refresh_records_ioc_and_cve_watch(db, monkeypatch):
    from backend.app.database import SessionLocal
    from backend.app.services import vuln_updates as vu
    _fake_run_refresh(
        monkeypatch,
        {"status": "ok", "enabled": True, "indicators_total": 42,
         "findings_created": 0},
        {"status": "ok", "enabled": True, "new_cves": 0})
    s = SessionLocal()
    try:
        summary = vu.run_refresh(s, trigger="manual", username="admin")
        stored = json.loads(vu.get_setting(s, vu.LAST_RUN_KEY))
    finally:
        s.close()
    assert summary["status"] == "success"
    assert summary["ioc"]["status"] == "ok"
    assert summary["ioc"]["indicators_total"] == 42
    assert summary["cve_watch"]["status"] == "ok"
    # The stored last-run blob carries both steps.
    assert stored["ioc"]["status"] == "ok"
    assert stored["cve_watch"]["status"] == "ok"


def test_failing_ioc_step_yields_partial_when_others_ok(db, monkeypatch):
    from backend.app.database import SessionLocal
    from backend.app.services import vuln_updates as vu
    _fake_run_refresh(
        monkeypatch,
        {"status": "failed", "enabled": True,
         "error": "CIRCL manifest fetch failed: network down"},
        {"status": "ok", "enabled": True, "new_cves": 0})
    s = SessionLocal()
    try:
        summary = vu.run_refresh(s, trigger="manual", username="admin")
    finally:
        s.close()
    assert summary["status"] == "partial"
    assert "ioc" in summary["error"]


def test_run_refresh_status_lists_ioc_rows(db, monkeypatch):
    """The Updates table gains one row per IOC feed + a CVE-watch row."""
    from backend.app.database import SessionLocal
    from backend.app.services import vuln_updates as vu
    _fake_run_refresh(
        monkeypatch,
        {"status": "ok", "enabled": True, "indicators_total": 42,
         "findings_created": 0,
         "feeds": {"circl": {"status": "ok"},
                   "botvrij": {"status": "ok"},
                   "drop": {"status": "ok"}}},
        {"status": "ok", "enabled": True, "new_cves": 0,
         "terms_watched": 2, "terms": {"cisco": {"matched": 0, "new": 0}}})
    s = SessionLocal()
    try:
        summary = vu.run_refresh(s, trigger="manual", username="admin")
        status = vu.read_status(s)
    finally:
        s.close()
    keys = [row["key"] for row in status["sources"]]
    assert "ioc_circl" in keys
    assert "ioc_botvrij" in keys
    assert "ioc_drop" in keys
    assert "cve_watch" in keys
