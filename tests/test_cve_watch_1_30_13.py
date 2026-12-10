"""CVE watch 1.30.13 backend: feed endpoint, per-user read state,
alert severity floor, settings validation and search parity.

The watch list, nightly NVD step, alerts and cache pruning already
existed; these tests pin the new contract only. No alert is ever
sent for real — the notification dispatcher is captured.
"""
import json
import os
from datetime import datetime, timedelta, timezone

import pytest

from backend.app.services import ioc


@pytest.fixture(autouse=True)
def _isolated_cache(tmp_path, monkeypatch):
    monkeypatch.setenv("CVE_WATCH_CACHE_PATH",
                       str(tmp_path / "cve_watch_cache.json"))
    monkeypatch.setattr(ioc.time, "sleep", lambda s: None)
    yield


def _cache_path():
    return os.environ["CVE_WATCH_CACHE_PATH"]


def _write_cache(seen, updated_at="2026-12-06T03:00:00+00:00"):
    with open(_cache_path(), "w") as f:
        json.dump({"seen": seen, "updated_at": updated_at}, f)


def _entry(first_seen, terms=("cisco",), severity="high", score=8.1,
           published="2026-12-05T00:00:00.000", summary="A bad bug"):
    return {"first_seen": first_seen, "terms": list(terms),
            "published": published, "summary": summary,
            "score": score, "severity": severity}


def _set_setting(key, value):
    from backend.app.database import SessionLocal
    from backend.app.models import Setting
    s = SessionLocal()
    try:
        row = s.query(Setting).filter(Setting.key == key).first()
        if row is not None:
            row.value = value
        else:
            s.add(Setting(key=key, value=value))
        s.commit()
    finally:
        s.close()


def _make_role_user(client, admin_headers, username, permissions):
    r = client.post("/api/v1/roles", json={
        "name": f"role-{username}", "permissions": permissions},
        headers=admin_headers)
    assert r.status_code == 201, r.text
    r = client.post("/api/v1/users", json={
        "username": username, "email": f"{username}@example.com",
        "password": "Str0ngPass!", "role_id": r.json()["id"]},
        headers=admin_headers)
    assert r.status_code == 201, r.text
    r = client.post("/api/v1/auth/login",
                    data={"username": username, "password": "Str0ngPass!"})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _feed(client, headers, **params):
    r = client.get("/api/v1/ioc/cve-watch/feed", params=params,
                   headers=headers)
    assert r.status_code == 200, r.text
    return r.json()


# ---------------------------------------------------------------------------
# Feed: empty / missing / corrupt cache
# ---------------------------------------------------------------------------

def test_feed_missing_and_corrupt_cache_is_honest_empty(client, auth_headers):
    _set_setting("cve_watch_list", json.dumps(["cisco", "fortinet"]))
    _set_setting("vuln_updates.last_run", json.dumps({
        "finished_at": "2026-12-06T03:05:00+00:00",
        "cve_watch": {"status": "partial", "new_cves": 2,
                      "alerts_sent": 1, "rate_limited": True,
                      "error": None, "terms": {"cisco": {}},
                      "errors": {"fortinet": "slow"}}}))
    # No cache file at all.
    body = _feed(client, auth_headers)
    assert body["items"] == []
    assert body["total"] == 0
    assert body["unread_count"] == 0
    assert body["cache_available"] is False
    assert body["updated_at"] is None
    assert body["last_read_at"] is None
    assert body["terms"] == ["cisco", "fortinet"]
    assert body["terms_watched"] == 2
    assert body["min_severity"] == "none"
    # Safe subset only — per-term detail never leaves the server —
    # and last_checked_at falls back to the parent finished_at.
    assert body["last_run"] == {
        "status": "partial", "completed_at": None, "new_cves": 2,
        "alerts_sent": 1, "rate_limited": True, "error": None}
    assert body["last_checked_at"] == "2026-12-06T03:05:00+00:00"

    # Corrupt cache: same honest empty, never a 500.
    with open(_cache_path(), "w") as f:
        f.write("{not json")
    body = _feed(client, auth_headers)
    assert body["items"] == [] and body["cache_available"] is False

    # Wrong shape is also unavailable; a valid empty cache is not.
    with open(_cache_path(), "w") as f:
        json.dump({"seen": []}, f)
    assert _feed(client, auth_headers)["cache_available"] is False
    _write_cache({})
    body = _feed(client, auth_headers)
    assert body["cache_available"] is True
    assert body["items"] == [] and body["total"] == 0
    assert body["updated_at"] == "2026-12-06T03:00:00+00:00"


def test_feed_no_last_run_is_null(client, auth_headers):
    _write_cache({})
    body = _feed(client, auth_headers)
    assert body["last_run"] is None
    assert body["last_checked_at"] is None
    # A corrupt last-run blob is likewise null, never a 500.
    _set_setting("vuln_updates.last_run", "{broken")
    body = _feed(client, auth_headers)
    assert body["last_run"] is None and body["last_checked_at"] is None


# ---------------------------------------------------------------------------
# Feed: ordering, filters, limit
# ---------------------------------------------------------------------------

def test_feed_ordering_filters_and_limit(client, auth_headers):
    _set_setting("cve_watch_list", json.dumps(["Cisco", "fortinet"]))
    _set_setting("cve_watch_min_severity", "high")
    _set_setting("vuln_updates.last_run", json.dumps({
        "finished_at": "2026-12-06T03:05:00+00:00",
        "cve_watch": {"status": "ok",
                      "completed_at": "2026-12-06T03:01:00+00:00",
                      "new_cves": 4, "alerts_sent": 0,
                      "rate_limited": False, "error": None}}))
    _write_cache({
        "CVE-2026-0001": _entry("2026-12-04T03:00:00+00:00",
                                severity="low", score=2.0),
        # Same first_seen as 0003: newer published wins the tie.
        "CVE-2026-0002": _entry("2026-12-06T03:00:00+00:00",
                                published="2026-12-05T00:00:00.000",
                                severity="critical", score=9.8),
        "CVE-2026-0003": _entry("2026-12-06T03:00:00+00:00",
                                terms=("Fortinet",),
                                published="2026-12-06T00:00:00.000",
                                severity=None, score=None),
        "CVE-2026-0004": _entry("2026-12-05T03:00:00+00:00",
                                terms=("cisco", "fortinet"),
                                severity="high", score=7.5),
        "not-a-dict": "junk",
    })
    body = _feed(client, auth_headers)
    assert [i["cve"] for i in body["items"]] == [
        "CVE-2026-0003", "CVE-2026-0002", "CVE-2026-0004", "CVE-2026-0001"]
    assert body["total"] == 4
    assert body["cache_available"] is True
    assert body["min_severity"] == "high"
    assert body["last_checked_at"] == "2026-12-06T03:01:00+00:00"
    newest = body["items"][0]
    assert newest == {
        "cve": "CVE-2026-0003", "severity": "unknown", "score": None,
        "terms": ["Fortinet"], "published": "2026-12-06T00:00:00.000",
        "first_seen": "2026-12-06T03:00:00+00:00",
        "summary": "A bad bug",
        "cpes": [],
        "nvd_url": "https://nvd.nist.gov/vuln/detail/CVE-2026-0003",
        "unread": True}

    # Exact, case-insensitive term filter (not a substring match).
    body = _feed(client, auth_headers, term="CISCO")
    assert [i["cve"] for i in body["items"]] == [
        "CVE-2026-0002", "CVE-2026-0004", "CVE-2026-0001"]
    assert body["total"] == 3
    assert _feed(client, auth_headers, term="cis")["total"] == 0

    # Exact, case-insensitive severity filter, incl. unknown.
    body = _feed(client, auth_headers, severity="UNKNOWN")
    assert [i["cve"] for i in body["items"]] == ["CVE-2026-0003"]
    body = _feed(client, auth_headers, term="fortinet",
                 severity="high")
    assert [i["cve"] for i in body["items"]] == ["CVE-2026-0004"]

    # Limit pages the items; total stays the filtered count.
    body = _feed(client, auth_headers, limit=2)
    assert len(body["items"]) == 2 and body["total"] == 4
    assert len(_feed(client, auth_headers, limit=100)["items"]) == 4

    # Invalid filters are rejected, never silently ignored.
    r = client.get("/api/v1/ioc/cve-watch/feed",
                   params={"severity": "severe"}, headers=auth_headers)
    assert r.status_code == 400, r.text
    for bad_limit in (0, 101):
        r = client.get("/api/v1/ioc/cve-watch/feed",
                       params={"limit": bad_limit}, headers=auth_headers)
        assert r.status_code == 422, r.text


def test_feed_requires_findings_view(client, auth_headers):
    _write_cache({"CVE-2026-0001": _entry("2026-12-06T03:00:00+00:00")})
    assert client.get("/api/v1/ioc/cve-watch/feed").status_code == 401
    assert client.post("/api/v1/ioc/cve-watch/read").status_code == 401
    outsider = _make_role_user(client, auth_headers, "cw_outsider",
                               ["dashboard.view"])
    assert client.get("/api/v1/ioc/cve-watch/feed",
                      headers=outsider).status_code == 403
    assert client.post("/api/v1/ioc/cve-watch/read",
                       headers=outsider).status_code == 403
    viewer = _make_role_user(client, auth_headers, "cw_viewer",
                             ["dashboard.view", "findings.view"])
    assert client.get("/api/v1/ioc/cve-watch/feed",
                      headers=viewer).status_code == 200


# ---------------------------------------------------------------------------
# Unread state + mark-read (per user)
# ---------------------------------------------------------------------------

def test_unread_and_mark_read_are_per_user(client, auth_headers):
    now = datetime.now(timezone.utc)
    _write_cache({
        "CVE-2026-0001": _entry((now - timedelta(days=2)).isoformat()),
        "CVE-2026-0002": _entry((now - timedelta(days=1)).isoformat(),
                                terms=("fortinet",)),
        # Future-dated: mark-read must still clear the badge.
        "CVE-2026-0003": _entry((now + timedelta(days=1)).isoformat()),
    })
    body = _feed(client, auth_headers)
    assert body["unread_count"] == 3
    assert all(i["unread"] for i in body["items"])
    # unread_count ignores filters and limit.
    body = _feed(client, auth_headers, term="fortinet", limit=1)
    assert body["total"] == 1 and body["unread_count"] == 3

    r = client.post("/api/v1/ioc/cve-watch/read", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["unread_count"] == 0
    marked = ioc.parse_cve_watch_timestamp(r.json()["last_read_at"])
    assert marked >= now + timedelta(days=1)

    body = _feed(client, auth_headers)
    assert body["unread_count"] == 0
    assert not any(i["unread"] for i in body["items"])
    assert body["last_read_at"] == r.json()["last_read_at"]

    # Another user is unaffected by the admin's read state.
    viewer = _make_role_user(client, auth_headers, "cw_reader",
                             ["dashboard.view", "findings.view"])
    body = _feed(client, viewer)
    assert body["unread_count"] == 3
    assert body["last_read_at"] is None
    r = client.post("/api/v1/ioc/cve-watch/read", headers=viewer)
    assert r.json()["unread_count"] == 0
    assert _feed(client, viewer)["unread_count"] == 0


# ---------------------------------------------------------------------------
# Severity floor: alerts only, before the cap, never retro-alerted
# ---------------------------------------------------------------------------

def _nvd_payload(*specs):
    """specs: (cve_id, score-or-None) pairs."""
    vulns = []
    for cve_id, score in specs:
        cve = {"id": cve_id, "published": "2026-12-06T00:00:00.000",
               "descriptions": [{"lang": "en", "value": "A bad bug in Cisco IOS"}]}
        if score is not None:
            cve["metrics"] = {"cvssMetricV31": [
                {"cvssData": {"baseScore": score}}]}
        vulns.append({"cve": cve})
    return {"vulnerabilities": vulns, "totalResults": len(vulns)}


def _capture_alerts(monkeypatch):
    sent = []

    def fake_deliver(db, event, payload):
        sent.append((event, payload))
        return {"delivered": 1}

    monkeypatch.setattr(
        "backend.app.services.notifications.deliver_event_notifications",
        fake_deliver)
    return sent


def _run_step(payload):
    from backend.app.database import SessionLocal
    s = SessionLocal()
    try:
        return ioc.run_cve_watch_step(
            s, fetcher=lambda term, start, end, key: payload)
    finally:
        s.close()


def test_floor_records_but_does_not_alert(client, auth_headers, monkeypatch):
    sent = _capture_alerts(monkeypatch)
    _set_setting("cve_watch_list", json.dumps(["cisco"]))
    _set_setting("cve_watch_min_severity", "high")
    payload = _nvd_payload(("CVE-2026-1001", 2.0),    # low: below floor
                           ("CVE-2026-1002", None),   # unknown: below floor
                           ("CVE-2026-1003", 0.0),    # none: below floor
                           ("CVE-2026-1004", 9.8))    # critical: alerts
    result = _run_step(payload)
    assert result["status"] == "ok"
    assert result["new_cves"] == 4
    assert result["min_severity"] == "high"
    assert result["alerts_below_floor"] == 3
    assert result["alerts_sent"] == 1
    assert [p["cve"] for _e, p in sent] == ["CVE-2026-1004"]
    # All four are recorded and feed-visible despite the floor.
    assert set(ioc._load_cve_watch_cache()["seen"]) == {
        "CVE-2026-1001", "CVE-2026-1002", "CVE-2026-1003", "CVE-2026-1004"}
    body = _feed(client, auth_headers, severity="low")
    assert [i["cve"] for i in body["items"]] == ["CVE-2026-1001"]
    assert body["total"] == 1  # total is the filtered count
    assert _feed(client, auth_headers)["total"] == 4

    # Lowering the floor never retro-alerts what is already seen.
    _set_setting("cve_watch_min_severity", "none")
    sent.clear()
    result = _run_step(payload)
    assert result["new_cves"] == 0
    assert result["alerts_sent"] == 0
    assert result["alerts_below_floor"] == 0
    assert sent == []


def test_floor_filters_before_alert_cap(db, monkeypatch):
    sent = _capture_alerts(monkeypatch)
    _set_setting("cve_watch_list", json.dumps(["cisco"]))
    _set_setting("cve_watch_min_severity", "high")
    # Three below-floor CVEs first, then six above: if the floor ran
    # after the 5-alert cap only two alerts would survive.
    specs = [(f"CVE-2026-200{i}", 2.0) for i in range(3)]
    specs += [(f"CVE-2026-300{i}", 8.0) for i in range(6)]
    result = _run_step(_nvd_payload(*specs))
    assert result["new_cves"] == 9
    assert result["alerts_below_floor"] == 3
    assert result["alerts_capped"] is True
    assert result["alerts_sent"] == ioc.MAX_ALERTS_PER_RUN
    assert [p["cve"] for _e, p in sent] == [
        f"CVE-2026-300{i}" for i in range(5)]
    assert len(ioc._load_cve_watch_cache()["seen"]) == 9


def test_no_floor_alerts_on_unknown_as_before(db, monkeypatch):
    sent = _capture_alerts(monkeypatch)
    _set_setting("cve_watch_list", json.dumps(["cisco"]))
    result = _run_step(_nvd_payload(("CVE-2026-4001", None)))
    assert result["min_severity"] == "none"
    assert result["alerts_below_floor"] == 0
    assert result["alerts_sent"] == 1
    assert sent[0][1]["severity"] == "unknown"


# ---------------------------------------------------------------------------
# Settings validation / defaults + search parity
# ---------------------------------------------------------------------------

def test_min_severity_setting_default_and_validation(client, auth_headers):
    r = client.get("/api/v1/settings", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["cve_watch_min_severity"] == "none"
    # CVE watch stays independent of the IOC feeds switch.
    assert r.json()["ioc_enabled"] == "false"

    r = client.put("/api/v1/settings",
                   json={"cve_watch_min_severity": "HIGH"},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["cve_watch_min_severity"] == "high"
    for bad in ("severe", "unknown", "", "high-ish"):
        r = client.put("/api/v1/settings",
                       json={"cve_watch_min_severity": bad},
                       headers=auth_headers)
        assert r.status_code == 400, (bad, r.text)
    r = client.get("/api/v1/settings", headers=auth_headers)
    assert r.json()["cve_watch_min_severity"] == "high"


def test_last_read_per_user_key_registered_and_validated(client, auth_headers):
    r = client.get("/api/v1/my-settings", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["cve_watch_last_read"] == ""
    r = client.put("/api/v1/my-settings",
                   json={"cve_watch_last_read": "not-a-time"},
                   headers=auth_headers)
    assert r.status_code == 400, r.text
    r = client.put("/api/v1/my-settings",
                   json={"cve_watch_last_read": "2026-12-06T03:00:00Z"},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["cve_watch_last_read"] == "2026-12-06T03:00:00+00:00"


def test_search_registry_entries():
    from backend.app.services.search import PAGE_REGISTRY, SETTINGS_REGISTRY
    page = next(e for e in PAGE_REGISTRY if e["to"] == "/cve-watch")
    assert page["label"] == "CVE watch"
    assert page["group"] == "Discovery"
    assert page["perm"] == "findings.view"
    threat = next(e for e in SETTINGS_REGISTRY if e["id"] == "threat-intel")
    assert "cve_watch_min_severity" in threat["keys"]
    assert "cve_watch_list" in threat["keys"]
