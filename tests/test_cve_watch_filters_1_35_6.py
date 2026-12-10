"""CVE watch advanced filters (1.35.6): date presets/custom range,
keywords/exclusions, severity multi-select, CVSS range, read state,
sort, pagination, saved per-user defaults, unread semantics."""
import json
import os
from datetime import datetime, timedelta, timezone

import pytest

from backend.app.services import ioc


@pytest.fixture(autouse=True)
def _isolated_cache(tmp_path, monkeypatch):
    monkeypatch.setenv("CVE_WATCH_CACHE_PATH",
                       str(tmp_path / "cve_watch_cache.json"))
    yield


def _entry(published, severity="high", score=8.0, terms=None,
           summary="Bug", cpes=None, first_seen=None):
    return {"first_seen": first_seen or published, "terms": terms or [],
            "published": published, "summary": summary,
            "cpes": cpes or [], "score": score, "severity": severity}


def _write(seen):
    with open(os.environ["CVE_WATCH_CACHE_PATH"], "w") as f:
        json.dump({"seen": seen, "updated_at": "2026-12-09T03:00:00+00:00"}, f)


def _seed():
    now = datetime.now(timezone.utc)
    iso = lambda d: d.isoformat()  # noqa: E731
    _write({
        "CVE-2026-0001": _entry(iso(now - timedelta(hours=2)), "critical", 9.8,
                                ["Cisco"], "Cisco IOS remote code execution",
                                ["cpe:2.3:o:cisco:ios:15"]),
        "CVE-2026-0002": _entry(iso(now - timedelta(days=3)), "high", 7.5,
                                ["Fortinet"], "FortiGate denial of service"),
        "CVE-2026-0003": _entry(iso(now - timedelta(days=20)), "medium", 5.0,
                                ["Cisco"], "Cisco ASA information disclosure"),
        "CVE-2026-0004": _entry(iso(now - timedelta(days=80)), "low", 2.0,
                                ["VMware"], "VMware ESXi bug"),
        "CVE-2026-0005": _entry(None, "unknown", None, [], "No date bug",
                                first_seen=iso(now)),
    })
    return now


def _get(client, auth_headers, qs=""):
    r = client.get(f"/api/v1/ioc/cve-watch/feed{qs}", headers=auth_headers)
    assert r.status_code == 200, r.text
    return r.json()


def _ids(body):
    return [i["cve"] for i in body["items"]]


def test_presets_and_custom_range(client, auth_headers):
    now = _seed()
    assert _ids(_get(client, auth_headers, "?date_preset=24h")) == ["CVE-2026-0001"]
    assert set(_ids(_get(client, auth_headers, "?date_preset=7d"))) == {
        "CVE-2026-0001", "CVE-2026-0002"}
    assert len(_ids(_get(client, auth_headers, "?date_preset=30d"))) == 3
    assert len(_ids(_get(client, auth_headers, "?date_preset=90d"))) == 4
    assert _get(client, auth_headers, "?date_preset=all")["total"] == 5
    frm = (now - timedelta(days=10)).isoformat().replace("+00:00", "Z")
    to = (now - timedelta(days=1)).isoformat().replace("+00:00", "Z")
    body = _get(client, auth_headers,
                f"?date_preset=custom&published_from={frm}&published_to={to}")
    assert _ids(body) == ["CVE-2026-0002"]
    # today in a far-east timezone may include the 2h-old CVE or not,
    # but must never error and must exclude older ones.
    body = _get(client, auth_headers, "?date_preset=today&tz_offset_minutes=0")
    assert set(_ids(body)) <= {"CVE-2026-0001"}


def test_invalid_filters_rejected(client, auth_headers):
    _seed()
    for qs in ("?date_preset=custom&published_from=2026-12-09T00:00:00Z"
               "&published_to=2026-12-01T00:00:00Z",
               "?date_preset=bogus", "?date_preset=custom",
               "?published_from=not-a-date&date_preset=custom",
               "?cvss_min=9&cvss_max=5", "?cvss_min=11",
               "?severities=critical,bogus", "?sort=bogus", "?read=bogus",
               "?tz_offset_minutes=9999&date_preset=today"):
        r = client.get(f"/api/v1/ioc/cve-watch/feed{qs}",
                       headers=auth_headers)
        assert r.status_code == 400, (qs, r.text)


def test_keywords_severity_cvss_term_sort_pagination(client, auth_headers):
    _seed()
    assert set(_ids(_get(client, auth_headers, "?q=cisco"))) == {
        "CVE-2026-0001", "CVE-2026-0003"}
    assert _ids(_get(client, auth_headers, "?q=cisco,remote")) == ["CVE-2026-0001"]
    assert _ids(_get(client, auth_headers, "?q=cisco,-asa")) == ["CVE-2026-0001"]
    assert _ids(_get(client, auth_headers, "?q=cisco&exclude=disclosure")) == ["CVE-2026-0001"]
    assert _ids(_get(client, auth_headers, "?q=CVE-2026-0002")) == ["CVE-2026-0002"]
    assert _ids(_get(client, auth_headers, "?q=cisco:ios")) == ["CVE-2026-0001"]
    assert set(_ids(_get(client, auth_headers,
                         "?severities=critical,medium"))) == {
        "CVE-2026-0001", "CVE-2026-0003"}
    assert _ids(_get(client, auth_headers, "?severity=low")) == ["CVE-2026-0004"]
    assert set(_ids(_get(client, auth_headers,
                         "?cvss_min=7&cvss_max=9"))) == {"CVE-2026-0002"}
    assert set(_ids(_get(client, auth_headers, "?term=Cisco"))) == {
        "CVE-2026-0001", "CVE-2026-0003"}
    body = _get(client, auth_headers, "?sort=oldest&date_preset=all")
    assert _ids(body)[0] == "CVE-2026-0004"
    body = _get(client, auth_headers, "?sort=cvss")
    assert _ids(body)[:2] == ["CVE-2026-0001", "CVE-2026-0002"]
    assert _ids(body)[-1] == "CVE-2026-0005"  # no score last
    body = _get(client, auth_headers, "?sort=severity")
    assert _ids(body)[0] == "CVE-2026-0001"
    body = _get(client, auth_headers, "?limit=2&offset=2&sort=newest")
    assert body["total"] == 5 and body["total_all"] == 5
    assert len(body["items"]) == 2 and body["offset"] == 2


def test_read_filter_and_unread_semantics(client, auth_headers):
    _seed()
    body = _get(client, auth_headers, "?read=unread")
    assert body["total"] == 5 and body["unread_count"] == 5
    r = client.post("/api/v1/ioc/cve-watch/read", headers=auth_headers)
    assert r.status_code == 200
    body = _get(client, auth_headers, "?read=read")
    assert body["total"] == 5 and body["unread_count"] == 0
    # Filtering never moves the badge count.
    body = _get(client, auth_headers, "?q=cisco")
    assert body["total"] == 2 and body["unread_count"] == 0


def test_saved_defaults_apply_only_when_asked(client, auth_headers):
    _seed()
    r = client.put("/api/v1/ioc/cve-watch/filter-defaults",
                   json={"filters": {"severities": ["critical"],
                                     "sort": "cvss"}},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    body = _get(client, auth_headers)  # plain feed: defaults NOT applied
    assert body["total"] == 5 and body["defaults_applied"] is False
    assert body["filter_defaults"]["severities"] == ["critical"]
    body = _get(client, auth_headers, "?apply_defaults=true")
    assert _ids(body) == ["CVE-2026-0001"] and body["defaults_applied"] is True
    assert body["unread_count"] == 5  # badge ignores defaults
    # Explicit filters win over defaults.
    body = _get(client, auth_headers, "?apply_defaults=true&q=vmware")
    assert _ids(body) == ["CVE-2026-0004"]
    r = client.put("/api/v1/ioc/cve-watch/filter-defaults",
                   json={"filters": {"cvss_min": 9, "cvss_max": 1}},
                   headers=auth_headers)
    assert r.status_code == 400
    r = client.put("/api/v1/ioc/cve-watch/filter-defaults",
                   json={"filters": None}, headers=auth_headers)
    assert r.status_code == 200
    body = _get(client, auth_headers, "?apply_defaults=true")
    assert body["total"] == 5 and body["filter_defaults"] is None


def test_filters_compose_with_selection(client, auth_headers):
    _seed()
    client.put("/api/v1/ioc/cve-watch/selection",
               json={"configured": True, "catalogue": ["cisco"], "custom": []},
               headers=auth_headers)
    body = _get(client, auth_headers, "?date_preset=7d")
    assert _ids(body) == ["CVE-2026-0001"]
    assert body["total_all"] == 2 and body["unread_count"] == 2


def test_naive_custom_bound_uses_tz_offset():
    f = ioc.parse_cve_watch_filters(
        {"date_preset": "custom", "published_from": "2026-12-01T09:00:00"},
        tz_offset_minutes=60)
    assert f["published_from"].startswith("2026-12-01T08:00:00")
