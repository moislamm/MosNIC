import json
import os

import pytest

from backend.app.services import ioc


@pytest.fixture(autouse=True)
def _isolated_cache(tmp_path, monkeypatch):
    monkeypatch.setenv("CVE_WATCH_CACHE_PATH",
                       str(tmp_path / "cve_watch_cache.json"))
    monkeypatch.setattr(ioc.time, "sleep", lambda s: None)
    yield


def _write_cache(seen):
    with open(os.environ["CVE_WATCH_CACHE_PATH"], "w") as f:
        json.dump({"seen": seen, "updated_at": "2026-12-08T03:00:00+00:00"}, f)


def _entry(terms, summary, cpes=None):
    return {"first_seen": "2026-12-08T03:00:00+00:00", "terms": terms,
            "published": "2026-12-07T00:00:00.000", "summary": summary,
            "cpes": cpes or [], "score": 8.0, "severity": "high"}


def test_selection_parse_and_matching_boundaries():
    sel = ioc.parse_cve_watch_selection(
        {"configured": True, "catalogue": ["cisco", "apple"],
         "custom": ["Acme VPN"]})
    assert ioc.cve_watch_item_matches_selection(
        {"terms": [], "summary": "Bug in Cisco IOS", "cpes": []}, sel)
    assert ioc.cve_watch_item_matches_selection(
        {"terms": [], "summary": "Bug", "cpes": ["cpe:2.3:o:apple:macos:1"]},
        sel)
    assert not ioc.cve_watch_item_matches_selection(
        {"terms": [], "summary": "A ciscophone and pineapple issue",
         "cpes": []}, sel)
    with pytest.raises(ValueError):
        ioc.parse_cve_watch_selection(
            {"configured": True, "catalogue": ["nope"], "custom": []})


def test_feed_selected_only_and_unread(client, auth_headers):
    _write_cache({
        "CVE-2026-0001": _entry(["Cisco"], "Cisco IOS bug"),
        "CVE-2026-0002": _entry(["Fortinet"], "FortiGate bug"),
        "CVE-2026-0003": _entry([], "VMware ESXi bug"),
    })
    body = client.get("/api/v1/ioc/cve-watch/feed",
                      headers=auth_headers).json()
    assert body["total"] == 3
    assert body["selection"]["configured"] is False
    assert any(e["id"] == "cisco" for e in body["catalogue"])

    r = client.put("/api/v1/ioc/cve-watch/selection",
                   json={"configured": True, "catalogue": ["cisco", "vmware"],
                         "custom": []}, headers=auth_headers)
    assert r.status_code == 200, r.text
    body = client.get("/api/v1/ioc/cve-watch/feed",
                      headers=auth_headers).json()
    assert {i["cve"] for i in body["items"]} == {
        "CVE-2026-0001", "CVE-2026-0003"}
    assert body["total"] == 2
    assert body["unread_count"] == 2

    r = client.put("/api/v1/ioc/cve-watch/selection",
                   json={"configured": True, "catalogue": [],
                         "custom": []}, headers=auth_headers)
    assert r.status_code == 200
    body = client.get("/api/v1/ioc/cve-watch/feed",
                      headers=auth_headers).json()
    assert body["total"] == 0 and body["unread_count"] == 0

    r = client.put("/api/v1/ioc/cve-watch/selection",
                   json={"configured": True, "catalogue": ["unknown"],
                         "custom": []}, headers=auth_headers)
    assert r.status_code == 400


def test_collection_unions_user_selection_without_alerting(db, client,
                                                           auth_headers,
                                                           monkeypatch):
    from backend.app.database import SessionLocal
    from backend.app.models import Setting

    sent = []
    monkeypatch.setattr(
        "backend.app.services.notifications.deliver_event_notifications",
        lambda db_, event, payload: sent.append(payload) or {"delivered": 1})
    s = SessionLocal()
    try:
        s.add(Setting(key="cve_watch_list", value=json.dumps(["Cisco"])))
        s.commit()
    finally:
        s.close()
    r = client.put("/api/v1/ioc/cve-watch/selection",
                   json={"configured": True, "catalogue": ["vmware"],
                         "custom": []}, headers=auth_headers)
    assert r.status_code == 200, r.text

    def payload_for(term, start, end, key):
        if term == "Cisco":
            summary = "Cisco IOS bug"
            cve_id = "CVE-2026-1001"
        else:
            summary = "VMware ESXi bug"
            cve_id = "CVE-2026-1002"
        return {"vulnerabilities": [{"cve": {
            "id": cve_id, "published": "2026-12-08T00:00:00.000",
            "descriptions": [{"lang": "en", "value": summary}],
            "configurations": [{"nodes": [{"cpeMatch": [{
                "criteria": "cpe:2.3:o:vmware:esxi:8.0"}]}]}],
            "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 8.0}}]},
        }}]}

    s = SessionLocal()
    try:
        result = ioc.run_cve_watch_step(s, fetcher=payload_for)
    finally:
        s.close()
    assert result["new_cves"] == 2
    assert [p["cve"] for p in sent] == ["CVE-2026-1001"]
    seen = ioc._load_cve_watch_cache()["seen"]
    assert seen["CVE-2026-1002"]["terms"] == ["VMware"]
    assert seen["CVE-2026-1002"]["cpes"] == ["cpe:2.3:o:vmware:esxi:8.0"]
