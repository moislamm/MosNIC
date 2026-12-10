"""MISP light IOC feeds (1.23.0): matcher, dedup, severity, allowlist,
private-address refusal, exports, token auth, lookup endpoint (incl.
the top-level ``note`` field), settings validation, CVE watch, and
the executive report line."""
import json
from datetime import datetime, timezone

import pytest

from backend.app.services import ioc


@pytest.fixture(autouse=True)
def _isolated_cache(tmp_path, monkeypatch):
    monkeypatch.setenv("IOC_CACHE_PATH", str(tmp_path / "ioc_cache.json"))
    monkeypatch.setenv("IOC_EXPORT_DIR", str(tmp_path / "exports"))
    monkeypatch.setenv("CVE_WATCH_CACHE_PATH",
                       str(tmp_path / "cve_watch_cache.json"))
    ioc._CACHE = None
    yield
    ioc._CACHE = None


def _indicator(value, ioc_type, feeds=("circl",), first_seen="2026-08-14",
               campaign=None, family=None, c2=False):
    return {"value": value, "type": ioc_type, "feeds": list(feeds),
            "first_seen": first_seen, "last_seen": first_seen,
            "context": {"family": family, "campaign": campaign,
                        "event_info": "Maltrail IOC for 2026-08-14"},
            "c2_or_botnet": c2}


def _cache(indicators, fetched_at=None):
    ts = fetched_at or datetime.now(timezone.utc).isoformat()
    return {
        "version": 1,
        "fetched_at": ts,
        "feeds": {"circl": {"fetched_at": ts, "count": len(indicators),
                            "error": None}},
        "warning_lists": {"fetched_at": None, "ips": [], "cidrs": [],
                          "domains": [], "counts": {}, "errors": {},
                          "note": ""},
        "indicators": {r["value"]: r for r in indicators},
        "suppressed_count": 0, "size_bytes": 0}


def _seed_device_and_finding(db, host="192.168.1.10", reference="",
                             matched_at=""):
    from backend.app.database import SessionLocal
    from backend.app.models import Device, VulnerabilityFinding
    s = SessionLocal()
    try:
        s.add(Device(ip=host, hostname="ws-01", status="active"))
        if reference or matched_at:
            s.add(VulnerabilityFinding(
                host=host, template_id="nuclei/test", name="Test finding",
                severity="medium", reference=reference,
                matched_at=matched_at))
        s.commit()
    finally:
        s.close()


def _findings(db, source=None):
    from backend.app.database import SessionLocal
    from backend.app.models import VulnerabilityFinding
    s = SessionLocal()
    try:
        q = s.query(VulnerabilityFinding)
        if source:
            q = q.filter(VulnerabilityFinding.source == source)
        return [{"host": f.host, "template_id": f.template_id,
                 "name": f.name, "severity": f.severity,
                 "matched_at": f.matched_at, "module": f.module,
                 "reference": f.reference,
                 "description": f.description,
                 "plain_summary": f.plain_summary,
                 "remediation": f.remediation,
                 "archived": f.archived} for f in q.all()]
    finally:
        s.close()


def _empty_allowlist():
    return {"ips": set(), "cidrs": [], "domains": set()}


# ---------------------------------------------------------------------------
# Matching + severity
# ---------------------------------------------------------------------------

def test_ip_exact_match_creates_plain_finding(db):
    _seed_device_and_finding(
        db, reference="Saw a connection to 176.120.22.24 in the logs")
    cache = _cache([_indicator("176.120.22.24", "ip")])
    from backend.app.database import SessionLocal
    s = SessionLocal()
    try:
        result = ioc.run_matcher(s, cache, allowlist=_empty_allowlist())
    finally:
        s.close()
    assert result["findings_created"] == 1
    rows = _findings(db, source="misp-ioc")
    assert len(rows) == 1
    row = rows[0]
    assert row["host"] == "192.168.1.10"  # the DEVICE, never the IOC IP
    assert row["template_id"] == "misp-ioc/ip"
    assert row["name"] == "Known bad address: 176.120.22.24"
    assert row["severity"] == "high"
    assert row["module"] == "CIRCL threat feed"
    assert "176.120.22.24 · first seen 14 August 2026" in row["matched_at"]
    assert "https://www.circl.lu/doc/misp/feed-osint/" in row["reference"]
    # No MISP jargon in the user-facing text.
    for field in ("name", "plain_summary", "remediation"):
        text = (row[field] or "").lower()
        assert "event" not in text or "scan results" in text
        assert "galaxy" not in text
        assert "attribute" not in text


def test_cidr_containment_is_high_with_honest_wording(db):
    _seed_device_and_finding(
        db, reference="Outbound to 45.33.32.156 on port 443")
    cache = _cache([_indicator("45.33.32.0/24", "cidr", feeds=("drop",))])
    from backend.app.database import SessionLocal
    s = SessionLocal()
    try:
        result = ioc.run_matcher(s, cache, allowlist=_empty_allowlist())
    finally:
        s.close()
    assert result["findings_created"] == 1
    row = _findings(db, source="misp-ioc")[0]
    assert row["template_id"] == "misp-ioc/cidr"
    assert row["severity"] == "high"
    assert row["module"] == "Spamhaus hijacked-networks list"
    assert "network range Spamhaus lists as hijacked" in row["plain_summary"]
    assert "botnet" not in row["plain_summary"].lower()


def test_domain_exact_high_and_suffix_medium(db):
    _seed_device_and_finding(
        db, reference="Resolved shinyhunters.group and mail.shinyhunters.group")
    cache = _cache([_indicator("shinyhunters.group", "domain")])
    from backend.app.database import SessionLocal
    s = SessionLocal()
    try:
        result = ioc.run_matcher(s, cache, allowlist=_empty_allowlist())
    finally:
        s.close()
    assert result["findings_created"] == 2
    rows = {(r["name"], r["severity"]) for r in _findings(db, source="misp-ioc")}
    assert ("Known malicious domain: shinyhunters.group", "high") in rows
    assert ("Known malicious domain: mail.shinyhunters.group", "medium") in rows


def test_c2_tag_and_two_feeds_are_critical(db):
    _seed_device_and_finding(db, reference="Hit 45.33.32.156")
    cache = _cache([
        _indicator("45.33.32.156", "ip", feeds=("circl", "botvrij"),
                   campaign="Locky", family="Ransomware"),
    ])
    from backend.app.database import SessionLocal
    s = SessionLocal()
    try:
        ioc.run_matcher(s, cache, allowlist=_empty_allowlist())
    finally:
        s.close()
    row = _findings(db, source="misp-ioc")[0]
    assert row["severity"] == "critical"
    assert "Locky" in row["plain_summary"]
    assert "Locky ransomware campaign" in row["plain_summary"]


def test_private_addresses_are_never_matched(db):
    _seed_device_and_finding(
        db, reference="Internal 192.168.1.5 and 10.0.0.9 and 8.8.8.8")
    cache = _cache([_indicator("8.8.8.8", "ip")])
    from backend.app.database import SessionLocal
    s = SessionLocal()
    try:
        result = ioc.run_matcher(s, cache, allowlist=_empty_allowlist())
    finally:
        s.close()
    assert result["findings_created"] == 0
    assert _findings(db, source="misp-ioc") == []


def test_dedup_one_finding_per_device_per_ioc(db):
    _seed_device_and_finding(db, reference="Hit 176.120.22.24 twice")
    cache = _cache([_indicator("176.120.22.24", "ip")])
    from backend.app.database import SessionLocal
    s = SessionLocal()
    try:
        r1 = ioc.run_matcher(s, cache, allowlist=_empty_allowlist())
        r2 = ioc.run_matcher(s, cache, allowlist=_empty_allowlist())
    finally:
        s.close()
    assert r1["findings_created"] == 1
    assert r2["findings_created"] == 0
    assert len(_findings(db, source="misp-ioc")) == 1


def test_second_feed_raises_existing_finding_to_critical(db):
    _seed_device_and_finding(db, reference="Hit 176.120.22.24")
    cache = _cache([_indicator("176.120.22.24", "ip", feeds=("circl",))])
    from backend.app.database import SessionLocal
    s = SessionLocal()
    try:
        ioc.run_matcher(s, cache, allowlist=_empty_allowlist())
        cache2 = _cache([_indicator("176.120.22.24", "ip",
                                    feeds=("circl", "botvrij"))])
        result = ioc.run_matcher(s, cache2, allowlist=_empty_allowlist())
    finally:
        s.close()
    assert result["findings_created"] == 0
    assert result["findings_updated"] == 1
    rows = _findings(db, source="misp-ioc")
    assert len(rows) == 1
    assert rows[0]["severity"] == "critical"
    assert "botvrij threat feed" in rows[0]["description"]
    assert "botvrij threat feed" in rows[0]["module"]


def test_allowlist_suppresses_and_archives(db):
    _seed_device_and_finding(db, reference="Hit 176.120.22.24")
    cache = _cache([_indicator("176.120.22.24", "ip")])
    from backend.app.database import SessionLocal
    s = SessionLocal()
    try:
        ioc.run_matcher(s, cache, allowlist=_empty_allowlist())
        assert len(_findings(db, source="misp-ioc")) == 1
        allowlist = ioc.parse_allowlist("176.120.22.24")
        archived = ioc.archive_allowlisted_findings(s, allowlist)
        assert archived["archived"] == 1
        # And the allowlist suppresses future matches.
        result = ioc.run_matcher(s, cache, allowlist=allowlist)
        assert result["findings_created"] == 0
        assert result["skipped_allowlisted"] >= 1
    finally:
        s.close()
    rows = _findings(db, source="misp-ioc")
    assert len(rows) == 1 and rows[0]["archived"] is True


def test_syslog_match_attributes_to_the_internal_device(db):
    """A rollup's external IP matches; the finding goes against the
    LAN device on the other side of the flow — never the IOC IP."""
    from backend.app.database import SessionLocal
    from backend.app.models import Device, SyslogMinuteRollup
    import uuid
    s = SessionLocal()
    try:
        s.add(Device(ip="192.168.1.10", hostname="ws-01", status="active"))
        s.add(SyslogMinuteRollup(
            source_id=uuid.UUID("00000000-0000-0000-0000-000000000001"),
            minute=datetime.now(timezone.utc),
            src_ip="192.168.1.10", dst_ip="176.120.22.24", dst_port=443,
            action="block", protocol="tcp", ownership="unknown",
            count=5, first_seen=datetime.now(timezone.utc),
            last_seen=datetime.now(timezone.utc)))
        s.commit()
        cache = _cache([_indicator("176.120.22.24", "ip")])
        result = ioc.run_matcher(s, cache, allowlist=_empty_allowlist())
    finally:
        s.close()
    assert result["findings_created"] == 1
    row = _findings(db, source="misp-ioc")[0]
    assert row["host"] == "192.168.1.10"
    assert "firewall logs" in row["plain_summary"]


def test_syslog_matcher_examines_newest_rollups_first(db, monkeypatch):
    """Regression (live verification, 2026-12-03): the syslog matcher
    used an unordered LIMIT, so on a busy firewall (~100k rollups/day)
    a fresh Spamhaus DROP-range flow was never examined — the seeded
    rollup produced no finding. Newest first + a cap that covers a
    full day means the newest flow is always in scope."""
    from backend.app.database import SessionLocal
    from backend.app.models import Device, SyslogMinuteRollup
    from datetime import timedelta
    import uuid
    monkeypatch.setattr(ioc, "SYSLOG_MATCH_MAX_ROWS", 3)
    s = SessionLocal()
    try:
        s.add(Device(ip="192.168.1.10", hostname="ws-01", status="active"))
        now = datetime.now(timezone.utc)
        # Five older, clean rollups fill the (small) window first.
        for i in range(5):
            s.add(SyslogMinuteRollup(
                source_id=uuid.UUID("00000000-0000-0000-0000-000000000001"),
                minute=now - timedelta(minutes=30 + i),
                src_ip="192.168.1.10", dst_ip="93.184.216.34",
                dst_port=443, action="pass", protocol="tcp",
                ownership="unknown", count=1,
                first_seen=now, last_seen=now))
        # The newest rollup carries a listed DROP-range address.
        s.add(SyslogMinuteRollup(
            source_id=uuid.UUID("00000000-0000-0000-0000-000000000001"),
            minute=now,
            src_ip="1.10.16.5", dst_ip="192.168.1.10", dst_port=443,
            action="block", protocol="tcp", ownership="external",
            count=1, first_seen=now, last_seen=now))
        s.commit()
        cache = _cache([_indicator("1.10.16.0/20", "cidr", feeds=("drop",))])
        result = ioc.run_matcher(s, cache, allowlist=_empty_allowlist())
    finally:
        s.close()
    assert result["findings_created"] == 1
    row = _findings(db, source="misp-ioc")[0]
    assert row["host"] == "192.168.1.10"
    assert row["template_id"] == "misp-ioc/cidr"
    assert "firewall logs" in row["plain_summary"]


# ---------------------------------------------------------------------------
# Exports
# ---------------------------------------------------------------------------

def _export_cache():
    return _cache([
        _indicator("176.120.22.24", "ip"),
        _indicator("45.33.32.0/24", "cidr", feeds=("drop",)),
        _indicator("shinyhunters.group", "domain"),
        _indicator("192.168.1.10", "ip"),  # a device IP: never exported
    ])


def test_exports_exclude_lan_and_allowlisted(tmp_path):
    cache = _export_cache()
    allowlist = ioc.parse_allowlist("shinyhunters.group")
    out = ioc.generate_exports(
        cache, enabled_feeds={"circl", "botvrij", "drop"},
        allowlist=allowlist, device_ips={"192.168.1.10"},
        device_hostnames={"ws-01"}, owned_domains=set())
    assert out["counts"] == {"ip": 2, "domain": 0, "total": 2}
    txt = (tmp_path / "exports" / "blocklist.txt").read_text()
    assert "176.120.22.24" in txt
    assert "45.33.32.0/24" in txt
    assert "192.168.1.10" not in txt
    assert "Generated:" in txt
    domains = (tmp_path / "exports" / "blocklist-domains.txt").read_text()
    assert "shinyhunters.group" not in domains  # allowlisted
    rules = (tmp_path / "exports" / "suricata.rules").read_text()
    assert "drop ip 176.120.22.24 any <> any any" in rules
    assert "drop ip 45.33.32.0/24 any <> any any" in rules
    assert "sid:1000001" in rules
    assert "sid:1000002" in rules
    assert "192.168.1.10" not in rules


def test_exports_empty_only_when_never_fetched(tmp_path):
    out = ioc.generate_exports(
        ioc._empty_cache(), enabled_feeds={"circl", "botvrij", "drop"},
        allowlist=_empty_allowlist(), device_ips=set(),
        device_hostnames=set(), owned_domains=set())
    assert out["counts"] == {"ip": 0, "domain": 0, "total": 0}
    txt = (tmp_path / "exports" / "blocklist.txt").read_text()
    assert "no data yet — feeds never fetched" in txt


def test_exports_stale_cache_labelled(tmp_path):
    cache = _export_cache()
    cache["fetched_at"] = "2026-11-30T00:00:00+00:00"
    ioc.generate_exports(
        cache, enabled_feeds={"circl", "botvrij", "drop"},
        allowlist=_empty_allowlist(), device_ips={"192.168.1.10"},
        device_hostnames={"ws-01"}, owned_domains=set())
    txt = (tmp_path / "exports" / "blocklist.txt").read_text()
    assert "STALE" in txt
    assert "days old" in txt


# ---------------------------------------------------------------------------
# Lookup endpoint (incl. the top-level note field)
# ---------------------------------------------------------------------------

def _write_cache_file(cache, tmp_path):
    path = tmp_path / "ioc_cache.json"
    path.write_text(json.dumps(cache))
    ioc._CACHE = None
    return cache


def test_lookup_endpoint(client, auth_headers, tmp_path):
    _write_cache_file(_cache([
        _indicator("176.120.22.24", "ip"),
        _indicator("shinyhunters.group", "domain"),
    ]), tmp_path)
    r = client.get("/api/v1/ioc/lookup?ip=176.120.22.24",
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["found"] is True
    assert body["note"] is None
    assert "note" in body  # top-level note, null when nothing to note
    assert body["matches"][0]["value"] == "176.120.22.24"
    assert body["matches"][0]["severity"] == "high"
    assert body["matches"][0]["feeds"] == ["circl"]
    # Suffix match on a subdomain.
    r = client.get("/api/v1/ioc/lookup?domain=mail.shinyhunters.group",
                   headers=auth_headers)
    assert r.json()["found"] is True
    assert r.json()["matches"][0]["severity"] == "medium"
    # Not listed.
    r = client.get("/api/v1/ioc/lookup?ip=45.33.32.200",
                   headers=auth_headers)
    assert r.json() == {"found": False, "matches": [], "note": None,
                        "cache_age_seconds": r.json()["cache_age_seconds"]}
    # Private address: never matched, with a note.
    r = client.get("/api/v1/ioc/lookup?ip=192.168.1.1",
                   headers=auth_headers)
    assert r.json()["found"] is False
    assert "private" in (r.json()["note"] or "").lower()
    # Public DNS resolver: never matched, with a note.
    r = client.get("/api/v1/ioc/lookup?ip=8.8.8.8", headers=auth_headers)
    assert r.json()["found"] is False
    assert r.json()["note"] == "8.8.8.8 is a public DNS resolver"
    # Bad input is a 400; both/neither is a 400.
    assert client.get("/api/v1/ioc/lookup?ip=not-an-ip",
                      headers=auth_headers).status_code == 400
    assert client.get("/api/v1/ioc/lookup?domain=not a domain",
                      headers=auth_headers).status_code == 400
    assert client.get("/api/v1/ioc/lookup", headers=auth_headers).status_code == 400
    assert client.get("/api/v1/ioc/lookup?ip=1.2.3.4&domain=x.com",
                      headers=auth_headers).status_code == 400


def test_lookup_requires_findings_view(client, auth_headers):
    r = client.post("/api/v1/users", json={
        "username": "jun", "email": "jun@example.com",
        "password": "Str0ngPass!", "role": "junior"}, headers=auth_headers)
    assert r.status_code == 201, r.text
    r = client.post("/api/v1/auth/login",
                    data={"username": "jun", "password": "Str0ngPass!"})
    junior = {"Authorization": f"Bearer {r.json()['access_token']}"}
    # Junior CAN look up (findings.view) but cannot rotate the token.
    assert client.get("/api/v1/ioc/lookup?ip=1.2.3.4",
                      headers=junior).status_code == 200
    assert client.post("/api/v1/ioc/rotate-token",
                       headers=junior).status_code == 403


# ---------------------------------------------------------------------------
# Token auth on the three export endpoints
# ---------------------------------------------------------------------------

def _enable_ioc(client, auth_headers):
    r = client.put("/api/v1/settings",
                   json={"ioc_enabled": "true"}, headers=auth_headers)
    assert r.status_code == 200, r.text


def _rotate(client, auth_headers):
    r = client.post("/api/v1/ioc/rotate-token", headers=auth_headers)
    assert r.status_code == 200, r.text
    return r.json()["token"]


def test_blocklist_token_auth(client, auth_headers, tmp_path):
    _enable_ioc(client, auth_headers)
    token = _rotate(client, auth_headers)
    assert len(token) > 20
    # No token / wrong token -> 401 with no hint.
    for url in ("/api/v1/ioc/blocklist.txt",
                "/api/v1/ioc/blocklist-domains.txt",
                "/api/v1/ioc/suricata.rules"):
        assert client.get(url).status_code == 401
        assert client.get(f"{url}?token=wrong").status_code == 401
        r = client.get(f"{url}?token={token}")
        assert r.status_code == 503  # enabled, but never generated
        assert "not generated" in r.text.lower()
    # Generate the files, then both auth forms work.
    cache = _cache([_indicator("176.120.22.24", "ip")])
    ioc.generate_exports(cache, enabled_feeds={"circl"},
                         allowlist=_empty_allowlist(), device_ips=set(),
                         device_hostnames=set(), owned_domains=set())
    import base64
    basic = base64.b64encode(f"opnsense:{token}".encode()).decode()
    r = client.get("/api/v1/ioc/blocklist.txt",
                   headers={"Authorization": f"Basic {basic}"})
    assert r.status_code == 200, r.text
    assert "176.120.22.24" in r.text
    r = client.get(f"/api/v1/ioc/blocklist-domains.txt?token={token}")
    assert r.status_code == 200
    # Rotating invalidates the old token.
    token2 = _rotate(client, auth_headers)
    assert token2 != token
    assert client.get(f"/api/v1/ioc/blocklist.txt?token={token}").status_code == 401
    assert client.get(f"/api/v1/ioc/blocklist.txt?token={token2}").status_code == 200


def test_blocklist_disabled_returns_503(client, auth_headers, tmp_path):
    token = _rotate(client, auth_headers)  # ioc stays disabled
    assert client.get(f"/api/v1/ioc/blocklist.txt?token={token}").status_code == 503


def test_ioc_status_endpoint(client, auth_headers, tmp_path):
    _write_cache_file(_cache([_indicator("176.120.22.24", "ip")]), tmp_path)
    r = client.get("/api/v1/ioc/status", headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["enabled"] is False
    assert body["cache_age_seconds"] is not None
    assert {row["key"] for row in body["feeds"]} == {
        "circl", "botvrij", "drop"}
    assert body["feeds"][0]["status"] in ("current", "partial")


# ---------------------------------------------------------------------------
# Settings validation + masking
# ---------------------------------------------------------------------------

def test_ioc_settings_validation_and_masking(client, auth_headers):
    r = client.put("/api/v1/settings",
                   json={"ioc_event_max_age_days": "0"},
                   headers=auth_headers)
    assert r.status_code == 400
    r = client.put("/api/v1/settings",
                   json={"ioc_event_max_age_days": "3651"},
                   headers=auth_headers)
    assert r.status_code == 400
    r = client.put("/api/v1/settings",
                   json={"ioc_allowlist": "not a valid !!! entry"},
                   headers=auth_headers)
    assert r.status_code == 400
    r = client.put("/api/v1/settings",
                   json={"ioc_allowlist": "176.120.22.24, evil.example.com"},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["ioc_allowlist"] == "176.120.22.24, evil.example.com"
    r = client.put("/api/v1/settings",
                   json={"ioc.feeds": "not json"}, headers=auth_headers)
    assert r.status_code == 400
    r = client.put("/api/v1/settings",
                   json={"ioc.feeds": json.dumps({"circl": {"enabled": False}})},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    # Secrets are masked on GET and kept when the mask is sent back.
    r = client.put("/api/v1/settings",
                   json={"ioc_blocklist_token": "tok-123",
                         "abusech_auth_key": "key-456"},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["ioc_blocklist_token"] == "********"
    assert r.json()["abusech_auth_key"] == "********"
    r = client.get("/api/v1/settings", headers=auth_headers)
    assert r.json()["ioc_blocklist_token"] == "********"
    assert r.json()["abusech_auth_key"] == "********"
    # CVE watch list validation.
    r = client.put("/api/v1/settings",
                   json={"cve_watch_list": "{\"not\": \"a list\"}"},
                   headers=auth_headers)
    assert r.status_code == 400
    r = client.put("/api/v1/settings",
                   json={"cve_watch_list": json.dumps(["cisco", "fortinet"])},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["cve_watch_list"] == "[\"cisco\", \"fortinet\"]"


# ---------------------------------------------------------------------------
# CVE watch step
# ---------------------------------------------------------------------------

def _nvd_payload(cve_id, summary="A bad bug in Cisco IOS"):
    return {"vulnerabilities": [{"cve": {
        "id": cve_id, "published": "2026-12-03T00:00:00.000",
        "descriptions": [{"lang": "en", "value": summary}],
        "metrics": {"cvssMetricV31": [
            {"cvssData": {"baseScore": 9.8}}]}}}],
        "totalResults": 1}


def _set_watch_list(db, terms):
    from backend.app.database import SessionLocal
    from backend.app.models import Setting
    s = SessionLocal()
    try:
        s.add(Setting(key="cve_watch_list", value=json.dumps(terms)))
        s.commit()
    finally:
        s.close()


def test_cve_watch_alerts_once_per_new_cve(db, monkeypatch):
    monkeypatch.setattr(ioc.time, "sleep", lambda s: None)
    _set_watch_list(db, ["cisco"])
    calls = []

    def fake_fetch(term, pub_start, pub_end, api_key):
        calls.append(term)
        return _nvd_payload("CVE-2026-12345")

    from backend.app.database import SessionLocal
    s = SessionLocal()
    try:
        r1 = ioc.run_cve_watch_step(s, fetcher=fake_fetch)
        r2 = ioc.run_cve_watch_step(s, fetcher=fake_fetch)
    finally:
        s.close()
    assert r1["status"] == "ok"
    assert r1["new_cves"] == 1
    assert r1["terms"]["cisco"]["matched"] == 1
    assert r1["alerts_sent"] == 0  # no notification rows configured
    assert r2["new_cves"] == 0  # deduped by the seen-set
    assert calls == ["cisco", "cisco"]


def test_cve_watch_rate_limit_is_partial_not_failed(db, monkeypatch):
    monkeypatch.setattr(ioc.time, "sleep", lambda s: None)
    _set_watch_list(db, ["cisco", "fortinet"])

    def fake_fetch(term, pub_start, pub_end, api_key):
        raise ioc._NvdRateLimited("NVD rate-limited (HTTP 429)")

    from backend.app.database import SessionLocal
    s = SessionLocal()
    try:
        result = ioc.run_cve_watch_step(s, fetcher=fake_fetch)
    finally:
        s.close()
    assert result["status"] == "partial"
    assert result["rate_limited"] is True


def test_cve_watch_email_copy():
    from backend.app.services.notifications import build_event_email
    subject, body = build_event_email("cve_watch", {
        "cve": "CVE-2026-12345", "term": "cisco", "severity": "critical",
        "score": 9.8, "published": "2026-12-03T00:00:00.000",
        "nvd_url": "https://nvd.nist.gov/vuln/detail/CVE-2026-12345",
        "summary": "A bad bug in Cisco IOS"})
    assert "CVE-2026-12345" in subject
    assert "cisco" in body
    assert "9.8" in body


# ---------------------------------------------------------------------------
# Executive report line
# ---------------------------------------------------------------------------

def test_executive_report_names_known_bad_addresses(client, auth_headers):
    _seed_device_and_finding(
        db=None, host="192.168.1.10", reference="Hit 176.120.22.24")
    # Seed the IOC finding directly (what the nightly matcher writes).
    from backend.app.database import SessionLocal
    from backend.app.models import VulnerabilityFinding
    s = SessionLocal()
    try:
        s.add(VulnerabilityFinding(
            host="192.168.1.10", template_id="misp-ioc/ip",
            name="Known bad address: 176.120.22.24", severity="critical",
            source="misp-ioc", module="CIRCL threat feed",
            matched_at="176.120.22.24 · first seen 14 August 2026",
            reference="https://www.circl.lu/doc/misp/feed-osint/",
            plain_summary="This address appears in the CIRCL threat "
                          "feed (first seen 14 August 2026). It was seen "
                          "in this device's scan results.",
            remediation="Block this address at the firewall."))
        s.commit()
    finally:
        s.close()
    r = client.post("/api/v1/reports",
                    json={"title": "exec ioc", "report_type": "executive",
                          "format": "csv", "tier": "executive"},
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    rid = r.json()["id"]
    dl = client.get(f"/api/v1/reports/{rid}/download?format=csv",
                    headers=auth_headers)
    assert dl.status_code == 200, dl.text
    text = dl.content.decode()
    assert "known_bad_addresses,1" in text
    assert "known_bad_critical,1" in text
    assert "Known bad address: 176.120.22.24" in text
