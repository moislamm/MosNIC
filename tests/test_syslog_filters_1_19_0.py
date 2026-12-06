"""Syslog Events filtering (1.19.0 Part 1) — targeted tests.

Covers the date-parsing switch to the shared `parse_range_params`
(from/to, span <= 365 days), the three new rollup filters
(`src_ip_contains`, `hostname`, `q`), export parity for the new
filters, and the bulk-delete filter path accepting the new keys.

Seeded directly in the DB (same pattern as
test_syslog_ingest_1_18_0.py): five rollups with known minutes,
source IPs, samples and links, so each filter has a row it must
match and rows it must not.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta

from backend.app.database import SessionLocal
from backend.app.models import (
    Device, SyslogDnsCache, SyslogEventRaw, SyslogIngestSource,
    SyslogMinuteRollup,
)


def _session():
    return SessionLocal()


def _seed(db):
    """One source, one inventory device, one cached PTR name, five
    rollups (A–E) plus one raw-only row:

    A  minute 2026-12-01 12:00, src 192.168.1.5, device-linked
       (hostname printer-office.local), sample "filterlog pass",
       dst_port 443, action pass
    B  minute 2026-12-01 12:05, src 8.8.8.8, PTR dns.google,
       sample "unbound query example.com", dst_port 53, action dns
    C  minute 2026-11-20 09:00, src 10.0.0.9, no device, no PTR,
       sample "filterlog block", dst_port 443, action block
    D  minute 2026-12-01 12:10, src 192.168.1.9, no device, no PTR,
       sample "ordinary line", dst_port 80, action pass
    E  minute 2026-12-01 12:15, src 10.9.9.9, dst_ip 8.8.8.8 (PTR
       belongs to the dst, not the src — hostname must NOT match),
       sample "dst only", dst_port 443, action pass
    Raw row R: message contains "quokka-only-in-raw" — no rollup
    sample contains it, so q must never match it.
    """
    s = _session()
    try:
        src = SyslogIngestSource(
            name="fw", kind="opnsense", host="192.168.1.1",
            allowed_sender="192.168.1.1", protocol="udp",
            format="auto", enabled=True, status="ok")
        s.add(src)
        s.commit()
        s.refresh(src)
        dev = Device(ip="192.168.1.5", hostname="printer-office.local",
                     status="active")
        s.add(dev)
        s.commit()
        s.refresh(dev)
        s.add(SyslogDnsCache(ip="8.8.8.8", ptr="dns.google",
                             resolved_at=datetime.utcnow(),
                             ttl_seconds=86400))
        base = datetime(2026, 12, 1, 12, 0, 0)
        old = datetime(2026, 11, 20, 9, 0, 0)

        def rollup(minute, src_ip, sample, dst_ip=None, dst_port=None,
                   action=None, device_id=None):
            row = SyslogMinuteRollup(
                source_id=src.id, minute=minute, src_ip=src_ip,
                dst_ip=dst_ip, dst_port=dst_port, action=action,
                protocol="tcp", ownership="owned", device_id=device_id,
                count=1, bytes=100, first_seen=minute,
                last_seen=minute, sample_msg=sample, imported=False)
            s.add(row)
            return row

        a = rollup(base, "192.168.1.5", "filterlog pass",
                   dst_ip="8.8.8.8", dst_port=443, action="pass",
                   device_id=dev.id)
        b = rollup(base + timedelta(minutes=5), "8.8.8.8",
                   "unbound query example.com", dst_ip="192.168.1.1",
                   dst_port=53, action="dns")
        c = rollup(old, "10.0.0.9", "filterlog block",
                   dst_ip="8.8.8.8", dst_port=443, action="block")
        d = rollup(base + timedelta(minutes=10), "192.168.1.9",
                   "ordinary line", dst_ip="203.0.113.1", dst_port=80,
                   action="pass")
        e = rollup(base + timedelta(minutes=15), "10.9.9.9", "dst only",
                   dst_ip="8.8.8.8", dst_port=443, action="pass")
        s.add(SyslogEventRaw(
            source_id=src.id, received_at=base, sender_ip="10.0.0.9",
            facility=16, severity=6, program="app",
            message="quokka-only-in-raw hides in a raw line",
            parsed=False, processed=False))
        s.commit()
        return {"source_id": str(src.id),
                "ids": {k: str(v.id) for k, v in
                        {"A": a, "B": b, "C": c, "D": d, "E": e}.items()}}
    finally:
        s.close()


def _list(client, auth_headers, query=""):
    r = client.get(f"/api/v1/syslog-ingest/rollups{query}",
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    return r.json()


def _ids(rows):
    return {row["id"] for row in rows}


# ------------------------------------------------------------ date parsing

def test_date_range_narrows_to_minute(client, auth_headers, db):
    seed = _seed(db)
    rows = _list(client, auth_headers,
                 "?from=2026-12-01T00:00:00Z&to=2026-12-02T00:00:00Z")
    assert _ids(rows) == {seed["ids"][k] for k in ("A", "B", "D", "E")}
    # The November row is outside the range.
    assert seed["ids"]["C"] not in _ids(rows)
    # Every returned row's minute really is inside the range.
    for row in rows:
        assert "2026-12-01T12:" in row["minute"], row


def test_date_from_after_to_is_400(client, auth_headers, db):
    _seed(db)
    r = client.get("/api/v1/syslog-ingest/rollups"
                   "?from=2026-12-02T00:00:00Z&to=2026-12-01T00:00:00Z",
                   headers=auth_headers)
    assert r.status_code == 400, r.text
    assert "before" in r.text.lower(), r.text


def test_date_span_over_365_days_is_400(client, auth_headers, db):
    _seed(db)
    r = client.get("/api/v1/syslog-ingest/rollups"
                   "?from=2025-01-01T00:00:00Z&to=2026-12-02T00:00:00Z",
                   headers=auth_headers)
    assert r.status_code == 400, r.text
    assert "365" in r.text, r.text


def test_date_invalid_iso_is_400(client, auth_headers, db):
    _seed(db)
    r = client.get("/api/v1/syslog-ingest/rollups?from=not-a-date",
                   headers=auth_headers)
    assert r.status_code == 400, r.text


def test_date_missing_to_means_now(client, auth_headers, db):
    seed = _seed(db)
    # from only: every seeded row is in the past, so all five come
    # back (missing to = now, not unbounded-future).
    rows = _list(client, auth_headers, "?from=2026-11-01T00:00:00Z")
    assert _ids(rows) == set(seed["ids"].values())


def test_date_missing_from_is_unbounded_start(client, auth_headers, db):
    seed = _seed(db)
    # to only: the November row is included — no lower bound.
    rows = _list(client, auth_headers, "?to=2026-12-01T13:00:00Z")
    assert _ids(rows) == set(seed["ids"].values())
    rows = _list(client, auth_headers, "?to=2026-11-21T00:00:00Z")
    assert _ids(rows) == {seed["ids"]["C"]}


def test_date_no_params_returns_everything(client, auth_headers, db):
    seed = _seed(db)
    rows = _list(client, auth_headers)
    assert _ids(rows) == set(seed["ids"].values())


def test_export_date_errors_are_400(client, auth_headers, db):
    _seed(db)
    r = client.get("/api/v1/syslog-ingest/rollups/export?format=json"
                   "&from=2026-12-02T00:00:00Z&to=2026-12-01T00:00:00Z",
                   headers=auth_headers)
    assert r.status_code == 400, r.text
    r = client.get("/api/v1/syslog-ingest/rollups/export?format=json"
                   "&from=2025-01-01T00:00:00Z&to=2026-12-02T00:00:00Z",
                   headers=auth_headers)
    assert r.status_code == 400, r.text


# -------------------------------------------------------------- hostname

def test_hostname_matches_device_hostname(client, auth_headers, db):
    seed = _seed(db)
    rows = _list(client, auth_headers, "?hostname=printer-office")
    assert _ids(rows) == {seed["ids"]["A"]}
    # Substring + case-insensitive (ILIKE).
    rows = _list(client, auth_headers, "?hostname=PRINTER")
    assert _ids(rows) == {seed["ids"]["A"]}


def test_hostname_matches_cached_ptr_on_src_ip(client, auth_headers, db):
    seed = _seed(db)
    rows = _list(client, auth_headers, "?hostname=dns.google")
    assert _ids(rows) == {seed["ids"]["B"]}


def test_hostname_does_not_match_via_dst_ip(client, auth_headers, db):
    seed = _seed(db)
    # Row E has dst_ip 8.8.8.8 (PTR dns.google) but src 10.9.9.9 —
    # the PTR match is src_ip only, so E must not come back.
    rows = _list(client, auth_headers, "?hostname=dns.google")
    assert seed["ids"]["E"] not in _ids(rows)


def test_hostname_unknown_name_matches_nothing(client, auth_headers, db):
    _seed(db)
    rows = _list(client, auth_headers, "?hostname=never-seen-host")
    assert rows == []


# -------------------------------------------------------------- free text

def test_q_matches_sample_msg_only(client, auth_headers, db):
    seed = _seed(db)
    rows = _list(client, auth_headers, "?q=filterlog")
    assert _ids(rows) == {seed["ids"]["A"], seed["ids"]["C"]}
    # Case-insensitive substring.
    rows = _list(client, auth_headers, "?q=FILTERLOG")
    assert _ids(rows) == {seed["ids"]["A"], seed["ids"]["C"]}
    rows = _list(client, auth_headers, "?q=example.com")
    assert _ids(rows) == {seed["ids"]["B"]}


def test_q_does_not_search_raw_lines(client, auth_headers, db):
    _seed(db)
    # "quokka-only-in-raw" exists only in a raw staging row — no
    # rollup sample contains it, so the search must return nothing.
    rows = _list(client, auth_headers, "?q=quokka-only-in-raw")
    assert rows == []


# ----------------------------------------------------------- src_ip_contains

def test_src_ip_contains_is_substring(client, auth_headers, db):
    seed = _seed(db)
    rows = _list(client, auth_headers, "?src_ip_contains=192.168.1.")
    assert _ids(rows) == {seed["ids"]["A"], seed["ids"]["D"]}
    rows = _list(client, auth_headers, "?src_ip_contains=1.5")
    assert _ids(rows) == {seed["ids"]["A"]}
    rows = _list(client, auth_headers, "?src_ip_contains=10.")
    assert _ids(rows) == {seed["ids"]["C"], seed["ids"]["E"]}


def test_src_ip_exact_match_unchanged(client, auth_headers, db):
    seed = _seed(db)
    rows = _list(client, auth_headers, "?src_ip=8.8.8.8")
    assert _ids(rows) == {seed["ids"]["B"]}
    # Exact match does not do substrings.
    rows = _list(client, auth_headers, "?src_ip=192.168.1")
    assert rows == []


# ------------------------------------------------------------ export parity

def _export_ids(client, auth_headers, query=""):
    r = client.get(f"/api/v1/syslog-ingest/rollups/export?format=json{query}",
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    return {row["id"] for row in json.loads(r.content)}


def test_export_parity_date_range(client, auth_headers, db):
    seed = _seed(db)
    query = "&from=2026-12-01T00:00:00Z&to=2026-12-02T00:00:00Z"
    listed = _ids(_list(client, auth_headers, "?" + query.lstrip("&")))
    assert listed == {seed["ids"][k] for k in ("A", "B", "D", "E")}
    assert _export_ids(client, auth_headers, query) == listed


def test_export_parity_hostname(client, auth_headers, db):
    seed = _seed(db)
    listed = _ids(_list(client, auth_headers, "?hostname=printer-office"))
    assert listed == {seed["ids"]["A"]}
    assert _export_ids(client, auth_headers, "&hostname=printer-office") == listed
    listed = _ids(_list(client, auth_headers, "?hostname=dns.google"))
    assert listed == {seed["ids"]["B"]}
    assert _export_ids(client, auth_headers, "&hostname=dns.google") == listed


def test_export_parity_q(client, auth_headers, db):
    seed = _seed(db)
    listed = _ids(_list(client, auth_headers, "?q=filterlog"))
    assert listed == {seed["ids"]["A"], seed["ids"]["C"]}
    assert _export_ids(client, auth_headers, "&q=filterlog") == listed


# ------------------------------------------------------- bulk-delete filter

def test_bulk_delete_filter_accepts_new_keys(client, auth_headers, db):
    seed = _seed(db)
    r = client.post("/api/v1/syslog-ingest/rollups/bulk-delete",
                    json={"filter": {"hostname": "printer-office"},
                          "confirmation": "DELETE"},
                    headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["deleted"] == 1, r.json()
    assert r.json()["ids"] == [seed["ids"]["A"]]
    rows = _list(client, auth_headers)
    assert seed["ids"]["A"] not in _ids(rows)
    assert len(rows) == 4


def test_bulk_delete_filter_q_and_src_ip_contains(client, auth_headers, db):
    seed = _seed(db)
    r = client.post("/api/v1/syslog-ingest/rollups/bulk-delete",
                    json={"filter": {"q": "filterlog"},
                          "confirmation": "DELETE"},
                    headers=auth_headers)
    assert r.status_code == 200, r.text
    assert _ids(_list(client, auth_headers)) == {
        seed["ids"][k] for k in ("B", "D", "E")}
    r = client.post("/api/v1/syslog-ingest/rollups/bulk-delete",
                    json={"filter": {"src_ip_contains": "10."},
                          "confirmation": "DELETE"},
                    headers=auth_headers)
    assert r.status_code == 200, r.text
    # "10." matches E (10.9.9.9) but not B (8.8.8.8) or D (192.168.1.9).
    assert _ids(_list(client, auth_headers)) == {
        seed["ids"][k] for k in ("B", "D")}


def test_bulk_delete_filter_bad_date_is_400(client, auth_headers, db):
    _seed(db)
    r = client.post("/api/v1/syslog-ingest/rollups/bulk-delete",
                    json={"filter": {"from": "2026-12-02T00:00:00Z",
                                    "to": "2026-12-01T00:00:00Z"},
                          "confirmation": "DELETE"},
                    headers=auth_headers)
    assert r.status_code == 400, r.text
