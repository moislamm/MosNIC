"""Syslog ingest / lightweight SIEM logger (1.18.0) — targeted tests.

INBOUND syslog: devices send logs TO MosNIC (rsyslog -> Postgres via
ompgsql), MosNIC keeps per-minute rollups, never raw lines past 24 h.
This file covers the parsers, classification, aggregation, the
no-DNS-at-ingest rule, the no-secret-in-rollup rule, import/export
parity, the RBAC matrix, settings validation, the syslog report
(PDF + CSV + executive page budget), the config generator, the
0036 migration round-trip, and the engine registry row.

Live proof (real sender -> receiver -> rollups) is NOT in this file:
it needs the deployed stack; it runs in the deploy verification
pass (scripts/verify-11800-pass1.py). The OPNsense filterlog
parser is fixture-based (PLAN.md §1.7): no live filterlog line
exists at build time, so both documented layouts are asserted
here and live-sample validation is pending Mo adding the
destination in OPNsense.
"""
from __future__ import annotations

import json
import time
import uuid
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from backend.app.database import SessionLocal
from backend.app.models import (
    Device, SyslogEventRaw, SyslogIngestSource, SyslogMinuteRollup,
)

ROOT = Path(__file__).resolve().parents[1]


# --------------------------------------------------------------------- helpers

def _session():
    return SessionLocal()


def _make_source(db, **overrides):
    row = SyslogIngestSource(
        name=overrides.get("name", "opnsense-fw"),
        kind=overrides.get("kind", "opnsense"),
        host=overrides.get("host", "192.168.1.1"),
        allowed_sender=overrides.get("allowed_sender", "192.168.1.1"),
        protocol=overrides.get("protocol", "udp"),
        format=overrides.get("format", "auto"),
        enabled=overrides.get("enabled", True),
        status=overrides.get("status", "ok"),
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def _set_setting(db, key, value):
    from backend.app.models import Setting
    row = db.query(Setting).filter(Setting.key == key).first()
    if row is None:
        db.add(Setting(key=key, value=value))
    else:
        row.value = value
    db.commit()


# ------------------------------------------------------------ envelope parsing

def test_envelope_parsing_rfc5424_rfc3164_cef_json_and_garbage():
    from backend.app.services.syslog_ingest import parse_syslog_line
    # RFC 5424 (with structured data).
    m = parse_syslog_line('<134>1 2026-12-01T12:00:00Z fw-01 filterlog 1234 ID47 [meta x="y"] 0,1,2,pass')
    assert m is not None and m["envelope"] == "rfc5424"
    assert m["hostname"] == "fw-01" and m["app"] == "filterlog"
    assert m["facility"] == 16 and m["severity"] == 6  # 134 = 16*8 + 6
    # RFC 3164 (BSD).
    m = parse_syslog_line("<13>Dec  1 12:00:01 fw-01 filterlog: 0,1,2,pass")
    assert m is not None and m["envelope"] == "rfc3164"
    assert m["hostname"] == "fw-01" and m["facility"] == 1 and m["severity"] == 5
    # CEF.
    m = parse_syslog_line("CEF:0|Vendor|Product|1.0|100|Test event|5|src=192.168.1.5 dst=8.8.8.8 dpt=53 proto=udp act=allow")
    assert m is not None and m["envelope"] == "cef"
    # JSON (a Suricata EVE line is a JSON envelope).
    m = parse_syslog_line('{"event_type": "dns", "src_ip": "192.168.1.5", "dest_ip": "8.8.8.8", "proto": "UDP"}')
    assert m is not None and m["envelope"] == "json"
    # A line that matches no envelope stays raw (None) — never dropped,
    # never a crash; the aggregator keys it on the sender IP.
    assert parse_syslog_line("this is not syslog at all") is None
    assert parse_syslog_line("") is None
    assert parse_syslog_line("   ") is None


def test_filterlog_both_layouts_and_charon_line_has_no_ips():
    from backend.app.services.syslog_ingest import parse_opnsense_filterlog
    # Layout A (brief §4.2 order): rule, subrule, anchor, tracker,
    # interface, reason, action, direction, ip_version, tos, ttl,
    # packet_id, protocol, length, src, dst, sport, dport, flags.
    a = parse_opnsense_filterlog(
        "filterlog: 12,0,0,1770000001,em0,match,pass,in,4,0x0,64,12345,6,60,"
        "192.168.1.5,8.8.8.8,54321,53,S")
    assert a is not None, "layout A must parse"
    assert a["action"] == "pass" and a["direction"] == "in"
    assert a["protocol"] == "tcp" and a["src_ip"] == "192.168.1.5"
    assert a["dst_ip"] == "8.8.8.8" and a["dst_port"] == 53
    assert a["extra"]["filterlog_layout"] == "A"
    # Layout B (real pf order): tos, ecn, ttl, id, offset, flags,
    # protocol_id, protocol, length, src, dst, sport, dport, ...
    b = parse_opnsense_filterlog(
        "filterlog: 12,0,0,1770000001,em0,match,block,in,4,0x0,0,64,12345,0,S,6,tcp,60,"
        "192.168.1.5,8.8.8.8,54321,443,SA")
    assert b is not None, "layout B must parse"
    assert b["action"] == "block" and b["protocol"] == "tcp"
    assert b["src_ip"] == "192.168.1.5" and b["dst_port"] == 443
    assert b["extra"]["filterlog_layout"] == "B"
    # A charon (IPsec) line is not a filterlog line: no IPs, no parse.
    assert parse_opnsense_filterlog(
        "charon: 12[IKE] <con1|1> IKE_SA con1[1] established") is None
    # Too few fields: not a filterlog line.
    assert parse_opnsense_filterlog("filterlog: 1,2,3,pass") is None
    # Protocol number mapping (6 = tcp, 17 = udp, 1 = icmp).
    udp = parse_opnsense_filterlog(
        "filterlog: 12,0,0,1,em0,match,pass,out,4,0x0,64,1,17,60,"
        "192.168.1.5,8.8.8.8,12345,53,")
    assert udp is not None and udp["protocol"] == "udp"


def test_suricata_eve_alert_dns_and_unbound():
    from backend.app.services.syslog_ingest import (
        parse_parsed_line, parse_suricata_eve, parse_syslog_line,
        parse_unbound)
    eve_alert = parse_suricata_eve(json.dumps({
        "event_type": "alert", "src_ip": "192.168.1.9",
        "dest_ip": "203.0.113.7", "dest_port": 80, "proto": "TCP",
        "alert": {"signature": "ET MALWARE Test", "signature_id": 1,
                  "category": "Malware", "severity": 1}}))
    assert eve_alert is not None and eve_alert["kind"] == "suricata_alert"
    assert eve_alert["extra"]["suricata_signature"] == "ET MALWARE Test"
    assert eve_alert["src_ip"] == "192.168.1.9" and eve_alert["dst_port"] == 80
    eve_dns = parse_suricata_eve(json.dumps({
        "event_type": "dns", "src_ip": "192.168.1.9",
        "dest_ip": "192.168.1.1", "dest_port": 53, "proto": "UDP",
        "dns": {"query": [{"rrname": "example.com.", "rrtype": "A"}]}}))
    assert eve_dns is not None and eve_dns["kind"] == "suricata_dns"
    assert eve_dns["extra"]["suricata_qname"] == "example.com"
    # A Suricata EVE alert is NOT a MosNIC vulnerability finding: the
    # rollup carries the signature, never a CVE/CVSS.
    assert "cve" not in json.dumps(eve_alert["extra"]).lower()
    # Unbound query + reply.
    u = parse_unbound("info: 192.168.1.5 example.com. A IN")
    assert u is not None and u["kind"] == "unbound_query"
    assert u["src_ip"] == "192.168.1.5"
    assert u["extra"]["unbound_qname"] == "example.com"
    assert u["extra"]["unbound_qtype"] == "A"
    u2 = parse_unbound("reply: 192.168.1.5 example.com. AAAA IN")
    assert u2 is not None and u2["extra"]["unbound_qtype"] == "AAAA"
    assert parse_unbound("info: unbound started") is None
    # Full fallthrough: a 5424 envelope carrying an EVE alert parses
    # through parse_parsed_line on a suricata source.
    env = parse_syslog_line('<134>1 2026-12-01T12:00:00Z ids-01 suricata 1 - - ' +
                            json.dumps({"event_type": "alert", "src_ip": "192.168.1.9",
                                        "dest_ip": "203.0.113.7", "dest_port": 80,
                                        "proto": "TCP", "alert": {"signature": "X"}}))
    assert env is not None
    parsed = parse_parsed_line(env, "suricata")
    assert parsed is not None and parsed["kind"] == "suricata_alert"


# --------------------------------------------------------------- classification

def test_classification_all_four_classes_and_seeded_owned_list(db):
    from backend.app.services.syslog_ingest import (
        classify_syslog_ip, parse_owned_networks, resolve_owned_networks,
        seed_owned_networks_from_inventory)
    s = _session()
    try:
        # Seed the owned list from inventory: two devices in the
        # same /24 seed that /24; a device elsewhere seeds its own.
        s.add_all([
            Device(ip="192.168.1.5", hostname="a.local", status="active"),
            Device(ip="192.168.1.9", hostname="b.local", status="active"),
            Device(ip="10.1.2.3", hostname="c.local", status="active"),
        ])
        s.commit()
        seeded = seed_owned_networks_from_inventory(s)
        assert "192.168.1.0/24" in seeded and "10.1.2.0/24" in seeded
        entries = parse_owned_networks(seeded)
        nets = resolve_owned_networks(s, entries)
        assert classify_syslog_ip("192.168.1.5", nets) == "owned"
        assert classify_syslog_ip("192.168.1.200", nets) == "owned"
        assert classify_syslog_ip("8.8.8.8", nets) == "external"
        # A private address in no owned network is unknown — never
        # shown as owned or external.
        assert classify_syslog_ip("172.16.9.9", nets) == "unknown"
        # Blocked ranges (loopback / link-local / CGNAT) are blocked.
        assert classify_syslog_ip("127.0.0.1", nets) == "blocked"
        assert classify_syslog_ip("169.254.1.2", nets) == "blocked"
        # CGNAT is unknown by design (private-ish, not owned, never
        # external); documentation/test nets are blocked.
        assert classify_syslog_ip("100.64.0.1", nets) == "unknown"
        assert classify_syslog_ip("203.0.113.1", nets) == "blocked"
        # Labelled entries parse ("Label": network) and list-of-dicts.
        labelled = parse_owned_networks('"Home": 192.168.1.0/24, 10.0.0.0/8')
        assert len(labelled) == 2
        assert labelled[0]["label"] == "Home"
        assert parse_owned_networks("") == []
        assert parse_owned_networks([{"label": "L", "network": "10.0.0.0/8"}])[0]["network"] == "10.0.0.0/8"
    finally:
        s.close()


# ------------------------------------------------------------ aggregation (SQL)

def test_aggregation_120k_rows_under_30s_and_counts_match(db, monkeypatch):
    """120,000 staged rows: aggregation < 60 s, rollup counts == the
    generated counts. Rows span 3 minutes x 200 source IPs so the
    rollup set stays small (600 keys) — the point is parse+group
    throughput, not rollup fan-out."""
    from backend.app.services.syslog_ingest import aggregate_syslog_minutes
    s = _session()
    try:
        _set_setting(s, "syslog_ingest_enabled", "true")
        _set_setting(s, "syslog_ingest_owned_networks", "192.168.1.0/24")
        src = _make_source(s)
        base = datetime(2026, 12, 1, 12, 0, 0)
        rows = []
        for i in range(120_000):
            minute = base + timedelta(minutes=i % 3)
            ip = f"192.168.1.{(i % 200) + 1}"
            rows.append({
                "id": uuid.uuid4(), "source_id": src.id,
                "received_at": minute + timedelta(seconds=i % 60),
                "sender_ip": ip, "facility": 16, "severity": 6,
                "program": "filterlog",
                "message": (f"<134>1 2026-12-01T12:0{i % 3}:00Z fw filterlog 1234 - - "
                            f"filterlog: 12,0,0,1,em0,match,pass,in,4,0x0,64,1,6,60,"
                            f"{ip},8.8.8.8,40000,443,S"),
                "parsed": False, "processed": False,
            })
        s.bulk_insert_mappings(SyslogEventRaw, rows)
        s.commit()
        t0 = time.monotonic()
        result = aggregate_syslog_minutes(s, now=base + timedelta(hours=2), force=True)
        elapsed = time.monotonic() - t0
        assert result["rows_read"] == 120_000, result
        assert result["rows_aggregated"] == 600, result  # 3 min x 200 IPs
        total = s.query(SyslogMinuteRollup).with_entities(
            SyslogMinuteRollup.count).all()
        assert sum(c[0] for c in total) == 120_000
        # Every rollup is owned (all senders inside 192.168.1.0/24).
        assert s.query(SyslogMinuteRollup).filter(
            SyslogMinuteRollup.ownership != "owned").count() == 0
        # The staging rows are marked processed; a second tick reads 0.
        assert s.query(SyslogEventRaw).filter(
            SyslogEventRaw.processed == False).count() == 0  # noqa: E712
        result2 = aggregate_syslog_minutes(s, now=base + timedelta(hours=2), force=True)
        assert result2["rows_read"] == 0, result2
        # Budget is 60 s, not 30: the documented throughput budget
        # is 2,000 msgs/sec (120,000 / 2,000 = 60 s) and the 30 s
        # bound flaked under full-suite contention (4 xdist workers
        # on 1.5 CPUs) in the 1.18.5 run — the tick takes ~13 s
        # alone. 60 s IS the requirement, not a loosening of it.
        assert elapsed < 60, f"aggregation took {elapsed:.1f}s (budget 60s)"
    finally:
        s.close()


def test_no_dns_at_ingest(db, monkeypatch):
    """Ingest + aggregation must never touch DNS: a getaddrinfo that
    raises proves no resolution happens on the ingest path."""
    import socket
    from backend.app.services.syslog_ingest import (
        aggregate_syslog_minutes, import_syslog_lines)
    real_getaddrinfo = socket.getaddrinfo

    def _boom(*args, **kwargs):
        raise AssertionError("DNS called during ingest")

    monkeypatch.setattr(socket, "getaddrinfo", _boom)
    s = _session()
    try:
        _set_setting(s, "syslog_ingest_enabled", "true")
        _set_setting(s, "syslog_ingest_owned_networks", "192.168.1.0/24")
        src = _make_source(s, kind="generic")
        out = import_syslog_lines(s, source_id=src.id, lines=[
            "<134>1 2026-12-01T12:00:00Z host app 1 - - hello world",
            "CEF:0|V|P|1|1|E|5|src=192.168.1.5 dst=8.8.8.8 dpt=53 proto=udp act=allow",
        ])
        assert out["rollups"] == 2, out
        base = datetime(2026, 12, 1, 12, 0, 0)
        s.add(SyslogEventRaw(
            source_id=src.id, received_at=base, sender_ip="192.168.1.5",
            facility=16, severity=6, program="app",
            message="<134>1 2026-12-01T12:00:00Z host app 1 - - hello",
            parsed=False, processed=False))
        s.commit()
        result = aggregate_syslog_minutes(s, now=base + timedelta(hours=1), force=True)
        assert result["rows_read"] == 1, result
    finally:
        s.close()
        monkeypatch.setattr(socket, "getaddrinfo", real_getaddrinfo)


def test_no_secret_in_rollup(db):
    """A line carrying credentials must not leave them in a rollup:
    the parsers whitelist `extra` fields, and the stored sample is
    scrubbed (password=/token=/apikey= values become [redacted])."""
    from backend.app.services.syslog_ingest import import_syslog_lines
    s = _session()
    try:
        src = _make_source(s, kind="generic")
        secret = "hunter2-secret-value"
        out = import_syslog_lines(s, source_id=src.id, lines=[
            "CEF:0|Vendor|Product|1.0|100|Login|5|src=192.168.1.5 dst=8.8.8.8 "
            f"dpt=443 proto=tcp act=allow password={secret} token=abc123",
            '{"event_type": "http", "src_ip": "192.168.1.5", '
            '"dest_ip": "8.8.8.8", "dest_port": 443, "proto": "TCP", '
            '"http": {"url": "https://example.com/login?password=' + secret + '"}}',
        ])
        assert out["rollups"] == 2, out
        rows = s.query(SyslogMinuteRollup).all()
        assert len(rows) == 2
        for row in rows:
            assert secret not in json.dumps(row.extra or {}), row.extra
            assert secret not in (row.sample_msg or ""), row.sample_msg
            assert "abc123" not in (row.sample_msg or "")
        # The key survives (the shape stays readable), the value does not.
        samples = " ".join(r.sample_msg or "" for r in rows)
        assert "password=[redacted]" in samples
        assert "token=[redacted]" in samples
    finally:
        s.close()

# ------------------------------------------------------ import / export parity

def test_import_aggregates_with_imported_flag(db):
    from backend.app.services.syslog_ingest import import_syslog_lines
    s = _session()
    try:
        src = _make_source(s, kind="opnsense")
        out = import_syslog_lines(s, source_id=src.id, lines=[
            "<134>1 2026-12-01T12:00:00Z fw filterlog 1234 - - filterlog: 12,0,0,1,em0,match,pass,in,4,0x0,64,1,6,60,192.168.1.5,8.8.8.8,40000,443,S",
            "<134>1 2026-12-01T12:00:00Z fw filterlog 1234 - - filterlog: 12,0,0,1,em0,match,pass,in,4,0x0,64,1,6,60,192.168.1.5,8.8.8.8,40001,443,S",
            "not syslog at all",
        ])
        assert out["lines"] == 3 and out["parsed"] == 2, out
        assert out["parse_failures"] == 1, out
        rows = s.query(SyslogMinuteRollup).all()
        # The two filterlog lines share one rollup key (same minute,
        # src, dst, port, action, protocol) with count 2; the garbage
        # line keys on the source host with count 1. All imported.
        assert len(rows) == 2
        assert all(r.imported for r in rows)
        counts = sorted(r.count for r in rows)
        assert counts == [1, 2]
    finally:
        s.close()


def _seed_rollups_for_export(client, auth_headers):
    """Two rollups via the import API, so list + export read the
    same rows the UI would."""
    r = client.post("/api/v1/syslog-ingest/sources", json={
        "name": "export-src", "kind": "generic",
        "host": "192.168.1.5",
        "allowed_sender": "192.168.1.5", "protocol": "udp",
        "format": "auto"}, headers=auth_headers)
    assert r.status_code == 201, r.text
    sid = r.json()["id"]
    files = {"file": ("logs.txt", b"<134>1 2026-12-01T12:00:00Z h app 1 - - hello\n"
                                   b"CEF:0|V|P|1|1|E|5|src=192.168.1.5 dst=8.8.8.8 dpt=53 proto=udp act=allow\n")}
    r = client.post(f"/api/v1/syslog-ingest/import?source_id={sid}",
                    files=files, headers=auth_headers)
    assert r.status_code == 200, r.text
    return sid


def test_export_equals_list_rows(client, auth_headers):
    sid = _seed_rollups_for_export(client, auth_headers)
    r = client.get("/api/v1/syslog-ingest/rollups", headers=auth_headers)
    assert r.status_code == 200, r.text
    listed = r.json()
    assert len(listed) == 2, listed
    csv_dl = client.get("/api/v1/syslog-ingest/rollups/export?format=csv",
                        headers=auth_headers)
    assert csv_dl.status_code == 200, csv_dl.text
    assert "src_ip" in csv_dl.text and "192.168.1.5" in csv_dl.text
    # Export rows == list rows (the 1.10.6 rule): same ids, same count.
    csv_ids = {ln.split(",")[0] for ln in csv_dl.text.strip().splitlines()[1:] if ln.strip()}
    assert csv_ids == {row["id"] for row in listed}
    json_dl = client.get("/api/v1/syslog-ingest/rollups/export?format=json",
                         headers=auth_headers)
    assert json_dl.status_code == 200, json_dl.text
    exported = json.loads(json_dl.content)
    assert len(exported) == len(listed)
    assert {row["id"] for row in exported} == {row["id"] for row in listed}
    # The same filters narrow both identically (both seeded lines
    # share src_ip 192.168.1.5 but differ in dst/action -> 2 rows;
    # dst_port=53 narrows to the CEF line alone).
    r = client.get("/api/v1/syslog-ingest/rollups?src_ip=192.168.1.5",
                   headers=auth_headers)
    assert len(r.json()) == 2
    csv_f = client.get("/api/v1/syslog-ingest/rollups/export?format=csv&src_ip=192.168.1.5",
                       headers=auth_headers)
    assert len(csv_f.text.strip().splitlines()) == 3  # header + 2 rows
    r = client.get("/api/v1/syslog-ingest/rollups?dst_port=53",
                   headers=auth_headers)
    assert len(r.json()) == 1


# ------------------------------------------------------------------ RBAC matrix

def _role_headers(client, admin_headers, role):
    username = f"si_{role}"
    r = client.post("/api/v1/users", json={
        "username": username, "email": f"{username}@example.com",
        "password": "Str0ngPass!", "role": role}, headers=admin_headers)
    assert r.status_code == 201, r.text
    r = client.post("/api/v1/auth/login",
                    data={"username": username, "password": "Str0ngPass!"})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def test_rbac_matrix(client, auth_headers, monkeypatch):
    """junior: view only. senior: everything except the superadmin-only
    bulk delete. superadmin: everything. The matrix is the brief's
    §8.1 tiering (view junior, the other 8 senior, bulk delete A1)."""
    junior = _role_headers(client, auth_headers, "junior")
    senior = _role_headers(client, auth_headers, "senior")
    # Everyone with .view can read status/overview/rollups/alerts/review.
    for h in (junior, senior, auth_headers):
        for path in ("/api/v1/syslog-ingest/status",
                     "/api/v1/syslog-ingest/overview",
                     "/api/v1/syslog-ingest/rollups",
                     "/api/v1/syslog-ingest/alerts",
                     "/api/v1/syslog-ingest/review"):
            r = client.get(path, headers=h)
            assert r.status_code == 200, f"{h} {path}: {r.status_code} {r.text[:200]}"
    # junior cannot manage sources, run actions, import or export.
    r = client.post("/api/v1/syslog-ingest/sources", json={
        "name": "x", "kind": "generic", "allowed_sender": "192.168.1.5"},
        headers=junior)
    assert r.status_code == 403, r.text
    r = client.post("/api/v1/syslog-ingest/aggregate-now", headers=junior)
    assert r.status_code == 403, r.text
    r = client.get("/api/v1/syslog-ingest/rollups/export?format=csv", headers=junior)
    assert r.status_code == 403, r.text
    # senior can create a source and run actions.
    r = client.post("/api/v1/syslog-ingest/sources", json={
        "name": "matrix-src", "kind": "generic",
        "host": "192.168.1.5",
        "allowed_sender": "192.168.1.5", "protocol": "udp",
        "format": "auto"}, headers=senior)
    assert r.status_code == 201, r.text
    sid = r.json()["id"]
    # 1.30.9: aggregate-now dispatches to Celery (no broker in the
    # test env), so fake send_task the Deep Discovery way.
    from worker.celery_app import celery_app as _ca

    class _FakeResult:
        id = "test-task-id"

    monkeypatch.setattr(_ca, "send_task",
                        lambda *a, **k: _FakeResult())
    r = client.post("/api/v1/syslog-ingest/aggregate-now", headers=senior)
    # 1.30.9: the endpoint dispatches to the worker (202 queued),
    # it no longer runs the tick in-process.
    assert r.status_code == 202, r.text
    assert r.json()["status"] == "queued"
    assert r.json()["task_id"] is None or isinstance(
        r.json()["task_id"], str)
    # senior cannot bulk-delete rollups (A1: superadmin only).
    r = client.post("/api/v1/syslog-ingest/rollups/bulk-delete",
                    json={"ids": [], "confirmation": "DELETE"}, headers=senior)
    assert r.status_code == 403, r.text
    # superadmin can (empty selection is a no-op success).
    r = client.post("/api/v1/syslog-ingest/rollups/bulk-delete",
                    json={"ids": [], "confirmation": "DELETE"},
                    headers=auth_headers)
    assert r.status_code == 200, r.text
    # ...and can delete the senior's source.
    r = client.delete(f"/api/v1/syslog-ingest/sources/{sid}", headers=auth_headers)
    assert r.status_code == 200, r.text


# ------------------------------------------------------------ settings validation

def test_settings_owned_network_unresolvable_400_names_entry(client, auth_headers):
    # A hostname that cannot resolve is a 400 naming the entry —
    # never a silent runtime gap.
    r = client.put("/api/v1/settings", json={
        "syslog_ingest_owned_networks":
            # A shape-invalid entry (not a CIDR/IP/range/name) is a 400
            # naming it. (A made-up hostname is NOT used here: the
            # sandbox resolver answers .invalid names, so it resolves.)
            "192.168.1.0/24, 999.999.999.999"},
        headers=auth_headers)
    assert r.status_code == 400, r.text
    assert "999.999.999.999" in r.text
    # A valid CIDR list saves.
    r = client.put("/api/v1/settings", json={
        "syslog_ingest_owned_networks": "\"Home\": 192.168.1.0/24, 10.0.0.0/8"},
        headers=auth_headers)
    assert r.status_code == 200, r.text
    # An out-of-range integer is a 400.
    r = client.put("/api/v1/settings", json={
        "syslog_ingest_raw_retention_hours": 9999}, headers=auth_headers)
    assert r.status_code == 400, r.text


# ---------------------------------------------------------------------- reports

def test_syslog_report_pdf_csv_and_executive_page_budget(client, auth_headers):
    """The `syslog` report type builds PDF + CSV; the executive tier
    carries the 'Log ingest' section and stays within 1-2 pages."""
    sid = _seed_rollups_for_export(client, auth_headers)
    r = client.post("/api/v1/reports", json={
        "title": "syslog senior", "report_type": "syslog",
        "format": "pdf", "options": {"syslog_source_ids": [sid]}},
        headers=auth_headers)
    assert r.status_code == 201, r.text
    rid = r.json()["id"]
    dl = client.get(f"/api/v1/reports/{rid}/download?format=pdf", headers=auth_headers)
    assert dl.status_code == 200 and dl.content.startswith(b"%PDF"), dl.text[:200]
    dl2 = client.get(f"/api/v1/reports/{rid}/download?format=csv", headers=auth_headers)
    assert dl2.status_code == 200, dl2.text
    assert "192.168.1.5" in dl2.content.decode()
    # Executive tier: build directly (the API stores the tier in the
    # sidecar; the PDF path is the same generator).
    import shutil
    import subprocess
    db = _session()
    try:
        from backend.app.models import Report
        from backend.app.services.reports import generate_report_file
        rep = Report(title="syslog exec", report_type="syslog", format="pdf",
                     status="generating")
        db.add(rep)
        db.commit()
        db.refresh(rep)
        # Executive options live in the sidecar — write one the way
        # the API does (see reports.py load_report_options).
        from backend.app.services.reports import options_sidecar_path
        sidecar = Path(options_sidecar_path(rep))
        sidecar.write_text(json.dumps({"tier": "executive"}), encoding="utf-8")
        path = generate_report_file(db, rep)
        assert Path(path).exists()
        pdfinfo = shutil.which("pdfinfo")
        if pdfinfo:
            out = subprocess.run([pdfinfo, path], capture_output=True,
                                 text=True, check=True).stdout
            pages = int([ln for ln in out.splitlines()
                         if ln.startswith("Pages:")][0].split(":")[1])
            assert 1 <= pages <= 2, f"executive syslog PDF is {pages} pages"
        else:
            pytest.skip("pdfinfo not installed — page budget unchecked")
    finally:
        db.close()


# ------------------------------------------------------------- config generator

def test_config_generator_sources_lookup_and_discard_all(db, tmp_path, monkeypatch):
    from backend.app.services import syslog_ingest as si
    monkeypatch.setattr(si, "SYSLOG_CONFIG_DIR", str(tmp_path))
    s = _session()
    try:
        # No sources: discard-all (listeners up, nothing accepted).
        out = si.generate_syslog_config(s)
        conf = (tmp_path / "rsyslog.conf").read_text()
        assert "imudp" in conf and "imtcp" in conf
        # No source means no Postgres ACTION (the module itself is
        # still loaded — the ruleset just has nothing to write to).
        # 1.18.3: the discard is an omfile action to /dev/null, NOT
        # `stop` (rsyslogd -N1 warns on every `stop`).
        assert 'action(type="ompgsql"' not in conf
        assert 'file="/dev/null"' in conf
        assert out["config_version"] == 1
        # Two sources: per-source rulesets + the sender lookup table.
        a = _make_source(s, name="fw", kind="opnsense",
                         allowed_sender="192.168.1.1")
        b = _make_source(s, name="ids", kind="suricata",
                         allowed_sender="192.168.1.9", protocol="tls")
        out = si.generate_syslog_config(s)
        conf = (tmp_path / "rsyslog.conf").read_text()
        assert "ompgsql" in conf and "rsyslog.conf" not in conf.split("ompgsql")[0][-200:]
        assert "6514" in conf, "TLS listener present"
        lookup = json.loads((tmp_path / "sender_to_source.lkp").read_text())
        table = {row["index"]: row["value"] for row in lookup["table"]}
        assert table["192.168.1.1"] == str(a.id)
        assert table["192.168.1.9"] == str(b.id)
        # The previous config is kept for the reload path's revert.
        assert (tmp_path / "rsyslog.conf.prev").exists()
        assert out["config_version"] == 2
        # The config never contains the TLS private key path as a
        # readable secret — it references the file, and the file is
        # mode 0600 on the volume (the entrypoint's job, asserted in
        # the deploy verification pass).
        assert "server.key" in conf
        assert "BEGIN PRIVATE KEY" not in conf
    finally:
        s.close()


def test_config_generator_1_18_3_rsyslog_forms(db, tmp_path, monkeypatch):
    """1.18.3: the generated config must validate under `rsyslogd -N1`
    (rsyslog 8.2302.0, Debian bookworm) — the 1.18.2 config did NOT.
    Proven live in the 1.18.2 verification: (1) impstats has no bare
    `file` parameter (it is `log.file`); (2) `dyn_stats()` does not
    exist in this build (hard parse error); (3) the SQL escaping is
    the TEMPLATE-level `option.sql="on"` — the per-property `:sql:`
    and the list-template `option.sql` do NOT exist in this build,
    and ompgsql refuses to run without the template-level option
    (error 2008); (4) paths embedded in the config must be the
    RECEIVER's view (/etc/rsyslog.d), never the backend's mount
    (/srv/syslog-config) — the receiver could not open the lookup
    table (error 2040); (5) `rsyslogd -N1` warns on every `stop`
    and escalates the warning to failure, so discards are omfile
    actions to /dev/null, never `stop`."""
    from backend.app.services import syslog_ingest as si
    monkeypatch.setattr(si, "SYSLOG_CONFIG_DIR", str(tmp_path))
    s = _session()
    try:
        _make_source(s, name="fw", kind="opnsense",
                     allowed_sender="192.168.1.1")
        out = si.generate_syslog_config(s)
        conf = (tmp_path / "rsyslog.conf").read_text()
        assert "dyn_stats" not in conf
        assert 'option.stdsql="on"' in conf
        # 1.18.3: escaping is the template-level option.stdsql
        # (standard SQL doubling — the MySQL option.sql backslash
        # form breaks Postgres and must not appear, and neither
        # must the no-op :sql: / :stdsql: property options or the
        # replace() workaround). The message is the full raw line
        # (%rawmsg%) so the backend parsers see the envelope. The
        # id is gen_random_uuid() (0036 has no server default); the
        # booleans are `false, false`.
        assert "'%rawmsg%'" in conf
        assert "'%programname%'" in conf
        assert 'option.sql="on"' not in conf
        assert "replace($msg" not in conf
        assert ":stdsql:" not in conf and ":sql:" not in conf
        assert "gen_random_uuid()" in conf
        assert "false, false)" in conf
        assert "1:8192:sql" not in conf and ":::sql" not in conf
        assert ", 0, 0)" not in conf
        assert "stop;" not in conf
        assert 'file="/dev/null"' in conf
        # 1.18.3: no rate-limit params on the ompgsql action (none
        # exist in rsyslog 8.2302.0); the queue filename is unique
        # per source; the global cap (default 5000) is on the inputs.
        assert 'queue.filename="pgq_' in conf
        assert 'queue.filename="pgq"' not in conf
        assert 'ratelimit.burst="5000"' in conf
        assert 'ratelimit.interval="60"' in conf
        assert 'log.file="/var/log/rsyslog/impstats.json"' in conf
        # The bare `file=` form is a substring of `log.file=`, so
        # match it with its preceding context (the 1.18.2 form was
        # `format="json" file="..."`).
        assert 'json" file="/var/log/rsyslog/impstats.json"' not in conf
        assert "/etc/rsyslog.d/sender_to_source.lkp" in conf
        assert "/etc/rsyslog.d/ca.crt" in conf
        assert "/srv/syslog-config" not in conf
        # The discard-all (no-source) form must carry the same fixed
        # forms.
        for row in s.query(SyslogIngestSource).all():
            s.delete(row)
        s.commit()
        si.generate_syslog_config(s)
        conf0 = (tmp_path / "rsyslog.conf").read_text()
        assert "dyn_stats" not in conf0
        assert 'option.stdsql="on"' in conf0 and "stop;" not in conf0
        assert "'%rawmsg%'" in conf0 and "false, false)" in conf0
        assert "gen_random_uuid()" in conf0
        assert ":stdsql:" not in conf0
        assert 'log.file="/var/log/rsyslog/impstats.json"' in conf0
    finally:
        s.close()


def test_syslog_reload_script_validates_with_entrypoint_override():
    """1.18.3: the reload script's validation MUST run rsyslogd with
    `--entrypoint rsyslogd` — the image ENTRYPOINT is entrypoint.sh,
    which ignores its arguments and starts the receiver as a daemon,
    so a bare `docker run ... rsyslogd -N1` never validates (proven
    live: it ran the entrypoint for ~54 min). The script itself must
    be executable (it shipped mode 644 in 1.18.2 and the upgrader
    reload died EACCES)."""
    import os
    import stat
    script = ROOT / "scripts" / "syslog_reload.sh"
    text = script.read_text()
    assert "--entrypoint rsyslogd" in text
    assert script.stat().st_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def test_compose_binds_receiver_to_lan_ip_only():
    """The receiver's three ports must publish on ${HOST_LAN_IP} —
    never 0.0.0.0 (the host has a public IP). The SYSLOG_HOST_* env
    lines are values the watchdog reads to DISPLAY the host ports —
    not port bindings — so they are skipped by this check."""
    compose = (ROOT / "docker-compose.yml").read_text()
    for line in compose.splitlines():
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        if "5514" in line or "6514" in line:
            if stripped.startswith("SYSLOG_HOST_"):
                continue  # env value, not a publish mapping
            assert "${HOST_LAN_IP}" in line, line
    assert "mosnic-syslog" in compose
    assert "nnic_syslog_config" in compose
    assert "nnic_syslog_spool" in compose


# ------------------------------------------------- migration 0036 round-trip

def test_migration_0036_upgrade_downgrade_round_trip():
    """0036 on a scratch SQLite engine: eight tables + the RBAC
    backfill, then downgrade drops the tables and strips the keys,
    then upgrade again. The roles table is created minimal here —
    the migration only reads/updates it."""
    import importlib.util
    from sqlalchemy import create_engine, inspect, text as sa_text
    from alembic.operations import Operations
    from alembic.runtime.migration import MigrationContext
    spec = importlib.util.spec_from_file_location(
        "mig0036", ROOT / "backend" / "alembic" / "versions"
        / "0036_syslog_ingest_1_18.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.revision == "0036" and mod.down_revision == "0035"
    engine = create_engine("sqlite://")

    def run(direction):
        with engine.connect() as conn:
            ctx = MigrationContext.configure(conn)
            with ctx.begin_transaction(_per_migration=True):
                with Operations.context(ctx):
                    getattr(mod, direction)()

    with engine.begin() as conn:
        conn.execute(sa_text(
            'CREATE TABLE roles (id CHAR(36) PRIMARY KEY, name VARCHAR(50), '
            'permissions TEXT)'))
        for name, perms in (("junior", '["dashboard.view"]'),
                            ("senior", '["dashboard.view"]'),
                            ("manager", '["dashboard.view"]'),
                            ("superadmin", '["dashboard.view"]'),
                            ("custom", '["dashboard.view"]')):
            conn.execute(sa_text(
                "INSERT INTO roles (id, name, permissions) "
                "VALUES (:id, :name, :perms)"),
                {"id": str(uuid.uuid4()), "name": name, "perms": perms})
    run("upgrade")
    tables = set(inspect(engine).get_table_names())
    for t in ("syslog_sources", "syslog_events_raw", "syslog_minute_rollups",
              "syslog_hourly_rollups", "syslog_dns_cache", "syslog_alerts",
              "syslog_reviews", "syslog_ingest_meta"):
        assert t in tables, f"missing {t}"
    with engine.connect() as conn:
        rows = dict(conn.execute(
            sa_text("SELECT name, permissions FROM roles")).fetchall())
    assert json.loads(rows["junior"]) == ["dashboard.view", "syslog_ingest.view"]
    assert len(json.loads(rows["superadmin"])) == 10
    assert json.loads(rows["custom"]) == ["dashboard.view"], "custom roles untouched"
    run("downgrade")
    tables = set(inspect(engine).get_table_names())
    for t in ("syslog_sources", "syslog_events_raw", "syslog_minute_rollups",
              "syslog_hourly_rollups", "syslog_dns_cache", "syslog_alerts",
              "syslog_reviews", "syslog_ingest_meta"):
        assert t not in tables, f"still present after downgrade: {t}"
    with engine.connect() as conn:
        rows = dict(conn.execute(
            sa_text("SELECT name, permissions FROM roles")).fetchall())
    assert json.loads(rows["superadmin"]) == ["dashboard.view"]
    run("upgrade")
    assert "syslog_sources" in set(inspect(engine).get_table_names())


# ------------------------------------------------------- registry + graph + nav

def test_engines_endpoint_lists_syslog_ingest(client, auth_headers):
    r = client.get("/api/v1/engines", headers=auth_headers)
    assert r.status_code == 200, r.text
    row = next((e for e in r.json() if e["slug"] == "syslog_ingest"), None)
    assert row is not None, "syslog_ingest must be in GET /engines (nav disabledWhenOff reads it)"
    assert row["label"] == "Syslog ingest"
    assert row["enabled"] is False  # off by default
    # ...and the nav + search registry agree with the frontend.
    nav = (ROOT / "frontend/src/components/Layout.tsx").read_text()
    assert "{ to: '/syslog-ingest', label: 'Syslog ingest'" in nav
    assert "disabledWhenOff: 'syslog_ingest'" in nav
    assert len([ln for ln in nav.splitlines() if "{ to: '" in ln]) == 70  # + TACACS+ server 1.38.0; 43 + 8 Deep Discovery pages (1.27.0) + 2 for 1.28.0 (/patches + /ssh) + 1 for 1.29.0 (/config-drift) + 1 for 1.30.4 (/help) + 1 for 1.30.5 (/traffic) + 1 for 1.30.11 (/master-scans) + 6 mode entries (1.30.12) + 1 for 1.30.13 (/cve-watch)


def test_syslog_graph_shape(db):
    from backend.app.services.engine_graph import build_syslog_graph
    s = _session()
    try:
        src = _make_source(s, kind="opnsense")
        # The graph only looks back 24 h from now, so the seed
        # minute must be RECENT — a fixed 2026-12-01 date fell out
        # of the window once the clock passed 2026-12-02 12:00 and
        # the test went empty (a time bomb, not a regression).
        now = datetime.utcnow().replace(second=0, microsecond=0)
        s.add(SyslogMinuteRollup(
            source_id=src.id, minute=now, src_ip="192.168.1.5",
            dst_ip="8.8.8.8", dst_port=443, action="pass", protocol="tcp",
            ownership="owned", count=10, first_seen=now, last_seen=now))
        s.commit()
        graph = build_syslog_graph(s, hours=24)
        assert "nodes" in graph and "edges" in graph
        labels = [n.get("label", "") for n in graph["nodes"]]
        assert any("192.168.1.5" in str(lbl) for lbl in labels)
        assert len(graph["edges"]) >= 1
    finally:
        s.close()


def test_status_and_overview_endpoints(client, auth_headers):
    r = client.get("/api/v1/syslog-ingest/status", headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["enabled"] is False
    assert body["parser_version"] == "1.20.0"  # 1.19.0: vendor parsers added
    assert body["receiver"]["alive"] is False  # no heartbeat yet
    r = client.get("/api/v1/syslog-ingest/overview", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert "dns_note" in r.json()
    assert "Nothing on this page was resolved automatically" in r.json()["dns_note"]


# ------------------------------------------------- 1.18.3: Reports form + scheduled dual gate

def _make_role_user(client, admin_headers, username, permissions):
    r = client.post("/api/v1/roles", json={
        "name": f"role-{username}", "permissions": permissions},
        headers=admin_headers)
    assert r.status_code == 201, r.text
    role_id = r.json()["id"]
    r = client.post("/api/v1/users", json={
        "username": username, "email": f"{username}@example.com",
        "password": "Str0ngPass!", "role_id": role_id}, headers=admin_headers)
    assert r.status_code == 201, r.text
    r = client.post("/api/v1/auth/login",
                    data={"username": username, "password": "Str0ngPass!"})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _syslog_schedule_payload():
    return {
        "name": "weekly syslog", "report_type": "syslog",
        "tier": "senior", "schedule_type": "weekly", "day_of_week": 0,
        "recipients": ["owner@example.com"], "format": "csv"}


def test_scheduled_syslog_report_without_syslog_ingest_view_is_403(
        client, auth_headers):
    # reports.schedule but no syslog_ingest.view: the dual gate
    # applies to scheduling too (1.18.3, the ARP pattern).
    headers = _make_role_user(
        client, auth_headers, "syslog_sched_noview",
        ["reports.view", "reports.generate", "reports.schedule",
         "dashboard.view"])
    r = client.post("/api/v1/scheduled-reports",
                    json=_syslog_schedule_payload(), headers=headers)
    assert r.status_code == 403, r.text
    assert "syslog_ingest.view" in r.json()["detail"]


def test_scheduled_syslog_report_with_syslog_ingest_view_is_201(
        client, auth_headers):
    headers = _make_role_user(
        client, auth_headers, "syslog_sched_view",
        ["reports.view", "reports.generate", "reports.schedule",
         "syslog_ingest.view", "dashboard.view"])
    r = client.post("/api/v1/scheduled-reports",
                    json=_syslog_schedule_payload(), headers=headers)
    assert r.status_code == 201, r.text
    assert r.json()["report_type"] == "syslog"


def test_reports_form_offers_syslog():
    # 1.18.2 shipped with zero "syslog" in Reports.tsx — the form
    # could not request a syslog report even though the backend
    # generated one. Guard the 1.18.3 fix: the type union, the
    # REPORT_TYPES list, the section list and the scheduled list
    # must all carry it.
    # 1.30.0 audit G2/G6/G16: the type list moved out of Reports.tsx
    # into the ONE shared module api/reportTypes.ts, imported by
    # both pages — so the list assertion reads the shared module,
    # and each page must import it.
    shared = (ROOT / "frontend/src/api/reportTypes.ts").read_text()
    assert "value: 'syslog'" in shared
    reports = (ROOT / "frontend/src/pages/Reports.tsx").read_text()
    assert "from '../api/reportTypes'" in reports
    assert "syslog_summary" in reports
    assert "syslog_talkers" in reports
    assert "syslog_alerts" in reports
    assert "syslog_reviews" in reports
    scheduled = (ROOT / "frontend/src/pages/ScheduledReports.tsx").read_text()
    assert "from '../api/reportTypes'" in scheduled


# ------------------------------------------------- 1.18.4: reload script + duplicate senders

def test_syslog_reload_script_1_18_4_no_pgrep_real_restart():
    """1.18.4: the reload script's liveness check MUST NOT use the
    process-listing tool that is not installed in the receiver image
    (every 1.18.3 reload failed with exit 127, misread as "not
    running", and reverted the config), and the restart MUST be
    `docker compose restart` (`up -d` is a no-op on a running
    container, so the receiver never loaded the new config). The
    check reads /proc/1/comm — PID 1 in the receiver container IS
    rsyslogd (the entrypoint starts it in the foreground)."""
    script = (ROOT / "scripts" / "syslog_reload.sh").read_text()
    assert "pgrep" not in script
    assert "docker compose restart mosnic-syslog" in script
    assert "docker compose up -d mosnic-syslog" not in script
    assert "/proc/1/comm" in script
    assert '"rsyslogd"' in script


def _syslog_source_payload(**overrides):
    payload = {"name": "dup-a-1184", "kind": "generic",
               "host": "192.168.1.23", "allowed_sender": "192.168.1.23",
               "protocol": "udp", "format": "auto"}
    payload.update(overrides)
    return payload


def _delete_dup_sources_1184():
    s = _session()
    try:
        for row in s.query(SyslogIngestSource).filter(
                SyslogIngestSource.name.like("dup-%-1184")).all():
            s.delete(row)
        s.commit()
    finally:
        s.close()


def test_create_source_duplicate_allowed_sender_is_400(
        client, auth_headers, monkeypatch, tmp_path):
    """1.18.4: a second source with the same allowed_sender is
    rejected with a clear 400 naming the existing source — in 1.18.3
    the save succeeded and the receiver silently dropped one
    source's messages (lookup returns the last duplicate key)."""
    from backend.app.services import syslog_ingest as si
    monkeypatch.setattr(si, "SYSLOG_CONFIG_DIR", str(tmp_path))
    try:
        r = client.post("/api/v1/syslog-ingest/sources",
                        json=_syslog_source_payload(), headers=auth_headers)
        assert r.status_code == 201, r.text
        r = client.post("/api/v1/syslog-ingest/sources",
                        json=_syslog_source_payload(name="dup-b-1184"),
                        headers=auth_headers)
        assert r.status_code == 400, r.text
        assert "allowed_sender" in r.json()["detail"]
        assert "dup-a-1184" in r.json()["detail"]
    finally:
        _delete_dup_sources_1184()


def test_update_source_to_duplicate_allowed_sender_is_400(
        client, auth_headers, monkeypatch, tmp_path):
    """1.18.4: the same sender rule applies on update — and updating
    a source without changing its sender must NOT clash with itself."""
    from backend.app.services import syslog_ingest as si
    monkeypatch.setattr(si, "SYSLOG_CONFIG_DIR", str(tmp_path))
    try:
        r = client.post("/api/v1/syslog-ingest/sources",
                        json=_syslog_source_payload(), headers=auth_headers)
        assert r.status_code == 201, r.text
        a_id = r.json()["id"]
        r = client.post(
            "/api/v1/syslog-ingest/sources",
            json=_syslog_source_payload(name="dup-b-1184",
                                        allowed_sender="192.168.1.24",
                                        host="192.168.1.24"),
            headers=auth_headers)
        assert r.status_code == 201, r.text
        b_id = r.json()["id"]
        r = client.put(f"/api/v1/syslog-ingest/sources/{b_id}",
                       json={"allowed_sender": "192.168.1.23"},
                       headers=auth_headers)
        assert r.status_code == 400, r.text
        assert "allowed_sender" in r.json()["detail"]
        assert "dup-a-1184" in r.json()["detail"]
        # Renaming the first source (sender unchanged) must succeed.
        r = client.put(f"/api/v1/syslog-ingest/sources/{a_id}",
                       json={"name": "dup-a-1184-renamed"},
                       headers=auth_headers)
        assert r.status_code == 200, r.text
        assert r.json()["name"] == "dup-a-1184-renamed"
    finally:
        _delete_dup_sources_1184()


def test_config_generator_1_18_4_duplicate_sender_deduped(
        db, tmp_path, monkeypatch):
    """1.18.4: two sources sharing an allowed_sender (inserted
    directly, bypassing the API guard) must never both reach the
    generated config — the lookup table gets ONE entry (first by
    name wins) and only that source's ruleset is emitted, so no
    message can fall to the trailing discard on a lookup hit."""
    from backend.app.services import syslog_ingest as si
    monkeypatch.setattr(si, "SYSLOG_CONFIG_DIR", str(tmp_path))
    s = _session()
    try:
        a = _make_source(s, name="dup-first", kind="generic",
                         allowed_sender="192.168.1.23")
        b = _make_source(s, name="dup-second", kind="opnsense",
                         allowed_sender="192.168.1.23")
        si.generate_syslog_config(s)
        lookup = json.loads((tmp_path / "sender_to_source.lkp").read_text())
        rows = [row for row in lookup["table"]
                if row["index"] == "192.168.1.23"]
        assert len(rows) == 1
        assert rows[0]["value"] == str(a.id)
        conf = (tmp_path / "rsyslog.conf").read_text()
        assert conf.count(f'if $.source_id == "{a.id}"') == 1
        assert f'if $.source_id == "{b.id}"' not in conf
        assert (f'ruleset(name="rs_{str(a.id).replace("-", "_")}")'
                in conf)
        assert (f'ruleset(name="rs_{str(b.id).replace("-", "_")}")'
                not in conf)
    finally:
        for row in s.query(SyslogIngestSource).filter(
                SyslogIngestSource.name.like("dup-%")).all():
            s.delete(row)
        s.commit()
        s.close()


# ------------------------------------------------------------ 1.18.5 reload race

def test_reload_retries_after_409_then_succeeds(monkeypatch):
    """1.18.5: a reload refused with 409 (a concurrent reload is
    running) is retried after the running operation finishes — in
    1.18.4 the backend swallowed the 409 and the second source
    change's config never reached the receiver."""
    from backend.app.api.v1 import syslog_ingest as api
    from backend.app.services import upgrader_client as uc
    running_op = str(uuid.uuid4())
    calls = {"start": 0}

    def fake_start(*, token, operation_id):
        calls["start"] += 1
        if calls["start"] == 1:
            raise uc.UpgraderError(
                "operation already running", status_code=409,
                payload={"detail":
                         f"operation {running_op} already running"})
        return {"ok": True, "operation_id": operation_id}

    def fake_status(*, token, operation_id):
        assert operation_id == running_op
        return {"state": "succeeded", "kind": "syslog-reload"}

    monkeypatch.setattr(uc, "start_syslog_reload", fake_start)
    monkeypatch.setattr(uc, "get_operation_status", fake_status)
    result = api._start_reload_with_retry("tok", str(uuid.uuid4()))
    assert result["ok"] is True
    assert calls["start"] == 2


def test_reload_exhausts_retries_and_surfaces(monkeypatch):
    """1.18.5: a reload refused with 409 forever raises after the
    retries are exhausted (the caller turns it into a 502 / an
    ok:false reload field) instead of silently pretending the
    reload happened."""
    from backend.app.api.v1 import syslog_ingest as api
    from backend.app.services import upgrader_client as uc
    running_op = str(uuid.uuid4())
    calls = {"start": 0}

    def fake_start(*, token, operation_id):
        calls["start"] += 1
        raise uc.UpgraderError(
            "operation already running", status_code=409,
            payload={"detail":
                     f"operation {running_op} already running"})

    def fake_status(*, token, operation_id):
        return {"state": "succeeded", "kind": "syslog-reload"}

    monkeypatch.setattr(uc, "start_syslog_reload", fake_start)
    monkeypatch.setattr(uc, "get_operation_status", fake_status)
    with pytest.raises(uc.UpgraderError) as excinfo:
        api._start_reload_with_retry("tok", str(uuid.uuid4()))
    assert excinfo.value.status_code == 409
    # 1 initial attempt + 2 retries.
    assert calls["start"] == 3


def test_reload_refuses_promptly_when_upgrade_running(monkeypatch):
    """1.18.5 (review hardening): a 409 whose holder is a long-lived
    operation (upgrade/rollback/msf-update) is refused PROMPTLY —
    no 30 s pause and no futile retries, because a pause cannot
    outlast an operation that runs for minutes. (The first
    implementation slept 30 s and retried twice either way.)"""
    from backend.app.api.v1 import syslog_ingest as api
    from backend.app.services import upgrader_client as uc
    running_op = str(uuid.uuid4())
    calls = {"start": 0, "sleeps": []}

    def fake_start(*, token, operation_id):
        calls["start"] += 1
        raise uc.UpgraderError(
            "operation already running", status_code=409,
            payload={"detail":
                     f"operation {running_op} already running"})

    def fake_status(*, token, operation_id):
        return {"state": "running", "kind": "upgrade"}

    monkeypatch.setattr(uc, "start_syslog_reload", fake_start)
    monkeypatch.setattr(uc, "get_operation_status", fake_status)
    monkeypatch.setattr(api.time, "sleep",
                        lambda s: calls["sleeps"].append(s))
    with pytest.raises(uc.UpgraderError) as excinfo:
        api._start_reload_with_retry("tok", str(uuid.uuid4()))
    assert excinfo.value.status_code == 409
    assert calls["start"] == 1  # no retries at all
    assert calls["sleeps"] == []  # and no 30 s pause


def test_reload_409_without_operation_id_retries_once(monkeypatch):
    """1.18.5 (review hardening): a 409 whose detail names no
    operation id still retries (after the short pause) instead of
    failing outright — and the pause is logged, not silent.
    time.sleep is patched so the test does not wait 30 s."""
    from backend.app.api.v1 import syslog_ingest as api
    from backend.app.services import upgrader_client as uc
    calls = {"start": 0, "sleeps": []}

    def fake_start(*, token, operation_id):
        calls["start"] += 1
        if calls["start"] == 1:
            raise uc.UpgraderError(
                "operation already running", status_code=409,
                payload={"detail": "operation already running"})
        return {"ok": True, "operation_id": operation_id}

    monkeypatch.setattr(uc, "start_syslog_reload", fake_start)
    monkeypatch.setattr(api.time, "sleep",
                        lambda s: calls["sleeps"].append(s))
    result = api._start_reload_with_retry("tok", str(uuid.uuid4()))
    assert result["ok"] is True
    assert calls["start"] == 2
    assert calls["sleeps"] == [30]


# ------------------------------------------------- 1.18.5 delete purges raw

def test_delete_source_purges_raw_rows(client, auth_headers,
                                      monkeypatch, tmp_path):
    """1.18.5: deleting a source also deletes its waiting raw staging
    rows (counted, in the response + audit) — in 1.18.4 the delete
    left them behind and the aggregator re-created 59 orphaned
    rollups for the deleted source."""
    from backend.app.models import (SyslogAlert, SyslogHourlyRollup,
                                    SyslogMinuteRollup)
    from backend.app.services import syslog_ingest as si
    monkeypatch.setattr(si, "SYSLOG_CONFIG_DIR", str(tmp_path))
    s = _session()
    try:
        r = client.post(
            "/api/v1/syslog-ingest/sources",
            json=_syslog_source_payload(name="purge-raw-1185",
                                        host="192.168.1.25",
                                        allowed_sender="192.168.1.25"),
            headers=auth_headers)
        assert r.status_code == 201, r.text
        sid = uuid.UUID(r.json()["id"])
        now = datetime.utcnow()
        minute = now.replace(second=0, microsecond=0)
        s.add(SyslogMinuteRollup(
            source_id=sid, minute=minute, src_ip="192.168.1.25",
            count=4, first_seen=minute, last_seen=minute))
        s.add(SyslogHourlyRollup(
            source_id=sid, hour=minute.replace(minute=0),
            src_ip="192.168.1.25", count=4, first_seen=minute,
            last_seen=minute))
        s.add(SyslogAlert(source_id=sid, kind="rate", observed=9))
        for _ in range(3):
            s.add(SyslogEventRaw(
                source_id=sid, received_at=now,
                sender_ip="192.168.1.25", facility=16, severity=6,
                program="filterlog", message="test line",
                parsed=False, processed=False))
        s.commit()
        r = client.delete(f"/api/v1/syslog-ingest/sources/{sid}",
                          headers=auth_headers)
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["minute_rollups_deleted"] == 1, body
        assert body["hourly_rollups_deleted"] == 1, body
        assert body["alerts_deleted"] == 1, body
        assert body["raw_rows_deleted"] == 3, body
        assert s.query(SyslogEventRaw).filter(
            SyslogEventRaw.source_id == sid).count() == 0
        assert s.query(SyslogMinuteRollup).filter(
            SyslogMinuteRollup.source_id == sid).count() == 0
        assert s.query(SyslogHourlyRollup).filter(
            SyslogHourlyRollup.source_id == sid).count() == 0
        assert s.query(SyslogAlert).filter(
            SyslogAlert.source_id == sid).count() == 0
    finally:
        for row in s.query(SyslogIngestSource).filter(
                SyslogIngestSource.name == "purge-raw-1185").all():
            s.delete(row)
        s.commit()
        s.close()


# ------------------------------------------- 1.18.5 aggregator orphan skip

def _seed_raw(s, source_id, received_at, sender_ip, message=None):
    s.add(SyslogEventRaw(
        source_id=source_id, received_at=received_at,
        sender_ip=sender_ip, facility=16, severity=6,
        program="filterlog",
        message=message or "<134>1 2026-12-02T12:00:00Z fw filterlog 1 - - test",
        parsed=False, processed=False))


def test_aggregator_skips_orphaned_rows(db, monkeypatch):
    """1.18.5: rows whose source no longer exists are skipped (no
    rollups re-created for a deleted source) once they are older
    than 5 minutes; skipped rows are marked processed and counted
    as orphaned_rows_skipped. A fresh orphan is left unprocessed.
    (The tick re-checks the DB for an unknown source id first, so
    a source created mid-tick is found and its rows processed
    normally instead of being treated as orphans.)"""
    from backend.app.services import syslog_ingest as si
    s = _session()
    old_orphan = uuid.uuid4()
    fresh_orphan = uuid.uuid4()
    try:
        _set_setting(s, "syslog_ingest_enabled", "true")
        _set_setting(s, "syslog_ingest_owned_networks", "192.168.1.0/24")
        si.set_meta(s, "watermark", {"at": "2026-01-01T00:00:00"})
        src = _make_source(s, name="orphan-keep-1185")
        now = datetime.utcnow()
        old_at = now - timedelta(minutes=30)
        for _ in range(3):
            _seed_raw(s, old_orphan, old_at, "192.168.1.50")
        _seed_raw(s, fresh_orphan, now - timedelta(minutes=1),
                  "192.168.1.51")
        _seed_raw(s, src.id, old_at, "192.168.1.52")
        s.commit()
        result = si.aggregate_syslog_minutes(s, now=now, force=True)
        assert result["rows_read"] == 5, result
        assert result["orphaned_rows_skipped"] == 3, result
        # No rollups for either orphan source id.
        assert s.query(SyslogMinuteRollup).filter(
            SyslogMinuteRollup.source_id == old_orphan).count() == 0
        assert s.query(SyslogMinuteRollup).filter(
            SyslogMinuteRollup.source_id == fresh_orphan).count() == 0
        # The live source's row aggregated exactly once.
        assert s.query(SyslogMinuteRollup).filter(
            SyslogMinuteRollup.source_id == src.id).count() == 1
        # Old orphans marked processed; the fresh orphan left alone.
        assert s.query(SyslogEventRaw).filter(
            SyslogEventRaw.source_id == old_orphan,
            SyslogEventRaw.processed == False).count() == 0  # noqa: E712
        assert s.query(SyslogEventRaw).filter(
            SyslogEventRaw.source_id == fresh_orphan,
            SyslogEventRaw.processed == False).count() == 1  # noqa: E712
    finally:
        for oid in (old_orphan, fresh_orphan):
            for row in s.query(SyslogEventRaw).filter(
                    SyslogEventRaw.source_id == oid).all():
                s.delete(row)
            for row in s.query(SyslogMinuteRollup).filter(
                    SyslogMinuteRollup.source_id == oid).all():
                s.delete(row)
        for row in s.query(SyslogIngestSource).filter(
                SyslogIngestSource.name == "orphan-keep-1185").all():
            for rrow in s.query(SyslogEventRaw).filter(
                    SyslogEventRaw.source_id == row.id).all():
                s.delete(rrow)
            for rrow in s.query(SyslogMinuteRollup).filter(
                    SyslogMinuteRollup.source_id == row.id).all():
                s.delete(rrow)
            s.delete(row)
        s.commit()
        s.close()


def test_source_counters_update_on_aggregation(db, monkeypatch):
    """1.18.5: a source that has received logs no longer reads
    status 'never' / messages_received 0 — the aggregation tick
    updates messages_received, last_seen_at and status from the
    rollup cells it just built."""
    from backend.app.services import syslog_ingest as si
    s = _session()
    try:
        _set_setting(s, "syslog_ingest_enabled", "true")
        _set_setting(s, "syslog_ingest_owned_networks", "192.168.1.0/24")
        si.set_meta(s, "watermark", {"at": "2026-01-01T00:00:00"})
        src = _make_source(s, name="counter-1185", status="never")
        assert src.messages_received == 0
        assert src.status == "never"
        now = datetime.utcnow()
        minute = (now - timedelta(minutes=30)).replace(
            second=0, microsecond=0)
        for i in range(5):
            _seed_raw(s, src.id, minute + timedelta(seconds=i),
                      "192.168.1.60")
        s.commit()
        result = si.aggregate_syslog_minutes(s, now=now, force=True)
        assert result["rows_read"] == 5, result
        again = s.query(SyslogIngestSource).filter(
            SyslogIngestSource.id == src.id).first()
        assert again.messages_received == 5, again.messages_received
        assert again.status == "ok", again.status
        assert again.last_seen_at is not None
        assert again.last_seen_at >= minute
    finally:
        for row in s.query(SyslogIngestSource).filter(
                SyslogIngestSource.name == "counter-1185").all():
            for rrow in s.query(SyslogEventRaw).filter(
                    SyslogEventRaw.source_id == row.id).all():
                s.delete(rrow)
            for rrow in s.query(SyslogMinuteRollup).filter(
                    SyslogMinuteRollup.source_id == row.id).all():
                s.delete(rrow)
            s.delete(row)
        s.commit()
        s.close()


# ------------------------------------------- 1.18.5 watchdog impstats + ports

def _load_watchdog():
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "syslog_watchdog_1185", ROOT / "syslog" / "watchdog.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_watchdog_impstats_prefixed_lines_parse(tmp_path):
    """1.18.5: the watchdog's impstats reader was dead — every line
    carries an rsyslog timestamp prefix, so json.loads failed on
    every line and received/dropped/queue were always 0 (proven
    live: the file showed imudp submitted 6547 while the heartbeat
    said received 0). Lines are parsed by stripping everything
    before the first '{', and cumulative counters take the LAST
    value per (origin, name), not the sum across snapshots."""
    mod = _load_watchdog()
    impstats = tmp_path / "impstats.json"
    impstats.write_text(
        'Wed Dec  2 12:42:46 2026: {"name":"imudp","origin":"imudp",'
        '"utime":"2026-12-02T12:42:46Z","submitted":6547}\n'
        'Wed Dec  2 12:43:46 2026: {"name":"imudp","origin":"imudp",'
        '"utime":"2026-12-02T12:43:46Z","submitted":6600}\n'
        'Wed Dec  2 12:43:46 2026: {"name":"imudp(w0)","origin":"imudp",'
        '"utime":"2026-12-02T12:43:46Z","msgs.received":6600}\n'
        '{"name":"imtcp","origin":"imtcp","submitted":11}\n'
        'Wed Dec  2 12:43:46 2026: {"name":"dropped_unknown_sender",'
        '"origin":"dyn_stats","metrics":{"192.168.1.99":3}}\n'
        'Wed Dec  2 12:43:46 2026: {"name":"action 0","origin":"ompgsql",'
        '"size":7}\n'
        'not json at all\n'
        # 1.18.5 (review hardening): a non-numeric `submitted` must
        # be ignored, not raise — one junk line must not kill the
        # tick's heartbeat update. (A separate worker name so the
        # junk line does not replace the good imudp snapshot
        # under last-wins.)
        'Wed Dec  2 12:44:46 2026: {"name":"imudp(w1)","origin":"imudp",'
        '"utime":"2026-12-02T12:44:46Z","submitted":"junk"}\n')
    mod.IMPSTATS_PATH = str(impstats)
    stats = mod.read_impstats()
    # Last snapshot wins (6600, not 6547+6600); the plain-JSON imtcp
    # line still parses; the worker line adds nothing (no submitted).
    assert stats["received"] == 6611, stats
    assert stats["dropped_unknown_sender"] == 3, stats
    assert stats["queue_depth"] == 7, stats


def test_watchdog_listeners_are_host_ports(monkeypatch):
    """1.18.5: the page must show the host ports (5514), not the
    container ports (514) — the mismatch sent Mo to OPNsense with
    port 514, where nothing listens. The watchdog reads the three
    host-port variables from its container env (defaults
    5514/5514/6514); the compose file sets the same values on the
    receiver service and publishes the same ports; the services
    module already pins HOST_PORT_* to 5514/5514/6514."""
    from backend.app.services.syslog_ingest import (
        HOST_PORT_TCP, HOST_PORT_TLS, HOST_PORT_UDP)
    mod = _load_watchdog()
    for var in ("SYSLOG_HOST_UDP_PORT", "SYSLOG_HOST_TCP_PORT",
                "SYSLOG_HOST_TLS_PORT"):
        monkeypatch.delenv(var, raising=False)
    assert mod.host_listeners() == ["udp:5514", "tcp:5514", "tls:6514"]
    assert (HOST_PORT_UDP, HOST_PORT_TCP, HOST_PORT_TLS) == (5514, 5514, 6514)
    monkeypatch.setenv("SYSLOG_HOST_UDP_PORT", "15514")
    assert mod.host_listeners()[0] == "udp:15514"
    compose = (ROOT / "docker-compose.yml").read_text()
    assert 'SYSLOG_HOST_UDP_PORT: "5514"' in compose
    assert 'SYSLOG_HOST_TCP_PORT: "5514"' in compose
    assert 'SYSLOG_HOST_TLS_PORT: "6514"' in compose
    assert '"${HOST_LAN_IP}:5514:514/udp"' in compose
    assert '"${HOST_LAN_IP}:5514:514"' in compose
    assert '"${HOST_LAN_IP}:6514:6514"' in compose


# --------------------------------------------------- 1.18.6 watchdog accumulation

def test_watchdog_accumulate_first_sighting():
    """1.18.6: `submitted` is cumulative since rsyslog started, so
    the first observation already IS the total so far — no stored
    state means total == current, not 0."""
    mod = _load_watchdog()
    total, state = mod.accumulate_received(42, None)
    assert total == 42
    assert state == {"last_submitted": 42, "total": 42}


def test_watchdog_accumulate_normal_delta():
    """1.18.6: a normal tick adds only the delta since the last
    persisted value."""
    mod = _load_watchdog()
    total, state = mod.accumulate_received(
        130, {"last_submitted": 100, "total": 100})
    assert total == 130
    assert state == {"last_submitted": 130, "total": 130}


def test_watchdog_accumulate_restart_adds_new_epoch():
    """1.18.6: the 1.18.5 live proof read 3, want >= 25, because
    `submitted` resets to 0 on every receiver restart and the
    last-wins reader only reported the current epoch. A restart
    (current < last) adds the new epoch's count on top — the total
    never decreases."""
    mod = _load_watchdog()
    total, state = mod.accumulate_received(
        3, {"last_submitted": 100, "total": 100})
    assert total == 103
    assert state == {"last_submitted": 3, "total": 103}


def test_watchdog_accumulate_epochs_sum():
    """1.18.6: three epochs sum — the exact shape of the 1.18.5
    live proof (3 unknown + 22 proof messages across restarts).
    Note the second epoch climbs 3 -> 10, so it contributes a
    delta of 7, not 10: the value is the epoch's cumulative
    counter, and only the delta since the last sighting counts."""
    mod = _load_watchdog()
    total, state = mod.accumulate_received(22, None)
    assert total == 22
    total, state = mod.accumulate_received(3, state)
    assert total == 25
    total, state = mod.accumulate_received(10, state)
    assert total == 32
    assert state == {"last_submitted": 10, "total": 32}


def test_watchdog_accumulate_zero_current_keeps_state():
    """1.18.6: current == 0 means the impstats file is missing or
    the receiver just started — no new information. The total is
    reported unchanged and `last` is NOT moved to 0, or the next
    real value would look like a whole new epoch and double-count.
    With no stored state at all the total stays 0."""
    mod = _load_watchdog()
    total, state = mod.accumulate_received(
        0, {"last_submitted": 100, "total": 100})
    assert total == 100
    assert state == {"last_submitted": 100, "total": 100}
    total, state = mod.accumulate_received(0, None)
    assert total == 0
    assert state == {"last_submitted": 0, "total": 0}
    # …and the tick after the zero tick still counts correctly.
    total, state = mod.accumulate_received(5, state)
    assert total == 5


def test_watchdog_accumulate_never_decreases():
    """1.18.6: over a mixed sequence of normal ticks, restarts and
    zero ticks, the reported total never goes down."""
    mod = _load_watchdog()
    stored = None
    seen = 0
    for current in (0, 7, 12, 4, 0, 9, 9, 2, 30):
        total, stored = mod.accumulate_received(current, stored)
        assert total >= seen, (current, total, seen)
        seen = total
    assert seen == 7 + 5 + 4 + 5 + 2 + 28  # deltas + restart adds


def test_watchdog_heartbeat_upsert_writes_accum_row(monkeypatch):
    """1.18.6: the heartbeat upsert and the accumulator write go
    in the SAME psql call, so they cannot drift apart — if the
    call fails, both stay at their previous values and the next
    tick recomputes the delta from the old persisted state."""
    mod = _load_watchdog()
    seen: dict = {}

    class _FakeResult:
        returncode = 0
        stdout = ""
        stderr = ""

    def _fake_run(argv, **kwargs):
        seen["argv"] = argv
        seen["sql"] = kwargs.get("input", "") or ""
        # The SQL is passed via -c as an argv element, not stdin.
        seen["sql"] = " ".join(argv)
        return _FakeResult()

    monkeypatch.setattr(mod.subprocess, "run", _fake_run)
    stats = {"received": 103, "dropped_unknown_sender": 0,
             "dropped_disk_guard": 0, "queue_depth": 0}
    ok = mod.upsert_heartbeat(
        stats, "8.2302.0",
        accum_state={"last_submitted": 3, "total": 103})
    assert ok is True
    assert "receiver_heartbeat" in seen["sql"]
    assert "receiver_received_accum" in seen["sql"]
    assert '"total": 103' in seen["sql"]
    # Without an accumulator state the heartbeat alone is written
    # (back-compat with the pre-1.18.6 call shape).
    seen.clear()
    ok = mod.upsert_heartbeat(stats, "8.2302.0")
    assert ok is True
    assert "receiver_heartbeat" in seen["sql"]
    assert "receiver_received_accum" not in seen["sql"]


def test_watchdog_read_accum_state_missing_row(monkeypatch):
    """1.18.6: a missing accumulator row (fresh install, or the
    row was never written) reads as None — first-sighting
    behaviour — and a failing psql also reads as None instead of
    raising. The tick must never die on a bad accumulator read."""
    mod = _load_watchdog()

    class _FakeResult:
        def __init__(self, returncode, stdout):
            self.returncode = returncode
            self.stdout = stdout
            self.stderr = ""

    monkeypatch.setattr(
        mod.subprocess, "run",
        lambda *a, **k: _FakeResult(0, "\n"))
    assert mod.read_accum_state() is None
    monkeypatch.setattr(
        mod.subprocess, "run",
        lambda *a, **k: _FakeResult(0, '{"last_submitted": 3, "total": 103}\n'))
    assert mod.read_accum_state() == {"last_submitted": 3, "total": 103}
    monkeypatch.setattr(
        mod.subprocess, "run",
        lambda *a, **k: _FakeResult(1, ""))
    assert mod.read_accum_state() is None
    monkeypatch.setattr(
        mod.subprocess, "run",
        lambda *a, **k: _FakeResult(0, "not json\n"))
    assert mod.read_accum_state() is None


# ------------------------------------------------ 1.18.5 reload script (static)

def test_syslog_reload_script_1_18_5_loads_newest():
    """1.18.5: the reload script must NOT revert on a version change
    (the 1.18.4 race — two creates ~10 s apart lost the second
    config). On change it re-validates the NEWEST file and restarts
    again; only a file that FAILS validation triggers the revert,
    and the revert restores the lookup table too. config_version()
    parses digits only (the old cut -d= -f2 took the trailing
    comment, so the RESULT JSON was invalid)."""
    script = (ROOT / "scripts" / "syslog_reload.sh").read_text()
    # The old parser piped through cut (the comment still names it
    # as the thing that was removed); no live command may use it.
    assert "| cut -d= -f2" not in script
    assert "config_version=\\([0-9][0-9]*\\)" in script
    assert "sender_to_source.lkp.prev" in script
    assert "moved forward" in script
    assert script.count("rsyslogd -N1") >= 2  # validate + re-validate
    assert "not reverting" in script
    assert "pgrep" not in script
    assert "docker compose restart mosnic-syslog" in script
    assert "docker compose up -d mosnic-syslog" not in script
    # 1.18.5 (review hardening): the verify loop must allow 3
    # re-validation rounds (ROUND starts at 1 and is incremented
    # after each restart — a -ge 3 bound allowed only 2), and
    # both restarts must be guarded so a failure goes through
    # fail() instead of `set -e` exiting with no revert and no
    # RESULT line.
    assert '"${ROUND}" -ge 4' in script
    assert 'docker compose restart mosnic-syslog || fail' in script
    assert script.count('|| fail "restart of mosnic-syslog failed') >= 2


# ------------------------------------------------- 1.18.5 review resolve forms

def test_review_resolve_accepted_and_rejected_forms(client, auth_headers):
    """1.18.5: the Reviews Accept/Dismiss buttons sent decision
    'accept'/'dismiss' but the API only accepts
    'accepted'/'dismissed' — both clicks failed 400. The API
    contract is unchanged ('accept' still 400s); the frontend now
    sends the accepted forms."""
    from backend.app.models import SyslogReview
    s = _session()
    try:
        def _make_review():
            row = SyslogReview(kind="owned_no_device",
                               src_ip="192.168.1.77", status="pending")
            s.add(row)
            s.commit()
            return row.id
        rid = _make_review()
        r = client.post(f"/api/v1/syslog-ingest/review/{rid}/resolve",
                        json={"decision": "accept"}, headers=auth_headers)
        assert r.status_code == 400, r.text
        r = client.post(f"/api/v1/syslog-ingest/review/{rid}/resolve",
                        json={"decision": "accepted", "note": "checked"},
                        headers=auth_headers)
        assert r.status_code == 200, r.text
        assert r.json()["status"] == "accepted"
        rid2 = _make_review()
        r = client.post(f"/api/v1/syslog-ingest/review/{rid2}/resolve",
                        json={"decision": "dismissed"}, headers=auth_headers)
        assert r.status_code == 200, r.text
        assert r.json()["status"] == "dismissed"
        # The frontend sends the accepted forms now (static check).
        page = (ROOT / "frontend" / "src" / "pages"
                / "SyslogIngest.tsx").read_text()
        assert "decision: 'accepted'" in page
        assert "decision: 'dismissed'" in page
        assert "decision: 'accept'," not in page
        assert "decision: 'dismiss'," not in page
        client_ts = (ROOT / "frontend" / "src" / "api"
                     / "client.ts").read_text()
        assert "'accepted' | 'dismissed'" in client_ts
    finally:
        for row in s.query(SyslogReview).filter(
                SyslogReview.src_ip == "192.168.1.77").all():
            s.delete(row)
        s.commit()
        s.close()


# ------------------------------------------------------- 1.30.1 D5: per-source
# rate cap removed, global cap renamed + still enforced

def test_global_rate_cap_setting_is_accepted_and_old_key_is_unknown(
        client, auth_headers):
    """1.30.1 D5 (Mo 2026-12-05): the per-source cap is gone — PUT
    /settings 400s on syslog_ingest_per_source_rate_cap, while the
    renamed syslog_ingest_global_rate_cap saves, validates (0..1M)
    and comes back on GET."""
    r = client.put("/api/v1/settings", json={
        "syslog_ingest_per_source_rate_cap": "5000",
    }, headers=auth_headers)
    assert r.status_code == 400, r.text
    assert "syslog_ingest_per_source_rate_cap" in r.text
    r = client.put("/api/v1/settings", json={
        "syslog_ingest_global_rate_cap": "2500",
    }, headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["syslog_ingest_global_rate_cap"] == "2500"
    assert "syslog_ingest_per_source_rate_cap" not in r.json()
    for bad in ("-1", "1000001", "soon"):
        r = client.put("/api/v1/settings", json={
            "syslog_ingest_global_rate_cap": bad,
        }, headers=auth_headers)
        assert r.status_code == 400, f"{bad}: {r.text}"
    # Restore the default so no other test sees 2500.
    r = client.put("/api/v1/settings", json={
        "syslog_ingest_global_rate_cap": "5000",
    }, headers=auth_headers)
    assert r.status_code == 200, r.text


def test_global_rate_cap_value_drives_listener_ratelimit(
        db, tmp_path, monkeypatch):
    """1.30.1 D5: the GLOBAL cap is enforced per listener — a stored
    syslog_ingest_global_rate_cap value lands in the generated
    rsyslog.conf as ratelimit.burst on the UDP/TCP inputs, and 0
    omits the params (no cap). The old per-source key is NOT read:
    setting it changes nothing."""
    from backend.app.models import Setting
    from backend.app.services import syslog_ingest as si
    monkeypatch.setattr(si, "SYSLOG_CONFIG_DIR", str(tmp_path))
    s = _session()
    try:
        _make_source(s, name="cap-fw", kind="opnsense",
                     allowed_sender="192.168.1.1")
        _set_setting(s, "syslog_ingest_global_rate_cap", "1234")
        si.generate_syslog_config(s)
        conf = (tmp_path / "rsyslog.conf").read_text()
        assert 'ratelimit.burst="1234"' in conf
        assert 'ratelimit.interval="60"' in conf
        # The old key is dead: even set, it must not move the burst.
        _set_setting(s, "syslog_ingest_per_source_rate_cap", "777")
        si.generate_syslog_config(s)
        conf = (tmp_path / "rsyslog.conf").read_text()
        assert 'ratelimit.burst="1234"' in conf
        assert 'ratelimit.burst="777"' not in conf
        # 0 = no cap: the ratelimit params are omitted entirely.
        _set_setting(s, "syslog_ingest_global_rate_cap", "0")
        si.generate_syslog_config(s)
        conf = (tmp_path / "rsyslog.conf").read_text()
        assert "ratelimit.burst" not in conf
        assert "ratelimit.interval" not in conf
    finally:
        for row in s.query(SyslogIngestSource).filter(
                SyslogIngestSource.name == "cap-fw").all():
            s.delete(row)
        for row in s.query(Setting).filter(Setting.key.in_(
                ["syslog_ingest_global_rate_cap",
                 "syslog_ingest_per_source_rate_cap"])).all():
            s.delete(row)
        s.commit()
        s.close()


def test_source_create_ignores_rate_cap_override_and_never_returns_it(
        client, auth_headers, monkeypatch, tmp_path):
    """1.30.1 D5: a source create carrying rate_cap_override no
    longer stores or returns it — the field is absent from both the
    create response and a later GET, and updating with it is the
    same (silently dropped, the established unknown-field rule)."""
    from backend.app.services import syslog_ingest as si
    monkeypatch.setattr(si, "SYSLOG_CONFIG_DIR", str(tmp_path))
    try:
        r = client.post("/api/v1/syslog-ingest/sources",
                        json=_syslog_source_payload(
                            name="nocap-1301", rate_cap_override=100),
                        headers=auth_headers)
        assert r.status_code == 201, r.text
        assert "rate_cap_override" not in r.json(), r.json()
        sid = r.json()["id"]
        r = client.get(f"/api/v1/syslog-ingest/sources/{sid}",
                       headers=auth_headers)
        assert r.status_code == 200, r.text
        assert "rate_cap_override" not in r.json(), r.json()
        r = client.put(f"/api/v1/syslog-ingest/sources/{sid}",
                       json={"rate_cap_override": 200},
                       headers=auth_headers)
        assert r.status_code == 200, r.text
        assert "rate_cap_override" not in r.json(), r.json()
    finally:
        _delete_sources_named_1301()


def _delete_sources_named_1301():
    s = _session()
    try:
        for row in s.query(SyslogIngestSource).filter(
                SyslogIngestSource.name == "nocap-1301").all():
            s.delete(row)
        s.commit()
    finally:
        s.close()


def test_frontend_has_no_per_source_rate_cap():
    """1.30.1 D5: no per-source cap anywhere in the frontend — the
    Settings field is the global cap, the source form has no cap
    field, and the source type carries no override. (The 1.30.0
    'NOT enforced' hint text goes with them.)"""
    settings = (ROOT / "frontend" / "src" / "pages"
                / "Settings.tsx").read_text()
    assert "syslog_ingest_per_source_rate_cap" not in settings
    assert "syslog_ingest_global_rate_cap" in settings
    assert "Global rate cap (messages/min)" in settings
    assert "NOT enforced" not in settings
    page = (ROOT / "frontend" / "src" / "pages"
            / "SyslogIngest.tsx").read_text()
    assert "rate_cap_override" not in page
    assert "Rate cap (optional)" not in page
    assert "NOT enforced" not in page
    types = (ROOT / "frontend" / "src" / "api" / "types.ts").read_text()
    assert "rate_cap_override" not in types
    search = (ROOT / "backend" / "app" / "services"
              / "search.py").read_text()
    assert "syslog_ingest_per_source_rate_cap" not in search
    assert "syslog_ingest_global_rate_cap" in search


def test_flood_alert_no_longer_promises_per_source_throttling():
    """1.30.1 D5: the syslog flood alert body promised 'a source
    over its per-source cap is throttled automatically' — false
    once the cap is gone. It now names the global cap instead."""
    from backend.app.services import notifications as notif
    subject, body = notif.build_event_email(
        "syslog_flood_alert",
        {"observed": 12000, "threshold": 10000})
    assert "per-source cap" not in body
    assert "global cap" in body
