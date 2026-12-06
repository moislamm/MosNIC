"""MosNIC 1.19.0 Part 2 — enterprise vendor syslog parsers.

Covers the 13 new source kinds (brief §3.2): dedicated parsers for
Cisco IOS/NX-OS, Cisco ASA, Palo Alto, FortiGate, Juniper and Meraki,
the vendor-neutral key=value parser (Sophos XG), CEF reuse for
Check Point, and the generic envelope for Aruba / VMware / Windows /
Linux. Every line below is SYNTHETIC, written from the brief's
documented formats — no vendor except OPNsense has live proof, so
these tests prove "parser written", not "proven live" (§10).

Each vendor with a dedicated parser is exercised twice: directly
against the parser, and through import_syslog_lines (the same
parsers as live ingestion), asserting the extracted fields land in
the rollup row and `extra`.
"""
from __future__ import annotations

import itertools
import uuid

import pytest
from fastapi import HTTPException

from backend.app.database import SessionLocal
from backend.app.models import SyslogIngestSource, SyslogMinuteRollup

NEW_KINDS = ("cisco-ios", "cisco-nxos", "cisco-asa", "paloalto",
             "fortigate", "juniper", "checkpoint", "sophos", "meraki",
             "aruba", "vmware", "windows", "linux")

_HOST_COUNTER = itertools.count(201)


# --------------------------------------------------------------------- helpers

def _session():
    return SessionLocal()


def _make_source(db, **overrides):
    host = overrides.get("host") or f"192.168.1.{next(_HOST_COUNTER)}"
    row = SyslogIngestSource(
        name=overrides.get("name")
        or f"vendor-{overrides.get('kind', 'generic')}-{uuid.uuid4().hex[:8]}",
        kind=overrides.get("kind", "generic"),
        host=host,
        allowed_sender=overrides.get("allowed_sender", host),
        protocol=overrides.get("protocol", "udp"),
        format=overrides.get("format", "auto"),
        enabled=overrides.get("enabled", True),
        status=overrides.get("status", "ok"),
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def _rfc5424(host: str, app: str, body: str) -> str:
    """Wrap a vendor message body in an RFC 5424 envelope, so the
    message reaches the parser verbatim (an RFC 3164 envelope would
    eat a Cisco `%MNEMONIC:` tag as the app field — tested
    separately for ASA)."""
    return f"<134>1 2026-12-01T12:00:00Z {host} {app} 1234 - - {body}"


def _import(db, kind: str, lines: list[str]):
    """Import lines under a fresh source of `kind`; returns
    (source, import result, rollup rows)."""
    from backend.app.services.syslog_ingest import import_syslog_lines
    src = _make_source(db, kind=kind)
    out = import_syslog_lines(db, source_id=src.id, lines=lines)
    rows = db.query(SyslogMinuteRollup).filter(
        SyslogMinuteRollup.source_id == src.id).all()
    return src, out, rows


def _by_key(rows, src_ip, dst_ip=None, dst_port=None, action=None):
    for row in rows:
        if (row.src_ip == src_ip and row.dst_ip == dst_ip
                and row.dst_port == dst_port and row.action == action):
            return row
    raise AssertionError(
        f"no rollup for {(src_ip, dst_ip, dst_port, action)} "
        f"among {[(r.src_ip, r.dst_ip, r.dst_port, r.action) for r in rows]}")


# ------------------------------------------------------- synthetic line sets

CISCO_IOS_PERMIT = (
    "%SEC-6-IPACCESSLOGP: list 100 permitted tcp "
    "192.168.1.5(54321) -> 8.8.8.8(443), 1 packet")
CISCO_IOS_DENY = (
    "%SEC-6-IPACCESSLOGDP: list 101 denied udp "
    "192.168.1.9(12345) -> 203.0.113.7(53), 1 packet")
CISCO_IOS_LOGIN_FAILED = (
    "%SEC_LOGIN-4-LOGIN_FAILED: Login failed [user: mo] "
    "[Source: 192.168.1.5] [localdb] [tty 1]")
CISCO_NXOS_DENY = (
    "%ACLLOG-5-ACLLOG_DENY: list 20 denied tcp "
    "192.168.1.6(40000) -> 8.8.8.8(22), 1 packet")
CISCO_NXOS_LOGIN = (
    "%VSHD-5-VSHD_LOGIN: User mo logged in from 192.168.1.5")

ASA_BUILT = (
    "%ASA-6-302013: Built inbound TCP connection 12345 for "
    "outside:192.168.1.5/54321 (192.168.1.5/54321) to "
    "inside:8.8.8.8/443 (8.8.8.8/443)")
ASA_TEARDOWN = (
    "%ASA-6-302016: Teardown TCP connection 12345 for "
    "outside:192.168.1.5/54321 to inside:8.8.8.8/443 "
    "duration 0:00:05 bytes 1234 TCP FINs")
ASA_DENY = (
    "%ASA-4-106023: Deny tcp src outside:192.168.1.5/54321 dst "
    "inside:8.8.8.8/443 by access-group \"OUTSIDE-IN\" [0x0, 0x0]")
ASA_DENY_NOCONN = (
    "%ASA-4-106015: Deny TCP (no connection) from 192.168.1.5/54321 "
    "to 8.8.8.8/443 flags SYN on interface outside")
ASA_VPN = (
    "%ASA-4-113039: Group VPN-Users User mo IP 192.168.1.5 "
    "AnyConnect parent session started.")

# PAN-OS fixed-order comma fields (§3.2): receive time 0, serial 1,
# type 2, subtype 3, config 4, generate time 5, src 6, dst 7, NAT
# src/dst 8/9, rule 10, src user 11, dst user 12, application 13,
# vsys 14, src zone 15, dst zone 16, in/out interface 17/18, log
# action 19, time 20, session id 21, repeat 22, src port 23, dst
# port 24, NAT ports 25/26, flags 27, protocol 28, action 29.
# TRAFFIC: bytes 30, bytes sent 31, bytes received 32, packets 33,
# start 34, elapsed 35, category 36. THREAT: URL 30, threat name 31,
# category 32, severity 33, direction 34.
PAN_TRAFFIC_FIELDS = [
    "2026/12/01 12:00:00", "012300000001", "TRAFFIC", "end", "1",
    "2026/12/01 12:00:00", "192.168.1.5", "8.8.8.8", "0.0.0.0",
    "0.0.0.0", "allow-out", "mo", "", "web-browsing", "vsys1", "trust",
    "untrust", "ethernet1/1", "ethernet1/2", "log",
    "2026/12/01 12:00:00", "12345", "0", "54321", "443", "0", "0",
    "0x0", "tcp", "allow", "12345", "6000", "6345", "42",
    "2026/12/01 12:00:00", "5", "business", "0", "100", "0", "GB",
    "US", "21", "21", "aged-out", "", "", "", "", "vsys1", "pa-01",
    "policy"]
PAN_TRAFFIC = ",".join(PAN_TRAFFIC_FIELDS)
PAN_THREAT_FIELDS = [
    "2026/12/01 12:05:00", "012300000001", "THREAT", "vulnerability",
    "1", "2026/12/01 12:05:00", "192.168.1.9", "203.0.113.7",
    "0.0.0.0", "0.0.0.0", "block-bad", "mo", "", "web-browsing",
    "vsys1", "trust", "untrust", "ethernet1/1", "ethernet1/2", "log",
    "2026/12/01 12:05:00", "12346", "0", "54322", "80", "0", "0",
    "0x0", "tcp", "reset-both", "http://example.com/bad",
    "Test-Threat-Name", "malware", "critical", "client-to-server",
    "200", "0", "US", "GB", "application", "", "", "", "", ""]
PAN_THREAT = ",".join(PAN_THREAT_FIELDS)

FORTIGATE_ACCEPT = (
    "date=2026-12-01 time=12:00:01 devname=FG-01 "
    "devid=FG100F0000000001 logid=0000000013 type=traffic "
    "subtype=forward level=notice vd=root srcip=192.168.1.5 "
    "srcport=54321 srcintf=\"port1\" dstip=8.8.8.8 dstport=443 "
    "dstintf=\"port2\" sessionid=12345 proto=6 action=accept "
    "policyid=1 policytype=policy policyname=\"Allow-Out\" "
    "service=\"HTTPS\" sentbyte=6000 rcvdbyte=6345")
FORTIGATE_DENY = (
    "date=2026-12-01 time=12:00:02 devname=FG-01 logid=0000000014 "
    "type=traffic subtype=forward level=notice srcip=192.168.1.9 "
    "srcport=12345 dstip=203.0.113.7 dstport=23 proto=6 action=deny "
    "policyid=2 policyname=\"Deny-Telnet\" service=\"TELNET\" "
    "sentbyte=0 rcvdbyte=0")

JUNIPER_CREATE_KV = (
    "RT_FLOW_SESSION_CREATE: session created source-address "
    "192.168.1.5 source-port 54321 destination-address 8.8.8.8 "
    "destination-port 443 service-name junos-https policy-name "
    "allow-out username mo bytes 12345")
JUNIPER_DENY_ARROW = (
    "RT_FLOW_SESSION_DENY: session denied "
    "192.168.1.9/12345->203.0.113.7/23 junos-telnet "
    "192.168.1.9/12345->203.0.113.7/23 Deny-Telnet zone trust "
    "zone untrust")
JUNIPER_CLOSE_ARROW = (
    "RT_FLOW_SESSION_CLOSE: session closed "
    "192.168.1.5/54321->8.8.8.8/443 junos-https "
    "192.168.1.5/54321->8.8.8.8/443 allow-out")
JUNIPER_CREATE_SERVICE_PORT = (
    "RT_FLOW_SESSION_CREATE: session created source-address "
    "192.168.1.5 destination-address 8.8.8.8 service-name "
    "custom-8443 policy-name allow-out")

MERAKI_FLOWS = (
    "Q2XX-XXXX-XXXX flows src=192.168.1.5 dst=8.8.8.8 "
    "mac=AA:BB:CC:DD:EE:FF protocol=tcp sport=54321 dport=443")
MERAKI_EVENT = (
    "Q2XX-XXXX-XXXX events type=association radio=0 vap=0 "
    "client_mac=AA:BB:CC:DD:EE:FF ssid=\"Corp-WiFi\" user=mo "
    "ip=192.168.1.5")

SOPHOS_ACCEPT = (
    "device=\"SFW\" log_id=010101600001 log_type=Firewall "
    "log_component=Firewall_Rule log_subtype=Allowed "
    "src_ip=192.168.1.5 src_port=54321 dst_ip=8.8.8.8 dst_port=443 "
    "protocol=TCP action=Accept fw_rule_id=1 user=mo")
SOPHOS_DROP = (
    "device=\"SFW\" log_id=010101600002 log_type=Firewall "
    "log_component=Firewall_Rule log_subtype=Denied "
    "src_ip=192.168.1.9 src_port=12345 dst_ip=203.0.113.7 "
    "dst_port=23 protocol=TCP action=Drop fw_rule_id=2 user=mo")

CHECKPOINT_CEF = (
    "CEF:0|Check Point|VPN-1 & FireWall-1|R81.20|123|Connection|5|"
    "src=192.168.1.5 dst=8.8.8.8 dpt=443 proto=tcp act=Accept "
    "rule=Allow-Out")


# ------------------------------------------------------------ kind plumbing

def test_kind_plumbing_all_13_kinds():
    from backend.app.api.v1.syslog_ingest import (
        KINDS, _validate_source_payload)
    from backend.app.models import SYSLOG_INGEST_SOURCE_KINDS
    assert len(KINDS) == 19, KINDS
    assert len(SYSLOG_INGEST_SOURCE_KINDS) == 19
    for kind in NEW_KINDS:
        assert kind in KINDS, kind
        assert kind in SYSLOG_INGEST_SOURCE_KINDS, kind
    base = {"name": "x", "host": "192.168.1.1",
            "allowed_sender": "192.168.1.1", "protocol": "udp",
            "format": "auto"}
    for kind in NEW_KINDS:
        out = _validate_source_payload({**base, "kind": kind})
        assert out["kind"] == kind, kind
    with pytest.raises(HTTPException) as ei:
        _validate_source_payload({**base, "kind": "not-a-vendor"})
    assert ei.value.status_code == 400
    assert "kind must be one of" in str(ei.value.detail)


def test_search_keywords_include_vendor_kinds():
    from backend.app.services.search import (
        SETTINGS_REGISTRY, search_settings)
    entry = next(e for e in SETTINGS_REGISTRY if e["id"] == "syslog-ingest")
    for word in NEW_KINDS + ("cisco", "paloalto", "fortigate",
                             "fortinet", "juniper", "checkpoint",
                             "sophos", "meraki", "aruba", "vmware"):
        assert word in entry["keywords"], word
    hits = search_settings("fortigate", {"settings.view"})
    assert any(h["anchor"] == "syslog-ingest" for h in hits), hits
    hits = search_settings("cisco-asa", {"settings.view"})
    assert any(h["anchor"] == "syslog-ingest" for h in hits), hits


# --------------------------------------------------------------- Cisco IOS

def test_cisco_ios_acl_permit_deny_and_login(db):
    from backend.app.services.syslog_ingest import parse_cisco_ios
    permit = parse_cisco_ios(CISCO_IOS_PERMIT)
    assert permit is not None and permit["action"] == "permit"
    assert permit["src_ip"] == "192.168.1.5"
    assert permit["dst_ip"] == "8.8.8.8" and permit["dst_port"] == 443
    assert permit["protocol"] == "tcp"
    assert permit["extra"]["cisco_acl"] == "100"
    assert permit["extra"]["cisco_mnemonic"] == "IPACCESSLOGP"
    deny = parse_cisco_ios(CISCO_IOS_DENY)
    assert deny is not None and deny["action"] == "deny"
    assert deny["src_ip"] == "192.168.1.9"
    assert deny["dst_ip"] == "203.0.113.7" and deny["dst_port"] == 53
    assert deny["protocol"] == "udp"
    assert deny["extra"]["cisco_acl"] == "101"
    login = parse_cisco_ios(CISCO_IOS_LOGIN_FAILED)
    assert login is not None and login["action"] == "login_failed"
    assert login["src_ip"] == "192.168.1.5"
    assert login["extra"]["cisco_user"] == "mo"
    # A mnemonic line with no IP pair and no login is not parsed.
    assert parse_cisco_ios(
        "%SYS-5-CONFIG_I: Configured from console by mo") is None
    assert parse_cisco_ios("no mnemonic prefix here") is None
    assert parse_cisco_ios("") is None
    # Import path: the same three lines land in rollups with the
    # vendor fields in extra.
    s = _session()
    try:
        _src, out, rows = _import(s, "cisco-ios", [
            _rfc5424("switch-01", "ios", CISCO_IOS_PERMIT),
            _rfc5424("switch-01", "ios", CISCO_IOS_DENY),
            _rfc5424("switch-01", "ios", CISCO_IOS_LOGIN_FAILED),
        ])
        assert out["parsed"] == 3 and out["parse_failures"] == 0, out
        assert len(rows) == 3, [(r.src_ip, r.dst_ip, r.action) for r in rows]
        row = _by_key(rows, "192.168.1.5", "8.8.8.8", 443, "permit")
        assert row.protocol == "tcp"
        assert row.extra["cisco_acl"] == "100"
        row = _by_key(rows, "192.168.1.9", "203.0.113.7", 53, "deny")
        assert row.extra["cisco_acl"] == "101"
        row = _by_key(rows, "192.168.1.5", None, None, "login_failed")
        assert row.extra["cisco_user"] == "mo"
    finally:
        s.close()


def test_cisco_nxos_shares_ios_parser(db):
    from backend.app.services.syslog_ingest import parse_cisco_ios
    deny = parse_cisco_ios(CISCO_NXOS_DENY)
    assert deny is not None and deny["action"] == "deny"
    assert deny["extra"]["cisco_facility"] == "ACLLOG"
    assert deny["dst_port"] == 22
    login = parse_cisco_ios(CISCO_NXOS_LOGIN)
    assert login is not None and login["action"] == "login_success"
    assert login["extra"]["cisco_user"] == "mo"
    s = _session()
    try:
        _src, out, rows = _import(s, "cisco-nxos", [
            _rfc5424("nxos-01", "acl", CISCO_NXOS_DENY),
            _rfc5424("nxos-01", "vshd", CISCO_NXOS_LOGIN),
        ])
        assert out["parsed"] == 2 and len(rows) == 2, out
        row = _by_key(rows, "192.168.1.6", "8.8.8.8", 22, "deny")
        assert row.extra["cisco_facility"] == "ACLLOG"
    finally:
        s.close()


# --------------------------------------------------------------- Cisco ASA

def test_cisco_asa_build_teardown_deny_vpn(db):
    from backend.app.services.syslog_ingest import parse_cisco_asa
    built = parse_cisco_asa(ASA_BUILT)
    assert built is not None and built["action"] == "built"
    assert built["src_ip"] == "192.168.1.5"
    assert built["dst_ip"] == "8.8.8.8" and built["dst_port"] == 443
    assert built["protocol"] == "tcp"
    assert built["extra"]["asa_connection_id"] == "12345"
    assert built["extra"]["asa_message_id"] == "302013"
    torn = parse_cisco_asa(ASA_TEARDOWN)
    assert torn is not None and torn["action"] == "teardown"
    assert torn["extra"]["asa_connection_id"] == "12345"
    assert torn["extra"]["asa_bytes"] == 1234
    assert torn["extra"]["asa_message_id"] == "302016"
    deny = parse_cisco_asa(ASA_DENY)
    assert deny is not None and deny["action"] == "deny"
    assert deny["dst_port"] == 443
    assert deny["extra"]["asa_rule"] == "OUTSIDE-IN"
    assert parse_cisco_asa(ASA_DENY_NOCONN) is not None
    assert parse_cisco_asa(ASA_DENY_NOCONN)["action"] == "deny"
    vpn = parse_cisco_asa(ASA_VPN)
    assert vpn is not None and vpn["action"] == "login"
    assert vpn["src_ip"] == "192.168.1.5"
    assert vpn["extra"]["asa_user"] == "mo"
    assert vpn["extra"]["asa_vpn_group"] == "VPN-Users"
    # No %ASA- prefix, or a %ASA- line with no usable fields: None.
    assert parse_cisco_asa(
        "Built inbound TCP connection 1 for outside:1.1.1.1/1 to "
        "inside:2.2.2.2/2") is None
    assert parse_cisco_asa("%ASA-6-302013: something unparseable") is None
    assert parse_cisco_asa("") is None
    s = _session()
    try:
        # The deny line arrives as RFC 3164, where the envelope
        # parse eats "%ASA-4-106023:" as the app tag — the dispatch
        # re-attaches it, so the line still parses.
        rfc3164_deny = (
            "<134>Dec  1 12:00:01 asa-01 %ASA-4-106023: Deny tcp src "
            "outside:192.168.1.5/54321 dst inside:8.8.8.8/443 by "
            "access-group \"OUTSIDE-IN\" [0x0, 0x0]")
        _src, out, rows = _import(s, "cisco-asa", [
            _rfc5424("asa-01", "asa", ASA_BUILT),
            _rfc5424("asa-01", "asa", ASA_TEARDOWN),
            rfc3164_deny,
            _rfc5424("asa-01", "asa", ASA_VPN),
        ])
        assert out["parsed"] == 4 and out["parse_failures"] == 0, out
        assert len(rows) == 4, [(r.src_ip, r.dst_ip, r.action) for r in rows]
        row = _by_key(rows, "192.168.1.5", "8.8.8.8", 443, "built")
        assert row.extra["asa_connection_id"] == "12345"
        row = _by_key(rows, "192.168.1.5", "8.8.8.8", 443, "teardown")
        assert row.extra["asa_bytes"] == 1234
        row = _by_key(rows, "192.168.1.5", "8.8.8.8", 443, "deny")
        assert row.extra["asa_rule"] == "OUTSIDE-IN"
        row = _by_key(rows, "192.168.1.5", None, None, "login")
        assert row.extra["asa_user"] == "mo"
    finally:
        s.close()


# -------------------------------------------------------------- Palo Alto

def test_paloalto_traffic_and_threat(db):
    from backend.app.services.syslog_ingest import parse_paloalto
    assert len(PAN_TRAFFIC_FIELDS) == 52
    assert len(PAN_THREAT_FIELDS) == 45
    traf = parse_paloalto(PAN_TRAFFIC)
    assert traf is not None and traf["action"] == "allow"
    assert traf["src_ip"] == "192.168.1.5"
    assert traf["dst_ip"] == "8.8.8.8" and traf["dst_port"] == 443
    assert traf["protocol"] == "tcp"
    assert traf["extra"]["pan_rule"] == "allow-out"
    assert traf["extra"]["pan_application"] == "web-browsing"
    assert traf["extra"]["pan_user"] == "mo"
    assert traf["extra"]["pan_src_zone"] == "trust"
    assert traf["extra"]["pan_dst_zone"] == "untrust"
    assert traf["extra"]["pan_bytes"] == 12345
    assert traf["extra"]["pan_session_id"] == "12345"
    thr = parse_paloalto(PAN_THREAT)
    assert thr is not None and thr["action"] == "reset-both"
    assert thr["src_ip"] == "192.168.1.9"
    assert thr["dst_ip"] == "203.0.113.7" and thr["dst_port"] == 80
    assert thr["extra"]["pan_threat_name"] == "Test-Threat-Name"
    assert thr["extra"]["pan_threat_url"] == "http://example.com/bad"
    assert thr["extra"]["pan_category"] == "malware"
    assert thr["extra"]["pan_severity"] == "critical"
    # A CEF line is NOT duplicated here — the CEF parser owns it.
    assert parse_paloalto(
        "CEF:0|Palo Alto|PAN-OS|1|1|E|5|src=192.168.1.5 "
        "dst=8.8.8.8 dpt=80 proto=tcp act=allow") is None
    # Guards: too few fields, unknown type, non-IP src/dst.
    assert parse_paloalto("2026/12/01,1,TRAFFIC,end") is None
    assert parse_paloalto(",".join(
        ["2026/12/01", "1", "NOTATYPE"] + ["x"] * 30)) is None
    bad_ips = list(PAN_TRAFFIC_FIELDS)
    bad_ips[6] = "not-an-ip"
    assert parse_paloalto(",".join(bad_ips)) is None
    assert parse_paloalto("") is None
    s = _session()
    try:
        _src, out, rows = _import(s, "paloalto", [
            _rfc5424("pa-01", "pan", PAN_TRAFFIC),
            _rfc5424("pa-01", "pan", PAN_THREAT),
        ])
        assert out["parsed"] == 2 and len(rows) == 2, out
        row = _by_key(rows, "192.168.1.5", "8.8.8.8", 443, "allow")
        assert row.extra["pan_rule"] == "allow-out"
        assert row.extra["pan_bytes"] == 12345
        row = _by_key(rows, "192.168.1.9", "203.0.113.7", 80, "reset-both")
        assert row.extra["pan_threat_name"] == "Test-Threat-Name"
    finally:
        s.close()


# -------------------------------------------------------------- FortiGate

def test_fortigate_accept_deny(db):
    from backend.app.services.syslog_ingest import parse_fortigate
    ok = parse_fortigate(FORTIGATE_ACCEPT)
    assert ok is not None and ok["action"] == "accept"
    assert ok["src_ip"] == "192.168.1.5"
    assert ok["dst_ip"] == "8.8.8.8" and ok["dst_port"] == 443
    assert ok["protocol"] == "tcp"  # proto=6 maps to tcp
    assert ok["extra"]["fortigate_policy_id"] == "1"
    assert ok["extra"]["fortigate_policy"] == "Allow-Out"
    assert ok["extra"]["fortigate_service"] == "HTTPS"
    assert ok["extra"]["fortigate_bytes"] == 12345  # sent+rcvd
    deny = parse_fortigate(FORTIGATE_DENY)
    assert deny is not None and deny["action"] == "deny"
    assert deny["src_ip"] == "192.168.1.9"
    assert deny["dst_ip"] == "203.0.113.7" and deny["dst_port"] == 23
    assert deny["extra"]["fortigate_policy"] == "Deny-Telnet"
    assert parse_fortigate("date=2026-12-01 time=12:00:01") is None
    assert parse_fortigate("srcip=not-an-ip dstip=8.8.8.8") is None
    assert parse_fortigate("") is None
    s = _session()
    try:
        _src, out, rows = _import(s, "fortigate", [
            _rfc5424("fg-01", "fortigate", FORTIGATE_ACCEPT),
            _rfc5424("fg-01", "fortigate", FORTIGATE_DENY),
        ])
        assert out["parsed"] == 2 and len(rows) == 2, out
        row = _by_key(rows, "192.168.1.5", "8.8.8.8", 443, "accept")
        assert row.extra["fortigate_policy"] == "Allow-Out"
        assert row.extra["fortigate_bytes"] == 12345
        row = _by_key(rows, "192.168.1.9", "203.0.113.7", 23, "deny")
        assert row.extra["fortigate_policy_id"] == "2"
    finally:
        s.close()


# --------------------------------------------------------------- Juniper

def test_juniper_create_close_deny(db):
    from backend.app.services.syslog_ingest import parse_juniper
    create = parse_juniper(JUNIPER_CREATE_KV)
    assert create is not None and create["action"] == "create"
    assert create["src_ip"] == "192.168.1.5"
    assert create["dst_ip"] == "8.8.8.8" and create["dst_port"] == 443
    assert create["extra"]["juniper_service"] == "junos-https"
    assert create["extra"]["juniper_policy"] == "allow-out"
    assert create["extra"]["juniper_user"] == "mo"
    assert create["extra"]["juniper_bytes"] == 12345
    deny = parse_juniper(JUNIPER_DENY_ARROW)
    assert deny is not None and deny["action"] == "deny"
    assert deny["src_ip"] == "192.168.1.9"
    assert deny["dst_ip"] == "203.0.113.7" and deny["dst_port"] == 23
    assert deny["extra"]["juniper_service"] == "junos-telnet"
    assert deny["extra"]["juniper_policy"] == "Deny-Telnet"
    close = parse_juniper(JUNIPER_CLOSE_ARROW)
    assert close is not None and close["action"] == "close"
    assert close["extra"]["juniper_service"] == "junos-https"
    assert close["extra"]["juniper_policy"] == "allow-out"
    # Dst port from service-name where it carries one, else None.
    ported = parse_juniper(JUNIPER_CREATE_SERVICE_PORT)
    assert ported is not None and ported["dst_port"] == 8443
    assert create["dst_port"] == 443  # from destination-port key
    plain = parse_juniper(
        "RT_FLOW_SESSION_CREATE: session created source-address "
        "192.168.1.5 destination-address 8.8.8.8 service-name "
        "junos-https policy-name allow-out")
    assert plain is not None and plain["dst_port"] is None
    # Not an RT_FLOW line, or no usable IP pair: None.
    assert parse_juniper("some other juniper log line") is None
    assert parse_juniper("RT_FLOW_SESSION_CREATE: session created") is None
    assert parse_juniper("") is None
    s = _session()
    try:
        _src, out, rows = _import(s, "juniper", [
            _rfc5424("srx-01", "RT_FLOW", JUNIPER_CREATE_KV),
            _rfc5424("srx-01", "RT_FLOW", JUNIPER_DENY_ARROW),
            _rfc5424("srx-01", "RT_FLOW", JUNIPER_CLOSE_ARROW),
        ])
        assert out["parsed"] == 3 and len(rows) == 3, out
        row = _by_key(rows, "192.168.1.5", "8.8.8.8", 443, "create")
        assert row.extra["juniper_service"] == "junos-https"
        assert row.extra["juniper_user"] == "mo"
        row = _by_key(rows, "192.168.1.9", "203.0.113.7", 23, "deny")
        assert row.extra["juniper_policy"] == "Deny-Telnet"
        row = _by_key(rows, "192.168.1.5", "8.8.8.8", 443, "close")
        assert row.extra["juniper_service"] == "junos-https"
    finally:
        s.close()


# ---------------------------------------------------------------- Meraki

def test_meraki_flows_and_events(db):
    from backend.app.services.syslog_ingest import parse_meraki
    flows = parse_meraki(MERAKI_FLOWS)
    assert flows is not None and flows["action"] == "allow"
    assert flows["src_ip"] == "192.168.1.5"
    assert flows["dst_ip"] == "8.8.8.8" and flows["dst_port"] == 443
    assert flows["protocol"] == "tcp"
    assert flows["extra"]["meraki_serial"] == "Q2XX-XXXX-XXXX"
    event = parse_meraki(MERAKI_EVENT)
    assert event is not None and event["action"] == "associate"
    assert event["src_ip"] == "192.168.1.5"
    assert event["extra"]["meraki_user"] == "mo"
    assert event["extra"]["meraki_ssid"] == "Corp-WiFi"
    # Event line with neither user nor IP is not parsed.
    assert parse_meraki(
        "Q2XX-XXXX-XXXX events 802.1X authentication failed for "
        "client AA:BB:CC:DD:EE:FF") is None
    assert parse_meraki("flows src=bad dst=bad") is None
    assert parse_meraki("some unrelated line") is None
    assert parse_meraki("") is None
    s = _session()
    try:
        _src, out, rows = _import(s, "meraki", [
            _rfc5424("meraki-01", "meraki", MERAKI_FLOWS),
            _rfc5424("meraki-01", "meraki", MERAKI_EVENT),
        ])
        assert out["parsed"] == 2 and len(rows) == 2, out
        row = _by_key(rows, "192.168.1.5", "8.8.8.8", 443, "allow")
        assert row.extra["meraki_serial"] == "Q2XX-XXXX-XXXX"
        row = _by_key(rows, "192.168.1.5", None, None, "associate")
        assert row.extra["meraki_user"] == "mo"
        assert row.extra["meraki_ssid"] == "Corp-WiFi"
    finally:
        s.close()


# ------------------------------------------------- Sophos (keyvalue) + CEF

def test_sophos_keyvalue_and_cef_first(db):
    from backend.app.services.syslog_ingest import (
        parse_keyvalue, parse_parsed_line, parse_syslog_line)
    ok = parse_keyvalue(SOPHOS_ACCEPT)
    assert ok is not None and ok["action"] == "accept"
    assert ok["src_ip"] == "192.168.1.5"
    assert ok["dst_ip"] == "8.8.8.8" and ok["dst_port"] == 443
    assert ok["protocol"] == "tcp"
    assert ok["extra"]["keyvalue_rule"] == "1"
    assert ok["extra"]["keyvalue_user"] == "mo"
    drop = parse_keyvalue(SOPHOS_DROP)
    assert drop is not None and drop["action"] == "drop"
    assert drop["extra"]["keyvalue_rule"] == "2"
    # Both key spellings map: CEF-style src/dpt/act too.
    cef_style = parse_keyvalue(
        "src=192.168.1.5 dst=8.8.8.8 dpt=53 proto=udp act=allow")
    assert cef_style is not None and cef_style["dst_port"] == 53
    assert parse_keyvalue("garbage no equals here") is None
    assert parse_keyvalue("src_ip=not-an-ip") is None
    assert parse_keyvalue("") is None
    # Under a sophos source a CEF line still parses via CEF first.
    cef_env = parse_syslog_line(
        "CEF:0|Vendor|Product|1.0|100|Test|5|src=192.168.1.5 "
        "dst=8.8.8.8 dpt=53 proto=udp act=allow")
    parsed = parse_parsed_line(cef_env, "sophos")
    assert parsed is not None and parsed["kind"] == "cef"
    assert parsed["dst_port"] == 53
    s = _session()
    try:
        _src, out, rows = _import(s, "sophos", [
            _rfc5424("sophos-01", "sophos", SOPHOS_ACCEPT),
            _rfc5424("sophos-01", "sophos", SOPHOS_DROP),
        ])
        assert out["parsed"] == 2 and len(rows) == 2, out
        row = _by_key(rows, "192.168.1.5", "8.8.8.8", 443, "accept")
        assert row.extra["keyvalue_rule"] == "1"
        assert row.extra["keyvalue_user"] == "mo"
        row = _by_key(rows, "192.168.1.9", "203.0.113.7", 23, "drop")
        assert row.extra["keyvalue_rule"] == "2"
    finally:
        s.close()


# -------------------------------------------- Check Point (CEF reuse, no
# new function: parse_cef_extensions is the parser for this kind)

def test_checkpoint_cef_reuse(db):
    from backend.app.services.syslog_ingest import (
        parse_parsed_line, parse_syslog_line)
    env = parse_syslog_line(CHECKPOINT_CEF)
    assert env is not None and env["envelope"] == "cef"
    parsed = parse_parsed_line(env, "checkpoint")
    assert parsed is not None and parsed["kind"] == "cef"
    assert parsed["src_ip"] == "192.168.1.5"
    assert parsed["dst_ip"] == "8.8.8.8" and parsed["dst_port"] == 443
    assert parsed["protocol"] == "tcp"
    assert parsed["action"] == "Accept"
    s = _session()
    try:
        _src, out, rows = _import(s, "checkpoint", [CHECKPOINT_CEF])
        assert out["parsed"] == 1 and len(rows) == 1, out
        row = rows[0]
        assert row.src_ip == "192.168.1.5"
        assert row.dst_ip == "8.8.8.8" and row.dst_port == 443
        assert row.action == "Accept" and row.protocol == "tcp"
    finally:
        s.close()


# ------------------------------------------------------------- fall-through

def test_fallthrough_fortigate_line_under_paloalto_source(db):
    """A FortiGate line fed to a Palo Alto source still parses, via
    the fall-through tail — parsers are tried in order, not by kind
    alone (brief §7 pass 1 item 9)."""
    s = _session()
    try:
        _src, out, rows = _import(s, "paloalto", [
            _rfc5424("fg-01", "fortigate", FORTIGATE_ACCEPT)])
        assert out["parsed"] == 1 and len(rows) == 1, out
        row = rows[0]
        assert row.src_ip == "192.168.1.5"
        assert row.dst_ip == "8.8.8.8" and row.dst_port == 443
        assert row.action == "accept" and row.protocol == "tcp"
        assert row.extra["fortigate_policy"] == "Allow-Out"
        assert row.extra["fortigate_policy_id"] == "1"
    finally:
        s.close()


def test_fallthrough_asa_line_under_fortigate_source(db):
    """Second cross-vendor pair: an ASA line fed to a FortiGate
    source still parses via fall-through."""
    s = _session()
    try:
        _src, out, rows = _import(s, "fortigate", [
            _rfc5424("asa-01", "asa", ASA_BUILT)])
        assert out["parsed"] == 1 and len(rows) == 1, out
        row = rows[0]
        assert row.src_ip == "192.168.1.5"
        assert row.dst_ip == "8.8.8.8" and row.dst_port == 443
        assert row.action == "built"
        assert row.extra["asa_connection_id"] == "12345"
    finally:
        s.close()


# ------------------------------------------------------------ never raises

_GARBAGE_LINES = [
    "", "   ", "garbage with no structure", "%SEC-6-", "%ASA-4-",
    "%ASA-6-999999:", "date= time=", "srcip=not-an-ip dstip=also-bad",
    "flows src=bad dst=bad", "RT_FLOW_SESSION_CREATE:",
    "CEF:0|Only|Two", "{not json", None,
]

_NEW_PARSERS = []
try:
    from backend.app.services.syslog_ingest import (
        parse_cisco_asa as _asa, parse_cisco_ios as _ios,
        parse_fortigate as _fg, parse_juniper as _jun,
        parse_keyvalue as _kv, parse_meraki as _mer,
        parse_paloalto as _pan)
    _NEW_PARSERS = [
        ("cisco_ios", _ios), ("cisco_asa", _asa), ("paloalto", _pan),
        ("fortigate", _fg), ("juniper", _jun), ("meraki", _mer),
        ("keyvalue", _kv),
    ]
except ImportError:  # pragma: no cover - parsers exist in the tree
    pass


@pytest.mark.parametrize("name,parser", _NEW_PARSERS,
                         ids=[n for n, _ in _NEW_PARSERS])
@pytest.mark.parametrize("line", _GARBAGE_LINES)
def test_new_parsers_never_raise(name, parser, line):
    assert parser(line) is None, (name, line)


# --------------------------------------- generic envelope kinds (wave 2)

def test_generic_envelope_kinds_collect(db):
    """Aruba / VMware / Windows / Linux have no dedicated parser in
    v1 (§3.2): a plain line under each kind still collects — the
    rollup is keyed on the sender IP, parsed=None path, no error."""
    plain = {
        "aruba": _rfc5424(
            "aruba-01", "authmgr",
            "User mo authenticated via 802.1X on AP AP-01 ssid Corp-WiFi"),
        "vmware": _rfc5424(
            "esxi-01", "hostd",
            "User mo logged in from 192.168.1.5"),
        "windows": (
            '{"timestamp": "2026-12-01T12:00:00Z", "host": "win-01", '
            '"app": "nxlog", "message": "EventID 4625 logon failure '
            'user mo workstation WIN-01", "EventID": 4625, '
            '"Channel": "Security", "user": "mo"}'),
        "linux": (
            "<134>Dec  1 12:00:01 linux-01 sshd[1234]: Failed password "
            "for mo from 192.168.1.5 port 54321 ssh2"),
    }
    s = _session()
    try:
        for kind, line in plain.items():
            src, out, rows = _import(s, kind, [line])
            assert out["parsed"] == 1 and out["parse_failures"] == 0, (kind, out)
            assert len(rows) == 1, (kind, rows)
            row = rows[0]
            assert row.src_ip == src.host, (kind, row.src_ip, src.host)
            assert row.dst_ip is None and row.action is None, kind
    finally:
        s.close()
