"""WHOIS IP + DNS info (1.17.9, whois-dns-info-brief.md §8).

Unit tests first: RDAP parsing (canned ARIN + Verisign objects),
bootstrap selection, classify_ip gating, DNS rdata parsing for all
seven types (canned wire-format responses, incl. compression pointers
and a multi-string TXT), the isPublicIp() frontend-mirror parity test
(runs the real TS function under node), cache TTL behaviour, and the
rate limiter. Endpoint tests use the TestClient with stubbed
upstreams — no real network in this file.

No DB, no Docker for the unit half; the endpoint half uses the
shared conftest fixtures (SQLite file DB, rate limits disabled by
default — the rate-limit test re-enables them itself, last).
"""
from __future__ import annotations

import json
import os
import random
import re
import socket
import struct
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]

# --- Canned RDAP fixtures (stable shapes, real-world values) -----------

ARIN_8888 = {
    "objectClassName": "ip network",
    "handle": "NET-8-8-8-0-1",
    "startAddress": "8.8.8.0",
    "endAddress": "8.8.8.255",
    "ipVersion": "v4",
    "name": "GOOGLE",
    "type": "ALLOCATED",
    "country": "US",
    "cidr0_cidrs": [{"v4prefix": "8.8.8.0", "length": 24}],
    "entities": [
        {"objectClassName": "entity", "handle": "GOGL",
         "roles": ["registrant"],
         "vcardArray": ["vcard", [["version", {}, "text", "4.0"],
                                  ["fn", {}, "text", "Google LLC"],
                                  ["kind", {}, "text", "org"]]]},
        {"objectClassName": "entity", "handle": "ABUSE",
         "roles": ["abuse"],
         "vcardArray": ["vcard", [["version", {}, "text", "4.0"],
                                  ["fn", {}, "text", "Google LLC"],
                                  ["email", {}, "text", "abuse@google.com"]]]},
    ],
    "events": [
        {"eventAction": "registration", "eventDate": "2014-03-14T00:00:00Z"},
        {"eventAction": "last changed", "eventDate": "2024-01-01T00:00:00Z"},
    ],
    "remarks": [{"description": ["Google Public DNS"]}],
}

VERISIGN_GOOGLE_COM = {
    "objectClassName": "domain",
    "ldhName": "google.com",
    "entities": [
        {"roles": ["registrar"],
         "vcardArray": ["vcard", [["fn", {}, "text", "MarkMonitor Inc."],
                                  ["email", {}, "text",
                                   "abusecomplaints@markmonitor.com"]]],
         "publicIds": [{"type": "IANA Registrar ID", "identifier": "292"}]},
        {"roles": ["registrant"],
         "vcardArray": ["vcard", [["fn", {}, "text",
                                   "REDACTED FOR PRIVACY"]]],
         "redacted": True},
        {"roles": ["abuse"],
         "vcardArray": ["vcard", [["fn", {}, "text", "MarkMonitor Inc."],
                                  ["email", {}, "text",
                                   "abusecomplaints@markmonitor.com"]]]},
    ],
    "status": ["clientDeleteProhibited", "clientTransferProhibited",
               "clientUpdateProhibited"],
    "events": [
        {"eventAction": "registration", "eventDate": "1997-09-15T04:00:00Z"},
        {"eventAction": "expiration", "eventDate": "2028-09-14T04:00:00Z"},
        {"eventAction": "last changed", "eventDate": "2019-09-09T15:39:04Z"},
    ],
    "nameservers": [{"ldhName": "ns1.google.com"},
                    {"ldhName": "ns2.google.com"},
                    {"ldhName": "ns3.google.com"},
                    {"ldhName": "ns4.google.com"}],
    "secureDNS": {"delegationSigned": True},
}

BOOTSTRAP_IPV4 = {"services": [
    [["8.8.8.0/24"], ["https://rdap.example.net/"]],
    [["8.0.0.0/8"], ["https://rdap.arin.net/"]],
    [["1.0.0.0/8"], ["https://rdap.apnic.net/"]],
]}
BOOTSTRAP_DNS = {"services": [
    [["com"], ["https://rdap.verisign.com/"]],
    [["net"], ["https://rdap.verisign.net/"]],
    [["uk"], ["https://rdap.nominet.uk/"]],
]}


def _fake_http_get(url, timeout=5.0):
    """Stub for intel._http_get_json: bootstrap files + the two canned
    RDAP objects. Anything else is a failure (the test never asks for
    it). Returns (payload, final_url)."""
    if url.endswith("/rdap/ipv4.json"):
        return BOOTSTRAP_IPV4, url
    if url.endswith("/rdap/ipv6.json"):
        return {"services": [[["2001:4860::/32"],
                              ["https://rdap.arin.net/"]]]}, url
    if url.endswith("/rdap/dns.json"):
        return BOOTSTRAP_DNS, url
    if "/ip/8.8.8.8" in url or "/ip/8.8.8.0" in url:
        return ARIN_8888, "https://rdap.arin.net/registry/ip/8.8.8.8"
    if "/ip/1.1.1.1" in url:
        payload = dict(ARIN_8888)
        payload.update({
            "handle": "NET-1-1-1-0-1", "startAddress": "1.1.1.0",
            "endAddress": "1.1.1.255", "name": "CLOUDFLARE",
            "country": "AU",
            "cidr0_cidrs": [{"v4prefix": "1.1.1.0", "length": 24}],
            "entities": [
                {"roles": ["registrant"],
                 "vcardArray": ["vcard", [["fn", {}, "text",
                                           "Cloudflare, Inc."]]]},
            ],
            "events": [{"eventAction": "registration",
                        "eventDate": "2010-08-10T00:00:00Z"}],
            "remarks": [],
        })
        return payload, "https://rdap.apnic.net/registry/ip/1.1.1.1"
    if "/domain/google.com" in url:
        return VERISIGN_GOOGLE_COM, \
            "https://rdap.verisign.com/com/v1/domain/google.com"
    raise RuntimeError(f"unexpected upstream URL in test: {url}")


def _fake_dns_query(name, qtype, timeout=2.0):
    """Stub for the (name, qtype) DNS callable: Team Cymru ASN TXT +
    PTR for 8.8.8.8 / 1.1.1.1. Anything else is an empty answer."""
    if qtype == 16 and name == "8.8.8.8.origin.asn.cymru.com":
        return ([{"value": "15169 | 8.8.8.0/24 | US | arin | 2000-03-30",
                  "ttl": 300}], 0)
    if qtype == 16 and name == "1.1.1.1.origin.asn.cymru.com":
        return ([{"value": "13335 | 1.1.1.0/24 | US | apnic | 2010-07-14",
                  "ttl": 300}], 0)
    if qtype == 12 and name == "8.8.8.8.in-addr.arpa":
        return ([{"value": "dns.google", "ttl": 300}], 0)
    if qtype == 12 and name == "1.1.1.1.in-addr.arpa":
        return ([{"value": "one.one.one.one", "ttl": 300}], 0)
    return ([], 0)


@pytest.fixture()
def intel_cache(tmp_path, monkeypatch):
    """A fresh intel cache file per test (never the real reports dir)."""
    path = tmp_path / "intel_cache.json"
    monkeypatch.setenv("INTEL_CACHE_PATH", str(path))
    return path


def _stub_asn_ptr(monkeypatch):
    """Monkeypatch the ASN + PTR helpers to use the fake DNS table."""
    from backend.app.services import intel

    def _asn(ip, **kw):
        name = intel._cymru_name(ip)
        if name is None:
            return None
        records, _rc = _fake_dns_query(name, 16)
        if not records:
            return None
        fields = [f.strip() for f in str(records[0]["value"]).split("|")]
        return {"number": int(fields[0]), "org": None,
                "country": fields[2] if len(fields) > 2 else None,
                "prefix": fields[1] if len(fields) > 1 else None,
                "allocated": fields[4] if len(fields) > 4 else None,
                "source": "Team Cymru"}

    def _ptr(ip, **kw):
        name = intel._ptr_name(ip)
        if name is None:
            return []
        records, _rc = _fake_dns_query(name, 12)
        return [str(r["value"]).rstrip(".") for r in records]

    monkeypatch.setattr(intel, "team_cymru_asn", _asn)
    monkeypatch.setattr(intel, "ptr_for_ip", _ptr)
    monkeypatch.setattr(intel, "_http_get_json", _fake_http_get)


# --- RDAP parsing -----------------------------------------------------------

def test_parse_rdap_ip_arin():
    from backend.app.services import intel
    parsed = intel._parse_rdap_ip(
        ARIN_8888, "https://rdap.arin.net/registry/ip/8.8.8.8")
    assert parsed["network"]["start_address"] == "8.8.8.0"
    assert parsed["network"]["end_address"] == "8.8.8.255"
    assert parsed["network"]["cidr"] == "8.8.8.0/24"
    assert parsed["network"]["name"] == "GOOGLE"
    assert parsed["network"]["type"] == "ALLOCATED"
    assert parsed["network"]["country"] == "US"
    assert parsed["org"] == "Google LLC"
    assert parsed["abuse"] == {"name": "Google LLC",
                               "email": "abuse@google.com"}
    assert {"action": "registration",
            "date": "2014-03-14T00:00:00Z"} in parsed["events"]
    assert parsed["remarks"] == ["Google Public DNS"]
    assert parsed["source_url"] == \
        "https://rdap.arin.net/registry/ip/8.8.8.8"


def test_parse_rdap_domain_verisign_redacted():
    from backend.app.services import intel
    parsed = intel._parse_rdap_domain(
        VERISIGN_GOOGLE_COM,
        "https://rdap.verisign.com/com/v1/domain/google.com")
    assert parsed["domain"] == "google.com"
    assert parsed["registrar"]["name"] == "MarkMonitor Inc."
    assert parsed["registrar"]["iana_id"] == "292"
    assert parsed["status"] == ["clientDeleteProhibited",
                                "clientTransferProhibited",
                                "clientUpdateProhibited"]
    assert parsed["nameservers"] == ["ns1.google.com", "ns2.google.com",
                                     "ns3.google.com", "ns4.google.com"]
    assert parsed["dnssec"] == "Signed"
    # The registrant is redacted: the panel must say so, never invent.
    assert parsed["registrant"]["redacted"] is True
    assert parsed["registrant"]["name"] is None
    assert parsed["abuse"]["email"] == "abusecomplaints@markmonitor.com"
    assert {"action": "registration",
            "date": "1997-09-15T04:00:00Z"} in parsed["events"]


def test_bootstrap_selection_longest_prefix_and_tld():
    from backend.app.services import intel
    # Longest prefix wins: 8.8.8.8 matches /8 and /24 — the /24 wins.
    assert intel._select_rdap_server(BOOTSTRAP_IPV4, ip="8.8.8.8") == \
        "https://rdap.example.net/"
    assert intel._select_rdap_server(BOOTSTRAP_IPV4, ip="1.1.1.1") == \
        "https://rdap.apnic.net/"
    assert intel._select_rdap_server(BOOTSTRAP_IPV4, ip="9.9.9.9") is None
    assert intel._select_rdap_server(BOOTSTRAP_DNS,
                                     domain="google.com") == \
        "https://rdap.verisign.com/"
    assert intel._select_rdap_server(BOOTSTRAP_DNS,
                                     domain="example.net") == \
        "https://rdap.verisign.net/"
    assert intel._select_rdap_server(BOOTSTRAP_DNS,
                                     domain="example.invalid") is None


# --- Classification gating --------------------------------------------------

@pytest.mark.parametrize("ip,label", [
    ("192.168.1.18", "private"),
    ("10.0.0.1", "private"),
    ("172.16.0.1", "private"),
    ("100.64.0.1", "CGNAT"),
    ("127.0.0.1", "loopback"),
    ("169.254.1.1", "link-local"),
    ("224.0.0.1", "multicast"),
    ("240.0.0.1", "reserved"),
    ("203.0.113.1", "reserved"),
])
def test_private_ip_refused_exact_wording(ip, label, intel_cache):
    from backend.app.services import intel
    with pytest.raises(ValueError) as exc:
        intel.lookup_whois(ip=ip)
    assert str(exc.value) == (
        f"{ip} is a {label} address — WHOIS only covers public addresses, "
        "and no registration data exists for private ranges.")


def test_public_ip_allowed_full_envelope(intel_cache, monkeypatch):
    from backend.app.services import intel
    _stub_asn_ptr(monkeypatch)
    out = intel.lookup_whois(ip="8.8.8.8")
    assert out["status"] == "ok" and out["kind"] == "ip"
    assert out["target"] == "8.8.8.8" and out["cached"] is False
    assert out["rir"] == "ARIN"
    assert out["org"] == "Google LLC"
    assert out["network"]["start_address"] == "8.8.8.0"
    assert out["network"]["end_address"] == "8.8.8.255"
    assert out["asn"]["number"] == 15169
    assert out["asn"]["source"] == "Team Cymru"
    assert out["abuse"]["email"] == "abuse@google.com"
    assert out["ptr"] == ["dns.google"]
    assert out["source_url"] == "https://rdap.arin.net/registry/ip/8.8.8.8"
    assert out["fallback"] is False
    # Second call is a cache hit — no second upstream request.
    out2 = intel.lookup_whois(ip="8.8.8.8")
    assert out2["cached"] is True
    assert out2["fetched_at"] == out["fetched_at"]


def test_domain_full_envelope(intel_cache, monkeypatch):
    from backend.app.services import intel
    _stub_asn_ptr(monkeypatch)
    out = intel.lookup_whois(domain="google.com")
    assert out["status"] == "ok" and out["kind"] == "domain"
    assert out["registrar"]["name"] == "MarkMonitor Inc."
    assert out["registrar"]["iana_id"] == "292"
    assert out["domain_status"] == ["clientDeleteProhibited",
                                    "clientTransferProhibited",
                                    "clientUpdateProhibited"]
    assert out["nameservers"] == ["ns1.google.com", "ns2.google.com",
                                  "ns3.google.com", "ns4.google.com"]
    assert out["dnssec"] == "Signed"
    assert out["fallback"] is False


def test_range_envelope_one_covering_network(intel_cache, monkeypatch):
    from backend.app.services import intel
    _stub_asn_ptr(monkeypatch)
    out = intel.lookup_whois(range_="8.8.8.0/24", http_get=_fake_http_get)
    assert out["status"] == "ok" and out["kind"] == "range"
    assert len(out["networks"]) == 1
    assert out["networks"][0]["network"]["start_address"] == "8.8.8.0"


def test_range_too_wide_refused(intel_cache):
    from backend.app.services import intel
    # 8.8.8.0–8.8.11.255 would be ONE network (/22) and is allowed —
    # the cap counts covering networks, so the ragged range below
    # (18 networks) is the one that is too wide.
    with pytest.raises(ValueError) as exc:
        intel.lookup_whois(range_="8.8.8.1-8.8.11.254")
    assert str(exc.value) == intel.MSG_RANGE_TOO_WIDE


def test_upstream_failure_is_unavailable_not_500(intel_cache, monkeypatch):
    from backend.app.services import intel

    def _boom(url, timeout=5.0):
        raise RuntimeError("registry down")

    monkeypatch.setattr(intel, "_http_get_json", _boom)
    out = intel.lookup_whois(ip="8.8.8.8")
    assert out["status"] == "unavailable"
    assert out["reason"] == intel.MSG_UNAVAILABLE
    assert out["network"] is None and out["org"] is None
    # The failure is cached 1 h: a second call does not re-query.
    out2 = intel.lookup_whois(ip="8.8.8.8")
    assert out2["status"] == "unavailable"


def test_whois43_fallback_when_no_rdap_server(intel_cache, monkeypatch):
    from backend.app.services import intel

    def _http(url, timeout=5.0):
        if url.endswith("/rdap/dns.json"):
            return {"services": []}, url  # no RDAP server for .example
        raise RuntimeError("no rdap")

    def _tcp43(server, query):
        if server == "whois.iana.org":
            return "domain: EXAMPLE\nwhois: whois.example-registry.example\n"
        return ("Domain Name: EXAMPLE.EXAMPLE\nRegistrar: Example Registry\n"
                "Creation Date: 2000-01-01T00:00:00Z\n"
                "Registry Expiry Date: 2030-01-01T00:00:00Z\n"
                "Name Server: NS1.EXAMPLE.EXAMPLE\n")

    monkeypatch.setattr(intel, "_http_get_json", _http)
    monkeypatch.setattr(intel, "_whois_tcp43_query", _tcp43)
    out = intel.lookup_whois(domain="example.example")
    assert out["status"] == "ok" and out["fallback"] is True
    assert out["registrar"]["name"] == "Example Registry"
    assert out["nameservers"] == ["ns1.example.example"]
    assert out["source_note"] == intel.MSG_FALLBACK_SOURCE


# --- DNS wire-format parsing (canned responses, fake socket) ---------------

def _wire_response(name, qtype, answers, rcode=0):
    """A minimal DNS response message: question echoed, answers with a
    compression pointer (0x0c) to the question name where asked."""
    q = b"".join(bytes([len(p)]) + p.encode("ascii")
                 for p in name.rstrip(".").split(".")) + b"\x00"
    q += struct.pack(">HH", qtype, 1)
    hdr = struct.pack(">HHHHHH", 0x1234, 0x8180 | rcode, 1,
                      len(answers), 0, 0)
    body = b""
    for rtype, ttl, rdata in answers:
        body += b"\xc0\x0c" + struct.pack(">HHIH", rtype, 1, ttl,
                                         len(rdata)) + rdata
    return hdr + q + body


@pytest.fixture()
def fake_dns_socket(monkeypatch):
    """Patch scope's UDP socket + txid so _dns_query_records reads
    canned messages. Returns a dict to load messages into."""
    import backend.app.services.scope as scope_mod
    msgs = {}

    class FakeSock:
        def __init__(self, *a, **k):
            pass

        def settimeout(self, t):
            pass

        def sendto(self, q, addr):
            pass

        def recvfrom(self, n):
            return (msgs["cur"], ("1.1.1.1", 53))

        def close(self):
            pass

    monkeypatch.setattr(socket, "socket", FakeSock)
    monkeypatch.setattr(random, "randint", lambda a, b: 0x1234)
    return msgs


def test_dns_rdata_all_types(fake_dns_socket):
    import backend.app.services.scope as scope_mod
    msgs = fake_dns_socket
    # A + AAAA
    msgs["cur"] = _wire_response(
        "example.com", 1, [(1, 300, bytes([93, 184, 216, 34]))])
    recs, rc = scope_mod._dns_query_records("1.1.1.1", "example.com", 1)
    assert recs == [{"value": "93.184.216.34", "ttl": 300}] and rc == 0
    msgs["cur"] = _wire_response(
        "example.com", 28,
        [(28, 300, bytes.fromhex("2606" + "2800" * 6 + "0001"))])
    recs, _rc = scope_mod._dns_query_records("1.1.1.1", "example.com", 28)
    assert recs[0]["value"] == "2606:2800:2800:2800:2800:2800:2800:1"
    # MX with a compression pointer to the question name.
    msgs["cur"] = _wire_response(
        "example.com", 15,
        [(15, 300, struct.pack(">H", 10) + b"\x04mail\xc0\x0c")])
    recs, _rc = scope_mod._dns_query_records("1.1.1.1", "example.com", 15)
    assert recs == [{"value": "10 mail.example.com", "preference": 10,
                     "exchange": "mail.example.com", "ttl": 300}]
    # NS
    msgs["cur"] = _wire_response(
        "example.com", 2, [(2, 300, b"\x03ns1\xc0\x0c")])
    recs, _rc = scope_mod._dns_query_records("1.1.1.1", "example.com", 2)
    assert recs == [{"value": "ns1.example.com", "ttl": 300}]
    # TXT, multi-string (joined into one value).
    msgs["cur"] = _wire_response(
        "example.com", 16, [(16, 60, b"\x07v=spf1 \x04-all")])
    recs, _rc = scope_mod._dns_query_records("1.1.1.1", "example.com", 16)
    assert recs == [{"value": "v=spf1 -all", "ttl": 60}]
    # CNAME
    msgs["cur"] = _wire_response(
        "example.com", 5, [(5, 300, b"\x05alias\xc0\x0c")])
    recs, _rc = scope_mod._dns_query_records("1.1.1.1", "example.com", 5)
    assert recs == [{"value": "alias.example.com", "ttl": 300}]
    # SOA: mname + rname + five uint32s, all seven fields labelled.
    soa = (b"\x02ns\xc0\x0c" + b"\x0ahostmaster\xc0\x0c"
           + struct.pack(">IIIII", 2026113001, 7200, 3600, 1209600, 3600))
    msgs["cur"] = _wire_response("example.com", 6, [(6, 300, soa)])
    recs, _rc = scope_mod._dns_query_records("1.1.1.1", "example.com", 6)
    assert recs == [{"mname": "ns.example.com",
                     "rname": "hostmaster.example.com",
                     "serial": 2026113001, "refresh": 7200, "retry": 3600,
                     "expire": 1209600, "minimum": 3600, "ttl": 300}]
    # PTR (full labels, no pointer — the honest encoding).
    msgs["cur"] = _wire_response(
        "8.8.8.8.in-addr.arpa", 12,
        [(12, 300, b"\x03dns\x06google\x00")])
    recs, _rc = scope_mod._dns_query_records(
        "1.1.1.1", "8.8.8.8.in-addr.arpa", 12)
    assert recs == [{"value": "dns.google", "ttl": 300}]
    # NXDOMAIN: rcode 3, no answers.
    msgs["cur"] = _wire_response("does-not-exist-12345.invalid", 1, [],
                                 rcode=3)
    recs, rc = scope_mod._dns_query_records(
        "1.1.1.1", "does-not-exist-12345.invalid", 1)
    assert recs == [] and rc == 3


def test_dns_truncated_udp_retries_over_tcp(fake_dns_socket, monkeypatch):
    """1.17.10: a truncated (TC) UDP reply is retried over TCP (RFC
    7766) instead of failing. google.com TXT has 17 records — the UDP
    answer does not fit in 512 bytes, so the server sets TC. The canned
    UDP reply carries TC with no answers; the canned TCP reply carries
    the full answer (length-prefixed, delivered in two recv chunks to
    exercise the exact-read loop)."""
    import backend.app.services.scope as scope_mod
    msgs = fake_dns_socket
    # TC UDP reply: take a normal wire response and set the TC bit.
    tc = bytearray(_wire_response("google.com", 16, []))
    tc[2:4] = struct.pack(">H", 0x8180 | 0x0200)
    msgs["cur"] = bytes(tc)
    full = _wire_response(
        "google.com", 16,
        [(16, 300, b"\x07v=spf1 \x04-all"),
         (16, 300, b"\x1cgoogle-site-verification=abc")])
    wire = struct.pack(">H", len(full)) + full
    chunks = [wire[:2], wire[2:2 + len(full) // 2], wire[2 + len(full) // 2:]]
    calls: list[tuple] = []

    class FakeTCP:
        def __init__(self, data):
            self._chunks = list(data)

        def sendall(self, data):
            pass

        def recv(self, n):
            return self._chunks.pop(0) if self._chunks else b""

        def close(self):
            pass

    def fake_create_connection(address, timeout=None):
        calls.append(address)
        return FakeTCP(chunks)

    monkeypatch.setattr(socket, "create_connection", fake_create_connection)
    recs, rc = scope_mod._dns_query_records("1.1.1.1", "google.com", 16)
    assert calls == [("1.1.1.1", 53)]
    assert rc == 0
    assert recs == [{"value": "v=spf1 -all", "ttl": 300},
                    {"value": "google-site-verification=abc", "ttl": 300}]


def test_dns_untuncated_udp_never_uses_tcp(fake_dns_socket, monkeypatch):
    """1.17.10: a complete UDP reply must not open a TCP connection —
    the fallback is TC-only, not a second query for every lookup."""
    import backend.app.services.scope as scope_mod
    msgs = fake_dns_socket

    def _no_tcp(address, timeout=None):
        raise AssertionError("TCP must not be used for a complete reply")

    monkeypatch.setattr(socket, "create_connection", _no_tcp)
    msgs["cur"] = _wire_response(
        "example.com", 16, [(16, 60, b"\x07v=spf1 \x04-all")])
    recs, rc = scope_mod._dns_query_records("1.1.1.1", "example.com", 16)
    assert recs == [{"value": "v=spf1 -all", "ttl": 60}] and rc == 0


def test_lookup_dns_records_parallel_and_nxdomain(monkeypatch):
    import backend.app.services.scope as scope_mod

    def _stub(server, name, qtype, timeout=2.0):
        table = {
            1: ([{"value": "93.184.216.34", "ttl": 300}], 0),
            28: ([], 0),
            15: ([{"value": "10 mail.example.com", "ttl": 300}], 0),
            2: ([{"value": "ns1.example.com", "ttl": 300}], 0),
            16: ([{"value": "v=spf1 -all", "ttl": 300}], 0),
            5: ([], 0),
            6: ([{"mname": "ns.example.com", "ttl": 300}], 0),
        }
        if name == "does-not-exist-12345.invalid":
            return [], 3
        if name == "slow.example.com" and qtype == 15:
            raise socket.timeout("timed out")
        return table[qtype]

    cfg = scope_mod.DNSConfig(dns_server="192.168.1.1")
    out = scope_mod.lookup_dns_records("example.com", cfg, query_fn=_stub)
    assert out["nxdomain"] is False
    assert out["dns_server"] == "192.168.1.1"
    assert out["records"]["A"] == [{"value": "93.184.216.34", "ttl": 300}]
    assert out["records"]["AAAA"] == []
    assert out["unavailable_types"] == []
    # NXDOMAIN: every list empty.
    out = scope_mod.lookup_dns_records("does-not-exist-12345.invalid", cfg,
                                       query_fn=_stub)
    assert out["nxdomain"] is True
    assert all(v == [] for v in out["records"].values())
    # A type that times out is None + listed — never "no records".
    out = scope_mod.lookup_dns_records("slow.example.com", cfg,
                                       query_fn=_stub)
    assert out["records"]["MX"] is None
    assert out["unavailable_types"] == ["MX"]
    assert out["records"]["A"] == [{"value": "93.184.216.34", "ttl": 300}]


def test_lookup_dns_envelope(intel_cache, monkeypatch):
    from backend.app.services import intel
    import backend.app.services.scope as scope_mod

    def _records(name, cfg):
        return {"records": {
            "A": [{"value": "93.184.216.34", "ttl": 300}],
            "AAAA": [], "MX": [{"value": "10 mail.example.com",
                                "ttl": 300}],
            "NS": [{"value": "ns1.example.com", "ttl": 300}],
            "TXT": [{"value": "v=spf1 -all", "ttl": 300}],
            "CNAME": [],
            "SOA": [{"mname": "ns.example.com",
                     "rname": "hostmaster.example.com",
                     "serial": 2026113001, "refresh": 7200, "retry": 3600,
                     "expire": 1209600, "minimum": 3600, "ttl": 300}],
        }, "unavailable_types": [], "nxdomain": False,
            "dns_server": "192.168.1.1"}

    monkeypatch.setattr(intel, "lookup_dns_records", _records)
    out = intel.lookup_dns("example.com")
    assert out["status"] == "ok" and out["cached"] is False
    assert out["resolved_ips"] == ["93.184.216.34"]
    assert out["records"]["SOA"][0]["serial"] == 2026113001
    out2 = intel.lookup_dns("example.com")
    assert out2["cached"] is True


def test_lookup_dns_nxdomain_and_lan_name(intel_cache, monkeypatch):
    from backend.app.services import intel

    def _records(name, cfg):
        if name == "does-not-exist-12345.invalid":
            return {"records": {t: [] for t in
                                ("A", "AAAA", "MX", "NS", "TXT", "CNAME",
                                 "SOA")},
                    "unavailable_types": [], "nxdomain": True,
                    "dns_server": "192.168.1.1"}
        return {"records": {
            "A": [{"value": "192.168.1.18", "ttl": 300}],
            "AAAA": [], "MX": [], "NS": [], "TXT": [], "CNAME": [],
            "SOA": []},
            "unavailable_types": [], "nxdomain": False,
            "dns_server": "192.168.1.1"}

    monkeypatch.setattr(intel, "lookup_dns_records", _records)
    out = intel.lookup_dns("does-not-exist-12345.invalid")
    assert out["status"] == "ok" and out["nxdomain"] is True
    assert all(v == [] for v in out["records"].values())
    out = intel.lookup_dns("homeassistant.corp.example")
    assert out["status"] == "ok" and out["nxdomain"] is False
    assert out["records"]["A"] == [{"value": "192.168.1.18", "ttl": 300}]
    assert out["resolved_ips"] == ["192.168.1.18"]
    # No RDAP request was made for the LAN name: no whois: key exists
    # in the cache file at all.
    cache = json.loads(Path(os.environ["INTEL_CACHE_PATH"]).read_text())
    assert not any(k.startswith("whois:") for k in cache)


# --- Endpoints (TestClient, stubbed upstreams) ----------------------------

def _stub_endpoints(monkeypatch):
    """Fake the upstreams at the service boundary for endpoint tests."""
    from backend.app.services import intel

    def _records(name, cfg):
        if name == "does-not-exist-12345.invalid":
            return {"records": {t: [] for t in
                                ("A", "AAAA", "MX", "NS", "TXT", "CNAME",
                                 "SOA")},
                    "unavailable_types": [], "nxdomain": True,
                    "dns_server": "192.168.1.1"}
        return {"records": {
            "A": [{"value": "93.184.216.34", "ttl": 300}],
            "AAAA": [{"value": "2606:2800:220:1:248:1893:25c8:1946",
                      "ttl": 300}],
            "MX": [{"value": "10 mail.example.com", "ttl": 300}],
            "NS": [{"value": "ns1.example.com", "ttl": 300}],
            "TXT": [{"value": "v=spf1 -all", "ttl": 300}],
            "CNAME": [],
            "SOA": [{"mname": "ns.example.com",
                     "rname": "hostmaster.example.com",
                     "serial": 2026113001, "refresh": 7200, "retry": 3600,
                     "expire": 1209600, "minimum": 3600, "ttl": 300}],
        }, "unavailable_types": [], "nxdomain": False,
            "dns_server": "192.168.1.1"}

    _stub_asn_ptr(monkeypatch)
    monkeypatch.setattr(intel, "lookup_dns_records", _records)


def _make_user(client, admin_headers, username, role):
    r = client.post("/api/v1/users", json={
        "username": username, "email": f"{username}@example.com",
        "password": "Str0ngPass!", "role": role}, headers=admin_headers)
    assert r.status_code == 201, r.text
    r = client.post("/api/v1/auth/login",
                    data={"username": username, "password": "Str0ngPass!"})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def test_endpoint_whois_ip_and_dns(client, auth_headers, intel_cache,
                                   monkeypatch):
    _stub_endpoints(monkeypatch)
    r = client.get("/api/v1/intel/whois?ip=8.8.8.8", headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["status"] == "ok" and body["rir"] == "ARIN"
    assert body["org"] == "Google LLC" and body["asn"]["number"] == 15169
    assert body["ptr"] == ["dns.google"]
    r = client.get("/api/v1/intel/dns?name=example.com",
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["status"] == "ok"
    assert body["records"]["A"] == [{"value": "93.184.216.34", "ttl": 300}]
    assert body["records"]["SOA"][0]["serial"] == 2026113001
    assert "93.184.216.34" in body["resolved_ips"]
    # Repeat whois: cache hit.
    r = client.get("/api/v1/intel/whois?ip=8.8.8.8", headers=auth_headers)
    assert r.json()["cached"] is True


def test_endpoint_private_and_param_errors(client, auth_headers, intel_cache,
                                           monkeypatch):
    _stub_endpoints(monkeypatch)
    r = client.get("/api/v1/intel/whois?ip=192.168.1.18",
                   headers=auth_headers)
    assert r.status_code == 400, r.text
    assert r.json()["detail"] == (
        "192.168.1.18 is a private address — WHOIS only covers public "
        "addresses, and no registration data exists for private ranges.")
    r = client.get("/api/v1/intel/whois?ip=127.0.0.1",
                   headers=auth_headers)
    assert r.status_code == 400, r.text
    assert "loopback address" in r.json()["detail"]
    r = client.get("/api/v1/intel/whois", headers=auth_headers)
    assert r.status_code == 400
    assert r.json()["detail"] == "Give exactly one of ip, domain or range."
    r = client.get("/api/v1/intel/whois?ip=8.8.8.8&domain=google.com",
                   headers=auth_headers)
    assert r.status_code == 400
    assert r.json()["detail"] == "Give exactly one of ip, domain or range."
    r = client.get("/api/v1/intel/dns", headers=auth_headers)
    assert r.status_code == 400
    r = client.get("/api/v1/intel/dns?name=does-not-exist-12345.invalid",
                   headers=auth_headers)
    assert r.status_code == 200
    assert r.json()["nxdomain"] is True


def test_endpoint_rbac_junior_ok_nokey_403(client, auth_headers, intel_cache,
                                           monkeypatch):
    _stub_endpoints(monkeypatch)
    junior = _make_user(client, auth_headers, "intel-junior", "junior")
    r = client.get("/api/v1/intel/whois?ip=8.8.8.8", headers=junior)
    assert r.status_code == 200, r.text
    # A role with no view key at all: 403 on both endpoints.
    r = client.post("/api/v1/roles", json={
        "name": "intel-nokeys", "permissions": []}, headers=auth_headers)
    assert r.status_code == 201, r.text
    nokeys = _make_user(client, auth_headers, "intel-nokeys-user",
                        "intel-nokeys")
    r = client.get("/api/v1/intel/whois?ip=8.8.8.8", headers=nokeys)
    assert r.status_code == 403, r.text
    r = client.get("/api/v1/intel/dns?name=example.com", headers=nokeys)
    assert r.status_code == 403, r.text
    # And unauthenticated: 401, not a leak of the shape.
    r = client.get("/api/v1/intel/whois?ip=8.8.8.8")
    assert r.status_code == 401


def test_endpoint_rate_limit_21st_is_429(client, auth_headers, intel_cache,
                                         monkeypatch):
    """The 20/minute per-endpoint limit (brief §4.7). conftest disables
    limits globally, so this test re-enables them and restores the
    flag afterwards. Runs last in the file (see the module note)."""
    from backend.app.ratelimit import limiter
    _stub_endpoints(monkeypatch)
    assert limiter.enabled is False  # conftest's default
    monkeypatch.setattr(limiter, "enabled", True)
    try:
        last = None
        for _ in range(21):
            last = client.get("/api/v1/intel/whois?ip=8.8.8.8",
                              headers=auth_headers)
        assert last.status_code == 429, last.text
    finally:
        monkeypatch.setattr(limiter, "enabled", False)


# --- isPublicIp() parity: run the real TS function under node --------------

_PARITY_ADDRESSES = [
    # (address, scope.py classify_ip)
    ("192.168.0.1", "private"), ("10.0.0.1", "private"),
    ("172.16.0.1", "private"), ("172.31.255.255", "private"),
    ("172.32.0.1", "public"), ("100.64.0.1", "cgnat"),
    ("127.0.0.1", "blocked"), ("169.254.1.1", "blocked"),
    ("224.0.0.1", "blocked"), ("240.0.0.1", "blocked"),
    ("0.0.0.0", "blocked"), ("203.0.113.1", "blocked"),
    ("198.51.100.1", "blocked"), ("192.0.2.1", "blocked"),
    ("198.18.0.1", "blocked"), ("8.8.8.8", "public"),
    ("1.1.1.1", "public"), ("::1", "blocked"),
    ("2001:db8::1", "blocked"), ("fe80::1", "blocked"),
    ("ff02::1", "blocked"), ("fc00::1", "private"),
    ("2001:4860:4860::8888", "public"),
    ("::ffff:192.168.0.1", "private"), ("::ffff:8.8.8.8", "public"),
]


def _extract_is_public_ip() -> str:
    """The isPublicIp function source from IntelLookup.tsx, with its
    TS signature annotations stripped so node can run it. The function
    body is written annotation-free on purpose (see the component).
    isPublicIp calls the file-local expandIpv6 helper, so both are
    extracted (brace-counted, not regexed — the bodies contain braces
    on their own lines)."""
    text = (ROOT / "frontend/src/components/IntelLookup.tsx").read_text(
        encoding="utf-8")

    def extract(start_marker: str, plain_sig: str) -> str:
        start = text.index(start_marker)
        depth = 0
        for i in range(text.index("{", start), len(text)):
            if text[i] == "{":
                depth += 1
            elif text[i] == "}":
                depth -= 1
                if depth == 0:
                    return text[start:i + 1].replace(start_marker, plain_sig)
        raise AssertionError(f"{start_marker} not found in IntelLookup.tsx")

    fn = extract("export function isPublicIp(ip: string): boolean {",
                 "function isPublicIp(ip) {")
    helper = extract("function expandIpv6(s: string): number[] | null {",
                     "function expandIpv6(s) {")
    return helper + "\n" + fn


def test_is_public_ip_matches_classify_ip():
    from backend.app.services.scope import classify_ip
    src = _extract_is_public_ip()
    driver = (
        src + "\n"
        "const addrs = JSON.parse(process.argv[1]);\n"
        "const out = {};\n"
        "for (const a of addrs) out[a] = isPublicIp(a);\n"
        "console.log(JSON.stringify(out));\n"
    )
    addrs = [a for a, _cls in _PARITY_ADDRESSES]
    proc = subprocess.run(
        ["node", "-e", driver, json.dumps(addrs)],
        capture_output=True, text=True, timeout=30)
    assert proc.returncode == 0, proc.stderr
    got = json.loads(proc.stdout)
    for addr, cls in _PARITY_ADDRESSES:
        assert classify_ip(addr) == cls, f"scope.py disagrees on {addr}"
        assert got[addr] is (cls == "public"), (
            f"isPublicIp({addr}) = {got[addr]}, scope says {cls}")


# --- File assertions: no migration, no new RBAC key, hooks present ---------

def test_migration_0041_and_config_drift_rbac_keys():
    # 1.28.0 moved the head to 0040 (0039 SSH collector + 0040
    # patch.view backfill); 1.29.0 moves it to 0041 (config drift:
    # 6 tables + 8 keys); 1.30.0 moves it to 0042 (RBAC backfill +
    # updates.manage); 1.30.1 moves it to 0043 (D3+D5: delete the
    # SSH host-keys store + the per-source rate cap, no RBAC
    # change) and to 0044 (D4 credential scopes, no RBAC change
    # either). 1.30.3 moves it to 0045 (Default executive
    # backfill, no RBAC change either). 1.30.5 moves it to 0046
    # (NetFlow: 4 tables + 2 keys, traffic.view/.manage).
    # 1.30.6 moves it to 0047 (traffic RBAC backfill — the 1.30.5
    # defect fix; no RBAC change, the keys were already
    # catalogued in 1.30.5). 1.30.11 moves it to 0048 (Master Scan:
    # 7 keys, 212 -> 219 grantable).
    # The current state is the 229-key grantable catalogue
    # (219 catalogued — masterscan.view is granted now that Master
    # Scan has landed).
    # (201 at 1.28.2 + 8 config.* + 1 updates.manage + 2 traffic.* + 7 masterscan.*;
    from backend.app.permissions import ALL_PERMISSIONS
    versions = sorted((ROOT / "backend/alembic/versions").glob("*.py"))
    heads = [p.name.split("_")[0] for p in versions]
    assert max(heads) == "0057", f"alembic head moved: {max(heads)}"
    # 1.17.12 added inventory.customise (127 -> 128); 1.18.0 adds
    # migration 0036 (8 syslog ingest tables) + 9 keys (128 -> 137);
    # 1.27.0 adds migration 0038 (Deep Discovery) + 56 keys (137 -> 193);
    # 1.28.0 adds migration 0039 (SSH collector) + 7 ssh keys (193 -> 200)
    # and the parallel matching-engine build adds patch.view (200 -> 201).
    # 1.29.0 adds migration 0041 (config drift) + 8 keys (201 -> 209).
    # 1.30.0 adds migration 0042 (RBAC backfill, no schema change) +
    # updates.manage (209 -> 210). 1.30.1 adds migration 0043
    # (D3+D5, no RBAC change — the catalogue stays 210) and
    # migration 0044 (D4, no RBAC change either). 1.30.3 adds
    # migration 0045 (Default executive backfill, no RBAC change
    # either). 1.30.5 adds migration 0046 (NetFlow: 4 tables) +
    # traffic.view/.manage (210 -> 212 grantable). 1.30.6 adds
    # migration 0047 (traffic RBAC backfill, no RBAC change —
    # the keys were already catalogued in 1.30.5). 1.30.11 adds
    # migration 0048 (Master Scan: 7 keys, 212 -> 219 grantable).
    assert len(ALL_PERMISSIONS) == 263
    assert "intel.view" not in ALL_PERMISSIONS
    main = (ROOT / "backend/app/main.py").read_text(encoding="utf-8")
    assert "intel.router" in main


def test_intel_lookup_component_and_hook_points():
    comp = ROOT / "frontend/src/components/IntelLookup.tsx"
    assert comp.exists()
    text = comp.read_text(encoding="utf-8")
    assert "IntelButton" in text and "IntelModal" in text
    assert "isPublicIp" in text
    assert "WHOIS / DNS" in text
    for rel in ("frontend/src/pages/engines/EnginePage.tsx",
                "frontend/src/pages/Inventory.tsx",
                "frontend/src/pages/HostDetail.tsx",
                "frontend/src/components/Findings.tsx",
                "frontend/src/pages/PortExplorer.tsx",
                "frontend/src/pages/ExternalExposure.tsx"):
        page = (ROOT / rel).read_text(encoding="utf-8")
        assert "IntelButton" in page, f"no IntelButton hook in {rel}"
    # ScanDetail has no per-host list (counts only) — its coverage is
    # the FindingsTable host column, not a separate hook (see PLAN.md).
    detail = (ROOT / "frontend/src/pages/ScanDetail.tsx").read_text(
        encoding="utf-8")
    assert "FindingsTable" in detail
    assert "hosts_discovered" in detail


def test_port_explorer_summary_limit_within_cap():
    """1.17.10: the "Summary by port" view fetched
    /ports/by-port?limit=500 but the endpoint caps limit at 100
    (le=100), so the summary — including the Host IPs cell the WHOIS
    hook lives in — 422d and never rendered. Every literal limit in
    the page must fit the cap; the summary URL is limit=100 (the
    grouped view passes limit as a variable, GROUP_LIMIT).
    1.22.0: the summary fetch is built with buildQuery (so the date
    range can ride along) instead of a literal URL string — the
    invariant pinned here is unchanged: limit <= 100 and
    hosts_limit <= 500."""
    page = (ROOT / "frontend/src/pages/PortExplorer.tsx").read_text(
        encoding="utf-8")
    # The summary fetch is the only literal by-port limit in the page
    # (the grouped view passes limit as a variable, GROUP_LIMIT; the
    # /devices?limit=500 lookup is a different endpoint with its own
    # cap). Pin the summary limit inside the endpoint's le=100 cap
    # and hosts_limit inside its le=500 cap.
    m = re.search(r"buildQuery\(\{ state: 'open', sort: 'hosts-desc', "
                  r"limit: (\d+), hosts_limit: (\d+)", page)
    assert m, "PortExplorer summary by-port buildQuery call not found"
    assert int(m.group(1)) <= 100, (
        f"PortExplorer summary limit={m.group(1)} exceeds the "
        "/ports/by-port cap of 100")
    assert int(m.group(2)) <= 500
    assert "limit: 100, hosts_limit: 500" in page
