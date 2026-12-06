"""Parser extensions for the traffic joins (1.30.5,
netflow-brief.md Rev. 2 §4.2/§4.3).

The brief relies on the Suricata/Unbound parsers carrying what the
traffic aggregator joins on — but the tree's parsers did NOT: the
EVE parser dropped app_proto and TLS SNI, and Unbound carried the
query name but no answer IP. These extensions are additive (extra
fields only, no key/field changes) so existing fixtures keep
passing. The rollup tests prove the join itself; these prove the
parse.
"""
import json

from backend.app.services.syslog_ingest import (
    parse_suricata_eve, parse_unbound,
)


def test_suricata_tls_carries_app_proto_and_sni():
    """A tls record yields app_proto 'tls' + the SNI — the tier-2
    app label and the domain join."""
    out = parse_suricata_eve(json.dumps({
        "event_type": "tls", "src_ip": "192.168.1.10",
        "dest_ip": "93.184.216.34", "dest_port": 443, "proto": "TCP",
        "tls": {"sni": "Example.COM", "version": "TLS 1.3"}}))
    assert out is not None and out["kind"] == "suricata_tls"
    assert out["extra"]["suricata_app_proto"] == "tls"
    assert out["extra"]["suricata_sni"] == "example.com"


def test_suricata_dns_carries_answer_ips():
    """A dns record yields the query name AND the answer IPs — the
    DNS domain join needs both (the answer is the flow's dst)."""
    out = parse_suricata_eve(json.dumps({
        "event_type": "dns", "src_ip": "192.168.1.10",
        "dest_ip": "192.168.1.1", "dest_port": 53, "proto": "UDP",
        "dns": {"query": [{"rrname": "example.com.", "rrtype": "A"}],
                "answers": [{"rrname": "example.com.", "rrtype": "A",
                             "rdata": "93.184.216.34"},
                            {"rrname": "example.com.", "rrtype": "A",
                             "rdata": "93.184.216.35"}]}}))
    assert out is not None and out["kind"] == "suricata_dns"
    assert out["extra"]["suricata_qname"] == "example.com"
    assert out["extra"]["suricata_dns_answers"] == [
        "93.184.216.34", "93.184.216.35"]


def test_suricata_http_carries_app_proto_and_host():
    """An http record yields app_proto 'http' + the Host header —
    the tier-2 label and a second domain source."""
    out = parse_suricata_eve(json.dumps({
        "event_type": "http", "src_ip": "192.168.1.10",
        "dest_ip": "93.184.216.34", "dest_port": 80, "proto": "TCP",
        "http": {"hostname": "example.com", "url": "/index.html"}}))
    assert out is not None and out["kind"] == "suricata_http"
    assert out["extra"]["suricata_app_proto"] == "http"
    assert out["extra"]["suricata_http_host"] == "example.com"


def test_suricata_flow_carries_app_proto():
    """A flow record with an app_proto (Suricata 6+ flow logging)
    yields it too — the join does not depend on a tls/http record
    existing for the same connection."""
    out = parse_suricata_eve(json.dumps({
        "event_type": "flow", "src_ip": "192.168.1.10",
        "dest_ip": "93.184.216.34", "dest_port": 443, "proto": "TCP",
        "app_proto": "tls"}))
    assert out is not None
    assert out["extra"]["suricata_app_proto"] == "tls"


def test_unbound_reply_carries_answer_ip():
    """An Unbound reply line yields the answer IP after IN — the
    DNS domain join's other half (the query name alone cannot join
    to a flow)."""
    out = parse_unbound(
        "reply: 192.168.1.5 example.com. A IN 93.184.216.34")
    assert out is not None and out["kind"] == "unbound_reply"
    assert out["extra"]["unbound_qname"] == "example.com"
    assert out["extra"]["unbound_answer_ip"] == "93.184.216.34"


def test_unbound_query_has_no_answer_ip():
    """A query line has a qname but no answer — the field is
    absent (None), never a stale value from another line."""
    out = parse_unbound("info: 192.168.1.5 example.com. A IN")
    assert out is not None and out["kind"] == "unbound_query"
    assert out["extra"]["unbound_qname"] == "example.com"
    assert out["extra"].get("unbound_answer_ip") is None
    # A bare info line parses to nothing at all.
    assert parse_unbound("info: unbound started") is None
