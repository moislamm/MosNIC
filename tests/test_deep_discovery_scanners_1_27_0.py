"""Deep Discovery 1.27.0 — scanner tests (Agent B).

Covers the brief §12 local-suite items that touch scanner code:
  * pysnmp v3 builder — all USM variants incl. 3DES
  * netmask /23 /25 /26 regression (another service bug)
  * confirmed/inferred policy (a flow never upgrades a link)
  * vault no-secret-in-logs rule (where it touches scanner code)
  * CDP/LLDP full-column parsing (published MIB numbers)
  * NBNS, mDNS/SSDP, favicon MurmurHash3, NetFlow v5/v9, sFlow
  * OPNsense pfctl parsing + analysis flags + read-only guarantee
  * trap packet parsing, capture-helper frame parsing
  * WMI findings rules + transport preference
  * one DB-backed neighbours run (models registered in-test, since
    migration 0038 is coordinator-owned and not in this tree yet)

No live network is touched: every transport is faked or fed
synthetic packets. Run with the project venv:
    the design notes/nnic/.venv/bin/python -m pytest tests/test_deep_discovery_scanners_1_27_0.py -q
"""
import importlib.util
import json
import struct
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scanner import snmp_deep  # noqa: E402
from scanner import neighbours_runner as nb  # noqa: E402
from scanner import sweep_runner as sweep  # noqa: E402
from scanner import zeroconf_runner as zc  # noqa: E402
from scanner import banner_runner as banner  # noqa: E402
from scanner import flow_listener as flow  # noqa: E402
from scanner import firewall_runner as fw  # noqa: E402
from scanner import wmi_runner as wmi  # noqa: E402
from scanner import snmp_runner as snmp_r  # noqa: E402


# ---------------------------------------------------------------------------
# pysnmp v3 builder — all USM variants incl. 3DES
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("auth", ["md5", "sha", "sha224", "sha256", "sha384", "sha512"])
@pytest.mark.parametrize("priv", ["des", "3des", "aes128", "aes192", "aes256"])
def test_v3_builder_all_auth_priv_combos(auth, priv):
    cred = snmp_deep.build_auth_data(
        "v3", username="mosnic", auth_protocol=auth, auth_password="authpass123",
        priv_protocol=priv, priv_password="privpass123", security_level="authPriv")
    assert cred is not None


def test_v3_builder_3des_is_the_real_3des_protocol():
    from pysnmp.hlapi.v3arch.asyncio import usm3DESEDEPrivProtocol
    cred = snmp_deep.build_auth_data(
        "v3", username="u", auth_protocol="sha", auth_password="a" * 12,
        priv_protocol="3des", priv_password="p" * 12, security_level="authPriv")
    # pysnmp 7.1.21 names 3DES usm3DESEDEPrivProtocol; the another service
    # name usm3DESPrivProtocol does not exist in 7.1.21.
    assert cred.privacy_protocol is usm3DESEDEPrivProtocol


def test_v3_builder_3desede_alias():
    from pysnmp.hlapi.v3arch.asyncio import usm3DESEDEPrivProtocol
    cred = snmp_deep.build_auth_data(
        "v3", username="u", auth_protocol="sha", auth_password="a" * 12,
        priv_protocol="3desede", priv_password="p" * 12, security_level="authPriv")
    assert cred.privacy_protocol is usm3DESEDEPrivProtocol


@pytest.mark.parametrize("level", ["noAuthNoPriv", "authNoPriv", "authPriv"])
def test_v3_builder_security_levels(level):
    kw = {"version": "v3", "username": "u", "security_level": level}
    if level != "noAuthNoPriv":
        kw.update(auth_protocol="sha256", auth_password="a" * 12)
    if level == "authPriv":
        kw.update(priv_protocol="aes256", priv_password="p" * 12)
    assert snmp_deep.build_auth_data(**kw) is not None


def test_v3_builder_rejects_unknown_protocols():
    with pytest.raises(ValueError):
        snmp_deep.build_auth_data("v3", username="u", auth_protocol="bogus",
                                  auth_password="x", security_level="authNoPriv")
    with pytest.raises(ValueError):
        snmp_deep.build_auth_data("v3", username="u", auth_protocol="sha",
                                  auth_password="x", priv_protocol="bogus",
                                  priv_password="y", security_level="authPriv")


def test_v3_validate_requires_passwords():
    with pytest.raises(ValueError, match="auth password"):
        snmp_deep.validate_v3_cred({"username": "u", "security_level": "authPriv",
                                    "auth_protocol": "sha256"})
    with pytest.raises(ValueError, match="priv password"):
        snmp_deep.validate_v3_cred({"username": "u", "security_level": "authPriv",
                                    "auth_protocol": "sha256", "auth_password": "a" * 8,
                                    "priv_protocol": "aes128"})


def test_v3_weak_findings():
    cred = {"security_level": "noAuthNoPriv"}
    assert any(f["template_id"] == "snmp-v3-noauth"
               for f in snmp_deep.weak_v3_findings(cred))
    cred = {"security_level": "authPriv", "auth_protocol": "md5", "priv_protocol": "des"}
    ids = [f["template_id"] for f in snmp_deep.weak_v3_findings(cred)]
    assert ids.count("snmp-v3-weak-auth") == 2
    strong = {"security_level": "authPriv", "auth_protocol": "sha256",
              "priv_protocol": "aes256"}
    assert snmp_deep.weak_v3_findings(strong) == []


def test_snmp_error_taxonomy():
    assert isinstance(snmp_deep.classify_snmp_error("No SNMP response received before timeout"),
                      snmp_deep.SnmpTimeout)
    assert isinstance(snmp_deep.classify_snmp_error("Timeout: No Response"),
                      snmp_deep.SnmpTimeout)
    assert isinstance(snmp_deep.classify_snmp_error("Unknown user name"),
                      snmp_deep.SnmpAuthError)
    assert isinstance(snmp_deep.classify_snmp_error("Failure in sendto (Operation not permitted)"),
                      snmp_deep.SnmpSendError)


# ---------------------------------------------------------------------------
# Netmask regression (another service bug: everything forced to /24)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("mask,prefix", [
    ("255.255.254.0", 23), ("255.255.255.128", 25), ("255.255.255.192", 26),
    ("255.255.255.0", 24), ("255.255.0.0", 16),
])
def test_netmask_to_prefix(mask, prefix):
    assert snmp_deep.netmask_to_prefix(mask) == prefix


@pytest.mark.parametrize("ip,mask,subnet", [
    ("192.168.4.15", "255.255.254.0", "192.168.4.0/23"),
    ("192.168.4.200", "255.255.255.128", "192.168.4.128/25"),
    ("192.168.4.70", "255.255.255.192", "192.168.4.64/26"),
    ("192.168.4.15", "255.255.255.0", "192.168.4.0/24"),
])
def test_subnet_of_uses_reported_mask(ip, mask, subnet):
    assert snmp_deep.subnet_of(ip, mask) == subnet


def test_parse_route_row_keeps_reported_netmask():
    row = snmp_deep.parse_route_row({
        "1": "192.168.4.128", "2": "3", "3": "1",
        "4": "192.168.1.1", "6": "3", "8": "255.255.255.128"})
    assert row["netmask"] == "255.255.255.128"  # NOT rewritten to /24
    assert row["prefix"] == 25
    assert row["protocol"] == "static"
    assert row["gateway"] == "192.168.1.1"
    row23 = snmp_deep.parse_route_row({
        "1": "192.168.4.0", "2": "2", "3": "1",
        "4": "0.0.0.0", "6": "2", "8": "255.255.254.0"})
    assert row23["netmask"] == "255.255.254.0" and row23["prefix"] == 23
    assert row23["protocol"] == "connected"


def test_interface_mac_normalises_pysnmp_hex():
    # pysnmp pretty-prints binary OctetStrings as '0x...' hex.
    rows = snmp_deep.parse_interface_rows({
        "1": {"1": "1", "2": "Gi0/1", "5": "1000000000", "6": "0x001122334455",
              "8": "1", "4": "1500"}})
    assert rows[0]["mac_address"] == "00:11:22:33:44:55"
    assert rows[0]["status"] == "up"


# ---------------------------------------------------------------------------
# Confirmed / inferred / observed policy
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("source,link_type", [
    ("snmp-cdp", "confirmed"), ("snmp-lldp", "confirmed"),
    ("capture-cdp", "confirmed"), ("capture-lldp", "confirmed"),
    ("fdb", "confirmed"), ("snmp-table", "inferred"), ("arp", "inferred"),
    ("nmap", "inferred"), ("flow", "observed"), ("observed", "observed"),
    ("something-unknown", "observed"),
])
def test_classify_link(source, link_type):
    assert snmp_deep.classify_link(source)[0] == link_type


def test_flow_never_upgrades_a_link():
    # The hard rule: a flow alone never confirms anything.
    assert snmp_deep.upgrade_link("inferred", "flow") == ("inferred", False)
    assert snmp_deep.upgrade_link("observed", "flow") == ("observed", False)
    assert snmp_deep.upgrade_link("confirmed", "flow") == ("confirmed", False)


def test_fdb_and_neighbour_upgrade_inferred_to_confirmed():
    assert snmp_deep.upgrade_link("inferred", "fdb") == ("confirmed", True)
    assert snmp_deep.upgrade_link("inferred", "snmp-lldp") == ("confirmed", True)
    assert snmp_deep.upgrade_link("confirmed", "snmp-cdp") == ("confirmed", False)


# ---------------------------------------------------------------------------
# Vault: no secret in logs / rows / error messages
# ---------------------------------------------------------------------------

def test_describe_auth_data_never_contains_secrets():
    cred = {"version": "v3", "username": "mosnic", "auth_protocol": "sha256",
            "auth_password": "SuperSecretAuth123", "priv_protocol": "aes256",
            "priv_password": "SuperSecretPriv456", "security_level": "authPriv"}
    described = snmp_deep.describe_auth_data(cred)
    blob = json.dumps(described)
    assert "SuperSecretAuth123" not in blob
    assert "SuperSecretPriv456" not in blob
    assert described["auth_fingerprint"] == snmp_deep.secret_fingerprint("SuperSecretAuth123")
    assert len(described["auth_fingerprint"]) == 12


def test_redact_secrets_strips_values_from_text():
    text = "SNMP walk failed for community hunter2 and v3 pass s3cret!"
    out = snmp_deep.redact_secrets(text, ["hunter2", "s3cret!"])
    assert "hunter2" not in out and "s3cret!" not in out
    assert out.count("[redacted]") == 2


def test_scrub_secrets_redacts_secret_keys_in_result_rows():
    from scanner.engine_common import scrub_secrets
    row = {"kind": "os", "extra": {"password": "hunter2", "hostname": "PC-1",
                                   "nested": {"api_key": "AKIAIOSFODNN7EXAMPLE"}}}
    scrubbed = scrub_secrets(row)
    assert scrubbed["extra"]["password"] == "[redacted]"
    assert scrubbed["extra"]["nested"]["api_key"] == "[redacted]"
    assert scrubbed["extra"]["hostname"] == "PC-1"


def test_community_fingerprint_is_not_the_community():
    from scanner.snmp_runner import community_fingerprint
    assert community_fingerprint("public") != "public"
    assert community_fingerprint("public") == community_fingerprint("public")


def test_snmp_runner_redacts_communities_from_output():
    from scanner.snmp_runner import _redact
    assert _redact("hit [hunter2] Linux", ["hunter2"]) == "hit [[redacted]] Linux"


# ---------------------------------------------------------------------------
# CDP / LLDP full-column parsing (published MIB numbers)
# ---------------------------------------------------------------------------

CDP_WALKED = [
    # index (ifIndex 1, deviceIndex 1); published columns:
    # .4 address, .5 version, .6 deviceId, .7 devicePort, .8 platform,
    # .9 capabilities, .11 native VLAN, .17 sysName, .18 sysObjectID,
    # .20 primary mgmt address (type 1 + 4 bytes, pysnmp hex form).
    ("1.3.6.1.4.1.9.9.23.1.2.1.1.4.1.1", "0x01c0a80c01"),
    ("1.3.6.1.4.1.9.9.23.1.2.1.1.5.1.1", "12.2(55)SE"),
    ("1.3.6.1.4.1.9.9.23.1.2.1.1.6.1.1", "Switch-1"),
    ("1.3.6.1.4.1.9.9.23.1.2.1.1.7.1.1", "GigabitEthernet0/1"),
    ("1.3.6.1.4.1.9.9.23.1.2.1.1.8.1.1", "cisco WS-C2960-24TT-L"),
    ("1.3.6.1.4.1.9.9.23.1.2.1.1.9.1.1", "0x10"),  # switch bit (BITS: bit 3 = MSB-first 0x10)
    ("1.3.6.1.4.1.9.9.23.1.2.1.1.11.1.1", "1"),
    ("1.3.6.1.4.1.9.9.23.1.2.1.1.17.1.1", "Switch-1"),
    ("1.3.6.1.4.1.9.9.23.1.2.1.1.18.1.1", "1.3.6.1.4.1.9.1.1234"),
    ("1.3.6.1.4.1.9.9.23.1.2.1.1.20.1.1", "0x01c0a80c01"),
]

LLDP_WALKED = [
    # index (timeMark 100, localPort 1, index 1); published columns:
    # .5 chassisId, .7 portId, .8 portDesc, .9 sysName, .10 sysDesc,
    # .12 sysCapEnabled.
    ("1.0.8802.1.1.2.1.4.1.1.5.100.1.1", "00:11:22:33:44:55"),
    ("1.0.8802.1.1.2.1.4.1.1.7.100.1.1", "Gi0/1"),
    ("1.0.8802.1.1.2.1.4.1.1.8.100.1.1", "GigabitEthernet0/1"),
    ("1.0.8802.1.1.2.1.4.1.1.9.100.1.1", "AP-Lounge"),
    ("1.0.8802.1.1.2.1.4.1.1.10.100.1.1", "Access Point"),
    ("1.0.8802.1.1.2.1.4.1.1.12.100.1.1", "0x20"),  # bridge bit
]
LLDP_MAN_ADDR_WALKED = [
    # index (100, 1, 1, subtype 1, 192.168.1.2) — address is in the index.
    ("1.0.8802.1.1.2.1.4.2.1.1.100.1.1.1.192.168.1.2", "1"),
    ("1.0.8802.1.1.2.1.4.2.1.2.100.1.1.1.192.168.1.2", "1.3.6.1.2.1.1.1.0"),
]


def test_parse_cdp_full_columns_published_numbers():
    rows = nb.parse_cdp_table(CDP_WALKED, nb.OID_CDP_BASE, {"1": "Gi0/2"})
    assert len(rows) == 1
    r = rows[0]
    assert r["device_id"] == "Switch-1"
    assert r["neighbour_ip"] == "192.168.1.1"  # from .4, not .7
    assert r["remote_port"] == "GigabitEthernet0/1"  # from .7, not .8
    assert r["platform"] == "cisco WS-C2960-24TT-L"  # from .8
    assert r["software_version"] == "12.2(55)SE"
    assert r["capabilities"] == ["switch"]
    assert r["native_vlan"] == "1"
    assert r["management_ip"] == "192.168.1.1"
    assert r["local_port"] == "Gi0/2"


def test_parse_lldp_full_columns_published_numbers():
    rows = nb.parse_lldp_table(LLDP_WALKED, nb.OID_LLDP_BASE,
                               LLDP_MAN_ADDR_WALKED, None, {"1": "Gi0/2"})
    assert len(rows) == 1
    r = rows[0]
    assert r["chassis_id"] == "00:11:22:33:44:55"  # .5 is chassisId, NOT sysName
    assert r["neighbour_name"] == "AP-Lounge"  # .9 is sysName
    assert r["remote_port"] == "Gi0/1"  # .7 is portId
    assert r["remote_port_desc"] == "GigabitEthernet0/1"  # .8
    assert r["sys_description"] == "Access Point"  # .10
    assert r["capabilities"] == ["bridge"]
    assert r["management_ip"] == "192.168.1.2"  # from the man-addr index
    assert r["local_port"] == "Gi0/2"


def test_capture_ingest_never_uses_snmp_sources():
    rows = nb.ingest_capture_advertisements([
        {"protocol": "cdp", "device_id": "Switch-1",
         "neighbour_name": "Switch-1", "remote_port": "Gi0/1"},
        {"protocol": "bogus", "device_id": "X"},
        {"protocol": "lldp", "device_id": "AP-1"}])
    assert [r["source"] for r in rows] == ["capture-cdp", "capture-lldp"]
    assert all(r["kind"] == "advertisement" for r in rows)
    assert all(r["extra"]["link_type"] == "confirmed" for r in rows)


def test_target_expansion_cidr_range_host():
    hosts, dropped, notes = snmp_deep.expand_targets(
        ["192.168.1.0/30", "192.168.1.10-192.168.1.11", "printer.local"],
        max_hosts=1024)
    assert hosts == ["192.168.1.1", "192.168.1.2",
                     "192.168.1.10", "192.168.1.11", "printer.local"]


# ---------------------------------------------------------------------------
# Sweep: NBNS, DNS helpers, DHCP leases, ping parsing
# ---------------------------------------------------------------------------

def test_nbns_name_encoding_and_query_shape():
    encoded = sweep.encode_nbns_name("SERVER")
    assert len(encoded) == 34  # 0x20 + 32 encoded chars + 0x00
    assert encoded[0] == 0x20 and encoded[-1] == 0
    q = sweep.build_nbns_query("*")
    assert len(q) == 12 + len(encoded) + 4
    assert struct.unpack(">HHHHHH", q[:12]) == (0x1234, 0x0110, 1, 0, 0, 0)


def test_nbns_response_parsing():
    # Synthetic response: txid 0x1234, 1 answer, NB type, one IPv4.
    name = sweep.encode_nbns_name("*")
    question = name + struct.pack(">HH", 0x0020, 0x0001)
    rdata = struct.pack(">H", 0) + bytes([192, 168, 12, 5])
    answer = b"\xc0\x0c" + struct.pack(">HHIH", 0x0020, 0x0001, 60, len(rdata)) + rdata
    resp = struct.pack(">HHHHHH", 0x1234, 0x8500, 1, 1, 0, 0) + question + answer
    out = sweep.parse_nbns_response(resp, 0x1234)
    assert out == [{"name": None, "ip": "192.168.1.5"}]
    assert sweep.parse_nbns_response(b"garbage", 0x1234) == []
    assert sweep.parse_nbns_response(resp, 0x9999) == []  # wrong txid


def test_dhcp_lease_parsing():
    text = """
lease 192.168.1.45 {
  starts 2 2026/12/01 10:00:00;
  ends 2 2026/12/02 10:00:00;
  binding state active;
  hardware ethernet aa:bb:cc:dd:ee:ff;
  client-hostname "laptop-mo";
}
lease 192.168.1.46 {
  binding state free;
  hardware ethernet 11:22:33:44:55:66;
}
"""
    leases = sweep.parse_dhcp_leases(text)
    assert leases[0] == {"ip": "192.168.1.45", "mac": "aa:bb:cc:dd:ee:ff",
                         "hostname": "laptop-mo", "state": "active"}
    assert leases[1]["state"] == "free"


# ---------------------------------------------------------------------------
# Zeroconf parsing
# ---------------------------------------------------------------------------

def _mdns_response_bytes() -> bytes:
    # One PTR answer: _http._tcp.local -> "Printer._http._tcp.local".
    def name(s: str) -> bytes:
        return b"".join(bytes([len(p)]) + p.encode() for p in s.split(".")) + b"\x00"
    header = struct.pack(">HHHHHH", 0, 0x8400, 0, 1, 0, 0)
    qname = name("_http._tcp.local")
    rdata = name("Printer._http._tcp.local")
    answer = qname + struct.pack(">HHIH", 12, 1, 120, len(rdata)) + rdata
    return header + answer


def test_mdns_ptr_parsing():
    recs = zc.parse_mdns_message(_mdns_response_bytes())
    assert len(recs) == 1
    assert recs[0]["type"] == "PTR"
    assert recs[0]["value"] == "Printer._http._tcp.local"
    assert zc.parse_mdns_message(b"garbage") == []


def test_ssdp_parsing():
    msg = (b"HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\n"
           b"ST: upnp:rootdevice\r\nUSN: uuid:1234::upnp:rootdevice\r\n"
           b"LOCATION: http://192.168.1.5:1400/xml/device_description.xml\r\n"
           b"SERVER: Linux/3.14 UPnP/1.0\r\n\r\n")
    parsed = zc.parse_ssdp_message(msg, src_ip="192.168.1.5")
    assert parsed["usn"] == "uuid:1234::upnp:rootdevice"
    assert parsed["location"].startswith("http://192.168.1.5")
    assert zc.parse_ssdp_message(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n") is None


def test_zeroconf_visibility_note_constant():
    assert "not visible from this container" in zc.NOT_VISIBLE_NOTE
    assert "capture helper" in zc.NOT_VISIBLE_NOTE


# ---------------------------------------------------------------------------
# Banner: MurmurHash3 favicon
# ---------------------------------------------------------------------------

def test_murmur3_empty_and_determinism():
    assert banner.murmur3_32(b"") == 0
    assert banner.murmur3_32(b"hello") == banner.murmur3_32(b"hello")
    assert banner.murmur3_32(b"hello") != banner.murmur3_32(b"helloo")


def test_murmur3_matches_reference_library():
    mmh3 = pytest.importorskip("mmh3")
    for data in (b"", b"a", b"foo", b"hello world", bytes(range(256))):
        assert banner.murmur3_32(data) == mmh3.hash(data, signed=False)
    icon = b"\x89PNG\r\n\x1a\n" + bytes(range(64))
    assert banner.favicon_mmh3(icon) == mmh3.hash(__import__("base64").encodebytes(icon), signed=False)


# ---------------------------------------------------------------------------
# Flow parsers
# ---------------------------------------------------------------------------

def _netflow_v5_packet() -> bytes:
    header = struct.pack(">HHIIIIBBH", 5, 1, 1000, 1700000000, 0, 42, 0, 0, 0)
    rec = struct.pack(">IIIHHIIIIHHBBBBHHBBH",
                      0, 0, 0, 0, 0, 10, 1500, 900, 1000,
                      1234, 80, 0, 0x02, 6, 0, 0, 0, 0, 0, 0)
    src = bytes([192, 168, 12, 10])
    dst = bytes([8, 8, 8, 8])
    nxt = bytes([192, 168, 12, 1])
    return header + src + dst + nxt + rec[12:]


def test_netflow_v5_parsing():
    recs = flow.parse_netflow_v5(_netflow_v5_packet(), "192.168.1.1")
    assert len(recs) == 1
    r = recs[0]
    assert r["src_ip"] == "192.168.1.10" and r["dst_ip"] == "8.8.8.8"
    assert r["src_port"] == 1234 and r["dst_port"] == 80
    assert r["protocol"] == 6 and r["protocol_name"] == "tcp"
    assert r["bytes"] == 1500 and r["packets"] == 10
    assert r["flow_version"] == "netflow5"
    assert flow.parse_netflow_v5(b"short", "1.2.3.4") == []


def _netflow_v5_packet_with_times(sysup: int, first: int, last: int) -> bytes:
    """Same shape as _netflow_v5_packet, with the header sysUpTime and
    the record First/Last supplied (secs stays 1700000000)."""
    header = struct.pack(">HHIIIIBBH", 5, 1, sysup, 1700000000, 0, 42, 0, 0, 0)
    rec = struct.pack(">IIIHHIIIIHHBBBBHHBBH",
                      0, 0, 0, 0, 0, 10, 1500, first, last,
                      1234, 80, 0, 0x02, 6, 0, 0, 0, 0, 0, 0)
    src = bytes([192, 168, 12, 10])
    dst = bytes([8, 8, 8, 8])
    nxt = bytes([192, 168, 12, 1])
    return header + src + dst + nxt + rec[12:]


def test_netflow_v5_timestamps():
    """1.30.0 audit G8: First/Last are sysUpTime-relative, so the
    wall-clock time is secs minus the (sysUpTime - First/Last)
    offset. The old formula (secs - first // 1000) gave start AFTER
    end on the existing packet (1700000000 vs 1699999999)."""
    from datetime import datetime
    recs = flow.parse_netflow_v5(_netflow_v5_packet(), "192.168.1.1")
    assert len(recs) == 1
    r = recs[0]
    start = datetime.fromisoformat(r["start_time"])
    end = datetime.fromisoformat(r["end_time"])
    # sysUpTime 1000 ms, First 900 ms -> 100 ms before the packet's
    # unix-secs; Last 1000 ms -> exactly the packet's unix-secs.
    assert int(start.timestamp()) == 1699999999
    assert int(end.timestamp()) == 1700000000
    assert start <= end
    # A day of uptime: First 1 s before sysUpTime proves the formula,
    # not the constants (start is exactly 1 s before end).
    recs2 = flow.parse_netflow_v5(
        _netflow_v5_packet_with_times(86_400_000, 86_399_000, 86_400_000),
        "192.168.1.1")
    assert len(recs2) == 1
    start2 = datetime.fromisoformat(recs2[0]["start_time"])
    end2 = datetime.fromisoformat(recs2[0]["end_time"])
    assert int(start2.timestamp()) == 1699999999
    assert int(end2.timestamp()) == 1700000000
    assert (end2 - start2).total_seconds() == 1.0


def _netflow_v9_parts() -> tuple[bytes, bytes, bytes]:
    """(header, template_set, data_set) for one v9 packet."""
    fields = [(8, 4), (12, 4), (7, 2), (11, 2), (4, 1), (1, 4), (2, 4)]
    tmpl = struct.pack(">HH", 256, len(fields))
    for fid, flen in fields:
        tmpl += struct.pack(">HH", fid, flen)
    tmpl_set = struct.pack(">HH", 0, 4 + len(tmpl)) + tmpl
    data_rec = (bytes([10, 0, 0, 5]) + bytes([93, 184, 216, 34])
                + struct.pack(">HHB", 443, 8443, 6)
                + struct.pack(">II", 2048, 12))
    data_set = struct.pack(">HH", 256, 4 + len(data_rec)) + data_rec
    header = struct.pack(">HHIIII", 9, 2, 1000, 1700000000, 7, 0)
    return header, tmpl_set, data_set


def _netflow_v9_packet() -> bytes:
    header, tmpl_set, data_set = _netflow_v9_parts()
    return header + tmpl_set + data_set


def test_netflow_v9_template_parsing():
    parser = flow.TemplateParser("netflow9")
    recs = parser.parse(_netflow_v9_packet(), "192.168.1.1")
    assert len(recs) == 1
    r = recs[0]
    assert r["src_ip"] == "10.0.0.5" and r["dst_ip"] == "93.184.216.34"
    assert r["src_port"] == 443 and r["dst_port"] == 8443
    assert r["protocol"] == 6 and r["protocol_name"] == "tcp"
    assert r["bytes"] == 2048 and r["packets"] == 12
    # Data before its template is dropped, never guessed.
    header, _tmpl_set, data_set = _netflow_v9_parts()
    parser2 = flow.TemplateParser("netflow9")
    assert parser2.parse(header + data_set, "1.1.1.1") == []


def _sflow_packet() -> bytes:
    # sFlow v5, agent 192.168.1.1, one flow sample with one raw-packet
    # record carrying an IPv4/TCP header.
    ip_hdr = bytes([0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0,
                    192, 168, 12, 10, 93, 184, 216, 34])
    tcp_hdr = struct.pack(">HHIIHHHH", 1234, 443, 0, 0, 0x5002, 8192, 0, 0)
    raw = struct.pack(">IIII", 1, 40, 0, len(ip_hdr + tcp_hdr)) + ip_hdr + tcp_hdr
    rec = struct.pack(">II", 1, len(raw)) + raw
    sample_body = struct.pack(">IIIIIII", 1, 0x1000001, 1000, 100000, 0, 1, 2)
    sample_body += struct.pack(">I", 1) + rec
    sample = struct.pack(">II", 1, len(sample_body)) + sample_body
    pkt = struct.pack(">I", 5) + struct.pack(">I", 1) + bytes([192, 168, 12, 1])
    pkt += struct.pack(">IIII", 1, 99, 1000, 1) + sample
    return pkt


def test_sflow_raw_packet_parsing():
    recs = flow.parse_sflow(_sflow_packet(), "192.168.1.1")
    assert len(recs) == 1
    r = recs[0]
    assert r["src_ip"] == "192.168.1.10" and r["dst_ip"] == "93.184.216.34"
    assert r["src_port"] == 1234 and r["dst_port"] == 443
    assert r["protocol"] == 6 and r["protocol_name"] == "tcp"
    assert r["flow_version"] == "sflow"
    assert flow.parse_sflow(b"short", "1.2.3.4") == []


# ---------------------------------------------------------------------------
# Firewall: pfctl parsing + analysis + read-only guarantee
# ---------------------------------------------------------------------------

PFCTL_SR = """pass in quick on em0 inet proto tcp from any to 192.168.1.1 port 443 flags S/SA keep state (label "admin-https")
pass in quick on em1 inet proto tcp from 192.168.1.0/24 to any port 80 flags S/SA keep state (label "lan-web")
block in quick on em0 inet from any to any label "Default deny rule"
pass in quick on em0 inet proto tcp from any to any port 22 flags S/SA keep state (label "wan-ssh")
pass in quick on em0 inet proto tcp from any to any flags S/SA keep state (label "any-any")
pass in quick on em1 inet proto tcp from 192.168.1.0/24 to any port 80 flags S/SA keep state (label "lan-web-dup")
"""


def test_pfctl_rule_parsing():
    rules = fw.parse_pfctl_rules(PFCTL_SR)
    assert len(rules) == 6
    assert rules[0]["action"] == "allow" and rules[0]["port"] == "443"
    assert rules[0]["interface"] == "em0"
    assert rules[2]["action"] == "deny"
    assert rules[4]["source"] == "any" and rules[4]["destination"] == "any"


def test_firewall_analysis_flags():
    rules = fw.parse_pfctl_rules(PFCTL_SR)
    findings = fw.analyse_rules(rules, unused_days=30, wan_interfaces=("em0",))
    ids = [f["template_id"] for f in findings]
    assert "firewall-any-any-rule" in ids  # the any->any rule
    assert "firewall-wan-management" in ids  # SSH 22 from any on em0 (WAN)
    assert "firewall-shadowed-rule" in ids  # lan-web-dup duplicates lan-web
    assert all(f["severity"] in ("high", "medium", "low") for f in findings)


def test_firewall_unused_and_logging_flags():
    rules = [{"rule_uuid": "u1", "order_index": 0, "source": "10.0.0.0/8",
              "destination": "192.168.1.1", "port": "443", "protocol": "tcp",
              "action": "allow", "enabled": True, "log": False,
              "hit_count": 0, "description": "unused-no-log"}]
    findings = fw.analyse_rules(rules)
    ids = [f["template_id"] for f in findings]
    assert "firewall-unused-rule" in ids
    assert "firewall-logging-off" in ids


def test_firewall_nat_no_rule_flag():
    nats = [{"nat_id": "n1", "kind": "port-forward", "source": "any",
             "destination": "203.0.113.1", "translated": "192.168.1.50",
             "port": "8080", "enabled": True}]
    rules = [{"rule_uuid": "r1", "order_index": 0, "source": "any",
              "destination": "192.168.1.50", "port": "443", "protocol": "tcp",
              "action": "allow", "enabled": True, "log": True}]
    assert len(fw.analyse_nat(nats, rules)) == 1  # 8080 has no allowing rule
    rules[0]["port"] = "8080"
    assert fw.analyse_nat(nats, rules) == []


def test_firewall_vpn_down_flag():
    assert len(fw.analyse_vpn([{"tunnel_id": "t1", "kind": "ipsec",
                                "peer": "203.0.113.9", "status": "down"}])) == 1
    assert fw.analyse_vpn([{"tunnel_id": "t1", "kind": "ipsec",
                            "peer": "203.0.113.9", "status": "up"}]) == []


def test_firewall_api_never_calls_a_write_endpoint():
    # The read-only guarantee, asserted on the endpoint tables: no
    # add/set/del/toggle/apply path is ever in the call map.
    forbidden = ("add", "set", "del", "toggle", "apply", "reconfigure")
    for table in (fw.API_ENDPOINTS, fw.API_VPN_ENDPOINTS):
        for _name, (_method, path) in table.items():
            last = path.rsplit("/", 1)[-1]
            assert not any(last.startswith(f) for f in forbidden), path


def test_firewall_ssh_allow_list_refuses_writes():
    with pytest.raises(ValueError, match="allow-list"):
        fw.ssh_run_commands("192.168.1.1", "root", "x", None,
                            ["pfctl -sr", "reboot"], timeout=1)


def test_firewall_fingerprint_never_guesses():
    assert fw.looks_like_opnsense(sysdescr="Linux router")[0] is False
    assert fw.looks_like_opnsense(sysdescr="OPNsense 24.7")[0] is True
    assert fw.looks_like_opnsense(api_product="OPNsense")[0] is True
    assert fw.looks_like_opnsense(http_title="OPNsense - Login")[0] is True


def test_firewall_fingerprint_title_and_api_auth_1283():
    # 1.28.3: an authenticated API call is fingerprint evidence on its
    # own (system_status returns a 200 dict with no product field);
    # a non-OPNsense target is still refused.
    assert fw.looks_like_opnsense(api_authenticated=True)[0] is True
    assert fw.looks_like_opnsense(api_authenticated=True, http_title="Login | OPNsense")[0] is True
    assert fw.looks_like_opnsense(api_product="")[0] is False
    assert fw.looks_like_opnsense()[0] is False
    assert fw.looks_like_opnsense(sysdescr="Linux router", http_title="pfSense - Login")[0] is False
    assert fw.looks_like_opnsense(sysdescr="Linux router", api_authenticated=False)[0] is False


def test_firewall_fetch_http_title_1283():
    # 1.28.3: the title fetch (MockTransport — no network).
    import httpx

    def _opnsense(request):
        return httpx.Response(200, text="<html><head><title>Login | OPNsense</title></head></html>")

    assert fw.fetch_http_title("https://192.168.1.1:8443", _transport=httpx.MockTransport(_opnsense)) == "Login | OPNsense"

    def _no_title(request):
        return httpx.Response(200, text="<html><head></head><body>hi</body></html>")

    assert fw.fetch_http_title("https://192.168.1.1:8443", _transport=httpx.MockTransport(_no_title)) is None

    def _not_found(request):
        return httpx.Response(404, text="not found")

    assert fw.fetch_http_title("https://192.168.1.1:8443", _transport=httpx.MockTransport(_not_found)) is None


def test_opnsense_api_rule_parsing():
    rows = fw.parse_api_rules({"rows": [
        {"uuid": "abc", "sequence": 1, "action": "pass",
         "source_net": "any", "destination_net": "any",
         "destination_port": "443", "protocol": "tcp",
         "log": "1", "disabled": "0", "description": "web",
         "interface": "wan"}]})
    assert len(rows) == 1
    assert rows[0]["action"] == "allow" and rows[0]["enabled"] is True
    assert rows[0]["log"] is True and rows[0]["vendor"] == "opnsense"


# ---------------------------------------------------------------------------
# SNMP traps + capture helper frames
# ---------------------------------------------------------------------------

def _trap_packet() -> bytes:
    from scanner.seed_discovery import _enc_int, _enc_oid, _read_tlv, _tlv
    varbinds = _tlv(0x30, _tlv(0x30, _enc_oid("1.3.6.1.2.1.1.3.0")
                               + _tlv(0x43, (12345).to_bytes(4, "big")))
                    + _tlv(0x30, _enc_oid("1.3.6.1.6.3.1.1.4.1.0")
                           + _tlv(0x06, bytes([43, 6, 1, 6, 3, 1, 1, 5, 1]))))
    pdu = _tlv(0xA7, _enc_int(1) + _enc_int(0) + _enc_int(0) + varbinds)
    return _tlv(0x30, _enc_int(1) + _tlv(0x04, b"public") + pdu)


def test_trap_packet_parsing():
    parsed = snmp_deep.parse_snmp_trap_packet(_trap_packet(), src_ip="192.168.1.1")
    assert parsed is not None
    assert parsed["version"] == "v2c"
    assert parsed["device_ip"] == "192.168.1.1"
    assert parsed["trap_oid"] == "1.3.6.1.6.3.1.1.5.1"  # coldStart
    assert snmp_deep.parse_snmp_trap_packet(b"not a trap") is None


def _load_capture_helper():
    spec = importlib.util.spec_from_file_location(
        "capture_helper", ROOT / "scripts" / "capture_helper.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_capture_helper_cdp_lldp_frames():
    helper = _load_capture_helper()

    def tlv(t: int, v: bytes) -> bytes:
        return struct.pack(">HH", t, 4 + len(v)) + v
    cdp = b"\x01\xb4\x00\x00" + tlv(1, b"Switch-1") + tlv(3, b"Gi0/1") + tlv(6, b"cisco WS-C2960")
    adv = helper.parse_cdp_frame(cdp)
    assert adv["device_id"] == "Switch-1"
    assert adv["remote_port"] == "Gi0/1"
    assert adv["protocol"] == "cdp"

    def lldp_tlv(t: int, v: bytes) -> bytes:
        return struct.pack(">H", (t << 9) | len(v)) + v
    lldp = (lldp_tlv(1, b"\x05Switch-1") + lldp_tlv(2, b"\x05Gi0/1")
            + lldp_tlv(3, b"\x00\x78") + lldp_tlv(5, b"Switch-1") + lldp_tlv(0, b""))
    adv = helper.parse_lldp_frame(lldp)
    assert adv["device_id"] == "Switch-1"
    assert adv["remote_port"] == "Gi0/1"


def test_capture_helper_self_test(capsys):
    helper = _load_capture_helper()
    assert helper._self_test() == 0
    assert "Switch-1" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# WMI rules
# ---------------------------------------------------------------------------

def test_wmi_transport_preference_normalises_dcim_typo():
    assert wmi.normalise_transport_preference("winrm,dcim,psremoting") == [
        "winrm", "dcom", "psremoting"]
    assert wmi.normalise_transport_preference("bogus") == ["winrm", "dcom", "psremoting"]
    assert wmi.normalise_transport_preference("") == ["winrm", "dcom", "psremoting"]


def test_wmi_os_eol_rules():
    # Windows 7 is EOL at every build, so no build number is needed.
    assert wmi.check_os_eol("Microsoft Windows 7 Professional", None) == "2020-01-14"
    assert wmi.check_os_eol("Microsoft Windows 7 Professional", "7601") == "2020-01-14"
    assert wmi.check_os_eol("Microsoft Windows 11 Pro", "22621") is None
    assert wmi.check_os_eol("Microsoft Windows Server 2012 R2 Standard", "9600") == "2023-10-10"
    # Windows 10 without a build cannot be judged (22H2 vs earlier) — no guess.
    assert wmi.check_os_eol("Microsoft Windows 10 Pro", None) is None


def test_wmi_findings_guest_smbv1_patches():
    data = {"user": [{"Name": "Guest", "Disabled": False},
                     {"Name": "mo", "Disabled": False}],
            "patch": [{"HotFixID": "KB5000000", "InstalledOn": "2025-01-01"}]}
    findings = wmi.wmi_findings(data, "192.168.1.50", smbv1=True)
    ids = [f["template_id"] for f in findings]
    assert "wmi-guest-enabled" in ids
    assert "wmi-smbv1-running" in ids
    assert "wmi-missing-patches" in ids  # newest patch is >90 days old
    assert wmi.wmi_findings({"user": [], "patch": []}, "192.168.1.50", smbv1=None) == []


def test_wmi_psremoting_allow_list():
    assert "Get-Service" in wmi._PS_ALLOWED_PREFIXES
    assert "Remove-Item" not in wmi._PS_ALLOWED_PREFIXES
    assert "Invoke-Expression" not in wmi._PS_ALLOWED_PREFIXES


# ---------------------------------------------------------------------------
# snmp_runner deep walk (transport faked)
# ---------------------------------------------------------------------------

def test_deep_walk_host_keeps_reported_netmask(monkeypatch):
    def fake_walk(ip, groups, cred, timeout=5, retries=1):
        return {
            "interfaces": {"rows": [
                # Full OIDs: table . entry . column . index.
                ("1.3.6.1.2.1.2.2.1.2.1", "Gi0/1"),
                ("1.3.6.1.2.1.2.2.1.1.1", "1"),
                ("1.3.6.1.2.1.2.2.1.5.1", "1000000000"),
                ("1.3.6.1.2.1.2.2.1.6.1", "0x001122334455"),
                ("1.3.6.1.2.1.2.2.1.8.1", "1")], "error": None},
            "ip": {"rows": [
                ("1.3.6.1.2.1.4.21.1.1.192.168.4.128", "192.168.4.128"),
                ("1.3.6.1.2.1.4.21.1.2.192.168.4.128", "3"),
                ("1.3.6.1.2.1.4.21.1.3.192.168.4.128", "1"),
                ("1.3.6.1.2.1.4.21.1.4.192.168.4.128", "192.168.1.1"),
                ("1.3.6.1.2.1.4.21.1.6.192.168.4.128", "3"),
                ("1.3.6.1.2.1.4.21.1.8.192.168.4.128", "255.255.255.128")],
                "error": None},
            "arp": {"rows": [], "error": "Timeout: No Response"},
        }
    monkeypatch.setattr(snmp_deep, "walk_mib_groups", fake_walk)
    rows, findings, notes, tables = snmp_r._deep_walk_host(
        "192.168.1.1", [{"version": "v2c", "community": "public"}],
        ["interfaces", "ip", "arp"], timeout=5, retries=1)
    kinds = {r["kind"] for r in rows}
    assert "interface" in kinds and "route" in kinds
    route = next(r for r in rows if r["kind"] == "route")
    assert route["extra"]["netmask"] == "255.255.255.128"  # /25 kept
    assert route["extra"]["prefix"] == 25
    assert tables["routes"][0]["netmask"] == "255.255.255.128"
    iface = next(r for r in rows if r["kind"] == "interface")
    assert iface["extra"]["mac_address"] == "00:11:22:33:44:55"
    assert any(f["template_id"] == "snmp-public-readable" for f in findings)


# ---------------------------------------------------------------------------
# DB-backed neighbours run (0038 models registered in-test)
# ---------------------------------------------------------------------------

def test_neighbours_run_stores_confirmed_rows(db, monkeypatch):
    """DB-backed run against the coordinator's 0038 models (already
    registered in models.py — no in-test registration needed)."""
    from backend.app.database import Base, SessionLocal, engine
    from backend.app.models import Device, DeviceNeighbour, engine_result_model, engine_run_model
    Base.metadata.create_all(bind=engine)
    run_model = engine_run_model("neighbours")
    session = SessionLocal()
    device = Device(ip="192.168.1.1", status="active")
    session.add(device)
    run = run_model(target="192.168.1.1", options={"cdp": True, "lldp": True},
                    status="pending")
    session.add(run)
    session.commit()
    run_id = str(run.id)
    device_id = device.id
    session.close()

    def fake_walk(ip, base_oid, cred, timeout=5, retries=1, **kw):
        if base_oid == nb.OID_CDP_BASE:
            return [(oid, val) for oid, val in CDP_WALKED]
        if base_oid == nb.OID_LLDP_BASE:
            return [(oid, val) for oid, val in LLDP_WALKED]
        return []  # ifTable / man-addr / MED: none
    monkeypatch.setattr(nb, "snmp_walk", fake_walk)

    result = nb.run_neighbours_run(run_id, db_factory=SessionLocal,
                                   secrets={"communities": ["public"]})
    assert result["status"] == "completed", result
    session = SessionLocal()
    run = session.query(run_model).filter(run_model.id == run.id).first()
    assert run.status == "completed"
    assert run.results_count >= 2
    result_model = engine_result_model("neighbours")
    stored = session.query(result_model).filter(result_model.run_id == run.id).all()
    sources = {r.source for r in stored}
    assert "snmp-cdp" in sources and "snmp-lldp" in sources
    assert all(r.extra.get("link_type") == "confirmed" for r in stored)
    blob = json.dumps([r.extra for r in stored])
    assert "public" not in blob  # the community never lands in a row
    # device_neighbours rows are upserted too (0038 columns live).
    neighbours = session.query(DeviceNeighbour).filter(
        DeviceNeighbour.device_id == device_id).all()
    assert len(neighbours) == 2
    assert all(n.link_type == "confirmed" for n in neighbours)
    assert all(n.source == "snmp" for n in neighbours)
    assert all(str(n.run_id) == run_id for n in neighbours)
    session.close()


def test_neighbours_run_uses_saved_community(db, monkeypatch):
    """1.28.3 fix: a neighbours run with no per-run community uses the
    community already saved in Settings (snmp_communities) — the
    neighbours form has no community field, so without this every
    neighbours run failed with "no SNMP credential supplied"."""
    from backend.app.database import Base, SessionLocal, engine
    from backend.app.models import Device, Setting, engine_result_model, engine_run_model
    Base.metadata.create_all(bind=engine)
    run_model = engine_run_model("neighbours")
    session = SessionLocal()
    device = Device(ip="192.168.1.1", status="active")
    session.add(device)
    session.add(Setting(key="snmp_communities", value="savedcomm"))
    run = run_model(target="192.168.1.1", options={"cdp": True, "lldp": True},
                    status="pending")
    session.add(run)
    session.commit()
    run_id = str(run.id)
    session.close()

    seen_creds: list = []

    def fake_walk(ip, base_oid, cred, timeout=5, retries=1, **kw):
        seen_creds.append(dict(cred or {}))
        if base_oid == nb.OID_CDP_BASE:
            return [(oid, val) for oid, val in CDP_WALKED]
        if base_oid == nb.OID_LLDP_BASE:
            return [(oid, val) for oid, val in LLDP_WALKED]
        return []
    monkeypatch.setattr(nb, "snmp_walk", fake_walk)

    # No secrets passed at all — the saved community must be used.
    result = nb.run_neighbours_run(run_id, db_factory=SessionLocal)
    assert result["status"] == "completed", result
    assert any(c.get("community") == "savedcomm" for c in seen_creds), seen_creds
    session = SessionLocal()
    run = session.query(run_model).filter(run_model.id == run.id).first()
    assert run.results_count >= 2
    result_model = engine_result_model("neighbours")
    stored = session.query(result_model).filter(result_model.run_id == run.id).all()
    blob = json.dumps([r.extra for r in stored])
    assert "savedcomm" not in blob  # the community never lands in a row
    session.close()


def test_neighbours_saved_communities_opt_out(db, monkeypatch):
    """1.30.0 audit G5: the neighbours form now carries the same
    use_saved_communities checkbox as SNMP, and the runner honours
    it. With the box unticked (False) a run with a saved community
    and nothing else fails loudly — the saved community is NOT
    tried. With the box ticked (True) or absent (the form default),
    the saved community IS tried (the 1.28.3 behaviour)."""
    from backend.app.database import Base, SessionLocal, engine
    from backend.app.models import Device, Setting, engine_run_model
    Base.metadata.create_all(bind=engine)
    run_model = engine_run_model("neighbours")
    session = SessionLocal()
    device = Device(ip="192.168.1.1", status="active")
    session.add(device)
    session.add(Setting(key="snmp_communities", value="savedcomm"))
    run = run_model(target="192.168.1.1",
                    options={"cdp": True, "lldp": True,
                             "use_saved_communities": False},
                    status="pending")
    session.add(run)
    session.commit()
    run_id = str(run.id)
    session.close()

    monkeypatch.setattr(nb, "snmp_walk", lambda *a, **kw: [])
    result = nb.run_neighbours_run(run_id, db_factory=SessionLocal)
    assert result["status"] == "failed", result
    assert "no SNMP credential supplied" in (result.get("error") or ""), result


def test_neighbours_credentials_saved_flag():
    """Unit pin for the G5 guard: saved communities are appended
    when use_saved_communities is True or absent (default True —
    the neighbours form has no community field of its own), and
    skipped when False."""
    saved = ["savedcomm"]
    creds = nb._credentials_from_options_and_secrets(
        {"use_saved_communities": False}, None, saved)
    assert [c.get("community") for c in creds] == []
    creds = nb._credentials_from_options_and_secrets(
        {"use_saved_communities": True}, None, saved)
    assert [c.get("community") for c in creds] == ["savedcomm"]
    creds = nb._credentials_from_options_and_secrets({}, None, saved)
    assert [c.get("community") for c in creds] == ["savedcomm"]
    # Defaults still append after transient communities, deduped.
    creds = nb._credentials_from_options_and_secrets(
        {"use_default_communities": True},
        {"communities": ["savedcomm"]}, saved)
    assert [c.get("community") for c in creds] == ["savedcomm", "public", "private"]


def test_neighbours_config_has_community_checkboxes():
    """The neighbours engine form offers both community checkboxes
    (copied from snmpConfig), with use_saved_communities defaulting
    to True — unlike SNMP's False, because the neighbours form has
    no community field of its own."""
    import re
    from pathlib import Path
    src = (Path(__file__).resolve().parents[1]
           / "frontend" / "src" / "pages" / "engines" / "engineConfigs.ts").read_text()
    block = src.split("export const neighboursConfig")[1].split("export const wmiConfig")[0]
    assert "key: 'use_default_communities'" in block
    assert "key: 'use_saved_communities'" in block
    assert re.search(r"key: 'use_saved_communities'.*?defaultValue: true",
                     block, re.DOTALL), block
    assert "saved communities are used unless unticked" in block.lower() or \
        "unless \"Also use saved communities\" is unticked" in block


def test_neighbours_run_without_any_community_fails_loudly(db, monkeypatch):
    """No per-run community and nothing saved in Settings: the run still
    fails loudly with the same message, never silently succeeds with no data."""
    from backend.app.database import Base, SessionLocal, engine
    from backend.app.models import Device, engine_run_model
    Base.metadata.create_all(bind=engine)
    run_model = engine_run_model("neighbours")
    session = SessionLocal()
    device = Device(ip="192.168.1.1", status="active")
    session.add(device)
    run = run_model(target="192.168.1.1", options={"cdp": True, "lldp": True},
                    status="pending")
    session.add(run)
    session.commit()
    run_id = str(run.id)
    session.close()

    monkeypatch.setattr(nb, "snmp_walk", lambda *a, **kw: [])
    result = nb.run_neighbours_run(run_id, db_factory=SessionLocal)
    assert result["status"] == "failed", result
    assert "no SNMP credential supplied" in (result.get("error") or ""), result


def test_flow_session_store_and_retention(db):
    """Flow sessions/records against the 0038 models: store parsed
    records (protocol as IANA number), enforce the bounded ring."""
    from backend.app.database import Base, SessionLocal, engine
    from backend.app.models import FlowRecord, FlowSession
    Base.metadata.create_all(bind=engine)
    session = SessionLocal()
    started = flow.start_flow_session(session, ports=(2055, 6343, 4739))
    assert started["status"] == "listening"
    again = flow.start_flow_session(session, ports=(2055,))
    assert again["already_running"] is True  # one live session, not two
    recs = flow.parse_netflow_v5(_netflow_v5_packet(), "192.168.1.1")
    assert flow.store_flow_records(session, recs) == 1
    row = session.query(FlowRecord).first()
    assert row.protocol == 6  # IANA number, not the name "tcp"
    assert row.flow_version == "netflow5"
    assert row.src_ip == "192.168.1.10"
    stopped = flow.stop_flow_session(session, started["session_id"])
    assert stopped["stopped"] is True
    assert session.query(FlowSession).first().status == "stopped"
    # Retention: a 10-day-old record is dropped, a fresh one stays.
    from datetime import datetime, timedelta
    row.created_at = datetime.utcnow() - timedelta(days=10)
    session.commit()
    out = flow.enforce_retention(session, retention_days=7, max_rows=1_000_000)
    assert out["deleted_old"] == 1 and out["remaining"] == 0
    session.close()


def test_snmp_deep_tables_upsert(db):
    """_store_deep_tables upserts device_interfaces / device_routes /
    device_vlans with the netmask AS REPORTED (never /24)."""
    from backend.app.database import Base, SessionLocal, engine
    from backend.app.models import (Device, DeviceInterface, DeviceRoute,
                                    DeviceVlan)
    Base.metadata.create_all(bind=engine)
    session = SessionLocal()
    device = Device(ip="192.168.1.1", status="active")
    session.add(device)
    session.commit()
    notes: list[str] = []
    snmp_r._store_deep_tables(
        session, "192.168.1.1",
        [{"if_index": 1, "name": "Gi0/1", "description": "Gi0/1",
          "mac_address": "00:11:22:33:44:55", "speed": 1000000000,
          "mtu": 1500, "status": "up", "vlan_id": None,
          "in_octets": 10, "out_octets": 20, "in_errors": 0,
          "out_errors": 0, "ip_addresses": []}],
        [{"destination": "192.168.4.128", "netmask": "255.255.255.128",
          "prefix": 25, "gateway": "192.168.1.1", "interface": "3",
          "protocol": "static", "metric": 1}],
        [{"vlan_id": 10, "name": "LAN", "ports": [], "status": "3"}],
        notes)
    assert notes == []
    iface = session.query(DeviceInterface).filter(
        DeviceInterface.device_id == device.id).first()
    assert iface.name == "Gi0/1" and iface.mac_address == "00:11:22:33:44:55"
    route = session.query(DeviceRoute).filter(
        DeviceRoute.device_id == device.id).first()
    assert route.netmask == "255.255.255.128"  # /25 as reported
    assert route.protocol == "static"
    vlan = session.query(DeviceVlan).filter(
        DeviceVlan.device_id == device.id).first()
    assert vlan.vlan_id == 10 and vlan.name == "LAN"
    session.close()


# ---------------------------------------------------------------------------
# run_flow_listener entry point + §2.7 enrichment (coordinator flag)
# ---------------------------------------------------------------------------

def _fake_ioc_cache():
    """Minimal IOC cache: one malicious IP, feeds fetched."""
    return {"version": 1, "fetched_at": "2026-12-04T00:00:00",
            "feeds": {}, "warning_lists": {"ips": [], "cidrs": [],
                                           "domains": []},
            "indicators": {"1.2.3.4": {"type": "ip", "value": "1.2.3.4",
                                       "feeds": ["circl"],
                                       "first_seen": "2026-12-01",
                                       "last_seen": "2026-12-04",
                                       "context": {}}},
            "suppressed_count": 0, "size_bytes": 0}


def test_flow_enrichment_device_and_ioc(db):
    """enrich_flow_records: owning device by IP (never created) +
    IOC verdict from the local cache; no cache -> not_checked."""
    from backend.app.database import Base, SessionLocal, engine
    from backend.app.models import Device
    Base.metadata.create_all(bind=engine)
    session = SessionLocal()
    device = Device(ip="192.168.1.10", status="active")
    session.add(device)
    session.commit()
    recs = [{"src_ip": "192.168.1.10", "dst_ip": "1.2.3.4",
             "src_port": 1234, "dst_port": 80, "protocol": 6,
             "bytes": 1500, "packets": 10},
            {"src_ip": "192.168.1.10", "dst_ip": "9.9.9.9",
             "src_port": 1234, "dst_port": 443, "protocol": 6,
             "bytes": 10, "packets": 1}]
    flow.enrich_flow_records(session, recs, ioc_cache=_fake_ioc_cache())
    assert recs[0]["src_device_id"] == str(device.id)
    assert recs[0]["dst_device_id"] is None  # unknown IP stays unknown
    assert recs[0]["ioc_verdict"] == "malicious"
    assert recs[0]["ioc_severity"] == "high"  # exact match, one feed
    assert recs[1]["ioc_verdict"] == "clean"  # public IP, no match
    assert recs[1]["src_device_id"] == str(device.id)
    # No cache: verdict not_checked, device attribution still runs.
    recs2 = [{"src_ip": "192.168.1.10", "dst_ip": "1.2.3.4"}]
    flow.enrich_flow_records(session, recs2, ioc_cache=None)
    assert recs2[0]["ioc_verdict"] == "not_checked"
    assert recs2[0]["src_device_id"] == str(device.id)
    assert session.query(Device).count() == 1  # no device ever created
    session.close()


def test_store_flow_records_enriches_in_place(db):
    """store_flow_records enriches at storage time (not in the loop):
    the dicts carry the verdict after the call."""
    from backend.app.database import Base, SessionLocal, engine
    from backend.app.models import Device, FlowRecord
    Base.metadata.create_all(bind=engine)
    session = SessionLocal()
    session.add(Device(ip="192.168.1.10", status="active"))
    session.commit()
    recs = flow.parse_netflow_v5(_netflow_v5_packet(), "192.168.1.1")
    assert flow.store_flow_records(session, recs,
                                   ioc_cache=_fake_ioc_cache()) == 1
    assert recs[0]["src_device_id"] is not None
    assert recs[0]["ioc_verdict"] == "clean"  # dst 8.8.8.8: public DNS, never matched
    assert session.query(FlowRecord).count() == 1
    session.close()


def test_flow_session_ports_normalisation():
    """API shape {"ports": ["2055"]} and plain lists both work;
    garbage falls back to the defaults."""
    assert flow._normalise_ports({"ports": ["2055", "6343"]}) == (2055, 6343)
    assert flow._normalise_ports([2055, 4739]) == (2055, 4739)
    assert flow._normalise_ports(None) == flow.DEFAULT_PORTS
    assert flow._normalise_ports({"ports": ["banana", 99999]}) == flow.DEFAULT_PORTS


class _StopAfterFirstPollListener:
    """Test double for FlowListener: one batch of real parsed records,
    then flips the session row to stopped the way POST /flow/stop
    would (separate connection), so the loop must notice and exit."""
    constructed_ports = None

    def __init__(self, ports):
        self.ports = tuple(ports)
        _StopAfterFirstPollListener.constructed_ports = self.ports
        self.calls = 0

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def poll_once(self, timeout=0.5):
        self.calls += 1
        if self.calls == 1:
            return flow.parse_netflow_v5(_netflow_v5_packet(), "192.168.1.1")
        from datetime import datetime as _dt
        from backend.app.database import SessionLocal as _SL
        from backend.app.models import FlowSession as _FS
        s = _SL()
        row = s.query(_FS).filter(_FS.status == "listening").first()
        if row is not None:
            row.status = "stopped"
            row.stopped_at = _dt.utcnow()
            s.commit()
        s.close()
        return []


def test_run_flow_listener_stops_on_row_change(db):
    """run_flow_listener: reads ports from the row, stores a batch,
    re-reads the row each loop, exits when it flips to stopped, and
    updates records_received + stopped_at. No real UDP socket."""
    from backend.app.database import Base, SessionLocal, engine
    from backend.app.models import Device, FlowRecord, FlowSession
    Base.metadata.create_all(bind=engine)
    session = SessionLocal()
    session.add(Device(ip="192.168.1.10", status="active"))
    live = FlowSession(status="listening", ports={"ports": ["2055"]},
                       records_received=0)
    session.add(live)
    session.commit()
    session_id = str(live.id)
    session.close()
    out = flow.run_flow_listener(
        session_id, db_factory=SessionLocal,
        listener_factory=_StopAfterFirstPollListener)
    assert out["session_id"] == session_id
    assert out["status"] == "stopped", out
    assert out["records_received"] == 1, out
    assert out["ports"] == [2055]  # API string shape normalised
    assert out["ioc_hits"] == 0  # dst 8.8.8.8 is a public DNS resolver
    check = SessionLocal()
    row = check.query(FlowSession).filter(FlowSession.id == live.id).first()
    assert row.status == "stopped" and row.records_received == 1
    assert row.stopped_at is not None  # stamped by the stop, kept
    assert check.query(FlowRecord).count() == 1
    check.close()


def test_run_flow_listener_missing_and_already_stopped(db):
    """Missing session -> not_found; already-stopped session returns
    at once without binding any port (factory never called)."""
    import uuid as _uuid
    from backend.app.database import Base, SessionLocal, engine
    from backend.app.models import FlowSession
    Base.metadata.create_all(bind=engine)
    out = flow.run_flow_listener(str(_uuid.uuid4()), db_factory=SessionLocal)
    assert out == {"session_id": out["session_id"], "records_received": 0,
                   "status": "not_found"}
    session = SessionLocal()
    done = FlowSession(status="stopped", ports={"ports": ["2055"]},
                       records_received=3)
    session.add(done)
    session.commit()
    session_id = str(done.id)
    session.close()

    def _must_not_bind(ports):
        raise AssertionError("listener must not bind for a stopped session")

    out = flow.run_flow_listener(session_id, db_factory=SessionLocal,
                                 listener_factory=_must_not_bind)
    assert out["status"] == "stopped" and out["records_received"] == 3


def test_run_flow_listener_bind_failure_marks_session_stopped(db):
    """A listener that fails to bind must not leave the session
    "listening" forever: the row is marked stopped and the summary
    carries the error."""
    from backend.app.database import Base, SessionLocal, engine
    from backend.app.models import FlowSession
    Base.metadata.create_all(bind=engine)
    session = SessionLocal()
    live = FlowSession(status="listening", ports={"ports": ["2055"]},
                       records_received=0)
    session.add(live)
    session.commit()
    session_id = str(live.id)
    session.close()

    class _BindFails:
        def __init__(self, ports):
            raise OSError("address already in use")

    out = flow.run_flow_listener(session_id, db_factory=SessionLocal,
                                 listener_factory=_BindFails)
    assert out["status"] == "stopped", out
    assert "error" in out and "already in use" in out["error"]
    check = SessionLocal()
    row = check.query(FlowSession).filter(FlowSession.id == live.id).first()
    assert row.status == "stopped" and row.stopped_at is not None
    check.close()
