"""1.10.7 ARP-sync parser tests (pure functions, no I/O, no DB).

Canned outputs are realistic vendor-format samples:
- OPNsense ARP JSON: the flat row shape of
  ``GET /api/diagnostics/interface/getArp`` (OPNsense wiki,
  development/api/core/diagnostics) — IP/MAC/interface rows.
- BSD ``arp -an``: FreeBSD arp(8) format, as OPNsense prints it
  over SSH.
- Cisco ``show ip arp`` / ``show arp`` / ``show ip arp vrf all``:
  the column layouts of the Cisco IOS, ASA and Nexus 9000 NX-OS
  10.3 command references (see parse docstrings) — dotted-hex
  MACs, ``Incomplete`` entries, VRF-tagged rows.
- SNMP varbinds: ``ipNetToMediaTable`` (.22) and
  ``ipNetToPhysicalTable`` (.35) shapes, as a walk would return
  them (OCTET STRING physAddress, IpAddress netAddress).
"""
from __future__ import annotations

from backend.app.services.arp_clients import (
    is_rfc1918_ip,
    normalise_mac,
    parse_bsd_arp,
    parse_cisco_arp_text,
    parse_opnsense_arp,
    parse_snmp_varbinds,
)

# --- normalise_mac ---------------------------------------------------------

NORMALISE_CASES = [
    # (input, expected)
    ("AA:BB:CC:DD:EE:FF", "AA:BB:CC:DD:EE:FF"),
    ("aa:bb:cc:dd:ee:ff", "AA:BB:CC:DD:EE:FF"),
    ("AA-BB-CC-DD-EE-FF", "AA:BB:CC:DD:EE:FF"),
    ("aabb.ccdd.eeff", "AA:BB:CC:DD:EE:FF"),   # Cisco dotted-hex
    ("AABB.CCDD.EEFF", "AA:BB:CC:DD:EE:FF"),
    ("aabbccddeeff", "AA:BB:CC:DD:EE:FF"),     # bare hex
    ("  aa:bb:cc:dd:ee:ff  ", "AA:BB:CC:DD:EE:FF"),
    ("Incomplete", None),
    ("(incomplete)", None),
    ("", None),
    (None, None),
    ("not-a-mac", None),
    ("AA:BB:CC:DD:EE", None),                  # too short
    ("AA:BB:CC:DD:EE:FF:00", None),            # too long
    ("GG:BB:CC:DD:EE:FF", None),               # non-hex
    ("00:00:00:00:00:00", None),               # all-zero is not a host MAC
    ("FF:FF:FF:FF:FF:FF", None),               # broadcast is not a host MAC
]


def test_normalise_mac_cases():
    for raw, expected in NORMALISE_CASES:
        assert normalise_mac(raw) == expected, raw


# --- OPNsense JSON -----------------------------------------------------------

OPNSENSE_PAYLOAD = [
    {"ip": "192.168.1.18", "mac": "aa:bb:cc:dd:ee:ff", "interface": "lan",
     "hostname": "homeassistant"},
    {"ip": "192.168.4.15", "mac": "00:11:22:33:44:55", "interface": "opt1"},
    {"ip": "192.168.1.1", "mac": "0011.2233.4455", "interface": "lan"},
    {"ip": "192.168.1.99", "interface": "lan"},              # malformed: no MAC
    {"mac": "aa:bb:cc:dd:ee:01", "interface": "lan"},          # malformed: no IP
    {"ip": "192.168.1.100", "mac": "not-a-mac", "interface": "lan"},  # bad MAC
    "not-a-row",                                              # malformed: not a dict
]


def test_parse_opnsense_flat_list():
    rows, skipped = parse_opnsense_arp(OPNSENSE_PAYLOAD)
    assert [r.ip for r in rows] == ["192.168.1.18", "192.168.4.15", "192.168.1.1"]
    assert rows[0].mac == "AA:BB:CC:DD:EE:FF"
    assert rows[0].interface == "lan"
    assert rows[0].hostname == "homeassistant"
    assert rows[2].mac == "00:11:22:33:44:55"  # dotted-hex normalised
    assert skipped == 4


def test_parse_opnsense_wrapped_and_alt_keys():
    payload = {"rows": [
        {"ipaddr": "192.168.6.5", "macaddr": "b8:27:eb:00:11:22",
         "ifdescr": "opt2"},
        {"address": "192.168.6.6", "hwaddr": "B8-27-EB-00-11-33",
         "intf": "opt2"},
    ]}
    rows, skipped = parse_opnsense_arp(payload)
    assert len(rows) == 2 and skipped == 0
    assert rows[0].mac == "B8:27:EB:00:11:22"
    assert rows[1].mac == "B8:27:EB:00:11:33"


def test_parse_opnsense_tolerates_empty_and_junk():
    assert parse_opnsense_arp([]) == ([], 0)
    assert parse_opnsense_arp({}) == ([], 0)
    assert parse_opnsense_arp("junk") == ([], 0)


# --- BSD arp -an -------------------------------------------------------------

BSD_ARP = """\
? (192.168.1.1) at 00:11:22:33:44:55 on em0 expires in 1179 seconds [ethernet]
? (192.168.1.18) at aa:bb:cc:dd:ee:ff on em0 expires in 1100 seconds [ethernet]
? (192.168.4.15) at 00:1b:2f:aa:bb:cc on em1 expires in 900 seconds [ethernet]
? (192.168.1.99) at (incomplete) on em0 expires in 0 seconds [ethernet]
"""


def test_parse_bsd_arp():
    rows, skipped = parse_bsd_arp(BSD_ARP)
    assert [r.ip for r in rows] == ["192.168.1.1", "192.168.1.18", "192.168.4.15"]
    assert rows[0].mac == "00:11:22:33:44:55"
    assert rows[0].interface == "em0"
    assert rows[2].interface == "em1"
    assert skipped == 1  # the (incomplete) row


# --- Cisco CLI ---------------------------------------------------------------

# IOS / Catalyst `show ip arp` (Cisco IOS command reference):
# Protocol Address Age Hardware Addr Type Interface
IOS_SHOW_IP_ARP = """\
Protocol  Address          Age (min)  Hardware Addr   Type   Interface
Internet  192.168.1.1            0   0011.2233.4455  ARPA   GigabitEthernet0/0
Internet  192.168.1.18          12   aabb.ccdd.eeff  ARPA   Vlan12
Internet  192.168.1.20           4   0011.2233.4466  ARPA   Vlan12
Internet  192.168.1.99           -   Incomplete      ARPA   Vlan12
"""


def test_parse_cisco_show_ip_arp():
    rows, skipped = parse_cisco_arp_text(IOS_SHOW_IP_ARP)
    assert [r.ip for r in rows] == ["192.168.1.1", "192.168.1.18", "192.168.1.20"]
    assert rows[0].mac == "00:11:22:33:44:55"
    assert rows[0].interface == "GigabitEthernet0/0"
    assert rows[1].mac == "AA:BB:CC:DD:EE:FF"
    assert rows[1].interface == "Vlan12"
    assert skipped == 1  # Incomplete


# ASA `show arp` (ASA command reference): Interface IP MAC Age —
# the interface comes FIRST, unlike IOS.
ASA_SHOW_ARP = """\
        inside 192.168.1.1 aabb.ccdd.eeff  5
        inside 192.168.1.18 0011.2233.4455  12
        outside 203.0.113.1 0011.2233.4466  3
"""


def test_parse_cisco_show_arp_asa():
    rows, skipped = parse_cisco_arp_text(ASA_SHOW_ARP)
    assert [r.ip for r in rows] == ["192.168.1.1", "192.168.1.18", "203.0.113.1"]
    assert rows[0].interface == "inside"
    assert rows[0].mac == "AA:BB:CC:DD:EE:FF"
    assert rows[2].interface == "outside"
    assert skipped == 0


# ASA `show arp detail` adds a second line per entry (age detail);
# the parser must still take the binding line and ignore the rest.
ASA_SHOW_ARP_DETAIL = """\
        inside 192.168.1.1 aabb.ccdd.eeff  5
                flags: 0x2, type: dynamic, state: complete
        dmz 192.168.6.5 0011.2233.4455  9
"""


def test_parse_cisco_show_arp_detail():
    rows, skipped = parse_cisco_arp_text(ASA_SHOW_ARP_DETAIL)
    assert [r.ip for r in rows] == ["192.168.1.1", "192.168.6.5"]
    assert rows[0].interface == "inside"


# NX-OS `show ip arp vrf all` (Nexus 9000 NX-OS 10.3 command
# reference): Address Age MAC Address Interface [VRF].
NXOS_SHOW_IP_ARP_VRF_ALL = """\
Flags: * - Adjacencies learnt on non-active FHRP router
       + - Adjacencies synced via CFSoE

IP ARP Table for all VRFs
Total number of entries: 3
Address         Age       MAC Address     Interface  VRF
192.168.1.1    00:00:05  0011.2233.4455  Ethernet1/1  default
192.168.1.18   00:01:12  aabb.ccdd.eeff  Vlan12  management
192.168.6.5    00:00:44  0011.2233.4466  Ethernet1/2  default
"""


def test_parse_nxos_show_ip_arp_vrf_all():
    rows, skipped = parse_cisco_arp_text(NXOS_SHOW_IP_ARP_VRF_ALL)
    assert [r.ip for r in rows] == ["192.168.1.1", "192.168.1.18", "192.168.6.5"]
    assert rows[0].interface == "Ethernet1/1 (VRF default)"
    assert rows[1].interface == "Vlan12 (VRF management)"
    assert rows[1].mac == "AA:BB:CC:DD:EE:FF"
    assert skipped == 0


# NX-OS plain `show ip arp` (no VRF column).
NXOS_SHOW_IP_ARP = """\
IP ARP Table
Total number of entries: 2
Address         Age       MAC Address     Interface
192.168.1.1    00:00:03  0011.2233.4455  Ethernet1/1
192.168.1.18   00:00:09  aabb.ccdd.eeff  Vlan12
"""


def test_parse_nxos_show_ip_arp():
    rows, skipped = parse_cisco_arp_text(NXOS_SHOW_IP_ARP)
    assert len(rows) == 2 and skipped == 0
    assert rows[0].interface == "Ethernet1/1"


def test_parse_cisco_empty_is_zero_rows():
    # An L2-only switch's `show ip arp`: headers, (almost) nothing.
    rows, skipped = parse_cisco_arp_text(
        "Protocol  Address          Age (min)  Hardware Addr   Type   Interface\n")
    assert rows == [] and skipped == 0


# --- SNMP varbinds -----------------------------------------------------------

def _octets(hexstr: str) -> bytes:
    return bytes.fromhex(hexstr)


def test_parse_snmp_ip_net_to_media_table():
    # .22: .1.3.6.1.2.1.4.22.1.<col>.<ifIndex>.<ip...>
    # col 2 = physAddress, col 3 = netAddress.
    varbinds = [
        ("1.3.6.1.2.1.4.22.1.2.3.192.168.1.18", _octets("aabbccddeeff")),
        ("1.3.6.1.2.1.4.22.1.3.3.192.168.1.18", "192.168.1.18"),
        ("1.3.6.1.2.1.4.22.1.2.1.192.168.1.1", _octets("001122334455")),
        ("1.3.6.1.2.1.4.22.1.3.1.192.168.1.1", "192.168.1.1"),
        # A row with no MAC (incomplete on the agent) is skipped.
        ("1.3.6.1.2.1.4.22.1.3.4.192.168.1.99", "192.168.1.99"),
    ]
    rows, skipped, table = parse_snmp_varbinds(varbinds)
    assert table == ".22"
    assert {r.ip: r.mac for r in rows} == {
        "192.168.1.18": "AA:BB:CC:DD:EE:FF",
        "192.168.1.1": "00:11:22:33:44:55",
    }
    assert skipped == 1


def test_parse_snmp_ip_net_to_physical_table():
    # .35: .1.3.6.1.2.1.4.35.1.<col>.<ifIndex>.<addrType>.<ip...>
    # col 3 = physAddress, col 4 = netAddress (addrType 1 = IPv4).
    varbinds = [
        ("1.3.6.1.2.1.4.35.1.3.3.1.192.168.1.18", _octets("aabbccddeeff")),
        ("1.3.6.1.2.1.4.35.1.4.3.1.192.168.1.18", "192.168.1.18"),
        ("1.3.6.1.2.1.4.35.1.3.1.1.192.168.6.5", _octets("001122334466")),
        ("1.3.6.1.2.1.4.35.1.4.1.1.192.168.6.5", "192.168.6.5"),
    ]
    rows, skipped, table = parse_snmp_varbinds(varbinds)
    assert table == ".35"
    assert {r.ip: r.mac for r in rows} == {
        "192.168.1.18": "AA:BB:CC:DD:EE:FF",
        "192.168.6.5": "00:11:22:33:44:66",
    }
    assert skipped == 0


def test_parse_snmp_ip_from_oid_suffix_when_value_missing():
    # netAddress missing: the IP is read off the OID suffix.
    varbinds = [
        ("1.3.6.1.2.1.4.22.1.2.2.192.168.1.20", _octets("001122334477")),
    ]
    rows, skipped, table = parse_snmp_varbinds(varbinds)
    assert [(r.ip, r.mac) for r in rows] == [("192.168.1.20", "00:11:22:33:44:77")]


# --- scoping -----------------------------------------------------------------

def test_is_rfc1918_ip_scoping():
    assert is_rfc1918_ip("192.168.1.18")
    assert is_rfc1918_ip("10.0.0.5")
    assert is_rfc1918_ip("172.16.0.1")
    assert is_rfc1918_ip("172.31.255.254")
    assert not is_rfc1918_ip("203.0.113.1")   # WAN / ISP side
    assert not is_rfc1918_ip("8.8.8.8")
    assert not is_rfc1918_ip("172.32.0.1")    # just outside 172.16/12
    assert not is_rfc1918_ip("127.0.0.1")     # loopback is not inventory
    assert not is_rfc1918_ip("not-an-ip")
    assert not is_rfc1918_ip(None)
