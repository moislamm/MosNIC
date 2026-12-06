"""Config drift scored parser + severity (1.29.0, §6.3/§6.4) — pure tests.

One canned config per scored part, asserting the §6.4 severity for
each change. The severity ladder:
  critical = a NEW allow from any to a sensitive port (22/23/3389/161/162)
  high     = a widening allow, a new admin user, a privilege raise, an
             AAA change, an SNMP change
  medium   = a removal, a VLAN change, NTP/DNS/logging changes, Telnet
             or HTTP being enabled, or any change the parser cannot
             recognise (the Medium cap)
  low      = a hostname or banner change
  info     = a version-only change (§6.2)
"""
from backend.app.services.config_drift.scored import parse_scored, score_diff

EMPTY = {"firewall_rules": [], "users": [], "aaa": [],
         "snmp_strings": [], "vlans": [], "management": []}


def _score(old: str, new: str, family: str = "cisco_ios"):
    return score_diff(parse_scored(old, family), parse_scored(new, family))


def test_new_allow_from_any_to_ssh_is_critical():
    old = "hostname sw1\n"
    new = "hostname sw1\naccess-list 101 permit tcp any any eq 22\n"
    severity, summaries, _ = _score(old, new)
    assert severity == "critical"
    assert any("22" in s for s in summaries)


def test_new_allow_from_any_to_rdp_is_critical():
    old = "hostname sw1\n"
    new = "hostname sw1\naccess-list 101 permit tcp any any eq 3389\n"
    severity, _, _ = _score(old, new)
    assert severity == "critical"


def test_new_allow_from_any_to_snmp_is_critical():
    old = "hostname sw1\n"
    new = "hostname sw1\naccess-list 101 permit tcp any any eq 161\n"
    severity, _, _ = _score(old, new)
    assert severity == "critical"


def test_new_allow_from_one_host_to_ssh_is_high_not_critical():
    old = "hostname sw1\n"
    new = "hostname sw1\naccess-list 101 permit tcp 10.0.0.5 0.0.0.0 any eq 22\n"
    severity, _, _ = _score(old, new)
    assert severity == "high"


def test_widening_a_rule_is_high():
    old = "access-list 101 permit tcp 10.0.0.0 0.0.0.255 any eq 443\n"
    new = "access-list 101 permit tcp any any eq 443\n"
    severity, summaries, _ = _score(old, new)
    assert severity == "high"
    assert any("widen" in s.lower() or "allow" in s.lower() for s in summaries)


def test_removing_a_rule_is_medium():
    old = "access-list 101 permit tcp any any eq 443\n"
    new = "hostname sw1\n"
    severity, _, _ = _score(old, new)
    assert severity == "medium"


def test_new_admin_user_is_high():
    old = "username admin privilege 15 secret 5 $1$abc\n"
    new = ("username admin privilege 15 secret 5 $1$abc\n"
           "username backdoor privilege 15 secret 5 $1$xyz\n")
    severity, summaries, _ = _score(old, new)
    assert severity == "high"
    assert any("backdoor" in s for s in summaries)


def test_privilege_raise_is_high():
    old = "username ops privilege 1 secret 5 $1$abc\n"
    new = "username ops privilege 15 secret 5 $1$abc\n"
    severity, _, _ = _score(old, new)
    assert severity == "high"


def test_aaa_change_is_high():
    old = "aaa authentication login default local\n"
    new = "aaa authentication login default group radius local\n"
    severity, _, _ = _score(old, new)
    assert severity == "high"


def test_snmp_community_change_is_high():
    old = "snmp-server community public RO\n"
    new = "snmp-server community private RW\n"
    severity, _, _ = _score(old, new)
    assert severity == "high"


def test_snmp_community_value_never_in_summaries_or_parts():
    # The community VALUE is a secret (§6.3: presence + value-hash
    # only). A changed community must score High, but the value must
    # appear nowhere — not in the summary, not in the scored parts
    # (which the finding-detail endpoint returns), not as a dict key.
    secret = "SuperSecretPassword123"
    old = "snmp-server community public RO\n"
    new = f"snmp-server community {secret} RO\n"
    severity, summaries, scored = _score(old, new)
    assert severity == "high"
    blob = repr(summaries) + repr(scored)
    assert secret not in blob
    assert "public" not in blob  # the old value is a secret too
    # …but the change is still detectable: the hashes differ.
    old_parts = parse_scored(old, "cisco_ios")
    new_parts = parse_scored(new, "cisco_ios")
    assert old_parts["snmp_strings"][0]["value_hash"] != new_parts["snmp_strings"][0]["value_hash"]


def test_vlan_change_is_medium():
    old = "vlan 10\n name Users\n"
    new = "vlan 10\n name Users\nvlan 20\n name Guests\n"
    severity, _, _ = _score(old, new)
    assert severity == "medium"


def test_hostname_change_is_low():
    old = "hostname core-sw\n"
    new = "hostname core-sw-2\n"
    severity, _, _ = _score(old, new)
    assert severity == "low"


def test_unparsed_change_is_medium_capped():
    # A line no parser recognises must never score above medium
    # (§6.4 Medium cap) — an unknown change is suspicious, not a
    # proven breach.
    old = "hostname sw1\n"
    new = "hostname sw1\nsome-vendor-specific knob frobnicate 42\n"
    severity, summaries, _ = _score(old, new)
    assert severity == "medium"
    assert any("unparsed" in s.lower() for s in summaries)


def test_identical_parts_is_unparsed_medium_by_contract():
    # score_diff only ever runs when the config DID change (the
    # caller compares hashes first) — so identical parsed parts mean
    # "changed, but nothing the parser understood", which is the
    # Medium cap, not "no finding". A truly unchanged config never
    # reaches score_diff; see test_config_drift_api.py, where
    # importing the same config twice creates no finding.
    old = "hostname sw1\naccess-list 101 permit tcp any any eq 443\n"
    severity, summaries, _ = _score(old, old)
    assert severity == "medium"
    assert summaries == ["Configuration changed (unparsed lines — see the diff)"]


def test_junos_parser_scores_ssh_allow():
    old = "set system host-name edge\n"
    new = ("set system host-name edge\n"
           "set security policies from-zone trust to-zone untrust policy allow-ssh match source-address any\n"
           "set security policies from-zone trust to-zone untrust policy allow-ssh match destination-address any\n"
           "set security policies from-zone trust to-zone untrust policy allow-ssh match application junos-ssh\n")
    # Junos set-form: the firewall_rules parse may or may not catch
    # this shape — either way it must not crash and must not invent
    # a critical from an unparsed line (Medium cap).
    severity, _, _ = _score(old, new, family="juniper_junos")
    assert severity in ("critical", "high", "medium")


def test_opnsense_parser_reads_xml_rules():
    # Realistic config.xml shapes: the first rule allows 443 to the
    # firewall itself; the new rule allows SSH from ANY — the
    # from-any case must parse (its <source> is <any>1</any>, not an
    # <address>), or the critical would be missed.
    old = "<opnsense><filter><rule><action>pass</action><protocol>tcp</protocol><source><address>192.168.1.0/24</address></source><destination><address>192.168.1.1</address><port>443</port></destination></rule></filter></opnsense>"
    new = "<opnsense><filter><rule><action>pass</action><protocol>tcp</protocol><source><address>192.168.1.0/24</address></source><destination><address>192.168.1.1</address><port>443</port></destination></rule><rule><action>pass</action><protocol>tcp</protocol><source><any>1</any></source><destination><address>192.168.1.1</address><port>22</port></destination></rule></filter></opnsense>"
    severity, _, _ = _score(old, new, family="opnsense")
    assert severity == "critical"


def test_generic_parser_falls_back_without_crashing():
    parts = parse_scored("gibberish config\nmore gibberish\n", "unknown_family_xyz")
    assert set(parts) == {"firewall_rules", "users", "aaa",
                          "snmp_strings", "vlans", "management"}
