"""Config drift golden rules (1.29.0, §7.1) — pure tests.

One pass + one fail per rule. golden_checks returns one dict per
FAILURE (a pass returns nothing) — so a clean config returns [].
"""
from backend.app.services.config_drift.golden import (
    RULE_SETS,
    golden_checks,
    list_rule_sets,
    rule_set_for_role,
)

# A clean Cisco-style config: SSH only, NTP set, logging on, no
# telnet, no default SNMP community, no default credentials.
CLEAN = """hostname core-sw
ip ssh version 2
line vty 0 4
 transport input ssh
ntp server 192.168.1.1
logging host 192.168.1.23
snmp-server community MyPrivateCommunity RO
username admin privilege 15 secret 5 $1$notdefault
"""


def _failures(clean: str, role: str = "generic_network"):
    return {f["rule_id"]: f for f in golden_checks(clean, role)}


def test_clean_config_passes_everything():
    assert golden_checks(CLEAN) == []


def test_no_telnet_fails_when_telnet_enabled():
    bad = CLEAN + "line vty 0 4\n transport input telnet\n"
    f = _failures(bad)
    assert "no_telnet" in f
    assert f["no_telnet"]["severity"] == "medium"


def test_no_telnet_passes_with_ssh_only():
    assert "no_telnet" not in _failures(CLEAN)


def test_ntp_fails_when_no_ntp_server():
    bad = "\n".join(l for l in CLEAN.splitlines() if "ntp server" not in l) + "\n"
    f = _failures(bad)
    assert "ntp_configured" in f
    assert f["ntp_configured"]["severity"] == "medium"


def test_ntp_passes_when_configured():
    assert "ntp_configured" not in _failures(CLEAN)


def test_ssh_only_management_fails_when_http_enabled():
    bad = CLEAN + "ip http server\n"
    f = _failures(bad)
    assert "ssh_only_management" in f
    assert f["ssh_only_management"]["severity"] == "medium"


def test_ssh_only_management_passes_with_ssh_only():
    assert "ssh_only_management" not in _failures(CLEAN)


def test_snmp_not_default_fails_on_public():
    bad = CLEAN.replace("MyPrivateCommunity", "public")
    f = _failures(bad)
    assert "snmp_not_default" in f
    assert f["snmp_not_default"]["severity"] == "high"


def test_snmp_not_default_fails_on_private():
    bad = CLEAN.replace("MyPrivateCommunity", "private")
    f = _failures(bad)
    assert "snmp_not_default" in f


def test_snmp_not_default_passes_with_custom_community():
    assert "snmp_not_default" not in _failures(CLEAN)


def test_logging_fails_when_no_logging_host():
    bad = "\n".join(l for l in CLEAN.splitlines() if "logging host" not in l) + "\n"
    f = _failures(bad)
    assert "logging_configured" in f
    assert f["logging_configured"]["severity"] == "medium"


def test_logging_passes_when_configured():
    assert "logging_configured" not in _failures(CLEAN)


def test_no_default_credentials_fails_on_admin_admin():
    bad = CLEAN.replace("secret 5 $1$notdefault", "password 0 admin")
    bad = bad.replace("username admin", "username admin")
    f = _failures(bad)
    assert "no_default_credentials" in f
    assert f["no_default_credentials"]["severity"] == "high"


def test_no_default_credentials_passes_with_strong_secret():
    assert "no_default_credentials" not in _failures(CLEAN)


def test_opnsense_role_skips_telnet_rule():
    # The OPNsense rule set has no telnet rule (no VTY lines in
    # config.xml) — a telnet-shaped line must not fail it.
    assert "no_telnet" not in RULE_SETS["opnsense_firewall"]["rules"]
    f = _failures(CLEAN + "line vty 0 4\n transport input telnet\n",
                  role="opnsense_firewall")
    assert "no_telnet" not in f


def test_unknown_role_falls_back_to_generic():
    assert rule_set_for_role("not_a_role") == RULE_SETS["generic_network"]


def test_list_rule_sets_covers_all_roles():
    sets = list_rule_sets()
    assert {s["role"] for s in sets} >= {
        "generic_network", "cisco_ios_access_switch", "opnsense_firewall",
        "meraki_mx", "generic_firewall"}
    for s in sets:
        assert s["rules"], f"rule set {s['role']} has no rules"
