"""Config drift normaliser (1.29.0, §6.1) — pure tests.

The strip-list is the quiet danger in drift detection: a pattern
that is too wide silently erases real changes, and one that is too
narrow pages Mo every night about a timestamp. Every strip-list
entry gets a before/after pair that MUST hash identically, and every
real change gets a pair that MUST NOT.
"""
from backend.app.services.config_drift.normalise import (
    NORMALISER_VERSION,
    is_version_only_diff,
    mask_secrets,
    normalise,
    normalise_json,
    unified_diff,
)


def _hash(clean: str, family: str) -> str:
    return normalise(clean, family)[1]


# --- Strip-list pairs: these MUST hash identically --------------------

def test_ios_last_change_timestamp_stripped():
    a = "! Last configuration change at 09:41:12 UTC Mon Dec 1 2026 by admin\nhostname core-sw\n"
    b = "! Last configuration change at 14:02:55 UTC Tue Dec 2 2026 by admin\nhostname core-sw\n"
    assert _hash(a, "cisco_ios") == _hash(b, "cisco_ios")


def test_ios_byte_count_stripped():
    a = "Current configuration : 4821 bytes\nhostname core-sw\n"
    b = "Current configuration : 4910 bytes\nhostname core-sw\n"
    assert _hash(a, "cisco_ios") == _hash(b, "cisco_ios")


def test_ios_uptime_stripped():
    a = "! uptime is 3 weeks, 2 days, 4 hours, 11 minutes\nhostname core-sw\n"
    b = "! uptime is 3 weeks, 2 days, 5 hours, 02 minutes\nhostname core-sw\n"
    assert _hash(a, "cisco_ios") == _hash(b, "cisco_ios")


def test_junos_last_commit_stripped():
    a = "# Last commit: 2026-12-01 09:41:12 UTC by admin\nset system host-name edge\n"
    b = "# Last commit: 2026-12-02 14:02:55 UTC by admin\nset system host-name edge\n"
    assert _hash(a, "juniper_junos") == _hash(b, "juniper_junos")


def test_mikrotik_export_header_stripped():
    a = "# dec/01/2026 09:41:12 by RouterOS 7.16\n/interface bridge add name=bridge1\n"
    b = "# dec/02/2026 14:02:55 by RouterOS 7.16\n/interface bridge add name=bridge1\n"
    assert _hash(a, "mikrotik") == _hash(b, "mikrotik")


def test_opnsense_revision_and_last_change_stripped():
    a = "<opnsense><system><revision>1842</revision><last_change>1764566472</last_change><hostname>opnsense</hostname></system></opnsense>\n"
    b = "<opnsense><system><revision>1843</revision><last_change>1764652975</last_change><hostname>opnsense</hostname></system></opnsense>\n"
    assert _hash(a, "opnsense") == _hash(b, "opnsense")


def test_fortios_build_stamp_stripped():
    a = "#build 2026110109\nconfig system global\n    set hostname fw1\nend\n"
    b = "#build 2026120207\nconfig system global\n    set hostname fw1\nend\n"
    assert _hash(a, "fortios") == _hash(b, "fortios")


def test_trailing_whitespace_and_blank_lines_do_not_drift():
    a = "hostname core-sw   \n\ninterface Gi0/1\n"
    b = "hostname core-sw\ninterface Gi0/1\n"
    assert _hash(a, "cisco_ios") == _hash(b, "cisco_ios")


def test_json_volatile_fields_stripped():
    a = '{"hostname": "mx1", "lastReportedAt": "2026-12-01T09:41:12Z", "lastSeen": "2026-12-01T09:41:12Z"}'
    b = '{"hostname": "mx1", "lastReportedAt": "2026-12-02T14:02:55Z", "lastSeen": "2026-12-02T14:02:55Z"}'
    assert normalise_json(a)[1] == normalise_json(b)[1]


def test_json_key_order_does_not_drift():
    a = '{"a": 1, "b": 2}'
    b = '{"b": 2, "a": 1}'
    assert normalise_json(a)[1] == normalise_json(b)[1]


# --- Real changes: these MUST hash differently -------------------------

def test_real_acl_change_not_stripped():
    a = "access-list 101 permit tcp any any eq 22\n"
    b = "access-list 101 permit tcp any any eq 3389\n"
    assert _hash(a, "cisco_ios") != _hash(b, "cisco_ios")


def test_real_hostname_change_not_stripped():
    a = "hostname core-sw\n"
    b = "hostname core-sw-2\n"
    assert _hash(a, "cisco_ios") != _hash(b, "cisco_ios")


def test_opnsense_rule_content_not_stripped():
    a = "<opnsense><filter><rule><action>pass</action><destination><port>22</port></destination></rule></filter></opnsense>\n"
    b = "<opnsense><filter><rule><action>pass</action><destination><port>3389</port></destination></rule></filter></opnsense>\n"
    assert _hash(a, "opnsense") != _hash(b, "opnsense")


def test_added_vlan_not_stripped():
    a = "vlan 10\n name Users\n"
    b = "vlan 10\n name Users\nvlan 20\n name Guests\n"
    assert _hash(a, "cisco_ios") != _hash(b, "cisco_ios")


def test_removed_line_not_stripped():
    a = "no ip http server\nsnmp-server community public RO\n"
    b = "no ip http server\n"
    assert _hash(a, "cisco_ios") != _hash(b, "cisco_ios")


def test_line_order_is_significant():
    # Order is preserved by design (§6.1): a reordered config is a
    # different config, not a strip-list artefact.
    a = "line one\nline two\n"
    b = "line two\nline one\n"
    assert _hash(a, "cisco_ios") != _hash(b, "cisco_ios")


# --- Version-only diff (§6.2) ------------------------------------------

def test_version_only_diff_is_info():
    old = "version 15.2\nhostname core-sw\n"
    new = "version 15.5\nhostname core-sw\n"
    assert is_version_only_diff(old, new) is True


def test_version_plus_real_change_is_not_version_only():
    old = "version 15.2\nhostname core-sw\n"
    new = "version 15.5\nhostname core-sw-2\n"
    assert is_version_only_diff(old, new) is False


# --- Secret masking (§6.5) ---------------------------------------------

def test_mask_secrets_keeps_field_name_hides_value():
    line = "snmp-server community SuperSecret123 RO"
    masked = mask_secrets(line)
    assert "SuperSecret123" not in masked
    assert "snmp-server community" in masked
    assert "***" in masked


def test_mask_secrets_is_idempotent():
    line = "snmp-server community SuperSecret123 RO"
    once = mask_secrets(line)
    assert mask_secrets(once) == once


def test_mask_secrets_masks_xml_password():
    xml = "<opnsense><system><password>hunter2hunter2</password></system></opnsense>"
    masked = mask_secrets(xml)
    assert "hunter2hunter2" not in masked
    assert "<password>***</password>" in masked


def test_unified_diff_is_redacted():
    old = "hostname a\nsnmp-server community SuperSecret123 RO\n"
    new = "hostname b\nsnmp-server community SuperSecret123 RO\n"
    diff = unified_diff(old, new)
    assert "SuperSecret123" not in diff
    assert "-hostname a" in diff
    assert "+hostname b" in diff


def test_normaliser_version_is_recorded():
    assert NORMALISER_VERSION == 1
