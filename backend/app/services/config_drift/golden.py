"""Golden-baseline rules (1.29.0, config-drift-brief.md §7.1).

Pure functions — no DB, no network.

A golden baseline is an approved template per device ROLE
(e.g. cisco_ios_access_switch, opnsense_firewall, meraki_mx), plus
a rule set of CIS-style checks. MosNIC does NOT ship with correct
CIS templates for every vendor — the rule CHECKS below are the
seed; the templates are Mo's, approved by Mo from his own configs
(§7.1, Mo's Q10 answer: seed CIS-style checks from his own
configs, for him to approve).

Golden checks run on every collection, against the clean config,
and each failure is a drift finding of its own (severity per
§6.4). A golden failure on a device that has NEVER changed is
still a finding: the device was non-compliant all along, and drift
checks are how Mo finds out.
"""
from __future__ import annotations

import re

# The default-credential list is the default-creds engine's data
# (scanner/default_creds.py DEFAULT_CREDENTIALS — exactly 8 pairs).
# That module imports the nmap runner at module level, so it is
# imported lazily here; the inline copy below is ONLY the fallback
# for contexts where the scanner package cannot be imported, and
# must be kept identical to the scanner list.
_FALLBACK_DEFAULT_CREDENTIALS: tuple[tuple[str, str], ...] = (
    ("admin", "admin"), ("admin", "password"), ("root", "root"),
    ("admin", "1234"), ("admin", "admin123"), ("user", "user"),
    ("root", "password"), ("admin", "12345"),
)


def default_credentials() -> tuple[tuple[str, str], ...]:
    """The default-creds engine's credential list, as data."""
    try:
        from scanner.default_creds import DEFAULT_CREDENTIALS
        return tuple(DEFAULT_CREDENTIALS)
    except Exception:
        return _FALLBACK_DEFAULT_CREDENTIALS


# A rule: (id, label, severity, check(clean, parts) -> str | None)
# — returns None when the config PASSES, else a plain-words detail
# of the failure. `parts` is the parsed structure from scored.py
# (parse_scored), so rules can use parsed data instead of regexes
# where the parser already understood the config.

def _rule_no_telnet(clean: str, parts: dict) -> str | None:
    for m in parts.get("management", []):
        if m.get("kind") == "vty_transport" and "telnet" in str(m.get("value", "")).lower():
            return "Telnet is an accepted management transport — use SSH only"
    if re.search(r"(?im)^\s*transport input.*\btelnet\b", clean):
        return "Telnet is an accepted management transport — use SSH only"
    if re.search(r"(?im)^telnet\s+server\s+enable", clean):
        return "Telnet server is enabled — use SSH only"
    return None


def _rule_ntp_configured(clean: str, parts: dict) -> str | None:
    if any(m.get("kind") == "ntp" for m in parts.get("management", [])):
        return None
    if re.search(r"(?im)^\s*(ntp server|set system ntp server|timeserver)", clean):
        return None
    if re.search(r"(?i)<ntp>.*?<enabled>1</enabled>", clean, re.DOTALL):
        return None
    return "No NTP server configured — time (and the evidence chain) drifts"


def _rule_ssh_only_management(clean: str, parts: dict) -> str | None:
    for m in parts.get("management", []):
        if m.get("kind") == "http":
            return "HTTP management is enabled — HTTPS/SSH only, or a named exception"
    if re.search(r"(?im)^ip http server\s*$", clean):
        return "HTTP management is enabled — HTTPS/SSH only, or a named exception"
    return None


def _rule_snmp_not_default(clean: str, parts: dict) -> str | None:
    # The parsed community "name" is a value-hash, never the value
    # (§6.3) — so a default is detected by comparing the hash against
    # the hashes of "public"/"private", plus the direct regex on the
    # clean text as a second net.
    from .scored import _community_value_hash
    default_hashes = {_community_value_hash("public"),
                      _community_value_hash("private")}
    for s in parts.get("snmp_strings", []):
        if str(s.get("value_hash", "")) in default_hashes:
            return "SNMP community is the factory default — change it"
    if re.search(r"(?i)snmp-server community\s+(public|private)\b", clean):
        return "SNMP community is the factory default — change it"
    if re.search(r"(?i)<snmpd>.*?<community>(public|private)</community>", clean, re.DOTALL):
        return "SNMP community is the factory default — change it"
    return None


def _rule_logging_configured(clean: str, parts: dict) -> str | None:
    if any(m.get("kind") == "logging" for m in parts.get("management", [])):
        return None
    if re.search(r"(?im)^\s*(logging (host|trap|on)|set system syslog host)", clean):
        return None
    if re.search(r"(?i)<syslog>.*?<target>", clean, re.DOTALL):
        return None
    return "No logging host configured — the device's own logs go nowhere"


def _rule_no_default_credentials(clean: str, parts: dict) -> str | None:
    """Cross-check against the default-creds engine's list: a local
    user whose password is a factory default. Configs store hashes,
    not plaintext, so this can only catch plaintext `password 0`
    entries and named defaults — a hashed default is NOT detectable
    here and is NOT claimed as checked."""
    creds = default_credentials()
    for line in clean.splitlines():
        # `username X password 0 Y` and the common `username X
        # privilege 15 password 0 Y` form (a privilege-15 default
        # login is still a default login).
        m = re.match(r"(?i)^username\s+(\S+)(?:\s+privilege\s+\d+)?\s+password\s+0\s+(\S+)",
                     line.strip())
        if m and (m.group(1), m.group(2)) in creds:
            return f"User {m.group(1)} has a factory-default password — change it"
    return None


# rule id -> (label, severity, check)
_RULES: dict[str, tuple[str, str, object]] = {
    "no_telnet": ("No Telnet", "medium", _rule_no_telnet),
    "ntp_configured": ("NTP configured", "medium", _rule_ntp_configured),
    "ssh_only_management": ("SSH-only management", "medium", _rule_ssh_only_management),
    "snmp_not_default": ("SNMP community is not a factory default", "high", _rule_snmp_not_default),
    "logging_configured": ("Logging host configured", "medium", _rule_logging_configured),
    "no_default_credentials": ("No factory-default credentials", "high", _rule_no_default_credentials),
}

# Rule set per device role. "generic_network" is the fallback for a
# role with no specific set — every role gets the same six checks
# in v1; roles differ only in which checks apply (a role that has
# no SNMP at all still gets the SNMP check — a community appearing
# later is still a failure, and the check passes silently until
# then). Phase 2 may add per-role rule sets per vendor.
RULE_SETS: dict[str, dict] = {
    "generic_network": {
        "label": "Generic network device",
        "rules": ["no_telnet", "ntp_configured", "ssh_only_management",
                  "snmp_not_default", "logging_configured", "no_default_credentials"],
    },
    "cisco_ios_access_switch": {
        "label": "Cisco IOS access switch",
        "rules": ["no_telnet", "ntp_configured", "ssh_only_management",
                  "snmp_not_default", "logging_configured", "no_default_credentials"],
    },
    "opnsense_firewall": {
        "label": "OPNsense firewall",
        "rules": ["ntp_configured", "snmp_not_default", "logging_configured"],
    },
    "meraki_mx": {
        "label": "Meraki MX",
        "rules": ["ntp_configured", "logging_configured"],
    },
    "generic_firewall": {
        "label": "Generic firewall",
        "rules": ["no_telnet", "ntp_configured", "ssh_only_management",
                  "snmp_not_default", "logging_configured", "no_default_credentials"],
    },
}


def rule_set_for_role(role: str | None) -> dict:
    """The rule set for a role name, or the generic set."""
    return RULE_SETS.get(role or "", RULE_SETS["generic_network"])


def golden_checks(clean: str, role: str | None = None, parts: dict | None = None) -> list[dict]:
    """Run the role's CIS-style checks against the clean config.
    Returns one dict per FAILURE (a pass returns nothing):
    {rule_id, label, severity, detail}."""
    if parts is None:
        from .scored import parse_scored
        parts = parse_scored(clean or "", "")
    rule_set = rule_set_for_role(role)
    failures: list[dict] = []
    for rule_id in rule_set["rules"]:
        label, severity, check = _RULES[rule_id]
        detail = check(clean or "", parts)  # type: ignore[operator]
        if detail:
            failures.append({"rule_id": rule_id, "label": label,
                             "severity": severity, "detail": detail})
    return failures


def list_rule_sets() -> list[dict]:
    """Every rule set with its checks, for the golden-templates API
    and the Settings page (view only — the rules are code, the
    TEMPLATES are Mo's)."""
    out = []
    for key, spec in RULE_SETS.items():
        out.append({
            "role": key, "label": spec["label"],
            "rules": [{"rule_id": r, "label": _RULES[r][0],
                       "severity": _RULES[r][1]} for r in spec["rules"]],
        })
    return out
