"""Scored diff (1.29.0, config-drift-brief.md §6.3–§6.4).

Pure functions — no DB, no network.

The line diff is what the user READS. The parsed diff is what
MosNIC SCORES. parse_scored() extracts, per family, five structures
(a family that has no such structure returns an empty set for it —
an empty set is not an error):

1. firewall_rules — (action, protocol, source, destination,
   port/service, interface/zone)
2. users / aaa — usernames, privilege levels, AAA method lists
3. snmp_strings — presence + value-hash of community strings and
   SNMPv3 users (the VALUE is never stored or shown — §6.5)
4. vlans / interfaces — VLAN ids, names, assignments, trunk/access
   mode, SVI addresses
5. management plane — NTP/DNS servers, logging hosts, Telnet/SSH/
   HTTP management enablement

The parser is deliberately narrow in v1: if it cannot parse a line,
the line still appears in the text diff and still contributes to
"hash differs", but it does not contribute to the scored severity.
An unparsed change is MEDIUM at most, never silently LOW (§6.3).
"""
from __future__ import annotations

import hashlib
import json
import re

# Severity order (worst first) and the §6.4 mapping. The finding's
# severity is the highest severity among its scored parts.
SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")
SENSITIVE_PORTS = {22, 23, 3389, 161, 162}
# 443-admin: an HTTPS management port is sensitive only when the
# rule names an admin/management service; a plain 443 allow is not
# critical by itself (it is the web, not the admin plane).
SENSITIVE_SERVICES = {"ssh", "telnet", "rdp", "snmp", "http", "https-admin"}


def _worst(*severities: str) -> str:
    best = "info"
    for sev in severities:
        if sev in SEVERITY_ORDER and SEVERITY_ORDER.index(sev) < SEVERITY_ORDER.index(best):
            best = sev
    return best


def _is_any(value: str | None) -> bool:
    return str(value or "").strip().lower() in ("any", "0.0.0.0/0", "*", "internet", "all")


def _is_sensitive_port(port: str | None) -> bool:
    if port is None:
        return False
    p = str(port).strip().lower()
    if p in ("any", "*"):
        return True
    if p in SENSITIVE_SERVICES:
        return True
    try:
        return int(p) in SENSITIVE_PORTS
    except (TypeError, ValueError):
        return False


def _community_value_hash(value: str) -> str:
    """The value-hash of a community string (§6.3): presence and
    hash only — the value itself is never stored or shown."""
    return hashlib.sha256(str(value).encode("utf-8")).hexdigest()[:12]


# ---------------------------------------------------------------------------
# Parsers — one per family shape, plus a generic fallback.
# ---------------------------------------------------------------------------

_CISCO_ACL = re.compile(
    r"(?i)^access-list\s+\S+\s+(?:extended\s+)?(permit|deny)\s+(\S+)"
    r"(?:\s+(?:host\s+)?(\S+))?(?:\s+(?:host\s+)?(\S+))?"
    r"(?:\s+(?:eq|neq|gt|lt|range)\s+([\w-]+(?:\s+[\w-]+)?))?")
_CISCO_ACL_REMARK = re.compile(r"(?i)^access-list\s+\S+\s+remark\s+(.*)$")
_CISCO_USER = re.compile(r"(?i)^username\s+(\S+)(?:\s+privilege\s+(\d+))?")
_CISCO_SNMP = re.compile(r"(?i)^snmp-server community\s+(\S+)(?:\s+(RO|RW))?")
_CISCO_SNMP_V3 = re.compile(r"(?i)^snmp-server user\s+(\S+)")
_CISCO_VLAN = re.compile(r"(?i)^vlan\s+(\d+)(?:\s+name\s+(.*))?$")
_CISCO_INTF_VLAN = re.compile(r"(?i)^interface\s+(\S+)")
_CISCO_SWITCHPORT = re.compile(r"(?i)^\s*switchport (?:access vlan|trunk allowed vlan|mode)\s+(\S+.*)$")
_CISCO_NTP = re.compile(r"(?i)^ntp server\s+(\S+)")
_CISCO_LOGGING = re.compile(r"(?i)^logging (?:host\s+)?(\S+)")
_CISCO_DNS = re.compile(r"(?i)^ip name-server\s+(\S+)")
_CISCO_TELNET = re.compile(r"(?i)^line vty.*?transport input\s+(.*)$")
_CISCO_HTTP = re.compile(r"(?i)^ip http (server|secure-server)$")
_CISCO_HOSTNAME = re.compile(r"(?i)^hostname\s+(\S+)")
_CISCO_BANNER = re.compile(r"(?i)^banner\s+(motd|login|exec)\b")
_JUNOS_SET = re.compile(r"(?i)^set\s+(.*)$")
_OPNSENSE_RULE = re.compile(
    r"(?i)<rule>.*?<action>(.*?)</action>.*?<protocol>(.*?)</protocol>"
    # A source/destination is an <address> OR an <any>1</any> (the
    # from-any case — the most security-relevant one; the old regex
    # required <address>, so a from-any rule was never parsed and a
    # new allow-to-SSH from any scored Medium instead of Critical).
    r".*?<source>(?:.*?<address>(.*?)</address>|.*?<any>\s*1\s*</any>).*?</source>"
    r".*?<destination>(?:.*?<address>(.*?)</address>|.*?<any>\s*1\s*</any>).*?(?:<port>(.*?)</port>)?.*?</destination>.*?</rule>",
    re.DOTALL)


def parse_cisco(clean: str) -> dict:
    """Cisco IOS / IOS-XE / NX-OS / ASA running-config (and any
    other family whose text shape is Cisco-like — the generic
    fallback reuses these patterns)."""
    parts: dict[str, list] = {
        "firewall_rules": [], "users": [], "aaa": [],
        "snmp_strings": [], "vlans": [], "management": [],
    }
    current_interface: str | None = None
    for raw_line in clean.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        m = _CISCO_ACL.match(line)
        if m:
            action, proto, src, dst, port = m.groups()
            parts["firewall_rules"].append({
                "action": action.lower(), "protocol": (proto or "ip").lower(),
                "source": src or "any", "destination": dst or "any",
                "port": (port or "any").lower(), "interface": None,
                "raw": line,
            })
            continue
        m = _CISCO_USER.match(line)
        if m:
            parts["users"].append({
                "username": m.group(1),
                "privilege": int(m.group(2)) if m.group(2) else 1,
                "raw": line.split(" password")[0].split(" secret")[0],
            })
            continue
        if line.lower().startswith("aaa authentication"):
            methods = re.findall(r"(?i)group\s+(\S+)|local", line)
            parts["aaa"].append({
                "kind": line.split("aaa authentication", 1)[1].strip().split()[0]
                        if len(line.split()) > 2 else "login",
                "methods": [x for x in methods if x],
                "raw": line,
            })
            continue
        m = _CISCO_SNMP.match(line)
        if m:
            # The community VALUE is a secret: it is never stored or
            # shown — only its hash, which is also the entry's key
            # (the same value hashes the same, so add/remove/change
            # detection still works; summaries print the hash, never
            # the secret — see test_config_drift_api.py).
            parts["snmp_strings"].append({
                "name": _community_value_hash(m.group(1)),
                "mode": (m.group(2) or "RO").upper(),
                "value_hash": _community_value_hash(m.group(1)),
            })
            continue
        m = _CISCO_SNMP_V3.match(line)
        if m:
            parts["snmp_strings"].append({
                "name": m.group(1), "mode": "v3",
                "value_hash": _community_value_hash(m.group(1)),
            })
            continue
        m = _CISCO_VLAN.match(line)
        if m:
            parts["vlans"].append({"id": m.group(1), "name": (m.group(2) or "").strip(),
                                   "mode": None, "addresses": []})
            continue
        m = _CISCO_INTF_VLAN.match(line)
        if m:
            current_interface = m.group(1)
            continue
        m = _CISCO_SWITCHPORT.match(line)
        if m and current_interface:
            parts["vlans"].append({"id": None, "name": current_interface,
                                   "mode": m.group(1).strip(), "addresses": []})
            continue
        m = _CISCO_NTP.match(line)
        if m:
            parts["management"].append({"kind": "ntp", "value": m.group(1)})
            continue
        m = _CISCO_LOGGING.match(line)
        if m:
            parts["management"].append({"kind": "logging", "value": m.group(1)})
            continue
        m = _CISCO_DNS.match(line)
        if m:
            parts["management"].append({"kind": "dns", "value": m.group(1)})
            continue
        m = _CISCO_TELNET.match(line)
        if m:
            parts["management"].append({"kind": "vty_transport", "value": m.group(1).strip()})
            continue
        m = _CISCO_HTTP.match(line)
        if m:
            parts["management"].append({"kind": "http", "value": m.group(1)})
            continue
        m = _CISCO_HOSTNAME.match(line)
        if m:
            parts["management"].append({"kind": "hostname", "value": m.group(1)})
            continue
        if _CISCO_BANNER.match(line):
            parts["management"].append({"kind": "banner", "value": line.split()[1].lower()})
            continue
    return parts


def parse_junos(clean: str) -> dict:
    """Juniper Junos `show configuration | display set`."""
    parts: dict[str, list] = {
        "firewall_rules": [], "users": [], "aaa": [],
        "snmp_strings": [], "vlans": [], "management": [],
    }
    for raw_line in clean.splitlines():
        line = raw_line.strip()
        if not line.lower().startswith("set "):
            continue
        body = line[4:]
        if "firewall filter" in body and " term " in body:
            m = re.search(r"(?i)term\s+(\S+).*?from\s+(.*?)\s+then\s+(accept|reject|discard)", body)
            if m:
                src = re.search(r"source-address\s+(\S+)", body)
                dst = re.search(r"destination-address\s+(\S+)", body)
                port = re.search(r"destination-port\s+(\S+)", body)
                parts["firewall_rules"].append({
                    "action": "permit" if m.group(3).lower() == "accept" else "deny",
                    "protocol": "ip", "source": src.group(1) if src else "any",
                    "destination": dst.group(1) if dst else "any",
                    "port": port.group(1) if port else "any",
                    "interface": None, "raw": line,
                })
            continue
        m = re.match(r"(?i)system login user (\S+)(?: class (\S+))?", body)
        if m:
            parts["users"].append({"username": m.group(1),
                                  "privilege": 15 if (m.group(2) or "").lower() in ("super-user", "superuser") else 1,
                                  "raw": f"system login user {m.group(1)}"})
            continue
        m = re.match(r"(?i)snmp community (\S+)", body)
        if m:
            # Community value is a secret — hash only (see parse_cisco).
            parts["snmp_strings"].append({"name": _community_value_hash(m.group(1)), "mode": "RO",
                                          "value_hash": _community_value_hash(m.group(1))})
            continue
        m = re.match(r"(?i)system ntp server (\S+)", body)
        if m:
            parts["management"].append({"kind": "ntp", "value": m.group(1)})
            continue
        m = re.match(r"(?i)system syslog host (\S+)", body)
        if m:
            parts["management"].append({"kind": "logging", "value": m.group(1)})
            continue
        m = re.match(r"(?i)system name-server (\S+)", body)
        if m:
            parts["management"].append({"kind": "dns", "value": m.group(1)})
            continue
        m = re.match(r"(?i)vlans (\S+) vlan-id (\d+)", body)
        if m:
            parts["vlans"].append({"id": m.group(2), "name": m.group(1), "mode": None, "addresses": []})
            continue
    return parts


def parse_opnsense(clean: str) -> dict:
    """OPNsense / pfSense config.xml. Rules are parsed from the
    <filter><rule> blocks; users from <system><user>; SNMP from
    <snmpd>; NTP/DNS/logging from their sections. A config.xml that
    does not parse still gets a text diff + hash comparison — the
    scored severity is capped at Medium (§6.3)."""
    parts: dict[str, list] = {
        "firewall_rules": [], "users": [], "aaa": [],
        "snmp_strings": [], "vlans": [], "management": [],
    }
    for m in _OPNSENSE_RULE.finditer(clean):
        action, proto, src, dst, port = m.groups()
        parts["firewall_rules"].append({
            "action": ("permit" if (action or "").strip().lower() == "pass" else "deny"),
            "protocol": (proto or "any").lower(),
            "source": (src or "any").strip(),
            "destination": (dst or "any").strip(),
            "port": (port or "any").strip().lower(),
            "interface": None,
            "raw": f"rule {action} {proto} {src} -> {dst}:{port or 'any'}",
        })
    for m in re.finditer(r"(?i)<user>.*?<name>(.*?)</name>.*?</user>", clean, re.DOTALL):
        parts["users"].append({"username": m.group(1).strip(), "privilege": 1,
                               "raw": f"user {m.group(1).strip()}"})
    for m in re.finditer(r"(?i)<snmpd>.*?<community>(.*?)</community>.*?</snmpd>", clean, re.DOTALL):
        # Community value is a secret — hash only (see parse_cisco).
        parts["snmp_strings"].append({"name": _community_value_hash(m.group(1).strip()), "mode": "RO",
                                      "value_hash": _community_value_hash(m.group(1).strip())})
    for m in re.finditer(r"(?i)<ntp>.*?<server>(.*?)</server>.*?</ntp>", clean, re.DOTALL):
        parts["management"].append({"kind": "ntp", "value": m.group(1).strip()})
    for m in re.finditer(r"(?i)<syslog>.*?<target>(.*?)</target>.*?</syslog>", clean, re.DOTALL):
        parts["management"].append({"kind": "logging", "value": m.group(1).strip()})
    for m in re.finditer(r"(?i)<dnsserver>(.*?)</dnsserver>", clean):
        parts["management"].append({"kind": "dns", "value": m.group(1).strip()})
    for m in re.finditer(r"(?i)<vlan>.*?<tag>(.*?)</tag>.*?<descr>(.*?)</descr>.*?</vlan>", clean, re.DOTALL):
        parts["vlans"].append({"id": m.group(1).strip(), "name": m.group(2).strip(),
                               "mode": None, "addresses": []})
    return parts


def parse_generic(clean: str) -> dict:
    """Fallback for families with no dedicated parser yet (phase 2
    adds them): the Cisco-like line patterns plus a plain scan for
    SNMP community / user / NTP / logging keywords. A family that
    yields nothing here still gets a text diff and a hash comparison;
    the scored severity is capped at Medium."""
    parts = parse_cisco(clean)
    if any(parts.values()):
        return parts
    for raw_line in clean.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        m = re.search(r"(?i)community[=:\s]+(\S+)", line)
        if m and not any(s["name"] == _community_value_hash(m.group(1)) for s in parts["snmp_strings"]):
            # Community value is a secret — hash only (see parse_cisco).
            parts["snmp_strings"].append({"name": _community_value_hash(m.group(1)), "mode": "RO",
                                          "value_hash": _community_value_hash(m.group(1))})
        m = re.search(r"(?i)ntp[ -]?server[=:\s]+(\S+)", line)
        if m:
            parts["management"].append({"kind": "ntp", "value": m.group(1)})
        m = re.search(r"(?i)logging[ -]?host[=:\s]+(\S+)", line)
        if m:
            parts["management"].append({"kind": "logging", "value": m.group(1)})
    return parts


def parse_mikrotik(clean: str) -> dict:
    """MikroTik RouterOS `export` output. Sections start with `/…`;
    `add`/`set` lines inside them carry k=v pairs."""
    parts: dict[str, list] = {
        "firewall_rules": [], "users": [], "aaa": [],
        "snmp_strings": [], "vlans": [], "management": [],
    }
    section = ""
    for raw_line in clean.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("/"):
            # The WHOLE line is the section path ("/ip firewall
            # filter", not just "/ip") — RouterOS export headers
            # are a full path, and the first token alone collides
            # (/ip firewall filter vs /ip dns vs /ip service).
            section = line
            continue
        kv: dict[str, str] = dict(re.findall(r"(\S+?)=(\"[^\"]*\"|\S+)", line))
        kv = {k: v.strip('"') for k, v in kv.items()}
        if section == "/ip firewall filter" and line.startswith("add "):
            action = {"accept": "permit", "drop": "deny",
                      "reject": "deny"}.get(kv.get("action", "").lower(), "permit")
            ports = [p.strip() for p in str(kv.get("dst-port", "any")).split(",") if p.strip()]
            if not ports:
                ports = ["any"]
            for port in ports[:8]:
                parts["firewall_rules"].append({
                    "action": action, "protocol": kv.get("protocol", "ip").lower(),
                    "source": kv.get("src-address", "any"),
                    "destination": kv.get("dst-address", "any"),
                    "port": port.lower(), "interface": kv.get("in-interface"),
                    "raw": line,
                })
            continue
        if section == "/user" and line.startswith("add "):
            parts["users"].append({
                "username": kv.get("name", "?"),
                "privilege": 15 if kv.get("group", "").lower() == "full" else 1,
                "raw": f"user {kv.get('name', '?')}",
            })
            continue
        if section == "/snmp community" and line.startswith("add "):
            # Community value is a secret — hash only (see parse_cisco).
            name = kv.get("name", "")
            parts["snmp_strings"].append({"name": _community_value_hash(name), "mode": "RO",
                                          "value_hash": _community_value_hash(name)})
            continue
        if section == "/interface vlan" and line.startswith("add "):
            parts["vlans"].append({"id": kv.get("vlan-id"), "name": kv.get("name", ""),
                                   "mode": None, "addresses": []})
            continue
        if section == "/system ntp client" and line.startswith("set "):
            for server in str(kv.get("servers", "")).split(","):
                if server.strip():
                    parts["management"].append({"kind": "ntp", "value": server.strip()})
            continue
        if section == "/ip dns" and line.startswith("set "):
            for server in str(kv.get("servers", "")).split(","):
                if server.strip():
                    parts["management"].append({"kind": "dns", "value": server.strip()})
            continue
    return parts


_FORTIOS_SERVICE_PORTS = {
    "http": "80", "https": "443", "ssh": "22", "telnet": "23",
    "rdp": "3389", "dns": "53", "snmp": "161", "ftp": "21", "smtp": "25",
}


def parse_fortios(clean: str) -> dict:
    """FortiOS `.conf` (the `config firewall policy` / `config
    system …` blocks the backup API returns)."""
    parts: dict[str, list] = {
        "firewall_rules": [], "users": [], "aaa": [],
        "snmp_strings": [], "vlans": [], "management": [],
    }
    section = ""
    rule: dict | None = None
    user: dict | None = None

    def _flush_rule():
        nonlocal rule
        if rule is not None:
            parts["firewall_rules"].append(rule)
            rule = None

    def _flush_user():
        nonlocal user
        if user is not None:
            parts["users"].append(user)
            user = None

    for raw_line in clean.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("config "):
            _flush_rule()
            _flush_user()
            section = line[len("config "):].strip()
            continue
        if line == "end":
            _flush_rule()
            _flush_user()
            section = ""
            continue
        if line == "next":
            _flush_rule()
            _flush_user()
            continue
        if section == "firewall policy" and line.startswith("edit "):
            _flush_rule()
            rule = {"action": "permit", "protocol": "ip", "source": "any",
                    "destination": "any", "port": "any", "interface": None,
                    "raw": line}
            continue
        if rule is not None:
            m = re.match(r"set (srcaddr|dstaddr)\s+\"?([^\"]+)\"?", line)
            if m:
                rule["source" if m.group(1) == "srcaddr" else "destination"] = (
                    "any" if m.group(2).strip().lower() == "all" else m.group(2).strip())
                continue
            m = re.match(r"set action\s+(\S+)", line)
            if m:
                rule["action"] = {"accept": "permit", "deny": "deny"}.get(
                    m.group(1).lower(), m.group(1).lower())
                continue
            m = re.match(r"set service\s+(.*)$", line)
            if m:
                services = re.findall(r"\"([^\"]+)\"", m.group(1)) or m.group(1).split()
                ports = [_FORTIOS_SERVICE_PORTS.get(s.lower(), s.lower()) for s in services]
                rule["port"] = ports[0] if len(ports) == 1 else (
                    "any" if "ALL" in (s.upper() for s in services) else ",".join(ports))
                continue
            m = re.match(r"set (srcintf|dstintf)\s+\"?([^\"]+)\"?", line)
            if m and rule.get("interface") is None:
                rule["interface"] = m.group(2).strip()
                continue
            continue
        if section == "system admin" and line.startswith("edit "):
            _flush_user()
            name = line[len("edit "):].strip().strip('"')
            user = {"username": name, "privilege": 1, "raw": f"user {name}"}
            continue
        if user is not None:
            m = re.match(r"set accprofile\s+\"?([^\"]+)\"?", line)
            if m and m.group(1).strip().lower() == "super_admin":
                user["privilege"] = 15
            continue
        if section == "system ntp":
            m = re.match(r"set server\s+\"?([^\"]+)\"?", line)
            if m:
                parts["management"].append({"kind": "ntp", "value": m.group(1).strip()})
            continue
        if section == "system dns":
            m = re.match(r"set (primary|secondary)\s+(\S+)", line)
            if m:
                parts["management"].append({"kind": "dns", "value": m.group(2)})
            continue
        if section == "log syslogd setting":
            m = re.match(r"set server\s+\"?([^\"]+)\"?", line)
            if m:
                parts["management"].append({"kind": "logging", "value": m.group(1).strip()})
            continue
    _flush_rule()
    _flush_user()
    return parts


_PANOS_SERVICE_PORTS = {
    "service-http": "80", "service-https": "443", "service-ssh": "22",
    "service-telnet": "23", "service-rdp": "3389", "service-dns": "53",
}


def parse_panos(clean: str) -> dict:
    """PAN-OS running configuration (XML, `type=config&action=show`).
    Security rules live in <rulebase><security><rules>; a rule
    entry's body has no nested <entry> tags, so a non-greedy match
    to the first </entry> is the rule itself."""
    parts: dict[str, list] = {
        "firewall_rules": [], "users": [], "aaa": [],
        "snmp_strings": [], "vlans": [], "management": [],
    }

    def _members(block: str, tag: str) -> list[str]:
        m = re.search(rf"<{tag}>(.*?)</{tag}>", block, re.DOTALL)
        if not m:
            return []
        return re.findall(r"<member>(.*?)</member>", m.group(1), re.DOTALL)

    def _first(members: list[str]) -> str:
        if not members:
            return "any"
        if len(members) == 1:
            return members[0].strip() or "any"
        return "any" if any(m.strip().lower() == "any" for m in members) else ",".join(members)

    for m in re.finditer(r"<entry name=\"([^\"]+)\">\s*<from>", clean):
        body_m = re.search(r"<entry name=\"[^\"]+\">(.*?)</entry>", clean[m.start():], re.DOTALL)
        if body_m is None:
            continue
        body = body_m.group(1)
        action_m = re.search(r"<action>(.*?)</action>", body, re.DOTALL)
        services = _members(body, "service")
        port = "any"
        if services:
            ports = [_PANOS_SERVICE_PORTS.get(s.strip(), s.strip()) for s in services]
            port = ports[0] if len(ports) == 1 else (
                "any" if any(p.lower() == "any" for p in ports) else ",".join(ports))
        parts["firewall_rules"].append({
            "action": {"allow": "permit", "deny": "deny"}.get(
                (action_m.group(1).strip().lower() if action_m else "allow"), "permit"),
            "protocol": "ip",
            "source": _first(_members(body, "source")),
            "destination": _first(_members(body, "destination")),
            "port": port.lower(), "interface": None,
            "raw": f"rule {m.group(1)}",
        })
    users_m = re.search(r"<users>(.*?)</users>", clean, re.DOTALL)
    if users_m:
        for name in re.findall(r"<entry name=\"([^\"]+)\"", users_m.group(1)):
            parts["users"].append({"username": name, "privilege": 1,
                                   "raw": f"user {name}"})
    for server in re.findall(r"<ntp-server-address>(.*?)</ntp-server-address>", clean):
        parts["management"].append({"kind": "ntp", "value": server.strip()})
    dns_m = re.search(r"<dns-setting>(.*?)</dns-setting>", clean, re.DOTALL)
    if dns_m:
        for server in re.findall(r"<primary>(.*?)</primary>", dns_m.group(1)):
            parts["management"].append({"kind": "dns", "value": server.strip()})
    return parts


# ---------------------------------------------------------------------------
# JSON collectors (canonical JSON raw — Meraki, cloud, controller APIs)
# ---------------------------------------------------------------------------

def _json_obj(clean: str):
    """The parsed JSON object when the clean text IS JSON, else None."""
    try:
        obj = json.loads(clean or "")
    except (ValueError, TypeError):
        return None
    return obj if isinstance(obj, (dict, list)) else None


# Key aliases for the generic JSON walker (matched case-insensitively
# after lower-casing the key). A dict is a firewall rule when it has
# an action-like key AND a source- or destination-like key.
_JSON_ACTION_KEYS = {
    "action", "access", "policy", "ruleaction", "rule_action", "verdict",
}
_JSON_SOURCE_KEYS = {
    "source", "src", "source_address", "sourceaddress", "source_network",
    "sourcenetwork", "src_cidr", "srccidr", "source_cidr", "sourcecidr",
    "srcaddr", "src_addr", "from", "source_prefix", "sourceaddressprefix",
    "cidrblock", "cidr_block", "cidr", "sourceranges", "source_ranges",
    "sourceaddresses", "src_ip", "source_ip",
}
_JSON_DEST_KEYS = {
    "destination", "dst", "destination_address", "destinationaddress",
    "destination_network", "destinationnetwork", "dest_cidr", "destcidr",
    "destination_cidr", "destinationcidr", "dstaddr", "dst_addr", "to",
    "destination_prefix", "destinationaddressprefix",
    "destinationranges", "destination_ranges",
}
_JSON_PORT_KEYS = {
    "port", "dest_port", "destport", "destination_port", "destinationport",
    "destinationportrange", "dport", "service", "services", "ports",
    "dest_ports",
}
_JSON_PROTOCOL_KEYS = {"protocol", "ip_protocol", "ipprotocol"}


def _norm_action(value) -> str | None:
    """Normalise an action-ish value to permit/deny, or None."""
    if isinstance(value, dict):
        # Check Point style: {"name": "Accept"} — the action is
        # the VALUE of "name", not the key.
        if "name" in value and len(value) == 1:
            return _norm_action(value["name"])
        # WAF style: {"Block": {}} / {"Allow": {}} — the single
        # key IS the action.
        if len(value) == 1:
            return _norm_action(next(iter(value)))
        return None
    text = str(value or "").strip().lower()
    if text in ("allow", "permit", "pass", "accept"):
        return "permit"
    if text in ("deny", "block", "reject", "discard", "drop"):
        return "deny"
    return None


def _norm_endpoint(value) -> str:
    """Normalise a source/destination value (string, list of
    strings/objects, or a single object) to one string."""
    if value is None:
        return "any"
    if isinstance(value, str):
        return value.strip() or "any"
    if isinstance(value, dict):
        # {"CidrIp": "0.0.0.0/0"} / {"name": "Any"} / {"value": ...}
        for key in ("cidr_ip", "cidrip", "cidr", "name", "value", "address"):
            if key in value:
                return _norm_endpoint(value[key])
        return "any"
    if isinstance(value, list):
        if not value:
            return "any"
        parts = [_norm_endpoint(v) for v in value]
        if any(p.lower() == "any" for p in parts):
            return "any"
        return parts[0] if len(parts) == 1 else ",".join(parts)
    return str(value)


def _norm_ports(value) -> list[str]:
    """Normalise a port value to a list of port strings (max 8)."""
    if value is None:
        return ["any"]
    if isinstance(value, dict):
        # {"From": 22, "To": 22} / {"from": 22, "to": 22}
        lo = value.get("From", value.get("from"))
        hi = value.get("To", value.get("to"))
        if lo is not None:
            return [str(lo)] if str(lo) == str(hi) else [f"{lo}-{hi}"]
        return ["any"]
    if isinstance(value, (list, tuple)):
        out: list[str] = []
        for v in value:
            out.extend(_norm_ports(v))
            if len(out) >= 8:
                break
        return out or ["any"]
    text = str(value).strip()
    if not text or text in ("*", "any", "0-65535"):
        return ["any"]
    return [p.strip() for p in text.split(",") if p.strip()][:8] or ["any"]


def _emit_aws_sg_rules(permissions: list, parts: dict) -> None:
    """AWS security-group IpPermissions: an implicit permit list
    (a security group has no deny — absence is the deny). One
    rule per CIDR x port range."""
    for perm in permissions:
        if not isinstance(perm, dict):
            continue
        plow = {str(k).lower(): v for k, v in perm.items()}
        proto = str(plow.get("ipprotocol", "tcp")).lower()
        if proto in ("-1", "all"):
            proto = "ip"
        from_port = plow.get("fromport")
        to_port = plow.get("toport")
        if from_port is None:
            ports = ["any"]
        elif str(from_port) == str(to_port):
            ports = [str(from_port)]
        else:
            ports = [f"{from_port}-{to_port}"]
        sources: list[str] = []
        for entry in plow.get("ipranges") or []:
            if isinstance(entry, dict) and entry.get("CidrIp"):
                sources.append(str(entry["CidrIp"]))
            elif isinstance(entry, str) and entry:
                sources.append(entry)
        for entry in plow.get("useridgrouppairs") or []:
            if isinstance(entry, dict) and entry.get("GroupId"):
                sources.append(f"sg:{entry['GroupId']}")
        if not sources:
            sources = ["any"]
        for src in sources:
            for port in ports:
                parts["firewall_rules"].append({
                    "action": "permit", "protocol": proto,
                    "source": src, "destination": "any",
                    "port": str(port).lower(), "interface": None,
                    "raw": f"sg rule permit {proto} {port} from {src}",
                })


def _emit_gcp_firewall_rules(low: dict, parts: dict) -> None:
    """GCP firewall rules: the "allowed"/"denied" list carries
    the protocol + ports per item; source/destination ranges live
    on the outer dict."""
    allow = low.get("allowed")
    deny = low.get("denied")
    rules = allow if isinstance(allow, list) else deny
    action = "permit" if isinstance(allow, list) else "deny"
    source = None
    for key in _JSON_SOURCE_KEYS:
        if key in low:
            source = _norm_endpoint(low[key])
            break
    dest = None
    for key in _JSON_DEST_KEYS:
        if key in low:
            dest = _norm_endpoint(low[key])
            break
    for item in rules or []:
        if not isinstance(item, dict):
            continue
        ilow = {str(k).lower(): v for k, v in item.items()}
        proto = str(ilow.get("ipprotocol", "tcp")).lower()
        if proto in ("-1", "all"):
            proto = "ip"
        for port in _norm_ports(ilow.get("ports")):
            parts["firewall_rules"].append({
                "action": action, "protocol": proto,
                "source": source or "any", "destination": dest or "any",
                "port": str(port).lower(), "interface": None,
                "raw": f"gcp rule {action} {proto} {port}",
            })


def _walk_json(obj, parts: dict) -> None:
    """Recursive generic extraction from a JSON config object:
    firewall rules, users, SNMP communities, VLANs, management, and
    SSID auth (as AAA). Only ADDS entries — it never removes what a
    family-specific extractor found."""
    if isinstance(obj, dict):
        low = {str(k).lower(): v for k, v in obj.items()}
        # Cloud-specific shapes (ports live inside lists — the
        # generic detection below would read them as "any").
        skip_generic_rule = False
        if isinstance(low.get("ippermissions"), list):
            _emit_aws_sg_rules(low["ippermissions"], parts)
        if isinstance(low.get("allowed"), list) or isinstance(low.get("denied"), list):
            _emit_gcp_firewall_rules(low, parts)
            skip_generic_rule = True
        action = None
        for key in _JSON_ACTION_KEYS:
            if key in low:
                action = _norm_action(low[key])
                break
        if action is None and ("allowed" in low or "denied" in low):
            # GCP firewall rule: "allowed"/"denied" lists.
            action = "permit" if "allowed" in low else "deny"
        source = None
        for key in _JSON_SOURCE_KEYS:
            if key in low:
                source = _norm_endpoint(low[key])
                break
        dest = None
        for key in _JSON_DEST_KEYS:
            if key in low:
                dest = _norm_endpoint(low[key])
                break
        port_value = None
        for key in _JSON_PORT_KEYS:
            if key in low:
                port_value = low[key]
                break
        if not skip_generic_rule and action is not None and (source is not None or dest is not None):
            # A port list of many values becomes one rule per port
            # (a multi-port rule is still one decision per port).
            ports = _norm_ports(port_value)
            if len(ports) > 8:
                ports = ["multiple"]
            protocol = "ip"
            for key in _JSON_PROTOCOL_KEYS:
                if key in low:
                    protocol = str(low[key]).lower()
                    break
            if action == "permit" and "denied" in low:
                action = "deny"
            for port in ports:
                parts["firewall_rules"].append({
                    "action": action, "protocol": protocol,
                    "source": source or "any", "destination": dest or "any",
                    "port": str(port).lower(), "interface": None,
                    "raw": f"rule {action} {protocol} {port}",
                })
        # SSID auth -> AAA (an SSID opening up is an auth change).
        name = low.get("name") or low.get("ssid")
        auth = (low.get("authmode") or low.get("auth_mode")
                or low.get("security") or low.get("auth"))
        if isinstance(name, str) and name and isinstance(auth, str) and auth:
            parts["aaa"].append({"kind": f"ssid:{name}", "methods": [auth],
                                 "raw": f"ssid {name} auth {auth}"})
        # Users: an explicit username-ish key (a bare "name" is a
        # WLAN/network/object name, never a user).
        username = low.get("username") or low.get("user_name") or low.get("login")
        if isinstance(username, str) and username:
            privilege = low.get("privilege") or low.get("privilege_level")
            try:
                privilege = int(privilege)
            except (TypeError, ValueError):
                privilege = 15 if str(low.get("role") or "").lower() in (
                    "admin", "super_admin", "superuser") else 1
            parts["users"].append({"username": username, "privilege": privilege,
                                   "raw": f"user {username}"})
        # SNMP communities: hash only, never the value (§6.5).
        community = low.get("community")
        if isinstance(community, str) and community:
            parts["snmp_strings"].append({
                "name": _community_value_hash(community), "mode": "RO",
                "value_hash": _community_value_hash(community)})
        # VLANs: an explicit vlan id key.
        vlan_id = low.get("vlan_id") or low.get("vlanid") or low.get("vlan")
        if vlan_id is not None and str(vlan_id).strip().isdigit():
            parts["vlans"].append({"id": str(vlan_id),
                                   "name": str(name or ""),
                                   "mode": None, "addresses": []})
        # Management plane.
        for key, kind in (("ntp_server", "ntp"), ("ntp_servers", "ntp"),
                          ("dns_server", "dns"), ("dns_servers", "dns"),
                          ("logging_host", "logging"), ("syslog_host", "logging"),
                          ("syslog_server", "logging")):
            if key in low and low[key]:
                value = low[key]
                values = value if isinstance(value, list) else [value]
                for v in values:
                    if isinstance(v, str) and v:
                        parts["management"].append({"kind": kind, "value": v})
        for value in obj.values():
            _walk_json(value, parts)
    elif isinstance(obj, list):
        for item in obj:
            _walk_json(item, parts)


def _extract_cloud_routes(obj, family: str, parts: dict) -> None:
    """Cloud route tables -> management "route" entries (§6.4: a
    route-table change pointing at an internet gateway is High).
    Only AWS/Azure/GCP shapes are read here."""
    routes: list[dict] = []

    def _scan(node):
        if isinstance(node, dict):
            low = {str(k).lower(): v for k, v in node.items()}
            dest = (low.get("destinationcidrblock") or low.get("dest_range")
                    or low.get("destrange") or low.get("destinationrange")
                    or low.get("dest range") or low.get("addressprefix"))
            target = (low.get("gatewayid") or low.get("gateway_id")
                      or low.get("nexthopgateway") or low.get("next_hop_gateway")
                      or low.get("nexthopinstance") or low.get("next_hop")
                      or low.get("nexthoptype"))
            if isinstance(dest, str) and dest and isinstance(target, str) and target:
                routes.append({"kind": "route",
                               "value": f"{dest} via {target}"})
            for value in node.values():
                _scan(value)
        elif isinstance(node, list):
            for item in node:
                _scan(item)

    _scan(obj)
    parts["management"].extend(routes)


def parse_json_scored(obj, family: str) -> dict:
    """The parsed structures for a JSON collector's canonical JSON
    (Meraki, cloud, controller APIs). The generic walker covers the
    rule/user/SNMP/VLAN/management shapes; cloud routes get their
    own extraction because a route has no action key."""
    parts: dict[str, list] = {
        "firewall_rules": [], "users": [], "aaa": [],
        "snmp_strings": [], "vlans": [], "management": [],
    }
    _walk_json(obj, parts)
    if family in ("aws_vpc", "azure_vnet", "gcp_vpc"):
        _extract_cloud_routes(obj, family, parts)
    return parts


def _merge_parts(base: dict, extra: dict) -> dict:
    """Merge two parsed structures, de-duplicating identical
    entries (a rule found by both the text and the JSON branch is
    one rule, not two)."""
    for key in base:
        seen = {json.dumps(e, sort_keys=True) for e in base.get(key, [])}
        for entry in extra.get(key, []):
            dump = json.dumps(entry, sort_keys=True)
            if dump not in seen:
                base[key].append(entry)
                seen.add(dump)
    return base


_PARSERS = {
    "cisco_ios": parse_cisco, "cisco_nxos": parse_cisco, "asa": parse_cisco,
    "arista_eos": parse_cisco, "aruba": parse_cisco, "dell_os10": parse_cisco,
    "extreme": parse_cisco, "netgear": parse_cisco, "wlc": parse_cisco,
    "fortios": parse_fortios,
    "panos": parse_panos,
    "mikrotik": parse_mikrotik,
    "juniper_junos": parse_junos, "srx": parse_junos,
    "opnsense": parse_opnsense, "pfsense": parse_opnsense,
}


def parse_scored(clean: str, family: str) -> dict:
    """The parsed structures §6.3 works on. Pure."""
    parser = _PARSERS.get(family or "", parse_generic)
    try:
        parts = parser(clean or "")
    except Exception:
        # A parser that throws on a real config must never lose the
        # diff: fall back to the generic parser, and to empty parts.
        try:
            parts = parse_generic(clean or "")
        except Exception:
            parts = {"firewall_rules": [], "users": [], "aaa": [],
                     "snmp_strings": [], "vlans": [], "management": []}
    # JSON collectors store canonical JSON: the text parsers find
    # nothing in it, so the JSON branch runs as well and merges.
    json_obj = _json_obj(clean or "")
    if json_obj is not None:
        try:
            _merge_parts(parts, parse_json_scored(json_obj, family))
        except Exception:
            pass
    return parts


# ---------------------------------------------------------------------------
# Scoring — §6.4. The finding's severity is the worst of its parts.
# ---------------------------------------------------------------------------

def _rule_key(rule: dict) -> tuple:
    return (rule.get("action"), rule.get("protocol"), rule.get("source"),
            rule.get("destination"), rule.get("port"))


def _score_rule_change(old: dict | None, new: dict | None) -> tuple[str, str]:
    """Severity + plain-words summary for one firewall-rule change."""
    if old is None and new is not None:
        if new.get("action") == "permit" and _is_any(new.get("source")) \
                and _is_sensitive_port(new.get("port")):
            return "critical", (
                f"Firewall rule added: allow {new.get('protocol', 'ip')} "
                f"{new.get('port')} from any to {new.get('destination')}")
        if new.get("action") == "permit":
            return "high", (
                f"Firewall rule added: allow {new.get('protocol', 'ip')} "
                f"{new.get('port')} from {new.get('source')} to {new.get('destination')}")
        return "medium", (
            f"Firewall rule added: {new.get('action')} "
            f"{new.get('protocol', 'ip')} {new.get('port')} "
            f"from {new.get('source')} to {new.get('destination')}")
    if old is not None and new is None:
        return "medium", (
            f"Firewall rule removed: {old.get('action')} "
            f"{old.get('protocol', 'ip')} {old.get('port')} "
            f"from {old.get('source')} to {old.get('destination')}")
    # Both present: the same rule key cannot change in place (the key
    # IS the rule), so a changed rule appears as a remove + an add.
    # Widening is detected by comparing the add against the remove.
    return "medium", "Firewall rule changed"


def _is_widening(old: dict, new: dict) -> bool:
    """True when `new` permits more than `old` (source narrowed→any,
    port narrowed→any, deny→permit)."""
    if old.get("action") == "deny" and new.get("action") == "permit":
        return True
    if not _is_any(old.get("source")) and _is_any(new.get("source")):
        return True
    if not _is_any(old.get("port")) and _is_any(new.get("port")):
        return True
    return False


def score_diff(old_parts: dict, new_parts: dict) -> tuple[str, list[str], dict]:
    """Compare two parsed structures (§6.3) and return
    (severity, plain-words summaries, scored diff).

    `scored` carries the added/removed/changed rows per structure so
    the page can render them without re-parsing. Unparsed changes
    are NOT visible here — the caller caps those at Medium (§6.3);
    this function scores only what the parser understood.
    """
    summaries: list[str] = []
    scored: dict[str, list] = {"added": [], "removed": [], "changed": []}
    worst = "info"

    # --- Firewall rules -------------------------------------------------
    old_rules = {_rule_key(r): r for r in old_parts.get("firewall_rules", [])}
    new_rules = {_rule_key(r): r for r in new_parts.get("firewall_rules", [])}
    removed_rules = [r for k, r in old_rules.items() if k not in new_rules]
    added_rules = [r for k, r in new_rules.items() if k not in old_rules]
    # A widened rule shows as a remove + an add with the same
    # destination/protocol: score the pair as High, not two Mediums.
    widened = False
    for new_r in list(added_rules):
        for old_r in list(removed_rules):
            if (new_r.get("protocol") == old_r.get("protocol")
                    and new_r.get("destination") == old_r.get("destination")
                    and _is_widening(old_r, new_r)):
                widened = True
                sev = "high"
                if _is_any(new_r.get("source")) and _is_sensitive_port(new_r.get("port")):
                    sev = "critical"
                worst = _worst(worst, sev)
                summaries.append(
                    f"Firewall rule widened: {old_r.get('action')} "
                    f"{old_r.get('protocol')} {old_r.get('port')} from "
                    f"{old_r.get('source')} → allow from any" if _is_any(new_r.get("source"))
                    else f"Firewall rule widened: {old_r.get('action')} "
                         f"{old_r.get('protocol')} {old_r.get('port')} → "
                         f"{new_r.get('action')} {new_r.get('port')}")
                scored["changed"].append({"kind": "firewall_rule", "old": old_r, "new": new_r})
                added_rules.remove(new_r)
                removed_rules.remove(old_r)
                break
    for r in added_rules:
        sev, text = _score_rule_change(None, r)
        worst = _worst(worst, sev)
        summaries.append(text)
        scored["added"].append({"kind": "firewall_rule", "new": r})
    for r in removed_rules:
        sev, text = _score_rule_change(r, None)
        worst = _worst(worst, sev)
        summaries.append(text)
        scored["removed"].append({"kind": "firewall_rule", "old": r})

    # --- Users / AAA ----------------------------------------------------
    old_users = {u.get("username"): u for u in old_parts.get("users", [])}
    new_users = {u.get("username"): u for u in new_parts.get("users", [])}
    for name, u in new_users.items():
        if name not in old_users:
            sev = "high" if (u.get("privilege") or 1) >= 15 else "medium"
            worst = _worst(worst, sev)
            summaries.append(
                f"User added: {name}"
                + (f" (privilege {u.get('privilege')})" if u.get("privilege") else ""))
            scored["added"].append({"kind": "user", "new": u})
        elif (u.get("privilege") or 1) > (old_users[name].get("privilege") or 1):
            worst = _worst(worst, "high")
            summaries.append(
                f"User privilege raised: {name} "
                f"({old_users[name].get('privilege')} → {u.get('privilege')})")
            scored["changed"].append({"kind": "user", "old": old_users[name], "new": u})
    for name, u in old_users.items():
        if name not in new_users:
            worst = _worst(worst, "medium")
            summaries.append(f"User removed: {name}")
            scored["removed"].append({"kind": "user", "old": u})
    old_aaa = {a.get("kind"): a for a in old_parts.get("aaa", [])}
    new_aaa = {a.get("kind"): a for a in new_parts.get("aaa", [])}
    for kind, a in new_aaa.items():
        if kind not in old_aaa:
            worst = _worst(worst, "medium")
            summaries.append(f"AAA method added: {kind} ({', '.join(a.get('methods') or [])})")
            scored["added"].append({"kind": "aaa", "new": a})
        elif (a.get("methods") or []) != (old_aaa[kind].get("methods") or []):
            worst = _worst(worst, "high")
            summaries.append(
                f"AAA method changed: {kind} "
                f"({', '.join(old_aaa[kind].get('methods') or [])} → "
                f"{', '.join(a.get('methods') or [])})")
            scored["changed"].append({"kind": "aaa", "old": old_aaa[kind], "new": a})
    for kind, a in old_aaa.items():
        if kind not in new_aaa:
            worst = _worst(worst, "high")
            summaries.append(f"AAA method removed: {kind} — authentication control weakened")
            scored["removed"].append({"kind": "aaa", "old": a})

    # --- SNMP strings ---------------------------------------------------
    old_snmp = {s.get("name"): s for s in old_parts.get("snmp_strings", [])}
    new_snmp = {s.get("name"): s for s in new_parts.get("snmp_strings", [])}
    for name, s in new_snmp.items():
        if name not in old_snmp:
            worst = _worst(worst, "high")
            summaries.append(f"SNMP community added: {name}")
            scored["added"].append({"kind": "snmp", "new": {"name": name, "mode": s.get("mode")}})
        elif s.get("value_hash") != old_snmp[name].get("value_hash"):
            worst = _worst(worst, "high")
            summaries.append(f"SNMP community changed: {name}")
            scored["changed"].append({"kind": "snmp",
                                      "old": {"name": name, "mode": old_snmp[name].get("mode")},
                                      "new": {"name": name, "mode": s.get("mode")}})
    for name in old_snmp:
        if name not in new_snmp:
            worst = _worst(worst, "medium")
            summaries.append(f"SNMP community removed: {name}")
            scored["removed"].append({"kind": "snmp", "old": {"name": name}})

    # --- VLANs / interfaces ---------------------------------------------
    def _vlan_key(v: dict) -> tuple:
        return (v.get("id"), v.get("name"), v.get("mode"))
    old_vlans = {_vlan_key(v): v for v in old_parts.get("vlans", [])}
    new_vlans = {_vlan_key(v): v for v in new_parts.get("vlans", [])}
    for k, v in new_vlans.items():
        if k not in old_vlans:
            worst = _worst(worst, "medium")
            summaries.append(f"VLAN/interface changed: {v.get('name') or v.get('id')} "
                             f"({v.get('mode') or v.get('id')})")
            scored["added"].append({"kind": "vlan", "new": v})
    for k, v in old_vlans.items():
        if k not in new_vlans:
            worst = _worst(worst, "medium")
            summaries.append(f"VLAN/interface removed: {v.get('name') or v.get('id')}")
            scored["removed"].append({"kind": "vlan", "old": v})

    # --- Management plane -----------------------------------------------
    def _mgmt_key(m: dict) -> tuple:
        return (m.get("kind"), m.get("value"))
    old_mgmt = {_mgmt_key(m): m for m in old_parts.get("management", [])}
    new_mgmt = {_mgmt_key(m): m for m in new_parts.get("management", [])}
    for k, m in new_mgmt.items():
        if k not in old_mgmt:
            kind = m.get("kind")
            if kind == "route":
                # Cloud route-table change (§6.4): a new route is
                # High — it can point a subnet at an internet
                # gateway. (The target is in the value; an igw
                # target is the highest-risk case, but any new
                # route moves traffic, so all new routes are High.)
                worst = _worst(worst, "high")
                summaries.append(f"Route added: {m.get('value')}")
                scored["added"].append({"kind": "management", "new": m})
            elif kind == "vty_transport" and "telnet" in str(m.get("value", "")).lower():
                worst = _worst(worst, "medium")
                summaries.append("Telnet enabled for management (cleartext)")
                scored["added"].append({"kind": "management", "new": m})
            elif kind == "http":
                worst = _worst(worst, "medium")
                summaries.append("HTTP management enabled (cleartext)")
                scored["added"].append({"kind": "management", "new": m})
            elif kind in ("ntp", "dns", "logging"):
                worst = _worst(worst, "medium")
                summaries.append(f"{kind.upper()} changed: {m.get('value')}")
                scored["added"].append({"kind": "management", "new": m})
            else:
                worst = _worst(worst, "low")
                summaries.append(f"Management changed: {kind} {m.get('value')}")
                scored["added"].append({"kind": "management", "new": m})
    for k, m in old_mgmt.items():
        if k not in new_mgmt:
            kind = m.get("kind")
            if kind == "route":
                worst = _worst(worst, "medium")
                summaries.append(f"Route removed: {m.get('value')}")
                scored["removed"].append({"kind": "management", "old": m})
            elif kind in ("ntp", "dns", "logging"):
                worst = _worst(worst, "medium")
                summaries.append(f"{kind.upper()} removed: {m.get('value')}")
                scored["removed"].append({"kind": "management", "old": m})
            elif kind in ("vty_transport", "http"):
                worst = _worst(worst, "low")
                summaries.append(f"Management disabled: {kind}")
                scored["removed"].append({"kind": "management", "old": m})
            else:
                worst = _worst(worst, "low")
                summaries.append(f"Management removed: {kind} {m.get('value')}")
                scored["removed"].append({"kind": "management", "old": m})

    if not summaries:
        # The parser understood nothing that changed — the caller
        # caps this at Medium (§6.3) and says so in the summary.
        return "medium", ["Configuration changed (unparsed lines — see the diff)"], scored
    return worst, summaries, scored
