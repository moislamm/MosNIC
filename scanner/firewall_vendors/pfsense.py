"""pfSense collector (1.31.0, brief 3.11) — SSH-first, read-only.

pfSense has no built-in REST API and the community API package
is not assumed. Collection runs only through the injected
ssh_runner seam with the fixed allow-list below (the same
``cat /cf/conf/config.xml`` the config-drift pfSense client
reads — one client used twice). Without a runner/credential
this module reports not-collected; it never opens its own SSH.

config.xml carries password hashes and VPN pre-shared keys:
parsers pick named fields only, a PSK becomes psk_set, and raw
XML is never returned. Evidence is set only when config.xml
parses with pfSense markers or pfctl output came back.
"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET

try:
    from . import _common
except ImportError:  # pragma: no cover
    from scanner.firewall_vendors import _common

VENDOR = "pfsense"

FORBIDDEN_API_COMMANDS = (
    "pfctl -F", "pfctl -f", "easyrule", "config restore",
    "write config", "reboot", "halt", "pkg install",
)
SSH_ALLOW_LIST = ("cat /cf/conf/config.xml", "pfctl -sr",
                  "pfctl -sn", "pfctl -vvsr")


def _text(elem, path, default=""):
    if elem is None:
        return default
    node = elem.find(path)
    if node is None or node.text is None:
        return default
    return node.text.strip()


def _present(elem, path) -> bool:
    return elem is not None and elem.find(path) is not None


def _endpoint(elem) -> str:
    """filter source/destination element -> address string."""
    if elem is None:
        return "any"
    if _present(elem, "any"):
        return "any"
    for key in ("address", "network"):
        value = _text(elem, key)
        if value:
            return value
    return "any"


def parse_config_xml(xml_text):
    """Parse pfSense config.xml. Returns (partial_result, evidence).

    partial_result has rules/nats/objects/vpns/zones/interfaces/ha.
    Raises ValueError on unparseable or non-pfSense XML.
    """
    if not xml_text or "<!ENTITY" in xml_text:
        raise ValueError("empty or unsafe XML")
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise ValueError(f"config.xml did not parse: {exc}") from exc
    markers = (root.tag == "pfsense" or root.find("pfsense") is not None
               or (root.find("system") is not None
                   and root.find("filter") is not None
                   and root.find("interfaces") is not None))
    if not markers:
        raise ValueError("config.xml has no pfSense markers")

    out = {"rules": [], "nats": [], "objects": [], "vpns": [],
           "zones": [], "interfaces": [], "ha": []}

    interfaces = root.find("interfaces")
    if interfaces is not None:
        for child in interfaces:
            descr = _text(child, "descr") or child.tag
            out["interfaces"].append({
                "name": child.tag, "description": descr,
                "device": _text(child, "if"),
                "ip": _text(child, "ipaddr"),
                "subnet": _text(child, "subnet"),
                "enabled": _present(child, "enable"),
                "vendor": VENDOR})
            out["zones"].append({"name": child.tag,
                                 "description": descr, "vendor": VENDOR})

    filt = root.find("filter")
    if filt is not None:
        for idx, rule in enumerate(filt.findall("rule")):
            src, dst = rule.find("source"), rule.find("destination")
            out["rules"].append(_common.make_rule(
                VENDOR, idx,
                ref=_text(rule, "tracker"),
                name=_text(rule, "descr"),
                source=_endpoint(src), destination=_endpoint(dst),
                port=_text(dst, "port") if dst is not None else "",
                source_port=_text(src, "port") if src is not None else "",
                protocol=_text(rule, "protocol") or "any",
                action=_text(rule, "type") or "pass",
                enabled=not _present(rule, "disabled"),
                log=_present(rule, "log"),
                description=_text(rule, "descr"),
                interface=_text(rule, "interface"),
            ))

    nat = root.find("nat")
    if nat is not None:
        idx = 0
        for rule in nat.findall("rule"):  # port forwards
            dst = rule.find("destination")
            out["nats"].append(_common.make_nat(
                VENDOR, idx, ref=_text(rule, "descr"), kind="dnat",
                source=_endpoint(rule.find("source")),
                destination=_endpoint(dst),
                translated=_text(rule, "target"),
                port=_text(dst, "port") if dst is not None else "",
                enabled=not _present(rule, "disabled"),
                interface=_text(rule, "interface")))
            idx += 1
        outbound = nat.find("outbound")
        if outbound is not None:
            for rule in outbound.findall("rule"):
                out["nats"].append(_common.make_nat(
                    VENDOR, idx, ref=_text(rule, "descr"), kind="snat",
                    source=_text(rule, "source/network")
                    or _endpoint(rule.find("source")),
                    destination=_text(rule, "destination/network")
                    or _endpoint(rule.find("destination")),
                    translated=_text(rule, "target"),
                    enabled=not _present(rule, "disabled"),
                    interface=_text(rule, "interface")))
                idx += 1

    aliases = root.find("aliases")
    if aliases is not None:
        for alias in aliases.findall("alias"):
            name = _text(alias, "name")
            if name:
                members = _text(alias, "address").split()
                out["objects"].append(_common.make_object(
                    _text(alias, "type") or "alias", name, members=members))

    idx = 0
    ipsec = root.find("ipsec")
    if ipsec is not None:
        for phase1 in ipsec.findall("phase1"):
            psk = _text(phase1, "pre-shared-key")
            out["vpns"].append(_common.make_vpn(
                VENDOR, idx, ref=_text(phase1, "ikeid"),
                name=_text(phase1, "descr") or "IPsec",
                kind="ipsec", peer=_text(phase1, "remote-gateway"),
                status=("down" if _present(phase1, "disabled")
                        else "unknown"),
                psk_set=bool(psk)))
            idx += 1
    openvpn = root.find("openvpn")
    if openvpn is not None:
        for tag, kind in (("openvpn-server", "openvpn-server"),
                          ("openvpn-client", "openvpn-client")):
            for node in openvpn.findall(tag):
                out["vpns"].append(_common.make_vpn(
                    VENDOR, idx, ref=_text(node, "vpnid"),
                    name=_text(node, "description") or kind,
                    kind=kind,
                    peer=_text(node, "server_addr"),
                    status=("down" if _present(node, "disable")
                            else "unknown")))
                idx += 1
    wireguard = root.find("wireguard")
    if wireguard is not None:
        for tunnel in wireguard.findall("tunnel"):
            out["vpns"].append(_common.make_vpn(
                VENDOR, idx, name=_text(tunnel, "descr")
                or _text(tunnel, "name") or "WireGuard",
                kind="wireguard", status="unknown"))
            idx += 1

    hasync = root.find("hasync")
    if hasync is not None and _text(hasync, "synchronizetoip"):
        out["ha"].append({
            "name": "CARP/pfsync", "status": "configured",
            "peer": _text(hasync, "synchronizetoip"), "vendor": VENDOR})

    version = _text(root, "version")
    evidence = "pfSense config.xml parsed over SSH"
    if version:
        evidence += f" (config version {version})"
    return out, evidence


_PFCTL_RULE = re.compile(
    r"^(pass|block|match)\b.*?\bon\s+(\S+).*?\bfrom\s+(\S+)"
    r"(?:\s+port\s*=?\s*(\S+))?\s+to\s+(\S+)"
    r"(?:\s+port\s*=?\s*(\S+))?", re.I)


def parse_pfctl_rules(text) -> list:
    rules = []
    for line in (text or "").splitlines():
        line = line.strip()
        m = _PFCTL_RULE.match(line)
        if not m:
            continue
        action, iface, src, sport, dst, dport = m.groups()
        proto = ""
        pm = re.search(r"\bproto\s+(\S+)", line)
        if pm:
            proto = pm.group(1)
        rules.append(_common.make_rule(
            VENDOR, len(rules), source=src, destination=dst,
            port=dport or "", source_port=sport or "",
            protocol=proto or "any",
            action="allow" if action.lower() == "pass" else "deny",
            enabled=True, interface=iface))
    return rules


def parse_pfctl_nat(text) -> list:
    nats = []
    for line in (text or "").splitlines():
        line = line.strip()
        m = re.match(r"^(nat|rdr)\s+on\s+(\S+).*?\bfrom\s+(\S+)"
                     r".*?\bto\s+(\S+).*?->\s*(\S+)", line)
        if m:
            kind, iface, src, dst, translated = m.groups()
            nats.append(_common.make_nat(
                VENDOR, len(nats),
                kind="snat" if kind == "nat" else "dnat",
                source=src, destination=dst, translated=translated,
                interface=iface))
    return nats


def _output(outputs, command) -> str:
    value = (outputs or {}).get(command, "")
    if isinstance(value, dict):
        value = value.get("stdout") or value.get("output") or ""
    return value if isinstance(value, str) else ""


def collect(cred, host, timeout=10, transport=None, ssh_runner=None) -> dict:
    result = _common.empty_result()
    cred = cred or {}
    ids = cred.get("identifiers") or {}
    username = str(cred.get("username") or ids.get("username") or "")
    secret = str(cred.get("secret") or "")
    if ssh_runner is None or not username or not secret:
        result["notes"].append(
            "not collected — pfSense SSH credential/runner needed "
            "(SSH-first; no REST API assumed)")
        return result
    try:
        outputs = ssh_runner(host, username, secret, list(SSH_ALLOW_LIST))
    except Exception as exc:  # noqa: BLE001 - never-raise contract
        result["notes"].append(_common.safe_error(
            exc, "pfSense SSH collection failed: "))
        return result
    if not isinstance(outputs, dict):
        result["notes"].append(
            "pfSense SSH runner returned an unexpected shape")
        return result

    xml_text = _output(outputs, "cat /cf/conf/config.xml")
    pfctl_rules = _output(outputs, "pfctl -sr") or _output(outputs,
                                                            "pfctl -vvsr")
    pfctl_nat = _output(outputs, "pfctl -sn")
    if xml_text:
        try:
            parsed, evidence = parse_config_xml(xml_text)
        except ValueError as exc:
            result["notes"].append(f"pfSense {exc}")
        else:
            for key in ("rules", "nats", "objects", "vpns", "zones",
                        "interfaces", "ha"):
                result[key] = parsed[key]
            result["evidence"] = evidence
            result["authenticated"] = True
    if not result["evidence"] and (pfctl_rules.strip()
                                    or pfctl_nat.strip()):
        result["rules"] = parse_pfctl_rules(pfctl_rules)
        result["nats"] = parse_pfctl_nat(pfctl_nat)
        result["evidence"] = "pfctl output collected over SSH"
        result["authenticated"] = True
    if not result["evidence"]:
        result["notes"].append(
            "pfSense SSH returned no parseable config.xml or pfctl output")
    return result
