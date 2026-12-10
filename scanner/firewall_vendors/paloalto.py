"""Palo Alto PAN-OS firewall collector (1.31.0, brief section 3.1).

Primary: XML API. ``GET /api/`` with ``type=op`` (show system info,
the fingerprint) and ``type=config&action=show`` (running config --
the config-drift PAN-OS client proved ``action=show`` reads the
running config; the candidate-config variant is never used). The API
key travels in the ``X-PAN-KEY`` header, never in the URL, so it
cannot leak through an error message or a log line.

Fallback: SSH read-only allow-list via the ``ssh_runner`` seam
(``callable(host, username, password, commands) -> {command: output}``),
used when the API yields no rules. ``show running security-policy``
and ``show running nat-policy`` text is parsed best-effort.

Read-only always: GETs only. Secrets are never returned or logged.
"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET

from scanner.firewall_vendors import _common

VENDOR = "paloalto"

FORBIDDEN_API_COMMANDS = (
    "PUT", "PATCH", "DELETE",
    "type=commit", "action=set", "action=edit", "action=delete",
    "action=move", "action=rename", "action=clone",
    "type=keygen", "type=import", "type=export",
    "request restart", "request shutdown", "configure",
)

SSH_ALLOW_LIST = (
    "show system info",
    "show running security-policy",
    "show running nat-policy",
    "show running address",
    "show vpn ipsec-sa",
)

_VSYS_XPATH = ("/config/devices/entry[@name='localhost.localdomain']"
               "/vsys/entry[@name='{vsys}']")


# ---------------------------------------------------------------- XML utils

def _parse_xml(text):
    """XML text -> root element, or None. Never raises."""
    if not text:
        return None
    try:
        return ET.fromstring(text)
    except ET.ParseError:
        return None


def _api_ok(root) -> bool:
    return root is not None and root.get("status") in (None, "success")


def _api_error(root) -> str:
    if root is None:
        return "unparseable XML response"
    lines = [el.text.strip() for el in root.iter("line") if el.text]
    code = root.get("code") or ""
    detail = "; ".join(lines)[:160]
    return f"PAN-OS API error{f' {code}' if code else ''}" + \
        (f": {detail}" if detail else "")


def _members(entry, tag) -> list:
    node = entry.find(tag)
    if node is None:
        return []
    members = [m.text.strip() for m in node.findall("member")
               if m.text and m.text.strip()]
    if members:
        return members
    return [node.text.strip()] if node.text and node.text.strip() else []


def _text(entry, tag, default="") -> str:
    node = entry.find(tag)
    if node is None or not (node.text or "").strip():
        return default
    return node.text.strip()


def _entries(root, container):
    """<result><container><entry .../></container></result> entries,
    tolerating a missing <result> wrapper."""
    if root is None:
        return []
    node = root.find(f".//{container}")
    if node is None:
        return []
    return node.findall("entry")


# ------------------------------------------------------------------- parsers

def parse_system_info(text) -> dict:
    """``show system info`` XML -> {model, version, hostname, serial}."""
    root = _parse_xml(text)
    if not _api_ok(root):
        return {}
    system = root.find(".//system")
    if system is None:
        return {}
    info = {tag: _text(system, tag) for tag in
            ("model", "sw-version", "hostname", "serial", "family")}
    return {k: v for k, v in info.items() if v}


def parse_security_rules(text) -> list:
    root = _parse_xml(text)
    rules = []
    for idx, entry in enumerate(_entries(root, "rules")):
        name = entry.get("name") or ""
        log_end = _common.truthy(_text(entry, "log-end"), default=None) \
            if entry.find("log-end") is not None else None
        log_setting = _text(entry, "log-setting")
        log = log_end if log_end is not None else (True if log_setting else None)
        rules.append(_common.make_rule(
            VENDOR, idx,
            ref=_text(entry, "uuid") or name,
            name=name,
            source=_members(entry, "source") or ["any"],
            destination=_members(entry, "destination") or ["any"],
            service=_members(entry, "service"),
            protocol="any",
            action=_text(entry, "action", "allow"),
            enabled=not _common.truthy(_text(entry, "disabled")),
            log=log,
            description=_text(entry, "description") or name,
            zone_from=",".join(_members(entry, "from")),
            zone_to=",".join(_members(entry, "to")),
        ))
    return rules


def parse_nat_rules(text) -> list:
    root = _parse_xml(text)
    nats = []
    for idx, entry in enumerate(_entries(root, "rules")):
        name = entry.get("name") or ""
        src_tr = entry.find("source-translation")
        dst_tr = entry.find("destination-translation")
        translated, kind, interface = "", "snat", ""
        if dst_tr is not None:
            kind = "dnat"
            translated = _text(dst_tr, "translated-address")
            port = _text(dst_tr, "translated-port")
        else:
            port = ""
            if src_tr is not None:
                iface = src_tr.find(".//interface-address/interface")
                if iface is not None and iface.text:
                    interface = iface.text.strip()
                    translated = interface
                members = _members(src_tr, "translated-address")
                if members:
                    translated = ",".join(members)
        nats.append(_common.make_nat(
            VENDOR, idx, ref=name, kind=kind,
            source=_members(entry, "source") or ["any"],
            destination=_members(entry, "destination"),
            translated=translated, port=port,
            enabled=not _common.truthy(_text(entry, "disabled")),
            interface=interface or ",".join(_members(entry, "from")),
        ))
    return nats


def parse_address_objects(text) -> list:
    root = _parse_xml(text)
    objects = []
    for entry in _entries(root, "address"):
        value = ""
        for tag in ("ip-netmask", "ip-range", "fqdn"):
            value = _text(entry, tag)
            if value:
                break
        objects.append(_common.make_object(
            "address", entry.get("name") or "", value=value))
    for entry in _entries(root, "address-group"):
        objects.append(_common.make_object(
            "address-group", entry.get("name") or "",
            members=_members(entry, "static")))
    return objects


def parse_service_objects(text) -> list:
    root = _parse_xml(text)
    objects = []
    for entry in _entries(root, "service"):
        value = ""
        proto = entry.find("protocol")
        if proto is not None:
            for child in proto:
                port = _text(child, "port")
                value = f"{child.tag}/{port}" if port else child.tag
                break
        objects.append(_common.make_object(
            "service", entry.get("name") or "", value=value))
    for entry in _entries(root, "service-group"):
        objects.append(_common.make_object(
            "service-group", entry.get("name") or "",
            members=_members(entry, "members")))
    return objects


def parse_zones(text) -> list:
    root = _parse_xml(text)
    zones = []
    for entry in _entries(root, "zone"):
        interfaces = []
        network = entry.find("network")
        if network is not None:
            for mode in network:
                interfaces.extend(
                    m.text.strip() for m in mode.findall("member")
                    if m.text and m.text.strip())
        zones.append({"name": entry.get("name") or "",
                      "interfaces": interfaces})
    return zones


def parse_ipsec_sa(text) -> list:
    root = _parse_xml(text)
    vpns = []
    entries = root.findall(".//entry") if root is not None else []
    for idx, entry in enumerate(entries):
        name = entry.get("name") or _text(entry, "name") or \
            _text(entry, "gateway")
        if not name:
            continue
        state = _text(entry, "state") or _text(entry, "status")
        vpns.append(_common.make_vpn(
            VENDOR, idx, ref=name, name=name,
            peer=_text(entry, "peer") or _text(entry, "gateway"),
            status="up" if state.lower() in ("active", "init", "up")
            else (state or "unknown")))
    return vpns


# -------------------------------------------------------------- SSH text parse

_SSH_BLOCK_RE = re.compile(r'"([^"]+)"\s*\{(.*?)\}', re.S)


def _ssh_fields(body: str) -> dict:
    fields = {}
    for part in re.split(r"[;\n]", body):
        part = part.strip().rstrip(";").strip()
        if not part:
            continue
        bits = part.split(None, 1)
        if len(bits) == 2:
            fields.setdefault(bits[0].lower(), []).append(bits[1].strip())
    return fields


def _ssh_first(fields, key, default=""):
    values = fields.get(key) or []
    return values[0] if values else default


def parse_ssh_security_policy(text) -> list:
    """Best-effort parse of ``show running security-policy`` blocks."""
    rules = []
    for idx, (name, body) in enumerate(_SSH_BLOCK_RE.findall(text or "")):
        fields = _ssh_fields(body)
        if "action" not in fields and "source" not in fields:
            continue
        service = _ssh_first(fields, "application/service")
        port = service.rsplit("/", 1)[-1] if "/" in service else ""
        rules.append(_common.make_rule(
            VENDOR, len(rules), ref=name, name=name,
            source=_ssh_first(fields, "source", "any").split(),
            destination=_ssh_first(fields, "destination", "any").split(),
            service=service, port="" if port in ("any", "") else port,
            action=_ssh_first(fields, "action", "allow"),
            enabled="disabled" not in fields,
            zone_from=_ssh_first(fields, "from"),
            zone_to=_ssh_first(fields, "to"),
        ))
    return rules


def parse_ssh_nat_policy(text) -> list:
    """Best-effort parse of ``show running nat-policy`` blocks."""
    nats = []
    for name, body in _SSH_BLOCK_RE.findall(text or ""):
        fields = _ssh_fields(body)
        if "source" not in fields and "destination" not in fields:
            continue
        translated = (_ssh_first(fields, "translate-to")
                      or _ssh_first(fields, "destination-translation")
                      or _ssh_first(fields, "source-translation"))
        kind = "dnat" if "destination-translation" in fields else "snat"
        nats.append(_common.make_nat(
            VENDOR, len(nats), ref=name, kind=kind,
            source=_ssh_first(fields, "source", "any").split(),
            destination=_ssh_first(fields, "destination").split(),
            translated=translated,
            interface=_ssh_first(fields, "from"),
        ))
    return nats


# ------------------------------------------------------------------ collect

def _username(cred: dict) -> str:
    ids = cred.get("identifiers") or {}
    return str(ids.get("ssh_username") or cred.get("username") or ids.get("username") or "")


def _ssh_fallback(result, cred, host, ssh_runner):
    """Fill rules/NATs from the SSH seam. Returns True on parsed output."""
    ids = cred.get("identifiers") or {}
    password = ids.get("ssh_password") or cred.get("secret") or ""
    commands = ["show running security-policy", "show running nat-policy"]
    try:
        output = ssh_runner(host, _username(cred), password, commands)
    except Exception as exc:  # noqa: BLE001 -- no-raise contract
        result["notes"].append(
            _common.safe_error(exc, "PAN-OS SSH fallback failed: "))
        return False
    if not isinstance(output, dict):
        return False
    rules = parse_ssh_security_policy(
        output.get("show running security-policy") or "")
    nats = parse_ssh_nat_policy(output.get("show running nat-policy") or "")
    if not rules and not nats:
        return False
    if rules:
        result["rules"] = rules
    if nats and not result["nats"]:
        result["nats"] = nats
    result["authenticated"] = True
    if not result["evidence"]:
        result["evidence"] = (
            f"PAN-OS SSH show running security-policy: {len(rules)} rules")
    return True


def collect(cred, host, timeout=10, transport=None, ssh_runner=None) -> dict:
    result = _common.empty_result()
    cred = cred or {}
    ids = cred.get("identifiers") or {}
    vsys = str(ids.get("vsys") or "vsys1")
    base = _VSYS_XPATH.format(vsys=vsys)
    headers = {"X-PAN-KEY": str(cred.get("secret") or "")}
    client = _common.http_client(
        _common.base_url_for(cred, host), timeout=timeout,
        transport=transport, headers=headers)
    try:
        def api(params):
            resp = client.get("/api/", params=params)
            return resp, _parse_xml(resp.text)

        # Fingerprint first: authenticated, vendor-specific success only.
        try:
            resp, root = api({"type": "op",
                              "cmd": "<show><system><info></info>"
                                     "</system></show>"})
        except Exception as exc:  # noqa: BLE001
            result["notes"].append(
                _common.safe_error(exc, "PAN-OS API unreachable: "))
            if ssh_runner is not None:
                _ssh_fallback(result, cred, host, ssh_runner)
            return result
        info = parse_system_info(resp.text) if resp.status_code == 200 else {}
        if resp.status_code in (401, 403) or not _api_ok(root) or not info:
            if resp.status_code in (401, 403):
                detail = f"HTTP {resp.status_code} (check the API key)"
            elif resp.status_code != 200:
                detail = f"HTTP {resp.status_code}"
            else:
                detail = _api_error(root)
            result["notes"].append(
                f"PAN-OS authentication failed: {detail}")
            if ssh_runner is not None:
                _ssh_fallback(result, cred, host, ssh_runner)
            return result
        result["authenticated"] = True
        result["evidence"] = (
            "PAN-OS show system info: "
            + " ".join(x for x in (info.get("model"),
                                   info.get("sw-version")) if x))

        def config(xpath, label):
            try:
                resp, root = api({"type": "config", "action": "show",
                                  "xpath": xpath})
            except Exception as exc:  # noqa: BLE001
                result["notes"].append(
                    _common.safe_error(exc, f"PAN-OS {label} failed: "))
                return ""
            if resp.status_code != 200 or not _api_ok(root):
                result["notes"].append(
                    f"PAN-OS {label} not collected: "
                    f"HTTP {resp.status_code}" if resp.status_code != 200
                    else f"PAN-OS {label} not collected: {_api_error(root)}")
                return ""
            return resp.text

        result["rules"] = parse_security_rules(
            config(f"{base}/rulebase/security/rules", "security rules"))
        result["nats"] = parse_nat_rules(
            config(f"{base}/rulebase/nat/rules", "NAT rules"))
        result["objects"] = (
            parse_address_objects(config(f"{base}/address", "address objects"))
            + parse_address_objects(
                config(f"{base}/address-group", "address groups"))
            + parse_service_objects(config(f"{base}/service", "services"))
            + parse_service_objects(
                config(f"{base}/service-group", "service groups")))
        result["zones"] = parse_zones(config(f"{base}/zone", "zones"))
        seen = []
        for zone in result["zones"]:
            for iface in zone["interfaces"]:
                if iface not in seen:
                    seen.append(iface)
        result["interfaces"] = [{"name": name} for name in seen]

        # Optional operational reads: silent when unsupported.
        for cmd, parser, key in (
                ("<show><vpn><ipsec-sa></ipsec-sa></vpn></show>",
                 parse_ipsec_sa, "vpns"),):
            try:
                resp, root = api({"type": "op", "cmd": cmd})
                if resp.status_code == 200 and _api_ok(root):
                    result[key] = parser(resp.text)
            except Exception:  # noqa: BLE001 -- optional read
                pass
    except Exception as exc:  # noqa: BLE001 -- no exception escapes collect
        result["notes"].append(
            _common.safe_error(exc, "PAN-OS collection failed: "))
    finally:
        try:
            client.close()
        except Exception:
            pass
    if not result["rules"] and ssh_runner is not None:
        _ssh_fallback(result, cred, host, ssh_runner)
    return result
