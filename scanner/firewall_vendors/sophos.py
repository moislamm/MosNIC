"""Sophos Firewall (XG / XGS, SFOS) collector (1.31.0, brief 3.7).

XML API v1: POST {base}/webconsole/APIController with a form
field reqxml carrying
<Request><Login>..</Login><Get><FirewallRule></FirewallRule></Get></Request>
(SFOS 18+; the SecurityPolicy tag is the v17-and-older name for
the same object and is tried when FirewallRule yields nothing).
Further Get tags (IPHost, IPHostGroup, Services, Zone, VPN
connections) are best-effort: a tag the box does not know adds a
note, never a failure. API access is off by default on SFOS and
must be enabled with allowed hosts; that surfaces as a plain
authentication / empty-response note here.

The password is XML-escaped into the request body only; it is
never logged or returned. A VPN pre-shared key becomes psk_set.
collect() never raises for auth / unreachable failures.
"""
from __future__ import annotations

import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape as xml_escape

try:
    from ._common import (base_url_for, empty_result, http_client,
                          make_object, make_rule, make_vpn, safe_error,
                          truthy)
except ImportError:  # pragma: no cover - direct module load
    from _common import (base_url_for, empty_result, http_client,
                         make_object, make_rule, make_vpn, safe_error,
                         truthy)

VENDOR = "sophos"

FORBIDDEN_API_COMMANDS = (
    "<Set>", "<Remove>", "<Add>",
    "set firewall-rule", "delete firewall-rule",
    "set zone", "delete zone",
    "system appliance reboot", "system appliance shutdown",
)

SSH_ALLOW_LIST = (
    "show firewall-rule",
    "show zone",
    "show interface",
    "show vpn ipsec-connection",
    "show system status",
)

_DEFAULT_PORT = 4444


def _cred_parts(cred: dict) -> tuple[str, str, dict]:
    ids = cred.get("identifiers") or {}
    username = str(cred.get("username") or ids.get("username") or "")
    secret = str(cred.get("secret") or cred.get("password") or "")
    return username, secret, ids


def build_request_xml(username: str, password: str, tag: str) -> str:
    """One read-only Get request; credentials XML-escaped."""
    return ("<Request><Login>"
            f"<Username>{xml_escape(username or '')}</Username>"
            f"<Password>{xml_escape(password or '')}</Password>"
            f"</Login><Get><{tag}></{tag}></Get></Request>")


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _children(elem, name: str) -> list:
    return [c for c in elem if _local(c.tag) == name]


def _child(elem, name: str):
    found = _children(elem, name)
    return found[0] if found else None


def _text(elem, name: str) -> str:
    node = _child(elem, name) if elem is not None else None
    return (node.text or "").strip() if node is not None else ""


def _list_texts(elem, container: str, item: str) -> list[str]:
    """<SourceZones><Zone>LAN</Zone>..</SourceZones> or flat text."""
    node = _child(elem, container) if elem is not None else None
    if node is None:
        return []
    values = [(c.text or "").strip() for c in _children(node, item)
              if (c.text or "").strip()]
    if values:
        return values
    flat = (node.text or "").strip()
    return [v.strip() for v in flat.split(",") if v.strip()] if flat else []


def _find_all(root, name: str) -> list:
    return [n for n in root.iter() if _local(n.tag) == name]


def _login_status(root) -> str:
    for login in _find_all(root, "Login"):
        status = _text(login, "status") or _text(login, "Status")
        if status:
            return status
    return ""


def _is_auth_failure(status: str) -> bool:
    text = (status or "").lower()
    return any(word in text for word in
               ("authentication failure", "invalid", "failed",
                "unauthorized", "access denied"))


def parse_firewall_rules(root, start_idx: int = 0) -> list[dict]:
    rules: list[dict] = []
    entries = _find_all(root, "FirewallRule") + _find_all(root, "SecurityPolicy")
    for entry in entries:
        name = _text(entry, "Name")
        if not name and not _text(entry, "Action"):
            continue
        status = _text(entry, "Status")
        enabled = status.strip().lower() not in ("disable", "disabled", "0")
        log_text = _text(entry, "LogTraffic")
        log = None
        if log_text:
            log = truthy(log_text) or log_text.strip().lower() == "enable"
        source_zones = _list_texts(entry, "SourceZones", "Zone")
        dest_zones = _list_texts(entry, "DestinationZones", "Zone")
        rule = make_rule(
            VENDOR, start_idx + len(rules), ref=name, name=name,
            source=_list_texts(entry, "SourceNetworks", "Network") or "any",
            destination=_list_texts(entry, "DestinationNetworks", "Network") or "any",
            service=_list_texts(entry, "Services", "Service"),
            action=_text(entry, "Action") or "allow",
            enabled=enabled, log=log,
            description=_text(entry, "Description") or name,
            zone_from=",".join(source_zones),
            zone_to=",".join(dest_zones))
        rules.append(rule)
    return rules


def parse_objects(root) -> list[dict]:
    objects: list[dict] = []
    for entry in _find_all(root, "IPHost"):
        name = _text(entry, "Name")
        if not name:
            continue
        value = (_text(entry, "IPAddress") or _text(entry, "IPRange")
                 or _text(entry, "Subnet"))
        subnet = _text(entry, "Subnet")
        if value and subnet and "/" not in value and subnet != value:
            value = f"{value}/{subnet}"
        objects.append(make_object("host", name,
                                   members=[value] if value else [],
                                   value=value))
    for entry in _find_all(root, "IPHostGroup"):
        name = _text(entry, "Name")
        if not name:
            continue
        members = (_list_texts(entry, "HostList", "Host")
                   or _list_texts(entry, "IPHostList", "IPHost"))
        objects.append(make_object("group", name, members=members))
    for entry in _find_all(root, "Services"):
        name = _text(entry, "Name")
        if not name:
            continue
        details = []
        for detail in _find_all(entry, "ServiceDetail"):
            proto = _text(detail, "Protocol")
            port = (_text(detail, "DestinationPort")
                    or _text(detail, "Port"))
            details.append(f"{proto}/{port}" if proto and port
                           else (port or proto))
        value = ",".join(d for d in details if d)
        objects.append(make_object("service", name,
                                   members=[value] if value else [],
                                   value=value))
    return objects


def parse_zones(root) -> list[dict]:
    zones: list[dict] = []
    for entry in _find_all(root, "Zone"):
        # Zone also appears nested inside rules; only record-bearing
        # entries carry a Name child plus a Type/Description.
        name = _text(entry, "Name")
        if not name:
            continue
        if not (_text(entry, "Type") or _text(entry, "Description")
                or _child(entry, "InterfaceList") is not None):
            continue
        interfaces = _list_texts(entry, "InterfaceList", "Interface")
        zones.append({"name": name, "type": _text(entry, "Type"),
                      "interfaces": interfaces, "vendor": VENDOR})
    return zones


def parse_vpns(root, start_idx: int = 0) -> list[dict]:
    vpns: list[dict] = []
    entries = (_find_all(root, "VPNIPSecConnection")
               + _find_all(root, "IPsecConnection")
               + _find_all(root, "VPNIPsecConnection"))
    seen: set[str] = set()
    for entry in entries:
        name = _text(entry, "Name")
        if not name or name in seen:
            continue
        seen.add(name)
        peer = (_text(entry, "RemoteGateway") or _text(entry, "GatewayAddress")
                or _text(entry, "RemoteHost") or _text(entry, "PeerAddress"))
        status = (_text(entry, "Status") or _text(entry, "ConnectionStatus")
                  or _text(entry, "Active"))
        # Presence only; the key value is never read out.
        psk_set = any(_child(entry, tag) is not None and
                      (_child(entry, tag).text or "").strip()
                      for tag in ("PreSharedKey", "PresharedKey",
                                  "SharedSecret"))
        vpns.append(make_vpn(
            VENDOR, start_idx + len(vpns), ref=name, name=name,
            kind="ipsec", peer=peer,
            status=status or "unknown", psk_set=psk_set))
    return vpns


def parse_sophos_xml(text: str) -> dict:
    """Pure parser for one APIController response body."""
    result = empty_result()
    try:
        root = ET.fromstring(text or "")
    except ET.ParseError:
        result["notes"].append("Sophos returned XML that could not be parsed")
        return result
    status = _login_status(root)
    if status:
        result["login_status"] = status
    result["rules"] = parse_firewall_rules(root)
    result["objects"] = parse_objects(root)
    result["zones"] = parse_zones(root)
    result["vpns"] = parse_vpns(root)
    for zone in result["zones"]:
        for iface in zone.get("interfaces", []):
            result["interfaces"].append(
                {"name": iface, "zone": zone["name"], "description": "",
                 "vendor": VENDOR})
    return result


def _fetch(client, username: str, secret: str, tag: str):
    """(parsed_dict_or_None, error_note_or_None, auth_failed_bool)."""
    try:
        resp = client.post(
            "/webconsole/APIController",
            data={"reqxml": build_request_xml(username, secret, tag)})
    except Exception as exc:  # noqa: BLE001 - never raise
        return None, safe_error(exc, f"Sophos {tag} fetch failed: "), False
    if resp.status_code in (401, 403):
        return None, (f"Sophos authentication failed "
                      f"(HTTP {resp.status_code})"), True
    if resp.status_code != 200:
        return None, f"Sophos {tag} fetch failed (HTTP {resp.status_code})", False
    if not (resp.text or "").strip():
        return None, f"Sophos {tag} fetch returned an empty response", False
    parsed = parse_sophos_xml(resp.text)
    if _is_auth_failure(parsed.get("login_status", "")):
        return None, "Sophos authentication failed (check the credential)", True
    return parsed, None, False


def collect(cred: dict, host: str, timeout: int = 10, transport=None,
            ssh_runner=None) -> dict:
    result = empty_result()
    cred = cred or {}
    username, secret, _ids = _cred_parts(cred)
    base = base_url_for(cred, host, default_port=_DEFAULT_PORT)
    try:
        with http_client(base, timeout=timeout, transport=transport) as client:
            parsed, err, auth_failed = _fetch(
                client, username, secret, "FirewallRule")
            if auth_failed:
                result["notes"].append(err)
                return result
            if err or parsed is None or not parsed.get("rules"):
                # SFOS 17 and older name the same object SecurityPolicy;
                # also the fallback when FirewallRule comes back empty.
                fallback, ferr, fauth = _fetch(
                    client, username, secret, "SecurityPolicy")
                if fauth:
                    result["notes"].append(ferr)
                    return result
                if fallback is not None and fallback.get("rules"):
                    parsed = fallback
                    err = None
                elif parsed is None:
                    result["notes"].append(err or ferr or
                                           "Sophos returned no firewall rules")
                    if fallback is None:
                        return result
                    parsed = fallback
            result["authenticated"] = True
            result["evidence"] = "Sophos XML API login succeeded"
            result["rules"] = parsed.get("rules", [])
            result["objects"].extend(parsed.get("objects", []))
            result["zones"].extend(parsed.get("zones", []))
            result["interfaces"].extend(parsed.get("interfaces", []))
            result["vpns"].extend(parsed.get("vpns", []))
            result["notes"].extend(parsed.get("notes", []))

            for tag in ("IPHost", "IPHostGroup", "Services", "Zone"):
                extra, err, auth_failed = _fetch(client, username, secret, tag)
                if auth_failed:
                    result["notes"].append(err)
                    break
                if err or extra is None:
                    if err:
                        result["notes"].append(err)
                    continue
                result["objects"].extend(extra.get("objects", []))
                for zone in extra.get("zones", []):
                    if zone["name"] not in {z["name"] for z in result["zones"]}:
                        result["zones"].append(zone)
                result["interfaces"].extend(extra.get("interfaces", []))

            vpn_parsed, err, auth_failed = _fetch(
                client, username, secret, "VPNIPSecConnection")
            if not auth_failed and (vpn_parsed is None
                                    or not vpn_parsed.get("vpns")):
                alt, _aerr, _aauth = _fetch(
                    client, username, secret, "IPsecConnection")
                if alt is not None and alt.get("vpns"):
                    vpn_parsed = alt
                    err = None
            if vpn_parsed is not None:
                result["vpns"].extend(vpn_parsed.get("vpns", []))
            elif err and not auth_failed:
                result["notes"].append(err)
            return result
    except Exception as exc:  # noqa: BLE001 - never raise
        result["notes"].append(safe_error(exc, "Sophos failed: "))
        return result
