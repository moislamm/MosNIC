"""Cisco FTD (Firepower Threat Defense) collector (1.31.0, brief 3.4).

FMC-first in v1: the Firepower Management Center is the source of
truth for an FMC-managed FTD. ``POST
/api/fmc_platform/v1/auth/generatetoken`` with Basic auth returns the
session token and domain UUID in response headers; every later call
is a GET under ``/api/fmc_config/v1/domain/{uuid}/...`` (access
policies and rules, network/host/group and port objects, FTD NAT
policies and rules, device records). The token is session-lived,
held only in memory for this collection, never returned or logged.

FDM (on-box Firepower Device Manager, ``/api/fdm/v6/...``) is the
documented follow-on for FDM-managed boxes; it is not implemented
here, so an FDM-only box collects through the SSH fallback or not
at all, with a plain note.

Fallback: SSH read-only allow-list via the ``ssh_runner`` seam,
parsing ``show running-config`` / ``show access-list`` text with
ASA-like grammar kept local to this module. A pre-shared key in the
config becomes ``psk_set`` only.

Read-only always: GETs plus the auth token POST, which is a read.
"""
from __future__ import annotations

import re

from scanner.firewall_vendors import _common

VENDOR = "ftd"

FORBIDDEN_API_COMMANDS = (
    "PUT", "PATCH", "DELETE",
    "/api/fmc_config/v1/domain/{uuid}/deployment",
    "operational/deploy", "policy/accesspolicies/{id}/accessrules/{id}",
    "configure terminal", "write memory", "reload",
    "system support diagnostic-cli",
)

SSH_ALLOW_LIST = (
    "show running-config",
    "show access-list",
    "show nat",
    "show interface ip brief",
)

_LIMIT = "expanded=true&limit=1000"


# ------------------------------------------------------------------ FMC parse

def _items(payload) -> list:
    if isinstance(payload, dict):
        items = payload.get("items")
        if isinstance(items, list):
            return [i for i in items if isinstance(i, dict)]
    if isinstance(payload, list):
        return [i for i in payload if isinstance(i, dict)]
    return []


def _network_side(node) -> list:
    """FMC {objects:[{name}], literals:[{value}]} -> [name/value]."""
    if not isinstance(node, dict):
        return [str(node)] if node else []
    out = []
    for obj in node.get("objects") or []:
        if isinstance(obj, dict) and obj.get("name"):
            out.append(str(obj["name"]))
    for literal in node.get("literals") or []:
        if isinstance(literal, dict) and literal.get("value"):
            out.append(str(literal["value"]))
        elif literal:
            out.append(str(literal))
    return out


def _port_side(node):
    """FMC ports node -> (services, ports, protocol)."""
    services, ports, protocol = [], [], ""
    if not isinstance(node, dict):
        return services, ports, protocol
    for obj in node.get("objects") or []:
        if isinstance(obj, dict) and obj.get("name"):
            services.append(str(obj["name"]))
    for literal in node.get("literals") or []:
        if isinstance(literal, dict):
            proto = str(literal.get("protocol") or "").lower()
            port = str(literal.get("port") or "")
            if proto:
                protocol = proto
            if port:
                ports.append(port)
                services.append(f"{proto}/{port}" if proto else port)
    return services, ports, protocol


def parse_access_policies(payload) -> list:
    return [{"id": str(p.get("id") or ""), "name": str(p.get("name") or "")}
            for p in _items(payload) if p.get("id")]


def parse_access_rules(payload, policy_name="") -> list:
    rules = []
    for idx, entry in enumerate(_items(payload)):
        services, ports, protocol = _port_side(
            entry.get("destinationPorts"))
        src_services, src_ports, _ = _port_side(entry.get("sourcePorts"))
        action = str(entry.get("action") or "ALLOW").upper()
        log = None
        if entry.get("logBegin") is not None or \
                entry.get("logEnd") is not None:
            log = bool(entry.get("logBegin") or entry.get("logEnd"))
        rules.append(_common.make_rule(
            VENDOR, idx,
            ref=entry.get("id") or "",
            name=entry.get("name") or "",
            source=_network_side(entry.get("sourceNetworks")) or ["any"],
            destination=_network_side(
                entry.get("destinationNetworks")) or ["any"],
            service=services, port=ports,
            protocol=protocol or "any",
            action="allow" if action in ("ALLOW", "TRUST") else "deny",
            enabled=bool(entry.get("enabled", True)),
            log=log,
            hit_count=_common.to_int(entry.get("hitCount"))
            if entry.get("hitCount") is not None else None,
            description=entry.get("name") or "",
            interface=policy_name,
            source_port=src_ports or src_services,
            zone_from=",".join(_network_side(entry.get("sourceZones"))),
            zone_to=",".join(_network_side(entry.get("destinationZones"))),
        ))
    return rules


def parse_objects(payload, kind="address") -> list:
    objects = []
    for entry in _items(payload):
        members = []
        for obj in entry.get("objects") or []:
            if isinstance(obj, dict) and obj.get("name"):
                members.append(str(obj["name"]))
        value = str(entry.get("value") or "")
        if not value and entry.get("protocol") and entry.get("port"):
            value = f"{str(entry['protocol']).lower()}/{entry['port']}"
        objects.append(_common.make_object(
            kind, entry.get("name") or "",
            members=members or None, value=value))
    return objects


def _nat_ref(node) -> str:
    if isinstance(node, dict):
        return str(node.get("name") or node.get("value") or "")
    return str(node or "")


def parse_nat_rules(payload) -> list:
    nats = []
    for idx, entry in enumerate(_items(payload)):
        original_dst = _nat_ref(entry.get("originalDestination"))
        translated_dst = _nat_ref(entry.get("translatedDestination"))
        kind = "dnat" if original_dst or translated_dst else "snat"
        nats.append(_common.make_nat(
            VENDOR, idx, ref=entry.get("id") or entry.get("name") or "",
            kind=kind,
            source=_nat_ref(entry.get("originalSource")) or "any",
            destination=original_dst,
            translated=translated_dst
            or _nat_ref(entry.get("translatedSource")),
            port=_nat_ref(entry.get("translatedDestinationPort"))
            or _nat_ref(entry.get("originalDestinationPort")),
            enabled=bool(entry.get("enabled", True)),
            interface=_nat_ref(entry.get("sourceInterface")),
        ))
    return nats


def parse_devices(payload) -> list:
    devices = []
    for entry in _items(payload):
        devices.append({
            "id": str(entry.get("id") or ""),
            "name": str(entry.get("name") or ""),
            "model": str(entry.get("model") or ""),
            "version": str(entry.get("sw_version")
                           or entry.get("version") or ""),
            "ha_status": str(entry.get("haStatus")
                             or entry.get("ha_status") or ""),
        })
    return devices


def parse_physical_interfaces(payload) -> list:
    interfaces = []
    for entry in _items(payload):
        ipv4 = entry.get("ipv4") or {}
        interfaces.append({
            "name": str(entry.get("name") or ""),
            "ifname": str(entry.get("ifname") or ""),
            "ip": str(ipv4.get("static", {}).get("address") or "")
            if isinstance(ipv4, dict) else "",
            "status": "up" if entry.get("enabled") else "",
        })
    return [i for i in interfaces if i["name"]]


# -------------------------------------------------------------- SSH text parse

_PORT_OPS = ("eq", "gt", "lt", "neq", "range")


def _acl_address(tokens, pos):
    if pos >= len(tokens):
        return "any", pos
    token = tokens[pos]
    if token in ("any", "any4", "any6"):
        return "any", pos + 1
    if token == "host" and pos + 1 < len(tokens):
        return tokens[pos + 1], pos + 2
    if token in ("object", "object-group", "interface") \
            and pos + 1 < len(tokens):
        return tokens[pos + 1], pos + 2
    if pos + 1 < len(tokens) and re.fullmatch(
            r"\d+\.\d+\.\d+\.\d+", tokens[pos + 1]):
        return f"{token} {tokens[pos + 1]}", pos + 2
    return token, pos + 1


def _acl_port(tokens, pos):
    if pos < len(tokens) and tokens[pos] in _PORT_OPS:
        if tokens[pos] == "range" and pos + 2 < len(tokens):
            return f"{tokens[pos + 1]}-{tokens[pos + 2]}", pos + 3
        if pos + 1 < len(tokens):
            op = "" if tokens[pos] == "eq" else tokens[pos] + " "
            return f"{op}{tokens[pos + 1]}", pos + 2
    if pos + 1 < len(tokens) and tokens[pos] in ("object", "object-group"):
        return tokens[pos + 1], pos + 2
    return "", pos


def parse_acl_line(line: str, idx: int = 0):
    match = re.match(
        r"access-list\s+(\S+)\s+(?:line\s+\d+\s+)?extended\s+"
        r"(permit|deny)\s+(.+)$", (line or "").strip())
    if not match:
        return None
    acl_name, action, rest = match.groups()
    hit = re.search(r"\(hitcnt=(\d+)\)", rest)
    rest = re.sub(r"\s*\(hitcnt=\d+\)\s*(?:0x[0-9a-fA-F]+)?\s*$", "", rest)
    tokens = rest.split()
    if not tokens:
        return None
    protocol, pos = tokens[0], 1
    if protocol in ("object", "object-group") and len(tokens) > 1:
        protocol, pos = tokens[1], 2
    source, pos = _acl_address(tokens, pos)
    source_port, pos = _acl_port(tokens, pos)
    destination, pos = _acl_address(tokens, pos)
    port, pos = _acl_port(tokens, pos)
    tail = tokens[pos:]
    return _common.make_rule(
        VENDOR, idx, ref=acl_name, name=acl_name,
        source=source, destination=destination,
        service=f"{protocol}/{port}" if port else protocol,
        port=port, protocol=protocol, action=action,
        enabled="inactive" not in tail,
        log=True if "log" in tail else None,
        hit_count=int(hit.group(1)) if hit else None,
        interface=acl_name, source_port=source_port)


def parse_access_list_output(text) -> list:
    rules = []
    for line in (text or "").splitlines():
        rule = parse_acl_line(line, len(rules))
        if rule:
            rules.append(rule)
    return rules


def parse_running_config(text) -> dict:
    """FTD ``show running-config`` (ASA-like grammar) -> shared shape
    pieces. Pure; a pre-shared key becomes psk_set only."""
    out = {"rules": [], "nats": [], "objects": [], "vpns": [],
           "zones": [], "interfaces": []}
    acl_interface = {}
    current_object = None
    current_interface = None
    tunnel_groups = {}

    def flush_object():
        nonlocal current_object
        if current_object:
            kind, name, value, members = current_object
            out["objects"].append(_common.make_object(
                kind, name, members=members or None, value=value))
            current_object = None

    for raw in (text or "").splitlines():
        line = raw.strip()
        indented = raw[:1] in (" ", "\t")
        if not line or line.startswith("!"):
            continue
        if not indented:
            flush_object()
            current_interface = None
        if line.startswith("access-group "):
            parts = line.split()
            if len(parts) >= 5 and parts[2] in ("in", "out") \
                    and parts[3] == "interface":
                acl_interface[parts[1]] = parts[4]
            continue
        if line.startswith("access-list "):
            rule = parse_acl_line(line, len(out["rules"]))
            if rule:
                out["rules"].append(rule)
            continue
        obj = re.match(r"object\s+(network|service)\s+(\S+)$", line)
        if obj:
            current_object = ("address" if obj.group(1) == "network"
                              else "service", obj.group(2), "", [])
            continue
        grp = re.match(r"object-group\s+(network|service|protocol)\s+"
                       r"(\S+)(?:\s+\S+)?$", line)
        if grp:
            kind = {"network": "address-group", "service": "service-group",
                    "protocol": "protocol-group"}[grp.group(1)]
            current_object = (kind, grp.group(2), "", [])
            continue
        iface = re.match(r"interface\s+(\S+)$", line)
        if iface:
            current_interface = {"name": iface.group(1), "ip": "",
                                 "status": ""}
            out["interfaces"].append(current_interface)
            continue
        nat = re.match(
            r"nat\s+\(([^,)]+),([^)]+)\)\s+(?:source\s+)?"
            r"(dynamic|static)\s+(\S+)(?:\s+(\S+))?(.*)$", line)
        if nat:
            inside, outside, mode, first, second, tail = nat.groups()
            if second:
                source, translated = first, second
                kind = "dnat" if "service" in (tail or "").split() \
                    else "snat"
            else:
                source, translated, kind = \
                    (current_object[1] if current_object else "any"), \
                    first, "dnat"
            out["nats"].append(_common.make_nat(
                VENDOR, len(out["nats"]), kind=kind, source=source,
                destination=outside, translated=translated,
                interface=inside))
            continue
        tunnel = re.match(r"tunnel-group\s+(\S+)\s+(?:type|ipsec-attributes)",
                          line)
        if tunnel:
            tunnel_groups.setdefault(tunnel.group(1), {"psk_set": None})
            continue
        if "pre-shared-key" in line:
            peer = re.search(r"\baddress\s+(\S+)", line)
            if peer:
                tunnel_groups.setdefault(
                    peer.group(1), {"psk_set": None})["psk_set"] = True
            elif tunnel_groups:
                list(tunnel_groups.values())[-1]["psk_set"] = True
            continue
        if indented and current_interface is not None:
            nameif = re.match(r"nameif\s+(\S+)", line)
            if nameif:
                current_interface["nameif"] = nameif.group(1)
                out["zones"].append({
                    "name": nameif.group(1),
                    "interfaces": [current_interface["name"]]})
                continue
            ip = re.match(r"ip address\s+(\S+)\s+(\S+)", line)
            if ip:
                current_interface["ip"] = f"{ip.group(1)} {ip.group(2)}"
                continue
        if indented and current_object is not None:
            kind, name, value, members = current_object
            host = re.match(r"host\s+(\S+)", line)
            subnet = re.match(r"subnet\s+(\S+)\s+(\S+)", line)
            member = re.match(
                r"(?:network-object|group-object|service-object|"
                r"port-object)\s+(?:host\s+|object\s+)?(\S+)"
                r"(?:\s+(\S+))?", line)
            if host:
                value = host.group(1)
            elif subnet:
                value = f"{subnet.group(1)} {subnet.group(2)}"
            elif member:
                extra = member.group(2)
                members.append(member.group(1) + (
                    f" {extra}" if extra and re.fullmatch(
                        r"\d+\.\d+\.\d+\.\d+", extra) else ""))
            current_object = (kind, name, value, members)
            continue
    flush_object()
    for rule in out["rules"]:
        if rule["name"] in acl_interface:
            rule["interface"] = acl_interface[rule["name"]]
    for idx, peer in enumerate(tunnel_groups):
        out["vpns"].append(_common.make_vpn(
            VENDOR, idx, ref=peer, name=peer, peer=peer,
            status="unknown",
            psk_set=tunnel_groups[peer].get("psk_set")))
    return out


# ------------------------------------------------------------------ collect

def _username(cred: dict) -> str:
    ids = cred.get("identifiers") or {}
    return str(ids.get("ssh_username") or cred.get("username") or ids.get("username") or "")


def _ssh_fallback(result, cred, host, ssh_runner):
    ids = cred.get("identifiers") or {}
    password = ids.get("ssh_password") or cred.get("secret") or ""
    commands = ["show running-config", "show access-list"]
    try:
        output = ssh_runner(host, _username(cred), password, commands)
    except Exception as exc:  # noqa: BLE001 -- no-raise contract
        result["notes"].append(
            _common.safe_error(exc, "FTD SSH fallback failed: "))
        return False
    if not isinstance(output, dict):
        return False
    parsed = parse_running_config(output.get("show running-config") or "")
    if not parsed["rules"]:
        parsed["rules"] = parse_access_list_output(
            output.get("show access-list") or "")
    if not any(parsed[key] for key in
               ("rules", "nats", "objects", "vpns", "interfaces")):
        return False
    for key in ("rules", "nats", "objects", "vpns", "zones", "interfaces"):
        if parsed[key] and not result[key]:
            result[key] = parsed[key]
    result["authenticated"] = True
    if not result["evidence"]:
        result["evidence"] = (
            "FTD SSH show running-config: "
            f"{len(parsed['rules'])} rules, {len(parsed['objects'])} objects")
    return True


def collect(cred, host, timeout=10, transport=None, ssh_runner=None) -> dict:
    result = _common.empty_result()
    cred = cred or {}
    ids = cred.get("identifiers") or {}
    client = _common.http_client(
        _common.base_url_for(cred, host), timeout=timeout,
        transport=transport,
        auth=(_username(cred), str(cred.get("secret") or "")),
        headers={"Accept": "application/json"})
    try:
        # Auth token POST: a read. Token lives only in this client.
        try:
            resp = client.post(
                "/api/fmc_platform/v1/auth/generatetoken")
        except Exception as exc:  # noqa: BLE001
            result["notes"].append(
                _common.safe_error(exc, "FMC API unreachable: "))
            if ssh_runner is not None:
                _ssh_fallback(result, cred, host, ssh_runner)
            return result
        if resp.status_code in (401, 403):
            result["notes"].append(
                f"FMC authentication failed: HTTP {resp.status_code} "
                "(check the username/password; FMC-managed FTD only "
                "in v1, FDM is the follow-on)")
            if ssh_runner is not None:
                _ssh_fallback(result, cred, host, ssh_runner)
            return result
        token = resp.headers.get("X-auth-access-token") or ""
        domain = resp.headers.get("DOMAIN_UUID") or \
            str(ids.get("domain_uuid") or "")
        if resp.status_code not in (200, 201, 204) or not token or not domain:
            result["notes"].append(
                "FMC token response carried no usable token/domain "
                f"(HTTP {resp.status_code})")
            if ssh_runner is not None:
                _ssh_fallback(result, cred, host, ssh_runner)
            return result
        client.headers["X-auth-access-token"] = token
        result["authenticated"] = True
        result["evidence"] = "FMC generatetoken: authenticated session"
        base = f"/api/fmc_config/v1/domain/{domain}"

        def get_json(path, label, optional=False):
            try:
                resp = client.get(path)
            except Exception as exc:  # noqa: BLE001
                if not optional:
                    result["notes"].append(_common.safe_error(
                        exc, f"FMC {label} failed: "))
                return None
            if resp.status_code != 200:
                if not (optional and resp.status_code == 404):
                    result["notes"].append(
                        f"FMC {label} not collected: HTTP {resp.status_code}")
                else:
                    result["notes"].append(
                        f"FMC {label} not present (HTTP 404)")
                return None
            try:
                return resp.json()
            except Exception:  # noqa: BLE001
                result["notes"].append(
                    f"FMC {label} returned a non-JSON response")
                return None

        payload = get_json(f"{base}/policy/accesspolicies?{_LIMIT}",
                           "access policies")
        policies = parse_access_policies(payload) if payload else []
        wanted = str(ids.get("policy_id") or "")
        if wanted:
            policies = [p for p in policies if p["id"] == wanted] or \
                [{"id": wanted, "name": ""}]
        if len(policies) > 1:
            result["notes"].append(
                f"FMC returned {len(policies)} access policies; "
                "rules from all of them are listed")
        for policy in policies[:20]:
            payload = get_json(
                f"{base}/policy/accesspolicies/{policy['id']}"
                f"/accessrules?{_LIMIT}",
                f"access rules for {policy['name'] or policy['id']}")
            if payload is not None:
                result["rules"].extend(
                    parse_access_rules(payload, policy["name"]))
        for idx, rule in enumerate(result["rules"]):
            rule["order_index"] = idx

        for path, kind, label in (
                ("/object/networks", "address", "networks"),
                ("/object/hosts", "address", "hosts"),
                ("/object/networkgroups", "address-group", "network groups"),
                ("/object/protocolportobjects", "service", "port objects"),
                ("/object/portobjectgroups", "service-group",
                 "port object groups")):
            payload = get_json(f"{base}{path}?{_LIMIT}", label,
                               optional=True)
            if payload is not None:
                result["objects"].extend(parse_objects(payload, kind))

        payload = get_json(f"{base}/policy/ftdnatpolicies?{_LIMIT}",
                           "NAT policies", optional=True)
        for policy in parse_access_policies(payload)[:20] \
                if payload else []:
            rules_payload = get_json(
                f"{base}/policy/ftdnatpolicies/{policy['id']}"
                f"/natrules?{_LIMIT}",
                f"NAT rules for {policy['name'] or policy['id']}",
                optional=True)
            if rules_payload is not None:
                result["nats"].extend(parse_nat_rules(rules_payload))

        payload = get_json(f"{base}/devices/devicerecords?{_LIMIT}",
                           "device records", optional=True)
        devices = parse_devices(payload) if payload else []
        for device in devices:
            if device["ha_status"]:
                result["ha"].append({
                    "name": device["name"], "status": device["ha_status"],
                    "model": device["model"],
                    "version": device["version"]})
        if devices and devices[0]["id"]:
            payload = get_json(
                f"{base}/devices/devicerecords/{devices[0]['id']}"
                f"/physicalinterfaces?{_LIMIT}",
                "device interfaces", optional=True)
            if payload is not None:
                result["interfaces"] = parse_physical_interfaces(payload)
            if devices[0]["model"] or devices[0]["version"]:
                result["evidence"] = (
                    "FMC generatetoken: authenticated session; device "
                    + " ".join(x for x in (devices[0]["name"],
                                           devices[0]["model"],
                                           devices[0]["version"]) if x))
    except Exception as exc:  # noqa: BLE001 -- no exception escapes collect
        result["notes"].append(
            _common.safe_error(exc, "FTD collection failed: "))
    finally:
        try:
            client.close()
        except Exception:
            pass
    if not result["rules"] and ssh_runner is not None:
        _ssh_fallback(result, cred, host, ssh_runner)
    return result
