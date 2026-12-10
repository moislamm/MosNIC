"""Cisco ASA firewall collector (1.31.0, brief section 3.3).

Primary: ASA REST API (the REST API agent must be enabled on the
box) with Basic auth -- documented collections for network/service
objects and groups, global and per-interface access rules, and the
device version component as the fingerprint where present.

Fallback, and the full-ruleset source: SSH ``show running-config``
via the ``ssh_runner`` seam (the config-drift ASA client proved this
shape). The running-config parser covers extended ACLs, network /
service objects and groups, NAT lines and crypto / tunnel-group
VPN lines. A pre-shared key in the config becomes ``psk_set`` only;
the value is never captured.

Read-only always: GETs only, SSH allow-list only. The password is
never returned or logged.
"""
from __future__ import annotations

import re

from scanner.firewall_vendors import _common

VENDOR = "asa"

FORBIDDEN_API_COMMANDS = (
    "PUT", "PATCH", "DELETE",
    "/api/commands", "configure terminal", "write memory",
    "write erase", "reload", "clear configure",
    "crypto key generate", "no access-list",
)

SSH_ALLOW_LIST = (
    "show running-config",
    "show access-list",
    "show nat",
    "show vpn-sessiondb",
    "show interface ip brief",
)


# ---------------------------------------------------------------- REST parse

def _items(payload) -> list:
    if isinstance(payload, dict):
        items = payload.get("items")
        if isinstance(items, list):
            return [i for i in items if isinstance(i, dict)]
    if isinstance(payload, list):
        return [i for i in payload if isinstance(i, dict)]
    return []


def _ref_str(node) -> str:
    """ASA REST address/service node -> plain string."""
    if node is None:
        return ""
    if isinstance(node, (str, int)):
        return str(node)
    if isinstance(node, dict):
        kind = str(node.get("kind") or "")
        if "Any" in kind:
            return "any"
        for key in ("value", "name", "objectId"):
            if node.get(key):
                return str(node[key])
    return ""


def parse_version(payload) -> dict:
    if not isinstance(payload, dict):
        return {}
    info = {}
    for key, out in (("asaVersion", "version"), ("version", "version"),
                     ("deviceType", "model"), ("model", "model"),
                     ("hostname", "hostname")):
        if payload.get(key) and out not in info:
            info[out] = str(payload[key])
    return info


def parse_network_objects(payload) -> list:
    objects = []
    for entry in _items(payload):
        value = ""
        for key in ("host", "subnet", "range", "fqdn"):
            value = _ref_str(entry.get(key))
            if value:
                break
        objects.append(_common.make_object(
            "address", entry.get("name") or "", value=value))
    return objects


def parse_object_groups(payload, kind="address-group") -> list:
    objects = []
    for entry in _items(payload):
        members = [_ref_str(m) for m in entry.get("members") or []]
        objects.append(_common.make_object(
            kind, entry.get("name") or "",
            members=[m for m in members if m]))
    return objects


def parse_service_objects(payload) -> list:
    return [_common.make_object(
        "service", entry.get("name") or "",
        value=_ref_str(entry.get("value")) or str(entry.get("value") or ""))
        for entry in _items(payload)]


def parse_access_rules(payload, interface="") -> list:
    rules = []
    for idx, entry in enumerate(_items(payload)):
        service = _ref_str(entry.get("destinationService"))
        protocol, _, port = service.partition("/")
        if not port:
            protocol, port = (service or "any"), ""
        remarks = entry.get("remarks") or []
        rules.append(_common.make_rule(
            VENDOR, idx,
            ref=entry.get("objectId") or "",
            name=entry.get("name") or "",
            source=_ref_str(entry.get("sourceAddress")) or "any",
            destination=_ref_str(entry.get("destinationAddress")) or "any",
            service=service, port=port,
            protocol=protocol or "any",
            action="allow" if entry.get("permit", True) else "deny",
            enabled=bool(entry.get("active", True)),
            log=None if entry.get("logStatus") in (None, "default")
            else str(entry["logStatus"]).lower() != "disable",
            hit_count=_common.to_int(entry.get("hitCount"))
            if entry.get("hitCount") is not None else None,
            description=" ".join(str(r) for r in remarks),
            interface=interface,
            source_port=_ref_str(entry.get("sourceService")),
        ))
    return rules


def parse_interfaces(payload) -> list:
    interfaces = []
    for entry in _items(payload):
        interfaces.append({
            "name": str(entry.get("name") or entry.get("hardwareID") or ""),
            "ip": _ref_str(entry.get("ipAddress")),
            "status": "up" if entry.get("shutdown") is False else "",
        })
    return [i for i in interfaces if i["name"]]


# ------------------------------------------------------- running-config parse

_PORT_OPS = ("eq", "gt", "lt", "neq", "range")


def _parse_acl_address(tokens, pos):
    """One ACL address operand at tokens[pos] -> (value, next_pos)."""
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


def _parse_acl_port(tokens, pos):
    """Optional port operand -> (port_string, next_pos)."""
    if pos < len(tokens) and tokens[pos] in _PORT_OPS:
        if tokens[pos] == "range" and pos + 2 < len(tokens):
            return f"{tokens[pos + 1]}-{tokens[pos + 2]}", pos + 3
        if pos + 1 < len(tokens):
            op = "" if tokens[pos] == "eq" else tokens[pos] + " "
            return f"{op}{tokens[pos + 1]}", pos + 2
    if pos + 1 < len(tokens) and tokens[pos] in ("object", "object-group"):
        return tokens[pos + 1], pos + 2
    return "", pos


def parse_acl_line(line: str, idx: int = 0, description: str = ""):
    """One ``access-list NAME extended permit|deny ...`` line -> rule
    dict or None. Also matches ``show access-list`` output lines."""
    match = re.match(
        r"access-list\s+(\S+)\s+(?:line\s+\d+\s+)?extended\s+"
        r"(permit|deny)\s+(.+)$", line.strip())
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
    source, pos = _parse_acl_address(tokens, pos)
    source_port, pos = _parse_acl_port(tokens, pos)
    destination, pos = _parse_acl_address(tokens, pos)
    port, pos = _parse_acl_port(tokens, pos)
    tail = tokens[pos:]
    log = True if "log" in tail else None
    return _common.make_rule(
        VENDOR, idx, ref=acl_name, name=acl_name,
        source=source, destination=destination,
        service=f"{protocol}/{port}" if port else protocol,
        port=port, protocol=protocol, action=action,
        enabled="inactive" not in tail, log=log,
        hit_count=int(hit.group(1)) if hit else None,
        description=description, interface=acl_name,
        source_port=source_port)


def parse_access_list_output(text) -> list:
    rules = []
    for line in (text or "").splitlines():
        rule = parse_acl_line(line, len(rules))
        if rule:
            rules.append(rule)
    return rules


def _parse_nat_line(line: str, idx: int):
    """``nat (in,out) source dynamic|static SRC [DST] ...`` and the
    object-NAT form ``nat (in,out) static ADDR``."""
    match = re.match(
        r"nat\s+\(([^,)]+),([^)]+)\)\s+(?:source\s+)?"
        r"(dynamic|static)\s+(\S+)(?:\s+(\S+))?(.*)$", line.strip())
    if not match:
        return None
    inside, outside, mode, first, second, tail = match.groups()
    tail_tokens = (tail or "").split()
    has_service = "service" in tail_tokens
    if "source" in line.split(")")[1].split()[:1] or second:
        source, translated = first, (second or "")
        kind = "dnat" if has_service else "snat"
    else:
        source, translated, kind = "", first, "dnat"
    return _common.make_nat(
        VENDOR, idx, kind=kind, source=source or "any",
        destination=outside, translated=translated,
        interface=inside)


def parse_running_config(text) -> dict:
    """ASA ``show running-config`` -> {rules, nats, objects, vpns,
    zones, interfaces}. Pure; secrets become psk_set only."""
    out = {"rules": [], "nats": [], "objects": [], "vpns": [],
           "zones": [], "interfaces": []}
    acl_interface = {}
    remarks = {}
    current_object = None       # (kind, name, value_parts, members)
    current_interface = None
    tunnel_groups = {}          # peer -> {psk_set}
    crypto_peers = []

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
        if not line or line.startswith("!") or line == ":":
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
        remark = re.match(r"access-list\s+(\S+)\s+remark\s+(.*)$", line)
        if remark:
            remarks[remark.group(1)] = remark.group(2).strip()
            continue
        if line.startswith("access-list "):
            rule = parse_acl_line(line, len(out["rules"]))
            if rule:
                rule["description"] = remarks.get(rule["name"], "")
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
        if line.startswith("nat (") or line.startswith("nat("):
            nat = _parse_nat_line(line, len(out["nats"]))
            if nat:
                if current_object and not nat["source"] or \
                        (current_object and nat["source"] == "any"
                         and nat["kind"] == "dnat"):
                    nat["source"] = current_object[1]
                out["nats"].append(nat)
            continue
        tunnel = re.match(r"tunnel-group\s+(\S+)\s+type\s+\S+", line)
        if tunnel:
            tunnel_groups.setdefault(tunnel.group(1), {"psk_set": None})
            continue
        tunnel_attr = re.match(r"tunnel-group\s+(\S+)\s+ipsec-attributes",
                               line)
        if tunnel_attr:
            tunnel_groups.setdefault(tunnel_attr.group(1),
                                     {"psk_set": None})
            continue
        if "pre-shared-key" in line:
            # Value is never captured; only that a key is set, and the
            # peer where the line itself names one.
            peer = re.search(r"\baddress\s+(\S+)", line)
            if peer:
                entry = tunnel_groups.setdefault(peer.group(1),
                                                 {"psk_set": None})
                entry["psk_set"] = True
            elif tunnel_groups:
                last = list(tunnel_groups.values())[-1]
                last["psk_set"] = True
            continue
        peer = re.search(r"^set\s+peer\s+(\S+)", line)
        if peer:
            crypto_peers.append(peer.group(1))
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
            if line == "shutdown":
                current_interface["status"] = "down"
                continue
        if indented and current_object is not None:
            kind, name, value, members = current_object
            host = re.match(r"host\s+(\S+)", line)
            subnet = re.match(r"subnet\s+(\S+)\s+(\S+)", line)
            rng = re.match(r"range\s+(\S+)\s+(\S+)", line)
            fqdn = re.match(r"fqdn\s+(?:v4\s+|v6\s+)?(\S+)", line)
            service = re.match(
                r"service\s+(\S+)(?:\s+source\s+\S+\s+\S+)?"
                r"(?:\s+destination\s+eq\s+(\S+))?", line)
            member = re.match(
                r"(?:network-object|group-object|service-object|"
                r"port-object)\s+(?:host\s+|object\s+)?(\S+)"
                r"(?:\s+(\S+))?", line)
            if host:
                value = host.group(1)
            elif subnet:
                value = f"{subnet.group(1)} {subnet.group(2)}"
            elif rng:
                value = f"{rng.group(1)}-{rng.group(2)}"
            elif fqdn:
                value = fqdn.group(1)
            elif service and kind == "service":
                value = service.group(1) + (
                    f"/{service.group(2)}" if service.group(2) else "")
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
    peers = list(tunnel_groups) or crypto_peers
    for idx, peer in enumerate(peers):
        info = tunnel_groups.get(peer) or {}
        out["vpns"].append(_common.make_vpn(
            VENDOR, idx, ref=peer, name=peer, peer=peer,
            status="unknown", psk_set=info.get("psk_set")))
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
            _common.safe_error(exc, "ASA SSH fallback failed: "))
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
            "ASA SSH show running-config: "
            f"{len(parsed['rules'])} rules, {len(parsed['objects'])} objects")
    return True


def collect(cred, host, timeout=10, transport=None, ssh_runner=None) -> dict:
    result = _common.empty_result()
    cred = cred or {}
    ids = cred.get("identifiers") or {}
    auth = (_username(cred), str(cred.get("secret") or ""))
    client = _common.http_client(
        _common.base_url_for(cred, host), timeout=timeout,
        transport=transport, auth=auth,
        headers={"Accept": "application/json"})
    rest_ok = False
    try:
        def get_json(path, label, optional=False, quiet=False):
            try:
                resp = client.get(path)
            except Exception as exc:  # noqa: BLE001
                if not quiet:
                    result["notes"].append(_common.safe_error(
                        exc, f"ASA {label} failed: "))
                return None, None
            if resp.status_code != 200:
                if not quiet and not (optional
                                      and resp.status_code == 404):
                    result["notes"].append(
                        f"ASA {label} not collected: HTTP {resp.status_code}")
                return None, resp.status_code
            try:
                return resp.json(), 200
            except Exception:  # noqa: BLE001
                if not quiet:
                    result["notes"].append(
                        f"ASA {label} returned a non-JSON response")
                return None, 200

        # Fingerprint: version component where the agent exposes it,
        # else an ASA-shaped objects collection.
        version, _ = get_json(
            "/api/monitoring/device/components/version",
            "version", optional=True, quiet=True)
        info = parse_version(version) if version is not None else {}
        objects_payload, code = get_json(
            "/api/objects/networkobjects", "network objects", quiet=True)
        if code in (401, 403):
            result["notes"].append(
                f"ASA authentication failed: HTTP {code} "
                "(check the username/password; the REST API agent "
                "must be enabled)")
            if ssh_runner is not None:
                _ssh_fallback(result, cred, host, ssh_runner)
            return result
        if objects_payload is None and not info:
            result["notes"].append(
                "ASA REST API unreachable or not enabled"
                + (f" (HTTP {code})" if code else ""))
            if ssh_runner is not None:
                _ssh_fallback(result, cred, host, ssh_runner)
            return result
        rest_ok = True
        result["authenticated"] = True
        result["evidence"] = (
            "ASA REST API: " + (" ".join(
                x for x in (info.get("model"), info.get("version")) if x)
                or "network objects collection"))
        if objects_payload is not None:
            result["objects"].extend(
                parse_network_objects(objects_payload))
        payload, _ = get_json("/api/objects/networkobjectgroups",
                              "network object groups", optional=True)
        if payload is not None:
            result["objects"].extend(parse_object_groups(payload))
        payload, _ = get_json("/api/objects/serviceobjects",
                              "service objects", optional=True)
        if payload is not None:
            result["objects"].extend(parse_service_objects(payload))
        payload, _ = get_json("/api/objects/serviceobjectgroups",
                              "service object groups", optional=True)
        if payload is not None:
            result["objects"].extend(
                parse_object_groups(payload, kind="service-group"))

        payload, _ = get_json("/api/access/global/rules", "global rules",
                              optional=True)
        if payload is not None:
            result["rules"].extend(parse_access_rules(payload, "global"))
        for iface in ids.get("interfaces") or []:
            payload, _ = get_json(f"/api/access/in/{iface}/rules",
                                  f"rules for {iface}", optional=True)
            if payload is not None:
                result["rules"].extend(
                    parse_access_rules(payload, str(iface)))
        for idx, rule in enumerate(result["rules"]):
            rule["order_index"] = idx
        payload, _ = get_json("/api/interfaces/physical", "interfaces",
                              optional=True)
        if payload is not None:
            result["interfaces"] = parse_interfaces(payload)
        if not result["nats"]:
            result["notes"].append(
                "ASA NAT not collected over REST; "
                "the SSH running-config fallback carries NAT")
    except Exception as exc:  # noqa: BLE001 -- no exception escapes collect
        result["notes"].append(
            _common.safe_error(exc, "ASA collection failed: "))
    finally:
        try:
            client.close()
        except Exception:
            pass
    if ssh_runner is not None and (not result["rules"] or not rest_ok):
        _ssh_fallback(result, cred, host, ssh_runner)
    return result
