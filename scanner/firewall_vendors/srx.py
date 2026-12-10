"""Juniper SRX collector (1.31.0, brief section 3.5).

Primary paths, both read-only:
  * Junos REST when a base_url is supplied:
    GET /rpc/get-configuration (Basic auth, Accept application/json).
  * SSH fallback through the injected ssh_runner seam running
    ``show configuration | display set`` (plus read-only show
    commands); the set-format parser is the primary proof.

No NETCONF library and no new dependency. Secrets are never
returned or logged; an IKE pre-shared key becomes psk_set only.
collect() never raises for auth / unreachable failures.
"""
from __future__ import annotations

import shlex
import xml.etree.ElementTree as ET

try:
    from ._common import (base_url_for, empty_result, http_client,
                          make_nat, make_object, make_rule,
                          make_vpn, safe_error)
except ImportError:  # pragma: no cover - direct module load
    from _common import (base_url_for, empty_result, http_client,
                         make_nat, make_object, make_rule,
                         make_vpn, safe_error)

VENDOR = "srx"

FORBIDDEN_API_COMMANDS = (
    "configure", "commit", "rollback", "delete", "load override",
    "replace pattern", "request system reboot", "request system halt",
    "clear security", "restart routing",
)

SSH_ALLOW_LIST = (
    "show configuration | display set",
    "show security policies",
    "show security nat source rule",
    "show security nat destination rule",
    "show security ipsec security-associations",
    "show interfaces terse",
    "show chassis cluster status",
)


def _cred_parts(cred: dict) -> tuple[str, str, dict]:
    ids = cred.get("identifiers") or {}
    username = str(cred.get("username") or ids.get("username") or "")
    secret = str(cred.get("secret") or cred.get("password") or "")
    return username, secret, ids


# ---------------------------------------------------------------- set format

def parse_set_config(text: str) -> dict:
    """Pure parser for ``show configuration | display set`` output."""
    result = empty_result()
    policies: dict[tuple, dict] = {}
    policy_order: list[tuple] = []
    objects: dict[str, dict] = {}
    object_order: list[str] = []
    zones: dict[str, dict] = {}
    interfaces: dict[str, dict] = {}
    nat_rules: dict[tuple, dict] = {}
    nat_order: list[tuple] = []
    nat_pools: dict[str, str] = {}
    rule_set_zones: dict[tuple, dict] = {}
    gateways: dict[str, dict] = {}
    ike_policies: dict[str, dict] = {}
    vpns: dict[str, dict] = {}
    vpn_order: list[str] = []
    ha: list[dict] = []

    def _obj(name: str, kind: str = "address") -> dict:
        if name not in objects:
            objects[name] = {"kind": kind, "name": name, "members": [],
                             "value": ""}
            object_order.append(name)
        return objects[name]

    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        try:
            tok = shlex.split(line)
        except ValueError:
            tok = line.split()
        if not tok:
            continue
        verb = tok[0].lower()
        if verb == "deactivate":
            tok = ["set"] + tok[1:]
            verb = "set"
            deactivated = True
        elif verb == "set":
            deactivated = False
        else:
            continue
        t = tok[1:]
        if not t:
            continue

        # security policies from-zone A to-zone B policy NAME ...
        if (len(t) >= 8 and t[0] == "security" and t[1] == "policies"
                and t[2] == "from-zone" and t[4] == "to-zone"
                and t[6] == "policy"):
            zf, zt, name = t[3], t[5], t[7]
            key = (zf, zt, name)
            if key not in policies:
                policies[key] = {"name": name, "zone_from": zf,
                                 "zone_to": zt, "source": [],
                                 "destination": [], "service": [],
                                 "action": "allow", "enabled": True,
                                 "log": None}
                policy_order.append(key)
            pol = policies[key]
            if deactivated and len(t) == 8:
                pol["enabled"] = False
            rest = t[8:]
            if len(rest) >= 3 and rest[0] == "match":
                field, value = rest[1], rest[2]
                if field == "source-address":
                    pol["source"].append(value)
                elif field == "destination-address":
                    pol["destination"].append(value)
                elif field in ("application", "application-set"):
                    pol["service"].append(value)
                elif field == "source-identity":
                    pol["source"].append(value)
            elif rest and rest[0] == "then":
                action = rest[1] if len(rest) > 1 else ""
                if action in ("permit", "deny", "reject"):
                    pol["action"] = action
                elif action == "log":
                    pol["log"] = True
                elif action == "count":
                    pol.setdefault("count", True)
            elif len(rest) >= 2 and rest[0] == "description":
                pol["description"] = " ".join(rest[1:])
            continue

        # security address-book [global] address NAME VALUE
        # security address-book [global] address-set NAME address MEMBER
        if len(t) >= 4 and t[0] == "security" and t[1] == "address-book":
            rest = t[2:]
            if rest and rest[0] not in ("address", "address-set"):
                rest = rest[1:]  # zone / global scope name
            if len(rest) >= 3 and rest[0] == "address":
                obj = _obj(rest[1])
                obj["value"] = rest[2]
                if rest[2] not in obj["members"]:
                    obj["members"].append(rest[2])
            elif len(rest) >= 4 and rest[0] == "address-set":
                obj = _obj(rest[1], kind="address-set")
                if rest[2] == "address" and rest[3] not in obj["members"]:
                    obj["members"].append(rest[3])
            continue

        # security zones security-zone NAME interfaces IFACE
        if (len(t) >= 5 and t[0] == "security" and t[1] == "zones"
                and t[2] == "security-zone"):
            zone = zones.setdefault(t[3], {"name": t[3], "interfaces": [],
                                           "vendor": VENDOR})
            if t[4] == "interfaces" and len(t) >= 6:
                if t[5] not in zone["interfaces"]:
                    zone["interfaces"].append(t[5])
                iface = interfaces.setdefault(
                    t[5], {"name": t[5], "zone": t[3], "description": "",
                            "vendor": VENDOR})
                iface["zone"] = t[3]
            continue

        # interfaces NAME [unit N family inet address A | description D]
        if len(t) >= 2 and t[0] == "interfaces":
            name = t[1]
            iface = interfaces.setdefault(
                name, {"name": name, "zone": "", "description": "",
                       "vendor": VENDOR})
            if len(t) >= 4 and t[2] == "description":
                iface["description"] = " ".join(t[3:])
            if "address" in t:
                addr = t[t.index("address") + 1] if t.index("address") + 1 < len(t) else ""
                unit = t[3] if len(t) > 3 and t[2] == "unit" else ""
                uname = f"{name}.{unit}" if unit else name
                uiface = interfaces.setdefault(
                    uname, {"name": uname, "zone": "", "description": "",
                            "vendor": VENDOR})
                if addr:
                    uiface["address"] = addr
            continue

        # security nat source|destination|static pool NAME address VALUE
        if (len(t) >= 6 and t[0] == "security" and t[1] == "nat"
                and t[3] == "pool"):
            if t[5] == "address" and len(t) >= 7:
                nat_pools[t[4]] = t[6]
            continue

        # security nat KIND rule-set RS from|to zone Z
        # security nat KIND rule-set RS rule NAME match|then ...
        if (len(t) >= 6 and t[0] == "security" and t[1] == "nat"
                and t[3] == "rule-set"):
            kind_word, rs = t[2], t[4]
            rest = t[5:]
            if len(rest) >= 3 and rest[0] in ("from", "to") and rest[1] == "zone":
                rule_set_zones.setdefault((kind_word, rs), {})[rest[0]] = rest[2]
                continue
            if len(rest) >= 2 and rest[0] == "rule":
                key = (kind_word, rs, rest[1])
                if key not in nat_rules:
                    kind = {"source": "snat", "destination": "dnat",
                            "static": "static"}.get(kind_word, kind_word)
                    nat_rules[key] = {"name": rest[1], "kind": kind,
                                      "source": [], "destination": [],
                                      "translated": [], "port": "",
                                      "enabled": True, "rule_set": rs}
                    nat_order.append(key)
                nat = nat_rules[key]
                if deactivated and len(rest) == 2:
                    nat["enabled"] = False
                tail = rest[2:]
                if len(tail) >= 3 and tail[0] == "match":
                    field, value = tail[1], tail[2]
                    if field in ("source-address", "source-address-name"):
                        nat["source"].append(value)
                    elif field in ("destination-address",
                                   "destination-address-name"):
                        nat["destination"].append(value)
                    elif field == "destination-port":
                        nat["port"] = value
                    elif field == "protocol":
                        nat["protocol"] = value
                elif len(tail) >= 2 and tail[0] == "then":
                    action = tail[1]
                    if action in ("source-nat", "destination-nat",
                                  "static-nat") and len(tail) >= 3:
                        mode = tail[2]
                        if mode == "interface":
                            nat["translated"].append("interface")
                        elif mode == "pool" and len(tail) >= 4:
                            nat["translated"].append(
                                nat_pools.get(tail[3], tail[3]))
                            nat["pool"] = tail[3]
                        elif mode in ("prefix", "prefix-name") and len(tail) >= 4:
                            nat["translated"].append(tail[3])
                        elif len(tail) >= 4:
                            nat["translated"].append(tail[3])
                    elif action == "off":
                        nat["enabled"] = False
                continue
            continue

        # security ike gateway NAME address PEER | ike-policy POLICY
        if len(t) >= 5 and t[0] == "security" and t[1] == "ike" and t[2] == "gateway":
            gw = gateways.setdefault(t[3], {"name": t[3], "peer": "",
                                            "ike_policy": ""})
            if t[4] == "address" and len(t) >= 6:
                gw["peer"] = t[5]
            elif t[4] == "ike-policy" and len(t) >= 6:
                gw["ike_policy"] = t[5]
            continue

        # security ike policy NAME pre-shared-key ... (value never kept)
        if len(t) >= 5 and t[0] == "security" and t[1] == "ike" and t[2] == "policy":
            pol = ike_policies.setdefault(t[3], {"psk_set": False})
            if "pre-shared-key" in t:
                pol["psk_set"] = True
            continue

        # security ipsec vpn NAME ike gateway GW
        if len(t) >= 5 and t[0] == "security" and t[1] == "ipsec" and t[2] == "vpn":
            if t[3] not in vpns:
                vpns[t[3]] = {"name": t[3], "gateway": ""}
                vpn_order.append(t[3])
            if len(t) >= 7 and t[4] == "ike" and t[5] == "gateway":
                vpns[t[3]]["gateway"] = t[6]
            continue

        # chassis cluster cluster-id N / redundancy-group ...
        if len(t) >= 3 and t[0] == "chassis" and t[1] == "cluster":
            if not ha:
                ha.append({"name": "chassis-cluster", "status": "configured",
                           "vendor": VENDOR})
            if t[2] == "cluster-id" and len(t) >= 4:
                ha[0]["cluster_id"] = t[3]
            continue

    for idx, key in enumerate(policy_order):
        pol = policies[key]
        result["rules"].append(make_rule(
            VENDOR, idx, ref=pol["name"], name=pol["name"],
            source=pol["source"] or "any",
            destination=pol["destination"] or "any",
            service=pol["service"], action=pol["action"],
            enabled=pol["enabled"], log=pol["log"],
            description=pol.get("description", ""),
            zone_from=pol["zone_from"], zone_to=pol["zone_to"]))
    for idx, key in enumerate(nat_order):
        nat = nat_rules[key]
        translated = [nat_pools.get(v, v) for v in nat["translated"]]
        zones_for = rule_set_zones.get((key[0], nat["rule_set"]), {})
        entry = make_nat(
            VENDOR, idx, ref=nat["name"], kind=nat["kind"],
            source=nat["source"] or "any",
            destination=nat["destination"], translated=translated,
            port=nat["port"], enabled=nat["enabled"],
            interface=zones_for.get("from", ""))
        entry["name"] = nat["name"]
        entry["rule_set"] = nat["rule_set"]
        entry["zone_from"] = zones_for.get("from", "")
        entry["zone_to"] = zones_for.get("to", "")
        result["nats"].append(entry)
    for name in object_order:
        obj = objects[name]
        result["objects"].append(make_object(
            obj["kind"], obj["name"], members=obj["members"],
            value=obj["value"]))
    for idx, name in enumerate(vpn_order):
        vpn = vpns[name]
        gw = gateways.get(vpn["gateway"], {})
        ike_pol = ike_policies.get(gw.get("ike_policy", ""), {})
        result["vpns"].append(make_vpn(
            VENDOR, idx, ref=name, name=name, kind="ipsec",
            peer=gw.get("peer", ""), status="unknown",
            psk_set=bool(ike_pol.get("psk_set"))))
    # Gateways with no ipsec vpn stanza still describe a tunnel peer.
    if not result["vpns"]:
        for idx, gw in enumerate(gateways.values()):
            ike_pol = ike_policies.get(gw.get("ike_policy", ""), {})
            result["vpns"].append(make_vpn(
                VENDOR, idx, ref=gw["name"], name=gw["name"], kind="ipsec",
                peer=gw.get("peer", ""), status="unknown",
                psk_set=bool(ike_pol.get("psk_set"))))
    result["zones"] = list(zones.values())
    result["interfaces"] = list(interfaces.values())
    result["ha"] = ha
    return result


# ------------------------------------------------------------------ XML / JSON

def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _children(elem, name: str) -> list:
    return [c for c in elem if _local(c.tag) == name]


def _child(elem, name: str):
    found = _children(elem, name)
    return found[0] if found else None


def _child_text(elem, name: str) -> str:
    node = _child(elem, name)
    return (node.text or "").strip() if node is not None else ""


def _child_texts(elem, name: str) -> list[str]:
    return [(c.text or "").strip() for c in _children(elem, name)
            if (c.text or "").strip()]


def parse_xml_config(text: str) -> dict:
    """Pure parser for Junos XML configuration (get-configuration)."""
    result = empty_result()
    try:
        root = ET.fromstring(text or "")
    except ET.ParseError:
        result["notes"].append("SRX returned XML that could not be parsed")
        return result
    config = root if _local(root.tag) == "configuration" else None
    if config is None:
        for node in root.iter():
            if _local(node.tag) == "configuration":
                config = node
                break
    if config is None:
        config = root
    security = _child(config, "security")
    idx = 0
    if security is not None:
        policies = _child(security, "policies")
        if policies is not None:
            for zone_pair in _children(policies, "policy"):
                zf = _child_text(zone_pair, "from-zone-name")
                zt = _child_text(zone_pair, "to-zone-name")
                for pol in _children(zone_pair, "policy"):
                    match = _child(pol, "match")
                    then = _child(pol, "then")
                    action = "allow"
                    log = None
                    if then is not None:
                        for child in then:
                            tag = _local(child.tag)
                            if tag in ("permit", "deny", "reject"):
                                action = tag
                            elif tag == "log":
                                log = True
                    name = _child_text(pol, "name")
                    result["rules"].append(make_rule(
                        VENDOR, idx, ref=name, name=name,
                        source=_child_texts(match, "source-address") if match is not None else "any",
                        destination=_child_texts(match, "destination-address") if match is not None else "any",
                        service=_child_texts(match, "application") if match is not None else "",
                        action=action, log=log,
                        enabled=pol.get("inactive") != "inactive",
                        zone_from=zf, zone_to=zt))
                    idx += 1
        book = _child(security, "address-book")
        if book is not None:
            for addr in _children(book, "address"):
                name = _child_text(addr, "name")
                value = (_child_text(addr, "ip-prefix")
                         or _child_text(addr, "dns-name"))
                result["objects"].append(make_object(
                    "address", name, members=[value] if value else [],
                    value=value))
            for addr_set in _children(book, "address-set"):
                name = _child_text(addr_set, "name")
                members = [_child_text(m, "name")
                           for m in _children(addr_set, "address")]
                result["objects"].append(make_object(
                    "address-set", name, members=members))
        zones_node = _child(security, "zones")
        if zones_node is not None:
            for zone in _children(zones_node, "security-zone"):
                ifaces = [_child_text(i, "name")
                          for i in _children(zone, "interfaces")]
                result["zones"].append({"name": _child_text(zone, "name"),
                                        "interfaces": ifaces,
                                        "vendor": VENDOR})
                for iface in ifaces:
                    result["interfaces"].append(
                        {"name": iface, "zone": _child_text(zone, "name"),
                         "description": "", "vendor": VENDOR})
        nat_node = _child(security, "nat")
        if nat_node is not None:
            nidx = 0
            for kind_word, kind in (("source", "snat"),
                                    ("destination", "dnat"),
                                    ("static", "static")):
                section = _child(nat_node, kind_word)
                if section is None:
                    continue
                pools = {}
                for pool in _children(section, "pool"):
                    pools[_child_text(pool, "name")] = _child_text(pool, "address")
                for rule_set in _children(section, "rule-set"):
                    zf = zt = ""
                    from_node = _child(rule_set, "from")
                    to_node = _child(rule_set, "to")
                    if from_node is not None:
                        zf = _child_text(from_node, "zone")
                    if to_node is not None:
                        zt = _child_text(to_node, "zone")
                    for rule in _children(rule_set, "rule"):
                        match = _child(rule, "match")
                        then = _child(rule, "then")
                        translated = ""
                        if then is not None:
                            for child in then:
                                pool_name = _child_text(child, "pool-name")
                                prefix = _child_text(child, "prefix")
                                if pool_name:
                                    translated = pools.get(pool_name, pool_name)
                                elif prefix:
                                    translated = prefix
                                elif _child(child, "interface") is not None:
                                    translated = "interface"
                        name = _child_text(rule, "name")
                        entry = make_nat(
                            VENDOR, nidx, ref=name, kind=kind,
                            source=_child_texts(match, "source-address") if match is not None else "any",
                            destination=_child_texts(match, "destination-address") if match is not None else "",
                            translated=translated,
                            port=_child_text(match, "destination-port") if match is not None else "",
                            interface=zf)
                        entry["name"] = name
                        entry["zone_from"] = zf
                        entry["zone_to"] = zt
                        result["nats"].append(entry)
                        nidx += 1
        ike = _child(security, "ike")
        gateways: dict[str, dict] = {}
        ike_policies: dict[str, bool] = {}
        if ike is not None:
            for gw in _children(ike, "gateway"):
                gateways[_child_text(gw, "name")] = {
                    "peer": _child_text(gw, "address"),
                    "ike_policy": _child_text(gw, "ike-policy")}
            for pol in _children(ike, "policy"):
                # Presence only; the key value is never read out.
                ike_policies[_child_text(pol, "name")] = (
                    _child(pol, "pre-shared-key") is not None)
        ipsec = _child(security, "ipsec")
        if ipsec is not None:
            for vidx, vpn in enumerate(_children(ipsec, "vpn")):
                name = _child_text(vpn, "name")
                ike_node = _child(vpn, "ike")
                gw_name = _child_text(ike_node, "gateway") if ike_node is not None else ""
                gw = gateways.get(gw_name, {})
                result["vpns"].append(make_vpn(
                    VENDOR, vidx, ref=name, name=name, kind="ipsec",
                    peer=gw.get("peer", ""), status="unknown",
                    psk_set=bool(ike_policies.get(gw.get("ike_policy", ""), False))))
    ifaces_node = _child(config, "interfaces")
    if ifaces_node is not None:
        known = {i["name"] for i in result["interfaces"]}
        for iface in _children(ifaces_node, "interface"):
            name = _child_text(iface, "name")
            if name and name not in known:
                result["interfaces"].append(
                    {"name": name, "zone": "",
                     "description": _child_text(iface, "description"),
                     "vendor": VENDOR})
    return result


def _unwrap(value):
    """Junos JSON leaf/list unwrapping: [{data: v}] -> v, [x] -> x."""
    if isinstance(value, list):
        if len(value) == 1:
            return _unwrap(value[0])
        return [_unwrap(v) for v in value]
    if isinstance(value, dict) and set(value) == {"data"}:
        return value["data"]
    return value


def _as_list(value) -> list:
    value = _unwrap(value) if not isinstance(value, list) else value
    if value is None:
        return []
    if isinstance(value, list):
        out = []
        for item in value:
            item = _unwrap(item)
            out.append(item)
        return out
    return [value]


def _leaf(node, key: str) -> str:
    if not isinstance(node, dict):
        return ""
    value = _unwrap(node.get(key))
    if isinstance(value, list):
        value = value[0] if value else ""
    return str(value or "")


def _leaf_list(node, key: str) -> list[str]:
    if not isinstance(node, dict):
        return []
    return [str(v) for v in _as_list(node.get(key)) if str(v)]


def parse_json_config(payload) -> dict:
    """Pure parser for Junos REST JSON configuration (best-effort)."""
    result = empty_result()
    if isinstance(payload, str):
        text = payload.strip()
        if text.startswith("<"):
            return parse_xml_config(text)
        result["notes"].append("SRX returned a configuration that could not be parsed")
        return result
    if not isinstance(payload, dict):
        result["notes"].append("SRX returned a configuration that could not be parsed")
        return result
    config = _unwrap(payload.get("configuration")) or payload
    if isinstance(config, list):
        config = config[0] if config else {}
    security = _unwrap(config.get("security")) if isinstance(config, dict) else None
    if isinstance(security, list):
        security = security[0] if security else {}
    if not isinstance(security, dict):
        result["notes"].append("SRX configuration carried no security section")
        return result
    policies = _unwrap(security.get("policies"))
    if isinstance(policies, list):
        policies = policies[0] if policies else {}
    idx = 0
    if isinstance(policies, dict):
        for zone_pair in _as_list(policies.get("policy")):
            if not isinstance(zone_pair, dict):
                continue
            zf = _leaf(zone_pair, "from-zone-name")
            zt = _leaf(zone_pair, "to-zone-name")
            for pol in _as_list(zone_pair.get("policy")):
                if not isinstance(pol, dict):
                    continue
                match = _unwrap(pol.get("match"))
                if isinstance(match, list):
                    match = match[0] if match else {}
                then = _unwrap(pol.get("then"))
                if isinstance(then, list):
                    then = then[0] if then else {}
                action = "allow"
                log = None
                if isinstance(then, dict):
                    for tag in ("permit", "deny", "reject"):
                        if tag in then:
                            action = tag
                    if "log" in then:
                        log = True
                name = _leaf(pol, "name")
                result["rules"].append(make_rule(
                    VENDOR, idx, ref=name, name=name,
                    source=_leaf_list(match, "source-address") or "any",
                    destination=_leaf_list(match, "destination-address") or "any",
                    service=_leaf_list(match, "application"),
                    action=action, log=log, zone_from=zf, zone_to=zt))
                idx += 1
    book = _unwrap(security.get("address-book"))
    if isinstance(book, list):
        book = book[0] if book else {}
    if isinstance(book, dict):
        for addr in _as_list(book.get("address")):
            if isinstance(addr, dict):
                value = _leaf(addr, "ip-prefix") or _leaf(addr, "dns-name")
                result["objects"].append(make_object(
                    "address", _leaf(addr, "name"),
                    members=[value] if value else [], value=value))
        for addr_set in _as_list(book.get("address-set")):
            if isinstance(addr_set, dict):
                members = [_leaf(m, "name") if isinstance(m, dict) else str(m)
                           for m in _as_list(addr_set.get("address"))]
                result["objects"].append(make_object(
                    "address-set", _leaf(addr_set, "name"), members=members))
    zones_node = _unwrap(security.get("zones"))
    if isinstance(zones_node, list):
        zones_node = zones_node[0] if zones_node else {}
    if isinstance(zones_node, dict):
        for zone in _as_list(zones_node.get("security-zone")):
            if not isinstance(zone, dict):
                continue
            ifaces = [_leaf(i, "name") if isinstance(i, dict) else str(i)
                      for i in _as_list(zone.get("interfaces"))]
            result["zones"].append({"name": _leaf(zone, "name"),
                                    "interfaces": ifaces, "vendor": VENDOR})
            for iface in ifaces:
                result["interfaces"].append(
                    {"name": iface, "zone": _leaf(zone, "name"),
                     "description": "", "vendor": VENDOR})
    # NAT / VPN in JSON form: reuse the XML-shaped walk via notes only
    # when present but unparsed, so nothing is silently invented.
    if security.get("nat") is not None:
        result["notes"].append(
            "SRX NAT present in JSON configuration; use SSH set-format "
            "collection for NAT detail")
    if security.get("ipsec") is not None or security.get("ike") is not None:
        result["notes"].append(
            "SRX VPN present in JSON configuration; use SSH set-format "
            "collection for VPN detail")
    return result


def parse_configuration(payload) -> dict:
    """Dispatch on payload type: set text, XML text, or JSON dict."""
    if isinstance(payload, dict):
        return parse_json_config(payload)
    text = str(payload or "")
    stripped = text.strip()
    if stripped.startswith("<"):
        return parse_xml_config(text)
    return parse_set_config(text)


# -------------------------------------------------------------------- collect

def collect(cred: dict, host: str, timeout: int = 10, transport=None,
            ssh_runner=None) -> dict:
    result = empty_result()
    cred = cred or {}
    username, secret, ids = _cred_parts(cred)
    explicit_base = str(cred.get("base_url") or ids.get("base_url") or "").strip()

    if explicit_base:
        base = base_url_for(cred, host)
        try:
            with http_client(base, timeout=timeout, transport=transport,
                             headers={"Accept": "application/json"},
                             auth=(username, secret)) as client:
                resp = client.get("/rpc/get-configuration")
            if resp.status_code in (401, 403):
                result["notes"].append(
                    f"SRX REST authentication failed (HTTP {resp.status_code})")
            elif resp.status_code != 200:
                result["notes"].append(
                    f"SRX REST get-configuration failed (HTTP {resp.status_code})")
            else:
                try:
                    payload = resp.json()
                except Exception:
                    payload = resp.text
                parsed = parse_configuration(payload)
                for key in ("rules", "nats", "objects", "vpns", "zones",
                            "interfaces", "ha"):
                    result[key] = parsed.get(key, [])
                result["notes"].extend(parsed.get("notes", []))
                result["authenticated"] = True
                result["evidence"] = (
                    "Junos REST GET /rpc/get-configuration succeeded")
                return result
        except Exception as exc:  # noqa: BLE001 - never raise
            result["notes"].append(
                safe_error(exc, "SRX REST unreachable: "))

    if ssh_runner is not None:
        try:
            output = ssh_runner(host, username, secret, list(SSH_ALLOW_LIST))
        except Exception as exc:  # noqa: BLE001 - never raise
            result["notes"].append(safe_error(exc, "SRX SSH failed: "))
            return result
        text = ""
        if isinstance(output, dict):
            text = str(output.get("show configuration | display set") or "")
            if not text:
                text = "\n".join(str(v) for v in output.values())
        elif output:
            text = str(output)
        if not text.strip():
            result["notes"].append("SRX SSH returned no configuration output")
            return result
        parsed = parse_configuration(text)
        for key in ("rules", "nats", "objects", "vpns", "zones",
                    "interfaces", "ha"):
            result[key] = parsed.get(key, [])
        result["notes"].extend(parsed.get("notes", []))
        result["authenticated"] = True
        result["evidence"] = "SSH show configuration | display set succeeded"
        return result

    if not explicit_base:
        result["notes"].append(
            "SRX needs a base_url for Junos REST or an SSH runner; "
            "neither was supplied")
    return result
