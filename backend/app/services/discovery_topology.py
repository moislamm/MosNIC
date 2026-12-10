"""L2/L3/combined topology edge derivation (Deep Discovery 1.27.0).

Edges are derived AT REQUEST TIME from device_neighbours +
device_interfaces + device_routes + flow_records. There is no stored
graph, no stored positions, no graph table (brief §4.4 / §5.3).

Honesty policy (NON-NEGOTIABLE, brief §5.2):
  * CONFIRMED — CDP/LLDP advertisement or FDB entry. Solid line.
  * INFERRED  — same subnet + ARP binding only, no neighbour/FDB
    evidence. Dashed line, muted, labelled "inferred — ARP only".
  * OBSERVED  — flow record only. Dotted line, labelled "observed
    traffic". A flow NEVER upgrades an inferred link and NEVER
    creates a device: flow edges are drawn only between devices
    already in the inventory.

Subnets are derived from device routes + interface masks — NEVER
hardcoded /24 (the another service bug, brief §15). A netmask is stored
and rendered exactly as the device reported it (dotted quad or
prefix); where no mask is known for an address, the address is a
/32 host, never silently a /24.
"""
from __future__ import annotations

import ipaddress

from sqlalchemy import func
from sqlalchemy.orm import Session

from ..models import ArpEntry, Device, DeviceNeighbour

MAX_NODES = 200


# ---------------------------------------------------------------------------
# Pure helpers (no DB) — unit-tested directly
# ---------------------------------------------------------------------------

def netmask_to_prefix(netmask) -> int | None:
    """Dotted-quad netmask, "/24" string, or int -> prefix length.

    Returns None for anything unparseable or non-contiguous. Never
    guesses: an unknown mask is None, never 24."""
    if netmask is None:
        return None
    if isinstance(netmask, int):
        return netmask if 0 <= netmask <= 32 else None
    text = str(netmask).strip()
    if not text:
        return None
    if text.startswith("/"):
        text = text[1:]
        try:
            n = int(text)
        except ValueError:
            return None
        return n if 0 <= n <= 32 else None
    try:
        return ipaddress.IPv4Network(f"0.0.0.0/{text}", strict=False).prefixlen
    except ValueError:
        return None


def parse_ip_prefix(value: str) -> tuple[str | None, int | None]:
    """'192.168.1.5/24' -> ('192.168.1.5', 24); plain IP -> (ip, None)."""
    if not value:
        return None, None
    text = str(value).strip()
    if "/" in text:
        ip, _, prefix = text.partition("/")
        try:
            n = int(prefix)
        except ValueError:
            return ip.strip() or None, None
        return ip.strip() or None, (n if 0 <= n <= 32 else None)
    return text or None, None


def subnet_of(ip: str, prefix: int | None) -> str | None:
    """Network CIDR for (ip, prefix) as the device reported it.

    prefix None -> the address itself as a /32 (a host, never a
    silently-assumed /24). Returns None for unparseable input."""
    if not ip:
        return None
    try:
        net = ipaddress.IPv4Network(
            f"{ip}/{prefix if prefix is not None else 32}", strict=False)
    except ValueError:
        return None
    return str(net)


def subnet_node_id(cidr: str) -> str:
    """Slash-free node id for a subnet ('subnet:192.168.1.0-23').
    A literal '/' in a path parameter does not survive routing
    (%2F is normalised away), so the id uses '-' between address
    and prefix; children_for_node() parses both this form and the
    plain 'subnet:<cidr>' form."""
    ip, _, prefix = cidr.partition("/")
    return f"subnet:{ip}-{prefix}" if prefix else f"subnet:{ip}"


def parse_subnet_node_id(node_id: str) -> str | None:
    """'subnet:192.168.1.0-23' or 'subnet:192.168.1.0/23' -> CIDR."""
    if not isinstance(node_id, str) or not node_id.startswith("subnet:"):
        return None
    rest = node_id[len("subnet:"):]
    if "/" in rest:
        return rest
    if "-" in rest:
        ip, _, prefix = rest.rpartition("-")
        if prefix.isdigit():
            return f"{ip}/{prefix}"
    return None


def classify_evidence(evidence: set[str]) -> tuple[str, str, str]:
    """(confidence, line style, label fragment) for a set of evidence
    kinds: 'cdp' | 'lldp' | 'fdb' | 'arp' | 'flow'.

    Flow never upgrades: {'arp', 'flow'} is still INFERRED, and
    {'flow'} alone is OBSERVED. Nothing is silently upgraded."""
    if evidence & {"cdp", "lldp", "fdb"}:
        proto = "CDP/LLDP" if evidence & {"cdp", "lldp"} else "FDB"
        return "confirmed", "solid", proto
    if "arp" in evidence:
        return "inferred", "dashed", "inferred — ARP only"
    return "observed", "dotted", "observed traffic"


def merge_evidence(existing: set[str], new: set[str]) -> set[str]:
    """Union of evidence kinds — merging never upgrades on its own;
    classify_evidence() decides the confidence from the union, and a
    flow-only addition can never turn an inferred link confirmed."""
    return set(existing) | set(new)


# ---------------------------------------------------------------------------
# DB derivation
# ---------------------------------------------------------------------------

def _optional_model(name: str):
    """A 0038 model class, or None when the table is absent. All
    derivation below degrades to the tables that exist rather than
    failing the whole topology read."""
    from .. import models as _models
    return getattr(_models, name, None)


def _interface_subnets(db: Session):
    subnets, _routes = _interface_subnets_and_routes(db)
    return subnets


def _interface_subnets_and_routes(db: Session):
    """({subnet_cidr: {'prefix': int, 'devices': {device_id: ip}}},
    route_rows) derived from interface addresses + reported masks,
    then route destinations + reported netmasks. Never /24 by
    default. 1.35.3: column-only queries (no ORM hydration of every
    interface/route row) and the route rows are returned so
    discovery_edges() computes subnets ONCE instead of re-querying
    interfaces+routes for the L3 pass."""
    DeviceInterface = _optional_model("DeviceInterface")
    DeviceRoute = _optional_model("DeviceRoute")
    subnets: dict[str, dict] = {}
    routes: list = []

    def _add(ip: str, prefix: int | None, device_id):
        cidr = subnet_of(ip, prefix)
        if not cidr or cidr.endswith("/32"):
            return
        entry = subnets.setdefault(cidr, {"prefix": prefix, "devices": {}})
        entry["devices"][device_id] = ip

    if DeviceInterface is not None:
        for device_id, ip_addresses in db.query(
                DeviceInterface.device_id,
                DeviceInterface.ip_addresses).all():
            for item in (ip_addresses or []):
                if isinstance(item, dict):
                    ip = item.get("ip") or item.get("address")
                    prefix = netmask_to_prefix(
                        item.get("prefix") or item.get("netmask")
                        or item.get("mask"))
                else:
                    ip, prefix = parse_ip_prefix(str(item))
                if ip:
                    _add(ip, prefix, device_id)
    if DeviceRoute is not None:
        routes = db.query(
            DeviceRoute.device_id, DeviceRoute.destination,
            DeviceRoute.netmask, DeviceRoute.gateway,
            DeviceRoute.interface, DeviceRoute.protocol).all()
        for device_id, destination, netmask, *_rest in routes:
            if destination:
                _add(destination, netmask_to_prefix(netmask), device_id)
    return subnets, routes


def _device_subnet_map(db: Session, devices, subnets=None) -> dict:
    """{device_id: subnet_cidr} — a device's subnet from its own
    interface/route evidence, or from its IP falling inside a subnet
    derived from another device's reported mask. Devices with no
    mask evidence anywhere map to their own /32 and so belong to no
    shared subnet."""
    if subnets is None:
        subnets = _interface_subnets(db)
    networks = []
    for cidr in subnets:
        try:
            networks.append(ipaddress.IPv4Network(cidr))
        except ValueError:
            continue
    by_device: dict = {}
    for cidr, entry in subnets.items():
        for device_id in entry["devices"]:
            by_device.setdefault(device_id, cidr)
    for d in devices:
        if d.id in by_device:
            continue
        try:
            addr = ipaddress.IPv4Address(d.ip)
        except ValueError:
            by_device.setdefault(d.id, subnet_of(d.ip, None))
            continue
        for net in networks:
            if addr in net:
                by_device[d.id] = str(net)
                break
        else:
            by_device.setdefault(d.id, subnet_of(d.ip, None))
    return by_device


def discovery_edges(db: Session, devices, view: str = "combined",
                    include_neighbour: bool = True) -> tuple[list[dict], list[dict]]:
    """(edges, subnet_nodes) for the requested view.

    * l2: neighbour (CDP/LLDP, confirmed) + inferred (same subnet +
      ARP only) edges between devices. No subnet nodes.
    * l3: subnet nodes + device->subnet membership, gateway links,
      route links, ARP bindings. No device-device edges.
    * combined: l2 edges + l3 subnet nodes/edges + observed flow
      edges. The legacy topology.py chains are NOT reproduced here;
      the caller keeps them for the current page (combined default).
    Flow edges only ever join two known devices.
    """
    view = (view or "combined").lower()
    if view not in ("l2", "l3", "combined"):
        view = "combined"
    by_ip = {d.ip: str(d.id) for d in devices}
    by_id = {d.id: d for d in devices}
    edges: list[dict] = []
    subnet_nodes: list[dict] = []
    seen: set = set()

    def _add(kind, label, a_id, b_id, confidence, style, evidence,
             protocol=None, extra=None):
        if a_id == b_id:
            return
        key = (kind, a_id, b_id) if a_id < b_id else (kind, b_id, a_id)
        if key in seen:
            return
        seen.add(key)
        edge = {"from": a_id, "to": b_id, "kind": kind, "label": label,
                "confidence": confidence, "style": style,
                "evidence": sorted(evidence)}
        if protocol:
            edge["protocol"] = protocol
        if extra:
            edge.update(extra)
        edges.append(edge)

    # --- L2: neighbour advertisements (CONFIRMED) -------------------
    if view in ("l2", "combined") and include_neighbour and by_id:
        # 1.35.3: scoped to the node set + column-only.
        nb_cols = [DeviceNeighbour.device_id, DeviceNeighbour.protocol,
                   DeviceNeighbour.neighbour_ip,
                   DeviceNeighbour.local_port,
                   DeviceNeighbour.neighbour_port]
        if hasattr(DeviceNeighbour, "link_type"):
            nb_cols.append(DeviceNeighbour.link_type)
        for row in (db.query(*nb_cols)
                    .filter(DeviceNeighbour.device_id.in_(list(by_id)),
                            DeviceNeighbour.protocol.in_(("cdp", "lldp")))
                    .all()):
            device_id, protocol, neighbour_ip, local_port, neighbour_port = row[:5]
            link_type = row[5] if len(row) > 5 else None
            src = by_id.get(device_id)
            if src is None or not neighbour_ip:
                continue
            dst_id = by_ip.get(neighbour_ip)
            if not dst_id or dst_id == str(src.id):
                continue
            link_type = link_type or "confirmed"
            confidence = "confirmed" if link_type == "confirmed" else "inferred"
            style = "solid" if confidence == "confirmed" else "dashed"
            label = (f"neighbour ({protocol.upper()})"
                     + (f" {local_port or ''} → {neighbour_port or ''}".strip())
                     if (local_port or neighbour_port) else
                     f"neighbour ({protocol.upper()})")
            _add("neighbour", label, str(src.id), dst_id, confidence,
                 style, {protocol},
                 protocol=protocol,
                 extra={"local_port": local_port,
                        "remote_port": neighbour_port})

    # --- ARP evidence (for INFERRED edges) --------------------------
    arp_ips: set[str] = set()
    try:
        # 1.35.3: distinct IPs for the node set only — the old load
        # hydrated every ARP row estate-wide to build a set.
        if by_ip:
            arp_ips = {r[0] for r in db.query(ArpEntry.ip).distinct()
                       .filter(ArpEntry.ip.in_(list(by_ip))).all() if r[0]}
    except Exception:
        arp_ips = set()

    # 1.35.3: subnets+routes computed once, shared by the inferred
    # (L2) and subnet-node (L3) passes below.
    subnets, route_rows = _interface_subnets_and_routes(db)
    device_subnets = _device_subnet_map(db, devices, subnets=subnets)

    # --- L2 inferred: same derived subnet + ARP only -----------------
    if view in ("l2", "combined"):
        by_subnet: dict[str, list] = {}
        for d in devices:
            cidr = device_subnets.get(d.id)
            if cidr and not cidr.endswith("/32"):
                by_subnet.setdefault(cidr, []).append(d)
        for cidr, members in by_subnet.items():
            if len(members) < 2:
                continue
            ordered = sorted(members, key=lambda d: d.ip or "")
            for a, b in zip(ordered, ordered[1:]):
                # Only inferred where ARP actually saw at least one
                # endpoint — same subnet alone, with no ARP binding,
                # is not even an inferred link.
                if a.ip in arp_ips or b.ip in arp_ips:
                    _add("inferred", f"inferred — ARP only ({cidr})",
                         str(a.id), str(b.id), "inferred", "dashed",
                         {"arp"}, protocol="arp",
                         extra={"subnet": cidr})

    # --- L3: subnet nodes + membership / gateway / route edges ------
    if view in ("l3", "combined"):
        for cidr, entry in subnets.items():
            subnet_nodes.append({"id": subnet_node_id(cidr), "type": "subnet",
                                 "label": cidr, "subnet": cidr,
                                 "prefix": entry.get("prefix"),
                                 "device_count": len(entry["devices"])})
            for device_id in entry["devices"]:
                _add("subnet-membership", f"in subnet {cidr}",
                     str(device_id), subnet_node_id(cidr), "confirmed",
                     "solid", {"interface"},
                     extra={"subnet": cidr})
        # Gateway + route links: a route's gateway that is a known
        # device is a link; a route destination that is a known
        # subnet is a link to that subnet node.
        subnet_node_ids = {n["id"] for n in subnet_nodes}
        for device_id, destination, netmask, gateway, interface, protocol in route_rows:
            src = by_id.get(device_id)
            if src is None:
                continue
            if gateway and gateway in by_ip:
                _add("gateway", f"gateway via {gateway}",
                     str(src.id), by_ip[gateway], "confirmed",
                     "solid", {"route"}, protocol=(protocol or "route"),
                     extra={"interface": interface})
            if destination:
                prefix = netmask_to_prefix(netmask)
                cidr = subnet_of(destination, prefix)
                if cidr and subnet_node_id(cidr) in subnet_node_ids:
                    _add("route", f"route to {cidr} ({protocol or 'static'})",
                         str(src.id), subnet_node_id(cidr), "confirmed",
                         "solid", {"route"}, protocol=(protocol or "route"),
                         extra={"gateway": gateway})

    # --- Flow edges (OBSERVED only, never upgrade, never create) ----
    if view in ("l3", "combined"):
        FlowRecord = _optional_model("FlowRecord")
        if FlowRecord is not None and by_ip:
            # 1.35.1: aggregate in SQL. flow_records is a raw ring
            # (761k rows live) while only distinct pairs between
            # known devices can become edges (41 live). Loading every
            # ORM row here ballooned the backend to its 512 MiB cap
            # and restarted it; unknown IPs never become edges.
            known_ips = list(by_ip)
            rows = (db.query(FlowRecord.src_ip, FlowRecord.dst_ip,
                             func.min(FlowRecord.flow_version))
                    .filter(FlowRecord.src_ip.in_(known_ips),
                            FlowRecord.dst_ip.in_(known_ips),
                            FlowRecord.src_ip != FlowRecord.dst_ip)
                    .group_by(FlowRecord.src_ip, FlowRecord.dst_ip)
                    .all())
            for src_ip, dst_ip, flow_version in rows:
                _add("flow", "observed traffic", by_ip[src_ip],
                     by_ip[dst_ip], "observed", "dotted", {"flow"},
                     protocol="flow", extra={"flow_version": flow_version})

    return edges, subnet_nodes


def children_for_node(db: Session, node_id: str) -> dict:
    """Lazy children for expand-in-place (brief §5.2 Rev. 4).

    node_id is a device UUID or 'subnet:<ip>-<prefix>' (the
    slash-free form; 'subnet:<cidr>' is also accepted). Returns
    {"node_id", "node_type", "children": [...], "edges": [...],
    "notice": str|None}. Children are real graph nodes carrying the
    same honesty as the rest of the graph. The 200-node cap applies:
    past it, only the requested branch is returned, with a notice.
    An endpoint returns an empty list + the plain message
    "endpoint — nothing further"."""
    import uuid as _uuid

    DeviceInterface = _optional_model("DeviceInterface")
    DeviceRoute = _optional_model("DeviceRoute")
    DeviceWireless = _optional_model("DeviceWireless")
    FirewallRule = _optional_model("FirewallRule")
    FirewallVpn = _optional_model("FirewallVpn")

    def _cap(children, edges, notice=None):
        if len(children) > MAX_NODES:
            return {"children": children[:MAX_NODES], "edges": edges,
                    "notice": ("showing this branch only — 200 node "
                               "limit")}
        return {"children": children, "edges": edges, "notice": notice}

    cidr = parse_subnet_node_id(node_id) if isinstance(node_id, str) else None
    if cidr is not None:
        subnets = _interface_subnets(db)
        entry = subnets.get(cidr)
        if entry is None:
            return {"node_id": node_id, "node_type": "subnet",
                    "children": [], "edges": [],
                    "notice": f"no devices recorded in subnet {cidr}"}
        devices = (db.query(Device)
                   .filter(Device.id.in_(list(entry["devices"])),
                           Device.archived == False).all())  # noqa: E712
        children = [{"id": str(d.id), "type": "device",
                     "label": d.hostname or d.ip, "ip": d.ip,
                     "hostname": d.hostname} for d in devices]
        edges = [{"from": node_id, "to": str(d.id), "kind": "subnet-membership",
                  "label": f"in subnet {cidr}", "confidence": "confirmed",
                  "style": "solid", "evidence": ["interface"]}
                 for d in devices]
        out = _cap(children, edges)
        return {"node_id": node_id, "node_type": "subnet", **out}

    try:
        device_id = _uuid.UUID(str(node_id))
    except (ValueError, TypeError):
        raise ValueError(f"unknown topology node: {node_id!r}")
    device = db.query(Device).filter(Device.id == device_id).first()
    if device is None:
        raise ValueError(f"unknown topology node: {node_id!r}")

    children: list[dict] = []
    edges: list[dict] = []

    def _child(cid, ctype, label, **kw):
        node = {"id": cid, "type": ctype, "label": label}
        node.update(kw)
        children.append(node)
        return node

    def _edge(to, kind, label, confidence="confirmed", style="solid",
              evidence=None):
        edges.append({"from": str(device.id), "to": to, "kind": kind,
                      "label": label, "confidence": confidence,
                      "style": style,
                      "evidence": sorted(evidence or {"interface"})})

    interfaces = []
    if DeviceInterface is not None:
        interfaces = (db.query(DeviceInterface)
                      .filter(DeviceInterface.device_id == device.id).all())
    routes = []
    if DeviceRoute is not None:
        routes = (db.query(DeviceRoute)
                  .filter(DeviceRoute.device_id == device.id).all())
    wireless = []
    if DeviceWireless is not None:
        wireless = (db.query(DeviceWireless)
                    .filter(DeviceWireless.device_id == device.id).all())
    is_firewall = bool(
        (FirewallRule is not None and db.query(FirewallRule)
         .filter(FirewallRule.device_id == device.id).first())
        or (device.device_type or "").lower() == "firewall")
    is_switch = (device.device_type or "").lower() in ("switch", "network")
    is_router = bool(routes) or (device.device_type or "").lower() == "router"
    is_ap = bool(wireless) or (device.device_type or "").lower() in (
        "access-point", "ap", "wireless")

    # Firewall -> zones (per-VLAN interface groups) + interfaces + VPN.
    if is_firewall:
        zones: dict[int | None, list] = {}
        for iface in interfaces:
            zones.setdefault(iface.vlan_id, []).append(iface)
        for vlan, ifaces in zones.items():
            zid = f"zone:{device.id}:vlan-{vlan if vlan is not None else 'none'}"
            _child(zid, "zone",
                   f"VLAN {vlan}" if vlan is not None else "untagged",
                   vlan=vlan, interfaces=[i.name for i in ifaces if i.name])
            _edge(zid, "zone", "zone")
        for iface in interfaces:
            iid = f"interface:{device.id}:{iface.if_index or iface.name}"
            _child(iid, "interface", iface.name or f"if{iface.if_index}",
                   status=iface.status,
                   ip_addresses=iface.ip_addresses or [])
            _edge(iid, "interface", f"interface {iface.name or ''}".strip())
        if FirewallVpn is not None:
            for vpn in (db.query(FirewallVpn)
                        .filter(FirewallVpn.device_id == device.id).all()):
                vid = f"vpn:{device.id}:{vpn.tunnel_id or vpn.id}"
                _child(vid, "vpn", f"{vpn.kind or 'vpn'} → {vpn.peer or '?'}",
                       peer=vpn.peer, kind=vpn.kind, status=vpn.status)
                _edge(vid, "vpn", f"VPN tunnel ({vpn.kind or 'vpn'})",
                      evidence={"firewall"})
        out = _cap(children, edges)
        return {"node_id": str(device.id), "node_type": "firewall", **out}

    # Switch -> ports + the devices hanging off each port (FDB /
    # neighbour evidence: neighbour rows whose local port matches).
    if is_switch or interfaces:
        neighbours = (db.query(DeviceNeighbour)
                      .filter(DeviceNeighbour.device_id == device.id).all())
        by_ip = {d.ip: d for d in db.query(Device)
                 .filter(Device.archived == False).all()}  # noqa: E712
        for iface in interfaces:
            iid = f"interface:{device.id}:{iface.if_index or iface.name}"
            _child(iid, "interface", iface.name or f"if{iface.if_index}",
                   status=iface.status, vlan_id=iface.vlan_id)
            _edge(iid, "interface", f"port {iface.name or ''}".strip())
            for nb in neighbours:
                if nb.local_port and iface.name and nb.local_port != iface.name:
                    continue
                peer = by_ip.get(nb.neighbour_ip) if nb.neighbour_ip else None
                if peer is None:
                    continue
                pid = str(peer.id)
                if not any(c["id"] == pid for c in children):
                    _child(pid, "device", peer.hostname or peer.ip,
                           ip=peer.ip, hostname=peer.hostname)
                edges.append({"from": iid, "to": pid, "kind": "neighbour",
                              "label": f"neighbour ({nb.protocol.upper()})",
                              "confidence": "confirmed", "style": "solid",
                              "evidence": [nb.protocol],
                              "protocol": nb.protocol})
        if not interfaces and not neighbours:
            return {"node_id": str(device.id), "node_type": "switch",
                    "children": [], "edges": [],
                    "notice": "no ports or neighbours recorded for this switch"}
        out = _cap(children, edges)
        return {"node_id": str(device.id),
                "node_type": "switch" if is_switch else "device", **out}

    # Router -> interfaces + routes + connected subnets.
    if is_router:
        for iface in interfaces:
            iid = f"interface:{device.id}:{iface.if_index or iface.name}"
            _child(iid, "interface", iface.name or f"if{iface.if_index}",
                   status=iface.status,
                   ip_addresses=iface.ip_addresses or [])
            _edge(iid, "interface", f"interface {iface.name or ''}".strip())
        for row in routes:
            prefix = netmask_to_prefix(row.netmask)
            cidr = subnet_of(row.destination, prefix) if row.destination else None
            if cidr and not cidr.endswith("/32"):
                sid = subnet_node_id(cidr)
                if not any(c["id"] == sid for c in children):
                    _child(sid, "subnet", cidr, subnet=cidr, prefix=prefix)
                _edge(sid, "route",
                      f"route to {cidr} ({row.protocol or 'static'})")
        out = _cap(children, edges)
        return {"node_id": str(device.id), "node_type": "router", **out}

    # Access point -> connected clients (SSID nodes with client counts).
    if is_ap:
        for row in wireless:
            sid = f"ssid:{device.id}:{row.ssid or row.bssid}"
            _child(sid, "ssid", row.ssid or f"BSSID {row.bssid}",
                   bssid=row.bssid, channel=row.channel,
                   clients=row.clients)
            _edge(sid, "wireless", f"SSID {row.ssid or ''}".strip())
        out = _cap(children, edges)
        return {"node_id": str(device.id), "node_type": "access-point", **out}

    # Endpoint: nothing further to open — say so plainly.
    return {"node_id": str(device.id), "node_type": "endpoint",
            "children": [], "edges": [],
            "notice": "endpoint — nothing further"}
