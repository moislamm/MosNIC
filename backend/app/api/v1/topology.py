"""Network topology API (WS-B).

GET /topology — nodes and edges built ONLY from real devices and
open ports. Edges are honest and labelled:

  * "same subnet" — devices in the same /24 (IPv4 first three octets),
    linked in a chain sorted by IP so the graph stays readable.
  * "shares <service>:<port>" — devices that have the same service
    open on the same port (e.g. two hosts both running ssh on 22/tcp),
    also chained by IP within each (service, port) group.

No invented links: a device with no subnet-mates and no shared
service is an isolated node, and the UI says what the edges mean.
Read-only for every authenticated role.
"""
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from ...database import get_db
from ...permissions import refresh_role_permissions, require_permission
from ...models import ConfigDriftFinding, Device, DeviceTag, Port, Tag, User
from ...services.classification import resolve_asset_class, tag_names_for_devices
from ...services.dashboard_widgets import parse_range_params
from ...services.device_type import classify_device_type
from ...services.discovery_topology import (
    children_for_node, discovery_edges)
from ...services.owner_scope import apply_owner_scope
from ...services.posture import compute_device_score, score_band

router = APIRouter()

# 1.29.0 Config drift: worst-open-severity rank (lower = worse).
_DRIFT_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _subnet(ip: str) -> str:
    parts = (ip or "").split(".")
    if len(parts) == 4 and all(p.isdigit() for p in parts):
        return ".".join(parts[:3]) + ".0/24"
    return "other"


def _chain(pairs, kind, label):
    """Link a sorted list of node ids in a chain (n-1 edges)."""
    edges = []
    for a, b in zip(pairs, pairs[1:]):
        edges.append({"from": a, "to": b, "kind": kind, "label": label})
    return edges


@router.get("/topology")
def topology(asset_class: str | None = Query(None, description="Only devices in this asset class (name, id or 'Unclassified')"),
             tag: str | None = Query(None, description="Only devices carrying this tag (case-insensitive)"),
             from_: str | None = Query(None, alias="from", description="Only devices first seen at or after this ISO 8601 UTC time"),
             to: str | None = Query(None, description="Only devices first seen before this ISO 8601 UTC time"),
             view: str = Query("combined", description="Topology view: l2 | l3 | combined (default combined)"),
             db: Session = Depends(get_db), user: User = Depends(require_permission("inventory.view"))):
    # Deep Discovery 1.27.0: `view` selects which edge derivation
    # runs. l2 = neighbour + inferred edges only; l3 = subnet nodes
    # + membership/gateway/route edges (+ observed flow edges); the
    # combined default keeps the pre-1.27 legacy chains (same-subnet
    # /24 chains + shared-service chains) AND adds the Deep Discovery
    # edges, so the current Topology page keeps working unchanged.
    # Subnets in the L3/combined views are derived from device routes
    # + interface masks (services/discovery_topology.py) — never a
    # hardcoded /24; the legacy /24 chain is retained in combined
    # only for backwards compatibility with the existing page.
    view = (view or "combined").lower()
    if view not in ("l2", "l3", "combined"):
        raise HTTPException(status_code=400, detail="view must be l2, l3 or combined")
    q = db.query(Device).filter(Device.archived == False)  # noqa: E712
    # Date filter (1.22.0): nodes are devices, so the range filters on
    # Device.first_seen — the same timestamp as Inventory. Edges are
    # derived from the filtered node set below, so an edge whose
    # endpoint is filtered out is not drawn.
    try:
        range_from, range_to = parse_range_params(from_, to)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    if range_from is not None:
        q = q.filter(Device.first_seen >= range_from)
    if range_to is not None:
        q = q.filter(Device.first_seen < range_to)
    if asset_class:
        if asset_class == "Unclassified":
            q = q.filter(Device.asset_class_id.is_(None))
        else:
            try:
                cls = resolve_asset_class(db, asset_class)
            except ValueError as e:
                raise HTTPException(status_code=400, detail=str(e))
            q = q.filter(Device.asset_class_id == cls.id)
    if tag:
        q = q.filter(Device.id.in_(
            db.query(DeviceTag.device_id).join(Tag, Tag.id == DeviceTag.tag_id)
            .filter(Tag.name.ilike(tag.strip()))))
    devices = q.order_by(Device.ip).all()
    tag_map = tag_names_for_devices(db, [d.id for d in devices])
    ports = db.query(Port).filter(Port.state == "open").all()
    by_device_ports: dict = {}
    for p in ports:
        by_device_ports.setdefault(p.device_id, []).append(p)
    # Scores need findings too (cheap grouped load).
    from ...models import VulnerabilityFinding
    findings = db.query(VulnerabilityFinding).filter(
        VulnerabilityFinding.archived == False).all()  # noqa: E712
    by_device_findings: dict = {}
    for f in findings:
        if f.device_id:
            by_device_findings.setdefault(f.device_id, []).append(f)
    # 1.29.0 Config drift: per-node open-drift signal, same grouped-load
    # pattern. Drift NEVER feeds the posture score (Q8, unconditional)
    # — these are display-only counts. Owner-scope (Q11): the query is
    # scoped exactly like GET /config-drift, so a non-superadmin sees
    # only their own findings; and the fields are omitted entirely for
    # users without config_drift.view, so topology never leaks drift
    # counts to someone who cannot open the drift page.
    can_see_drift = "config_drift.view" in refresh_role_permissions(db, user)
    by_device_drift: dict = {}
    if can_see_drift:
        dq = db.query(ConfigDriftFinding).filter(
            ConfigDriftFinding.status == "open")
        dq = apply_owner_scope(dq, ConfigDriftFinding, db, user)
        for f in dq.all():
            if f.device_id:
                by_device_drift.setdefault(f.device_id, []).append(f)

    nodes = []
    for d in devices:
        dps = by_device_ports.get(d.id, [])
        r = compute_device_score(d, by_device_findings.get(d.id, []), dps)
        node = {"id": str(d.id), "ip": d.ip, "hostname": d.hostname,
                      "os_name": d.os_name, "os_confidence": d.os_confidence,
                      "mac_vendor": d.mac_vendor, "status": d.status,
                      "subnet": _subnet(d.ip),
                      "open_ports": len(dps), "score": r["score"],
                      "band": score_band(r["score"]),
                      # A10: the device's asset class + tags (for the
                      # class/tag filters on the Topology page).
                      "asset_class": d.asset_class.name if d.asset_class else None,
                      "classification_source": d.classification_source,
                      "tags": tag_map.get(d.id, []),
                      # A4: inferred device type (heuristic — see
                      # services/device_type.py); the UI labels it as
                      # inferred, never as a scanned fact.
                      "device_type": classify_device_type(
                          d.os_name, d.mac_vendor, d.hostname,
                          [(p.service_name, p.port) for p in dps])}
        if can_see_drift:
            dopen = by_device_drift.get(d.id, [])
            node["drift_open"] = len(dopen)
            node["drift_worst"] = (
                min((f.severity for f in dopen),
                    key=lambda s: _DRIFT_SEVERITY_RANK.get(s, 99))
                if dopen else None)
        nodes.append(node)

    by_ip = {n["ip"]: n["id"] for n in nodes}
    edges: list[dict] = []
    seen: set = set()

    def _add(kind, label, a_ip, b_ip):
        key = (kind, a_ip, b_ip) if a_ip < b_ip else (kind, b_ip, a_ip)
        if key in seen:
            return
        seen.add(key)
        edges.append({"from": by_ip[a_ip], "to": by_ip[b_ip], "kind": kind, "label": label})

    # Same-subnet chains + shared-service chains (pre-1.27 legacy,
    # combined view only — the current Topology page's edges).
    if view == "combined":
        by_subnet: dict[str, list[str]] = {}
        for n in nodes:
            by_subnet.setdefault(n["subnet"], []).append(n["ip"])
        for subnet, ips in by_subnet.items():
            if len(ips) < 2 or subnet == "other":
                continue
            for a, b in zip(sorted(ips), sorted(ips)[1:]):
                _add("subnet", f"same subnet {subnet}", a, b)

        # Shared-service chains: same service_name on the same port.
        by_service: dict[tuple, list[str]] = {}
        for p in ports:
            if not p.service_name:
                continue
            key = (p.service_name.lower(), p.port, (p.protocol or "tcp").lower())
            dev = next((d for d in devices if d.id == p.device_id), None)
            if dev:
                by_service.setdefault(key, []).append(dev.ip)
        for (svc, port, proto), ips in by_service.items():
            uniq = sorted(set(ips))
            if len(uniq) < 2:
                continue
            for a, b in zip(uniq, uniq[1:]):
                _add("service", f"shares {svc}:{port}/{proto}", a, b)

    # Neighbour edges (A9, Alembic 0022): CDP/LLDP advertisements the
    # seed-discovery stage read from a device's SNMP neighbour tables.
    # An edge is drawn ONLY when the neighbour IP matches a known
    # (non-archived) device — an unseen neighbour is listed on the
    # device page, never invented as a topology node. In the combined
    # view the legacy loop below draws them (unchanged shape); in the
    # l2/l3 views the Deep Discovery service draws them with their
    # confidence/style attached.
    if view == "combined":
        from ...models import DeviceNeighbour
        for nb in db.query(DeviceNeighbour).all():
            if nb.protocol not in ("cdp", "lldp"):
                continue
            src = next((d for d in devices if d.id == nb.device_id), None)
            if src is None or not nb.neighbour_ip:
                continue
            dst_ip = nb.neighbour_ip
            if dst_ip in by_ip and dst_ip != src.ip:
                _add("neighbour", f"neighbour ({nb.protocol.upper()})", src.ip, dst_ip)

    # Deep Discovery edges (1.27.0): derived at request time from
    # device_neighbours + device_interfaces + device_routes +
    # flow_records (services/discovery_topology.py). CONFIRMED =
    # CDP/LLDP or FDB (solid); INFERRED = same subnet + ARP only
    # (dashed); OBSERVED = flow only (dotted, never upgrades a link,
    # never creates a device). Dedupe against the legacy edges above
    # by (kind, from, to) so combined never draws a link twice.
    dd_edges, subnet_nodes = discovery_edges(
        db, devices, view=view, include_neighbour=(view != "combined"))
    dd_seen = {(e["kind"], e["from"], e["to"]) for e in edges}
    dd_added = 0
    for e in dd_edges:
        key = (e["kind"], e["from"], e["to"])
        rev = (e["kind"], e["to"], e["from"])
        if key in dd_seen or rev in dd_seen:
            continue
        dd_seen.add(key)
        edges.append(e)
        dd_added += 1
    nodes.extend(subnet_nodes)

    edge_meaning = (
        "Edges are real, not inferred: 'same subnet' links devices in "
        "the same /24; 'shares <service>:<port>' links devices with "
        "the same service open on the same port; 'neighbour (CDP/LLDP)' "
        "links devices whose neighbour tables name each other (read "
        "over SNMP — see seed discovery). Devices with neither appear "
        "unlinked.")
    # The existing response shape is extended, not replaced: when
    # the combined view has no Deep Discovery content at all (no
    # discovery edges, no subnet nodes), the response is byte-identical
    # to 1.26.0 — no new key, no extended text — so the current
    # Topology page and its exact-equality test keep working, EXCEPT
    # for the 1.29.0 drift_open/drift_worst node keys, which appear
    # only for config_drift.view holders (omitted for everyone else).
    # The extension appears only when there is extension content (or in
    # the new l2/l3 views, which are new shapes by definition).
    if view == "combined" and dd_added == 0 and not subnet_nodes:
        return {"nodes": nodes, "edges": edges,
                "edge_meaning": edge_meaning}
    if view == "l2":
        edge_meaning = (
            "L2 view: solid 'neighbour (CDP/LLDP)' links are CONFIRMED "
            "advertisements; dashed 'inferred — ARP only' links share a "
            "derived subnet and an ARP binding, with no neighbour/FDB "
            "evidence. Nothing is silently upgraded.")
    elif view == "l3":
        edge_meaning = (
            "L3 view: subnet nodes are derived from device routes + "
            "interface masks as reported (never a hardcoded /24); "
            "device→subnet links are membership, gateway and route "
            "links; dotted 'observed traffic' links come from flow "
            "records only and never upgrade a link or create a device.")
    elif view == "combined":
        edge_meaning += (
            " Deep Discovery edges add: confirmed neighbour links, "
            "inferred (ARP-only, dashed) links, subnet nodes derived "
            "from reported masks, and observed flow links (dotted).")

    return {"nodes": nodes, "edges": edges, "view": view,
            "edge_meaning": edge_meaning}


@router.get("/topology/{node_id}/children")
def topology_children(node_id: str, db: Session = Depends(get_db),
                      user: User = Depends(require_permission("inventory.view"))):
    """Lazy children for expand-in-place (Deep Discovery 1.27.0
    Rev. 4): double-click / Expand on a node opens it out inside
    the graph — firewall → zones/interfaces/VPN, switch → ports +
    devices, router → interfaces/routes/subnets, AP → clients,
    subnet → devices, endpoint → empty list + 'endpoint — nothing
    further'. Derived at request time from the same tables as the
    topology; no stored positions. 200-node cap: past it, only the
    requested branch is returned, with a plain notice."""
    try:
        result = children_for_node(db, node_id)
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
    return result
