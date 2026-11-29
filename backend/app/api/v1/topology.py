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
from ...permissions import require_permission
from ...models import Device, DeviceTag, Port, Tag, User
from ...services.classification import resolve_asset_class, tag_names_for_devices
from ...services.device_type import classify_device_type
from ...services.posture import compute_device_score, score_band

router = APIRouter()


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
             db: Session = Depends(get_db), user: User = Depends(require_permission("inventory.view"))):
    q = db.query(Device).filter(Device.archived == False)  # noqa: E712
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

    nodes = []
    for d in devices:
        dps = by_device_ports.get(d.id, [])
        r = compute_device_score(d, by_device_findings.get(d.id, []), dps)
        nodes.append({"id": str(d.id), "ip": d.ip, "hostname": d.hostname,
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
                          [(p.service_name, p.port) for p in dps])})

    by_ip = {n["ip"]: n["id"] for n in nodes}
    edges: list[dict] = []
    seen: set = set()

    def _add(kind, label, a_ip, b_ip):
        key = (kind, a_ip, b_ip) if a_ip < b_ip else (kind, b_ip, a_ip)
        if key in seen:
            return
        seen.add(key)
        edges.append({"from": by_ip[a_ip], "to": by_ip[b_ip], "kind": kind, "label": label})

    # Same-subnet chains.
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
    # device page, never invented as a topology node.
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

    return {"nodes": nodes, "edges": edges,
            "edge_meaning": "Edges are real, not inferred: 'same subnet' links "
                            "devices in the same /24; 'shares <service>:<port>' links "
                            "devices with the same service open on the same port; "
                            "'neighbour (CDP/LLDP)' links devices whose neighbour "
                            "tables name each other (read over SNMP — see seed "
                            "discovery). Devices with neither appear unlinked."}
