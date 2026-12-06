from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy import func, tuple_
from sqlalchemy.orm import Session
import csv
import io
import uuid
from datetime import date

from ...database import get_db
from ...permissions import require_permission
from ...models import Device, Port, User
from ...schemas import PortOut
from ...services.classification import devices_matching
from ...services.dashboard_widgets import parse_range_params

router = APIRouter()

# Group key for a discovered port: (port number, protocol, service name).
# service_name is NULL for some rows, so grouping always uses
# COALESCE(service_name, '') — the same key in every query below, so the
# grouped view and the summary view can never disagree.


def _port_conditions(port=None, service=None, device_id=None, state=None,
                     search=None, protocol=None, device_ids=None):
    """Shared WHERE conditions for the flat list, the grouped view and
    the summary — one filter definition for all three consumers.
    `device_ids` is the resolved A10 class/tag filter (a list of device
    UUIDs; an empty list matches nothing — no devices, no ports)."""
    conds = []
    if port is not None:
        conds.append(Port.port == port)
    if service:
        conds.append(Port.service_name.like(f"%{service}%"))
    if device_id:
        conds.append(Port.device_id == device_id)
    if device_ids is not None:
        conds.append(Port.device_id.in_(device_ids))
    if state:
        conds.append(Port.state == state)
    if protocol:
        conds.append(Port.protocol == protocol.lower())
    if search:
        s = search.strip()
        if s.isdigit():
            conds.append((Port.port == int(s)) | (Port.service_name.like(f"%{s}%")))
        else:
            conds.append(Port.service_name.like(f"%{s}%"))
    return conds


def _group_sort(sort: str):
    """ORDER BY for port groups. Default: most hosts first."""
    if sort == "port-asc":
        return (Port.port.asc(), Port.protocol.asc())
    if sort == "port-desc":
        return (Port.port.desc(), Port.protocol.asc())
    if sort == "service-asc":
        return (func.coalesce(Port.service_name, "").asc(), Port.port.asc())
    return (func.count(func.distinct(Port.device_id)).desc(), Port.port.asc())


def _fetch_groups(db: Session, conds, sort="hosts-desc", skip=0, limit=20,
                  hosts_limit=20):
    """Server-side grouping by (port, protocol, service_name).

    Returns (groups, total_groups). Groups are paginated (skip/limit
    applies to GROUPS, not rows); each group's hosts are capped at
    hosts_limit via a ROW_NUMBER() window partition, so a port open on
    a thousand hosts never ships a thousand rows for one group.
    host_count is the distinct-device count for the group, independent
    of the hosts cap — sum(host_count) over all groups (unfiltered by
    group pagination) equals the flat /ports row count for the same
    filters whenever one device holds a port at most once.
    """
    svc = func.coalesce(Port.service_name, "")
    gq = (db.query(Port.port.label("port"), Port.protocol.label("protocol"),
                   svc.label("service_name"),
                   func.count(func.distinct(Port.device_id)).label("host_count"))
          .filter(*conds)
          .group_by(Port.port, Port.protocol, svc))
    total_groups = gq.count()
    order = _group_sort(sort)
    page = gq.order_by(*order).offset(skip).limit(limit).all()
    if not page:
        return [], total_groups

    keys = [(r.port, r.protocol, r.service_name or "") for r in page]
    rn = func.row_number().over(
        partition_by=(Port.port, Port.protocol, svc),
        order_by=Device.ip).label("rn")
    hq = (db.query(Port.port.label("port"), Port.protocol.label("protocol"),
                   svc.label("service_name"),
                   Port.device_id.label("device_id"),
                   Device.ip.label("ip"), Device.hostname.label("hostname"),
                   Port.state.label("state"),
                   Port.service_product.label("service_product"),
                   Port.service_version.label("service_version"), rn)
          .join(Device, Port.device_id == Device.id)
          .filter(*conds)
          .filter(tuple_(Port.port, Port.protocol, svc).in_(keys))
          .subquery())
    host_rows = (db.query(hq)
                 .filter(hq.c.rn <= hosts_limit)
                 .order_by(hq.c.port, hq.c.protocol, hq.c.service_name, hq.c.ip)
                 .all())

    hosts_by_key: dict[tuple, list] = {k: [] for k in keys}
    seen: set[tuple] = set()
    for h in host_rows:
        key = (h.port, h.protocol, h.service_name or "")
        dedup = (key, str(h.device_id))
        if dedup in seen:
            continue
        seen.add(dedup)
        hosts_by_key[key].append({
            "device_id": str(h.device_id), "ip": h.ip,
            "hostname": h.hostname, "state": h.state,
            "service_product": h.service_product,
            "service_version": h.service_version,
        })
    groups = [{
        "port": r.port, "protocol": r.protocol,
        "service_name": r.service_name or None,
        "host_count": r.host_count,
        "hosts": hosts_by_key[(r.port, r.protocol, r.service_name or "")],
    } for r in page]
    return groups, total_groups


@router.get("/ports", response_model=list[PortOut])
def list_ports(port: int | None = None, service: str | None = None,
               device_id: uuid.UUID | None = None, state: str | None = None,
               search: str | None = Query(None, description="Match port number or service name (case-insensitive)"),
               protocol: str | None = Query(None, description="Filter by protocol: tcp | udp"),
               asset_class: str | None = Query(None, description="Filter to ports on devices in this asset class (name or id)"),
               tag: str | None = Query(None, description="Filter to ports on devices carrying this tag"),
               from_: str | None = Query(None, alias="from", description="Only ports first seen at or after this ISO 8601 UTC time"),
               to: str | None = Query(None, description="Only ports first seen before this ISO 8601 UTC time"),
               skip: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=500),
               response: Response = None,
               db: Session = Depends(get_db), user: User = Depends(require_permission("inventory.view"))):
    """List individual port rows. Filters (all optional, combinable):
    ?port=<int> exact port, ?service=<substring of service_name>,
    ?device_id=<uuid>, ?state=<open|closed|filtered>,
    ?search=<port number or service substring>, ?protocol=<tcp|udp>,
    ?asset_class=<name|id>, ?tag=<name>,
    ?skip=&limit= (default 0/50). The matching total (ignoring
    skip/limit) is in the X-Total-Count header, like /devices and
    /findings — the flat list previously omitted it, so the Ports
    Explorer could not paginate by total (coordinator wave fix,
    2026-11-28)."""
    device_ids = _resolve_class_tag_ids(db, asset_class, tag)
    conds = _port_conditions(port, service, device_id, state, search, protocol,
                             device_ids=device_ids)
    # Range (§6.2): GET /ports filters on first_seen ("ports opened
    # in range").
    try:
        range_from, range_to = parse_range_params(from_, to)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    if range_from is not None:
        conds.append(Port.first_seen >= range_from)
    if range_to is not None:
        conds.append(Port.first_seen < range_to)
    if response is not None:
        response.headers["X-Total-Count"] = str(db.query(Port).filter(*conds).count())
    return db.query(Port).filter(*conds).order_by(Port.port).offset(skip).limit(limit).all()


@router.get("/ports/export")
def export_ports(port: int | None = None, service: str | None = None,
                 device_id: uuid.UUID | None = None, state: str | None = None,
                 search: str | None = Query(None, description="Match port number or service name (case-insensitive)"),
                 protocol: str | None = Query(None, description="Filter by protocol: tcp | udp"),
                 asset_class: str | None = Query(None, description="Filter to ports on devices in this asset class (name or id)"),
                 tag: str | None = Query(None, description="Filter to ports on devices carrying this tag"),
                 from_: str | None = Query(None, alias="from", description="Only ports first seen at or after this ISO 8601 UTC time"),
                 to: str | None = Query(None, description="Only ports first seen before this ISO 8601 UTC time"),
                 db: Session = Depends(get_db), user: User = Depends(require_permission("inventory.view"))):
    """Export port rows as CSV — exactly the rows the caller's current
    filters match (1.10.6). Same filter params as GET /ports, but NO
    pagination: every matching row is in the file, ordered by port.
    The Port Explorer and Service Discovery pages' Export buttons send
    the same query they list with, minus skip/limit. One row per
    (device, port) — the grouped by-port view is derived from these
    rows, so the export and the view agree."""
    device_ids = _resolve_class_tag_ids(db, asset_class, tag)
    conds = _port_conditions(port, service, device_id, state, search, protocol,
                             device_ids=device_ids)
    # Date filter (1.22.0): exactly as the flat GET /ports list does.
    try:
        range_from, range_to = parse_range_params(from_, to)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    if range_from is not None:
        conds.append(Port.first_seen >= range_from)
    if range_to is not None:
        conds.append(Port.first_seen < range_to)
    rows = (db.query(Port, Device.ip, Device.hostname)
            .outerjoin(Device, Port.device_id == Device.id)
            .filter(*conds).order_by(Port.port, Port.protocol).all())
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=["ip", "hostname", "port", "protocol",
                                             "service_name", "service_product",
                                             "service_version", "state"])
    writer.writeheader()
    for p, ip, hostname in rows:
        writer.writerow({
            "ip": ip or "", "hostname": hostname or "", "port": p.port,
            "protocol": p.protocol, "service_name": p.service_name or "",
            "service_product": p.service_product or "",
            "service_version": p.service_version or "", "state": p.state,
        })
    return Response(content=buf.getvalue(), media_type="text/csv",
                    headers={"Content-Disposition":
                             f"attachment; filename=mosnic-ports-{date.today().isoformat()}.csv"})


def _resolve_class_tag_ids(db: Session, asset_class, tag):
    """Resolve an A10 class/tag filter to device ids (None when no
    filter was given; [] when the filter matches nothing)."""
    if not asset_class and not tag:
        return None
    try:
        return devices_matching(db, asset_class=asset_class, tag=tag)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.get("/ports/by-port")
def ports_by_port(port: int | None = None, service: str | None = None,
                  device_id: uuid.UUID | None = None, state: str | None = None,
                  search: str | None = Query(None, description="Match port number or service name (case-insensitive)"),
                  protocol: str | None = Query(None, description="Filter by protocol: tcp | udp"),
                  asset_class: str | None = Query(None, description="Filter to ports on devices in this asset class (name or id)"),
                  tag: str | None = Query(None, description="Filter to ports on devices carrying this tag"),
                  from_: str | None = Query(None, alias="from", description="Only ports first seen at or after this ISO 8601 UTC time"),
                  to: str | None = Query(None, description="Only ports first seen before this ISO 8601 UTC time"),
                  sort: str = Query("hosts-desc", description="hosts-desc | port-asc | port-desc | service-asc"),
                  skip: int = Query(0, ge=0, description="Groups to skip (group pagination)"),
                  limit: int = Query(20, ge=1, le=100, description="Groups per page"),
                  hosts_limit: int = Query(20, ge=1, le=500, description="Hosts returned per group"),
                  response: Response = None,
                  db: Session = Depends(get_db), user: User = Depends(require_permission("inventory.view"))):
    """Ports grouped BY PORT (primary grouping for the Port Explorer):
    one group per (port, protocol, service_name) with the hosts that
    have that port open nested underneath. Same filters as GET /ports,
    same grouping key as GET /ports/summary, so the two views agree.
    Response: {"groups": [{port, protocol, service_name, host_count,
    hosts: [{device_id, ip, hostname, state, service_product,
    service_version}]}], "total_groups": N}; X-Total-Count is also N.
    host_count is the full distinct-device count for the group even
    when hosts is capped by hosts_limit. Date filter (1.22.0): the
    range filters the underlying ports by Port.first_seen BEFORE
    grouping, so a group appears only if it has ports first seen in
    range and its counts are the in-range counts."""
    device_ids = _resolve_class_tag_ids(db, asset_class, tag)
    conds = _port_conditions(port, service, device_id, state, search, protocol,
                             device_ids=device_ids)
    try:
        range_from, range_to = parse_range_params(from_, to)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    if range_from is not None:
        conds.append(Port.first_seen >= range_from)
    if range_to is not None:
        conds.append(Port.first_seen < range_to)
    groups, total = _fetch_groups(db, conds, sort=sort, skip=skip,
                                  limit=limit, hosts_limit=hosts_limit)
    if response is not None:
        response.headers["X-Total-Count"] = str(total)
    return {"groups": groups, "total_groups": total}


@router.get("/ports/summary")
def ports_summary(db: Session = Depends(get_db), user: User = Depends(require_permission("inventory.view"))):
    """Aggregated open ports for the Port Explorer: one row per
    (port, protocol, service_name) with the number of devices that have
    it open and their IPs. Sorted by device count descending.
    Response: [{"port": 22, "protocol": "tcp", "service_name": "ssh",
    "count": 3, "hosts": ["192.168.1.1", ...]}, ...] — `count` is the
    number of devices; len(hosts) == count. Only state='open' rows.
    Built on the same _fetch_groups helper as /ports/by-port, so the
    summary and the grouped view always agree."""
    conds = _port_conditions(state="open")
    groups, _total = _fetch_groups(db, conds, sort="hosts-desc", skip=0,
                                   limit=10000, hosts_limit=10000)
    return [{"port": g["port"], "protocol": g["protocol"],
             "service_name": g["service_name"], "count": g["host_count"],
             "hosts": sorted(h["ip"] for h in g["hosts"])} for g in groups]


@router.get("/services")
def grouped_services(db: Session = Depends(get_db), user: User = Depends(require_permission("inventory.view"))):
    rows = (db.query(Port.service_name, func.count(Port.id).label("count"))
            .filter(Port.service_name.isnot(None), Port.state == "open")
            .group_by(Port.service_name).order_by(func.count(Port.id).desc()).all())
    return [{"service": s or "unknown", "count": c} for s, c in rows]


@router.get("/services/export")
def export_services(search: str | None = Query(None, description="Only services whose name contains this (case-insensitive)"),
                    db: Session = Depends(get_db), user: User = Depends(require_permission("inventory.view"))):
    """Export the Service Discovery list as CSV — service + host count
    (1.10.6). The page's search box filters client-side by substring,
    so the endpoint takes the same substring and applies it
    server-side; every matching service is in the file, most hosts
    first. Host-level detail for one service is the Port Explorer
    export with ?service=<name>&state=open."""
    q = (db.query(Port.service_name, func.count(Port.id).label("count"))
         .filter(Port.service_name.isnot(None), Port.state == "open"))
    if search and search.strip():
        q = q.filter(Port.service_name.ilike(f"%{search.strip()}%"))
    rows = q.group_by(Port.service_name).order_by(func.count(Port.id).desc()).all()
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=["service", "hosts"])
    writer.writeheader()
    for s, c in rows:
        writer.writerow({"service": s or "unknown", "hosts": c})
    return Response(content=buf.getvalue(), media_type="text/csv",
                    headers={"Content-Disposition":
                             f"attachment; filename=mosnic-services-{date.today().isoformat()}.csv"})
