from datetime import date, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from sqlalchemy import func
from sqlalchemy.orm import Session
import csv
import io
import uuid

import ipaddress

from ...database import get_db
from ...permissions import refresh_role_permissions, require_permission
from ...models import (AssetClass, ConfigDriftFinding, Device, DeviceHistory, DeviceInterface, DeviceNeighbour,
                       DeviceRoute, DeviceTag, DeviceVlan, DiscoveryChange, MetasploitSession, Port,
                       PostureHistory, Tag, User, VulnerabilityFinding)
from ...schemas import (BulkActionIn, BulkClassifyIn, BulkIdsIn, DeviceOut, DevicePatch,
                        DevicePurgeIn, PortOut)
from ...services.audit import write_audit
from ...services.bulk import (BULK_MAX, describe_filter, describe_ids,
                              require_superadmin, resolve_bulk_action)
from ...services.classification import (resolve_asset_class, set_device_tags,
                                        tag_names_for_devices)
from ...services.device_type import suggestion_agrees
from ...services.inventory_grouping import GROUP_BY_KEYS, group_devices, group_devices_2level
from ...services.owner_scope import apply_owner_scope

router = APIRouter()


# --- 1.29.0 Config drift: worst-open-severity per device -----------------
_DRIFT_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_DRIFT_STATES = ("critical", "high", "medium", "low", "info", "none")
_DRIFT_STATE_LABELS = {"critical": "Critical drift", "high": "High drift", "medium": "Medium drift",
                       "low": "Low drift", "info": "Info drift", "none": "No drift"}


def _drift_worst_by_device(db: Session, user: User) -> dict:
    """{device_id: worst open drift severity} — one grouped load, not
    N+1. Owner-scoped exactly like GET /config-drift (Q11): a
    non-superadmin sees only their own findings, so their worst state
    never reflects nightly findings they cannot see. `user` is
    required — a drift query without a user context fails closed
    (the caller raises) rather than leaking unscoped counts."""
    q = db.query(ConfigDriftFinding.device_id,
                 ConfigDriftFinding.severity).filter(
        ConfigDriftFinding.status == "open",
        ConfigDriftFinding.device_id.isnot(None))
    q = apply_owner_scope(q, ConfigDriftFinding, db, user)
    worst: dict = {}
    for device_id, severity in q.all():
        cur = worst.get(device_id)
        if cur is None or _DRIFT_SEVERITY_RANK.get(severity, 99) < _DRIFT_SEVERITY_RANK.get(cur, 99):
            worst[device_id] = severity
    return worst


def _apply_drift_state_filter(q, db: Session, user: User, drift_state: str):
    """GET /devices ?drift_state= — worst open drift severity, or
    "none" for devices with no open drift finding (owner-scoped)."""
    if drift_state not in _DRIFT_STATES:
        raise ValueError(f"drift_state must be one of: {', '.join(_DRIFT_STATES)}")
    worst = _drift_worst_by_device(db, user)
    if drift_state == "none":
        return q if not worst else q.filter(~Device.id.in_(list(worst.keys())))
    ids = [did for did, s in worst.items() if s == drift_state]
    return q.filter(Device.id.in_(ids))


# --- 1.30.0 audit G1: patch state, same computed-view shape as drift --
from ...services.patch import PATCH_STATES as _PATCH_STATES
_PATCH_STATE_LABELS = {"vulnerable-kev": "Vulnerable (known exploited)",
                       "vulnerable": "Vulnerable",
                       "ok": "No known vulnerabilities",
                       "unknown": "Unknown",
                       "not-covered": "Not covered"}


def _patch_states_by_device(db: Session, devices=None) -> dict:
    """{str(device_id): patch state} — one bulk compute over the
    given devices (all devices when None, archived included: the
    archived tab filters by patch state too). allow_fetch=False, so
    the bulk path never blocks on NVD; the nightly refresh warms the
    cache. Same computed-view join shape as drift's
    _drift_worst_by_device: the state is computed, not stored, so a
    filter/grouping always reflects the current judgement."""
    from ...services.patch import compute_patch_states
    if devices is None:
        devices = db.query(Device).all()
    states = compute_patch_states(db, devices=list(devices), allow_fetch=False)
    return {did: info.get("state") for did, info in states.items()}


def _apply_patch_state_filter(q, db: Session, patch_state: str,
                              patch_states: dict | None = None):
    """GET /devices ?patch_state= — worst patch state for the device.
    `patch_states` is the precomputed map when the caller already
    has it (list/groups compute it once per request); otherwise it
    is computed here."""
    if patch_state not in _PATCH_STATES:
        raise ValueError(f"patch_state must be one of: {', '.join(_PATCH_STATES)}")
    states = patch_states if patch_states is not None else _patch_states_by_device(db)
    ids = [uuid.UUID(did) for did, s in states.items() if s == patch_state]
    return q.filter(Device.id.in_(ids))


def _open_port_counts(db: Session, device_ids=None) -> dict:
    """{device_id: count of currently-open ports} — one aggregate
    query, not N+1 per device. 1.35.3: scoped to the page's devices
    when given (was an estate-wide GROUP BY for a 50-row page)."""
    q = db.query(Port.device_id, func.count(Port.id)).filter(
        Port.state == "open")
    if device_ids is not None:
        if not device_ids:
            return {}
        q = q.filter(Port.device_id.in_(list(device_ids)))
    return dict(q.group_by(Port.device_id).all())


def _to_device_out(db: Session, devices, counts: dict | None = None,
                   patch_states: dict | None = None) -> list[DeviceOut]:
    ids = [d.id for d in devices]
    counts = counts if counts is not None else _open_port_counts(db, ids)
    # Tag names + class names in bulk (one query each, not N+1).
    tag_map = tag_names_for_devices(db, ids)
    class_ids = {d.asset_class_id for d in devices if d.asset_class_id} | \
        {d.suggested_asset_class_id for d in devices if d.suggested_asset_class_id}
    class_names = {}
    if class_ids:
        class_names = {c.id: c.name for c in
                       db.query(AssetClass).filter(AssetClass.id.in_(class_ids)).all()}
    # 1.17.12 (§6.2): latest ARP entry per IP, bulk-joined (one query
    # for the entries, one for the source names — never N+1).
    from ...services.inventory_columns import latest_arp_by_ip
    arp_map = latest_arp_by_ip(db, [d.ip for d in devices])
    out = []
    for d in devices:
        o = DeviceOut.model_validate(d)
        o.open_ports = counts.get(d.id, 0)
        # Association table is the source of truth for tags; fall back
        # to the legacy JSON column when a device has no links yet
        # (e.g. rows created before the 0023 backfill ran).
        o.tags = tag_map.get(d.id) or list(d.tags or [])
        o.asset_class = class_names.get(d.asset_class_id) if d.asset_class_id else None
        o.suggested_asset_class = (class_names.get(d.suggested_asset_class_id)
                                   if d.suggested_asset_class_id else None)
        arp = arp_map.get(d.ip)
        if arp:
            o.arp_source = arp["source"]
            o.arp_last_seen = arp["last_seen_at"]
            o.arp_interface = arp["interface"]
        # 1.30.0 audit G1: the row carries its patch state when the
        # caller supplied the computed map (list/export for
        # patch.view holders) — null otherwise, never a stale join.
        if patch_states is not None:
            o.patch_state = patch_states.get(str(d.id))
        out.append(o)
    return out


def _subnet_prefix(subnet: str) -> str:
    """SQL LIKE prefix for a subnet filter.

    Accepts an octet-aligned CIDR (/8, /16, /24, /32 — the shapes an
    inventory subnet filter actually needs), or a plain dotted prefix
    such as "192.168.1.". Anything else (e.g. a /25) raises
    ValueError with a plain message — the API turns it into a 400
    rather than silently returning a wrong superset.
    """
    s = (subnet or "").strip()
    if not s:
        raise ValueError("subnet must not be empty")
    if "/" in s:
        try:
            net = ipaddress.ip_network(s, strict=False)
        except ValueError:
            raise ValueError(f"Invalid subnet CIDR: {subnet!r}")
        if not isinstance(net, ipaddress.IPv4Network) or net.prefixlen % 8 != 0:
            raise ValueError("subnet must be an octet-aligned IPv4 CIDR (/8, /16, /24 or /32)")
        if net.prefixlen == 32:
            return str(net.network_address)  # exact IP — caller uses ==, not LIKE
        octets = net.prefixlen // 8
        return ".".join(str(net.network_address).split(".")[:octets]) + "."
    if s.endswith("."):
        parts = s.rstrip(".").split(".")
        if not all(p.isdigit() and 0 <= int(p) <= 255 for p in parts) or len(parts) > 3:
            raise ValueError(f"Invalid subnet prefix: {subnet!r}")
        return s
    # A bare IP is an exact match.
    try:
        ipaddress.ip_address(s)
    except ValueError:
        raise ValueError(f"Invalid subnet: {subnet!r} (use a /8, /16 or /24 CIDR, or a 192.168.1. prefix)")
    return s


def _apply_group_filter(q, group_by: str, group: str, db: Session | None = None,
                        user: User | None = None, patch_states: dict | None = None):
    """One group key/value against the query (A6: shared by the
    primary group filter and the subgroup filter, so a subgroup view
    shows exactly its rows)."""
    if group_by == "patch":
        # 1.30.0 audit G1: group value is a patch state
        # ("vulnerable-kev" | "vulnerable" | "ok" | "unknown" |
        # "not-covered"). Computed view, like drift — no device
        # column holds it. `patch_states` is the precomputed map
        # when the caller already has it.
        if group not in _PATCH_STATES:
            raise ValueError(f"Unknown patch group: {group!r} (expected one of {', '.join(_PATCH_STATES)})")
        states = patch_states if patch_states is not None else _patch_states_by_device(db)
        return q.filter(Device.id.in_(
            [uuid.UUID(did) for did, s in states.items() if s == group]))
    if group_by == "drift":
        # 1.29.0 Config drift: group value is a worst-severity key
        # ("critical" | ... | "info") or "none". Owner-scoped — a
        # bulk/list filter by drift group needs the caller's user,
        # so without one this fails closed (400), never unscoped.
        if user is None:
            raise ValueError("drift grouping needs a signed-in user")
        if group not in _DRIFT_STATES:
            raise ValueError(f"Unknown drift group: {group!r} (expected one of {', '.join(_DRIFT_STATES)})")
        worst = _drift_worst_by_device(db, user)
        if group == "none":
            return q if not worst else q.filter(~Device.id.in_(list(worst.keys())))
        return q.filter(Device.id.in_([did for did, s in worst.items() if s == group]))
    if group_by == "subnet":
        prefix = _subnet_prefix(group)
        return q.filter(Device.ip.like(f"{prefix}%")) if prefix.endswith(".") else q.filter(Device.ip == prefix)
    if group_by == "type":
        return q.filter(Device.device_type == group) if group != "Unclassified" else q.filter((Device.device_type.is_(None)) | (Device.device_type == ""))
    if group_by == "vendor":
        return q.filter(Device.mac_vendor == group) if group != "Unknown" else q.filter((Device.mac_vendor.is_(None)) | (Device.mac_vendor == ""))
    if group_by == "os":
        return q.filter(Device.os_name == group) if group != "Unknown" else q.filter((Device.os_name.is_(None)) | (Device.os_name == ""))
    if group_by == "status":
        return q.filter(Device.status == group)
    if group_by == "trusted":
        return q.filter(Device.trusted == True) if group == "Trusted" else q.filter(Device.trusted == False)  # noqa: E712
    if group_by == "class":
        # A10: group value is a class NAME ('Unclassified' = no class
        # set). An unknown name is a 400, like the other group filters.
        if group == "Unclassified":
            return q.filter(Device.asset_class_id.is_(None))
        try:
            cls = resolve_asset_class(db, group)
        except ValueError as e:
            raise ValueError(str(e))
        return q.filter(Device.asset_class_id == cls.id)
    if group_by == "tag":
        # A10: devices carrying this tag ('Untagged' = no tags at all).
        if group == "Untagged":
            return q.filter(~Device.id.in_(
                db.query(DeviceTag.device_id).distinct()))
        return q.filter(Device.id.in_(
            db.query(DeviceTag.device_id).join(Tag, Tag.id == DeviceTag.tag_id)
            .filter(Tag.name.ilike(group))))
    raise ValueError(f"Unknown group_by: {group_by!r}")


def _apply_filters(q, search=None, status=None, os_name=None, trusted=None,
                   vendor=None, subnet=None, group_by=None, group=None,
                   device_type=None, subgroup_by=None, subgroup=None,
                   asset_class=None, tag=None, db: Session | None = None,
                   user: User | None = None, patch_states: dict | None = None):
    """Shared filter set for GET /devices and GET /devices/groups, so
    the group counts always describe exactly the rows the list would
    show. `group_by` + `group` is the server-side group filter the
    Inventory page sends when the user opens one group; `subgroup_by`
    + `subgroup` narrows it to one subgroup (A6 two-level tree).
    asset_class (name or id; 'Unclassified' = no class) and tag
    (name, case-insensitive) are the A10 classification filters."""
    if search:
        like = f"%{search}%"
        q = q.filter((Device.ip.like(like)) | (Device.hostname.like(like)) | (Device.mac_address.like(like)))
    if status:
        q = q.filter(Device.status == status)
    if os_name:
        q = q.filter(Device.os_name.like(f"%{os_name}%"))
    if trusted is not None:
        q = q.filter(Device.trusted == trusted)
    if vendor:
        q = q.filter(Device.mac_vendor.like(f"%{vendor}%"))
    if device_type:
        q = q.filter(Device.device_type == device_type) if device_type != "Unclassified" else q.filter((Device.device_type.is_(None)) | (Device.device_type == ""))
    if asset_class:
        if asset_class == "Unclassified":
            q = q.filter(Device.asset_class_id.is_(None))
        else:
            try:
                cls = resolve_asset_class(db, asset_class)
            except ValueError as e:
                raise ValueError(str(e))
            q = q.filter(Device.asset_class_id == cls.id)
    if tag:
        q = q.filter(Device.id.in_(
            db.query(DeviceTag.device_id).join(Tag, Tag.id == DeviceTag.tag_id)
            .filter(Tag.name.ilike(tag.strip()))))
    if subnet:
        prefix = _subnet_prefix(subnet)
        q = q.filter(Device.ip.like(f"{prefix}%")) if prefix.endswith(".") else q.filter(Device.ip == prefix)
    if group_by and group:
        q = _apply_group_filter(q, group_by, group, db, user, patch_states)
    if subgroup_by and subgroup:
        q = _apply_group_filter(q, subgroup_by, subgroup, db, user, patch_states)
    return q


_SORT_COLUMNS = {"last_seen": Device.last_seen, "first_seen": Device.first_seen,
                 "ip": Device.ip, "hostname": Device.hostname,
                 "os_name": Device.os_name, "status": Device.status,
                 "mac_vendor": Device.mac_vendor}


@router.get("/devices", response_model=list[DeviceOut])
def list_devices(response: Response, search: str | None = None, status: str | None = None,
                 os_name: str | None = None, sort: str = "last_seen",
                 order: str | None = Query(None, description="asc|desc — default desc for dates, asc otherwise"),
                 vendor: str | None = Query(None, description="Filter by MAC vendor (substring match)"),
                 subnet: str | None = Query(None, description="Filter by subnet: /8, /16 or /24 CIDR, or a 192.168.1. prefix"),
                 group_by: str | None = Query(None, description="Group filter key: subnet|type|vendor|os|status|trusted|class|tag|drift|patch (with `group`)"),
                 group: str | None = Query(None, description="Group value to show, with `group_by`"),
                 subgroup_by: str | None = Query(None, description="Subgroup filter key (with `subgroup`); must differ from group_by"),
                 subgroup: str | None = Query(None, description="Subgroup value to show, with `subgroup_by`"),
                 device_type: str | None = Query(None, description="Filter by device type (exact; 'Unclassified' = no type set)"),
                 asset_class: str | None = Query(None, description="Filter by asset class: name, id, or 'Unclassified' (no class set)"),
                 tag: str | None = Query(None, description="Filter by tag name (case-insensitive)"),
                 trusted: bool | None = Query(None, description="Filter by trust: true = trusted only, false = unknown (untrusted) only"),
                 drift_state: str | None = Query(None, description="1.29.0: filter by worst open config-drift severity: critical|high|medium|low|info|none"),
                 patch_state: str | None = Query(None, description="1.30.0: filter by worst patch state: vulnerable-kev|vulnerable|ok|unknown|not-covered"),
                 archived: bool = Query(False, description="True lists only archived devices; default lists only non-archived"),
                 from_: str | None = Query(None, alias="from", description="Only devices first seen at or after this ISO 8601 UTC time"),
                 to: str | None = Query(None, description="Only devices first seen before this ISO 8601 UTC time"),
                 skip: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=500),
                 db: Session = Depends(get_db), user: User = Depends(require_permission("inventory.view"))):
    if group_by is not None and group_by not in GROUP_BY_KEYS:
        raise HTTPException(status_code=400, detail=f"group_by must be one of: {', '.join(GROUP_BY_KEYS)}")
    if (group_by is None) != (group is None):
        raise HTTPException(status_code=400, detail="group_by and group must be sent together")
    if subgroup_by is not None and subgroup_by not in GROUP_BY_KEYS:
        raise HTTPException(status_code=400, detail=f"subgroup_by must be one of: {', '.join(GROUP_BY_KEYS)}")
    if (subgroup_by is None) != (subgroup is None):
        raise HTTPException(status_code=400, detail="subgroup_by and subgroup must be sent together")
    if subgroup_by is not None and subgroup_by == group_by:
        raise HTTPException(status_code=400, detail="subgroup_by must differ from group_by")
    if subgroup_by is not None and group_by is None:
        raise HTTPException(status_code=400, detail="subgroup_by needs group_by + group first")
    if sort not in _SORT_COLUMNS:
        raise HTTPException(status_code=400, detail=f"sort must be one of: {', '.join(_SORT_COLUMNS)}")
    if order is not None and order.lower() not in ("asc", "desc"):
        raise HTTPException(status_code=400, detail="order must be 'asc' or 'desc'")
    # 1.30.0 audit G1: the patch map is computed once per request
    # when the filter or a patch grouping needs it, and reused for
    # the row states below — never recomputed per row.
    patch_states = None
    if patch_state is not None or group_by == "patch" or subgroup_by == "patch":
        patch_states = _patch_states_by_device(db)
    try:
        q = _apply_filters(db.query(Device).filter(Device.archived == archived),
                           search, status, os_name, trusted, vendor, subnet, group_by, group,
                           device_type=device_type, subgroup_by=subgroup_by, subgroup=subgroup,
                           asset_class=asset_class, tag=tag, db=db, user=user,
                           patch_states=patch_states)
        if drift_state is not None:
            q = _apply_drift_state_filter(q, db, user, drift_state)
        if patch_state is not None:
            q = _apply_patch_state_filter(q, db, patch_state, patch_states)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    # Range (§6.2): GET /devices filters on first_seen.
    from ...services.dashboard_widgets import parse_range_params
    try:
        range_from, range_to = parse_range_params(from_, to)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    if range_from is not None:
        q = q.filter(Device.first_seen >= range_from)
    if range_to is not None:
        q = q.filter(Device.first_seen < range_to)
    col = _SORT_COLUMNS[sort]
    direction = order.lower() if order else ("desc" if sort in ("last_seen", "first_seen") else "asc")
    # Deterministic secondary key (device id, same direction): the
    # default sort is last_seen DESC and seeded rows — and same-scan
    # devices in real data — share one last_seen, so a bare top-N
    # heapsort with ties returned OVERLAPPING pages for different
    # OFFSETs (19/25 rows shared between pages 1 and 2, found live
    # 2026-11-28). The id tiebreaker makes every page boundary stable.
    # The groups endpoint is count-only (no ordering), so it is
    # unaffected — its totals still match the list's X-Total-Count.
    order_clause = ([col.desc(), Device.id.desc()] if direction == "desc"
                    else [col.asc(), Device.id.asc()])
    total = q.count()
    response.headers["X-Total-Count"] = str(total)
    rows = q.order_by(*order_clause).offset(skip).limit(limit).all()
    # 1.30.0 audit G1: the rows carry their patch state for
    # patch.view holders (the per-row chip + the client-side group
    # bookkeeping) — computed page-scoped when no filter/grouping
    # already computed the full-estate map above. Without patch.view
    # the rows carry null, never a wrong chip.
    if patch_states is None and "patch.view" in refresh_role_permissions(db, user):
        patch_states = _patch_states_by_device(db, devices=rows)
    return _to_device_out(db, rows, patch_states=patch_states)


@router.get("/devices/export")
def export_devices(search: str | None = None, status: str | None = None,
                   os_name: str | None = None, sort: str = "last_seen",
                   order: str | None = Query(None, description="asc|desc — default desc for dates, asc otherwise"),
                   vendor: str | None = Query(None, description="Filter by MAC vendor (substring match)"),
                   subnet: str | None = Query(None, description="Filter by subnet: /8, /16 or /24 CIDR, or a 192.168.1. prefix"),
                   group_by: str | None = Query(None, description="Group filter key: subnet|type|vendor|os|status|trusted|class|tag|drift|patch (with `group`)"),
                   group: str | None = Query(None, description="Group value to show, with `group_by`"),
                   subgroup_by: str | None = Query(None, description="Subgroup filter key (with `subgroup`); must differ from group_by"),
                   subgroup: str | None = Query(None, description="Subgroup value to show, with `subgroup_by`"),
                   device_type: str | None = Query(None, description="Filter by device type (exact; 'Unclassified' = no type set)"),
                   asset_class: str | None = Query(None, description="Filter by asset class: name, id, or 'Unclassified' (no class set)"),
                   tag: str | None = Query(None, description="Filter by tag name (case-insensitive)"),
                   trusted: bool | None = Query(None, description="Filter by trust: true = trusted only, false = unknown (untrusted) only"),
                   drift_state: str | None = Query(None, description="1.29.0: filter by worst open config-drift severity: critical|high|medium|low|info|none"),
                   patch_state: str | None = Query(None, description="1.30.0: filter by worst patch state: vulnerable-kev|vulnerable|ok|unknown|not-covered"),
                   archived: bool = Query(False, description="True exports only archived devices; default exports only non-archived"),
                   from_: str | None = Query(None, alias="from", description="Only devices first seen at or after this ISO 8601 UTC time"),
                   to: str | None = Query(None, description="Only devices first seen before this ISO 8601 UTC time"),
                   columns: str | None = Query(None, description="1.17.12 (§8): comma-separated inventory column keys, in the order they should appear in the file. Absent, the export is today's fixed set."),
                   db: Session = Depends(get_db), user: User = Depends(require_permission("inventory.view"))):
    """Export the Inventory as CSV — exactly the rows the caller's
    current filters match (1.10.6). Same filter params and validation
    as GET /devices, but NO pagination: every matching row is in the
    file, in the same order the list would show. The Inventory page's
    Export button sends the same query it lists with, minus skip/limit.
    Keep this param list in step with list_devices."""
    if group_by is not None and group_by not in GROUP_BY_KEYS:
        raise HTTPException(status_code=400, detail=f"group_by must be one of: {', '.join(GROUP_BY_KEYS)}")
    if (group_by is None) != (group is None):
        raise HTTPException(status_code=400, detail="group_by and group must be sent together")
    if subgroup_by is not None and subgroup_by not in GROUP_BY_KEYS:
        raise HTTPException(status_code=400, detail=f"subgroup_by must be one of: {', '.join(GROUP_BY_KEYS)}")
    if (subgroup_by is None) != (subgroup is None):
        raise HTTPException(status_code=400, detail="subgroup_by and subgroup must be sent together")
    if subgroup_by is not None and subgroup_by == group_by:
        raise HTTPException(status_code=400, detail="subgroup_by must differ from group_by")
    if subgroup_by is not None and group_by is None:
        raise HTTPException(status_code=400, detail="subgroup_by needs group_by + group first")
    if sort not in _SORT_COLUMNS:
        raise HTTPException(status_code=400, detail=f"sort must be one of: {', '.join(_SORT_COLUMNS)}")
    if order is not None and order.lower() not in ("asc", "desc"):
        raise HTTPException(status_code=400, detail="order must be 'asc' or 'desc'")
    # 1.30.0 audit G1: same once-per-request patch map as the list
    # endpoint, reused for the filter/grouping and the row states.
    patch_states = None
    if patch_state is not None or group_by == "patch" or subgroup_by == "patch":
        patch_states = _patch_states_by_device(db)
    try:
        q = _apply_filters(db.query(Device).filter(Device.archived == archived),
                           search, status, os_name, trusted, vendor, subnet, group_by, group,
                           device_type=device_type, subgroup_by=subgroup_by, subgroup=subgroup,
                           asset_class=asset_class, tag=tag, db=db, user=user,
                           patch_states=patch_states)
        if drift_state is not None:
            q = _apply_drift_state_filter(q, db, user, drift_state)
        if patch_state is not None:
            q = _apply_patch_state_filter(q, db, patch_state, patch_states)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    # Date filter (1.22.0): exactly as GET /devices does — the
    # docstring above promises this export keeps step with the list.
    from ...services.dashboard_widgets import parse_range_params
    try:
        range_from, range_to = parse_range_params(from_, to)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    if range_from is not None:
        q = q.filter(Device.first_seen >= range_from)
    if range_to is not None:
        q = q.filter(Device.first_seen < range_to)
    col = _SORT_COLUMNS[sort]
    direction = order.lower() if order else ("desc" if sort in ("last_seen", "first_seen") else "asc")
    order_clause = ([col.desc(), Device.id.desc()] if direction == "desc"
                    else [col.asc(), Device.id.asc()])
    # 1.17.12 (§8): an optional `columns` parameter — the visible
    # columns in order. Absent (or empty), the export is today's fixed
    # set, byte-identical. Unknown key → 400 naming it; `ip` is always
    # included first even if omitted; a column whose data permission
    # the caller lacks → 400 naming it (D10 — the export must not
    # leak counts the caller may not see).
    export_columns = _parse_export_columns(columns, refresh_role_permissions(db, user))
    rows = _to_device_out(db, q.order_by(*order_clause).all(), patch_states=patch_states)
    if export_columns is not None:
        return _export_with_columns(db, rows, export_columns,
                                    refresh_role_permissions(db, user))
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=["ip", "hostname", "mac_address", "mac_vendor",
                                             "os_name", "device_type", "asset_class",
                                             "suggested_asset_class", "tags", "status",
                                             "trusted", "open_ports", "first_seen", "last_seen"])
    writer.writeheader()
    for o in rows:
        writer.writerow({
            "ip": o.ip, "hostname": o.hostname or "", "mac_address": o.mac_address or "",
            "mac_vendor": o.mac_vendor or "", "os_name": o.os_name or "",
            "device_type": o.device_type or "", "asset_class": o.asset_class or "",
            "suggested_asset_class": o.suggested_asset_class or "",
            "tags": ";".join(o.tags or []), "status": o.status,
            "trusted": "yes" if o.trusted else "no", "open_ports": o.open_ports,
            "first_seen": o.first_seen.isoformat() if o.first_seen else "",
            "last_seen": o.last_seen.isoformat() if o.last_seen else "",
        })
    return Response(content=buf.getvalue(), media_type="text/csv",
                    headers={"Content-Disposition":
                             f"attachment; filename=mosnic-inventory-{date.today().isoformat()}.csv"})


def _parse_export_columns(columns: str | None, permissions) -> list[str] | None:
    """Parse the export `columns` parameter (§8). None = the fixed
    default set. Otherwise the requested registry keys in order,
    `ip` forced first, duplicates removed."""
    if columns is None:
        return None
    from ...services.inventory_columns import COLUMN_BY_KEY, expand_legacy_columns
    keys = [c.strip() for c in columns.split(",") if c.strip()]
    if not keys:
        return None
    expanded = expand_legacy_columns(keys)
    unknown = sorted(set(expanded) - set(COLUMN_BY_KEY))
    if unknown:
        raise HTTPException(status_code=400,
                            detail=f"Unknown column(s): {', '.join(unknown)}")
    perms = set(permissions or [])
    gated = sorted({k for k in expanded
                    if COLUMN_BY_KEY[k]["permission"] not in perms})
    if gated:
        raise HTTPException(
            status_code=400,
            detail=f"Export names column(s) you do not have permission "
                   f"to see: {', '.join(gated)} "
                   f"(requires {COLUMN_BY_KEY[gated[0]]['permission']})")
    out: list[str] = []
    for k in expanded:
        if k not in out:
            out.append(k)
    # §8: `ip` is always included first even if omitted — move it to
    # the front rather than only inserting it when absent.
    if "ip" in out:
        out.remove("ip")
    out.insert(0, "ip")
    return out


def _export_cell(key: str, o, agg: dict | None, scores: dict | None):
    """One CSV cell for a requested column (§8): values match their
    on-screen values — counts as numbers, "—" as an empty cell,
    badges as plain text, ISO timestamps."""
    if key == "ip":
        return o.ip
    if key == "hostname":
        return o.hostname or ""
    if key == "first_seen":
        return o.first_seen.isoformat() if o.first_seen else ""
    if key == "notes":
        return o.notes or ""
    if key == "os":
        return o.os_name or ""
    if key == "mac_address":
        return o.mac_address or ""
    if key == "mac_vendor":
        return o.mac_vendor or ""
    if key == "mac_source":
        return o.arp_source or ""
    if key == "arp_last_seen":
        return o.arp_last_seen.isoformat() if o.arp_last_seen else ""
    if key == "arp_interface":
        return o.arp_interface or ""
    if key == "snmp":
        return " ".join(p for p in (o.snmp_sysname, o.snmp_sysdescr) if p)
    if key == "wmi":
        return o.wmi_hostname or o.wmi_os_name or ""
    if key == "findings":
        a = (agg or {}).get(str(o.id)) or {}
        total = a.get("findings_total")
        if total is None:
            return ""
        worst = a.get("findings_worst")
        return f"{total} ({worst})" if total and worst else str(total)
    if key == "resolved_names":
        a = (agg or {}).get(str(o.id)) or {}
        return "" if a.get("resolved_names") is None else str(a["resolved_names"])
    if key == "subdomains":
        a = (agg or {}).get(str(o.id)) or {}
        return "" if a.get("subdomains") is None else str(a["subdomains"])
    if key == "score":
        return "" if scores is None or str(o.id) not in scores else str(scores[str(o.id)])
    if key == "status":
        return o.status
    if key == "trusted":
        return "Trusted" if o.trusted else "Unknown device"
    if key == "type":
        return o.device_type or ""
    if key == "class":
        return o.asset_class or ""
    if key == "tags":
        return ";".join(o.tags or [])
    if key == "open_ports":
        return o.open_ports
    if key == "last_seen":
        return o.last_seen.isoformat() if o.last_seen else ""
    return ""


def _export_with_columns(db: Session, rows, export_columns: list[str],
                         permissions):
    """Export every matching row with exactly the requested columns
    in order (§8). Aggregates are computed in bulk for the exported
    set (same queries as §6.2, without the 100-id cap); scores reuse
    the live posture computation behind GET /posture."""
    from ...services.inventory_columns import compute_aggregates
    agg = None
    if {"findings", "resolved_names", "subdomains"} & set(export_columns):
        agg = compute_aggregates(db, [o.id for o in rows], permissions)
    scores = None
    if "score" in export_columns:
        from .posture import _device_scores
        scores = {d["device_id"]: d["score"] for d in _device_scores(db)}
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=export_columns)
    writer.writeheader()
    for o in rows:
        writer.writerow({k: _export_cell(k, o, agg, scores) for k in export_columns})
    return Response(content=buf.getvalue(), media_type="text/csv",
                    headers={"Content-Disposition":
                             f"attachment; filename=mosnic-inventory-{date.today().isoformat()}.csv"})


@router.get("/devices/aggregates")
def device_aggregates(ids: str = Query(..., description="Comma-separated device UUIDs, at most 100"),
                      db: Session = Depends(get_db),
                      user: User = Depends(require_permission("inventory.view"))):
    """Batched per-device aggregates for the Inventory columns
    (1.17.12, §6.2): one object per requested device id —
    {device_id, findings_total, findings_worst, resolved_names,
    subdomains}. One bulk query per aggregate, never N+1. A field is
    null when the caller may not see it (D10 — the frontend renders
    "—" for null and "0" for a real zero). At most 100 ids per call
    (the page size); more is a 400."""
    raw = [s.strip() for s in (ids or "").split(",") if s.strip()]
    if not raw:
        raise HTTPException(status_code=400, detail="ids must list at least one device id")
    if len(raw) > 100:
        raise HTTPException(status_code=400,
                            detail="at most 100 device ids per call")
    try:
        parsed = [uuid.UUID(s) for s in raw]
    except ValueError:
        raise HTTPException(status_code=400, detail="ids must be device UUIDs")
    from ...services.inventory_columns import compute_aggregates
    perms = refresh_role_permissions(db, user)
    agg = compute_aggregates(db, parsed, perms)
    return [{"device_id": str(i), **agg[str(i)]} for i in parsed]


@router.get("/devices/groups")
def device_groups(search: str | None = None, status: str | None = None,
                  os_name: str | None = None,
                  vendor: str | None = None, subnet: str | None = None,
                  trusted: bool | None = Query(None),
                  device_type: str | None = Query(None),
                  asset_class: str | None = Query(None, description="Filter by asset class (name, id or 'Unclassified')"),
                  tag: str | None = Query(None, description="Filter by tag name"),
                  archived: bool = Query(False),
                  drift_state: str | None = Query(None, description="1.29.0: filter by worst open config-drift severity: critical|high|medium|low|info|none"),
                  patch_state: str | None = Query(None, description="1.30.0: filter by worst patch state: vulnerable-kev|vulnerable|ok|unknown|not-covered"),
                  group_by: str = Query(..., description="subnet|type|vendor|os|status|trusted|class|tag|drift|patch"),
                  subgroup_by: str | None = Query(None, description="Optional second-level key (must differ from group_by); adds a `subgroups` list per group"),
                  db: Session = Depends(get_db), user: User = Depends(require_permission("inventory.view"))):
    """Group counts for the Inventory grouped view, under the same
    filters as GET /devices (search/status/os/vendor/subnet/trusted/
    device_type/archived/drift_state). Two-level grouping (A6): with
    `subgroup_by`, every group carries `subgroups` [{key, label,
    count}] whose counts sum to the group's count, and the groups'
    counts sum to `total` — the reconciliation the UI displays.
    NOTE: this route must stay above /devices/{device_id} — otherwise
    "groups" is parsed as a device UUID."""
    if group_by not in GROUP_BY_KEYS:
        raise HTTPException(status_code=400, detail=f"group_by must be one of: {', '.join(GROUP_BY_KEYS)}")
    if subgroup_by is not None and (subgroup_by not in GROUP_BY_KEYS or subgroup_by == group_by):
        raise HTTPException(status_code=400, detail="subgroup_by must be a group key different from group_by")
    # 1.30.0 audit G1: the patch map is computed once per request
    # when the filter or a patch grouping needs it, and reused by
    # the filter, the group branches and the subgroup dicts below.
    patch_states = None
    if patch_state is not None or group_by == "patch" or subgroup_by == "patch":
        patch_states = _patch_states_by_device(db)
    try:
        q = _apply_filters(db.query(Device).filter(Device.archived == archived),
                           search, status, os_name, trusted, vendor, subnet,
                           device_type=device_type, asset_class=asset_class, tag=tag, db=db, user=user,
                           patch_states=patch_states)
        if drift_state is not None:
            q = _apply_drift_state_filter(q, db, user, drift_state)
        if patch_state is not None:
            q = _apply_patch_state_filter(q, db, patch_state, patch_states)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    if subgroup_by:
        # Narrow-column fetch, grouped in Python via the shared
        # inventory_grouping logic (subnet is not a SQL GROUP BY on
        # this schema, so one uniform path covers all key pairs).
        rows = q.with_entities(Device.id, Device.ip, Device.device_type, Device.mac_vendor,
                               Device.os_name, Device.status, Device.trusted,
                               Device.asset_class_id).all()
        class_names = {c.id: c.name for c in db.query(AssetClass).all()}
        tag_map = tag_names_for_devices(db, [r[0] for r in rows])
        worst = _drift_worst_by_device(db, user) if "drift" in (group_by, subgroup_by) else {}
        patch = patch_states if patch_states is not None else (
            _patch_states_by_device(db) if "patch" in (group_by, subgroup_by) else {})
        dicts = [{"ip": ip, "device_type": dt, "mac_vendor": mv, "os_name": osn,
                  "status": st, "trusted": tr, "asset_class": class_names.get(cid),
                  "tags": tag_map.get(did, []),
                  "drift_state": worst.get(did),
                  "patch_state": patch.get(str(did))}
                 for did, ip, dt, mv, osn, st, tr, cid in rows]
        groups = group_devices_2level(dicts, group_by, subgroup_by)
        if "drift" in (group_by, subgroup_by):
            # group_devices_2level returns key == label; drift keys
            # ("critical" / "none") need their display labels.
            for g in groups:
                if group_by == "drift":
                    g["label"] = _DRIFT_STATE_LABELS.get(g["key"], g["label"])
                for sg in g.get("subgroups", []):
                    if subgroup_by == "drift":
                        sg["label"] = _DRIFT_STATE_LABELS.get(sg["key"], sg["label"])
        if "patch" in (group_by, subgroup_by):
            # Same shape as drift above: patch keys are state values
            # ("vulnerable" / "unknown" …) and need display labels.
            for g in groups:
                if group_by == "patch":
                    g["label"] = _PATCH_STATE_LABELS.get(g["key"], g["label"])
                for sg in g.get("subgroups", []):
                    if subgroup_by == "patch":
                        sg["label"] = _PATCH_STATE_LABELS.get(sg["key"], sg["label"])
        return {"group_by": group_by, "subgroup_by": subgroup_by, "groups": groups,
                "total": len(dicts)}
    if group_by == "patch":
        # 1.30.0 audit G1: patch groups come from the bulk-computed
        # state map, not a device column — same source as the list
        # filter and the drift branch above.
        ids = [r[0] for r in q.with_entities(Device.id).all()]
        states = patch_states if patch_states is not None else _patch_states_by_device(db)
        groups = group_devices([{"patch_state": states.get(str(i))} for i in ids], "patch")
        groups = [{"key": g["key"], "label": _PATCH_STATE_LABELS[g["key"]],
                   "count": g["count"]} for g in groups]
        return {"group_by": group_by, "groups": groups, "total": len(ids)}
    if group_by == "drift":
        # 1.29.0: drift groups come from the owner-scoped worst-severity
        # map, not a device column — same source as the list filter.
        ids = [r[0] for r in q.with_entities(Device.id).all()]
        worst = _drift_worst_by_device(db, user)
        groups = group_devices([{"drift_state": worst.get(i)} for i in ids], "drift")
        groups = [{"key": g["key"], "label": _DRIFT_STATE_LABELS[g["key"]],
                   "count": g["count"]} for g in groups]
        return {"group_by": group_by, "groups": groups, "total": len(ids)}
    if group_by == "subnet":
        ips = [r[0] for r in q.with_entities(Device.ip).all()]
        groups = group_devices([{"ip": ip} for ip in ips], "subnet")
        return {"group_by": group_by, "groups": groups, "total": len(ips)}
    if group_by == "class":
        rows = (q.outerjoin(AssetClass, AssetClass.id == Device.asset_class_id)
                .with_entities(AssetClass.name, func.count(Device.id))
                .group_by(AssetClass.name).all())
        groups = [{"key": (v if v else "Unclassified"), "label": (v if v else "Unclassified"),
                   "count": c} for v, c in rows]
        groups.sort(key=lambda g: (-g["count"], g["label"]))
        return {"group_by": group_by, "groups": groups, "total": sum(g["count"] for g in groups)}
    if group_by == "tag":
        # One device, one tag group (its first tag alphabetically) —
        # see inventory_grouping.group_key("tag"): the groups sum to
        # the device total. Per-tag totals (every device carrying the
        # tag) are on GET /tags instead.
        ids = [r[0] for r in q.with_entities(Device.id).all()]
        tag_map = tag_names_for_devices(db, ids)
        dicts = [{"tags": tag_map.get(i, [])} for i in ids]
        groups = group_devices(dicts, "tag")
        return {"group_by": group_by, "groups": groups, "total": len(ids)}
    col = {"type": Device.device_type, "vendor": Device.mac_vendor, "os": Device.os_name,
           "status": Device.status, "trusted": Device.trusted}[group_by]
    rows = q.with_entities(col, func.count(Device.id)).group_by(col).all()
    if group_by == "type":
        groups = [{"key": (v if v else "Unclassified"), "label": (v if v else "Unclassified"),
                   "count": c} for v, c in rows]
    elif group_by == "trusted":
        groups = [{"key": ("Trusted" if v else "Unknown device"),
                   "label": ("Trusted" if v else "Unknown device"), "count": c} for v, c in rows]
    else:
        groups = [{"key": (v if v else "Unknown" if group_by != "status" else "unknown"),
                   "label": (v if v else "Unknown" if group_by != "status" else "unknown"),
                   "count": c} for v, c in rows]
    groups.sort(key=lambda g: (-g["count"], g["label"]))
    return {"group_by": group_by, "groups": groups, "total": sum(g["count"] for g in groups)}


def _ip(request: Request) -> str | None:
    return request.client.host if request.client else None


def _unlink_device_rows(db: Session, device_id: uuid.UUID) -> None:
    """Findings are kept when their device is removed — only the link is
    cleared (same for Metasploit sessions and posture-history rows,
    whose device_id is nullable). Ports + history go with the device
    via the ORM cascade. (PostureHistory was missing here: any device
    with a recorded score 500'd on delete — found live 2026-11-28
    while cleaning up test devices.)"""
    db.query(VulnerabilityFinding).filter(
        VulnerabilityFinding.device_id == device_id).update(
        {VulnerabilityFinding.device_id: None}, synchronize_session=False)
    db.query(MetasploitSession).filter(
        MetasploitSession.device_id == device_id).update(
        {MetasploitSession.device_id: None}, synchronize_session=False)
    db.query(PostureHistory).filter(
        PostureHistory.device_id == device_id).update(
        {PostureHistory.device_id: None}, synchronize_session=False)


# --- Lifecycle: bulk + purge BEFORE the /{device_id} routes (see scans.py). ---

@router.post("/devices/backfill-vendors")
def backfill_vendors(request: Request, db: Session = Depends(get_db),
                     user: User = Depends(require_permission("inventory.edit"))):
    """One-off MAC -> manufacturer backfill (A3, Round 2).

    Fills ``mac_vendor`` from the bundled IEEE OUI list for every
    device that HAS a MAC address but no vendor yet. Devices with no
    MAC, devices that already have a vendor, and MACs whose OUI is not
    in the bundled file (unknown/random/locally-administered) are left
    untouched and counted, never overwritten and never deleted. The
    optional online fallback is NOT used here (offline bundled data
    only) — pass ``?online=true`` only from a deliberate manual run.
    Safe to re-run: it is a no-op once every known MAC has a vendor.
    """
    from ...services.oui import lookup_vendor, oui_stats
    online = (request.query_params.get("online") or "").lower() in ("1", "true", "yes")
    devices = db.query(Device).filter(Device.mac_address.isnot(None)).all()
    updated, already, unknown, no_mac = [], 0, 0, 0
    for d in devices:
        if d.mac_vendor:
            already += 1
            continue
        vendor = lookup_vendor(d.mac_address, allow_online=online)
        if vendor:
            d.mac_vendor = vendor
            updated.append(str(d.id))
        else:
            unknown += 1
    db.commit()
    write_audit(db, action="devices_vendors_backfilled", component="devices",
                description=f"Backfilled vendors for {len(updated)} device(s) "
                            f"({already} already had one, {unknown} unknown OUI)",
                user=user, ip_address=_ip(request))
    stats = oui_stats()
    return {"updated": len(updated), "updated_ids": updated, "already_had_vendor": already,
            "unknown_oui": unknown, "oui_prefixes": stats.get("count"),
            "oui_generated_at": stats.get("generated_at")}


@router.post("/devices/bulk-trust")
def bulk_trust_devices(payload: BulkIdsIn, request: Request, db: Session = Depends(get_db),
                       user: User = Depends(require_permission("inventory.edit"))):
    """Mark several devices trusted at once (rogue alerts, Alembic
    0011, WS-A). Unknown ids go in `skipped`; the batch never fails
    as a whole."""
    done, skipped = [], []
    for did in payload.ids:
        d = db.query(Device).filter(Device.id == did).first()
        if not d:
            skipped.append({"id": str(did), "reason": "not found"})
            continue
        d.trusted = True
        done.append(str(did))
    db.commit()
    write_audit(db, action="devices_bulk_trusted", component="devices",
                description=f"Bulk-trusted {len(done)} device(s): {', '.join(done)}"
                            + (f" (skipped {len(skipped)})" if skipped else ""),
                user=user, ip_address=_ip(request))
    return {"trusted": len(done), "ids": done, "skipped": skipped}


@router.post("/devices/bulk-classify")
def bulk_classify_devices(payload: BulkClassifyIn, request: Request, db: Session = Depends(get_db),
                          user: User = Depends(require_permission("inventory.edit"))):
    """Bulk edit class/tags for selected devices (A10). The selection
    state comes from the Inventory page — this endpoint only applies
    the change to the given ids (capped at BULK_MAX, like A1's bulk
    actions). Setting a class marks it 'manual' for every device;
    clearing it removes the class and its source. Tags: set_tags
    replaces all tags; add_tags / remove_tags adjust them (both given
    together is a 400). Unknown ids go in `skipped`; the batch never
    fails as a whole."""
    if len(payload.ids) > BULK_MAX:
        raise HTTPException(
            status_code=400,
            detail=f"Bulk classify is capped at {BULK_MAX} devices per call")
    if payload.set_tags is not None and (payload.add_tags or payload.remove_tags):
        raise HTTPException(
            status_code=400,
            detail="Use set_tags alone, or add_tags/remove_tags — not both")
    cls = None
    if payload.clear_asset_class:
        pass
    elif payload.asset_class_id is not None or payload.asset_class is not None:
        if payload.asset_class_id is not None:
            cls = db.query(AssetClass).filter(AssetClass.id == payload.asset_class_id).first()
            if cls is None:
                raise HTTPException(status_code=404, detail="Asset class not found")
        else:
            try:
                cls = resolve_asset_class(db, payload.asset_class)
            except ValueError as e:
                raise HTTPException(status_code=404, detail=str(e))
    done, skipped = [], []
    for did in payload.ids:
        d = db.query(Device).filter(Device.id == did).first()
        if not d:
            skipped.append({"id": str(did), "reason": "not found"})
            continue
        if payload.clear_asset_class:
            d.asset_class_id = None
            d.classification_source = None
            d.classification_confidence = None
            d.classified_at = None
        elif cls is not None:
            d.asset_class_id = cls.id
            d.classification_source = "manual"
            d.classification_confidence = None
            d.classified_at = datetime.utcnow()
            d.suggested_asset_class_id = None
            d.suggested_confidence = None
            d.suggested_at = None
        if payload.set_tags is not None:
            set_device_tags(db, d, payload.set_tags)
        elif payload.add_tags or payload.remove_tags:
            current = tag_names_for_devices(db, [d.id]).get(d.id, [])
            final = list(current)
            for name in payload.add_tags or []:
                name = (name or "").strip()
                if name and name.lower() not in {c.lower() for c in final}:
                    final.append(name)
            drop = {(name or "").strip().lower() for name in payload.remove_tags or []}
            final = [c for c in final if c.lower() not in drop]
            set_device_tags(db, d, final)
        done.append(str(did))
    db.commit()
    write_audit(db, action="devices_bulk_classified", component="devices",
                description=(f"Bulk-classified {len(done)} device(s)"
                             + (f" class={cls.name!r}" if cls is not None else "")
                             + (" class cleared" if payload.clear_asset_class else "")
                             + (f" (skipped {len(skipped)})" if skipped else "")),
                user=user, ip_address=_ip(request))
    return {"classified": len(done), "ids": done, "skipped": skipped}


# Bulk archive/delete by filter (Round 2, workstream A1): the filter
# keys are exactly the GET /devices list params (minus sort/pagination).
_DEVICE_FILTER_KEYS = {"search", "status", "os_name", "trusted", "vendor",
                       "subnet", "group_by", "group", "archived"}


def _filter_devices_query(db: Session, filt: dict, user: User | None = None):
    """Apply a bulk filter dict to the devices query, with the same
    validation as GET /devices (bad subnet / group_by -> 400). The
    archived flag defaults to False, matching the list endpoint.
    `user` is threaded through for the drift group filter (owner-
    scoped); a drift group without one fails closed in
    _apply_group_filter."""
    archived = filt.get("archived", False)
    if not isinstance(archived, bool):
        raise HTTPException(status_code=400, detail="filter.archived must be true or false")
    trusted = filt.get("trusted")
    if trusted is not None and not isinstance(trusted, bool):
        raise HTTPException(status_code=400, detail="filter.trusted must be true or false")
    group_by, group = filt.get("group_by"), filt.get("group")
    if group_by is not None and group_by not in GROUP_BY_KEYS:
        raise HTTPException(status_code=400, detail=f"filter.group_by must be one of: {', '.join(GROUP_BY_KEYS)}")
    if (group_by is None) != (group is None):
        raise HTTPException(status_code=400, detail="filter.group_by and filter.group must be sent together")
    try:
        return _apply_filters(db.query(Device).filter(Device.archived == archived),
                              filt.get("search"), filt.get("status"), filt.get("os_name"),
                              trusted, filt.get("vendor"), filt.get("subnet"), group_by, group,
                              db=db, user=user)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.get("/devices/suggestions/review")
def review_suggestions(db: Session = Depends(get_db),
                       user: User = Depends(require_permission("inventory.view"))):
    """Review list for the auto-classifier's suggestions (1.10.5).

    Every still-unclassified device that has a suggested class, with
    the derived device_type alongside it and an `agrees` flag from
    the agree-rule (services/device_type.suggestion_agrees): the
    suggestion may only be applied where the two independent
    signals agree. The Inventory page shows this list first so the
    user can review and uncheck items, then applies the chosen ones
    through the existing POST /devices/bulk-classify endpoint
    (grouped by class). Nothing here applies anything.
    """
    rows = (db.query(Device)
            .filter(Device.suggested_asset_class_id.isnot(None),
                    Device.asset_class_id.is_(None))
            .order_by(Device.ip).all())
    class_ids = {d.suggested_asset_class_id for d in rows}
    class_names = {c.id: c.name for c in
                   db.query(AssetClass)
                   .filter(AssetClass.id.in_(class_ids)).all()} if class_ids else {}
    return [{
        "device_id": str(d.id),
        "ip": d.ip,
        "hostname": d.hostname,
        "device_type": d.device_type,
        "suggested_asset_class": class_names.get(d.suggested_asset_class_id),
        "suggested_confidence": d.suggested_confidence,
        "agrees": suggestion_agrees(d.device_type,
                                    class_names.get(d.suggested_asset_class_id)),
    } for d in rows]


@router.post("/devices/bulk-archive")
def bulk_archive_devices(payload: BulkActionIn, request: Request, db: Session = Depends(get_db),
                         user: User = Depends(require_permission("inventory.archive"))):
    mode, ids, filt = resolve_bulk_action(payload, delete=False, allowed_filter_keys=_DEVICE_FILTER_KEYS)
    if mode == "noop":
        return {"archived": 0, "ids": [], "skipped": []}
    if mode == "filter":
        q = _filter_devices_query(db, filt, user)
        total = q.count()
        if total > BULK_MAX:
            raise HTTPException(status_code=400,
                                detail=f"Bulk operations are capped at {BULK_MAX} rows per call "
                                       f"({total} devices match this filter) — refine the filter")
        done = []
        for d in q.limit(BULK_MAX).all():
            d.archived = True
            d.archived_at = datetime.utcnow()
            done.append(str(d.id))
        db.commit()
        write_audit(db, action="devices_bulk_archived", component="devices",
                    description=f"Bulk-archived {len(done)} device(s) matching filter "
                                f"{describe_filter(filt)}",
                    user=user, ip_address=_ip(request))
        return {"archived": len(done), "ids": done, "skipped": [],
                "scope": "filter", "matched": total, "filter": filt}
    done, skipped = [], []
    for did in ids:
        d = db.query(Device).filter(Device.id == did).first()
        if not d:
            skipped.append({"id": str(did), "reason": "not found"})
            continue
        d.archived = True
        d.archived_at = datetime.utcnow()
        done.append(str(did))
    db.commit()
    write_audit(db, action="devices_bulk_archived", component="devices",
                description=f"Bulk-archived {len(done)} device(s): {describe_ids(done)}"
                            + (f" (skipped {len(skipped)})" if skipped else ""),
                user=user, ip_address=_ip(request))
    return {"archived": len(done), "ids": done, "skipped": skipped, "scope": "ids"}


@router.post("/devices/bulk-delete")
def bulk_delete_devices(payload: BulkActionIn, request: Request, db: Session = Depends(get_db),
                        user: User = Depends(require_permission("inventory.delete"))):
    # Bulk delete is superadmin-only, on top of inventory.delete.
    require_superadmin(db, user)
    mode, ids, filt = resolve_bulk_action(payload, delete=True, allowed_filter_keys=_DEVICE_FILTER_KEYS)
    if mode == "noop":
        return {"deleted": 0, "ids": [], "skipped": []}
    if mode == "filter":
        q = _filter_devices_query(db, filt, user)
        total = q.count()
        if total > BULK_MAX:
            raise HTTPException(status_code=400,
                                detail=f"Bulk operations are capped at {BULK_MAX} rows per call "
                                       f"({total} devices match this filter) — refine the filter")
        done = []
        for d in q.limit(BULK_MAX).all():
            _unlink_device_rows(db, d.id)
            db.delete(d)
            done.append(str(d.id))
        db.commit()
        write_audit(db, action="devices_bulk_deleted", component="devices",
                    description=f"Bulk-deleted {len(done)} device(s) matching filter "
                                f"{describe_filter(filt)}",
                    user=user, ip_address=_ip(request))
        return {"deleted": len(done), "ids": done, "skipped": [],
                "scope": "filter", "matched": total, "filter": filt}
    done, skipped = [], []
    for did in ids:
        d = db.query(Device).filter(Device.id == did).first()
        if not d:
            skipped.append({"id": str(did), "reason": "not found"})
            continue
        _unlink_device_rows(db, d.id)
        db.delete(d)
        done.append(str(did))
    db.commit()
    write_audit(db, action="devices_bulk_deleted", component="devices",
                description=f"Bulk-deleted {len(done)} device(s): {describe_ids(done)}"
                            + (f" (skipped {len(skipped)})" if skipped else ""),
                user=user, ip_address=_ip(request))
    return {"deleted": len(done), "ids": done, "skipped": skipped, "scope": "ids"}


@router.post("/devices/purge")
def purge_devices(payload: DevicePurgeIn, request: Request, db: Session = Depends(get_db),
                  user: User = Depends(require_permission("purge.run"))):
    """Permanently delete devices matching the filters (age is measured
    against last_seen). No filters deletes everything — the UI gates
    this with typed confirmation. Ports + history cascade; findings
    keep their rows with device_id cleared (see _unlink_device_rows)."""
    q = db.query(Device)
    if payload.archived_only:
        q = q.filter(Device.archived == True)  # noqa: E712
    if payload.older_than_days is not None:
        cutoff = datetime.utcnow() - timedelta(days=payload.older_than_days)
        q = q.filter(Device.last_seen < cutoff)
    deleted = 0
    for d in q.all():
        _unlink_device_rows(db, d.id)
        db.delete(d)
        deleted += 1
    db.commit()
    write_audit(db, action="devices_purged", component="devices",
                description=(f"Purged {deleted} device(s)"
                             f" (older_than_days={payload.older_than_days}, "
                             f"archived_only={payload.archived_only})"),
                user=user, ip_address=_ip(request))
    return {"deleted": deleted}


@router.post("/devices/{device_id}/trust", response_model=DeviceOut)
def trust_device(device_id: uuid.UUID, request: Request, db: Session = Depends(get_db),
                 user: User = Depends(require_permission("inventory.edit"))):
    """Mark a device trusted — it stops showing as an "unknown device"
    and no further rogue alert fires for it. (Alembic 0011, WS-A.)"""
    d = db.query(Device).filter(Device.id == device_id).first()
    if not d:
        raise HTTPException(status_code=404, detail="Device not found")
    d.trusted = True
    db.commit()
    db.refresh(d)
    write_audit(db, action="device_trusted", component="devices",
                description=f"Device {d.ip} ({d.id}) marked trusted", user=user, ip_address=_ip(request))
    return _to_device_out(db, [d])[0]


@router.post("/devices/{device_id}/untrust", response_model=DeviceOut)
def untrust_device(device_id: uuid.UUID, request: Request, db: Session = Depends(get_db),
                   user: User = Depends(require_permission("inventory.edit"))):
    """Mark a device untrusted again — it shows as an "unknown device"
    until re-trusted. (Alembic 0011, WS-A.)"""
    d = db.query(Device).filter(Device.id == device_id).first()
    if not d:
        raise HTTPException(status_code=404, detail="Device not found")
    d.trusted = False
    db.commit()
    db.refresh(d)
    write_audit(db, action="device_untrusted", component="devices",
                description=f"Device {d.ip} ({d.id}) marked untrusted", user=user, ip_address=_ip(request))
    return _to_device_out(db, [d])[0]


@router.post("/devices/{device_id}/archive", response_model=DeviceOut)
def archive_device(device_id: uuid.UUID, request: Request, db: Session = Depends(get_db),
                   user: User = Depends(require_permission("inventory.archive"))):
    d = db.query(Device).filter(Device.id == device_id).first()
    if not d:
        raise HTTPException(status_code=404, detail="Device not found")
    d.archived = True
    d.archived_at = datetime.utcnow()
    db.commit()
    db.refresh(d)
    write_audit(db, action="device_archived", component="devices",
                description=f"Device {d.ip} ({d.id}) archived", user=user, ip_address=_ip(request))
    return _to_device_out(db, [d])[0]


@router.post("/devices/{device_id}/restore", response_model=DeviceOut)
def restore_device(device_id: uuid.UUID, request: Request, db: Session = Depends(get_db),
                   user: User = Depends(require_permission("inventory.archive"))):
    d = db.query(Device).filter(Device.id == device_id).first()
    if not d:
        raise HTTPException(status_code=404, detail="Device not found")
    d.archived = False
    d.archived_at = None
    db.commit()
    db.refresh(d)
    write_audit(db, action="device_restored", component="devices",
                description=f"Device {d.ip} ({d.id}) restored", user=user, ip_address=_ip(request))
    return _to_device_out(db, [d])[0]


@router.delete("/devices/{device_id}")
def delete_device(device_id: uuid.UUID, request: Request, db: Session = Depends(get_db),
                  user: User = Depends(require_permission("inventory.delete"))):
    d = db.query(Device).filter(Device.id == device_id).first()
    if not d:
        raise HTTPException(status_code=404, detail="Device not found")
    _unlink_device_rows(db, d.id)
    db.delete(d)
    db.commit()
    write_audit(db, action="device_deleted", component="devices",
                description=f"Device {d.ip} ({d.id}) deleted", user=user, ip_address=_ip(request))
    return {"status": "deleted", "id": str(device_id)}


@router.get("/devices/{device_id}", response_model=DeviceOut)
def get_device(device_id: uuid.UUID, db: Session = Depends(get_db),
               user: User = Depends(require_permission("inventory.view"))):
    d = db.query(Device).filter(Device.id == device_id).first()
    if not d:
        raise HTTPException(status_code=404, detail="Device not found")
    return _to_device_out(db, [d])[0]


@router.patch("/devices/{device_id}", response_model=DeviceOut)
def patch_device(device_id: uuid.UUID, payload: DevicePatch, db: Session = Depends(get_db),
                 user: User = Depends(require_permission("inventory.edit"))):
    d = db.query(Device).filter(Device.id == device_id).first()
    if not d:
        raise HTTPException(status_code=404, detail="Device not found")
    if payload.notes is not None:
        d.notes = payload.notes
    if payload.tags is not None:
        # Tags are NAMES: replace the device's tags (creating Tag
        # rows as needed) and keep the legacy JSON column in sync.
        set_device_tags(db, d, payload.tags)
    if payload.device_type is not None:
        # A6: empty string clears the type (back to Unclassified).
        t = payload.device_type.strip()
        if len(t) > 50:
            raise HTTPException(status_code=400, detail="device_type must be at most 50 characters")
        d.device_type = t or None
    if payload.clear_asset_class:
        d.asset_class_id = None
        d.classification_source = None
        d.classification_confidence = None
        d.classified_at = None
    elif payload.asset_class_id is not None or payload.asset_class is not None:
        # Setting a class marks it 'manual': scan ingest in apply
        # mode never overrides it, and the suggestion is cleared.
        cls = None
        if payload.asset_class_id is not None:
            cls = db.query(AssetClass).filter(AssetClass.id == payload.asset_class_id).first()
            if cls is None:
                raise HTTPException(status_code=404, detail="Asset class not found")
        else:
            try:
                cls = resolve_asset_class(db, payload.asset_class)
            except ValueError as e:
                raise HTTPException(status_code=404, detail=str(e))
        d.asset_class_id = cls.id
        d.classification_source = "manual"
        d.classification_confidence = None
        d.classified_at = datetime.utcnow()
        d.suggested_asset_class_id = None
        d.suggested_confidence = None
        d.suggested_at = None
    db.commit()
    db.refresh(d)
    return _to_device_out(db, [d])[0]


@router.get("/devices/{device_id}/history")
def device_history(device_id: uuid.UUID, skip: int = Query(0, ge=0),
                   limit: int = Query(50, ge=1, le=500),
                   from_: str | None = Query(None, alias="from", description="Only history events at or after this ISO 8601 UTC time"),
                   to: str | None = Query(None, description="Only history events before this ISO 8601 UTC time"),
                   db: Session = Depends(get_db),
                   user: User = Depends(require_permission("inventory.view"))):
    d = db.query(Device).filter(Device.id == device_id).first()
    if not d:
        raise HTTPException(status_code=404, detail="Device not found")
    from ...services.dashboard_widgets import parse_range_params
    try:
        range_from, range_to = parse_range_params(from_, to)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    q = db.query(DeviceHistory).filter(DeviceHistory.device_id == device_id)
    if range_from is not None:
        q = q.filter(DeviceHistory.created_at >= range_from)
    if range_to is not None:
        q = q.filter(DeviceHistory.created_at < range_to)
    rows = (q.order_by(DeviceHistory.created_at.desc()).offset(skip).limit(limit).all())
    return [{"id": str(r.id), "event_type": r.event_type, "description": r.description,
             "old_value": r.old_value, "new_value": r.new_value,
             "created_at": r.created_at.isoformat() if r.created_at else None} for r in rows]


@router.get("/devices/{device_id}/ports", response_model=list[PortOut])
def device_ports(device_id: uuid.UUID, db: Session = Depends(get_db),
                 user: User = Depends(require_permission("inventory.view"))):
    d = db.query(Device).filter(Device.id == device_id).first()
    if not d:
        raise HTTPException(status_code=404, detail="Device not found")
    return db.query(Port).filter(Port.device_id == device_id).order_by(Port.port).all()


def _discovery_row_dict(row) -> dict:
    """One table row as plain JSON: datetimes ISO, UUIDs str, device_id implied."""
    out = {}
    for col in row.__table__.columns:
        if col.name == "device_id":
            continue
        v = getattr(row, col.name)
        if isinstance(v, datetime):
            v = v.isoformat()
        elif isinstance(v, uuid.UUID):
            v = str(v)
        out[col.name] = v
    return out


def _device_discovery_table_rows(db: Session, device: Device, tab: str) -> list[dict]:
    """Table-backed Deep Discovery tabs (1.28.3 wiring): the deep walk
    fills these tables; the endpoint used to return [] for all of them."""
    if tab == "interfaces":
        rows = (db.query(DeviceInterface)
                .filter(DeviceInterface.device_id == device.id)
                .order_by(DeviceInterface.name.asc()).all())
        return [_discovery_row_dict(r) for r in rows]
    if tab == "vlans":
        rows = (db.query(DeviceVlan)
                .filter(DeviceVlan.device_id == device.id)
                .order_by(DeviceVlan.vlan_id.asc()).all())
        return [_discovery_row_dict(r) for r in rows]
    if tab == "routes":
        rows = (db.query(DeviceRoute)
                .filter(DeviceRoute.device_id == device.id)
                .order_by(DeviceRoute.destination.asc()).all())
        return [_discovery_row_dict(r) for r in rows]
    if tab == "neighbours":
        rows = (db.query(DeviceNeighbour)
                .filter(DeviceNeighbour.device_id == device.id)
                .order_by(DeviceNeighbour.discovered_at.desc()).all())
        # Latest sighting per (protocol, neighbour) — same rule as the
        # seed-discovery neighbours endpoint.
        seen: dict = {}
        for r in rows:
            key = (r.protocol, r.neighbour_ip, r.neighbour_name, r.neighbour_port)
            if key in seen:
                continue
            seen[key] = r
        by_ip = {x.ip: x.id for x in db.query(Device).filter(Device.archived == False).all()}  # noqa: E712
        out = []
        for r in seen.values():
            row = _discovery_row_dict(r)
            row["neighbour_device_id"] = (
                str(by_ip[r.neighbour_ip])
                if r.neighbour_ip and r.neighbour_ip in by_ip else None)
            out.append(row)
        return out
    if tab == "changes":
        rows = (db.query(DiscoveryChange)
                .filter(DiscoveryChange.device_id == device.id)
                .order_by(DiscoveryChange.created_at.desc()).all())
        return [_discovery_row_dict(r) for r in rows]
    return []


@router.get("/devices/{device_id}/discovery/{tab}")
def device_discovery(device_id: uuid.UUID, tab: str,
                     db: Session = Depends(get_db),
                     user: User = Depends(require_permission("inventory.view"))):
    """Deep Discovery rows for one device, one tab (HostDetail).

    The interfaces / vlans / routes / neighbours / changes tabs read
    the device_interfaces / device_vlans / device_routes /
    device_neighbours / discovery_changes tables the deep walk fills
    (1.28.3 wiring — before that they returned []); an empty tab
    still means \"nothing collected\", never an error. The wmi and ssh tabs return the
    latest completed run's result rows for this device, same shape
    ({kind, value, source, extra, created_at}); a row's extra
    carries only the host and a credential NAME, never a secret.
    A device matches a run by the row's extra.host, else by the
    run's target (bare host, port stripped), against the device IP
    or hostname.
    """
    d = db.query(Device).filter(Device.id == device_id).first()
    if not d:
        raise HTTPException(status_code=404, detail="Device not found")
    if tab in ("interfaces", "vlans", "routes", "neighbours", "changes"):
        return _device_discovery_table_rows(db, d, tab)
    if tab not in ("wmi", "ssh"):
        return []
    try:
        from sqlalchemy import inspect as _sa_inspect
        from ...models import engine_result_model, engine_run_model
        run_model = engine_run_model(tab)
        result_model = engine_result_model(tab)
        if not _sa_inspect(db.bind).has_table(result_model.__tablename__):
            return []
    except Exception:
        return []
    hosts = {str(d.ip or "").strip().lower(),
             str(getattr(d, "hostname", None) or "").strip().lower()} - {""}

    def _bare(target) -> str:
        return (str(target or "").strip().split(":")[0].split("/")[0]
                .strip().lower())

    try:
        runs = (db.query(run_model)
                .filter(run_model.status == "completed")
                .order_by(run_model.created_at.desc()).all())
    except Exception:
        return []
    run = None
    for cand in runs:
        if _bare(cand.target) in hosts:
            run = cand
            break
    if run is None:
        return []
    rows = (db.query(result_model)
            .filter(result_model.run_id == run.id)
            .order_by(result_model.created_at.asc()).all())
    out = []
    for r in rows:
        extra = dict(r.extra or {})
        row_host = _bare(extra.get("host"))
        if row_host and row_host not in hosts:
            continue
        out.append({"kind": r.kind, "value": r.value, "source": r.source,
                    "extra": extra,
                    "created_at": r.created_at.isoformat()
                    if r.created_at else None})
    return out
