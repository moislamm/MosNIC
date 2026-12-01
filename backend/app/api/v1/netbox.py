"""NetBox browser API — GET /netbox/status, /netbox/devices,
POST /netbox/test, POST /netbox/scan-targets, POST /netbox/lookup,
GET /netbox/prefix/{id}/addresses.

Read-only against NetBox (the service only ever GETs). The API token is
never returned in any response and never logged; only the backend sends
it, server-side, to NetBox.

PER-USER (Alembic 0025): each user connects their OWN NetBox (My
settings → netbox_url / netbox_token). Every endpoint below resolves
the CALLER's effective config (own rows > system default > env), so
two users browsing NetBox can be talking to two different instances
with two different tokens. GET /netbox/status reports which one:
"source" is "mine" (own connection), "system_default" (the global
settings rows, for users who never set their own) or "none".

IPAM LOOKUP (1.11.0): one input box, shape detected server-side
(bare IP / IP with mask / CIDR / start-end range / name — see
classify_query). Lookups are reads: no lookup history, no audit row
per lookup, no caching (NetBox is the source of truth). Kill-switch:
the global `netbox_lookup_enabled` setting (default true) — when
off, the Lookup tab hides and POST /netbox/lookup returns 403.
"""
import ipaddress
import re
import time
from dataclasses import asdict

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from ...auth import get_current_user
from ...database import get_db
from ...models import Device, Setting, User
from ...permissions import require_permission
from ...services.audit import write_audit
from ...services.netbox import (
    NetBoxClient, NetBoxError, NetBoxNotConfigured, load_netbox_config,
)
from ...services.scope import estimate_hosts, validate_preview

router = APIRouter()


def _client(db: Session, user: User) -> NetBoxClient:
    cfg = load_netbox_config(db, user=user)
    try:
        return NetBoxClient(cfg)
    except NetBoxNotConfigured as e:
        raise HTTPException(status_code=400, detail=str(e))


def _netbox_error(e: NetBoxError) -> HTTPException:
    # NetBox down / bad token / bad URL: 502 (an upstream problem, not
    # a MosNIC bug), except 401/403 from NetBox which is a bad token —
    # still surfaced as 502 with a plain message, never the raw body.
    return HTTPException(status_code=502, detail=e.detail)


def _lookup_enabled(db: Session) -> bool:
    """The global kill-switch (brief §7): `netbox_lookup_enabled`,
    default true. Absent row = default — the setting only exists as
    a row once a superadmin saves it."""
    row = db.query(Setting).filter(
        Setting.key == "netbox_lookup_enabled").first()
    if row is None:
        return True
    return str(row.value or "").strip().lower() != "false"


def _require_lookup_enabled(db: Session) -> None:
    if not _lookup_enabled(db):
        raise HTTPException(
            status_code=403,
            detail="NetBox IPAM lookup is disabled — a superadmin can "
                   "turn it on in System settings → NetBox")


# --- IPAM lookup (1.11.0) ---------------------------------------------------

_IP_LIKE = re.compile(r"^[\d.]+$")


def classify_query(raw: str):
    """One input box, shape detected server-side (brief §2).

    Returns ("ip", ip) | ("ip_mask", ip, network) | ("prefix", network)
    | ("range", start, end) | ("name", query). Malformed input is a
    MosNIC 400 raised BEFORE any NetBox call — "not in NetBox" must
    never be confused with "you typed it wrong". A name is anything
    else (a hostname, a device name, a substring)."""
    q = (raw or "").strip()
    if not q:
        raise HTTPException(
            status_code=400,
            detail="Type an IP address, CIDR, range or name to look up")
    # Range: "start-end" or "start..end", both sides IPs. A hostname
    # with a hyphen ("core-switch") fails both parses and falls
    # through to a name; an IP-like left side that fails to parse as
    # a range is a 400, not a name search.
    for sep in ("..", "-"):
        if sep not in q:
            continue
        parts = q.split(sep)
        if len(parts) != 2:
            continue
        try:
            start = ipaddress.ip_address(parts[0].strip())
            end = ipaddress.ip_address(parts[1].strip())
        except ValueError:
            if _IP_LIKE.match(parts[0].strip() or ""):
                raise HTTPException(
                    status_code=400,
                    detail=f"{q!r} is not a valid range — use start-end "
                           "with two IP addresses")
            continue
        if start.version != end.version:
            raise HTTPException(
                status_code=400,
                detail="Range endpoints must be the same address family "
                       "(both IPv4 or both IPv6)")
        if end < start:
            raise HTTPException(
                status_code=400, detail="Range end must be after range start")
        return ("range", start, end)
    # CIDR / IP with mask: host bits set → an IP (plus its containing
    # prefix); host bits zero → a network.
    if "/" in q:
        try:
            iface = ipaddress.ip_interface(q)
        except ValueError:
            raise HTTPException(
                status_code=400,
                detail=f"{q!r} is not a valid IP address or CIDR")
        network = iface.network
        if iface.ip == network.network_address:
            return ("prefix", network)
        return ("ip_mask", iface.ip, network)
    # Bare IP.
    try:
        return ("ip", ipaddress.ip_address(q))
    except ValueError:
        pass
    if _IP_LIKE.match(q):
        # Digits and dots only, but not a valid IP: a typo, not a name.
        raise HTTPException(
            status_code=400, detail=f"{q!r} is not a valid IP address")
    return ("name", q)


def _normalize_hostname(name: str | None) -> str:
    """Hostname comparison form: lower-case, no trailing dot, no
    trailing corp.example suffix (the same handling the scan-by-name
    resolver already does)."""
    value = (name or "").strip().lower().rstrip(".")
    if value.endswith(".corp.example"):
        value = value[: -len(".corp.example")]
    return value


def _mosnic_match(db: Session, ip: str | None = None,
                  hostname: str | None = None) -> dict | None:
    """The MosNIC match (brief §3.1): by IP first (unique, indexed),
    then by hostname. Never by MAC — NetBox IP records do not
    reliably carry one. A hostname match whose IPs differ is labelled
    so, because hostnames can be reused."""
    if ip:
        device = db.query(Device).filter(Device.ip == ip).first()
        if device is not None:
            return {"device_id": str(device.id), "ip": device.ip,
                    "hostname": device.hostname, "matched_by": "ip",
                    "ip_mismatch": False}
    norm = _normalize_hostname(hostname)
    if norm:
        # Compare NORMALIZED on both sides: the device hostname in
        # MosNIC may carry the LAN suffix ("homeassistant.corp.example")
        # while NetBox has the bare name, or the other way round —
        # both are the same host. (The live 1.11.0 verification
        # caught this: the first version only normalized the NetBox
        # side and missed a device whose stored hostname had the
        # suffix.)
        device = db.query(Device).filter(
            or_(func.lower(Device.hostname) == norm,
                func.lower(Device.hostname) == norm + ".corp.example")).first()
        if device is not None:
            return {"device_id": str(device.id), "ip": device.ip,
                    "hostname": device.hostname, "matched_by": "hostname",
                    "ip_mismatch": bool(ip and device.ip != ip)}
    return None


def _ip_out(db: Session, ip) -> dict:
    """One IP result: the NetBox record plus its MosNIC match.
    `bare_ip` is a property on the dataclass, so asdict() drops it —
    add it explicitly: the frontend needs it for "Scan this"."""
    out = asdict(ip)
    out["bare_ip"] = ip.bare_ip
    out["mosnic_match"] = _mosnic_match(db, ip=ip.bare_ip,
                                        hostname=ip.dns_name)
    return out


def _utilisation(client: NetBoxClient, prefix) -> tuple[float | None, str, str | None]:
    """(value, source, note) for a prefix card (brief §2.2).
    Prefer NetBox's own value; a mark_utilized prefix reports 100%
    by NetBox's own rule; otherwise compute client-side — child-IP
    count ÷ total hosts for a normal prefix, child-prefix space ÷
    prefix size for a container. Returns None when it cannot be
    computed without enumerating (too many children)."""
    if prefix.utilization is not None:
        return (prefix.utilization, "netbox", None)
    if prefix.mark_utilized:
        return (100.0, "netbox", "marked utilized in NetBox")
    try:
        network = ipaddress.ip_network(prefix.prefix)
    except ValueError:
        return (None, "unavailable", None)
    # NetBox status is a display label ("Container", "Active") — compare
    # case-insensitively, not against the API value.
    if str(prefix.status or "").strip().lower() == "container":
        children = client.prefix_children(prefix.prefix, limit=200, offset=0)
        if children["count"] > 200:
            return (None, "unavailable", None)
        child_space = sum(
            ipaddress.ip_network(c.prefix).num_addresses
            for c in children["prefixes"]
            if _is_network(c.prefix))
        return (round(100.0 * child_space / network.num_addresses, 1)
                if network.num_addresses else None, "calculated", None)
    # Normal prefix: used = addresses inside it (count only, limit=1),
    # total = hosts in the prefix (network + broadcast excluded for
    # IPv4 prefixes shorter than /31).
    page = client.prefix_addresses(prefix.prefix, limit=1, offset=0)
    used = page["count"]
    if network.version == 4 and network.prefixlen <= 30:
        total = network.num_addresses - 2
    else:
        total = network.num_addresses
    if not total:
        return (None, "unavailable", None)
    return (round(100.0 * used / total, 1), "calculated", None)


def _is_network(value: str) -> bool:
    try:
        ipaddress.ip_network(value)
        return True
    except ValueError:
        return False


class NetBoxLookupIn(BaseModel):
    query: str = Field(description="One thing to look up: an IP, a CIDR, a range, or a name")
    vrf: str | None = Field(default=None, description="VRF route distinguisher — only sent when the caller picked one")
    limit: int = Field(default=50, ge=1, le=200)
    offset: int = Field(default=0, ge=0)


@router.post("/netbox/lookup")
def netbox_lookup(payload: NetBoxLookupIn,
                  db: Session = Depends(get_db),
                  user: User = Depends(require_permission("inventory.view"))):
    """IPAM lookup (brief §2–§3): classify the query server-side,
    ask NetBox the right question(s), and return the answer with a
    MosNIC match on every result. Empty results are a valid 200,
    never an error. No lookup history, no audit row per lookup, no
    caching — NetBox is the source of truth and every lookup hits it
    live; `netbox_ms` shows the cost."""
    _require_lookup_enabled(db)
    kind_result = classify_query(payload.query)
    kind = kind_result[0]
    started = time.perf_counter()
    client = _client(db, user)
    response: dict = {"query": payload.query.strip(), "kind": kind,
                      "results": [], "total": 0, "next_offset": None,
                      "note": None, "netbox_ms": 0,
                      "containing_prefix": None}
    try:
        if kind == "ip":
            ip = kind_result[1]
            rows = client.lookup_ip(str(ip), vrf=payload.vrf)
            response["results"] = [_ip_out(db, r) for r in rows]
            response["total"] = len(rows)
            if not rows:
                response["note"] = f"NetBox has no record of {ip}."
            elif len(rows) > 1:
                response["note"] = (
                    f"Same address in {len(rows)} VRFs — pick one to narrow it.")
        elif kind == "ip_mask":
            ip, network = kind_result[1], kind_result[2]
            rows = client.lookup_ip(str(ip), vrf=payload.vrf)
            response["results"] = [_ip_out(db, r) for r in rows]
            response["total"] = len(rows)
            if not rows:
                response["note"] = f"NetBox has no record of {ip}."
            elif len(rows) > 1:
                response["note"] = (
                    f"Same address in {len(rows)} VRFs — pick one to narrow it.")
            # The containing prefix is a secondary card (brief §2.1).
            found = client.lookup_prefix(str(network), vrf=payload.vrf)
            if found["kind"] == "prefix" and found["prefix"] is not None:
                response["containing_prefix"] = asdict(found["prefix"])
                response["note"] = (
                    (response["note"] or "")
                    + f" This address sits in {found['prefix'].prefix}.").strip()
        elif kind == "prefix":
            network = kind_result[1]
            response.update(_prefix_lookup(db, client, network,
                                           vrf=payload.vrf,
                                           limit=payload.limit,
                                           offset=payload.offset))
        elif kind == "range":
            start, end = kind_result[1], kind_result[2]
            found = client.lookup_range(str(start), str(end), vrf=payload.vrf)
            result = _range_out(db, client, found, start, end)
            response["results"] = [result]
            response["total"] = 1
            if found["too_broad"]:
                response["note"] = (
                    "Range spans more than 3 prefixes — narrow it or look "
                    "the prefixes up one at a time.")
            elif found["summary_only"]:
                response["note"] = (
                    "Too many addresses in this range to list — showing "
                    "the summary. Narrow the range or open the prefix "
                    "view to page through them.")
        elif kind == "name":
            name = kind_result[1]
            rows = client.search_names(name)
            response["results"] = [_name_out(db, r) for r in rows]
            response["total"] = len(rows)
            if not rows:
                response["note"] = f"No NetBox record matches '{name}'."
            elif len(rows) >= 100:
                response["note"] = "100+ matches — narrow the name."
    except NetBoxError as e:
        raise _netbox_error(e)
    response["netbox_ms"] = int((time.perf_counter() - started) * 1000)
    return response


def _prefix_lookup(db: Session, client: NetBoxClient, network,
                   vrf: str | None, limit: int, offset: int) -> dict:
    """The prefix chain (brief §2.2): exact prefix, then aggregate,
    then containing prefix. Enriches an exact prefix with its IPs
    (paged), child prefixes, child ranges, free IPs and utilisation."""
    found = client.lookup_prefix(str(network), vrf=vrf)
    if found["kind"] == "none":
        return {"results": [], "total": 0, "next_offset": None,
                "note": f"NetBox has no prefix for {network}."}
    if found["kind"] == "aggregate":
        agg = found["aggregate"]
        children = client.prefix_children(agg.prefix, limit=50, offset=0)
        out = asdict(agg)
        out["type"] = "aggregate"
        out["child_prefixes"] = {
            "items": [asdict(c) for c in children["prefixes"]],
            "count": children["count"]}
        if agg.utilization is None:
            # Child-prefix space ÷ aggregate size (Aggregate rule).
            try:
                total = ipaddress.ip_network(agg.prefix).num_addresses
                space = sum(ipaddress.ip_network(c.prefix).num_addresses
                            for c in children["prefixes"]
                            if _is_network(c.prefix))
                out["utilization"] = (round(100.0 * space / total, 1)
                                      if total else None)
                out["utilization_source"] = ("calculated"
                                             if out["utilization"] is not None
                                             else "unavailable")
            except ValueError:
                out["utilization"] = None
                out["utilization_source"] = "unavailable"
        else:
            out["utilization_source"] = "netbox"
        return {"results": [out], "total": 1, "next_offset": None,
                "note": f"No prefix {network} in NetBox — showing the "
                        f"aggregate {agg.prefix} instead."}
    if found["kind"] == "containing":
        rows = [asdict(p) for p in found["containing"]]
        return {"results": rows, "total": len(rows), "next_offset": None,
                "note": f"No exact prefix in NetBox — contained in "
                        f"{', '.join(p['prefix'] for p in rows)}."}
    prefix = found["prefix"]
    addresses = client.prefix_addresses(prefix.prefix, limit=limit,
                                        offset=offset)
    children = client.prefix_children(prefix.prefix, limit=50, offset=0)
    ranges = client.prefix_ranges(prefix.prefix, limit=50, offset=0)
    free_ips = client.prefix_available_ips(prefix.id, limit=50)
    utilization, source, note = _utilisation(client, prefix)
    # MosNIC coverage note (brief §3.3): only for the page shown —
    # never a claim about the whole prefix.
    page_ips = [a.bare_ip for a in addresses["addresses"]]
    known = 0
    if page_ips:
        known = db.query(Device).filter(Device.ip.in_(page_ips)).count()
    out = asdict(prefix)
    out["type"] = "prefix"
    out["utilization"] = utilization
    out["utilization_source"] = source
    out["utilization_note"] = note
    out["addresses"] = {
        "items": [_ip_out(db, a) for a in addresses["addresses"]],
        "count": addresses["count"],
        "next_offset": addresses["next_offset"]}
    out["child_prefixes"] = {
        "items": [asdict(c) for c in children["prefixes"]],
        "count": children["count"]}
    out["child_ranges"] = {
        "items": [asdict(r) for r in ranges["ranges"]],
        "count": ranges["count"]}
    out["free_ips"] = free_ips  # None → the UI shows "unavailable"
    out["coverage"] = {"known": known, "shown": len(page_ips)}
    return {"results": [out], "total": 1,
            "next_offset": addresses["next_offset"],
            "note": None}


def _range_out(db: Session, client: NetBoxClient, found: dict,
               start, end) -> dict:
    """Shape a range lookup for the UI (brief §2.3/§3.4)."""
    out: dict = {
        "type": "range",
        "range_start": str(start),
        "range_end": str(end),
        "range_size": int(end) - int(start) + 1,
        "stored_ranges": [asdict(r) for r in found["stored_ranges"]],
        "prefixes": [asdict(p) for p in found["prefixes"]],
        "summary_only": found["summary_only"],
        "too_broad": found["too_broad"],
        "total_in_range": found["total_in_range"],
        "addresses": {"items": [], "count": 0, "next_offset": None},
    }
    if found["stored_ranges"]:
        stored = found["stored_ranges"][0]
        out["stored_range"] = asdict(stored)
        out["size"] = stored.size
    if found["addresses"]:
        out["addresses"] = {
            "items": [_ip_out(db, a) for a in found["addresses"]],
            "count": len(found["addresses"]),
            "next_offset": None}
    return out


def _name_out(db: Session, row: dict) -> dict:
    """One name-search row (brief §2.4/§3.1): labelled by type, with
    its MosNIC match. A device and its primary IP stay separate rows."""
    out = dict(row)
    ip = row.get("address")
    name = row.get("name")
    if row["kind"] == "ip_address":
        out["mosnic_match"] = _mosnic_match(
            db, ip=ip.split("/")[0] if ip else None,
            hostname=row.get("dns_name"))
    elif row["kind"] == "device":
        out["mosnic_match"] = _mosnic_match(
            db, ip=ip.split("/")[0] if ip else None, hostname=name)
    else:  # virtual_machine
        out["mosnic_match"] = _mosnic_match(
            db, ip=ip.split("/")[0] if ip else None, hostname=name)
    return out


@router.get("/netbox/prefix/{prefix_id}/addresses")
def netbox_prefix_addresses(prefix_id: int,
                            limit: int = Query(50, ge=1, le=200),
                            offset: int = Query(0, ge=0),
                            range_start: str | None = Query(None),
                            range_end: str | None = Query(None),
                            db: Session = Depends(get_db),
                            user: User = Depends(require_permission("inventory.view"))):
    """Subsequent pages of the IPs inside a prefix — and, with
    ?range_start&range_end, the IPs inside a range (same endpoint,
    same filtering, so the range table pages identically). The
    prefix is fetched first (its CIDR is what NetBox pages on)."""
    _require_lookup_enabled(db)
    client = _client(db, user)
    try:
        prefix = client.get_prefix(prefix_id)
    except NetBoxError as e:
        raise _netbox_error(e)
    if range_start and range_end:
        try:
            start = ipaddress.ip_address(range_start)
            end = ipaddress.ip_address(range_end)
        except ValueError:
            raise HTTPException(
                status_code=400,
                detail="range_start and range_end must be valid IP addresses")
        if end < start:
            raise HTTPException(
                status_code=400, detail="Range end must be after range start")
        try:
            page = client.prefix_addresses_in_range(
                prefix.prefix, str(start), str(end),
                limit=limit, offset=offset)
        except NetBoxError as e:
            raise _netbox_error(e)
        return {"addresses": [_ip_out(db, a) for a in page["addresses"]],
                "count": page["count"], "next_offset": page["next_offset"],
                "summary_only": page["summary_only"],
                "prefix": prefix.prefix}
    try:
        page = client.prefix_addresses(prefix.prefix, limit=limit,
                                       offset=offset)
    except NetBoxError as e:
        raise _netbox_error(e)
    return {"addresses": [_ip_out(db, a) for a in page["addresses"]],
            "count": page["count"], "next_offset": page["next_offset"],
            "summary_only": False, "prefix": prefix.prefix}


@router.get("/netbox/status")
def netbox_status(db: Session = Depends(get_db),
                  user: User = Depends(require_permission("inventory.view"))):
    """Whether NetBox is configured (URL + token present) for the
    CALLER. The token itself is never returned — only has_token.
    `source` says whose connection this is: "mine" (the caller's own
    My-settings connection), "system_default" (the global settings
    rows), or "none"."""
    cfg = load_netbox_config(db, user=user)
    return {"configured": cfg.configured, "url": cfg.url or None,
            "has_token": bool(cfg.token), "source": cfg.source,
            # The IPAM lookup kill-switch (1.11.0): the frontend hides
            # the Lookup tab when this is false, without needing the
            # settings.view permission to read it.
            "lookup_enabled": _lookup_enabled(db)}


@router.post("/netbox/test")
def netbox_test(db: Session = Depends(get_db),
                user: User = Depends(require_permission("inventory.view"))):
    """Test connection: GET NetBox /api/. Returns HTTP 200 with
    ok=true/false for every outcome (it is a diagnostic): ok=false
    with a plain detail when NetBox is unreachable or rejects the
    token, so the UI can show the reason instead of a raw error."""
    cfg = load_netbox_config(db, user=user)
    if not cfg.configured:
        return {"ok": False, "detail": "NetBox URL and API token are not configured yet"}
    try:
        client = NetBoxClient(cfg)
        result = client.test_connection()
    except NetBoxNotConfigured as e:
        return {"ok": False, "detail": str(e)}
    except NetBoxError as e:
        return {"ok": False, "detail": e.detail,
                "status_code": e.status}
    write_audit(db, action="netbox_test", component="netbox",
                description="NetBox connection test succeeded", user=user)
    return result


@router.get("/netbox/devices")
def netbox_devices(site: str | None = Query(None),
                   role: str | None = Query(None),
                   status: str | None = Query(None),
                   tag: str | None = Query(None),
                   search: str | None = Query(None, alias="q"),
                   limit: int = Query(50, ge=1, le=200),
                   offset: int = Query(0, ge=0),
                   db: Session = Depends(get_db),
                   user: User = Depends(require_permission("inventory.view"))):
    """NetBox devices, paginated (limit/offset, count + next_offset).
    Filters are passed to NetBox: site, role and tag are NetBox slugs,
    status is a NetBox status value (e.g. active), q is a free-text
    search. Each device: id, name, primary_ip, site, role, status,
    tags. primary_ip is the bare host address (no /prefix)."""
    client = _client(db, user)
    try:
        return client.list_devices(site=site, role=role, status=status,
                                   tag=tag, search=search,
                                   limit=limit, offset=offset)
    except NetBoxError as e:
        raise _netbox_error(e)


class NetBoxScanTargetsIn(BaseModel):
    device_ids: list[int] = Field(default_factory=list,
                                  description="NetBox device ids to resolve")
    ips: list[str] = Field(default_factory=list,
                           description="Primary IPs supplied directly (used when device_ids is empty)")
    public_confirmed: bool = False


@router.post("/netbox/scan-targets")
def netbox_scan_targets(payload: NetBoxScanTargetsIn,
                        db: Session = Depends(get_db),
                        user: User = Depends(get_current_user)):
    """Resolve selected NetBox devices to scan targets and validate them
    with the same scope rules as typed targets. Returns:
    {targets (accepted primary IPs), rejected: [{input, reason}],
     requires_public_confirmation, total_hosts, errors}. Nothing is
    scanned and no scan is created here — the caller POSTs /scans with
    the accepted targets. `public_confirmed` is accepted and
    ignored (public checks removed 2026-11-29); the returned
    `requires_public_confirmation` is always False."""
    if not payload.device_ids and not payload.ips:
        raise HTTPException(status_code=400,
                            detail="Select at least one NetBox device (device_ids) or supply ips")
    candidates: list[str] = [ip.strip() for ip in payload.ips if ip and ip.strip()]
    unresolved: list[dict] = []
    if payload.device_ids:
        client = _client(db, user)
        for device_id in payload.device_ids:
            try:
                device = client.get_device(device_id)
            except NetBoxError as e:
                raise _netbox_error(e)
            if device.primary_ip:
                candidates.append(device.primary_ip)
            else:
                unresolved.append({"input": device.name or str(device_id),
                                   "reason": "Device has no primary IP in NetBox"})
    if not candidates and unresolved:
        return {"targets": [], "rejected": unresolved,
                "requires_public_confirmation": False, "total_hosts": 0,
                "errors": [u["reason"] for u in unresolved], "allowed": False}
    preview = validate_preview(candidates, user=user,
                               public_confirmed=payload.public_confirmed, db=db)
    rejected = list(unresolved)
    for entry in preview.get("entries", []):
        if entry["input"] in preview.get("out_of_scope", []):
            reason = next(
                (e for e in preview.get("errors", [])
                 if entry["input"] in e),
                "Target failed scope validation")
            rejected.append({"input": entry["input"], "reason": reason})
    accepted = [e["input"] for e in preview.get("entries", [])
                if e["input"] not in preview.get("out_of_scope", [])]
    # `allowed` here is about the ACCEPTED targets, not the whole
    # preview: validate_preview's `allowed` is False whenever ANY
    # input failed, but a rejected device must not block scanning the
    # accepted ones. Errors that name a rejected input are explained
    # by that rejection; anything else (e.g. the host cap) blocks.
    rejected_inputs = {r["input"] for r in rejected}
    blocking_errors = [e for e in preview.get("errors", [])
                       if not any(inp in e for inp in rejected_inputs)]
    requires_public = preview.get("requires_public_confirmation", False)
    allowed = (bool(accepted) and not blocking_errors
               and not (requires_public and not payload.public_confirmed))
    # total_hosts counts only the ACCEPTED targets: validate_preview's
    # total counts every parsed input (including rejected ones), which
    # would overstate the scan size here.
    total_hosts = estimate_hosts(accepted) if accepted else 0
    return {"targets": accepted, "rejected": rejected,
            "requires_public_confirmation": requires_public,
            "total_hosts": total_hosts,
            "errors": preview.get("errors", []),
            "allowed": allowed}
