"""NetBox integration (read-only) for MosNIC.

MosNIC talks to the user's own NetBox instance — a separate stack on the
same server (~/Downloads/netbox-custom, published port 8000 by default,
so the usual base URL is http://192.168.1.17:8000) — to browse its
device inventory and turn selected devices into scan targets.

Rules:
- Read-only against NetBox: only GETs (/api/, /api/dcim/devices/).
  MosNIC never writes to NetBox, never touches its containers, images,
  config or data.
- The API token is stored like the other secrets (settings table,
  ``netbox_token``; env NETBOX_TOKEN as fallback) and is NEVER logged
  and NEVER returned to the frontend — GET /settings masks it with
  ``MASKED_SECRET`` and the backend only ever sends it server-side in
  the ``Authorization: Token ...`` header to NetBox.
- "Scan these" resolves selected devices' primary IPs and runs them
  through the SAME scope validation as typed targets
  (services/scope.validate_preview — blocked ranges + host cap;
  1024-host cap). A target that fails validation is never scanned;
  the caller gets the accepted/rejected split and POSTs /scans with
  the accepted targets (no public confirmation any more).
- Per-user NetBox (Alembic 0025): each user may connect their OWN
  NetBox (user_settings netbox_url / netbox_token, masked on GET).
  Resolution order is per-user rows > global settings rows > env
  vars, so the global rows are the system default for users who
  never set their own. load_netbox_config(db, user=...) takes the
  calling user; callers that pass no user get the system default.
  (The URL + token used to live only in the settings table — the
  global rows are kept as that system default, not deleted.)
"""
from __future__ import annotations

import ipaddress
import logging
import os
from dataclasses import dataclass, field

import httpx
from sqlalchemy.orm import Session

from ..models import Setting
from .user_settings import get_user_setting

logger = logging.getLogger("mosnic.netbox")

# Placeholder shown by GET /settings when a token is stored. PUT treats
# this exact value (and "") as "keep the stored token" (same convention
# as the SMTP app password and the RADIUS shared secret).
MASKED_SECRET = "********"

DEFAULT_TIMEOUT = 10.0


class NetBoxNotConfigured(Exception):
    """NetBox URL and/or API token are not configured yet."""


class NetBoxError(Exception):
    """NetBox answered with an error, or could not be reached at all.

    ``status`` is the NetBox HTTP status when one was received, else
    None (unreachable / timeout / bad URL). The detail never contains
    the token.
    """

    def __init__(self, detail: str, status: int | None = None):
        super().__init__(detail)
        self.detail = detail
        self.status = status


@dataclass
class NetBoxConfig:
    url: str = ""
    token: str = ""
    # Where the effective config came from: "mine" (the calling
    # user's own rows), "system_default" (the global settings rows /
    # env), or "none" (nothing configured anywhere). The token itself
    # is never exposed — this only tells the UI which connection the
    # caller is using.
    source: str = "none"

    @property
    def configured(self) -> bool:
        return bool(self.url and self.token)


@dataclass
class NetBoxDevice:
    """One NetBox device, reduced to what the browser page shows."""

    id: int
    name: str
    primary_ip: str | None = None
    site: str | None = None
    role: str | None = None
    status: str | None = None
    tags: list[str] = field(default_factory=list)


def _setting_rows(db: Session | None) -> dict:
    if db is None:
        return {}
    try:
        return {r.key: r.value for r in db.query(Setting).all()}
    except Exception:
        return {}


def load_netbox_config(db: Session | None = None, user=None, rows: dict | None = None) -> NetBoxConfig:
    """Effective NetBox config for `user` (None = system default).

    Resolution order: the user's own user_settings rows win; the
    global settings rows are the system default; env vars fill gaps
    only when neither has a value. A per-user value wins per-field:
    a user who set only a URL keeps the system token, and vice versa.
    """
    rows = rows if rows is not None else _setting_rows(db)
    user_url = user_token = ""
    if user is not None:
        user_url = get_user_setting(db, user.id, "netbox_url") or ""
        user_token = get_user_setting(db, user.id, "netbox_token") or ""
        # The masked placeholder is never a real token.
        if user_token == MASKED_SECRET:
            user_token = ""
    url = (user_url or rows.get("netbox_url")
           or os.environ.get("NETBOX_URL") or "").strip().rstrip("/")
    token = (user_token or rows.get("netbox_token")
             or os.environ.get("NETBOX_TOKEN") or "").strip()
    source = "mine" if (user_url or user_token) else (
        "system_default" if (rows.get("netbox_url") or rows.get("netbox_token")
                             or os.environ.get("NETBOX_URL")
                             or os.environ.get("NETBOX_TOKEN")) else "none")
    return NetBoxConfig(url=url, token=token, source=source)


def _parse_device(raw: dict) -> NetBoxDevice:
    primary = raw.get("primary_ip4") or raw.get("primary_ip") or {}
    address = primary.get("address") if isinstance(primary, dict) else None
    # NetBox returns CIDR notation ("10.0.0.5/24"); scan targets want
    # the bare host address.
    ip = address.split("/")[0] if address else None
    site = raw.get("site")
    role = raw.get("device_role") or raw.get("role")
    status = raw.get("status")
    if isinstance(status, dict):
        status_label = status.get("label") or status.get("value")
    else:
        status_label = str(status) if status else None
    tags = raw.get("tags") or []
    tag_names = [
        t.get("name") if isinstance(t, dict) else str(t)
        for t in tags if t
    ]
    return NetBoxDevice(
        id=int(raw.get("id", 0)),
        name=str(raw.get("name") or raw.get("display") or ""),
        primary_ip=ip,
        site=site.get("name") if isinstance(site, dict) else (str(site) if site else None),
        role=role.get("name") if isinstance(role, dict) else (str(role) if role else None),
        status=status_label,
        tags=tag_names,
    )


class NetBoxClient:
    """Thin read-only client over the NetBox REST API (httpx)."""

    def __init__(self, config: NetBoxConfig, timeout: float = DEFAULT_TIMEOUT):
        if not config.url or not config.token:
            raise NetBoxNotConfigured(
                "NetBox URL and API token must be configured before connecting")
        self.base_url = config.url
        self._token = config.token
        self._timeout = timeout

    def _get_any(self, path: str, params: dict | None = None):
        # Same transport as _get, but the JSON need not be an object:
        # /available-ips/ returns a bare list. Kept separate so _get
        # keeps its dict contract for every other caller.
        headers = {"Authorization": f"Token {self._token}",
                   "Accept": "application/json"}
        try:
            with httpx.Client(base_url=self.base_url, headers=headers,
                              timeout=self._timeout) as client:
                resp = client.get(path, params=params)
        except httpx.TimeoutException:
            raise NetBoxError(f"NetBox did not answer within {self._timeout:g}s — "
                              f"check the URL and that NetBox is running")
        except httpx.RequestError as e:
            raise NetBoxError(f"Could not reach NetBox at {self.base_url}: {e}")
        if resp.status_code in (401, 403):
            raise NetBoxError(
                "NetBox rejected the API token (HTTP "
                f"{resp.status_code}) — check the token has read access "
                "to devices and IPAM", status=resp.status_code)
        if resp.status_code == 404:
            raise NetBoxError(f"NetBox has no such resource ({path}) — "
                              "check the base URL", status=404)
        if resp.status_code >= 400:
            raise NetBoxError(f"NetBox returned HTTP {resp.status_code}",
                              status=resp.status_code)
        try:
            return resp.json()
        except ValueError:
            raise NetBoxError("NetBox returned a response that was not JSON")

    def _get(self, path: str, params: dict | None = None) -> dict:
        # The token goes only into this server-side header, never into
        # a URL, a log line or a response body.
        headers = {"Authorization": f"Token {self._token}",
                   "Accept": "application/json"}
        try:
            with httpx.Client(base_url=self.base_url, headers=headers,
                              timeout=self._timeout) as client:
                resp = client.get(path, params=params)
        except httpx.TimeoutException:
            raise NetBoxError(f"NetBox did not answer within {self._timeout:g}s — "
                              f"check the URL and that NetBox is running")
        except httpx.RequestError as e:
            raise NetBoxError(f"Could not reach NetBox at {self.base_url}: {e}")
        if resp.status_code in (401, 403):
            raise NetBoxError(
                "NetBox rejected the API token (HTTP "
                f"{resp.status_code}) — check the token has read access "
                "to devices and IPAM", status=resp.status_code)
        if resp.status_code == 404:
            raise NetBoxError(f"NetBox has no such resource ({path}) — "
                              "check the base URL", status=404)
        if resp.status_code >= 400:
            raise NetBoxError(f"NetBox returned HTTP {resp.status_code}",
                              status=resp.status_code)
        try:
            return resp.json()
        except ValueError:
            raise NetBoxError("NetBox returned a response that was not JSON")

    def test_connection(self) -> dict:
        """GET /api/ — the NetBox API root. 200 with a valid token proves
        the URL is right and the token works."""
        data = self._get("/api/")
        return {"ok": True, "status_code": 200,
                "sections": sorted(k for k in data.keys())}

    def list_devices(self, *, site: str | None = None, role: str | None = None,
                     status: str | None = None, tag: str | None = None,
                     search: str | None = None,
                     limit: int = 50, offset: int = 0) -> dict:
        """GET /api/dcim/devices/ with NetBox-side filters. Returns
        {devices, count, next_offset} — NetBox pagination is followed
        by offset, so the frontend pages with limit/offset."""
        params: dict[str, str | int] = {"limit": limit, "offset": offset}
        if site:
            params["site"] = site
        if role:
            params["role"] = role
        if status:
            params["status"] = status
        if tag:
            params["tag"] = tag
        if search:
            params["q"] = search
        data = self._get("/api/dcim/devices/", params=params)
        results = data.get("results") or []
        count = int(data.get("count") or len(results))
        next_offset = offset + len(results) if data.get("next") else None
        return {"devices": [_parse_device(r) for r in results],
                "count": count, "next_offset": next_offset}

    def get_device(self, device_id: int) -> NetBoxDevice:
        data = self._get(f"/api/dcim/devices/{int(device_id)}/")
        return _parse_device(data)


# ---------------------------------------------------------------------------
# IPAM lookup (1.11.0) — read-only, same client, same GET-only rule.
#
# New methods follow the existing style (_get + a _parse_* dataclass per
# object type). Every call below is verified against NetBox 4.5.7
# (netbox/ipam/filtersets.py); the live instance's version is unknown,
# so the build-time step in the brief applies: confirm each filter
# against that instance's /api/docs/ before trusting a live result.
#
# Two NetBox behaviours shape this whole section (brief §2):
# - an unrecognised query parameter is SILENTLY IGNORED (NetBox returns
#   the unfiltered list instead of an error) — so each method sends
#   only the parameters listed here, and a test asserts no other
#   parameter is ever sent;
# - an invalid filter value returns an EMPTY list, not an error — so
#   MosNIC validates the input itself BEFORE calling NetBox (the
#   router's classify step), and "not in NetBox" is never confused
#   with "you typed it wrong".
# ---------------------------------------------------------------------------

# Range guards (brief §2.3): never enumerate more than this many
# addresses in one lookup, and never chase a range across more than
# this many prefixes. Both are constants in the client, not the UI,
# so no caller can bypass them.
RANGE_MAX_ADDRESSES = 1000
RANGE_MAX_PREFIX_SPAN = 3


@dataclass
class NetBoxIPAddress:
    """One NetBox IP address record."""

    id: int
    address: str  # with mask, as stored ("192.168.1.5/24")
    status: str | None = None
    role: str | None = None
    dns_name: str | None = None
    tenant: str | None = None
    vrf: str | None = None
    vrf_rd: str | None = None
    assigned_object_type: str | None = None
    assigned_object_name: str | None = None
    assigned_device_name: str | None = None
    nat_inside: str | None = None
    nat_outside: str | None = None
    description: str | None = None
    created: str | None = None
    last_updated: str | None = None
    display_url: str | None = None

    @property
    def bare_ip(self) -> str:
        return self.address.split("/")[0] if self.address else ""


@dataclass
class NetBoxPrefix:
    """One NetBox prefix (or a containing prefix found by fallback)."""

    id: int
    prefix: str
    status: str | None = None
    scope: str | None = None
    vrf: str | None = None
    vrf_rd: str | None = None
    tenant: str | None = None
    role: str | None = None
    is_pool: bool = False
    mark_utilized: bool = False
    utilization: float | None = None
    description: str | None = None
    display_url: str | None = None


@dataclass
class NetBoxIPRange:
    """One stored NetBox IP range (start/end inclusive)."""

    id: int
    start_address: str
    end_address: str
    size: int | None = None
    status: str | None = None
    vrf: str | None = None
    vrf_rd: str | None = None
    tenant: str | None = None
    role: str | None = None
    mark_populated: bool = False
    mark_utilized: bool = False
    description: str | None = None
    display_url: str | None = None


@dataclass
class NetBoxAggregate:
    """One NetBox aggregate (a CIDR that is an aggregate, not a prefix)."""

    id: int
    prefix: str
    rir: str | None = None
    utilization: float | None = None
    description: str | None = None
    display_url: str | None = None


@dataclass
class NetBoxVM:
    """One NetBox virtual machine (name search only)."""

    id: int
    name: str
    cluster: str | None = None
    primary_ip: str | None = None
    status: str | None = None
    role: str | None = None
    tenant: str | None = None


def _label(raw) -> str | None:
    """NetBox nests most references as {"name": ..., "slug": ...} (or a
    status as {"value": ..., "label": ...}); plain strings and None
    also occur. Reduce all of them to one display string."""
    if raw is None:
        return None
    if isinstance(raw, str):
        return raw or None
    if isinstance(raw, dict):
        for key in ("label", "name", "display"):
            if raw.get(key):
                return str(raw[key])
        nested = raw.get("object")
        if isinstance(nested, dict) and nested.get("name"):
            return str(nested["name"])
        return None
    return str(raw)


def _scope_label(raw) -> str | None:
    """Prefix scope (NetBox 4.2+): a generic foreign key, serialized
    as {"type": "dcim.site", "object": {"name": ...}} (or a plain
    nested object). Older instances carry `site` instead — the
    parser tries `scope` first, then `site`."""
    if raw is None:
        return None
    if isinstance(raw, dict):
        obj = raw.get("object")
        if isinstance(obj, dict):
            return _label(obj)
        return _label(raw)
    return _label(raw)


def _vrf(raw) -> tuple[str | None, str | None]:
    """VRF reference → (name, route distinguisher)."""
    if not isinstance(raw, dict):
        return (None, None)
    name = raw.get("name")
    rd = raw.get("rd")
    return (str(name) if name else None, str(rd) if rd else None)


def _parse_ipaddress(raw: dict, base_url: str) -> NetBoxIPAddress:
    address = str(raw.get("address") or "")
    vrf_name, vrf_rd = _vrf(raw.get("vrf"))
    assigned = raw.get("assigned_object") or {}
    assigned_type = None
    assigned_name = None
    assigned_device = None
    if isinstance(assigned, dict):
        # NetBox 4.x serializes the assigned object as a brief nested
        # object: {"object_type": "dcim.interface", "display": ...,
        # "device": {"name": ...}} for interfaces, {"virtual_machine":
        # {"name": ...}} for VM interfaces, {"display": ...} for FHRP.
        assigned_type = assigned.get("object_type") or assigned.get("type")
        assigned_name = assigned.get("display") or assigned.get("name")
        device = assigned.get("device")
        if isinstance(device, dict):
            assigned_device = device.get("name")
        vm = assigned.get("virtual_machine")
        if isinstance(vm, dict):
            assigned_device = vm.get("name")
        if not assigned_type:
            if assigned.get("device"):
                assigned_type = "dcim.interface"
            elif assigned.get("virtual_machine"):
                assigned_type = "virtualization.vminterface"
            elif assigned:
                assigned_type = "unknown"
    nat_inside = raw.get("nat_inside")
    nat_outside = raw.get("nat_outside")

    def _nat_addr(value) -> str | None:
        if isinstance(value, dict):
            return str(value.get("address") or "") or None
        return str(value) if value else None

    display_url = raw.get("display_url")
    if not display_url and raw.get("id") is not None:
        display_url = f"{base_url.rstrip('/')}/ipam/ip-addresses/{raw['id']}/"
    return NetBoxIPAddress(
        id=int(raw.get("id", 0)),
        address=address,
        status=_label(raw.get("status")),
        role=_label(raw.get("role")),
        dns_name=str(raw.get("dns_name") or "") or None,
        tenant=_label(raw.get("tenant")),
        vrf=vrf_name,
        vrf_rd=vrf_rd,
        assigned_object_type=str(assigned_type) if assigned_type else None,
        assigned_object_name=str(assigned_name) if assigned_name else None,
        assigned_device_name=str(assigned_device) if assigned_device else None,
        nat_inside=_nat_addr(nat_inside),
        nat_outside=_nat_addr(nat_outside),
        description=str(raw.get("description") or "") or None,
        created=str(raw.get("created") or "") or None,
        last_updated=str(raw.get("last_updated") or "") or None,
        display_url=str(display_url) if display_url else None,
    )


def _parse_prefix(raw: dict, base_url: str) -> NetBoxPrefix:
    vrf_name, vrf_rd = _vrf(raw.get("vrf"))
    scope = _scope_label(raw.get("scope"))
    if scope is None:
        # Pre-4.2 instances (and some 4.x responses) carry `site`.
        scope = _label(raw.get("site"))
    utilization = raw.get("utilization")
    try:
        utilization = float(utilization) if utilization is not None else None
    except (TypeError, ValueError):
        utilization = None
    display_url = raw.get("display_url")
    if not display_url and raw.get("id") is not None:
        display_url = f"{base_url.rstrip('/')}/ipam/prefixes/{raw['id']}/"
    return NetBoxPrefix(
        id=int(raw.get("id", 0)),
        prefix=str(raw.get("prefix") or ""),
        status=_label(raw.get("status")),
        scope=scope,
        vrf=vrf_name,
        vrf_rd=vrf_rd,
        tenant=_label(raw.get("tenant")),
        role=_label(raw.get("role")),
        is_pool=bool(raw.get("is_pool")),
        mark_utilized=bool(raw.get("mark_utilized")),
        utilization=utilization,
        description=str(raw.get("description") or "") or None,
        display_url=str(display_url) if display_url else None,
    )


def _parse_range(raw: dict, base_url: str) -> NetBoxIPRange:
    vrf_name, vrf_rd = _vrf(raw.get("vrf"))
    size = raw.get("size")
    try:
        size = int(size) if size is not None else None
    except (TypeError, ValueError):
        size = None
    display_url = raw.get("display_url")
    if not display_url and raw.get("id") is not None:
        display_url = f"{base_url.rstrip('/')}/ipam/ip-ranges/{raw['id']}/"
    return NetBoxIPRange(
        id=int(raw.get("id", 0)),
        start_address=str(raw.get("start_address") or ""),
        end_address=str(raw.get("end_address") or ""),
        size=size,
        status=_label(raw.get("status")),
        vrf=vrf_name,
        vrf_rd=vrf_rd,
        tenant=_label(raw.get("tenant")),
        role=_label(raw.get("role")),
        mark_populated=bool(raw.get("mark_populated")),
        mark_utilized=bool(raw.get("mark_utilized")),
        description=str(raw.get("description") or "") or None,
        display_url=str(display_url) if display_url else None,
    )


def _parse_aggregate(raw: dict, base_url: str) -> NetBoxAggregate:
    utilization = raw.get("utilization")
    try:
        utilization = float(utilization) if utilization is not None else None
    except (TypeError, ValueError):
        utilization = None
    display_url = raw.get("display_url")
    if not display_url and raw.get("id") is not None:
        display_url = f"{base_url.rstrip('/')}/ipam/aggregates/{raw['id']}/"
    return NetBoxAggregate(
        id=int(raw.get("id", 0)),
        prefix=str(raw.get("prefix") or ""),
        rir=_label(raw.get("rir")),
        utilization=utilization,
        description=str(raw.get("description") or "") or None,
        display_url=str(display_url) if display_url else None,
    )


def _parse_vm(raw: dict) -> NetBoxVM:
    primary = raw.get("primary_ip4") or raw.get("primary_ip") or {}
    address = primary.get("address") if isinstance(primary, dict) else None
    ip = address.split("/")[0] if address else None
    return NetBoxVM(
        id=int(raw.get("id", 0)),
        name=str(raw.get("name") or raw.get("display") or ""),
        cluster=_label(raw.get("cluster")),
        primary_ip=ip,
        status=_label(raw.get("status")),
        role=_label(raw.get("role")),
        tenant=_label(raw.get("tenant")),
    )


# --- IPAM methods on NetBoxClient -------------------------------------------
# (Defined as plain functions and attached below so the diff stays
# readable; they are methods in every way that matters — first
# argument is the client, and they use only self._get / self._get_list.)

def _client_get_list(self, path: str, params: dict | None = None) -> dict:
    """One NetBox list page: {results, count, next_offset}. Never
    follows `next` automatically, never requests limit=0 (which means
    MAX_PAGE_SIZE). Default page 50, max 200 per call."""
    data = self._get(path, params=params)
    results = data.get("results") or []
    count = int(data.get("count") or len(results))
    limit = int((params or {}).get("limit") or 50)
    offset = int((params or {}).get("offset") or 0)
    next_offset = offset + len(results) if data.get("next") else None
    return {"results": results, "count": count, "next_offset": next_offset}


def _client_lookup_ip(self, address: str, vrf: str | None = None) -> list:
    """GET /api/ipam/ip-addresses/?address=<ip> — 0..n rows, one per
    VRF the address exists in. `vrf` is only sent when the caller
    picked one; without it NetBox returns every VRF."""
    params: dict = {"address": address}
    if vrf:
        params["vrf"] = vrf
    page = _client_get_list(self, "/api/ipam/ip-addresses/", params=params)
    return [_parse_ipaddress(r, self.base_url) for r in page["results"]]


def _client_lookup_prefix(self, cidr: str, vrf: str | None = None) -> dict:
    """Prefix lookup chain (brief §2.2): exact prefix, then aggregate,
    then containing prefix. Returns {"kind", "prefix", "aggregate",
    "containing"} — kind is one of "prefix" / "aggregate" /
    "containing" / "none". Only the step that answered is populated."""
    params: dict = {"prefix": cidr}
    if vrf:
        params["vrf"] = vrf
    page = _client_get_list(self, "/api/ipam/prefixes/", params=params)
    if page["results"]:
        return {"kind": "prefix",
                "prefix": _parse_prefix(page["results"][0], self.base_url),
                "aggregate": None, "containing": []}
    agg_params: dict = {"prefix": cidr}
    page = _client_get_list(self, "/api/ipam/aggregates/", params=agg_params)
    if page["results"]:
        return {"kind": "aggregate", "prefix": None,
                "aggregate": _parse_aggregate(page["results"][0], self.base_url),
                "containing": []}
    cont_params: dict = {"contains": cidr}
    if vrf:
        cont_params["vrf"] = vrf
    page = _client_get_list(self, "/api/ipam/prefixes/", params=cont_params)
    if page["results"]:
        return {"kind": "containing", "prefix": None, "aggregate": None,
                "containing": [_parse_prefix(r, self.base_url)
                               for r in page["results"]]}
    return {"kind": "none", "prefix": None, "aggregate": None, "containing": []}


def _client_prefix_addresses(self, prefix: str, limit: int = 50,
                             offset: int = 0) -> dict:
    """GET /api/ipam/ip-addresses/?parent=<cidr>&limit&offset — the
    host addresses inside a prefix, paged. `fields=` keeps the
    payload small on big lists."""
    params: dict = {
        "parent": prefix, "limit": limit, "offset": offset,
        "fields": "id,address,status,dns_name,assigned_object,tenant,vrf",
    }
    page = _client_get_list(self, "/api/ipam/ip-addresses/", params=params)
    return {"addresses": [_parse_ipaddress(r, self.base_url)
                          for r in page["results"]],
            "count": page["count"], "next_offset": page["next_offset"]}


def _client_prefix_children(self, prefix: str, limit: int = 50,
                            offset: int = 0) -> dict:
    """GET /api/ipam/prefixes/?within=<cidr> — child prefixes."""
    params: dict = {"within": prefix, "limit": limit, "offset": offset}
    page = _client_get_list(self, "/api/ipam/prefixes/", params=params)
    return {"prefixes": [_parse_prefix(r, self.base_url)
                         for r in page["results"]],
            "count": page["count"], "next_offset": page["next_offset"]}


def _client_prefix_ranges(self, prefix: str, limit: int = 50,
                          offset: int = 0) -> dict:
    """GET /api/ipam/ip-ranges/?parent=<cidr> — stored ranges fully
    inside the prefix."""
    params: dict = {"parent": prefix, "limit": limit, "offset": offset}
    page = _client_get_list(self, "/api/ipam/ip-ranges/", params=params)
    return {"ranges": [_parse_range(r, self.base_url)
                       for r in page["results"]],
            "count": page["count"], "next_offset": page["next_offset"]}


def _client_prefix_available_ips(self, prefix_id: int, limit: int = 50):
    """GET /api/ipam/prefixes/{id}/available-ips/?limit=50 — first
    free IPs. A failure returns None, never raises: free space is a
    convenience, not the lookup."""
    try:
        data = self._get_any(f"/api/ipam/prefixes/{int(prefix_id)}/available-ips/",
                             params={"limit": limit})
    except NetBoxError:
        return None
    if isinstance(data, list):
        return [str(x) for x in data]
    if isinstance(data, dict):
        results = data.get("results")
        if isinstance(results, list):
            return [str(x) for x in results]
    return None


def _client_get_prefix(self, prefix_id: int) -> NetBoxPrefix:
    data = self._get(f"/api/ipam/prefixes/{int(prefix_id)}/")
    return _parse_prefix(data, self.base_url)


def _client_get_ip_address(self, ip_id: int) -> NetBoxIPAddress:
    data = self._get(f"/api/ipam/ip-addresses/{int(ip_id)}/")
    return _parse_ipaddress(data, self.base_url)


def _client_lookup_range(self, start: str, end: str,
                         vrf: str | None = None) -> dict:
    """Range lookup (brief §2.3): stored ranges first, containing
    prefix second. Returns {"stored_ranges", "prefixes", "addresses",
    "total_in_range", "summary_only", "too_broad"}.
    `addresses` are the NetBox addresses inside the requested range,
    filtered client-side from the containing prefix(es). When the
    range is larger than RANGE_MAX_ADDRESSES, or its containing
    prefix holds more, only the summary is returned — never a dump.
    A range spanning more than RANGE_MAX_PREFIX_SPAN prefixes stops
    with too_broad=True."""
    start_ip = ipaddress.ip_address(start)
    end_ip = ipaddress.ip_address(end)
    range_size = int(end_ip) - int(start_ip) + 1
    result: dict = {"stored_ranges": [], "prefixes": [], "addresses": [],
                    "total_in_range": None, "summary_only": False,
                    "too_broad": False}
    # Step 1 — stored ranges: exact, then any range containing the start.
    params: dict = {"start_address": start, "end_address": end}
    if vrf:
        params["vrf"] = vrf
    page = _client_get_list(self, "/api/ipam/ip-ranges/", params=params)
    stored = [_parse_range(r, self.base_url) for r in page["results"]]
    if not stored:
        cont_params: dict = {"contains": start}
        if vrf:
            cont_params["vrf"] = vrf
        page = _client_get_list(self, "/api/ipam/ip-ranges/", params=cont_params)
        stored = [_parse_range(r, self.base_url) for r in page["results"]]
    result["stored_ranges"] = stored
    # Step 2 — containing prefix(es) for the start and the end.
    prefixes: list[NetBoxPrefix] = []
    for addr in (start, end):
        cparams: dict = {"contains": addr}
        if vrf:
            cparams["vrf"] = vrf
        page = _client_get_list(self, "/api/ipam/prefixes/", params=cparams)
        rows = [_parse_prefix(r, self.base_url) for r in page["results"]]
        if not rows:
            continue
        # Longest-mask match = smallest containing prefix.
        rows.sort(key=lambda p: ipaddress.ip_network(p.prefix).prefixlen,
                  reverse=True)
        best = rows[0]
        if all(p.id != best.id for p in prefixes):
            prefixes.append(best)
    if len(prefixes) > 1:
        # Start and end sit in different prefixes: the range may span
        # prefixes in between. List the children of the smallest
        # network containing both endpoints and use those (brief
        # §2.3 — "runs step 2 once per prefix and merges").
        common_len = _common_prefix_len(start_ip, end_ip)
        common = ipaddress.ip_network(f"{start}/{common_len}", strict=False)
        wparams: dict = {"within": str(common), "limit": 50}
        page = _client_get_list(self, "/api/ipam/prefixes/", params=wparams)
        between = [_parse_prefix(r, self.base_url) for r in page["results"]]
        # Only prefixes that actually overlap the requested range.
        between = [p for p in between
                   if _prefix_overlaps_range(p.prefix, start_ip, end_ip)]
        if between:
            prefixes = between
    result["prefixes"] = prefixes
    if len(prefixes) > RANGE_MAX_PREFIX_SPAN:
        result["too_broad"] = True
        result["summary_only"] = True
        return result
    if range_size > RANGE_MAX_ADDRESSES:
        result["summary_only"] = True
        return result
    if not prefixes:
        return result
    # How many addresses does the containing prefix hold? A limit=1
    # call gives the count without fetching rows.
    total_in_prefix = 0
    for p in prefixes:
        page = _client_get_list(
            self, "/api/ipam/ip-addresses/",
            params={"parent": p.prefix, "limit": 1, "offset": 0})
        total_in_prefix += page["count"]
    if total_in_prefix > RANGE_MAX_ADDRESSES:
        result["summary_only"] = True
        return result
    # Page the parent list(s) and filter to the requested range
    # client-side, in the backend — NetBox has no "addresses in an
    # arbitrary range" endpoint.
    found: list[NetBoxIPAddress] = []
    for p in prefixes:
        offset = 0
        while True:
            chunk = _client_prefix_addresses(self, p.prefix, limit=100,
                                             offset=offset)
            for addr in chunk["addresses"]:
                try:
                    ip = ipaddress.ip_address(addr.bare_ip)
                except ValueError:
                    continue
                if start_ip <= ip <= end_ip:
                    found.append(addr)
            if chunk["next_offset"] is None:
                break
            offset = chunk["next_offset"]
    found.sort(key=lambda a: ipaddress.ip_address(a.bare_ip))
    result["addresses"] = found
    result["total_in_range"] = len(found)
    return result


def _common_prefix_len(first, second) -> int:
    """Longest common prefix length of two addresses of the same
    family — the smallest network containing both."""
    max_bits = first.max_prefixlen
    xor = int(first) ^ int(second)
    return max_bits - xor.bit_length()


def _prefix_overlaps_range(prefix: str, start, end) -> bool:
    try:
        network = ipaddress.ip_network(prefix)
    except ValueError:
        return False
    return (int(network.network_address) <= int(end)
            and int(network.broadcast_address) >= int(start))


def _client_search_names(self, name: str) -> list:
    """Name lookup (brief §2.4): three kinds of call, merged and
    ranked in the backend. Exact DNS name first, then exact device
    name, then exact VM name, then substring matches (IPs, devices,
    VMs). Cap 50 per source, 100 total. Each row is a dict with a
    `kind` label; a device and its primary IP are separate rows that
    link to each other, never merged."""
    rows: list[dict] = []
    seen: set[tuple[str, int]] = set()

    def _add(kind: str, obj_id: int, row: dict) -> None:
        key = (kind, obj_id)
        if key in seen or len(rows) >= 100:
            return
        seen.add(key)
        row = dict(row)
        row["kind"] = kind
        rows.append(row)

    needle = name.strip().lower()
    # 1. IP addresses: exact dns_name.
    page = _client_get_list(self, "/api/ipam/ip-addresses/",
                            params={"dns_name": name, "limit": 50})
    exact_ips = [_parse_ipaddress(r, self.base_url) for r in page["results"]]
    # 2. Devices and VMs: exact name.
    dev_page = _client_get_list(self, "/api/dcim/devices/",
                                params={"name": name, "limit": 50})
    exact_devices = [_parse_device(r) for r in dev_page["results"]]
    vm_page = _client_get_list(self, "/api/virtualization/virtual-machines/",
                               params={"name": name, "limit": 50})
    exact_vms = [_parse_vm(r) for r in vm_page["results"]]
    # 3. Substring: IPs, devices, VMs.
    page = _client_get_list(self, "/api/ipam/ip-addresses/",
                            params={"q": name, "limit": 50})
    sub_ips = [_parse_ipaddress(r, self.base_url) for r in page["results"]]
    dev_page = _client_get_list(self, "/api/dcim/devices/",
                                params={"q": name, "limit": 50})
    sub_devices = [_parse_device(r) for r in dev_page["results"]]
    vm_page = _client_get_list(self, "/api/virtualization/virtual-machines/",
                               params={"q": name, "limit": 50})
    sub_vms = [_parse_vm(r) for r in vm_page["results"]]

    def _ip_row(ip: NetBoxIPAddress) -> dict:
        return {"id": ip.id, "name": ip.dns_name or ip.address,
                "address": ip.address, "status": ip.status,
                "dns_name": ip.dns_name, "tenant": ip.tenant,
                "vrf": ip.vrf, "vrf_rd": ip.vrf_rd,
                "assigned_object_name": ip.assigned_object_name,
                "assigned_device_name": ip.assigned_device_name,
                "display_url": ip.display_url}

    def _dev_row(d: NetBoxDevice) -> dict:
        return {"id": d.id, "name": d.name, "address": d.primary_ip,
                "status": d.status, "site": d.site, "role": d.role,
                "tags": d.tags}

    def _vm_row(v: NetBoxVM) -> dict:
        return {"id": v.id, "name": v.name, "address": v.primary_ip,
                "status": v.status, "cluster": v.cluster,
                "role": v.role, "tenant": v.tenant}

    # Rank 1: exact DNS-name match.
    for ip in exact_ips:
        if (ip.dns_name or "").lower() == needle:
            _add("ip_address", ip.id, _ip_row(ip))
    # Rank 2: exact device name, then exact VM name.
    for d in exact_devices:
        if d.name.lower() == needle:
            _add("device", d.id, _dev_row(d))
    for v in exact_vms:
        if v.name.lower() == needle:
            _add("virtual_machine", v.id, _vm_row(v))
    # Rank 3: substring matches, IPs then devices then VMs.
    for ip in sub_ips:
        _add("ip_address", ip.id, _ip_row(ip))
    for d in sub_devices:
        _add("device", d.id, _dev_row(d))
    for v in sub_vms:
        _add("virtual_machine", v.id, _vm_row(v))
    return rows


def _client_prefix_addresses_in_range(self, prefix: str, start: str, end: str,
                                      limit: int = 50, offset: int = 0) -> dict:
    """The IPs inside an arbitrary range, paged — used by
    GET /netbox/prefix/{id}/addresses?range_start&range_end so the
    range table pages identically to the prefix table. Pages the
    parent list (100 at a time) and filters client-side. Guarded
    like lookup_range: a parent holding more than
    RANGE_MAX_ADDRESSES addresses returns summary_only instead of
    a dump."""
    start_ip = ipaddress.ip_address(start)
    end_ip = ipaddress.ip_address(end)
    count_page = _client_get_list(
        self, "/api/ipam/ip-addresses/",
        params={"parent": prefix, "limit": 1, "offset": 0})
    if count_page["count"] > RANGE_MAX_ADDRESSES:
        return {"addresses": [], "count": count_page["count"],
                "next_offset": None, "summary_only": True}
    found: list[NetBoxIPAddress] = []
    chunk_offset = 0
    while True:
        chunk = _client_prefix_addresses(self, prefix, limit=100,
                                         offset=chunk_offset)
        for addr in chunk["addresses"]:
            try:
                ip = ipaddress.ip_address(addr.bare_ip)
            except ValueError:
                continue
            if start_ip <= ip <= end_ip:
                found.append(addr)
        if chunk["next_offset"] is None:
            break
        chunk_offset = chunk["next_offset"]
    found.sort(key=lambda a: ipaddress.ip_address(a.bare_ip))
    page = found[offset:offset + limit]
    next_offset = offset + len(page) if offset + len(page) < len(found) else None
    return {"addresses": page, "count": len(found),
            "next_offset": next_offset, "summary_only": False}


# Attach the IPAM methods to NetBoxClient (kept as module-level
# functions above so the new section reads as one block).
NetBoxClient._get_list = _client_get_list  # type: ignore[attr-defined]
NetBoxClient.lookup_ip = _client_lookup_ip  # type: ignore[attr-defined]
NetBoxClient.lookup_prefix = _client_lookup_prefix  # type: ignore[attr-defined]
NetBoxClient.prefix_addresses = _client_prefix_addresses  # type: ignore[attr-defined]
NetBoxClient.prefix_children = _client_prefix_children  # type: ignore[attr-defined]
NetBoxClient.prefix_ranges = _client_prefix_ranges  # type: ignore[attr-defined]
NetBoxClient.prefix_available_ips = _client_prefix_available_ips  # type: ignore[attr-defined]
NetBoxClient.get_prefix = _client_get_prefix  # type: ignore[attr-defined]
NetBoxClient.get_ip_address = _client_get_ip_address  # type: ignore[attr-defined]
NetBoxClient.lookup_range = _client_lookup_range  # type: ignore[attr-defined]
NetBoxClient.search_names = _client_search_names  # type: ignore[attr-defined]
NetBoxClient.prefix_addresses_in_range = _client_prefix_addresses_in_range  # type: ignore[attr-defined]
