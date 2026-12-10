"""NetBox write-back (1.35.0; object-type filter 1.35.5;
scan IP inventory scope 1.35.8; per-run site selection, slug
overrides, collapsible/searchable cards and a scheduled run
1.35.9) — review-first.

The existing NetBox browser/lookup (services/netbox.py) stays read-only
and per-user. Write-back is a system-level automation path with its
own write token, OFF by default:

- enabled=false means NO NetBox writes. Preflight/dry-run only GET.
- mode review (default): assisted dependency bootstrap, but apply
  requires the exact approved diff hash. assisted: same bootstrap,
  auto-apply only when the auto-apply gate is also on. strict:
  existing catalogue objects only — missing dependencies queue.
- Site/tenant are never invented from scan evidence: they come from
  an existing matched device, a mapping rule, the most-specific
  containing NetBox prefix, or an explicitly configured default.
- The custom tag is union-applied; existing tags are preserved.
- No deletes: the write client refuses DELETE outright. Undo is
  audit-only in this slice (history shows what was created/changed;
  targeted undo is deferred, per the brief's recommended path).
- The write token is never returned, logged or stored in run rows.

Candidate evidence: devices + device_interfaces + device_vlans +
device_neighbours, SNMP entity rows (snmp_results kind=entity — the
only durable entPhysical record; there is no normalised module table)
and rich CDP/LLDP rows (neighbour_results / snmp_results neighbours).

Object-type filter (1.35.5): the operator selects which discovery /
inventory object types write back (devices, interfaces, IP addresses,
prefixes, VLANs, modules, platforms, neighbours, cables, supporting
catalogue objects). Selection is dependency-aware — prerequisites are
auto-included (an IP needs its interface, device and the required
site/type/role/manufacturer/tag; a cable needs both endpoint
interfaces, their devices and any neighbour-only device; a module
needs its device plus module type/bay). When no selection has been
saved, behaviour is exactly the pre-filter behaviour, derived from
the legacy neighbour/cable/prefix toggles.

Scan IP inventory scope (1.35.8): an explicit scope can select
scan-discovered inventory (not only SNMP/CDP/LLDP) by date/time
(first/last seen or scan time, presets + custom), single IPs, IP
ranges, CIDR subnets include/exclude, scan/profile/type/source,
device class/vendor/hostname, alive/recent only, plus a per-run
object-type selection. No scope = legacy discovery candidates only,
so a plain dry-run/auto-apply never silently expands. The scope is
bound into the diff hash and the run snapshot; apply re-plans with
exactly that scope. Saved scope presets live in one Setting row
(JSON, no migration). NetBox custom fields are never invented —
evidence rides in standard fields (dns_name, description on create /
fill-if-empty, MAC on the interface, tag union) and the run diff.

Site selection (per run, in scope.site): Auto keeps the resolution
order above (mapping rule -> neighbour inheritance -> containing
prefix -> existing device -> configured default). Choosing an
existing NetBox site or naming a new one on the Write-back page
overrides that order for every candidate in the run; the choice is
bound into the scope, diff hash and run snapshot, and apply re-plans
with exactly that choice. A new site is created only on approved
apply in review/assisted mode and queues unresolved in strict mode;
an existing-site choice that no longer matches NetBox queues rather
than silently creating or substituting a site. Untouched (Auto)
preserves the configured default-site behaviour exactly.

Slug overrides (per run, in scope.slugs): the Write-back page
"Slugs" card sets name+slug for tag, tenant and role (applied to
every candidate in the run, overriding mapping/default/existing)
and for the manufacturer / device-type / platform placeholders
(used only when discovery has no evidence for that object — real
discovered values are never overwritten). The site name/slug in
that card is the same scope.site choice, not a second copy.
Untouched fields preserve the configured settings exactly. An
explicit name/slug that clashes with a different existing NetBox
object queues unresolved — existing objects are never renamed.

Scheduled run (1.35.9): one schedule stored as JSON in a Setting
row (no migration), checked every minute by Celery Beat. OFF and
dry-run-only by default. Saving captures a snapshot of the page
selections (scope/site/slugs/object types); later page edits do
not change it until saved again. Auto-apply additionally requires
the global enabled + assisted mode + auto-apply gates; review and
strict never auto-apply. Missed runs collapse to one catch-up run,
then the next occurrence is computed from now (no retry storm).
A run lock (Setting row, stale after 12 minutes) prevents
concurrent write-back runs; an overlapping scheduled run is
skipped and audited. Nothing is ever deleted.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import os
import re
import uuid as _uuid
from dataclasses import dataclass, field, replace as _dc_replace
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

import httpx
from sqlalchemy.orm import Session

from ..models import (
    AssetClass, Device, DeviceFieldProvenance, DeviceInterface,
    DeviceNeighbour, DeviceVlan, NetBoxMappingRule, NetBoxObjectLink,
    NetBoxSyncItem, NetBoxSyncRun, Scan, ScanProfile, Setting,
    engine_result_model,
)
from .netbox import MASKED_SECRET, NetBoxError, NetBoxNotConfigured

logger = logging.getLogger("mosnic.netbox_writeback")

WRITEBACK_DEFAULTS = {
    "netbox_writeback_enabled": "false",
    "netbox_writeback_mode": "review",
    "netbox_write_url": "",
    "netbox_write_token": "",
    "netbox_writeback_tag_name": "MosNIC discovered",
    "netbox_writeback_tag_slug": "mosnic-discovered",
    "netbox_writeback_default_site_name": "",
    "netbox_writeback_default_site_slug": "",
    "netbox_writeback_use_default_site": "false",
    "netbox_writeback_default_tenant_name": "",
    "netbox_writeback_default_tenant_slug": "",
    "netbox_writeback_default_role_name": "Network device",
    "netbox_writeback_default_role_slug": "network-device",
    "netbox_writeback_placeholder_manufacturer": "Unknown",
    "netbox_writeback_placeholder_device_type": "Unknown network device",
    "netbox_writeback_placeholder_platform": "",
    "netbox_writeback_placeholder_manufacturer_slug": "",
    "netbox_writeback_placeholder_device_type_slug": "",
    "netbox_writeback_placeholder_platform_slug": "",
    "netbox_writeback_prefix_bootstrap": "false",
    "netbox_writeback_neighbour_creation": "false",
    "netbox_writeback_cable_creation": "false",
    "netbox_writeback_auto_apply": "false",
    # Object-type filter (1.35.5): JSON list of selected types, or ""
    # when never saved — "" preserves pre-filter behaviour exactly
    # (derived from the legacy toggles above).
    "netbox_writeback_object_types": "",
}

# Selectable object types, in UI order, with plain-language labels and
# the prerequisites each one auto-includes. "supporting" is the
# catalogue layer (tag, site, tenant, manufacturer, device type,
# role); required supporting objects are auto-included whenever a
# selected type needs them, while optional ones (tenant) are only
# planned when supporting itself is selected.
OBJECT_TYPES = (
    "devices", "interfaces", "ip_addresses", "prefixes", "vlans",
    "modules", "platforms", "neighbours", "cables", "supporting",
)
OBJECT_TYPE_LABELS = {
    "devices": "Devices",
    "interfaces": "Interfaces",
    "ip_addresses": "IP addresses",
    "prefixes": "Prefixes",
    "vlans": "VLANs",
    "modules": "Modules",
    "platforms": "Platforms",
    "neighbours": "CDP/LLDP neighbours",
    "cables": "Cables",
    "supporting": "Supporting catalogue objects",
}
OBJECT_TYPE_HINTS = {
    "devices": "Discovered devices, with site, type, role and tag.",
    "interfaces": "Device interfaces. Auto-includes devices.",
    "ip_addresses": "Interface IP addresses. Auto-includes interfaces "
                    "and devices.",
    "prefixes": "Prefixes from interface masks, scoped to the site.",
    "vlans": "VLANs seen on devices, scoped to the site.",
    "modules": "SNMP entity modules. Auto-includes devices and the "
               "module type/bay catalogue.",
    "platforms": "Operating-system platforms from discovery.",
    "neighbours": "Neighbour-only devices seen via CDP/LLDP. "
                  "Auto-includes devices.",
    "cables": "Cables from CDP/LLDP links. Auto-includes interfaces, "
              "devices and neighbours.",
    "supporting": "Tag, site, tenant, manufacturer, device type and "
                  "role. Required ones are always auto-included; "
                  "selecting this also plans optional ones (tenant).",
}
# Direct prerequisites; the effective selection is the transitive
# closure. Supporting is a prerequisite of everything that creates
# objects, but only its required members are forced (see above).
OBJECT_TYPE_DEPS = {
    "devices": ("supporting",),
    "interfaces": ("devices", "supporting"),
    "ip_addresses": ("interfaces", "devices", "supporting"),
    "prefixes": ("supporting",),
    "vlans": ("supporting",),
    "modules": ("devices", "supporting"),
    "platforms": ("supporting",),
    "neighbours": ("devices", "supporting"),
    "cables": ("interfaces", "devices", "neighbours", "supporting"),
    "supporting": (),
}
OBJECT_TYPE_PRESETS = {
    "devices_only": ["devices", "supporting"],
    "devices_and_ips": ["devices", "interfaces", "ip_addresses",
                        "supporting"],
    "ipam_only": ["prefixes", "vlans", "supporting"],
    "full_inventory": list(OBJECT_TYPES),
}


def parse_object_types(value) -> list | None:
    """Selected types from the stored setting; None = never saved."""
    if value is None:
        return None
    if isinstance(value, (list, tuple)):
        raw = list(value)
    else:
        text = str(value).strip()
        if not text:
            return None
        try:
            parsed = json.loads(text)
            raw = parsed if isinstance(parsed, list) else text.split(",")
        except ValueError:
            raw = text.split(",")
    selected = []
    for entry in raw:
        kind = str(entry).strip().lower()
        if kind not in OBJECT_TYPES:
            raise ValueError(
                f"Unknown NetBox write-back object type: {entry!r} "
                f"(choose from {', '.join(OBJECT_TYPES)})")
        if kind not in selected:
            selected.append(kind)
    return [k for k in OBJECT_TYPES if k in selected]


def effective_object_types(selected) -> list:
    """Transitive dependency closure of a selection, in UI order."""
    effective = set(selected or [])
    changed = True
    while changed:
        changed = False
        for kind in list(effective):
            for dep in OBJECT_TYPE_DEPS[kind]:
                if dep not in effective:
                    effective.add(dep)
                    changed = True
    return [k for k in OBJECT_TYPES if k in effective]


def legacy_object_types(prefix_bootstrap: bool, neighbour_creation: bool,
                        cable_creation: bool) -> list:
    """Pre-filter behaviour as a selection (all core types on)."""
    selected = ["devices", "interfaces", "ip_addresses", "vlans",
                "modules", "platforms", "supporting"]
    if prefix_bootstrap:
        selected.append("prefixes")
    if neighbour_creation:
        selected.append("neighbours")
    if cable_creation:
        selected.append("cables")
    return [k for k in OBJECT_TYPES if k in selected]
# --- scan IP inventory scope (1.35.8) --------------------------------------
# A scope is a plain JSON dict (UI/API/preset/run-snapshot friendly).
# parse_scope canonicalises + validates it and resolves relative date
# presets to absolute UTC bounds once, so the diff hash and a later
# apply re-plan see exactly the same scope.
SCOPE_CANDIDATE_SOURCES = ("discovery", "scan_inventory", "all")
SCOPE_DATE_PRESETS = ("all", "today", "24h", "7d", "30d", "90d", "custom")
SCOPE_DATE_FIELDS = ("last_seen", "first_seen", "scan_time")
SCOPE_STATUSES = ("active", "inactive", "unknown")
SCOPE_PRESETS_KEY = "netbox_writeback_scope_presets"
SCOPE_PRESETS_MAX = 20
SITE_SELECTION_MODES = ("auto", "existing", "new")
_SCAN_TYPES = ("quick", "standard", "full", "udp", "service", "os",
               "comprehensive", "vuln", "vulnerability", "custom",
               "masscan", "zmap")


def _scope_str_list(raw, key, limit=100):
    if raw is None:
        return []
    if isinstance(raw, str):
        raw = re.split(r"[,\n;]+", raw)
    if not isinstance(raw, (list, tuple)):
        raise ValueError(f"scope.{key} must be a list")
    out = []
    for entry in raw:
        v = str(entry).strip()
        if v and v not in out:
            out.append(v)
    if len(out) > limit:
        raise ValueError(f"scope.{key} has too many entries (max {limit})")
    return out


def _parse_ip_entry(entry, key):
    """One include/exclude entry: single IP, CIDR, or start-end range."""
    text = str(entry).strip()
    try:
        if "/" in text:
            return str(ipaddress.ip_network(text, strict=False))
        if "-" in text:
            start, _, end = text.partition("-")
            lo = ipaddress.ip_address(start.strip())
            hi = ipaddress.ip_address(end.strip())
            if lo.version != hi.version or int(hi) < int(lo):
                raise ValueError
            return f"{lo}-{hi}"
        return str(ipaddress.ip_address(text))
    except ValueError:
        raise ValueError(
            f"scope.{key} entry {entry!r} is not an IP, CIDR subnet "
            f"or start-end IP range") from None


def _ip_in_entry(ip, entry) -> bool:
    try:
        addr = ipaddress.ip_address(str(ip).split("/")[0])
        if "/" in entry:
            return addr in ipaddress.ip_network(entry)
        if "-" in entry:
            lo, _, hi = entry.partition("-")
            return (addr.version == ipaddress.ip_address(lo).version
                    and int(ipaddress.ip_address(lo)) <= int(addr)
                    <= int(ipaddress.ip_address(hi)))
        return addr == ipaddress.ip_address(entry)
    except ValueError:
        return False


def ip_matches_scope_entries(ip, include, exclude) -> bool:
    if include and not any(_ip_in_entry(ip, e) for e in include):
        return False
    return not any(_ip_in_entry(ip, e) for e in (exclude or []))


def _parse_scope_dt(value, key):
    if value in (None, ""):
        return None
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        raise ValueError(f"scope.{key} is not an ISO date/time") from None
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def parse_site_selection(raw) -> dict:
    """Canonical per-run site choice (scope.site).

    auto     — mapping rule / containing prefix / existing device /
               configured default, exactly as before this feature.
    existing — a NetBox site picked from the read-only site list
               (netbox_id + the name/slug seen when picked, so a
               renamed/deleted site queues instead of substituting).
    new      — operator-typed name + slug (auto-derived when blank);
               created on approved apply in review/assisted, queued
               unresolved in strict mode.
    save_as_default records that the operator also asked for this
    site to become the configured default (the UI saves that via the
    config endpoint before the dry-run; planning itself never
    mutates settings).
    """
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ValueError("scope.site must be an object")
    mode = str(raw.get("mode") or "auto").strip().lower()
    if mode not in SITE_SELECTION_MODES:
        raise ValueError("scope.site.mode must be auto, existing or new")
    if mode == "auto":
        return {"mode": "auto", "netbox_id": None, "name": None,
                "slug": None, "save_as_default": False}
    name = str(raw.get("name") or "").strip()
    if not name:
        raise ValueError("scope.site.name is required when a site is "
                         "chosen on the Write-back page")
    if len(name) > 100:
        raise ValueError("scope.site.name must be at most 100 characters")
    if any(ord(c) < 32 for c in name):
        raise ValueError("scope.site.name must not contain control "
                         "characters")
    slug = validate_slug(raw.get("slug") or slugify(name), "scope.site.slug")
    if not slug:
        raise ValueError("scope.site.slug must not be empty")
    if len(slug) > 100:
        raise ValueError("scope.site.slug must be at most 100 characters")
    netbox_id = raw.get("netbox_id")
    if mode == "existing":
        try:
            netbox_id = int(netbox_id)
        except (TypeError, ValueError):
            raise ValueError("scope.site.netbox_id is required when an "
                             "existing NetBox site is chosen") from None
        if netbox_id <= 0:
            raise ValueError("scope.site.netbox_id must be positive")
    else:
        netbox_id = None
    return {"mode": mode, "netbox_id": netbox_id, "name": name,
            "slug": slug,
            "save_as_default": bool(raw.get("save_as_default"))}


def site_selection_label(site) -> str:
    """Plain-words chosen site for diffs/previews/reports."""
    if not site or site.get("mode") in (None, "auto"):
        return "Auto (mapping / prefix / default)"
    if site.get("mode") == "existing":
        return f"{site.get('name')} ({site.get('slug')}, existing NetBox site)"
    return f"{site.get('name')} ({site.get('slug')}, new site)"


SLUG_OVERRIDE_KINDS = ("tag", "tenant", "role", "manufacturer",
                       "device_type", "platform")
SLUG_OVERRIDE_LABELS = {
    "tag": "Tag", "tenant": "Tenant", "role": "Role",
    "manufacturer": "Manufacturer (placeholder)",
    "device_type": "Device type (placeholder)",
    "platform": "Platform (placeholder)",
}


def parse_slug_overrides(raw) -> dict:
    """Canonical per-run slug choices (scope.slugs).

    Each kind is None (untouched — configured settings apply) or
    {"name": ..., "slug": ...} with the slug auto-derived from the
    name when blank. Site is deliberately not here: it is the
    scope.site choice, shown in the same card but stored once.
    """
    out = {kind: None for kind in SLUG_OVERRIDE_KINDS}
    out["save_as_defaults"] = False
    if raw is None:
        return out
    if not isinstance(raw, dict):
        raise ValueError("scope.slugs must be an object")
    unknown = sorted(set(raw) - set(SLUG_OVERRIDE_KINDS)
                     - {"save_as_defaults"})
    if unknown:
        raise ValueError(f"scope.slugs unknown field(s): {unknown}")
    for kind in SLUG_OVERRIDE_KINDS:
        entry = raw.get(kind)
        if entry is None:
            continue
        if not isinstance(entry, dict):
            raise ValueError(f"scope.slugs.{kind} must be an object")
        name = str(entry.get("name") or "").strip()
        if not name:
            raise ValueError(
                f"scope.slugs.{kind}.name is required when a "
                f"{kind} slug is set on the Write-back page")
        if len(name) > 100:
            raise ValueError(
                f"scope.slugs.{kind}.name must be at most 100 characters")
        if any(ord(c) < 32 for c in name):
            raise ValueError(
                f"scope.slugs.{kind}.name must not contain control "
                "characters")
        slug = validate_slug(entry.get("slug") or slugify(name),
                             f"scope.slugs.{kind}.slug")
        if not slug or len(slug) > 100:
            raise ValueError(
                f"scope.slugs.{kind}.slug must be 1-100 characters")
        out[kind] = {"name": name, "slug": slug}
    out["save_as_defaults"] = bool(raw.get("save_as_defaults"))
    return out


def slug_overrides_label(slugs) -> str:
    """Plain-words slug choices for diffs/previews/reports."""
    if not slugs:
        return "Configured defaults"
    parts = [f"{SLUG_OVERRIDE_LABELS[kind]} {slugs[kind]['name']} "
             f"({slugs[kind]['slug']})"
             for kind in SLUG_OVERRIDE_KINDS if slugs.get(kind)]
    return "; ".join(parts) if parts else "Configured defaults"


def parse_scope(raw, now=None) -> dict | None:
    """Canonical scope dict, or None when no scope was supplied."""
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ValueError("scope must be an object")
    if not raw:
        return None
    now = now or datetime.utcnow()
    source = str(raw.get("candidate_source") or "discovery").strip().lower()
    if source not in SCOPE_CANDIDATE_SOURCES:
        raise ValueError("scope.candidate_source must be discovery, "
                         "scan_inventory or all")
    preset = str(raw.get("date_preset") or "all").strip().lower()
    if preset not in SCOPE_DATE_PRESETS:
        raise ValueError(f"scope.date_preset must be one of "
                         f"{', '.join(SCOPE_DATE_PRESETS)}")
    date_field = str(raw.get("date_field") or "last_seen").strip().lower()
    if date_field not in SCOPE_DATE_FIELDS:
        raise ValueError("scope.date_field must be last_seen, "
                         "first_seen or scan_time")
    date_from = _parse_scope_dt(raw.get("date_from"), "date_from")
    date_to = _parse_scope_dt(raw.get("date_to"), "date_to")
    if preset == "today":
        date_from = now.replace(hour=0, minute=0, second=0, microsecond=0)
        date_to = None
    elif preset in ("24h", "7d", "30d", "90d"):
        days = {"24h": 1, "7d": 7, "30d": 30, "90d": 90}[preset]
        date_from, date_to = now - timedelta(days=days), None
    elif preset == "all":
        date_from = date_to = None
    if date_from and date_to and date_from > date_to:
        raise ValueError("scope date_from must be before date_to")
    include = [_parse_ip_entry(e, "include")
               for e in _scope_str_list(raw.get("include"), "include", 200)]
    exclude = [_parse_ip_entry(e, "exclude")
               for e in _scope_str_list(raw.get("exclude"), "exclude", 200)]
    scan_ids = _scope_str_list(raw.get("scan_ids"), "scan_ids", 50)
    profile_ids = _scope_str_list(raw.get("profile_ids"), "profile_ids", 50)
    for key, ids in (("scan_ids", scan_ids), ("profile_ids", profile_ids)):
        for value in ids:
            try:
                _uuid.UUID(value)
            except (ValueError, AttributeError):
                raise ValueError(f"scope.{key} entry {value!r} is not "
                                 f"an id") from None
    scan_types = [t.lower() for t in
                  _scope_str_list(raw.get("scan_types"), "scan_types", 20)]
    bad = [t for t in scan_types if t not in _SCAN_TYPES]
    if bad:
        raise ValueError(f"scope.scan_types unknown: {', '.join(bad)}")
    sources = [t.lower() for t in
               _scope_str_list(raw.get("sources"), "sources", 20)]
    if any(not re.fullmatch(r"[a-z0-9_-]+", t) for t in sources):
        raise ValueError("scope.sources entries must be plain names")
    statuses = [t.lower() for t in
                _scope_str_list(raw.get("statuses"), "statuses", 10)]
    bad = [t for t in statuses if t not in SCOPE_STATUSES]
    if bad:
        raise ValueError(f"scope.statuses unknown: {', '.join(bad)}")
    recent_days = raw.get("recent_days")
    if recent_days in (None, "", 0):
        recent_days = None
    else:
        try:
            recent_days = int(recent_days)
        except (TypeError, ValueError):
            raise ValueError("scope.recent_days must be a number") from None
        if not 1 <= recent_days <= 3650:
            raise ValueError("scope.recent_days must be 1-3650")
    hostname = str(raw.get("hostname_contains") or "").strip()[:200]
    object_types = raw.get("object_types")
    if object_types is not None:
        object_types = parse_object_types(object_types)
    return {
        "candidate_source": source,
        "date_preset": preset, "date_field": date_field,
        "date_from": date_from.isoformat() if date_from else None,
        "date_to": date_to.isoformat() if date_to else None,
        "include": include, "exclude": exclude,
        "scan_ids": scan_ids, "profile_ids": profile_ids,
        "scan_types": scan_types, "sources": sources,
        "device_types": _scope_str_list(raw.get("device_types"),
                                        "device_types", 50),
        "vendors": _scope_str_list(raw.get("vendors"), "vendors", 50),
        "hostname_contains": hostname,
        "statuses": statuses,
        "alive_only": bool(raw.get("alive_only")),
        "recent_days": recent_days,
        "include_archived": bool(raw.get("include_archived")),
        "object_types": object_types,
        "site": parse_site_selection(raw.get("site")),
        "slugs": parse_slug_overrides(raw.get("slugs")),
    }


def scope_summary(scope) -> dict:
    """Counts/labels only — safe for reports/widgets (no IPs)."""
    if not scope:
        return {"scoped": False}
    return {
        "scoped": True,
        "candidate_source": scope.get("candidate_source"),
        "date_preset": scope.get("date_preset"),
        "date_field": scope.get("date_field"),
        "include_entries": len(scope.get("include") or []),
        "exclude_entries": len(scope.get("exclude") or []),
        "scan_ids": len(scope.get("scan_ids") or []),
        "profile_ids": len(scope.get("profile_ids") or []),
        "scan_types": scope.get("scan_types") or [],
        "sources": scope.get("sources") or [],
        "alive_only": bool(scope.get("alive_only")),
        "recent_days": scope.get("recent_days"),
        "object_types": scope.get("object_types"),
        "site": scope.get("site") or parse_site_selection(None),
        "site_label": site_selection_label(scope.get("site")),
        "slugs": scope.get("slugs") or parse_slug_overrides(None),
        "slugs_label": slug_overrides_label(scope.get("slugs")),
    }


def _device_sources_map(db, devices) -> dict:
    """device_id -> source names evidenced in MosNIC (scan/snmp/...)."""
    out = {}
    neighbour_protocols = {}
    try:
        for nb in db.query(DeviceNeighbour).all():
            neighbour_protocols.setdefault(
                str(nb.device_id), set()).add((nb.protocol or "").lower())
    except Exception:
        pass
    iface_devices = set()
    try:
        iface_devices = {str(r[0]) for r in
                         db.query(DeviceInterface.device_id).distinct()}
    except Exception:
        pass
    for d in devices:
        sources = {"scan"}
        if d.snmp_sysname or d.snmp_sysdescr or d.snmp_sysobjectid \
                or str(d.id) in iface_devices:
            sources.add("snmp")
        if d.wmi_hostname or d.wmi_os_name:
            sources.add("wmi")
        sources |= {p for p in neighbour_protocols.get(str(d.id), set())
                    if p}
        raw = d.device_sources if isinstance(d.device_sources, dict) else {}
        for key, value in raw.items():
            if isinstance(value, (list, tuple)):
                sources |= {str(v).lower() for v in value}
            elif value:
                sources.add(str(key).lower())
        out[str(d.id)] = sorted(sources)
    return out


def _interface_ips_map(db) -> dict:
    out = {}
    try:
        for iface in db.query(DeviceInterface).all():
            ips = []
            for entry in iface.ip_addresses or []:
                raw = entry.get("address") if isinstance(entry, dict) \
                    else entry
                if raw:
                    ips.append(str(raw).split("/")[0])
            if ips:
                out.setdefault(str(iface.device_id), []).extend(ips)
    except Exception:
        pass
    return out


def _scan_matches(db, scope):
    """(scans, neighbour device ids) for scan/profile/type/date filters.

    A device belongs to a scan when it was seen inside the scan window
    and its IP is inside the scan targets (the reports precedent —
    there is no device<->scan FK), or a neighbour row carries the
    scan id. Returns None when no scan filter applies.
    """
    date_field = scope.get("date_field")
    date_from = _parse_scope_dt(scope.get("date_from"), "date_from")
    date_to = _parse_scope_dt(scope.get("date_to"), "date_to")
    wants = bool(scope.get("scan_ids") or scope.get("profile_ids")
                 or scope.get("scan_types")
                 or (date_field == "scan_time" and (date_from or date_to)))
    if not wants:
        return None
    query = db.query(Scan)
    if scope.get("scan_ids"):
        query = query.filter(Scan.id.in_(
            [_uuid.UUID(v) for v in scope["scan_ids"]]))
    if scope.get("profile_ids"):
        query = query.filter(Scan.profile_id.in_(
            [_uuid.UUID(v) for v in scope["profile_ids"]]))
    if scope.get("scan_types"):
        query = query.filter(Scan.scan_type.in_(scope["scan_types"]))
    scans = query.all()
    if date_field == "scan_time" and (date_from or date_to):
        def scan_time(scan):
            return scan.start_time or scan.created_at
        scans = [sc for sc in scans if scan_time(sc) and
                 (not date_from or scan_time(sc) >= date_from) and
                 (not date_to or scan_time(sc) <= date_to)]
    neighbour_devices = set()
    if scans:
        try:
            neighbour_devices = {str(r[0]) for r in db.query(
                DeviceNeighbour.device_id).filter(
                DeviceNeighbour.scan_id.in_([sc.id for sc in scans]))}
        except Exception:
            neighbour_devices = set()
    return scans, neighbour_devices


def _device_in_scans(device, scans, neighbour_devices) -> bool:
    if str(device.id) in neighbour_devices:
        return True
    for scan in scans:
        start = scan.start_time or scan.created_at
        end = scan.end_time or scan.start_time or scan.created_at
        if not start or not device.last_seen:
            continue
        if not (start - timedelta(minutes=5) <= device.last_seen
                <= (end or start) + timedelta(minutes=5)):
            continue
        targets = list(scan.expanded_targets or []) or \
            list(scan.targets or [])
        entries = []
        for target in targets:
            try:
                entries.append(_parse_ip_entry(str(target), "targets"))
            except ValueError:
                continue  # hostname target: no IP evidence
        if not entries or any(_ip_in_entry(device.ip, e) for e in entries):
            return True
    return False


def select_scope_devices(db, scope) -> list:
    """Devices in scope, server-side filtered, IP-sorted."""
    query = db.query(Device)
    if not scope.get("include_archived"):
        query = query.filter(Device.archived.is_(False))
    date_from = _parse_scope_dt(scope.get("date_from"), "date_from")
    date_to = _parse_scope_dt(scope.get("date_to"), "date_to")
    if scope.get("date_field") in ("first_seen", "last_seen"):
        column = getattr(Device, scope["date_field"])
        if date_from:
            query = query.filter(column >= date_from)
        if date_to:
            query = query.filter(column <= date_to)
    if scope.get("alive_only"):
        query = query.filter(Device.status == "active")
    elif scope.get("statuses"):
        query = query.filter(Device.status.in_(scope["statuses"]))
    if scope.get("recent_days"):
        query = query.filter(Device.last_seen >=
                             datetime.utcnow() - timedelta(
                                 days=scope["recent_days"]))
    if scope.get("hostname_contains"):
        needle = f"%{scope['hostname_contains']}%"
        query = query.filter(
            Device.hostname.ilike(needle)
            | Device.snmp_sysname.ilike(needle)
            | Device.wmi_hostname.ilike(needle))
    devices = query.all()
    if scope.get("device_types"):
        wanted = {t.lower() for t in scope["device_types"]}
        class_names = {}
        try:
            class_names = {str(c.id): c.name for c in
                           db.query(AssetClass).all()}
        except Exception:
            pass
        devices = [d for d in devices if
                   (d.device_type or "").lower() in wanted
                   or (class_names.get(str(d.asset_class_id)) or "")
                   .lower() in wanted]
    if scope.get("vendors"):
        wanted = [v.lower() for v in scope["vendors"]]
        devices = [d for d in devices if any(
            v in (d.mac_vendor or "").lower() for v in wanted)]
    if scope.get("include") or scope.get("exclude"):
        iface_ips = _interface_ips_map(db)
        kept = []
        for d in devices:
            ips = [d.ip] + iface_ips.get(str(d.id), [])
            if any(ip_matches_scope_entries(
                    ip, scope.get("include"), scope.get("exclude"))
                    for ip in ips):
                kept.append(d)
        devices = kept
    scan_filter = _scan_matches(db, scope)
    if scan_filter is not None:
        scans, neighbour_devices = scan_filter
        devices = [d for d in devices
                   if _device_in_scans(d, scans, neighbour_devices)]
    if scope.get("sources"):
        sources_map = _device_sources_map(db, devices)
        wanted = set(scope["sources"])
        devices = [d for d in devices
                   if wanted & set(sources_map.get(str(d.id), []))]
    def ip_key(d):
        try:
            addr = ipaddress.ip_address(d.ip)
            return (addr.version, int(addr))
        except ValueError:
            return (9, 0)
    return sorted(devices, key=ip_key)


def preview_scope(db, scope, limit=25, offset=0) -> dict:
    """Scope preview: counts + a paginated sample. No NetBox contact."""
    limit = max(1, min(int(limit or 25), 100))
    offset = max(0, int(offset or 0))
    devices = select_scope_devices(db, scope)
    iface_ips = _interface_ips_map(db)
    sources_map = _device_sources_map(db, devices)
    class_names = {}
    try:
        class_names = {str(c.id): c.name for c in db.query(AssetClass).all()}
    except Exception:
        pass
    rows, ip_total = [], 0
    by_status, by_type, by_vendor = {}, {}, {}
    for d in devices:
        ips = sorted({d.ip} | set(iface_ips.get(str(d.id), [])))
        matching = [ip for ip in ips if ip_matches_scope_entries(
            ip, scope.get("include"), scope.get("exclude"))]
        ip_total += len(matching)
        by_status[d.status or "unknown"] = \
            by_status.get(d.status or "unknown", 0) + 1
        dtype = d.device_type or class_names.get(str(d.asset_class_id)) \
            or "unclassified"
        by_type[dtype] = by_type.get(dtype, 0) + 1
        if d.mac_vendor:
            by_vendor[d.mac_vendor] = by_vendor.get(d.mac_vendor, 0) + 1
        rows.append({
            "device_id": str(d.id), "ip": d.ip, "ips": matching,
            "hostname": d.hostname or d.snmp_sysname or d.wmi_hostname,
            "mac_address": d.mac_address, "vendor": d.mac_vendor,
            "device_type": dtype, "status": d.status,
            "first_seen": d.first_seen.isoformat() if d.first_seen else None,
            "last_seen": d.last_seen.isoformat() if d.last_seen else None,
            "sources": sources_map.get(str(d.id), ["scan"]),
        })
    warnings = []
    if scope.get("candidate_source") == "discovery":
        warnings.append("Candidate source is discovery only — "
                        "scan-only devices are excluded from the plan "
                        "even when they appear in this preview.")
    if not scope.get("include"):
        warnings.append("No include subnet/range/IP — every matching "
                        "device IP is in scope.")
    warnings.append("IPs without a known interface mask are written "
                    "as /32 (or /128); containing prefixes are only "
                    "planned from interface masks or include CIDRs — "
                    "no subnet is invented.")
    site = scope.get("site") or {}
    if site.get("mode") in ("existing", "new"):
        warnings.append(
            f"Site for this run: {site_selection_label(site)} — this "
            "overrides mapping rules, containing prefixes and the "
            "configured default for every candidate. Preview does not "
            "contact NetBox; the dry-run diff shows whether the site "
            "is a no-op (already in NetBox), a create (new site, "
            "review/assisted) or unresolved (strict mode, or the "
            "chosen site no longer matches NetBox).")
    slugs = scope.get("slugs") or {}
    if any(slugs.get(kind) for kind in SLUG_OVERRIDE_KINDS):
        warnings.append(
            f"Slugs for this run: {slug_overrides_label(slugs)} — "
            "tag/tenant/role apply to every candidate; manufacturer/"
            "device-type/platform set the placeholder used only when "
            "discovery has no evidence. Bound into the diff hash; "
            "a clash with a different existing NetBox object queues "
            "unresolved and nothing is renamed.")
    return {
        "scope": scope, "summary": scope_summary(scope),
        "total_devices": len(devices), "total_ips": ip_total,
        "by_status": by_status, "by_device_type": by_type,
        "by_vendor": dict(sorted(by_vendor.items(),
                                 key=lambda kv: -kv[1])[:20]),
        "limit": limit, "offset": offset,
        "sample": rows[offset:offset + limit],
        "warnings": warnings,
    }


def scope_options(db) -> dict:
    """Dropdown data for the scope UI (recent scans, profiles, ...)."""
    scans = db.query(Scan).order_by(Scan.created_at.desc()).limit(50).all()
    profiles = db.query(ScanProfile).order_by(ScanProfile.name).all()
    devices = db.query(Device).filter(Device.archived.is_(False)).all()
    return {
        "candidate_sources": list(SCOPE_CANDIDATE_SOURCES),
        "date_presets": list(SCOPE_DATE_PRESETS),
        "date_fields": list(SCOPE_DATE_FIELDS),
        "scan_types": list(_SCAN_TYPES),
        "statuses": list(SCOPE_STATUSES),
        "scans": [{
            "id": str(sc.id), "scan_type": sc.scan_type,
            "status": str(getattr(sc.status, "value", sc.status)),
            "targets": list(sc.targets or [])[:5],
            "created_at": sc.created_at.isoformat()
            if sc.created_at else None,
            "profile_id": str(sc.profile_id) if sc.profile_id else None,
        } for sc in scans],
        "profiles": [{"id": str(p.id), "name": p.name,
                      "scan_type": p.scan_type} for p in profiles],
        "device_types": sorted({d.device_type for d in devices
                                if d.device_type}),
        "vendors": sorted({d.mac_vendor for d in devices
                           if d.mac_vendor})[:100],
        "sources": ["scan", "snmp", "cdp", "lldp", "wmi"],
    }


def load_scope_presets(db) -> list:
    row = db.query(Setting).filter(Setting.key == SCOPE_PRESETS_KEY).first()
    if row is None or not row.value:
        return []
    try:
        parsed = json.loads(row.value)
    except ValueError:
        return []
    return parsed if isinstance(parsed, list) else []


def save_scope_preset(db, name, scope) -> list:
    name = str(name or "").strip()[:80]
    if not name:
        raise ValueError("Preset name must not be empty")
    presets = [p for p in load_scope_presets(db)
               if str(p.get("name") or "").lower() != name.lower()]
    if len(presets) >= SCOPE_PRESETS_MAX:
        raise ValueError(f"At most {SCOPE_PRESETS_MAX} scope presets")
    presets.append({"name": name, "scope": scope,
                    "updated_at": datetime.utcnow().isoformat()})
    presets.sort(key=lambda p: str(p.get("name") or "").lower())
    row = db.query(Setting).filter(Setting.key == SCOPE_PRESETS_KEY).first()
    if row is None:
        db.add(Setting(key=SCOPE_PRESETS_KEY, value=json.dumps(presets)))
    else:
        row.value = json.dumps(presets)
    db.commit()
    return presets


def delete_scope_preset(db, name) -> list:
    presets = load_scope_presets(db)
    kept = [p for p in presets
            if str(p.get("name") or "").lower()
            != str(name or "").strip().lower()]
    if len(kept) == len(presets):
        raise ValueError("Scope preset not found")
    row = db.query(Setting).filter(Setting.key == SCOPE_PRESETS_KEY).first()
    if row is not None:
        row.value = json.dumps(kept)
        db.commit()
    return kept


BOOL_KEYS = {
    "netbox_writeback_enabled", "netbox_writeback_use_default_site",
    "netbox_writeback_prefix_bootstrap",
    "netbox_writeback_neighbour_creation",
    "netbox_writeback_cable_creation", "netbox_writeback_auto_apply",
}
SLUG_KEYS = {
    "netbox_writeback_tag_slug", "netbox_writeback_default_site_slug",
    "netbox_writeback_default_tenant_slug",
    "netbox_writeback_default_role_slug",
    "netbox_writeback_placeholder_manufacturer_slug",
    "netbox_writeback_placeholder_device_type_slug",
    "netbox_writeback_placeholder_platform_slug",
}
MODES = ("review", "assisted", "strict")
SLUG_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")

ENDPOINTS = {
    "tag": "/api/extras/tags/",
    "site": "/api/dcim/sites/",
    "tenant": "/api/tenancy/tenants/",
    "manufacturer": "/api/dcim/manufacturers/",
    "device_type": "/api/dcim/device-types/",
    "role": "/api/dcim/device-roles/",
    "platform": "/api/dcim/platforms/",
    "device": "/api/dcim/devices/",
    "module_bay": "/api/dcim/module-bays/",
    "module_type": "/api/dcim/module-types/",
    "module": "/api/dcim/modules/",
    "interface": "/api/dcim/interfaces/",
    "vlan": "/api/ipam/vlans/",
    "prefix": "/api/ipam/prefixes/",
    "ip_address": "/api/ipam/ip-addresses/",
    "cable": "/api/dcim/cables/",
}
RANK = {k: i for i, k in enumerate([
    "tag", "site", "tenant", "manufacturer", "role", "platform",
    "device_type", "device", "module_type", "module_bay", "module",
    "vlan", "interface", "prefix", "ip_address", "cable"])}


def slugify(value: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", str(value or "").strip().lower()).strip("-")
    return slug[:100] or "unknown"


def validate_slug(value: str, key: str = "slug") -> str:
    v = str(value or "").strip().lower()
    if v and not SLUG_RE.match(v):
        raise ValueError(
            f"{key} must be a slug (lowercase letters, digits and hyphens)")
    return v


def validate_url(value: str, key: str = "netbox_write_url") -> str:
    url = str(value or "").strip().rstrip("/")
    if not url:
        return ""
    if len(url) > 255:
        raise ValueError(f"{key} is too long")
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"{key} must start with http:// or https://")
    if parsed.username or parsed.password:
        raise ValueError(f"{key} must not contain credentials")
    return url


def validate_writeback_value(key: str, value) -> str:
    """Canonical string for one write-back setting (settings API)."""
    if key in BOOL_KEYS:
        if isinstance(value, bool):
            return "true" if value else "false"
        if str(value).strip().lower() in ("true", "false"):
            return str(value).strip().lower()
        raise ValueError(f"{key} must be true or false")
    if key == "netbox_writeback_mode":
        v = str(value or "").strip().lower()
        if v not in MODES:
            raise ValueError("netbox_writeback_mode must be review, assisted or strict")
        return v
    if key == "netbox_write_url":
        return validate_url(value, key)
    if key == "netbox_write_token":
        token = str(value or "")
        if len(token) > 512:
            raise ValueError("netbox_write_token is too long")
        return token
    if key == "netbox_writeback_object_types":
        selected = parse_object_types(value)
        # "" resets to legacy (pre-filter) behaviour.
        return "" if selected is None else json.dumps(selected)
    if key in SLUG_KEYS:
        return validate_slug(value, key)
    v = str(value or "").strip()
    if len(v) > 255:
        raise ValueError(f"{key} is too long")
    if key == "netbox_writeback_tag_name" and not v:
        raise ValueError("netbox_writeback_tag_name must not be empty")
    return v


@dataclass
class WritebackConfig:
    enabled: bool = False
    mode: str = "review"
    url: str = ""
    token: str = field(default="", repr=False)
    tag_name: str = "MosNIC discovered"
    tag_slug: str = "mosnic-discovered"
    default_site_name: str = ""
    default_site_slug: str = ""
    use_default_site: bool = False
    default_tenant_name: str = ""
    default_tenant_slug: str = ""
    default_role_name: str = "Network device"
    default_role_slug: str = "network-device"
    placeholder_manufacturer: str = "Unknown"
    placeholder_device_type: str = "Unknown network device"
    placeholder_platform: str = ""
    placeholder_manufacturer_slug: str = ""
    placeholder_device_type_slug: str = ""
    placeholder_platform_slug: str = ""
    prefix_bootstrap: bool = False
    neighbour_creation: bool = False
    cable_creation: bool = False
    auto_apply: bool = False
    # Object-type filter: None = never saved (legacy behaviour);
    # otherwise the operator's explicit selection (may be empty).
    object_types: list | None = None

    @property
    def selected_object_types(self) -> list:
        if self.object_types is not None:
            return list(self.object_types)
        return legacy_object_types(self.prefix_bootstrap,
                                   self.neighbour_creation,
                                   self.cable_creation)

    @property
    def effective_object_types(self) -> list:
        return effective_object_types(self.selected_object_types)

    @property
    def auto_included_object_types(self) -> list:
        selected = set(self.selected_object_types)
        return [k for k in self.effective_object_types
                if k not in selected]

    def wants(self, kind: str) -> bool:
        """True when a type is in the effective (closure) selection."""
        return kind in self.effective_object_types

    def selected(self, kind: str) -> bool:
        """True when a type was explicitly/legacy selected."""
        return kind in self.selected_object_types

    @property
    def configured(self) -> bool:
        return bool(self.url and self.token)

    @property
    def assisted(self) -> bool:
        return self.mode in ("review", "assisted")

    def public(self) -> dict:
        """Config for the API/UI — the token itself is never included."""
        return {
            "enabled": self.enabled, "mode": self.mode,
            "url": self.url or None, "configured": self.configured,
            "has_write_token": bool(self.token),
            "tag_name": self.tag_name, "tag_slug": self.tag_slug,
            "default_site_name": self.default_site_name,
            "default_site_slug": self.default_site_slug,
            "use_default_site": self.use_default_site,
            "default_tenant_name": self.default_tenant_name,
            "default_tenant_slug": self.default_tenant_slug,
            "default_role_name": self.default_role_name,
            "default_role_slug": self.default_role_slug,
            "placeholder_manufacturer": self.placeholder_manufacturer,
            "placeholder_device_type": self.placeholder_device_type,
            "placeholder_platform": self.placeholder_platform,
            "placeholder_manufacturer_slug":
                self.placeholder_manufacturer_slug,
            "placeholder_device_type_slug":
                self.placeholder_device_type_slug,
            "placeholder_platform_slug": self.placeholder_platform_slug,
            "prefix_bootstrap": self.prefix_bootstrap,
            "neighbour_creation": self.neighbour_creation,
            "cable_creation": self.cable_creation,
            "auto_apply": self.auto_apply,
            "object_types": self.selected_object_types,
            "object_types_configured": self.object_types is not None,
            "effective_object_types": self.effective_object_types,
            "auto_included_object_types":
                self.auto_included_object_types,
            "object_type_catalogue": [
                {"id": kind, "label": OBJECT_TYPE_LABELS[kind],
                 "hint": OBJECT_TYPE_HINTS[kind],
                 "requires": list(OBJECT_TYPE_DEPS[kind])}
                for kind in OBJECT_TYPES],
            "object_type_presets": OBJECT_TYPE_PRESETS,
            "undo": "audit_only",
        }


def load_writeback_config(db: Session | None) -> WritebackConfig:
    rows = {}
    if db is not None:
        try:
            rows = {r.key: r.value for r in db.query(Setting).all()}
        except Exception:
            rows = {}
    def get(key):
        v = rows.get(key)
        return WRITEBACK_DEFAULTS[key] if v is None else v
    def as_bool(key):
        return str(get(key) or "").strip().lower() == "true"
    url = (str(get("netbox_write_url") or "").strip()
           or str(rows.get("netbox_url") or "").strip()
           or os.environ.get("NETBOX_WRITE_URL") or "").strip().rstrip("/")
    token = (str(rows.get("netbox_write_token") or "").strip()
             or os.environ.get("NETBOX_WRITE_TOKEN") or "").strip()
    if token == MASKED_SECRET:
        token = ""
    mode = str(get("netbox_writeback_mode") or "review").strip().lower()
    try:
        object_types = parse_object_types(
            rows.get("netbox_writeback_object_types"))
    except ValueError:
        object_types = None  # corrupt stored value: legacy behaviour
    prefix_bootstrap = as_bool("netbox_writeback_prefix_bootstrap")
    neighbour_creation = as_bool("netbox_writeback_neighbour_creation")
    cable_creation = as_bool("netbox_writeback_cable_creation")
    if object_types is not None:
        # A saved selection is authoritative; the legacy toggles are
        # derived from its effective closure so every surface agrees.
        effective = effective_object_types(object_types)
        prefix_bootstrap = "prefixes" in effective
        neighbour_creation = "neighbours" in effective
        cable_creation = "cables" in effective
    return WritebackConfig(
        enabled=as_bool("netbox_writeback_enabled"),
        mode=mode if mode in MODES else "review",
        url=url, token=token,
        tag_name=str(get("netbox_writeback_tag_name") or "MosNIC discovered"),
        tag_slug=validate_slug(get("netbox_writeback_tag_slug")
                               or "mosnic-discovered"),
        default_site_name=str(get("netbox_writeback_default_site_name") or ""),
        default_site_slug=validate_slug(get("netbox_writeback_default_site_slug")),
        use_default_site=as_bool("netbox_writeback_use_default_site"),
        default_tenant_name=str(get("netbox_writeback_default_tenant_name") or ""),
        default_tenant_slug=validate_slug(get("netbox_writeback_default_tenant_slug")),
        default_role_name=str(get("netbox_writeback_default_role_name")
                              or "Network device"),
        default_role_slug=validate_slug(get("netbox_writeback_default_role_slug")
                                        or "network-device"),
        placeholder_manufacturer=str(
            get("netbox_writeback_placeholder_manufacturer") or "Unknown"),
        placeholder_device_type=str(
            get("netbox_writeback_placeholder_device_type")
            or "Unknown network device"),
        placeholder_platform=str(get("netbox_writeback_placeholder_platform") or ""),
        placeholder_manufacturer_slug=validate_slug(
            get("netbox_writeback_placeholder_manufacturer_slug")),
        placeholder_device_type_slug=validate_slug(
            get("netbox_writeback_placeholder_device_type_slug")),
        placeholder_platform_slug=validate_slug(
            get("netbox_writeback_placeholder_platform_slug")),
        prefix_bootstrap=prefix_bootstrap,
        neighbour_creation=neighbour_creation,
        cable_creation=cable_creation,
        auto_apply=as_bool("netbox_writeback_auto_apply"),
        object_types=object_types,
    )


class NetBoxWriteClient:
    """GET/POST/PATCH only. DELETE is refused in code, not by policy."""

    def __init__(self, config: WritebackConfig, timeout: float = 15.0):
        if not config.url or not config.token:
            raise NetBoxNotConfigured(
                "NetBox write-back needs a URL (write URL or the system "
                "NetBox URL) and a separate write token")
        validate_url(config.url)
        self.base_url = config.url
        self._token = config.token
        self._timeout = timeout

    def request(self, method: str, path: str, params=None, json_body=None):
        method = method.upper()
        if method not in ("GET", "POST", "PATCH"):
            raise ValueError(f"NetBox write-back never sends {method}")
        headers = {"Authorization": f"Token {self._token}",
                   "Accept": "application/json",
                   "Content-Type": "application/json"}
        try:
            with httpx.Client(base_url=self.base_url, headers=headers,
                              timeout=self._timeout) as client:
                resp = client.request(method, path, params=params,
                                      json=json_body)
        except httpx.TimeoutException:
            raise NetBoxError(
                f"NetBox did not answer within {self._timeout:g}s")
        except httpx.RequestError as e:
            raise NetBoxError(f"Could not reach NetBox at {self.base_url}: {e}")
        if resp.status_code >= 400:
            detail = ""
            try:
                detail = str(resp.json())[:300]
            except Exception:
                detail = (resp.text or "")[:300]
            if self._token:
                detail = detail.replace(self._token, "***")
            raise NetBoxError(
                f"NetBox {method} {path} returned HTTP "
                f"{resp.status_code}: {detail}", status=resp.status_code)
        if resp.status_code == 204 or not resp.content:
            return {}
        try:
            return resp.json()
        except ValueError:
            raise NetBoxError("NetBox returned a response that was not JSON")

    def list_all(self, path: str, params=None) -> list:
        out, offset = [], 0
        while True:
            page_params = dict(params or {}, limit=200, offset=offset)
            data = self.request("GET", path, params=page_params)
            results = data.get("results") if isinstance(data, dict) else data
            results = results or []
            out.extend(results)
            count = int(data.get("count") or len(out)) if isinstance(data, dict) else len(out)
            if not results or len(out) >= count:
                return out
            offset += len(results)

    def get(self, path: str):
        return self.request("GET", path)

    def create(self, object_type: str, payload: dict):
        return self.request("POST", ENDPOINTS[object_type], json_body=payload)

    def patch(self, object_type: str, netbox_id: int, payload: dict):
        return self.request(
            "PATCH", f"{ENDPOINTS[object_type]}{int(netbox_id)}/",
            json_body=payload)


# --- candidate graph -------------------------------------------------------

_PLACEHOLDER_SERIALS = {"", "unknown", "none", "n/a", "na", "0", "00000000",
                        "to be filled by o.e.m.", "default string"}
_KNOWN_VENDORS = ("Cisco", "Juniper", "Arista", "Hewlett Packard", "HPE",
                  "Dell", "Netgear", "Ubiquiti", "MikroTik", "Fortinet",
                  "Palo Alto", "Aruba", "TP-Link", "DrayTek", "Synology",
                  "QNAP", "Supermicro", "Lenovo", "Huawei", "ZTE")


def _clean(value) -> str | None:
    v = str(value or "").strip()
    return v or None


def _clean_serial(value) -> str | None:
    v = _clean(value)
    if v is None or v.lower() in _PLACEHOLDER_SERIALS:
        return None
    return v


def _clean_manufacturer(value) -> str | None:
    v = _clean(value)
    if not v:
        return None
    v = re.sub(r",?\s+(Inc\.?|LLC|Ltd\.?|Limited|Corporation|Corp\.?|"
               r"Company|Co\.?)$", "", v, flags=re.I).strip(" ,")
    return v or None


def _vendor_from_text(text) -> str | None:
    t = str(text or "")
    for vendor in _KNOWN_VENDORS:
        if vendor.lower() in t.lower():
            return vendor
    return None


def _role_hint(*texts, capabilities=None, device_type=None) -> str | None:
    caps = [str(c).lower() for c in (capabilities or [])]
    if any("wlan" in c or "access-point" in c for c in caps):
        return ("Access point", "access-point")
    if "switch" in caps or "bridge" in caps:
        return ("Switch", "switch")
    if "router" in caps:
        return ("Router", "router")
    blob = " ".join(str(t or "") for t in texts).lower()
    dt = str(device_type or "").lower()
    for needle, role in (("firewall", ("Firewall", "firewall")),
                         ("switch", ("Switch", "switch")),
                         ("router", ("Router", "router")),
                         ("access point", ("Access point", "access-point")),
                         ("server", ("Server", "server"))):
        if needle in blob or dt == needle.replace(" ", "-"):
            return role
    if dt in ("network", "network-device"):
        return None
    if dt:
        return (dt.replace("-", " ").title(), slugify(dt))
    return None


def _entity_rows(db: Session) -> dict:
    """host ip -> entPhysical rows from the durable SNMP result rows."""
    out: dict[str, list] = {}
    try:
        model = engine_result_model("snmp")
        rows = db.query(model).filter(model.kind == "entity").all()
    except Exception:
        return out
    for row in rows:
        extra = dict(row.extra or {})
        host = _clean(extra.get("host"))
        if host:
            out.setdefault(host, []).append(extra)
    return out


def _rich_neighbours(db: Session) -> list:
    """CDP/LLDP advertisements with platform/capabilities/MED fields."""
    out = []
    for slug, kinds in (("neighbours", ("neighbour", "advertisement")),
                        ("snmp", ("neighbour",))):
        try:
            model = engine_result_model(slug)
            rows = db.query(model).filter(model.kind.in_(kinds)).all()
        except Exception:
            continue
        for row in rows:
            extra = dict(row.extra or {})
            extra.setdefault("source_host",
                             extra.get("host") or extra.get("source_host"))
            out.append(extra)
    return out


def build_candidates(db: Session, config: WritebackConfig,
                     device_ids=None, scope=None) -> list:
    """Normalised candidate graph from SNMP/CDP/LLDP discovery data.

    With an explicit scope (1.35.8) the device set is the scoped
    selection; candidate_source scan_inventory/all also admits
    scan-discovered devices with no SNMP/CDP/LLDP evidence. Without
    a scope behaviour is exactly the legacy discovery-only graph.
    """
    all_devices = db.query(Device).filter(
        Device.archived.is_(False)).all()
    if scope:
        devices = select_scope_devices(db, scope)
    else:
        devices = list(all_devices)
    if device_ids:
        wanted = {str(d) for d in device_ids}
        devices = [d for d in devices if str(d.id) in wanted]
    by_ip = {d.ip: d for d in all_devices}
    by_name = {}
    for d in all_devices:
        for name in (d.hostname, d.snmp_sysname, d.wmi_hostname):
            if name:
                by_name.setdefault(_norm_name(name), d)
    # Only pull the discovery/inventory data the effective selection
    # can write back (prefixes need interface masks; cables need
    # neighbour rows and endpoint interfaces).
    want_ifaces = any(config.wants(k) for k in
                      ("interfaces", "ip_addresses", "prefixes", "cables"))
    want_vlans = config.wants("vlans")
    want_neighbours = any(config.wants(k) for k in
                          ("neighbours", "cables"))
    want_entities = any(config.wants(k) for k in
                        ("devices", "modules", "supporting", "platforms"))
    interfaces: dict[str, list] = {}
    if want_ifaces:
        for iface in db.query(DeviceInterface).all():
            interfaces.setdefault(str(iface.device_id), []).append(iface)
    vlans: dict[str, list] = {}
    if want_vlans:
        for vlan in db.query(DeviceVlan).all():
            vlans.setdefault(str(vlan.device_id), []).append(vlan)
    neighbours: dict[str, list] = {}
    if want_neighbours:
        for nb in db.query(DeviceNeighbour).all():
            neighbours.setdefault(str(nb.device_id), []).append({
                "protocol": nb.protocol, "neighbour_ip": nb.neighbour_ip,
                "neighbour_name": nb.neighbour_name,
                "remote_port": nb.neighbour_port,
                "local_port": nb.local_port,
                "source": nb.source})
    entities = _entity_rows(db) if want_entities else {}
    rich = _rich_neighbours(db) if want_neighbours else []
    syslocations = {}
    try:
        for row in db.query(DeviceFieldProvenance).filter(
                DeviceFieldProvenance.field.in_(
                    ("syslocation", "snmp_syslocation", "location"))).all():
            if row.value:
                syslocations[str(row.device_id)] = row.value
    except Exception:
        pass

    candidates = []
    for d in devices:
        ents = entities.get(d.ip, [])
        chassis = next((e for e in ents
                        if str(e.get("class")) in ("3", "chassis")), None)
        if chassis is None and ents:
            chassis = next((e for e in ents if e.get("serial")
                            or e.get("model")), None)
        modules, seen_mod = [], set()
        for e in ents if config.wants("modules") else []:
            cls = str(e.get("class") or "")
            if e is chassis or cls in ("3", "chassis", "10", "port", "8", "sensor"):
                continue
            if cls not in ("4", "5", "6", "7", "9", "backplane", "container",
                           "powerSupply", "fan", "module") and not (
                    e.get("model") and e.get("serial")):
                continue
            bay = _clean(e.get("name")) or (
                f"Slot {e.get('index')}" if e.get("index") is not None
                else _clean(e.get("description")))
            if not bay:
                continue
            key = (bay.lower(), _clean_serial(e.get("serial")) or "")
            if key in seen_mod:
                continue
            seen_mod.add(key)
            modules.append({
                "bay": bay, "model": _clean(e.get("model")),
                "serial": _clean_serial(e.get("serial")),
                "manufacturer": _clean_manufacturer(e.get("manufacturer")),
                "class": cls, "description": _clean(e.get("description")),
                "firmware": _clean(e.get("firmware"))})
        ifaces = []
        for iface in interfaces.get(str(d.id), []):
            ifaces.append({
                "id": str(iface.id), "if_index": iface.if_index,
                "name": _clean(iface.name) or (
                    f"if{iface.if_index}" if iface.if_index is not None
                    else None),
                "description": _clean(iface.description),
                "mac_address": _clean(iface.mac_address),
                "ip_addresses": list(iface.ip_addresses or []),
                "speed": iface.speed, "mtu": iface.mtu,
                "status": iface.status, "vlan_id": iface.vlan_id})
        ifaces = [i for i in ifaces if i["name"]]
        nbs = neighbours.get(str(d.id), [])
        sources = []
        if d.snmp_sysname or d.snmp_sysdescr or d.snmp_sysobjectid or ents:
            sources.append("snmp")
        if ifaces:
            sources.append("snmp-interfaces")
        for nb in nbs:
            if nb["protocol"] in ("cdp", "lldp"):
                sources.append(nb["protocol"])
        if config.object_types is not None and not sources:
            # A narrow selection (VLANs/platforms only) still needs
            # its carrier candidate even without SNMP/CDP/LLDP rows.
            if want_vlans and vlans.get(str(d.id)):
                sources.append("snmp-vlans")
            elif config.wants("platforms") and (
                    _clean(d.os_name) or _clean(d.wmi_os_name)):
                sources.append("inventory-platform")
        if scope and scope.get("candidate_source") in (
                "scan_inventory", "all"):
            sources.append("scan")
        if not sources:
            continue  # not an SNMP/CDP/LLDP discovery
        name = _clean(d.snmp_sysname) or _clean(d.hostname) or _clean(
            d.wmi_hostname) or d.ip
        manufacturer = (
            _clean_manufacturer((chassis or {}).get("manufacturer"))
            or _clean_manufacturer(d.mac_vendor)
            or _vendor_from_text(d.snmp_sysdescr))
        model = _clean((chassis or {}).get("model"))
        platform = _clean(d.os_name) or _clean(d.wmi_os_name)
        candidates.append({
            "key": f"device:{d.id}", "device_id": str(d.id),
            "name": name, "hostname": _clean(d.hostname) or name,
            "ip": d.ip, "mac_address": _clean(d.mac_address),
            "serial": _clean_serial((chassis or {}).get("serial")),
            "manufacturer": manufacturer, "model": model,
            "platform": platform,
            "role_hint": _role_hint(d.snmp_sysdescr, d.hostname,
                                    device_type=d.device_type),
            "syslocation": syslocations.get(str(d.id)),
            "sysdescr": _clean(d.snmp_sysdescr),
            "sources": sorted(set(sources)),
            "interfaces": ifaces, "modules": modules,
            "vlans": [{"vlan_id": v.vlan_id, "name": _clean(v.name)}
                      for v in vlans.get(str(d.id), [])],
            "neighbours": nbs, "neighbour_only": False,
            "first_seen": d.first_seen.isoformat()
            if d.first_seen else None,
            "last_seen": d.last_seen.isoformat() if d.last_seen else None,
            "status": d.status, "device_type": d.device_type,
            "vendor": _clean(d.mac_vendor),
            "scope_include": list(scope.get("include") or [])
            if scope else [],
            "scope_exclude": list(scope.get("exclude") or [])
            if scope else [],
            "scope_prefixes": [e for e in (scope.get("include") or [])
                               if "/" in e and _ip_in_entry(d.ip, e)]
            if scope else [],
        })

    # Merge rich CDP/LLDP evidence; collect neighbour-only candidates.
    # A scan-inventory scope is scan evidence only: neighbour-only
    # devices (never scanned) stay out of it.
    if scope and scope.get("candidate_source") == "scan_inventory":
        rich = []
    cand_by_ip = {c["ip"]: c for c in candidates if c["ip"]}
    cand_by_name = {_norm_name(c["name"]): c for c in candidates}
    local_by_ip = {d.ip: d for d in all_devices}
    seen_nb = set()
    for extra in rich:
        local_ip = _clean(extra.get("source_host") or extra.get("host"))
        local = cand_by_ip.get(local_ip or "")
        remote_name = _clean(extra.get("neighbour_name")
                             or extra.get("device_id"))
        remote_ip = _clean(extra.get("management_ip")
                           or extra.get("neighbour_ip")
                           or extra.get("address"))
        protocol = _clean(extra.get("protocol")) or "lldp"
        if local is not None:
            entry = {
                "protocol": protocol, "neighbour_ip": remote_ip,
                "neighbour_name": remote_name,
                "remote_port": _clean(extra.get("remote_port")),
                "local_port": _clean(extra.get("local_port")),
                "source": f"snmp-{protocol}"}
            sig = (local["key"], protocol, remote_name, remote_ip,
                   entry["remote_port"], entry["local_port"])
            if sig not in seen_nb:
                seen_nb.add(sig)
                if entry not in local["neighbours"]:
                    local["neighbours"].append(entry)
                if protocol not in local["sources"]:
                    local["sources"] = sorted(local["sources"] + [protocol])
        remote_known = (
            (remote_ip and remote_ip in by_ip)
            or (remote_name and _norm_name(remote_name) in by_name)
            or (remote_ip and remote_ip in cand_by_ip))
        if remote_known or not remote_name:
            continue
        key = f"neighbour:{slugify(remote_name)}:{remote_ip or ''}"
        if any(c["key"] == key for c in candidates):
            continue
        candidates.append({
            "key": key, "device_id": None, "name": remote_name,
            "hostname": remote_name, "ip": remote_ip,
            "mac_address": _clean(extra.get("chassis_id"))
            if _looks_like_mac(extra.get("chassis_id")) else None,
            "serial": _clean_serial(extra.get("med_serial")),
            "manufacturer": (_clean_manufacturer(extra.get("med_manufacturer"))
                             or _vendor_from_text(extra.get("platform"))
                             or _vendor_from_text(extra.get("sys_description"))),
            "model": _clean(extra.get("med_model"))
            or _clean(extra.get("platform")),
            "platform": _clean(extra.get("med_software_rev"))
            or _clean(extra.get("software_version")),
            "role_hint": _role_hint(extra.get("platform"),
                                    extra.get("sys_description"),
                                    capabilities=extra.get("capabilities")),
            "syslocation": _clean(extra.get("phys_location")),
            "sysdescr": _clean(extra.get("sys_description")),
            "sources": [protocol],
            "interfaces": ([{"id": None, "name": _clean(extra.get("remote_port")),
                             "description": _clean(extra.get("remote_port_desc")),
                             "mac_address": None, "ip_addresses": [],
                             "speed": None, "mtu": extra.get("mtu"),
                             "status": "up", "vlan_id": extra.get("vlan_id"),
                             "if_index": None}]
                           if _clean(extra.get("remote_port")) and want_ifaces else []),
            "modules": [], "vlans": [], "neighbours": [],
            "neighbour_only": True,
            "local_device_key": local["key"] if local else None,
            "local_ip": local_ip, "last_seen": None,
        })
    # Neighbour rows with no rich record still surface as candidates.
    for c in list(candidates) if not (
            scope and scope.get("candidate_source")
            == "scan_inventory") else []:
        if c["neighbour_only"]:
            continue
        for nb in c["neighbours"]:
            remote_name = _clean(nb.get("neighbour_name"))
            remote_ip = _clean(nb.get("neighbour_ip"))
            if not remote_name:
                continue
            if (remote_ip and remote_ip in by_ip) or \
                    _norm_name(remote_name) in by_name:
                continue
            key = f"neighbour:{slugify(remote_name)}:{remote_ip or ''}"
            if any(x["key"] == key for x in candidates):
                continue
            candidates.append({
                "key": key, "device_id": None, "name": remote_name,
                "hostname": remote_name, "ip": remote_ip,
                "mac_address": None, "serial": None, "manufacturer": None,
                "model": None, "platform": None, "role_hint": None,
                "syslocation": None, "sysdescr": None,
                "sources": [nb.get("protocol") or "lldp"],
                "interfaces": ([{"id": None, "name": nb.get("remote_port"),
                                 "description": None, "mac_address": None,
                                 "ip_addresses": [], "speed": None,
                                 "mtu": None, "status": "up",
                                 "vlan_id": None, "if_index": None}]
                               if nb.get("remote_port") and want_ifaces else []),
                "modules": [], "vlans": [], "neighbours": [],
                "neighbour_only": True, "local_device_key": c["key"],
                "local_ip": c["ip"], "last_seen": None})
    return candidates


def _norm_name(value) -> str:
    v = str(value or "").strip().lower().rstrip(".")
    if v.endswith(".corp.example"):
        v = v[:-len(".corp.example")]
    return v.split(".")[0] if v else ""


def _norm_mac(value) -> str:
    return re.sub(r"[^0-9a-f]", "", str(value or "").lower())


def _looks_like_mac(value) -> bool:
    return len(_norm_mac(value)) == 12


def _ref(key: str) -> dict:
    return {"$ref": key}


# --- snapshot / planner ----------------------------------------------------

def fetch_snapshot(client) -> dict:
    return {kind: client.list_all(path) for kind, path in ENDPOINTS.items()}


def _obj_id(value):
    if isinstance(value, dict):
        obj = value.get("object") if isinstance(value.get("object"), dict) else value
        return obj.get("id")
    return value if isinstance(value, int) else None


def _obj_name(value):
    if isinstance(value, dict):
        obj = value.get("object") if isinstance(value.get("object"), dict) else value
        return obj.get("name") or obj.get("display")
    return None


def _obj_slug(value):
    if isinstance(value, dict):
        obj = value.get("object") if isinstance(value.get("object"), dict) else value
        return obj.get("slug")
    return None


def _tag_dicts(raw_tags) -> list:
    out = []
    for t in raw_tags or []:
        if isinstance(t, dict) and t.get("slug"):
            out.append({"name": t.get("name") or t["slug"], "slug": t["slug"]})
        elif isinstance(t, str):
            out.append({"name": t, "slug": slugify(t)})
    return out


def _status_value(raw) -> str | None:
    if isinstance(raw, dict):
        return raw.get("value") or raw.get("label")
    return str(raw) if raw else None


class Planner:
    def __init__(self, db, config: WritebackConfig, snapshot: dict,
                 rules=None, links=None, site_override=None,
                 slug_overrides=None):
        self.db = db
        self.config = config
        self.snap = snapshot or {}
        # Per-run site choice from scope.site (None/auto = legacy
        # resolution order, configured default included).
        self.site_override = (
            site_override if site_override
            and site_override.get("mode") in ("existing", "new")
            else None)
        # Per-run slug choices from scope.slugs (only kinds the
        # operator actually set; untouched kinds keep settings).
        self.slug_overrides = {
            kind: slug_overrides[kind]
            for kind in SLUG_OVERRIDE_KINDS
            if slug_overrides and slug_overrides.get(kind)}
        self.rules = rules if rules is not None else (
            db.query(NetBoxMappingRule).filter(
                NetBoxMappingRule.enabled.is_(True)).order_by(
                NetBoxMappingRule.priority, NetBoxMappingRule.id).all()
            if db is not None else [])
        self.links = {}
        if links is not None:
            rows = links
        elif db is not None:
            rows = db.query(NetBoxObjectLink).filter(
                NetBoxObjectLink.profile_key == config.url).all()
        else:
            rows = []
        for row in rows:
            self.links[(row.object_type, row.mosnic_key)] = row.netbox_id
        self.items: dict[str, dict] = {}
        self.resolved_site: dict[str, dict] = {}  # candidate key -> site dep

    # -- item helpers
    def add(self, item: dict) -> dict:
        key = item["mosnic_key"]
        existing = self.items.get(key)
        if existing is not None:
            return existing
        item.setdefault("actions", [])
        item.setdefault("candidates", [])
        item.setdefault("evidence", {})
        item.setdefault("payload", {})
        item.setdefault("field_changes", [])
        item.setdefault("netbox_id", None)
        item.setdefault("reason", None)
        item.setdefault("reason_code", None)
        self.items[key] = item
        return item

    def unresolved(self, object_type, key, name, code, reason, actions,
                   candidates=None, evidence=None, device_id=None):
        return self.add({
            "object_type": object_type, "mosnic_key": key, "name": name,
            "action": "unresolved", "reason_code": code, "reason": reason,
            "actions": actions, "candidates": candidates or [],
            "evidence": evidence or {}, "device_id": device_id})

    def tag_payload(self, existing_tags=None) -> list:
        tags = _tag_dicts(existing_tags)
        if self.config.tag_slug not in {t["slug"] for t in tags}:
            tags.append({"name": self.config.tag_name,
                         "slug": self.config.tag_slug})
        return tags

    def plan_tag(self):
        existing = next((t for t in self.snap.get("tag", [])
                         if t.get("slug") == self.config.tag_slug), None)
        if existing and "tag" in self.slug_overrides and \
                str(existing.get("name") or "").lower() != \
                self.config.tag_name.lower():
            return self.unresolved(
                "tag", f"tag:{self.config.tag_slug}",
                self.config.tag_name, "ambiguous_tag",
                f"Tag slug '{self.config.tag_slug}' already exists "
                f"with name '{existing.get('name')}', not "
                f"'{self.config.tag_name}' — choose another name/slug "
                "on the Write-back page; MosNIC will not rename it",
                ["choose_another_slug", "ignore"],
                candidates=[{"id": existing["id"],
                             "name": existing.get("name"),
                             "slug": existing.get("slug")}],
                evidence={"source": "selected_on_writeback_page"})
        if existing:
            reason = None
            if existing.get("name") != self.config.tag_name:
                reason = (f"Tag slug '{self.config.tag_slug}' exists with "
                          f"name '{existing.get('name')}' — not renamed")
            return self.add({
                "object_type": "tag", "mosnic_key": f"tag:{self.config.tag_slug}",
                "name": existing.get("name"), "action": "noop",
                "netbox_id": existing["id"], "reason": reason,
                "payload": {"name": existing.get("name"),
                            "slug": self.config.tag_slug}})
        return self.add({
            "object_type": "tag", "mosnic_key": f"tag:{self.config.tag_slug}",
            "name": self.config.tag_name, "action": "create",
            "payload": {"name": self.config.tag_name,
                        "slug": self.config.tag_slug},
            "evidence": {"source": "configured customisable tag"}})

    def find_by_slug_name(self, kind, slug, name):
        rows = self.snap.get(kind, [])
        by_slug = [r for r in rows if r.get("slug") == slug]
        if len(by_slug) == 1:
            return by_slug[0], []
        if len(by_slug) > 1:
            return None, by_slug
        by_name = [r for r in rows
                   if str(r.get("name") or "").lower() == str(name or "").lower()]
        if len(by_name) == 1:
            return by_name[0], []
        if len(by_name) > 1:
            return None, by_name
        return None, []

    def plan_catalogue(self, kind, name, slug, extra_payload=None,
                       evidence=None, allow_create=None, device_id=None,
                       parent_key=None, explicit=False):
        """Manufacturer/role/platform/site/tenant/tag-style dependency.

        explicit=True (a name/slug typed on the Write-back page):
        only an exact name+slug match is a no-op; a slug or name
        taken by a different existing object queues unresolved
        instead of silently reusing or renaming it.
        """
        key = f"{kind}:{slug}"
        existing, ambiguous = self.find_by_slug_name(kind, slug, name)
        if explicit and existing and not ambiguous and (
                str(existing.get("name") or "").lower() != name.lower()
                or str(existing.get("slug") or "") != slug):
            return self.unresolved(
                kind, key, name, f"ambiguous_{kind}",
                f"NetBox already has {kind} '{existing.get('name')}' "
                f"({existing.get('slug')}) — the name/slug chosen on "
                f"the Write-back page ('{name}', {slug}) clashes with "
                "it; pick that object exactly or choose another "
                "name/slug. MosNIC will not rename it",
                ["choose_another_slug", "map_to_existing", "ignore"],
                candidates=[{"id": existing["id"],
                             "name": existing.get("name"),
                             "slug": existing.get("slug")}],
                evidence=evidence, device_id=device_id)
        if ambiguous:
            return self.unresolved(
                kind, key, name, f"ambiguous_{kind}",
                f"{len(ambiguous)} NetBox {kind} objects match "
                f"'{name}' ({slug}) — map one explicitly",
                ["map_to_existing", "ignore"],
                candidates=[{"id": r["id"], "name": r.get("name"),
                             "slug": r.get("slug")} for r in ambiguous],
                evidence=evidence, device_id=device_id)
        if existing:
            return self.add({
                "object_type": kind, "mosnic_key": key,
                "name": existing.get("name"), "action": "noop",
                "netbox_id": existing["id"], "device_id": device_id,
                "payload": {"name": existing.get("name"),
                            "slug": existing.get("slug")},
                "evidence": evidence or {}})
        create = self.config.assisted if allow_create is None else allow_create
        if not create:
            return self.unresolved(
                kind, key, name, f"missing_{kind}",
                f"NetBox has no {kind} '{name}' ({slug}) and strict mode "
                f"does not create catalogue objects",
                ["create_in_netbox", "switch_to_assisted", "ignore"],
                evidence=evidence, device_id=device_id)
        payload = {"name": name, "slug": slug, "tags": self.tag_payload()}
        payload.update(extra_payload or {})
        return self.add({
            "object_type": kind, "mosnic_key": key, "name": name,
            "action": "create", "payload": payload,
            "evidence": evidence or {}, "device_id": device_id})

    # -- mapping rules / site
    def match_rule(self, kind, candidate):
        for rule in self.rules:
            if rule.kind != kind:
                continue
            pattern = rule.pattern or ""
            matched = False
            if rule.match_type == "cidr" and candidate.get("ip"):
                try:
                    matched = ipaddress.ip_address(candidate["ip"]) in \
                        ipaddress.ip_network(pattern, strict=False)
                except ValueError:
                    matched = False
            elif rule.match_type == "hostname_suffix":
                matched = _norm_name(candidate.get("hostname")).endswith(
                    _norm_name(pattern))
            elif rule.match_type == "hostname_contains":
                matched = pattern.lower() in str(
                    candidate.get("hostname") or "").lower()
            elif rule.match_type == "syslocation_contains":
                matched = pattern.lower() in str(
                    candidate.get("syslocation") or "").lower()
            if matched:
                return rule
        return None

    def prefix_site(self, candidate):
        """(site_dict|None, ambiguity_reason|None) from containing prefixes."""
        ip = candidate.get("ip")
        if not ip:
            return None, None
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None, None
        containing = []
        for prefix in self.snap.get("prefix", []):
            try:
                net = ipaddress.ip_network(prefix.get("prefix") or "",
                                           strict=False)
            except ValueError:
                continue
            if addr.version == net.version and addr in net:
                containing.append((net.prefixlen, prefix))
        if not containing:
            return None, None
        best_len = max(p[0] for p in containing)
        best = [p for length, p in containing if length == best_len]
        sites = {}
        for prefix in best:
            scope = prefix.get("scope") or prefix.get("site")
            site_id = _obj_id(scope) or prefix.get("scope_id")
            site_name = _obj_name(scope)
            site_slug = _obj_slug(scope)
            if site_id is not None and not site_name:
                found = next((r for r in self.snap.get("site", [])
                              if r["id"] == site_id), None)
                if found:
                    site_name, site_slug = found.get("name"), found.get("slug")
            if site_id is None and site_name:
                found, _ = self.find_by_slug_name(
                    "site", site_slug or slugify(site_name), site_name)
                if found:
                    site_id, site_slug = found["id"], found.get("slug")
            if site_name or site_id:
                sites[(site_id, site_name)] = {
                    "id": site_id, "name": site_name,
                    "slug": site_slug or slugify(site_name or ""),
                    "prefix": prefix.get("prefix"),
                    "vrf": _obj_name(prefix.get("vrf"))}
        if len(sites) > 1:
            return None, (
                f"Most-specific prefixes for {ip} "
                f"({', '.join(sorted(str(p.get('prefix')) for p in best))}) "
                f"map to different sites/VRFs: "
                + ", ".join(sorted(str(s['name']) for s in sites.values())))
        if sites:
            return next(iter(sites.values())), None
        return None, None

    def resolve_site_override(self, candidate):
        """Explicit Write-back-page site choice for this run.

        Wins over mapping rules, containing prefixes, the existing
        device's site and the configured default. Existing devices
        planned into a different site show a site field change in
        the diff, so the move is visible before approval.
        """
        site = self.site_override
        name, slug = site["name"], site["slug"]
        evidence = {"source": "selected_on_writeback_page",
                    "site_mode": site["mode"],
                    "save_as_default": bool(site.get("save_as_default"))}
        rows = self.snap.get("site", [])
        if site["mode"] == "existing":
            row = next((r for r in rows
                        if r.get("id") == site["netbox_id"]), None)
            if row is None:
                return self.unresolved(
                    "site", f"site:{slug}", name, "selected_site_missing",
                    f"The NetBox site chosen on the Write-back page "
                    f"('{name}', {slug}, id {site['netbox_id']}) no "
                    f"longer exists in NetBox — choose another site "
                    f"or switch to a new site; MosNIC will not "
                    f"substitute or recreate it silently",
                    ["choose_another_site", "ignore"],
                    evidence=evidence,
                    device_id=candidate.get("device_id"))
            if (str(row.get("name") or "").lower() != name.lower()
                    or str(row.get("slug") or "") != slug):
                return self.unresolved(
                    "site", f"site:{slug}", name, "ambiguous_site",
                    f"The chosen NetBox site id {site['netbox_id']} is "
                    f"now '{row.get('name')}' ({row.get('slug')}), not "
                    f"'{name}' ({slug}) — re-pick the site so the "
                    f"approved diff names exactly where devices land",
                    ["choose_another_site", "ignore"],
                    candidates=[{"id": row["id"], "name": row.get("name"),
                                 "slug": row.get("slug")}],
                    evidence=evidence,
                    device_id=candidate.get("device_id"))
            return self.add({
                "object_type": "site", "mosnic_key": f"site:{slug}",
                "name": row.get("name"), "action": "noop",
                "netbox_id": row["id"],
                "payload": {"name": row.get("name"),
                            "slug": row.get("slug")},
                "evidence": evidence,
                "device_id": candidate.get("device_id")})
        # New site: a slug/name already taken by a differently
        # named/slugged site is ambiguity, never a silent reuse.
        clash = [r for r in rows
                 if (r.get("slug") == slug
                     and str(r.get("name") or "").lower() != name.lower())
                 or (str(r.get("name") or "").lower() == name.lower()
                     and r.get("slug") != slug)]
        if clash:
            return self.unresolved(
                "site", f"site:{slug}", name, "ambiguous_site",
                f"NetBox already has "
                + ", ".join(f"'{r.get('name')}' ({r.get('slug')})"
                            for r in clash)
                + f" — the new site '{name}' ({slug}) would clash; "
                  f"pick the existing site or choose another name/slug",
                ["choose_another_site", "map_to_existing", "ignore"],
                candidates=[{"id": r["id"], "name": r.get("name"),
                             "slug": r.get("slug")} for r in clash],
                evidence=evidence,
                device_id=candidate.get("device_id"))
        # plan_catalogue: exact match -> noop; missing -> create in
        # review/assisted (on approved apply), unresolved in strict.
        return self.plan_catalogue(
            "site", name, slug, evidence=evidence,
            device_id=candidate.get("device_id"))

    def resolve_site(self, candidate, existing_device=None):
        cfg = self.config
        if self.site_override is not None:
            return self.resolve_site_override(candidate)
        rule = self.match_rule("site", candidate)
        if rule is not None:
            return self.plan_catalogue(
                "site", rule.target_name, rule.target_slug,
                evidence={"source": "mapping_rule", "rule_id": str(rule.id),
                          "pattern": rule.pattern},
                device_id=candidate.get("device_id"))
        inherited = candidate.get("inherited_site")
        if inherited:
            return self.plan_catalogue(
                "site", inherited["name"], inherited["slug"],
                evidence={"source": "neighbour_local_device_site"},
                device_id=candidate.get("device_id"))
        site, ambiguity = self.prefix_site(candidate)
        if ambiguity:
            return self.unresolved(
                "site", f"site:ambiguous:{candidate['key']}",
                candidate["name"], "ambiguous_prefix_site", ambiguity,
                ["add_mapping_rule", "map_to_existing", "ignore"],
                evidence={"ip": candidate.get("ip")},
                device_id=candidate.get("device_id"))
        if site:
            item = self.plan_catalogue(
                "site", site["name"], site["slug"], allow_create=False,
                evidence={"source": "containing_prefix",
                          "prefix": site["prefix"], "vrf": site["vrf"]},
                device_id=candidate.get("device_id"))
            if item["action"] == "unresolved" and site.get("id"):
                item = self.add({
                    "object_type": "site",
                    "mosnic_key": f"site:{site['slug']}",
                    "name": site["name"], "action": "noop",
                    "netbox_id": site["id"],
                    "payload": {"name": site["name"], "slug": site["slug"]},
                    "evidence": {"source": "containing_prefix",
                                 "prefix": site["prefix"]}})
            return item
        if existing_device is not None and _obj_id(existing_device.get("site")):
            site_obj = existing_device["site"]
            return self.add({
                "object_type": "site",
                "mosnic_key": f"site:{_obj_slug(site_obj) or slugify(_obj_name(site_obj) or '')}",
                "name": _obj_name(site_obj), "action": "noop",
                "netbox_id": _obj_id(site_obj),
                "payload": {"name": _obj_name(site_obj),
                            "slug": _obj_slug(site_obj)},
                "evidence": {"source": "existing_device_site"}})
        if cfg.default_site_name and cfg.use_default_site:
            return self.plan_catalogue(
                "site", cfg.default_site_name,
                cfg.default_site_slug or slugify(cfg.default_site_name),
                evidence={"source": "configured_default_site"},
                device_id=candidate.get("device_id"))
        if cfg.default_site_name and not cfg.use_default_site:
            reason = (f"No site matched {candidate.get('ip') or candidate['name']} "
                      f"and the configured default site "
                      f"'{cfg.default_site_name}' is not enabled for "
                      f"unmapped devices")
        elif not self.snap.get("site"):
            reason = ("NetBox has no sites — choose a default site, add a "
                      "site mapping, or create a site in NetBox")
        else:
            reason = (f"No site matched {candidate.get('ip') or candidate['name']} "
                      f"(no mapping rule and no containing prefix with a site)")
        return self.unresolved(
            "site", f"site:unresolved:{candidate['key']}", candidate["name"],
            "missing_site", reason,
            ["set_default_site", "add_mapping_rule", "create_site_in_netbox",
             "ignore"],
            evidence={"ip": candidate.get("ip"),
                      "hostname": candidate.get("hostname")},
            device_id=candidate.get("device_id"))

    def resolve_tenant(self, candidate, existing_device=None):
        override = self.slug_overrides.get("tenant")
        if override:
            # Explicitly entered on the Write-back page: applies to
            # every candidate. Tenant is still never invented —
            # this only runs when the operator typed one.
            return self.plan_catalogue(
                "tenant", override["name"], override["slug"],
                evidence={"source": "selected_on_writeback_page"},
                device_id=candidate.get("device_id"), explicit=True)
        rule = self.match_rule("tenant", candidate)
        if rule is not None:
            return self.plan_catalogue(
                "tenant", rule.target_name, rule.target_slug,
                evidence={"source": "mapping_rule", "rule_id": str(rule.id)},
                device_id=candidate.get("device_id"))
        cfg = self.config
        if cfg.default_tenant_name:
            return self.plan_catalogue(
                "tenant", cfg.default_tenant_name,
                cfg.default_tenant_slug or slugify(cfg.default_tenant_name),
                evidence={"source": "configured_default_tenant"},
                device_id=candidate.get("device_id"))
        if existing_device is not None and _obj_id(existing_device.get("tenant")):
            tenant = existing_device["tenant"]
            return self.add({
                "object_type": "tenant",
                "mosnic_key": f"tenant:{_obj_slug(tenant) or slugify(_obj_name(tenant) or '')}",
                "name": _obj_name(tenant), "action": "noop",
                "netbox_id": _obj_id(tenant),
                "payload": {"name": _obj_name(tenant), "slug": _obj_slug(tenant)},
                "evidence": {"source": "existing_device_tenant"}})
        return None  # tenant is optional and never invented

    # -- identity
    def identity_match(self, candidate, include_mgmt_ip=False):
        """(device|None, conflict_item|None, matched_by) in brief order."""
        devices = self.snap.get("device", [])
        by_id = {d["id"]: d for d in devices}
        stored = self.links.get(("device", candidate["key"]))
        if stored and stored in by_id:
            return by_id[stored], None, "stored_id"
        if candidate.get("serial"):
            matches = [d for d in devices
                       if _clean_serial(d.get("serial")) == candidate["serial"]]
            if len(matches) > 1:
                return None, self._identity_conflict(
                    candidate, "serial", matches), "serial"
            if matches:
                return matches[0], None, "serial"
        macs = {_norm_mac(candidate.get("mac_address"))}
        macs |= {_norm_mac(i.get("mac_address"))
                 for i in candidate.get("interfaces", [])}
        macs.discard("")
        if macs:
            matched_ids = set()
            for iface in self.snap.get("interface", []):
                if _norm_mac(iface.get("mac_address")) in macs:
                    dev_id = _obj_id(iface.get("device"))
                    if dev_id:
                        matched_ids.add(dev_id)
            for d in devices:
                primary_mac = d.get("primary_mac_address") or d.get("mac_address")
                if isinstance(primary_mac, dict):
                    primary_mac = primary_mac.get("mac_address") or primary_mac.get("display")
                if _norm_mac(primary_mac) in macs:
                    matched_ids.add(d["id"])
            matches = [by_id[i] for i in matched_ids if i in by_id]
            if len(matches) > 1:
                return None, self._identity_conflict(
                    candidate, "mac", matches), "mac"
            if matches:
                return matches[0], None, "mac"
        if include_mgmt_ip and candidate.get("ip"):
            matched_ids = set()
            for ip_row in self.snap.get("ip_address", []):
                if str(ip_row.get("address") or "").split("/")[0] != candidate["ip"]:
                    continue
                assigned = ip_row.get("assigned_object") or {}
                dev = assigned.get("device") if isinstance(assigned, dict) else None
                if isinstance(dev, dict) and dev.get("id"):
                    matched_ids.add(dev["id"])
            for d in devices:
                primary = d.get("primary_ip4") or d.get("primary_ip") or {}
                address = primary.get("address") if isinstance(primary, dict) else None
                if address and address.split("/")[0] == candidate["ip"]:
                    matched_ids.add(d["id"])
            matches = [by_id[i] for i in matched_ids if i in by_id]
            if len(matches) > 1:
                return None, self._identity_conflict(
                    candidate, "management_ip", matches), "management_ip"
            if matches:
                # Management IP is last: only decisive when the name does
                # not clearly belong to a different existing device.
                return matches[0], None, "management_ip"
        return None, None, None

    def _identity_conflict(self, candidate, by, matches):
        item = self.unresolved(
            "device", f"device:conflict:{candidate['key']}", candidate["name"],
            "identity_ambiguous",
            f"{len(matches)} NetBox devices match {candidate['name']} by "
            f"{by} — map one explicitly; MosNIC will not pick the first",
            ["map_to_existing", "ignore"],
            candidates=[{"id": d["id"], "name": d.get("name"),
                         "site": _obj_name(d.get("site"))} for d in matches],
            evidence={"matched_by": by, "ip": candidate.get("ip")},
            device_id=candidate.get("device_id"))
        item["action"] = "conflict"
        return item

    def hostname_site_match(self, candidate, site_item):
        if site_item is None or site_item["action"] in ("unresolved", "conflict"):
            return None, None
        matches = []
        for d in self.snap.get("device", []):
            if _norm_name(d.get("name")) != _norm_name(candidate["name"]):
                continue
            site = d.get("site")
            if site_item.get("netbox_id") and _obj_id(site) == site_item["netbox_id"]:
                matches.append(d)
            elif _obj_slug(site) == site_item["mosnic_key"].split(":", 1)[1]:
                matches.append(d)
        if len(matches) > 1:
            return None, self._identity_conflict(candidate, "hostname+site", matches)
        return (matches[0], None) if matches else (None, None)

    # -- device + children
    def plan(self, candidates: list) -> list:
        cfg = self.config
        if not cfg.effective_object_types:
            return []  # explicit empty selection writes nothing
        self.plan_tag()
        # Local devices first so neighbour candidates can inherit site.
        ordered = sorted(candidates, key=lambda c: bool(c.get("neighbour_only")))
        for candidate in ordered:
            if candidate.get("neighbour_only"):
                local_site = self.resolved_site.get(
                    candidate.get("local_device_key") or "")
                if local_site:
                    candidate = dict(candidate, inherited_site=local_site)
                if not cfg.wants("neighbours"):
                    if cfg.object_types is not None:
                        continue  # filtered out by the selection
                    self.add({
                        "object_type": "device", "mosnic_key": candidate["key"],
                        "name": candidate["name"], "action": "unresolved",
                        "reason_code": "neighbour_creation_disabled",
                        "reason": (f"CDP/LLDP neighbour {candidate['name']} "
                                   f"is not in MosNIC inventory and "
                                   f"neighbour-device creation is disabled"),
                        "actions": ["enable_neighbour_creation", "ignore"],
                        "evidence": {"sources": candidate.get("sources"),
                                     "ip": candidate.get("ip")},
                        "device_id": None})
                    continue
            self.plan_device(candidate,
                             write_device=cfg.wants("devices"))
        if cfg.wants("cables") or cfg.object_types is None:
            # Legacy mode keeps held cable candidates visible; a saved
            # selection without cables filters them out entirely.
            self.plan_cables(candidates)
        items = sorted(self.items.values(),
                       key=lambda i: (RANK.get(i["object_type"], 99),
                                      i["mosnic_key"]))
        return items

    def plan_vlans(self, candidate, site_item, tenant_item) -> dict:
        """Plan candidate VLANs (site is an auto-included prerequisite)."""
        vlan_items = {}
        for vlan in candidate.get("vlans", []):
            if self._dep_blocked(site_item):
                item = self.unresolved(
                    "vlan", f"vlan:unresolved:{candidate['key']}:"
                            f"{vlan['vlan_id']}",
                    f"VLAN {vlan['vlan_id']}", "dependency_unresolved",
                    f"VLAN {vlan['vlan_id']} needs a site, which is "
                    f"unresolved: {site_item.get('reason')}",
                    ["resolve_dependencies", "ignore"],
                    device_id=candidate.get("device_id"))
            else:
                item = self.plan_vlan(candidate, site_item, tenant_item,
                                      vlan)
            vlan_items[vlan["vlan_id"]] = item
        return vlan_items

    def plan_prefixes(self, candidate, site_item, tenant_item):
        """Prefixes from interface masks / scope CIDRs, no IPs planned."""
        seen = set()
        # Containing prefixes the operator scoped to (include CIDRs):
        # planned as-is, never an invented subnet.
        for cidr in candidate.get("scope_prefixes") or []:
            if cidr in seen:
                continue
            seen.add(cidr)
            if self._dep_blocked(site_item):
                self.unresolved(
                    "prefix", f"prefix:{cidr}", cidr,
                    "dependency_unresolved",
                    f"Prefix {cidr} needs a site, which is "
                    f"unresolved: {site_item.get('reason')}",
                    ["resolve_dependencies", "ignore"],
                    device_id=candidate.get("device_id"))
            else:
                self.plan_prefix(candidate, cidr, site_item, tenant_item)
        for iface in candidate.get("interfaces", []):
            for entry in iface.get("ip_addresses") or []:
                raw = entry.get("address") if isinstance(entry, dict) \
                    else entry
                try:
                    parsed = ipaddress.ip_interface(str(raw))
                except ValueError:
                    continue
                if parsed.network.prefixlen >= parsed.max_prefixlen:
                    continue  # no real mask, no prefix to bootstrap
                if not ip_matches_scope_entries(
                        str(parsed.ip), candidate.get("scope_include"),
                        candidate.get("scope_exclude")):
                    continue  # outside the scoped IP inventory
                cidr = str(parsed.network)
                if cidr in seen:
                    continue
                seen.add(cidr)
                if self._dep_blocked(site_item):
                    self.unresolved(
                        "prefix", f"prefix:{cidr}", cidr,
                        "dependency_unresolved",
                        f"Prefix {cidr} needs a site, which is "
                        f"unresolved: {site_item.get('reason')}",
                        ["resolve_dependencies", "ignore"],
                        device_id=candidate.get("device_id"))
                else:
                    self.plan_prefix(candidate, cidr, site_item,
                                     tenant_item)

    def _dep_blocked(self, item) -> bool:
        return item is not None and item["action"] in ("unresolved", "conflict")

    def plan_device(self, candidate, write_device=True):
        cfg = self.config
        # Supporting catalogue objects are planned when the device
        # itself is written or supporting was explicitly selected;
        # required prerequisites (site/tag) are always auto-included.
        plan_catalogue = write_device or cfg.selected("supporting")
        existing, conflict, matched_by = self.identity_match(candidate)
        if conflict is not None and write_device:
            return conflict
        if conflict is not None:
            existing = None  # context-only: site resolution still runs
        site_item = self.resolve_site(candidate, existing)
        if existing is None and not self._dep_blocked(site_item):
            existing, conflict = self.hostname_site_match(candidate, site_item)
            if conflict is not None:
                return conflict
            if existing is not None:
                matched_by = "hostname+site"
        if existing is None:
            existing, conflict, by = self.identity_match(
                candidate, include_mgmt_ip=True)
            if conflict is not None:
                return conflict
            if existing is not None:
                matched_by = by
                # Re-resolve site now identity is known (existing site
                # may satisfy a previously unresolved site).
                if self._dep_blocked(site_item):
                    self.items.pop(site_item["mosnic_key"], None)
                    site_item = self.resolve_site(candidate, existing)
        if site_item is not None and not self._dep_blocked(site_item):
            self.resolved_site[candidate["key"]] = {
                "name": site_item["name"],
                "slug": site_item["mosnic_key"].split(":", 1)[1]}
        # Tenant is optional: only planned when supporting catalogue
        # objects were selected (legacy selection includes them).
        tenant_item = (self.resolve_tenant(candidate, existing)
                       if cfg.selected("supporting")
                       or "tenant" in self.slug_overrides else None)

        # Manufacturer / device type (placeholder only without evidence;
        # an existing device keeps its type when evidence is absent).
        manufacturer_name = candidate.get("manufacturer")
        model = candidate.get("model")
        type_item = manufacturer_item = None
        if plan_catalogue and existing is not None and not model:
            dtype = existing.get("device_type") or {}
            if _obj_id(dtype):
                type_item = self.add({
                    "object_type": "device_type",
                    "mosnic_key": f"device_type:existing:{_obj_id(dtype)}",
                    "name": _obj_name(dtype), "action": "noop",
                    "netbox_id": _obj_id(dtype),
                    "payload": {"name": _obj_name(dtype)},
                    "evidence": {"source": "existing_device_type"}})
        if plan_catalogue and type_item is None:
            mfr_name = manufacturer_name or cfg.placeholder_manufacturer
            mfr_slug = (slugify(mfr_name) if manufacturer_name else
                        cfg.placeholder_manufacturer_slug
                        or slugify(mfr_name))
            manufacturer_item = self.plan_catalogue(
                "manufacturer", mfr_name, mfr_slug,
                evidence={"source": "discovery" if manufacturer_name
                          else "placeholder"},
                device_id=candidate.get("device_id"),
                explicit=not manufacturer_name
                and "manufacturer" in self.slug_overrides)
            model_name = model or cfg.placeholder_device_type
            model_slug = (slugify(model_name) if model else
                          cfg.placeholder_device_type_slug
                          or slugify(model_name))
            type_key = f"device_type:{mfr_slug}:{model_slug}"
            existing_types = [
                t for t in self.snap.get("device_type", [])
                if slugify(t.get("model") or t.get("name") or "")
                == slugify(model_name)
                and (_obj_slug(t.get("manufacturer")) == mfr_slug
                     or str(_obj_name(t.get("manufacturer")) or "").lower()
                     == mfr_name.lower())]
            if not model and "device_type" in self.slug_overrides:
                # Explicit placeholder slug: a slug taken by a
                # different model/manufacturer, or the same model
                # under a different slug, is a clash — never a
                # silent reuse or rename.
                clash = [t for t in self.snap.get("device_type", [])
                         if t.get("slug") == model_slug
                         and t not in existing_types]
                wrong_slug = [t for t in existing_types
                              if t.get("slug") != model_slug]
                if clash or wrong_slug:
                    rows = clash or wrong_slug
                    type_item = self.unresolved(
                        "device_type", type_key, model_name,
                        "ambiguous_device_type",
                        "NetBox already has device type "
                        + ", ".join(
                            f"'{t.get('model') or t.get('name')}' "
                            f"({t.get('slug')})" for t in rows)
                        + f" — the placeholder chosen on the "
                        f"Write-back page ('{model_name}', "
                        f"{model_slug}) clashes with it; MosNIC "
                        "will not rename it",
                        ["choose_another_slug", "map_to_existing",
                         "ignore"],
                        candidates=[{"id": t["id"],
                                     "model": t.get("model"),
                                     "slug": t.get("slug")}
                                    for t in rows],
                        device_id=candidate.get("device_id"))
                    existing_types = []
            if type_item is not None:
                pass  # explicit-slug clash already queued above
            elif len(existing_types) > 1:
                type_item = self.unresolved(
                    "device_type", type_key, model_name,
                    "ambiguous_device_type",
                    f"{len(existing_types)} NetBox device types match "
                    f"{mfr_name} {model_name}",
                    ["map_to_existing", "ignore"],
                    candidates=[{"id": t["id"], "model": t.get("model")}
                                for t in existing_types],
                    device_id=candidate.get("device_id"))
            elif existing_types:
                t = existing_types[0]
                type_item = self.add({
                    "object_type": "device_type", "mosnic_key": type_key,
                    "name": t.get("model") or t.get("name"), "action": "noop",
                    "netbox_id": t["id"],
                    "payload": {"model": t.get("model"),
                                "slug": t.get("slug")},
                    "evidence": {"source": "discovery" if model
                                 else "placeholder"}})
            elif not cfg.assisted:
                type_item = self.unresolved(
                    "device_type", type_key, model_name,
                    "missing_device_type",
                    f"NetBox has no device type '{model_name}' for "
                    f"manufacturer '{mfr_name}' and strict mode does not "
                    f"create catalogue objects",
                    ["create_in_netbox", "switch_to_assisted", "ignore"],
                    device_id=candidate.get("device_id"))
            else:
                type_item = self.add({
                    "object_type": "device_type", "mosnic_key": type_key,
                    "name": model_name, "action": "create",
                    "payload": {
                        "manufacturer": _ref(manufacturer_item["mosnic_key"]),
                        "model": model_name, "slug": model_slug,
                        "u_height": 1, "tags": self.tag_payload()},
                    "evidence": {"source": "discovery" if model
                                 else "placeholder"},
                    "device_id": candidate.get("device_id")})

        # Role
        role_item = None
        rule = self.match_rule("role", candidate) if plan_catalogue else None
        if not plan_catalogue:
            pass
        elif "role" in self.slug_overrides:
            override = self.slug_overrides["role"]
            role_item = self.plan_catalogue(
                "role", override["name"], override["slug"],
                evidence={"source": "selected_on_writeback_page"},
                device_id=candidate.get("device_id"), explicit=True)
        elif rule is not None:
            role_item = self.plan_catalogue(
                "role", rule.target_name, rule.target_slug,
                evidence={"source": "mapping_rule", "rule_id": str(rule.id)},
                device_id=candidate.get("device_id"))
        elif candidate.get("role_hint"):
            role_name, role_slug = candidate["role_hint"]
            role_item = self.plan_catalogue(
                "role", role_name, role_slug,
                evidence={"source": "discovery_capabilities_or_class"},
                device_id=candidate.get("device_id"))
        elif existing is not None and _obj_id(
                existing.get("device_role") or existing.get("role")):
            role_obj = existing.get("device_role") or existing.get("role")
            role_item = self.add({
                "object_type": "role",
                "mosnic_key": f"role:{_obj_slug(role_obj) or slugify(_obj_name(role_obj) or '')}",
                "name": _obj_name(role_obj), "action": "noop",
                "netbox_id": _obj_id(role_obj),
                "payload": {"name": _obj_name(role_obj),
                            "slug": _obj_slug(role_obj)},
                "evidence": {"source": "existing_device_role"}})
        else:
            role_item = self.plan_catalogue(
                "role", cfg.default_role_name,
                cfg.default_role_slug or slugify(cfg.default_role_name),
                evidence={"source": "configured_default_role"},
                device_id=candidate.get("device_id"))

        # Platform (optional; mismatch omits rather than blocks)
        platform_item = None
        platform_name = candidate.get("platform") or cfg.placeholder_platform
        if not cfg.wants("platforms"):
            platform_name = None
        if platform_name:
            platform_item = self.plan_catalogue(
                "platform", platform_name,
                slugify(platform_name) if candidate.get("platform")
                else cfg.placeholder_platform_slug
                or slugify(platform_name),
                extra_payload=(
                    {"manufacturer": _ref(manufacturer_item["mosnic_key"])}
                    if manufacturer_item is not None else {}),
                evidence={"source": "discovery" if candidate.get("platform")
                          else "placeholder"},
                device_id=candidate.get("device_id"),
                explicit=not candidate.get("platform")
                and "platform" in self.slug_overrides)
            if platform_item["action"] == "noop" and manufacturer_item is not None:
                raw = next((p for p in self.snap.get("platform", [])
                            if p["id"] == platform_item["netbox_id"]), {})
                plat_mfr = _obj_slug(raw.get("manufacturer"))
                if plat_mfr and plat_mfr != manufacturer_item[
                        "mosnic_key"].split(":", 1)[1]:
                    self.unresolved(
                        "platform",
                        f"platform:mismatch:{candidate['key']}",
                        platform_name, "platform_manufacturer_mismatch",
                        f"Platform '{platform_name}' belongs to manufacturer "
                        f"'{plat_mfr}', not this device's manufacturer — "
                        f"platform omitted",
                        ["map_to_existing", "ignore"],
                        device_id=candidate.get("device_id"))
                    platform_item = None
            if platform_item is not None and self._dep_blocked(platform_item):
                platform_item = None  # optional: omit in strict mode
        elif cfg.wants("platforms") and existing is not None and _obj_id(existing.get("platform")):
            plat = existing["platform"]
            platform_item = self.add({
                "object_type": "platform",
                "mosnic_key": f"platform:{_obj_slug(plat) or slugify(_obj_name(plat) or '')}",
                "name": _obj_name(plat), "action": "noop",
                "netbox_id": _obj_id(plat),
                "payload": {"name": _obj_name(plat), "slug": _obj_slug(plat)},
                "evidence": {"source": "existing_device_platform"}})

        if not write_device:
            # VLANs/prefixes/platforms/supporting only: the candidate
            # is a carrier for site/tenant context, no device is
            # planned, updated or queued.
            if cfg.wants("vlans"):
                self.plan_vlans(candidate, site_item, tenant_item)
            if cfg.wants("prefixes"):
                self.plan_prefixes(candidate, site_item, tenant_item)
            return None

        blockers = [i for i in (site_item, tenant_item, manufacturer_item,
                                type_item, role_item)
                    if self._dep_blocked(i)]
        if blockers:
            return self.unresolved(
                "device", candidate["key"], candidate["name"],
                "dependency_unresolved",
                "Blocked by: " + "; ".join(
                    str(b.get("reason") or b["mosnic_key"]) for b in blockers),
                ["resolve_dependencies", "ignore"],
                evidence={"sources": candidate.get("sources"),
                          "ip": candidate.get("ip"),
                          "blockers": [b["mosnic_key"] for b in blockers]},
                device_id=candidate.get("device_id"))

        payload = {
            "name": candidate["name"],
            "site": _ref(site_item["mosnic_key"]),
            "device_type": _ref(type_item["mosnic_key"]),
            "role": _ref(role_item["mosnic_key"]),
            "status": "offline" if candidate.get("status") == "inactive"
            else "active",
            "tags": self.tag_payload(
                existing.get("tags") if existing else None),
        }
        if tenant_item is not None:
            payload["tenant"] = _ref(tenant_item["mosnic_key"])
        if platform_item is not None:
            payload["platform"] = _ref(platform_item["mosnic_key"])
        if candidate.get("serial"):
            payload["serial"] = candidate["serial"]
        evidence = {"sources": candidate.get("sources"),
                    "ip": candidate.get("ip"),
                    "matched_by": matched_by,
                    "last_seen": candidate.get("last_seen")}
        if existing is None:
            device_item = self.add({
                "object_type": "device", "mosnic_key": candidate["key"],
                "name": candidate["name"], "action": "create",
                "payload": payload, "evidence": evidence,
                "device_id": candidate.get("device_id")})
        else:
            changes = self._device_changes(existing, payload, site_item,
                                           tenant_item, type_item, role_item,
                                           platform_item, candidate)
            device_item = self.add({
                "object_type": "device", "mosnic_key": candidate["key"],
                "name": candidate["name"],
                "action": "update" if changes else "noop",
                "netbox_id": existing["id"], "payload": payload,
                "field_changes": changes, "evidence": evidence,
                "device_id": candidate.get("device_id")})
        if cfg.wants("modules"):
            self.plan_modules(candidate, device_item, manufacturer_item)
        vlan_items = (self.plan_vlans(candidate, site_item, tenant_item)
                      if cfg.wants("vlans") else {})
        if cfg.wants("interfaces"):
            self.plan_interfaces(candidate, device_item, site_item,
                                 tenant_item, vlan_items=vlan_items)
        if cfg.wants("prefixes") and not cfg.wants("ip_addresses"):
            # With IPs selected, plan_ip bootstraps prefixes; without
            # them, derive prefixes from the masks directly.
            self.plan_prefixes(candidate, site_item, tenant_item)
        return device_item

    def _change(self, changes, field_name, old, new):
        if old != new:
            changes.append({"field": field_name, "old": old, "new": new})

    def _device_changes(self, existing, payload, site_item, tenant_item,
                        type_item, role_item, platform_item, candidate):
        changes = []
        if _norm_name(existing.get("name")) != _norm_name(candidate["name"]):
            self._change(changes, "name", existing.get("name"),
                         candidate["name"])
        for field_name, item, raw in (
                ("site", site_item, existing.get("site")),
                ("tenant", tenant_item, existing.get("tenant")),
                ("device_type", type_item, existing.get("device_type")),
                ("role", role_item,
                 existing.get("device_role") or existing.get("role")),
                ("platform", platform_item, existing.get("platform"))):
            if item is None:
                continue
            desired_id = item.get("netbox_id")
            if desired_id is None or _obj_id(raw) != desired_id:
                self._change(changes, field_name, _obj_name(raw),
                             item.get("name"))
        if candidate.get("serial") and _clean_serial(
                existing.get("serial")) != candidate["serial"]:
            self._change(changes, "serial", existing.get("serial"),
                         candidate["serial"])
        existing_slugs = sorted(t["slug"] for t in _tag_dicts(existing.get("tags")))
        desired_slugs = sorted(t["slug"] for t in payload["tags"])
        if existing_slugs != desired_slugs:
            self._change(changes, "tags", existing_slugs, desired_slugs)
        return changes

    def plan_modules(self, candidate, device_item, manufacturer_item):
        for module in candidate.get("modules", []):
            bay_name = module["bay"]
            bay_key = f"module_bay:{candidate['key']}:{slugify(bay_name)}"
            module_key = f"module:{candidate['key']}:{slugify(bay_name)}"
            mfr_name = module.get("manufacturer") or (
                manufacturer_item["name"] if manufacturer_item
                else self.config.placeholder_manufacturer)
            mfr_item = self.plan_catalogue(
                "manufacturer", mfr_name,
                manufacturer_item["mosnic_key"].split(":", 1)[1]
                if manufacturer_item is not None
                and mfr_name == manufacturer_item.get("name")
                else slugify(mfr_name),
                evidence={"source": "snmp_entity"},
                device_id=candidate.get("device_id"))
            model_name = module.get("model") or (
                f"Unknown {module.get('class') or 'module'}")
            type_key = (f"module_type:{slugify(mfr_name)}:"
                        f"{slugify(model_name)}")
            existing_types = [
                t for t in self.snap.get("module_type", [])
                if slugify(t.get("model") or t.get("name") or "")
                == slugify(model_name)
                and _obj_slug(t.get("manufacturer")) == slugify(mfr_name)]
            if existing_types:
                t = existing_types[0]
                type_item = self.add({
                    "object_type": "module_type", "mosnic_key": type_key,
                    "name": t.get("model"), "action": "noop",
                    "netbox_id": t["id"],
                    "payload": {"model": t.get("model"), "slug": t.get("slug")}})
            elif not self.config.assisted:
                type_item = self.unresolved(
                    "module_type", type_key, model_name,
                    "missing_module_type",
                    f"NetBox has no module type '{model_name}' and strict "
                    f"mode does not create catalogue objects",
                    ["create_in_netbox", "switch_to_assisted", "ignore"],
                    device_id=candidate.get("device_id"))
            else:
                type_item = self.add({
                    "object_type": "module_type", "mosnic_key": type_key,
                    "name": model_name, "action": "create",
                    "payload": {"manufacturer": _ref(mfr_item["mosnic_key"]),
                                "model": model_name,
                                "slug": slugify(model_name),
                                "tags": self.tag_payload()},
                    "evidence": {"source": "snmp_entity"},
                    "device_id": candidate.get("device_id")})
            # Existing bay/module on the matched device.
            device_id = device_item.get("netbox_id")
            existing_bay = next((
                b for b in self.snap.get("module_bay", [])
                if _obj_id(b.get("device")) == device_id
                and str(b.get("name") or "").lower() == bay_name.lower()),
                None) if device_id else None
            existing_module = None
            if device_id:
                for m in self.snap.get("module", []):
                    if _obj_id(m.get("device")) != device_id:
                        continue
                    if module.get("serial") and _clean_serial(
                            m.get("serial")) == module["serial"]:
                        existing_module = m
                        break
                    if existing_bay and _obj_id(m.get("module_bay")) == \
                            existing_bay["id"]:
                        existing_module = m
            if existing_module is not None and module.get("serial") and \
                    _clean_serial(existing_module.get("serial")) not in (
                        None, module["serial"]):
                item = self.unresolved(
                    "module", module_key, bay_name, "module_bay_occupied",
                    f"Module bay '{bay_name}' is occupied by a different "
                    f"serial — MosNIC will not evict it",
                    ["map_to_existing", "ignore"],
                    candidates=[{"id": existing_module["id"],
                                 "serial": existing_module.get("serial")}],
                    device_id=candidate.get("device_id"))
                item["action"] = "conflict"
                continue
            if existing_bay:
                bay_item = self.add({
                    "object_type": "module_bay", "mosnic_key": bay_key,
                    "name": bay_name, "action": "noop",
                    "netbox_id": existing_bay["id"],
                    "payload": {"name": bay_name},
                    "device_id": candidate.get("device_id")})
            elif not self.config.assisted and device_id:
                bay_item = self.unresolved(
                    "module_bay", bay_key, bay_name, "missing_module_bay",
                    f"Device has no module bay '{bay_name}' in NetBox and "
                    f"strict mode does not create bays",
                    ["create_in_netbox", "switch_to_assisted", "ignore"],
                    device_id=candidate.get("device_id"))
            else:
                bay_item = self.add({
                    "object_type": "module_bay", "mosnic_key": bay_key,
                    "name": bay_name, "action": "create",
                    "payload": {"device": _ref(candidate["key"]),
                                "name": bay_name,
                                "tags": self.tag_payload()},
                    "evidence": {"source": "snmp_entity"},
                    "device_id": candidate.get("device_id")})
            if self._dep_blocked(type_item) or self._dep_blocked(bay_item) \
                    or self._dep_blocked(mfr_item):
                self.unresolved(
                    "module", module_key, bay_name,
                    "dependency_unresolved",
                    f"Module '{bay_name}' blocked by an unresolved dependency",
                    ["resolve_dependencies", "ignore"],
                    device_id=candidate.get("device_id"))
                continue
            payload = {"device": _ref(candidate["key"]),
                       "module_bay": _ref(bay_key),
                       "module_type": _ref(type_key), "status": "active",
                       "tags": self.tag_payload(
                           existing_module.get("tags")
                           if existing_module else None)}
            if module.get("serial"):
                payload["serial"] = module["serial"]
            if existing_module:
                changes = []
                if module.get("serial") and _clean_serial(
                        existing_module.get("serial")) != module["serial"]:
                    self._change(changes, "serial",
                                 existing_module.get("serial"),
                                 module["serial"])
                old_slugs = sorted(t["slug"] for t in _tag_dicts(
                    existing_module.get("tags")))
                new_slugs = sorted(t["slug"] for t in payload["tags"])
                if old_slugs != new_slugs:
                    self._change(changes, "tags", old_slugs, new_slugs)
                self.add({
                    "object_type": "module", "mosnic_key": module_key,
                    "name": bay_name,
                    "action": "update" if changes else "noop",
                    "netbox_id": existing_module["id"], "payload": payload,
                    "field_changes": changes,
                    "evidence": {"source": "snmp_entity"},
                    "device_id": candidate.get("device_id")})
            else:
                self.add({
                    "object_type": "module", "mosnic_key": module_key,
                    "name": bay_name, "action": "create", "payload": payload,
                    "evidence": {"source": "snmp_entity"},
                    "device_id": candidate.get("device_id")})

    def _interface_type(self, iface) -> str:
        name = str(iface.get("name") or "").lower()
        if any(x in name for x in ("vlan", "loopback", "tunnel", "mgmt",
                                   "management", "null")):
            return "virtual"
        if "lag" in name or "port-channel" in name or "bond" in name:
            return "lag"
        speed = iface.get("speed") or 0
        try:
            speed = int(speed)
        except (TypeError, ValueError):
            speed = 0
        if speed >= 100_000_000_000:
            return "100gbase-x-qsfp28"
        if speed >= 40_000_000_000:
            return "40gbase-x-qsfp-plus"
        if speed >= 25_000_000_000:
            return "25gbase-x-sfp28"
        if speed >= 10_000_000_000:
            return "10gbase-t"
        return "1000base-t"

    def _norm_iface_name(self, name) -> str:
        v = str(name or "").strip().lower().replace(" ", "")
        for long, short in (("gigabitethernet", "gi"), ("tengigabitethernet", "te"),
                            ("fastethernet", "fa"), ("ethernet", "eth")):
            if v.startswith(long):
                return short + v[len(long):]
        return v

    def plan_interfaces(self, candidate, device_item, site_item, tenant_item,
                        vlan_items=None):
        ifaces = list(candidate.get("interfaces", []))
        # Management IP must land somewhere: synthetic mgmt interface
        # when no discovered interface carries it.
        mgmt_ip = candidate.get("ip")
        def iface_ips(iface):
            out = []
            for entry in iface.get("ip_addresses") or []:
                raw = entry.get("address") if isinstance(entry, dict) else entry
                if raw:
                    out.append(str(raw))
            return out
        if mgmt_ip and ip_matches_scope_entries(
                mgmt_ip, candidate.get("scope_include"),
                candidate.get("scope_exclude")) \
                and self.config.wants("ip_addresses") and not any(
                str(ip).split("/")[0] == mgmt_ip
                for iface in ifaces for ip in iface_ips(iface)):
            ifaces.append({
                "id": None, "name": "mgmt0", "description": "Management",
                "mac_address": candidate.get("mac_address"),
                "ip_addresses": [mgmt_ip], "speed": None, "mtu": None,
                "status": "up", "vlan_id": None, "if_index": None,
                "mgmt_only": True})
        device_id = device_item.get("netbox_id")
        existing_ifaces = [i for i in self.snap.get("interface", [])
                           if device_id and _obj_id(i.get("device")) == device_id]
        if vlan_items is None:
            vlan_items = (self.plan_vlans(candidate, site_item, tenant_item)
                          if self.config.wants("vlans") else {})
        for iface in ifaces:
            name = iface["name"]
            key = (f"interface:{iface['id']}" if iface.get("id")
                   else f"interface:{candidate['key']}:{slugify(name)}")
            stored = self.links.get(("interface", key))
            existing = next((i for i in existing_ifaces
                             if stored and i["id"] == stored), None)
            if existing is None:
                exact = [i for i in existing_ifaces
                         if str(i.get("name") or "").lower() == name.lower()]
                if len(exact) == 1:
                    existing = exact[0]
            if existing is None:
                norm = [i for i in existing_ifaces
                        if self._norm_iface_name(i.get("name"))
                        == self._norm_iface_name(name)]
                if len(norm) == 1:
                    existing = norm[0]
                elif len(norm) > 1:
                    item = self.unresolved(
                        "interface", key, name, "identity_ambiguous",
                        f"{len(norm)} NetBox interfaces on this device match "
                        f"'{name}' after name normalisation",
                        ["map_to_existing", "ignore"],
                        candidates=[{"id": i["id"], "name": i.get("name")}
                                    for i in norm],
                        device_id=candidate.get("device_id"))
                    item["action"] = "conflict"
                    continue
            if existing is None and iface.get("mac_address"):
                by_mac = [i for i in existing_ifaces
                          if _norm_mac(i.get("mac_address"))
                          == _norm_mac(iface["mac_address"])]
                if len(by_mac) == 1:
                    existing = by_mac[0]
            payload = {
                "device": _ref(candidate["key"]), "name": name,
                "type": self._interface_type(iface),
                "enabled": str(iface.get("status") or "up").lower() != "down",
                "tags": self.tag_payload(
                    existing.get("tags") if existing else None),
            }
            if iface.get("description"):
                payload["description"] = iface["description"][:200]
            if iface.get("mac_address") and _looks_like_mac(iface["mac_address"]):
                payload["mac_address"] = iface["mac_address"]
            if iface.get("mtu"):
                try:
                    payload["mtu"] = int(iface["mtu"])
                except (TypeError, ValueError):
                    pass
            if iface.get("mgmt_only"):
                payload["mgmt_only"] = True
            vlan_id = iface.get("vlan_id")
            if vlan_id is not None:
                try:
                    vlan_id = int(vlan_id)
                except (TypeError, ValueError):
                    vlan_id = None
            if vlan_id is not None and 1 <= vlan_id <= 4094 \
                    and self.config.wants("vlans"):
                vlan_item = vlan_items.get(vlan_id) or self.plan_vlan(
                    candidate, site_item, tenant_item,
                    {"vlan_id": vlan_id, "name": None})
                vlan_items[vlan_id] = vlan_item
                if not self._dep_blocked(vlan_item):
                    payload["mode"] = "access"
                    payload["untagged_vlan"] = _ref(vlan_item["mosnic_key"])
            if existing is None:
                item = self.add({
                    "object_type": "interface", "mosnic_key": key,
                    "name": name, "action": "create", "payload": payload,
                    "evidence": {"sources": candidate.get("sources")},
                    "device_id": candidate.get("device_id")})
            else:
                changes = []
                for field_name in ("mtu", "mac_address", "enabled"):
                    if field_name in payload and \
                            existing.get(field_name) != payload[field_name]:
                        if field_name == "mac_address" and _norm_mac(
                                existing.get(field_name)) == _norm_mac(
                                payload[field_name]):
                            continue
                        self._change(changes, field_name,
                                     existing.get(field_name),
                                     payload[field_name])
                if payload.get("description") and not existing.get("description"):
                    self._change(changes, "description", None,
                                 payload["description"])
                old_slugs = sorted(t["slug"] for t in _tag_dicts(existing.get("tags")))
                new_slugs = sorted(t["slug"] for t in payload["tags"])
                if old_slugs != new_slugs:
                    self._change(changes, "tags", old_slugs, new_slugs)
                item = self.add({
                    "object_type": "interface", "mosnic_key": key,
                    "name": name, "action": "update" if changes else "noop",
                    "netbox_id": existing["id"], "payload": payload,
                    "field_changes": changes,
                    "evidence": {"sources": candidate.get("sources")},
                    "device_id": candidate.get("device_id")})
            if self.config.wants("ip_addresses"):
                for raw_ip in iface_ips(iface):
                    self.plan_ip(candidate, item, raw_ip, site_item,
                                 tenant_item)

    def plan_vlan(self, candidate, site_item, tenant_item, vlan):
        vid = int(vlan["vlan_id"])
        site_slug = site_item["mosnic_key"].split(":", 1)[1] \
            if site_item else "nosite"
        key = f"vlan:{site_slug}:{vid}"
        existing = [v for v in self.snap.get("vlan", [])
                    if v.get("vid") == vid and (
                        _obj_id(v.get("site")) == (site_item or {}).get("netbox_id")
                        or _obj_slug(v.get("site")) == site_slug
                        or _obj_slug((v.get("scope") or {}).get("object")
                                     if isinstance(v.get("scope"), dict)
                                     else None) == site_slug)]
        if len(existing) == 1:
            v = existing[0]
            return self.add({
                "object_type": "vlan", "mosnic_key": key,
                "name": v.get("name"), "action": "noop",
                "netbox_id": v["id"],
                "payload": {"vid": vid, "name": v.get("name")},
                "device_id": candidate.get("device_id")})
        if len(existing) > 1:
            return self.unresolved(
                "vlan", key, f"VLAN {vid}", "ambiguous_vlan",
                f"{len(existing)} NetBox VLANs with VID {vid} in this site scope",
                ["map_to_existing", "ignore"],
                candidates=[{"id": v["id"], "name": v.get("name")}
                            for v in existing],
                device_id=candidate.get("device_id"))
        if not self.config.assisted:
            return self.unresolved(
                "vlan", key, f"VLAN {vid}", "missing_vlan",
                f"NetBox has no VLAN {vid} in this site and strict mode "
                f"does not create VLANs",
                ["create_in_netbox", "switch_to_assisted", "ignore"],
                device_id=candidate.get("device_id"))
        payload = {"vid": vid, "name": vlan.get("name") or f"VLAN {vid}",
                   "status": "active", "tags": self.tag_payload()}
        if site_item is not None:
            payload["site"] = _ref(site_item["mosnic_key"])
        if tenant_item is not None:
            payload["tenant"] = _ref(tenant_item["mosnic_key"])
        return self.add({
            "object_type": "vlan", "mosnic_key": key,
            "name": payload["name"], "action": "create", "payload": payload,
            "evidence": {"source": "snmp_vlan"},
            "device_id": candidate.get("device_id")})

    def plan_ip(self, candidate, interface_item, raw_ip, site_item, tenant_item):
        try:
            iface = ipaddress.ip_interface(str(raw_ip))
        except ValueError:
            return None
        if not ip_matches_scope_entries(
                str(iface.ip), candidate.get("scope_include"),
                candidate.get("scope_exclude")):
            return None  # outside the scoped IP inventory
        address = str(iface)
        if iface.network.prefixlen == iface.max_prefixlen:
            # Bare host IP: NetBox needs a mask; /32 (or /128) is the
            # honest host record, prefix bootstrap stays separate.
            address = f"{iface.ip}/{iface.max_prefixlen}"
        key = f"ip_address:{address}"
        # Prefix bootstrap (policy-gated): only from a real mask or
        # an include CIDR the operator scoped to.
        if self.config.wants("prefixes"):
            if iface.network.prefixlen < iface.max_prefixlen:
                self.plan_prefix(candidate, str(iface.network),
                                 site_item, tenant_item)
            for cidr in candidate.get("scope_prefixes") or []:
                if _ip_in_entry(str(iface.ip), cidr):
                    self.plan_prefix(candidate, cidr, site_item,
                                     tenant_item)
        matches = [r for r in self.snap.get("ip_address", [])
                   if str(r.get("address") or "").split("/")[0] == str(iface.ip)]
        # Prefer exact address; multiple VRF copies are ambiguous unless
        # one is already assigned to this interface/device.
        exact = [r for r in matches if r.get("address") == address]
        pool = exact or matches
        existing = None
        if len(pool) == 1:
            existing = pool[0]
        elif len(pool) > 1:
            assigned_here = [
                r for r in pool
                if _obj_id(r.get("assigned_object")) == interface_item.get("netbox_id")
                and interface_item.get("netbox_id")]
            if len(assigned_here) == 1:
                existing = assigned_here[0]
            else:
                item = self.unresolved(
                    "ip_address", key, address, "ambiguous_ip_vrf",
                    f"{address} exists {len(pool)} times in NetBox "
                    f"(different VRFs) — map the right one explicitly",
                    ["map_to_existing", "ignore"],
                    candidates=[{"id": r["id"], "address": r.get("address"),
                                 "vrf": _obj_name(r.get("vrf"))}
                                for r in pool],
                    device_id=candidate.get("device_id"))
                item["action"] = "conflict"
                return item
        evidence = {
            "device": candidate["name"],
            "interface": interface_item["name"],
            "hostname": candidate.get("hostname"),
            "mac_address": candidate.get("mac_address"),
            "sources": candidate.get("sources"),
            "first_seen": candidate.get("first_seen"),
            "last_seen": candidate.get("last_seen"),
            "status": candidate.get("status"),
        }
        description_bits = ["MosNIC scan inventory"]
        if candidate.get("hostname"):
            description_bits.append(str(candidate["hostname"]))
        if candidate.get("mac_address"):
            description_bits.append(f"MAC {candidate['mac_address']}")
        if candidate.get("last_seen"):
            description_bits.append(
                f"last seen {candidate['last_seen']}")
        payload = {
            "address": address,
            "status": "deprecated"
            if candidate.get("status") == "inactive" else "active",
            "description": " · ".join(description_bits)[:200],
            "assigned_object_type": "dcim.interface",
            "assigned_object_id": _ref(interface_item["mosnic_key"]),
            "tags": self.tag_payload(existing.get("tags") if existing else None),
        }
        if tenant_item is not None:
            payload["tenant"] = _ref(tenant_item["mosnic_key"])
        if candidate.get("hostname") and str(iface.ip) == candidate.get("ip"):
            payload["dns_name"] = _norm_name(candidate["hostname"])
        if existing is None:
            return self.add({
                "object_type": "ip_address", "mosnic_key": key,
                "name": address, "action": "create", "payload": payload,
                "evidence": evidence,
                "device_id": candidate.get("device_id")})
        assigned_id = _obj_id(existing.get("assigned_object"))
        assigned = existing.get("assigned_object") or {}
        assigned_device = assigned.get("device") if isinstance(assigned, dict) else None
        if assigned_id and interface_item.get("netbox_id") and \
                assigned_id != interface_item["netbox_id"]:
            item = self.unresolved(
                "ip_address", key, address, "ip_assigned_elsewhere",
                f"{address} is already assigned in NetBox to "
                f"{assigned.get('display') or assigned.get('name') or assigned_id} "
                f"— MosNIC will not move it",
                ["map_to_existing", "ignore"],
                candidates=[{"id": existing["id"],
                             "assigned_object": assigned.get("display")}],
                device_id=candidate.get("device_id"))
            item["action"] = "conflict"
            return item
        changes = []
        if not assigned_id:
            self._change(changes, "assigned_object_id", None,
                         interface_item["name"])
        if not existing.get("description"):
            # Fill-if-empty only: never clobber operator text, and
            # last-seen churn cannot flip a noop to an update.
            self._change(changes, "description", None,
                         payload["description"])
        old_slugs = sorted(t["slug"] for t in _tag_dicts(existing.get("tags")))
        new_slugs = sorted(t["slug"] for t in payload["tags"])
        if old_slugs != new_slugs:
            self._change(changes, "tags", old_slugs, new_slugs)
        return self.add({
            "object_type": "ip_address", "mosnic_key": key, "name": address,
            "action": "update" if changes else "noop",
            "netbox_id": existing["id"], "payload": payload,
            "field_changes": changes,
            "evidence": evidence,
            "device_id": candidate.get("device_id")})

    def plan_prefix(self, candidate, cidr, site_item, tenant_item):
        key = f"prefix:{cidr}"
        existing = [p for p in self.snap.get("prefix", [])
                    if p.get("prefix") == cidr]
        if len(existing) == 1:
            p = existing[0]
            return self.add({
                "object_type": "prefix", "mosnic_key": key, "name": cidr,
                "action": "noop", "netbox_id": p["id"],
                "payload": {"prefix": cidr},
                "device_id": candidate.get("device_id")})
        if len(existing) > 1:
            item = self.unresolved(
                "prefix", key, cidr, "ambiguous_prefix_vrf",
                f"Prefix {cidr} exists {len(existing)} times (different VRFs)",
                ["map_to_existing", "ignore"],
                candidates=[{"id": p["id"], "vrf": _obj_name(p.get("vrf"))}
                            for p in existing],
                device_id=candidate.get("device_id"))
            item["action"] = "conflict"
            return item
        if not self.config.assisted:
            return self.unresolved(
                "prefix", key, cidr, "missing_prefix",
                f"NetBox has no prefix {cidr} and strict mode does not "
                f"create prefixes",
                ["create_in_netbox", "switch_to_assisted", "ignore"],
                device_id=candidate.get("device_id"))
        payload = {"prefix": cidr, "status": "active",
                   "tags": self.tag_payload()}
        if site_item is not None:
            # NetBox 4.2+ prefix scope; older versions accept site.
            payload["scope_type"] = "dcim.site"
            payload["scope_id"] = _ref(site_item["mosnic_key"])
        if tenant_item is not None:
            payload["tenant"] = _ref(tenant_item["mosnic_key"])
        return self.add({
            "object_type": "prefix", "mosnic_key": key, "name": cidr,
            "action": "create", "payload": payload,
            "evidence": {"source": "interface_mask_prefix_bootstrap"},
            "device_id": candidate.get("device_id")})

    def plan_cables(self, candidates):
        by_ip = {c["ip"]: c for c in candidates if c.get("ip")}
        by_name = {_norm_name(c["name"]): c for c in candidates}
        seen = set()
        for candidate in candidates:
            if candidate.get("neighbour_only"):
                continue
            for nb in candidate.get("neighbours", []):
                remote = by_ip.get(nb.get("neighbour_ip") or "") or \
                    by_name.get(_norm_name(nb.get("neighbour_name")))
                local_port = nb.get("local_port")
                remote_port = nb.get("remote_port")
                if not local_port or not remote_port:
                    continue
                pair = tuple(sorted([
                    f"{candidate['key']}:{local_port}",
                    f"{remote['key'] if remote else nb.get('neighbour_name')}:{remote_port}"]))
                if pair in seen:
                    continue
                seen.add(pair)
                key = f"cable:{pair[0]}<->{pair[1]}"
                name = (f"{candidate['name']} {local_port} <-> "
                        f"{nb.get('neighbour_name')} {remote_port}")
                if not self.config.wants("cables"):
                    self.add({
                        "object_type": "cable", "mosnic_key": key,
                        "name": name, "action": "held",
                        "reason_code": "cable_creation_disabled",
                        "reason": ("CDP/LLDP link candidate held — cable "
                                   "creation is disabled"),
                        "actions": ["enable_cable_creation", "ignore"],
                        "evidence": {"protocol": nb.get("protocol")},
                        "device_id": candidate.get("device_id")})
                    continue
                if remote is None:
                    self.unresolved(
                        "cable", key, name, "cable_remote_unresolved",
                        "Remote neighbour device is not resolved, so no "
                        "cable can be created",
                        ["enable_neighbour_creation", "ignore"],
                        evidence={"protocol": nb.get("protocol")},
                        device_id=candidate.get("device_id"))
                    continue
                local_iface = self._find_interface_item(candidate, local_port)
                remote_iface = self._find_interface_item(remote, remote_port)
                if local_iface is None or remote_iface is None:
                    self.unresolved(
                        "cable", key, name, "cable_interface_unresolved",
                        "Both endpoint interfaces must resolve before a "
                        "cable is created",
                        ["ignore"], evidence={"protocol": nb.get("protocol")},
                        device_id=candidate.get("device_id"))
                    continue
                stored = self.links.get(("cable", key))
                existing_cable = next((
                    c for c in self.snap.get("cable", [])
                    if stored and c["id"] == stored), None)
                if existing_cable:
                    self.add({
                        "object_type": "cable", "mosnic_key": key,
                        "name": name, "action": "noop",
                        "netbox_id": existing_cable["id"],
                        "payload": {}, "device_id": candidate.get("device_id")})
                    continue
                self.add({
                    "object_type": "cable", "mosnic_key": key, "name": name,
                    "action": "create",
                    "payload": {
                        "a_terminations": [{
                            "object_type": "dcim.interface",
                            "object_id": _ref(local_iface["mosnic_key"])}],
                        "b_terminations": [{
                            "object_type": "dcim.interface",
                            "object_id": _ref(remote_iface["mosnic_key"])}],
                        "status": "connected", "tags": self.tag_payload()},
                    "evidence": {"protocol": nb.get("protocol")},
                    "device_id": candidate.get("device_id")})

    def _find_interface_item(self, candidate, port_name):
        for item in self.items.values():
            if item["object_type"] != "interface":
                continue
            if item.get("device_id") != candidate.get("device_id") and \
                    not item["mosnic_key"].startswith(
                        f"interface:{candidate['key']}:"):
                # Interface rows keyed by MosNIC interface id carry the
                # device_id; neighbour interfaces carry the candidate key.
                if candidate.get("device_id") is not None:
                    continue
            if self._norm_iface_name(item.get("name")) == \
                    self._norm_iface_name(port_name):
                if item["action"] in ("create", "update", "noop"):
                    return item
        return None


# --- runs / apply ----------------------------------------------------------

def diff_hash(items: list, config: WritebackConfig, scope=None) -> str:
    canonical = {
        "mode": config.mode, "tag": [config.tag_name, config.tag_slug],
        "object_types": config.effective_object_types,
        # The exact scope is bound into the approved diff (1.35.8):
        # approving one scope can never apply another.
        "scope": scope,
        "items": [{
            "object_type": i["object_type"], "mosnic_key": i["mosnic_key"],
            "action": i["action"], "netbox_id": i.get("netbox_id"),
            "payload": i.get("payload") or {},
            "field_changes": i.get("field_changes") or [],
            "reason_code": i.get("reason_code"),
        } for i in sorted(items, key=lambda x: x["mosnic_key"])],
    }
    return hashlib.sha256(json.dumps(
        canonical, sort_keys=True, default=str).encode()).hexdigest()


def counts_for(items: list) -> dict:
    counts = {"create": 0, "update": 0, "noop": 0, "unresolved": 0,
              "conflict": 0, "held": 0, "failed": 0, "total": len(items)}
    for item in items:
        if item["action"] in counts:
            counts[item["action"]] += 1
    return counts


def item_out(item) -> dict:
    if isinstance(item, dict):
        return {k: item.get(k) for k in (
            "object_type", "mosnic_key", "name", "action", "reason",
            "reason_code", "actions", "candidates", "evidence", "payload",
            "field_changes", "netbox_id", "device_id")}
    return {
        "id": str(item.id), "run_id": str(item.run_id) if item.run_id else None,
        "object_type": item.object_type, "mosnic_key": item.mosnic_key,
        "name": item.name, "action": item.action, "status": item.status,
        "reason": item.reason, "reason_code": item.reason_code,
        "actions": item.actions or [], "candidates": item.candidates or [],
        "evidence": item.evidence or {}, "payload": item.payload or {},
        "field_changes": item.field_changes or [],
        "netbox_id": item.netbox_id,
        "device_id": str(item.device_id) if item.device_id else None,
        "resolution": item.resolution or {},
        "created_at": item.created_at.isoformat() if item.created_at else None,
        "updated_at": item.updated_at.isoformat() if item.updated_at else None,
    }


def run_out(run: NetBoxSyncRun, items=None) -> dict:
    out = {
        "id": str(run.id), "mode": run.mode, "status": run.status,
        "diff_hash": run.diff_hash, "counts": run.counts or {},
        "config": run.config_snapshot or {}, "error": run.error,
        "created_at": run.created_at.isoformat() if run.created_at else None,
        "applied_at": run.applied_at.isoformat() if run.applied_at else None,
        "ended_at": run.ended_at.isoformat() if run.ended_at else None,
        "undo": "audit_only",
    }
    if items is not None:
        out["items"] = [item_out(i) for i in items]
    return out


def scoped_config(config, scope):
    """Config with per-run object types + slug choices from scope.

    Slug choices land on the matching config fields (tag, default
    tenant/role, placeholder manufacturer/device-type/platform
    name+slug) so planning, the diff hash and the run snapshot all
    see exactly the values the operator picked. Untouched kinds
    keep the configured settings.
    """
    if not scope:
        return config
    changes = {}
    if scope.get("object_types") is not None:
        effective = effective_object_types(scope["object_types"])
        changes.update(
            object_types=list(scope["object_types"]),
            prefix_bootstrap="prefixes" in effective,
            neighbour_creation="neighbours" in effective,
            cable_creation="cables" in effective)
    slugs = scope.get("slugs") or {}
    if slugs.get("tag"):
        changes.update(tag_name=slugs["tag"]["name"],
                       tag_slug=slugs["tag"]["slug"])
    if slugs.get("tenant"):
        changes.update(default_tenant_name=slugs["tenant"]["name"],
                       default_tenant_slug=slugs["tenant"]["slug"])
    if slugs.get("role"):
        changes.update(default_role_name=slugs["role"]["name"],
                       default_role_slug=slugs["role"]["slug"])
    if slugs.get("manufacturer"):
        changes.update(
            placeholder_manufacturer=slugs["manufacturer"]["name"],
            placeholder_manufacturer_slug=slugs["manufacturer"]["slug"])
    if slugs.get("device_type"):
        changes.update(
            placeholder_device_type=slugs["device_type"]["name"],
            placeholder_device_type_slug=slugs["device_type"]["slug"])
    if slugs.get("platform"):
        changes.update(
            placeholder_platform=slugs["platform"]["name"],
            placeholder_platform_slug=slugs["platform"]["slug"])
    return _dc_replace(config, **changes) if changes else config


def make_plan(db, config, client, device_ids=None, scope=None):
    config = scoped_config(config, scope)
    snapshot = fetch_snapshot(client)
    candidates = build_candidates(db, config, device_ids=device_ids,
                                  scope=scope)
    planner = Planner(db, config, snapshot,
                      site_override=(scope or {}).get("site"),
                      slug_overrides=(scope or {}).get("slugs"))
    items = planner.plan(candidates)
    return items, candidates, snapshot


def list_netbox_sites(client) -> list:
    """Read-only site list for the Write-back page dropdown."""
    rows = client.list_all(ENDPOINTS["site"])
    sites = [{"id": r["id"], "name": r.get("name"),
              "slug": r.get("slug")}
             for r in rows if r.get("id") is not None]
    return sorted(sites, key=lambda s: str(s["name"] or "").lower())


def persist_dry_run(db, config, items, actor=None, full=True, device_ids=None, scope=None, trigger="manual") -> NetBoxSyncRun:
    config = scoped_config(config, scope)
    run = NetBoxSyncRun(
        mode=config.mode, status="dry_run",
        diff_hash=diff_hash(items, config, scope=scope),
        config_snapshot={**config.public(),
                         "trigger": trigger,
                         "device_ids": device_ids or [],
                         "scope": scope,
                         "scope_summary": scope_summary(scope)},
        counts=counts_for(items),
        actor_id=getattr(actor, "id", None))
    db.add(run)
    db.flush()
    queue_keys = set()
    for item in items:
        is_queue = item["action"] in ("unresolved", "conflict")
        queue_key = None
        if is_queue:
            queue_key = f"{item['object_type']}:{item['mosnic_key']}:{item.get('reason_code')}"
            queue_keys.add(queue_key)
            existing = db.query(NetBoxSyncItem).filter(
                NetBoxSyncItem.queue_key == queue_key).first()
            if existing is not None:
                existing.run_id = run.id
                existing.name = item.get("name")
                existing.action = item["action"]
                if existing.status != "ignored":
                    existing.status = "open"
                existing.reason = item.get("reason")
                existing.actions = item.get("actions") or []
                existing.candidates = item.get("candidates") or []
                existing.evidence = item.get("evidence") or {}
                existing.payload = item.get("payload") or {}
                existing.field_changes = item.get("field_changes") or []
                existing.updated_at = datetime.utcnow()
                continue
        db.add(NetBoxSyncItem(
            run_id=run.id, queue_key=queue_key,
            object_type=item["object_type"], mosnic_key=item["mosnic_key"],
            device_id=_uuid.UUID(item["device_id"]) if item.get("device_id") else None, action=item["action"],
            status="open" if is_queue else "planned",
            name=item.get("name"), reason=item.get("reason"),
            reason_code=item.get("reason_code"),
            actions=item.get("actions") or [],
            candidates=item.get("candidates") or [],
            evidence=item.get("evidence") or {},
            payload=item.get("payload") or {},
            field_changes=item.get("field_changes") or [],
            netbox_id=item.get("netbox_id")))
    if full and not scope:
        # Queue entries that no longer appear have been resolved by a
        # config/mapping/NetBox change — close them, never delete.
        stale = db.query(NetBoxSyncItem).filter(
            NetBoxSyncItem.queue_key.isnot(None),
            NetBoxSyncItem.status == "open").all()
        for row in stale:
            if row.queue_key not in queue_keys and row.run_id != run.id:
                row.status = "resolved"
                row.resolution = {"action": "auto_resolved",
                                  "note": "No longer unresolved on dry-run"}
                row.resolved_at = datetime.utcnow()
    db.commit()
    db.refresh(run)
    return run


def _resolve_refs(value, ref_ids: dict):
    if isinstance(value, dict):
        if set(value) == {"$ref"}:
            key = value["$ref"]
            if key not in ref_ids:
                raise NetBoxError(f"Dependency {key} was not resolved")
            return ref_ids[key]
        return {k: _resolve_refs(v, ref_ids) for k, v in value.items()}
    if isinstance(value, list):
        return [_resolve_refs(v, ref_ids) for v in value]
    return value


def _payload_hash(payload) -> str:
    return hashlib.sha256(json.dumps(
        payload or {}, sort_keys=True, default=str).encode()).hexdigest()


def _store_link(db, config, item, netbox_id):
    row = db.query(NetBoxObjectLink).filter(
        NetBoxObjectLink.profile_key == config.url,
        NetBoxObjectLink.object_type == item["object_type"],
        NetBoxObjectLink.mosnic_key == item["mosnic_key"]).first()
    if row is None:
        row = NetBoxObjectLink(
            profile_key=config.url, object_type=item["object_type"],
            mosnic_key=item["mosnic_key"], device_id=_uuid.UUID(item["device_id"]) if item.get("device_id") else None,
            netbox_id=netbox_id)
        db.add(row)
    row.netbox_id = netbox_id
    row.device_id = item.get("device_id") or row.device_id
    row.last_hash = _payload_hash(item.get("payload"))
    row.managed = {"name": item.get("name"), "action": item["action"]}
    row.last_seen_at = datetime.utcnow()
    row.updated_at = datetime.utcnow()


def apply_plan(db, config, client, run: NetBoxSyncRun, items: list,
               actor=None) -> dict:
    """Execute a planned diff in dependency order. No deletes, ever."""
    if not config.enabled:
        raise ValueError("NetBox write-back is disabled — enable it in "
                         "System settings before applying")
    rows = {r.mosnic_key: r for r in db.query(NetBoxSyncItem).filter(
        NetBoxSyncItem.run_id == run.id).all()}
    ref_ids: dict[str, int] = {}
    results, failures = [], []
    # Management IP per device candidate, for primary_ip4 finalisation.
    mgmt_ip_items = {}
    for item in items:
        if item["object_type"] == "ip_address" and \
                (item.get("evidence") or {}).get("device"):
            mgmt_ip_items.setdefault(item["mosnic_key"], item)
    for item in sorted(items, key=lambda i: (RANK.get(i["object_type"], 99),
                                             i["mosnic_key"])):
        row = rows.get(item["mosnic_key"])
        if item["action"] in ("unresolved", "conflict", "held"):
            results.append({"mosnic_key": item["mosnic_key"],
                            "action": item["action"], "netbox_id": None})
            continue
        try:
            if item["action"] == "noop":
                netbox_id = item.get("netbox_id")
            elif item["action"] == "create":
                payload = _resolve_refs(
                    {k: v for k, v in (item.get("payload") or {}).items()
                     if v is not None}, ref_ids)
                created = client.create(item["object_type"], payload)
                netbox_id = created.get("id")
                if not netbox_id:
                    raise NetBoxError(
                        f"NetBox created {item['object_type']} without an id")
            elif item["action"] == "update":
                changed = {c["field"] for c in item.get("field_changes") or []}
                payload = {}
                for field_name in changed:
                    if field_name in (item.get("payload") or {}):
                        payload[field_name] = _resolve_refs(
                            item["payload"][field_name], ref_ids)
                if payload:
                    client.patch(item["object_type"], item["netbox_id"], payload)
                netbox_id = item["netbox_id"]
            else:
                continue
            ref_ids[item["mosnic_key"]] = int(netbox_id)
            _store_link(db, config, item, int(netbox_id))
            if row is not None:
                row.status = "applied"
                row.netbox_id = int(netbox_id)
                row.updated_at = datetime.utcnow()
            results.append({"mosnic_key": item["mosnic_key"],
                            "action": item["action"],
                            "netbox_id": int(netbox_id)})
        except Exception as e:  # per-object failure; others still proceed
            detail = getattr(e, "detail", None) or str(e)
            failures.append({"mosnic_key": item["mosnic_key"],
                             "object_type": item["object_type"],
                             "error": detail})
            if row is not None:
                row.status = "failed"
                row.reason = detail
                row.updated_at = datetime.utcnow()
            results.append({"mosnic_key": item["mosnic_key"],
                            "action": "failed", "netbox_id": None})
        db.commit()
    # Primary IP finalisation (only where the mgmt IP was applied).
    for item in items:
        if item["object_type"] != "device" or \
                item["mosnic_key"] not in ref_ids:
            continue
        ip_item = next((i for i in items
                        if i["object_type"] == "ip_address"
                        and i["mosnic_key"] in ref_ids
                        and (i.get("evidence") or {}).get("device") == item["name"]
                        and str(i["name"]).split("/")[0]
                        == str((item.get("evidence") or {}).get("ip") or "")),
                       None)
        if ip_item is None:
            continue
        try:
            client.patch("device", ref_ids[item["mosnic_key"]],
                         {"primary_ip4": ref_ids[ip_item["mosnic_key"]]})
        except Exception as e:
            failures.append({"mosnic_key": item["mosnic_key"],
                             "object_type": "device",
                             "error": f"primary_ip4: {getattr(e, 'detail', e)}"})
    run.status = "partial" if failures else "applied"
    run.applied_at = datetime.utcnow()
    run.ended_at = datetime.utcnow()
    run.error = "; ".join(f["error"] for f in failures)[:2000] or None
    counts = counts_for(items)
    counts["failed"] = len(failures)
    counts["applied"] = sum(1 for r in results
                            if r["action"] in ("create", "update", "noop"))
    run.counts = counts
    db.commit()
    return {"run": run_out(run), "results": results, "failures": failures}


def preflight(config: WritebackConfig, client=None) -> dict:
    out = {"configured": config.configured, "enabled": config.enabled,
           "mode": config.mode, "url": config.url or None,
           "has_write_token": bool(config.token), "ok": False,
           "counts": {}, "errors": {}, "version": None,
           "undo": "audit_only"}
    if not config.configured:
        out["errors"]["config"] = (
            "Set a NetBox URL and a separate write token first")
        return out
    client = client or NetBoxWriteClient(config)
    try:
        status = client.get("/api/status/")
        if isinstance(status, dict):
            out["version"] = status.get("netbox-version") or status.get("version")
    except Exception:
        pass  # version is informational; endpoint counts decide ok
    for kind, path in ENDPOINTS.items():
        try:
            out["counts"][kind] = len(client.list_all(path))
        except Exception as e:
            out["errors"][kind] = getattr(e, "detail", None) or str(e)
    out["ok"] = not out["errors"]
    return out


def status_summary(db, config: WritebackConfig) -> dict:
    latest = db.query(NetBoxSyncRun).order_by(
        NetBoxSyncRun.created_at.desc()).first()
    open_items = db.query(NetBoxSyncItem).filter(
        NetBoxSyncItem.status == "open").count()
    links = db.query(NetBoxObjectLink).filter(
        NetBoxObjectLink.profile_key == config.url).count() \
        if config.url else 0
    return {
        **config.public(),
        "latest_run": run_out(latest) if latest else None,
        "unresolved_open": open_items,
        "object_links": links,
        "runs": db.query(NetBoxSyncRun).count(),
        "scope_presets": len(load_scope_presets(db)),
        "latest_scope": scope_summary(
            (latest.config_snapshot or {}).get("scope"))
        if latest else {"scoped": False},
        "schedule": schedule_out(load_writeback_schedule(db)),
    }



# --- scheduled write-back run (1.35.9) -------------------------------------
# One schedule, JSON in a Setting row (presets precedent, no
# migration). OFF + dry-run-only by default. Beat checks every
# minute (worker.celery_app.check_netbox_writeback_schedule).
SCHEDULE_KEY = "netbox_writeback_schedule"
RUN_LOCK_KEY = "netbox_writeback_run_lock"
RUN_LOCK_STALE_SECONDS = 720
SCHEDULE_FREQUENCIES = ("hourly", "daily", "weekly", "monthly",
                        "interval", "cron")


class WritebackBusy(Exception):
    """Another write-back run holds the run lock."""


def default_schedule() -> dict:
    return {
        "enabled": False, "frequency": "daily", "run_time": "02:00",
        "timezone": "Europe/London", "weekday": 0, "day_of_month": 1,
        "interval_minutes": 60, "cron_expression": "",
        "auto_apply": False, "scope": None, "next_run": None,
        "last_run_at": None, "last_status": "never",
        "last_run_id": None, "last_counts": None, "last_error": None,
        "last_trigger": None, "updated_at": None, "updated_by": None,
    }


def load_writeback_schedule(db) -> dict:
    out = default_schedule()
    if db is None:
        return out
    try:
        row = db.query(Setting).filter(Setting.key == SCHEDULE_KEY).first()
        if row is not None and row.value:
            parsed = json.loads(row.value)
            if isinstance(parsed, dict):
                out.update({k: parsed[k] for k in out if k in parsed})
    except Exception:
        pass
    return out


def _save_schedule(db, schedule) -> dict:
    row = db.query(Setting).filter(Setting.key == SCHEDULE_KEY).first()
    if row is None:
        db.add(Setting(key=SCHEDULE_KEY, value=json.dumps(schedule)))
    else:
        row.value = json.dumps(schedule)
    db.commit()
    return schedule


def _schedule_audit(db, action, description, user=None, severity="info"):
    try:
        from .audit import write_audit
        write_audit(db, action=action, component="netbox",
                    description=description, user=user,
                    username=None if user else "scheduler",
                    severity=severity)
    except Exception:
        logger.warning("Schedule audit failed: %s", action,
                       exc_info=True)


def compute_schedule_next(schedule, from_dt=None):
    """Next occurrence (naive UTC) strictly after from_dt.

    daily/weekly/monthly fire at run_time in the schedule timezone
    (zoneinfo, DST-aware; a time inside a spring-forward gap fires
    at the post-gap wall time, fold=0). hourly fires at the minute
    of run_time. interval is from_dt + N minutes. cron is a
    5-field expression interpreted in the schedule timezone.
    Missed occurrences are never replayed one by one: callers
    compute from now, so a backlog collapses to one catch-up run.
    """
    import calendar as _calendar
    from zoneinfo import ZoneInfo
    from .schedule_time import validate_run_time, validate_timezone
    now = from_dt or datetime.utcnow()
    if now.tzinfo is not None:
        now = now.astimezone(timezone.utc).replace(tzinfo=None)
    freq = schedule.get("frequency") or "daily"
    tz = ZoneInfo(validate_timezone(schedule.get("timezone")))
    run_time = validate_run_time(schedule.get("run_time")) or "02:00"
    hh, mm = int(run_time[:2]), int(run_time[3:])
    aware_now = now.replace(tzinfo=timezone.utc)

    def at_local(day):
        return datetime(day.year, day.month, day.day, hh, mm,
                        tzinfo=tz).astimezone(timezone.utc)

    if freq == "interval":
        minutes = int(schedule.get("interval_minutes") or 60)
        return now + timedelta(minutes=minutes)
    if freq == "hourly":
        candidate = aware_now.replace(minute=mm, second=0,
                                      microsecond=0)
        if candidate <= aware_now:
            candidate += timedelta(hours=1)
        return candidate.replace(tzinfo=None)
    if freq == "cron":
        from croniter import croniter
        local_now = aware_now.astimezone(tz)
        nxt = croniter(schedule["cron_expression"], local_now).get_next(
            datetime)
        if nxt.tzinfo is None:
            nxt = nxt.replace(tzinfo=tz)
        return nxt.astimezone(timezone.utc).replace(tzinfo=None)
    local_today = aware_now.astimezone(tz).date()
    if freq == "daily":
        candidate = at_local(local_today)
        if candidate <= aware_now:
            candidate = at_local(local_today + timedelta(days=1))
        return candidate.replace(tzinfo=None)
    if freq == "weekly":
        weekday = int(schedule.get("weekday") or 0)
        delta = (weekday - local_today.weekday()) % 7
        candidate = at_local(local_today + timedelta(days=delta))
        if candidate <= aware_now:
            candidate = at_local(local_today + timedelta(days=delta + 7))
        return candidate.replace(tzinfo=None)
    if freq == "monthly":
        dom = int(schedule.get("day_of_month") or 1)
        year, month = local_today.year, local_today.month
        for _ in range(3):
            day = min(dom, _calendar.monthrange(year, month)[1])
            candidate = at_local(datetime(year, month, day).date())
            if candidate > aware_now:
                return candidate.replace(tzinfo=None)
            month += 1
            if month > 12:
                month, year = 1, year + 1
    raise ValueError(f"Unknown schedule frequency: {freq!r}")


def validate_schedule(raw, current=None) -> dict:
    """Canonical schedule from operator input (scope snapshot kept)."""
    from .schedule_time import validate_run_time, validate_timezone
    if not isinstance(raw, dict):
        raise ValueError("schedule must be an object")
    out = dict(current or default_schedule())
    freq = str(raw.get("frequency") or out["frequency"]).strip().lower()
    if freq not in SCHEDULE_FREQUENCIES:
        raise ValueError("schedule.frequency must be one of "
                         + ", ".join(SCHEDULE_FREQUENCIES))
    out["frequency"] = freq
    out["run_time"] = validate_run_time(
        raw.get("run_time", out["run_time"])) or "02:00"
    out["timezone"] = validate_timezone(
        raw.get("timezone", out["timezone"]))
    try:
        out["weekday"] = int(raw.get("weekday", out["weekday"]))
        out["day_of_month"] = int(
            raw.get("day_of_month", out["day_of_month"]))
        out["interval_minutes"] = int(
            raw.get("interval_minutes", out["interval_minutes"]))
    except (TypeError, ValueError):
        raise ValueError("schedule weekday/day_of_month/"
                         "interval_minutes must be numbers") from None
    if not 0 <= out["weekday"] <= 6:
        raise ValueError("schedule.weekday must be 0 (Mon) to 6 (Sun)")
    if not 1 <= out["day_of_month"] <= 31:
        raise ValueError("schedule.day_of_month must be 1-31")
    if not 5 <= out["interval_minutes"] <= 10080:
        raise ValueError("schedule.interval_minutes must be 5-10080")
    cron = str(raw.get("cron_expression")
               if raw.get("cron_expression") is not None
               else out["cron_expression"] or "").strip()
    if freq == "cron":
        from croniter import croniter
        if not cron or not croniter.is_valid(cron):
            raise ValueError("schedule.cron_expression must be a "
                             "valid 5-field cron expression")
    out["cron_expression"] = cron[:100]
    out["enabled"] = bool(raw.get("enabled", out["enabled"]))
    out["auto_apply"] = bool(raw.get("auto_apply", out["auto_apply"]))
    if "scope" in raw:
        scope = raw["scope"]
        if scope is not None:
            # Validate now (site/slugs/filters) but store the raw
            # snapshot: relative date presets re-resolve each run.
            if parse_scope(scope) is None:
                raise ValueError("schedule.scope must not be empty")
        out["scope"] = scope
    if out["enabled"] and not out.get("scope"):
        raise ValueError("Save the current page selections into the "
                         "schedule before enabling it")
    out["next_run"] = (compute_schedule_next(out).isoformat()
                       if out["enabled"] else None)
    return out


def schedule_out(schedule) -> dict:
    """Schedule for the API/UI: summary + next run in tz and UTC."""
    from .schedule_time import next_run_local_iso
    out = dict(schedule)
    nxt = None
    if schedule.get("next_run"):
        try:
            nxt = datetime.fromisoformat(str(schedule["next_run"]))
        except ValueError:
            nxt = None
    out["next_run_utc"] = (nxt.isoformat() + "Z") if nxt else None
    out["next_run_local"] = next_run_local_iso(
        nxt, schedule.get("timezone")) if nxt else None
    scope = schedule.get("scope")
    if scope:
        try:
            out["scope_summary"] = scope_summary(parse_scope(scope))
        except ValueError:
            out["scope_summary"] = {"scoped": True}
    else:
        out["scope_summary"] = {"scoped": False}
    out["missed_run_policy"] = ("catch_up_once: missed occurrences "
                                "collapse to one run, then the next "
                                "occurrence is computed from now")
    out["overlap_policy"] = ("skip: a run that would overlap another "
                             "write-back run is skipped and audited")
    return out


def save_writeback_schedule(db, raw, user=None) -> dict:
    current = load_writeback_schedule(db)
    schedule = validate_schedule(raw, current)
    schedule["updated_at"] = datetime.utcnow().isoformat()
    schedule["updated_by"] = getattr(user, "username", None)
    _save_schedule(db, schedule)
    if schedule["enabled"] and not current.get("enabled"):
        action = "netbox_writeback_schedule_enable"
    elif current.get("enabled") and not schedule["enabled"]:
        action = "netbox_writeback_schedule_disable"
    else:
        action = "netbox_writeback_schedule_update"
    _schedule_audit(
        db, action,
        f"NetBox write-back schedule saved: enabled="
        f"{schedule['enabled']} frequency={schedule['frequency']} "
        f"run_time={schedule['run_time']} tz={schedule['timezone']} "
        f"auto_apply={schedule['auto_apply']} "
        f"next_run={schedule['next_run']}", user=user)
    return schedule


def claim_writeback_lock(db, trigger) -> str:
    """Claim the single write-back run lock or raise WritebackBusy.

    Stored in a Setting row; the claim commits immediately so other
    processes see it. A lock older than RUN_LOCK_STALE_SECONDS is
    treated as abandoned (crashed run) and reclaimed.
    """
    token = _uuid.uuid4().hex
    query = db.query(Setting).filter(Setting.key == RUN_LOCK_KEY)
    try:
        row = query.with_for_update().first()
    except Exception:
        row = query.first()
    now = datetime.utcnow()
    if row is not None and row.value:
        try:
            held = json.loads(row.value)
            started = datetime.fromisoformat(held["started_at"])
            if (now - started).total_seconds() < RUN_LOCK_STALE_SECONDS:
                db.rollback()
                raise WritebackBusy(
                    f"Another NetBox write-back run "
                    f"({held.get('trigger') or 'manual'}, started "
                    f"{held.get('started_at')} UTC) is in progress")
        except WritebackBusy:
            raise
        except Exception:
            pass  # unreadable lock row: reclaim below
    value = json.dumps({"token": token, "trigger": trigger,
                        "started_at": now.isoformat()})
    if row is None:
        db.add(Setting(key=RUN_LOCK_KEY, value=value))
    else:
        row.value = value
    db.commit()
    return token


def release_writeback_lock(db, token) -> None:
    try:
        row = db.query(Setting).filter(Setting.key == RUN_LOCK_KEY).first()
        if row is not None and row.value:
            held = json.loads(row.value)
            if held.get("token") == token:
                row.value = ""
                db.commit()
    except Exception:
        db.rollback()


def run_scheduled_writeback(db, trigger="scheduled", user=None,
                            confirm_auto=False, client=None,
                            now=None) -> dict:
    """One scheduled / Run-now execution. Dry-run unless every
    auto-apply gate is on: schedule.auto_apply AND global enabled
    AND mode assisted AND global auto-apply (and, for Run now, an
    explicit confirmation). Review/strict never auto-apply.
    Failures record last_status and advance to the next occurrence
    — no immediate retry, no retry storm. No deletes, ever.
    """
    now = now or datetime.utcnow()
    schedule = load_writeback_schedule(db)
    if trigger == "scheduled" and not schedule.get("enabled"):
        return {"status": "skipped_disabled"}
    if not schedule.get("scope"):
        raise ValueError("No selections saved into the schedule yet "
                         "— save the schedule first")
    try:
        token = claim_writeback_lock(db, trigger)
    except WritebackBusy as e:
        schedule["last_status"] = "skipped_overlap"
        schedule["last_error"] = str(e)
        schedule["last_trigger"] = trigger
        if trigger == "scheduled" and schedule.get("enabled"):
            schedule["next_run"] = compute_schedule_next(
                schedule, now).isoformat()
        _save_schedule(db, schedule)
        _schedule_audit(db, "netbox_writeback_schedule_skip",
                        f"Scheduled NetBox write-back skipped: {e}",
                        user=user, severity="warning")
        return {"status": "skipped_overlap", "error": str(e),
                "schedule": schedule_out(schedule)}
    try:
        if trigger == "scheduled":
            # Advance before planning: a crash or a second Beat
            # tick can never fire the same occurrence twice, and a
            # backlog collapses to this one catch-up run.
            schedule["next_run"] = compute_schedule_next(
                schedule, now).isoformat()
            _save_schedule(db, schedule)
        config = load_writeback_config(db)
        scope = parse_scope(schedule["scope"], now=now)
        client = client or NetBoxWriteClient(config)
        items, _candidates, _snap = make_plan(
            db, config, client, scope=scope)
        run = persist_dry_run(db, config, items, actor=user,
                              full=False, scope=scope, trigger=trigger)
        gates = {
            "schedule_auto_apply": bool(schedule.get("auto_apply")),
            "writeback_enabled": bool(config.enabled),
            "mode_assisted": config.mode == "assisted",
            "global_auto_apply": bool(config.auto_apply),
            "confirmed": trigger == "scheduled" or bool(confirm_auto),
        }
        applied = False
        if all(gates.values()):
            result = apply_plan(db, scoped_config(config, scope),
                                client, run, items, actor=user)
            applied = True
            counts = result["run"]["counts"]
            status = result["run"]["status"]
        else:
            counts, status = run.counts, "dry_run"
        schedule.update({
            "last_run_at": now.isoformat(), "last_status": status,
            "last_run_id": str(run.id), "last_counts": counts,
            "last_error": None, "last_trigger": trigger})
        _save_schedule(db, schedule)
        blocked = [k for k, v in gates.items() if not v]
        _schedule_audit(
            db, "netbox_writeback_schedule_run",
            f"NetBox write-back {trigger} run {run.id}: {status} "
            f"{counts}" + ("" if applied else
                           f" (dry-run only; auto-apply gates off: "
                           f"{', '.join(blocked)})"), user=user)
        return {"status": status, "applied": applied,
                "gates": gates, "run": run_out(run, items),
                "schedule": schedule_out(schedule)}
    except Exception as e:
        schedule.update({
            "last_run_at": now.isoformat(), "last_status": "failed",
            "last_error": str(e)[:1000], "last_trigger": trigger})
        if trigger == "scheduled" and schedule.get("enabled") \
                and not schedule.get("next_run"):
            schedule["next_run"] = compute_schedule_next(
                schedule, now).isoformat()
        _save_schedule(db, schedule)
        _schedule_audit(db, "netbox_writeback_schedule_fail",
                        f"NetBox write-back {trigger} run failed: {e}",
                        user=user, severity="warning")
        return {"status": "failed", "error": str(e),
                "schedule": schedule_out(schedule)}
    finally:
        release_writeback_lock(db, token)


def check_due_writeback_schedule(db, now=None) -> dict:
    """Beat entry point (every minute): fire once when due."""
    now = now or datetime.utcnow()
    schedule = load_writeback_schedule(db)
    if not schedule.get("enabled") or not schedule.get("next_run"):
        return {"status": "idle"}
    try:
        due = datetime.fromisoformat(str(schedule["next_run"]))
    except ValueError:
        return {"status": "idle"}
    if due > now:
        return {"status": "idle", "next_run": schedule["next_run"]}
    return run_scheduled_writeback(db, trigger="scheduled", now=now)


def report_summary(db) -> dict:
    """Counts only — no IPs, hostnames or serials (executive-safe)."""
    runs = db.query(NetBoxSyncRun).all()
    config = load_writeback_config(db)
    return {
        "object_types": config.selected_object_types,
        "effective_object_types": config.effective_object_types,
        "runs": len(runs),
        "applied": sum(1 for r in runs if r.status == "applied"),
        "partial": sum(1 for r in runs if r.status == "partial"),
        "dry_runs": sum(1 for r in runs if r.status == "dry_run"),
        "unresolved_open": db.query(NetBoxSyncItem).filter(
            NetBoxSyncItem.status == "open").count(),
        "object_links": db.query(NetBoxObjectLink).count(),
        "mapping_rules": db.query(NetBoxMappingRule).count(),
        "scope_presets": len(load_scope_presets(db)),
        "scoped_runs": sum(
            1 for r in runs
            if (r.config_snapshot or {}).get("scope")),
        # Counts only: how many runs carried an explicit per-run
        # site choice (the site name itself stays out of reports).
        "site_selected_runs": sum(
            1 for r in runs
            if (((r.config_snapshot or {}).get("scope") or {})
                .get("site") or {}).get("mode") in ("existing", "new")),
        # Counts only: runs carrying explicit per-run slug choices,
        # and runs fired by the schedule / its Run now.
        "slug_selected_runs": sum(
            1 for r in runs
            if any((((r.config_snapshot or {}).get("scope") or {})
                    .get("slugs") or {}).get(kind)
                   for kind in SLUG_OVERRIDE_KINDS)),
        "scheduled_runs": sum(
            1 for r in runs
            if (r.config_snapshot or {}).get("trigger")
            in ("scheduled", "schedule_run_now")),
        "schedule_enabled": bool(load_writeback_schedule(db)
                                 .get("enabled")),
        "schedule_auto_apply": bool(load_writeback_schedule(db)
                                    .get("auto_apply")),
    }
