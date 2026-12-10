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
from __future__ import annotations

import copy
import ipaddress
import json
import math
import time
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Body, Depends, HTTPException, Query
from sqlalchemy import case, func, or_
from sqlalchemy.orm import Session

from ...database import get_db
from ...permissions import refresh_role_permissions, require_permission
from ...models import (
    AssetClass, ConfigDriftFinding, Device, DeviceFieldProvenance,
    DeviceInterface, DeviceNeighbour, DeviceTag, DeviceVlan,
    ExposureCheck, NetBoxMappingRule, Port, Scan, ScanProfile, Setting,
    Tag, TrafficRollup5m, User, UserSetting, VulnerabilityFinding)
from ...services import geo as geo_svc
from ...services.classification import resolve_asset_class, tag_names_for_devices
from ...services.cvss import extract_cve_ids, load_kev_cves
from ...services.dashboard_widgets import parse_range_params
from ...services.device_type import classify_device_type
from ...services.discovery_topology import (
    children_for_node, discovery_edges)
from ...services.owner_scope import apply_owner_scope
from ...services.posture import compute_device_score, score_band
from ...services.scope import classify_ip
from ...services.user_settings import (
    TOPOLOGY_MAP_MAX_MIN_BYTES, TOPOLOGY_MAP_RANGE_PRESETS,
    get_user_setting, parse_topology_map_defaults)

router = APIRouter()

# 1.30.18: 60 s in-process cache for explicit-range map responses.
# A wide range aggregates ~20k grouped rollup pairs; the map's
# 30 s live-updates poll must not re-run that every tick and
# starve the health check (backend restarts seen live 2026-12-07).
_MAP_CACHE: dict = {}
_MAP_CACHE_TTL = 60.0

# 1.35.3: 30 s cache for GET /topology. Keyed by user id (drift is
# owner-scoped), drift visibility, view and every filter — a cached
# response can never cross users or permission states. Copies are
# stored/returned so callers cannot mutate the cached graph.
_TOPOLOGY_CACHE: dict = {}
_TOPOLOGY_CACHE_TTL = 30.0

# 1.29.0 Config drift: worst-open-severity rank (lower = worse).
_DRIFT_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


_IS_PUBLIC_CACHE: dict = {}


def _is_public(ip) -> bool:
    """True only when classify_ip calls the address public (1.30.14
    map rule D2: private/CGNAT/blocked/unparseable is never public).
    Cached across requests (1.30.19) — a wide map range classifies
    ~6k endpoints and classify_ip walks several network lists."""
    text = str(ip or "").strip()
    hit = _IS_PUBLIC_CACHE.get(text)
    if hit is not None:
        return hit
    try:
        result = classify_ip(text) == "public"
    except Exception:
        result = False
    if len(_IS_PUBLIC_CACHE) > 50000:
        _IS_PUBLIC_CACHE.clear()
    _IS_PUBLIC_CACHE[text] = result
    return result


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


_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3,
                  "info": 4}
_FACET_CAP = 50
_NODE_LIST_CAPS = {"ports": 16, "services": 16, "sources": 12,
                   "scans": 5, "vlans": 32, "cve_ids": 20}


def _iso(value):
    return value.isoformat() + "Z" if value is not None else None


def _facet_counts(nodes, values_for, cap=_FACET_CAP):
    counts: dict[str, int] = {}
    for node in nodes:
        for value in set(values_for(node)):
            label = str(value).strip() if value is not None else ""
            label = label or "Unknown"
            counts[label] = counts.get(label, 0) + 1
    ranked = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0].lower()))
    return {
        "values": [{"value": value, "count": count}
                   for value, count in ranked[:cap]],
        "total_values": len(ranked),
        "truncated": len(ranked) > cap,
    }


def _display_facets(nodes, edges, *, kev_available, truncated):
    """Bounded counts for every flexible-display dimension.

    Counts describe the server-returned device set before the page's
    presentation filters, so filter options do not disappear as the
    operator narrows the graph.  Each dimension is capped; the exact
    distinct total and truncation flag travel with it.
    """
    facets = {
        "subnet": _facet_counts(nodes, lambda n: [n.get("subnet")]),
        "vendor": _facet_counts(nodes, lambda n: [n.get("mac_vendor")]),
        "device_class": _facet_counts(
            nodes, lambda n: [n.get("asset_class") or "Unclassified"]),
        "device_type": _facet_counts(nodes, lambda n: [n.get("device_type")]),
        "status": _facet_counts(nodes, lambda n: [n.get("status")]),
        "os": _facet_counts(nodes, lambda n: [n.get("os_name")]),
        "site": _facet_counts(nodes, lambda n: [n.get("site")]),
        "source": _facet_counts(nodes, lambda n: n.get("sources") or []),
        "scan_profile": _facet_counts(
            nodes, lambda n: [n.get("latest_scan_profile")]),
        "scan_type": _facet_counts(
            nodes, lambda n: [n.get("latest_scan_type")]),
        "severity": _facet_counts(
            nodes, lambda n: [n.get("vulnerability_worst") or "none"]),
        "service": _facet_counts(nodes, lambda n: n.get("services") or []),
        "port": _facet_counts(
            nodes, lambda n: [str(p.get("port")) for p in n.get("ports") or []]),
        "vlan": _facet_counts(
            nodes, lambda n: [str(v) for v in n.get("vlans") or []]),
        "edge_kind": _facet_counts(edges, lambda e: [e.get("kind")]),
    }
    return {
        "facets": facets,
        "totals": {
            "devices": len(nodes),
            "edges": len(edges),
            "vulnerable_devices": sum(
                1 for n in nodes if (n.get("vulnerability_count") or 0) > 0),
            "kev_devices": sum(1 for n in nodes if n.get("kev_count")),
            "kev_available": bool(kev_available),
        },
        "caps": dict(_NODE_LIST_CAPS, facets=_FACET_CAP),
        "truncated": truncated,
    }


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
    can_see_drift = "config_drift.view" in refresh_role_permissions(db, user)
    _cache_key = (str(user.id), can_see_drift, view, asset_class, tag,
                  from_, to)
    _hit = _TOPOLOGY_CACHE.get(_cache_key)
    if _hit is not None and time.monotonic() - _hit[0] < _TOPOLOGY_CACHE_TTL:
        return copy.deepcopy(_hit[1])

    def _cached(result):
        if len(_TOPOLOGY_CACHE) > 64:
            _TOPOLOGY_CACHE.clear()
        _TOPOLOGY_CACHE[_cache_key] = (time.monotonic(),
                                       copy.deepcopy(result))
        return result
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
    device_ids = [d.id for d in devices]
    devices_by_id = {d.id: d for d in devices}
    tag_map = tag_names_for_devices(db, device_ids)
    class_ids = {d.asset_class_id for d in devices if d.asset_class_id}
    class_names = ({c.id: c.name for c in db.query(AssetClass)
                    .filter(AssetClass.id.in_(class_ids)).all()}
                   if class_ids else {})
    # 1.35.1: scope every grouped load to the node set. The old
    # estate-wide Port/Finding/Neighbour loads made a filtered
    # topology pay for rows it could never draw.
    # 1.35.3: column-only ports; findings aggregated in SQL by the
    # exact dimensions the score uses (severity/source/proven/
    # default-cred) instead of hydrating every finding row.
    ports = (db.query(Port.device_id, Port.port, Port.protocol,
                      Port.service_name, Port.service_product,
                      Port.service_version)
             .filter(Port.state == "open",
                     Port.device_id.in_(device_ids)).all()
             if device_ids else [])
    by_device_ports: dict = {}
    for device_id, port, protocol, service_name, product, version in ports:
        by_device_ports.setdefault(device_id, []).append(
            {"port": port, "protocol": protocol,
             "service_name": service_name, "service_product": product,
             "service_version": version, "state": "open"})
    by_device_findings: dict = {}
    if device_ids:
        _dc_phrases = ("default credential", "default password",
                       "default login")
        _dc_expr = or_(*[
            col.ilike(f"%{phrase}%")
            for col in (VulnerabilityFinding.name,
                        VulnerabilityFinding.template_id,
                        VulnerabilityFinding.description)
            for phrase in _dc_phrases])
        _has_session = case(
            (VulnerabilityFinding.session_id.isnot(None), 1), else_=0)
        _is_dc = case((_dc_expr, 1), else_=0)
        for device_id, severity, source, has_session, is_dc, n in (
                db.query(VulnerabilityFinding.device_id,
                         VulnerabilityFinding.severity,
                         VulnerabilityFinding.source,
                         _has_session, _is_dc,
                         func.count(VulnerabilityFinding.id))
                .filter(VulnerabilityFinding.archived == False,  # noqa: E712
                        VulnerabilityFinding.device_id.in_(device_ids))
                .group_by(VulnerabilityFinding.device_id,
                          VulnerabilityFinding.severity,
                          VulnerabilityFinding.source,
                          _has_session, _is_dc).all()):
            by_device_findings.setdefault(device_id, []).append({
                "severity": severity, "source": source,
                "session_id": 1 if has_session else None,
                "name": "default credential" if is_dc else "finding",
                "count": int(n or 0)})
    # 1.29.0 Config drift: per-node open-drift signal. Drift NEVER
    # feeds the posture score (Q8) — display-only counts, owner-
    # scoped exactly like GET /config-drift, omitted entirely
    # without config_drift.view. 1.35.3: scoped to the node set +
    # column-only (was every open drift row estate-wide).
    by_device_drift: dict = {}
    if can_see_drift and device_ids:
        dq = db.query(ConfigDriftFinding.device_id,
                      ConfigDriftFinding.severity).filter(
            ConfigDriftFinding.status == "open",
            ConfigDriftFinding.device_id.in_(device_ids))
        dq = apply_owner_scope(dq, ConfigDriftFinding, db, user)
        for device_id, severity in dq.all():
            if device_id:
                by_device_drift.setdefault(device_id, []).append(severity)

    # 1.35.11 flexible display enrichment. Every query below is
    # scoped to the already-filtered device set and grouped/capped:
    # no per-device query loop and no unbounded list reaches the page.
    # Presentation only — nothing here starts a scan or writes data.
    display_truncated: dict[str, bool] = {}
    by_device_vlans: dict = {}
    by_device_interfaces: dict = {}
    by_device_sources: dict = {}
    by_device_scans: dict = {}
    by_device_cves: dict = {}
    kev_cves = load_kev_cves()
    if device_ids:
        for device_id, vlan_id in (
                db.query(DeviceVlan.device_id, DeviceVlan.vlan_id)
                .filter(DeviceVlan.device_id.in_(device_ids)).all()):
            if vlan_id is not None:
                by_device_vlans.setdefault(device_id, set()).add(int(vlan_id))
        for device_id, vlan_id, n in (
                db.query(DeviceInterface.device_id, DeviceInterface.vlan_id,
                         func.count(DeviceInterface.id))
                .filter(DeviceInterface.device_id.in_(device_ids))
                .group_by(DeviceInterface.device_id,
                          DeviceInterface.vlan_id).all()):
            by_device_interfaces[device_id] = (
                by_device_interfaces.get(device_id, 0) + int(n or 0))
            if vlan_id is not None:
                by_device_vlans.setdefault(device_id, set()).add(int(vlan_id))
        for device_id, source in (
                db.query(DeviceFieldProvenance.device_id,
                         DeviceFieldProvenance.source_engine)
                .filter(DeviceFieldProvenance.device_id.in_(device_ids))
                .distinct().all()):
            if source:
                by_device_sources.setdefault(device_id, set()).add(str(source))
        # Latest scan/profile attribution comes only from rows that
        # actually name a scan (findings + neighbour observations).
        # A device with neither stays honestly unattributed.
        scan_rows = []
        for model, stamp in ((VulnerabilityFinding,
                              VulnerabilityFinding.created_at),
                             (DeviceNeighbour,
                              DeviceNeighbour.discovered_at)):
            scan_rows.extend(
                db.query(model.device_id, Scan.id, Scan.scan_type,
                         Scan.status, Scan.start_time, Scan.end_time,
                         ScanProfile.name, func.max(stamp))
                .join(Scan, Scan.id == model.scan_id)
                .outerjoin(ScanProfile, ScanProfile.id == Scan.profile_id)
                .filter(model.device_id.in_(device_ids),
                        model.scan_id.isnot(None))
                .group_by(model.device_id, Scan.id, Scan.scan_type,
                          Scan.status, Scan.start_time, Scan.end_time,
                          ScanProfile.name).all())
        for (device_id, scan_id, scan_type, scan_status, started,
             completed, profile_name, observed) in scan_rows:
            stamp = observed or completed or started
            by_device_scans.setdefault(device_id, {})[str(scan_id)] = {
                "id": str(scan_id), "scan_type": scan_type,
                "status": getattr(scan_status, "value", scan_status), "profile": profile_name,
                "started_at": _iso(started),
                "completed_at": _iso(completed),
                "observed_at": _iso(stamp),
                "_sort": stamp.isoformat() if stamp else "",
            }
        # CVE references are capped before extraction. KEV is a
        # cached-set lookup only: an empty/stale cache yields no KEV
        # badge and kev_available=false, never a claim of safety.
        cve_rows = (
            db.query(VulnerabilityFinding.device_id,
                     VulnerabilityFinding.reference,
                     VulnerabilityFinding.name)
            .filter(VulnerabilityFinding.device_id.in_(device_ids),
                    or_(VulnerabilityFinding.reference.ilike("%CVE-%"),
                        VulnerabilityFinding.name.ilike("%CVE-%")))
            .distinct().limit(10001).all())
        display_truncated["cve_references"] = len(cve_rows) > 10000
        for device_id, reference, name in cve_rows[:10000]:
            for cve in extract_cve_ids(reference or "", name or ""):
                by_device_cves.setdefault(device_id, set()).add(cve)

    # Site is not a native device field. Derive it only from an
    # enabled NetBox mapping rule or the explicitly configured
    # default site; otherwise say Unassigned rather than inventing.
    site_rules = []
    default_site = None
    try:
        site_rules = (db.query(NetBoxMappingRule)
                      .filter(NetBoxMappingRule.enabled.is_(True),
                              NetBoxMappingRule.kind == "site")
                      .order_by(NetBoxMappingRule.priority,
                                NetBoxMappingRule.created_at).all())
        settings = {row.key: row.value for row in db.query(Setting).filter(
            Setting.key.in_(("netbox_default_site_name",
                             "netbox_use_default_site"))).all()}
        if str(settings.get("netbox_use_default_site") or "").lower() == "true":
            default_site = (settings.get("netbox_default_site_name") or "").strip() or None
    except Exception:  # noqa: BLE001 — display enrichment must not 500 topology
        site_rules, default_site = [], None

    def _site_for(device):
        for rule in site_rules:
            if not rule.target_name or not rule.pattern:
                continue
            matched = False
            if rule.match_type == "cidr":
                try:
                    matched = ipaddress.ip_address(device.ip) in \
                        ipaddress.ip_network(rule.pattern, strict=False)
                except ValueError:
                    matched = False
            elif rule.match_type == "hostname_suffix" and device.hostname:
                matched = device.hostname.lower().endswith(rule.pattern.lower())
            elif rule.match_type == "hostname_contains" and device.hostname:
                matched = rule.pattern.lower() in device.hostname.lower()
            if matched:
                return rule.target_name, "mapping_rule"
        if default_site:
            return default_site, "configured_default"
        return "Unassigned", "unassigned"

    nodes = []
    for d in devices:
        dps = by_device_ports.get(d.id, [])
        r = compute_device_score(d, by_device_findings.get(d.id, []), dps)
        node = {"id": str(d.id), "ip": d.ip, "hostname": d.hostname,
                      # 1.30.14: the map plots public IPs only; the
                      # flag is computed server-side from classify_ip
                      # so the guarantee does not rely on the client.
                      "is_public": _is_public(d.ip),
                      "os_name": d.os_name, "os_confidence": d.os_confidence,
                      "mac_vendor": d.mac_vendor, "status": d.status,
                      "subnet": _subnet(d.ip),
                      "open_ports": len(dps), "score": r["score"],
                      "band": score_band(r["score"]),
                      # A10: the device's asset class + tags (for the
                      # class/tag filters on the Topology page).
                      "asset_class": class_names.get(d.asset_class_id),
                      "classification_source": d.classification_source,
                      "tags": tag_map.get(d.id, []),
                      # A4: inferred device type (heuristic — see
                      # services/device_type.py); the UI labels it as
                      # inferred, never as a scanned fact.
                      "device_type": classify_device_type(
                          d.os_name, d.mac_vendor, d.hostname,
                          [(p["service_name"], p["port"]) for p in dps])}
        # Flexible-display fields (bounded; see enrichment above).
        findings = by_device_findings.get(d.id, [])
        vuln_counts: dict[str, int] = {}
        for finding in findings:
            severity = str(finding.get("severity") or "info").lower()
            vuln_counts[severity] = vuln_counts.get(severity, 0) + int(
                finding.get("count") or 0)
        cve_ids = sorted(by_device_cves.get(d.id, set()))
        kev_ids = [cve for cve in cve_ids if cve in kev_cves]
        scans = sorted(by_device_scans.get(d.id, {}).values(),
                       key=lambda row: row["_sort"], reverse=True)
        for scan in scans:
            scan.pop("_sort", None)
        sources = set(by_device_sources.get(d.id, set()))
        if isinstance(d.device_sources, dict):
            sources.update(str(k) for k, v in d.device_sources.items() if v)
        sources.update(str(f.get("source")) for f in findings if f.get("source"))
        sorted_ports = sorted(
            dps, key=lambda p: (p.get("port") or 0,
                                str(p.get("protocol") or "")))
        services = sorted({str(p["service_name"]).lower()
                           for p in dps if p.get("service_name")})
        site, site_source = _site_for(d)
        node.update({
            "mac_address": d.mac_address,
            "vendor": d.mac_vendor,
            "manufacturer": d.mac_vendor,
            "first_seen": _iso(d.first_seen),
            "last_seen": _iso(d.last_seen),
            "last_discovery_at": _iso(d.last_discovery_at),
            "discovery_status": getattr(d, "discovery_status", None),
            "site": site,
            "site_source": site_source,
            "ports": sorted_ports[:_NODE_LIST_CAPS["ports"]],
            "ports_truncated": len(sorted_ports) > _NODE_LIST_CAPS["ports"],
            "services": services[:_NODE_LIST_CAPS["services"]],
            "services_truncated": len(services) > _NODE_LIST_CAPS["services"],
            "interface_count": by_device_interfaces.get(d.id, 0),
            "vlans": sorted(by_device_vlans.get(d.id, set()))[
                :_NODE_LIST_CAPS["vlans"]],
            "sources": sorted(sources)[:_NODE_LIST_CAPS["sources"]],
            "scans": scans[:_NODE_LIST_CAPS["scans"]],
            "latest_scan_id": scans[0]["id"] if scans else None,
            "latest_scan_type": scans[0]["scan_type"] if scans else None,
            "latest_scan_profile": scans[0]["profile"] if scans else None,
            "latest_scan_at": scans[0]["observed_at"] if scans else None,
            "vulnerability_count": sum(vuln_counts.values()),
            "vulnerability_counts": vuln_counts,
            "vulnerability_worst": (
                min(vuln_counts, key=lambda sev: _SEVERITY_RANK.get(sev, 99))
                if vuln_counts else None),
            "cve_ids": cve_ids[:_NODE_LIST_CAPS["cve_ids"]],
            "cve_ids_truncated": len(cve_ids) > _NODE_LIST_CAPS["cve_ids"],
            "kev_available": bool(kev_cves),
            "kev_count": len(kev_ids),
            "kev_cve_ids": kev_ids[:_NODE_LIST_CAPS["cve_ids"]],
        })
        if can_see_drift:
            dopen = by_device_drift.get(d.id, [])
            node["drift_open"] = len(dopen)
            node["drift_worst"] = (
                min(dopen, key=lambda s: _DRIFT_SEVERITY_RANK.get(s, 99))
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
        for device_id, port, protocol, service_name, _product, _version in ports:
            if not service_name:
                continue
            key = (service_name.lower(), port, (protocol or "tcp").lower())
            dev = devices_by_id.get(device_id)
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
        neighbours = (db.query(DeviceNeighbour.device_id,
                               DeviceNeighbour.protocol,
                               DeviceNeighbour.neighbour_ip)
                      .filter(DeviceNeighbour.device_id.in_(device_ids),
                              DeviceNeighbour.protocol.in_(("cdp", "lldp")))
                      .all() if device_ids else [])
        for nb_device_id, nb_protocol, nb_ip in neighbours:
            src = devices_by_id.get(nb_device_id)
            if src is None or not nb_ip:
                continue
            if nb_ip in by_ip and nb_ip != src.ip:
                _add("neighbour", f"neighbour ({nb_protocol.upper()})", src.ip, nb_ip)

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
    for subnet_node in subnet_nodes:
        subnet_node.setdefault("is_public", False)
    display = _display_facets(
        nodes, edges, kev_available=bool(kev_cves),
        truncated=display_truncated)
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
        return _cached({"nodes": nodes, "edges": edges,
                        "display": display,
                        "edge_meaning": edge_meaning})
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

    return _cached({"nodes": nodes, "edges": edges, "view": view,
                    "display": display, "edge_meaning": edge_meaning})


# ---------------------------------------------------------------------------
# Topology world map (1.30.14, topology-map-brief.md Rev. 2 amended).
#
# GET /topology/geo?ip=  — one public IP's location envelope.
# GET /topology/map      — markers (home + public devices + public
#                          finding hosts) and line traffic aggregated
#                          from traffic_rollups_5m (never raw rows).
# POST /topology/map/defaults — save the caller's map defaults.
#
# Rules that must not bend: only classify_ip == "public" is ever
# plotted; LAN traffic collapses to the home anchor (the user's own
# public IP) and is never placed at a private address; a verdict of
# "clean" is only claimed when the IOC cache was actually consulted,
# otherwise "not_checked" (grey means unknown, never safe).
# ---------------------------------------------------------------------------

_MAP_MARKER_CAP = 500
_MAP_LINE_CAP = 500
_MAP_OPTION_CAP = 100
_MAP_GEO_CAP = 1000
_MAP_COULD_NOT_PLACE_CAP = 100
_MAP_RETENTION_DAYS = 90
_MAP_VERDICTS = ("all", "malicious", "clean", "not_checked")
_HOME_LABEL = "You — home"


@router.get("/topology/geo")
def topology_geo(ip: str = Query(..., description="Public IP to locate"),
                 db: Session = Depends(get_db),
                 user: User = Depends(require_permission("inventory.view"))):
    """Location envelope for one public IP (services/geo.py).
    A non-public address is a 400 refusal, never a lookup."""
    try:
        return geo_svc.resolve_geo(ip)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


def _map_defaults(db: Session, user: User) -> dict:
    return parse_topology_map_defaults(get_user_setting(
        db, user.id, "topology_map_defaults", user=user))


def _parse_map_time(raw: str, name: str) -> datetime:
    """ISO 8601 -> naive UTC (the DB stores naive UTC)."""
    text = (raw or "").strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        raise HTTPException(
            status_code=400,
            detail=f"{name} must be an ISO 8601 UTC time")
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
    return parsed


def _map_range(from_raw, to_raw, preset: str, now: datetime):
    """(range_from, range_to, clamped) — the saved preset when no
    explicit range is given, clamped to the 90-day rollup retention."""
    retention_start = now - timedelta(days=_MAP_RETENTION_DAYS)
    if from_raw is None and to_raw is None:
        if preset == "today":
            start = now.replace(hour=0, minute=0, second=0, microsecond=0)
        elif preset == "7d":
            start = now - timedelta(days=7)
        elif preset == "30d":
            start = now - timedelta(days=30)
        else:  # all
            start = retention_start
        return start, now, False
    start = (_parse_map_time(from_raw, "from")
             if from_raw is not None else retention_start)
    end = _parse_map_time(to_raw, "to") if to_raw is not None else now
    if start >= end:
        raise HTTPException(status_code=400,
                            detail="from must be before to")
    clamped = start < retention_start
    if clamped:
        start = retention_start
    return start, end, clamped


def _home_public_ip(db: Session):
    """(home_ip, checked_at) from the latest ExposureCheck, or
    (None, None) when never looked up / not public."""
    row = (db.query(ExposureCheck)
           .order_by(ExposureCheck.checked_at.desc()).first())
    if row is None or not _is_public(row.public_ip):
        return None, None
    return row.public_ip.strip(), row.checked_at


def _ioc_enabled(db: Session) -> bool:
    try:
        row = db.query(Setting).filter(Setting.key == "ioc_enabled").first()
        return str(row.value or "").strip().lower() == "true" if row else False
    except Exception:
        return False


def _verdict_lookup(db: Session, ips) -> dict:
    """{ip: True if IOC-listed} when feeds are on AND the cache was
    fetched; None when verdicts cannot be checked (every line then
    reads not_checked)."""
    if not _ioc_enabled(db):
        return None
    try:
        from ...services import ioc as ioc_svc
        cache = ioc_svc.load_cache()
        if ioc_svc.cache_age_seconds(cache) is None:
            return None
        return ioc_svc.lookup_ips_bulk(cache, ips)
    except Exception:
        return None


def _line_width(byte_count: int) -> float:
    """Log-scaled width (brief D8): 1 KB ≈ 1 px, 1 MB ≈ 4 px,
    1 GB ≈ 7 px, capped at 8 px."""
    if byte_count <= 0:
        return 1.0
    return round(min(8.0, max(1.0, 1.0 + math.log10(byte_count) - 2.0)), 2)


@router.get("/topology/map")
def topology_map(from_: str | None = Query(None, alias="from"),
                 to: str | None = Query(None),
                 src: str | None = Query(None),
                 dst: str | None = Query(None),
                 min_bytes: int | None = Query(None),
                 verdict: str = Query("all"),
                 db: Session = Depends(get_db),
                 user: User = Depends(require_permission("inventory.view"))):
    """Markers + aggregated line traffic for the world map view.

    Lines are source→destination pairs summed over the range from
    traffic_rollups_5m. A non-public end collapses to the home
    anchor; both-ends-private pairs are dropped (LAN–LAN is not
    plotted); when the home address is unknown, LAN-involved pairs
    cannot anchor and are excluded (home_known false). Only lines
    whose both ends have coordinates are drawn — the rest are named
    in could_not_place, never silently dropped."""
    if verdict not in _MAP_VERDICTS:
        raise HTTPException(
            status_code=400,
            detail="verdict must be all, malicious, clean or not_checked")
    if min_bytes is not None and min_bytes < 0:
        raise HTTPException(status_code=400,
                            detail="min_bytes must be 0 or more")
    for name, value in (("src", src), ("dst", dst)):
        if value is not None and value != "home":
            try:
                ipaddress.ip_address(value.strip())
            except ValueError:
                raise HTTPException(
                    status_code=400,
                    detail=f"{name} must be an IP address or 'home'")
    defaults = _map_defaults(db, user)
    threshold = defaults["min_bytes"] if min_bytes is None else min_bytes
    now = datetime.utcnow()
    range_from, range_to, clamped = _map_range(
        from_, to, defaults["range_preset"], now)
    # 1.35.1: cache preset ranges as well as explicit ones. The
    # map polls every 30 s; an uncached preset re-aggregated the
    # 5-minute rollups on every tick. Bucketing range_to to five
    # minutes keeps the key stable inside the 60 s TTL.
    bucket_from = range_from.replace(
        minute=(range_from.minute // 5) * 5, second=0, microsecond=0)
    bucket_to = range_to.replace(
        minute=(range_to.minute // 5) * 5, second=0, microsecond=0)
    cache_key = (str(user.id), bucket_from.isoformat(),
                 bucket_to.isoformat(), src, dst, threshold, verdict)
    hit = _MAP_CACHE.get(cache_key)
    if hit is not None and time.monotonic() - hit[0] < _MAP_CACHE_TTL:
        return hit[1]
    status = geo_svc.geo_status()
    home_ip, home_checked_at = _home_public_ip(db)
    home_known = home_ip is not None

    # --- marker candidates: home, public devices, finding hosts ---
    devices = (db.query(Device).filter(Device.archived == False)  # noqa: E712
               .all())
    device_by_ip = {d.ip: d for d in devices}
    label_by_ip = {d.ip: (d.hostname or d.ip) for d in devices}
    public_devices = [d for d in devices if _is_public(d.ip)]
    candidates: list[dict] = []
    seen_ips: set = set()
    if home_known:
        home_device = device_by_ip.get(home_ip)
        candidates.append({
            "ip": home_ip, "label": _HOME_LABEL, "kind": "home",
            "device_id": str(home_device.id) if home_device else None,
            "finding_id": None,
            "hostname": home_device.hostname if home_device else None,
            "band": None, "score": None, "open_ports": 0,
            "_seen": home_checked_at or datetime.min})
        seen_ips.add(home_ip)
    if public_devices:
        pub_ids = [d.id for d in public_devices]
        ports_by_device: dict = {}
        for p in (db.query(Port)
                  .filter(Port.state == "open",
                          Port.device_id.in_(pub_ids)).all()):
            ports_by_device.setdefault(p.device_id, []).append(p)
        findings_by_device: dict = {}
        for f in (db.query(VulnerabilityFinding)
                  .filter(VulnerabilityFinding.archived == False,  # noqa: E712
                          VulnerabilityFinding.device_id.in_(pub_ids))
                  .all()):
            findings_by_device.setdefault(f.device_id, []).append(f)
        for d in public_devices:
            if d.ip in seen_ips:
                # Home already claimed this IP; enrich it in place.
                dps = ports_by_device.get(d.id, [])
                r = compute_device_score(
                    d, findings_by_device.get(d.id, []), dps)
                for c in candidates:
                    if c["ip"] == d.ip:
                        c["score"] = r["score"]
                        c["band"] = score_band(r["score"])
                        c["open_ports"] = len(dps)
                continue
            dps = ports_by_device.get(d.id, [])
            r = compute_device_score(d, findings_by_device.get(d.id, []), dps)
            candidates.append({
                "ip": d.ip, "label": d.hostname or d.ip, "kind": "device",
                "device_id": str(d.id), "finding_id": None,
                "hostname": d.hostname, "band": score_band(r["score"]),
                "score": r["score"], "open_ports": len(dps),
                "_seen": d.last_seen or datetime.min})
            seen_ips.add(d.ip)
    # Public finding hosts that are not already devices (latest
    # finding per host wins).
    finding_rows = (db.query(VulnerabilityFinding.id,
                             VulnerabilityFinding.host,
                             VulnerabilityFinding.created_at)
                    .filter(VulnerabilityFinding.archived == False)  # noqa: E712
                    .order_by(VulnerabilityFinding.created_at.desc())
                    .limit(5000).all())
    for fid, host, created_at in finding_rows:
        host = (host or "").strip()
        if host in seen_ips or host in device_by_ip:
            continue
        if not _is_public(host):
            continue
        candidates.append({
            "ip": host, "label": host, "kind": "finding",
            "device_id": None, "finding_id": str(fid), "hostname": None,
            "band": None, "score": None, "open_ports": 0,
            "_seen": created_at or datetime.min})
        seen_ips.add(host)
    markers_total = len(candidates)
    # Home first (never capped out), then most-recent-first.
    head = [c for c in candidates if c["kind"] == "home"]
    rest = sorted((c for c in candidates if c["kind"] != "home"),
                  key=lambda c: c["_seen"], reverse=True)
    capped_candidates = (head + rest)[:_MAP_MARKER_CAP]
    markers_truncated = markers_total > _MAP_MARKER_CAP

    # --- line aggregation from the 5-minute rollups ---
    rows = (db.query(TrafficRollup5m.src_ip, TrafficRollup5m.dst_ip,
                     func.sum(TrafficRollup5m.bytes),
                     func.sum(TrafficRollup5m.packets),
                     func.sum(TrafficRollup5m.flow_count))
            .filter(TrafficRollup5m.bucket_5m >= range_from,
                    TrafficRollup5m.bucket_5m < range_to,
                    TrafficRollup5m.dst_ip.isnot(None))
            .group_by(TrafficRollup5m.src_ip, TrafficRollup5m.dst_ip)
            .all())

    _endpoint_cache: dict = {}

    def _endpoint_key(ip):
        """'home' for the anchor (non-public, or the home address
        itself), else the public IP. Cached per address — grouped
        rollup rows repeat the same endpoints many times."""
        text = str(ip or "").strip()
        key = _endpoint_cache.get(text)
        if key is None:
            if home_known and text == home_ip:
                key = "home"
            else:
                key = text if _is_public(text) else "home"
            _endpoint_cache[text] = key
        return key

    pairs: dict = {}
    for src_ip, dst_ip, byte_count, packets, flow_count in rows:
        src_key = _endpoint_key(src_ip)
        dst_key = _endpoint_key(dst_ip)
        if src_key == dst_key:
            continue  # LAN–LAN (or home–home): not plotted
        if not home_known and "home" in (src_key, dst_key):
            continue  # cannot anchor without the home address
        pair = pairs.setdefault((src_key, dst_key), {
            "src_key": src_key, "dst_key": dst_key,
            "bytes": 0, "packets": 0, "flow_count": 0})
        pair["bytes"] += int(byte_count or 0)
        pair["packets"] += int(packets or 0)
        pair["flow_count"] += int(flow_count or 0)
    all_pairs = sorted(pairs.values(), key=lambda p: p["bytes"],
                       reverse=True)
    traffic_in_range = len(all_pairs) > 0

    def _option_label(key):
        return _HOME_LABEL if key == "home" else label_by_ip.get(key, key)

    def _options(side):
        totals: dict = {}
        for p in all_pairs:
            key = p[side]
            totals[key] = totals.get(key, 0) + p["bytes"]
        ranked = sorted(totals.items(), key=lambda kv: kv[1],
                        reverse=True)[:_MAP_OPTION_CAP]
        return [{"value": key, "label": _option_label(key),
                 "bytes": total} for key, total in ranked]

    sources = _options("src_key")
    destinations = _options("dst_key")

    # Verdicts over the public endpoints (home anchor = home IP).
    def _endpoint_ip(key):
        return home_ip if key == "home" else key

    verdict_ips = sorted({_endpoint_ip(p[side]) for p in all_pairs
                          for side in ("src_key", "dst_key")})
    listed = _verdict_lookup(db, verdict_ips)
    for p in all_pairs:
        if listed is None:
            p["verdict"] = "not_checked"
        elif listed.get(_endpoint_ip(p["src_key"])) or \
                listed.get(_endpoint_ip(p["dst_key"])):
            p["verdict"] = "malicious"
        else:
            p["verdict"] = "clean"

    # Filters, after aggregation (options above are pre-filter).
    filtered = all_pairs
    if src is not None:
        want = "home" if src == "home" else src.strip()
        filtered = [p for p in filtered if p["src_key"] == want]
    if dst is not None:
        want = "home" if dst == "home" else dst.strip()
        filtered = [p for p in filtered if p["dst_key"] == want]
    if verdict != "all":
        filtered = [p for p in filtered if p["verdict"] == verdict]
    lines_below_threshold = sum(1 for p in filtered
                                if p["bytes"] < threshold)
    filtered = [p for p in filtered if p["bytes"] >= threshold]

    # --- geo resolution: markers first, then line endpoints in
    # bytes order, capped so one map load stays bounded ---
    geo_ips: list[str] = []
    geo_seen: set = set()

    def _want_geo(ip):
        if ip and ip not in geo_seen and len(geo_ips) < _MAP_GEO_CAP:
            geo_seen.add(ip)
            geo_ips.append(ip)

    if home_known:
        _want_geo(home_ip)
    for c in capped_candidates:
        _want_geo(c["ip"])
    for p in filtered:
        _want_geo(_endpoint_ip(p["src_key"]))
        _want_geo(_endpoint_ip(p["dst_key"]))
    geo_by_ip = geo_svc.resolve_geo_many(geo_ips) if geo_ips else {}

    def _placed(ip):
        geo = geo_by_ip.get(ip)
        return bool(geo and geo.get("latitude") is not None
                    and geo.get("longitude") is not None)

    could_not_place: dict = {}

    def _note_unplaced(ip):
        if ip and ip not in could_not_place:
            reason = ("location data is not downloaded yet"
                      if status["state"] != "ready"
                      else "no coordinates for this address")
            could_not_place[ip] = {"ip": ip, "reason": reason}

    markers = []
    for c in capped_candidates:
        if _placed(c["ip"]):
            markers.append({
                "ip": c["ip"], "label": c["label"], "kind": c["kind"],
                "device_id": c["device_id"],
                "finding_id": c["finding_id"],
                "hostname": c["hostname"], "band": c["band"],
                "score": c["score"], "open_ports": c["open_ports"],
                "geo": geo_by_ip[c["ip"]]})
        else:
            _note_unplaced(c["ip"])

    lines = []
    for p in filtered:
        src_ip = _endpoint_ip(p["src_key"])
        dst_ip = _endpoint_ip(p["dst_key"])
        if not (_placed(src_ip) and _placed(dst_ip)):
            if not _placed(src_ip):
                _note_unplaced(src_ip)
            if not _placed(dst_ip):
                _note_unplaced(dst_ip)
            continue
        lines.append({
            "src_ip": src_ip, "dst_ip": dst_ip,
            "src_label": _option_label(p["src_key"]),
            "dst_label": _option_label(p["dst_key"]),
            "src_is_home": p["src_key"] == "home",
            "dst_is_home": p["dst_key"] == "home",
            "src_geo": geo_by_ip[src_ip], "dst_geo": geo_by_ip[dst_ip],
            "bytes": p["bytes"], "packets": p["packets"],
            "flow_count": p["flow_count"], "verdict": p["verdict"],
            "width_px": _line_width(p["bytes"])})
        if len(lines) >= _MAP_LINE_CAP:
            break

    unplaced = list(could_not_place.values())
    result = {
        "geo_status": status,
        "home": ({"ip": home_ip, "geo": geo_by_ip.get(home_ip)}
                 if home_known else None),
        "home_known": home_known,
        "ioc_enabled": _ioc_enabled(db),
        "markers": markers,
        "markers_total": markers_total,
        "markers_truncated": markers_truncated,
        "lines": lines,
        "sources": sources,
        "destinations": destinations,
        "could_not_place": unplaced[:_MAP_COULD_NOT_PLACE_CAP],
        "could_not_place_count": len(unplaced),
        "totals": {
            "pairs": len(filtered),
            "bytes": sum(p["bytes"] for p in filtered),
            "lines_shown": len(lines),
            "lines_below_threshold": lines_below_threshold,
            "traffic_in_range": traffic_in_range,
        },
        "range": {
            "from": range_from.isoformat() + "Z",
            "to": range_to.isoformat() + "Z",
            "clamped": clamped,
            "retention_days": _MAP_RETENTION_DAYS,
        },
        "defaults": defaults,
    }
    if cache_key is not None:
        if len(_MAP_CACHE) > 32:
            _MAP_CACHE.clear()
        _MAP_CACHE[cache_key] = (time.monotonic(), result)
    return result


@router.post("/topology/map/defaults")
def topology_map_defaults(payload: dict = Body(...),
                          db: Session = Depends(get_db),
                          user: User = Depends(
                              require_permission("inventory.view"))):
    """Save the caller's map defaults (range preset + minimum
    traffic threshold). Strict: a bad preset/threshold is a 400
    naming the field. Returns the saved defaults."""
    if not isinstance(payload, dict) or not payload:
        raise HTTPException(
            status_code=400,
            detail="Defaults payload must be a non-empty JSON object")
    unknown = sorted(set(payload) - {"range_preset", "min_bytes"})
    if unknown:
        raise HTTPException(
            status_code=400,
            detail=f"Unknown field(s): {', '.join(unknown)} "
                   f"(allowed: range_preset, min_bytes)")
    current = _map_defaults(db, user)
    if "range_preset" in payload:
        if payload["range_preset"] not in TOPOLOGY_MAP_RANGE_PRESETS:
            raise HTTPException(
                status_code=400,
                detail="range_preset must be today, 7d, 30d or all")
        current["range_preset"] = payload["range_preset"]
    if "min_bytes" in payload:
        value = payload["min_bytes"]
        if (isinstance(value, bool) or not isinstance(value, int)
                or value < 0 or value > TOPOLOGY_MAP_MAX_MIN_BYTES):
            raise HTTPException(
                status_code=400,
                detail=f"min_bytes must be a whole number from 0 to "
                       f"{TOPOLOGY_MAP_MAX_MIN_BYTES}")
        current["min_bytes"] = value
    row = (db.query(UserSetting)
           .filter(UserSetting.user_id == user.id,
                   UserSetting.key == "topology_map_defaults").first())
    stored = json.dumps(current, sort_keys=True)
    if row is None:
        db.add(UserSetting(user_id=user.id,
                           key="topology_map_defaults", value=stored))
    else:
        row.value = stored
    db.commit()
    return current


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
