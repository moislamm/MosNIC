"""Firewall Discovery — OPNsense ONLY in v1 (Deep Discovery 1.27.0,
brief §2.8 Rev. 3).

Collection methods, read-only only — MosNIC must NEVER push, edit,
delete or reorder a rule in this release:
  1. OPNsense REST API first (API key+secret, read-only role),
  2. SNMP second (interfaces/routes/ARP where API is unavailable),
  3. SSH CLI read-only `show` commands as fallback (allow-listed,
     parsed, never state-changing).

Fingerprinting first — never trust the user's word alone. Vendor
detection is explicit; an unknown firewall stays "unknown", never
a guessed vendor. Supported: OPNsense, Palo Alto, FortiOS, ASA, FTD (FMC), SRX,
Check Point, Sophos, SonicWall, WatchGuard (cloud), Meraki MX and
pfSense — one engine, no new RBAC keys. nft/iptables hosts (incl.
AegisFW) and Windows Firewall remain out of scope.

Analysis, not just a dump: overly permissive rules (any-any,
management from WAN), disabled rules still present, shadowed /
duplicate rules, 0-hit rules in 30/90 days, logging off, NAT with
no matching firewall rule, VPN tunnels down. Each flag is a finding
shape with severity + plain-language explanation + the exact rule.

Topology contribution: the firewall is the L3 boundary, zones as
subgraphs (WAN / LAN / DMZ / per-VLAN), NAT edges labelled, VPN
tunnels as links to their peers.

No secret is ever logged, returned, or stored outside the vault
row (fingerprint only, and only there).
"""
from __future__ import annotations

import ipaddress
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from ..models import FirewallNat, FirewallObject, FirewallRule, FirewallVpn

SUPPORTED_VENDOR = "opnsense"  # legacy default; see scanner/firewall_vendors
MGMT_PORTS = {"22", "443", "8443", "3389", "5900"}
ANY_VALUES = {"any", "0.0.0.0/0", "::/0", "*", ""}


def _is_any(value) -> bool:
    return str(value or "").strip().lower() in ANY_VALUES


def _norm_ports(port) -> set[str]:
    """Port field -> set of port strings ('80', '80-443' kept whole,
    comma lists split). 'any' -> empty set meaning 'all ports'."""
    if port is None:
        return set()
    text = str(port).strip()
    if not text or text.lower() == "any":
        return set()
    out: set[str] = set()
    for part in text.replace(";", ",").split(","):
        part = part.strip()
        if part:
            out.add(part)
        # A range like 8000-8010 is kept as one token; the shadow
        # check below treats equal tokens as equal, ranges as
        # non-comparable (never a false shadow).
    return out


def _ports_cover(earlier: set[str], later: set[str]) -> bool:
    """True when the earlier rule's ports cover the later rule's.
    Empty (any) covers everything; otherwise exact-token equality
    only — ranges are never guessed to cover each other."""
    if not earlier:
        return True
    if not later:
        return False
    return later <= earlier


def _net_covers(earlier, later) -> bool:
    """True when earlier's network contains later's. 'any' covers
    everything; unparseable values compare by string equality only
    (never guessed)."""
    if _is_any(earlier):
        return True
    if _is_any(later):
        return False
    try:
        a = ipaddress.ip_network(str(earlier), strict=False)
        b = ipaddress.ip_network(str(later), strict=False)
        return b.subnet_of(a)
    except ValueError:
        return str(earlier).strip().lower() == str(later).strip().lower()


# ---------------------------------------------------------------------------
# Fingerprinting (never guess a vendor)
# ---------------------------------------------------------------------------

def fingerprint_firewall(sysdescr: str | None = None,
                         http_title: str | None = None,
                         open_ports: list | None = None) -> str:
    """The vendor slug the evidence names, else 'unknown'. An
    unknown firewall is an explicit state, never a guessed vendor."""
    from scanner.firewall_vendors import fingerprint_vendor
    return fingerprint_vendor(sysdescr=sysdescr,
                              http_title=http_title) or "unknown"


# ---------------------------------------------------------------------------
# OPNsense parsing (pure — fixtures in, rows out; no live credentials)
# ---------------------------------------------------------------------------

def _rows(payload) -> list[dict]:
    """OPNsense API returns {"rows": [...]} for list endpoints; some
    return a bare list or a dict keyed by uuid. All three shapes are
    accepted; anything else is a loud ValueError, never a silent []."""
    if payload is None:
        return []
    if isinstance(payload, list):
        return [r for r in payload if isinstance(r, dict)]
    if isinstance(payload, dict):
        if isinstance(payload.get("rows"), list):
            return [r for r in payload["rows"] if isinstance(r, dict)]
        # Dict keyed by uuid -> values are the rows.
        vals = [v for v in payload.values() if isinstance(v, dict)]
        if vals:
            return vals
    raise ValueError("unrecognised OPNsense payload shape")


def _action(raw) -> str:
    raw = str(raw or "").strip().lower()
    if raw in ("pass", "allow"):
        return "allow"
    if raw in ("block", "deny"):
        return "deny"
    if raw == "reject":
        return "reject"
    return raw or "allow"


def _bool(value, default=None):
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip() in ("1", "true", "yes", "on", "enabled")


def parse_opnsense_rules(payload, vendor: str = "opnsense") -> list[dict]:
    """One dict per rule, in API order (order_index is data, not
    insertion order). Fields follow the FirewallRule model."""
    out: list[dict] = []
    for i, r in enumerate(_rows(payload)):
        out.append({
            "rule_uuid": str(r.get("uuid") or r.get("id") or ""),
            "order_index": i,
            "source": str(r.get("source") or r.get("from") or "any"),
            "destination": str(r.get("destination") or r.get("to") or "any"),
            "service": str(r.get("service") or r.get("descr") or ""),
            "port": str(r.get("destination_port") or r.get("dstport")
                        or r.get("port") or "any"),
            "protocol": str(r.get("protocol") or "any").lower(),
            "action": _action(r.get("action")),
            "enabled": _bool(r.get("enabled"), True) and not _bool(r.get("disabled")),
            "log": _bool(r.get("log"), False),
            "hit_count": int(r.get("hit_count") or r.get("hits") or 0),
            "last_hit_at": r.get("last_hit_at"),
            "description": str(r.get("descr") or r.get("description") or ""),
            "vendor": vendor,
        })
    return out


def parse_opnsense_nat(payload, vendor: str = "opnsense") -> list[dict]:
    out: list[dict] = []
    for r in _rows(payload):
        kind = str(r.get("kind") or r.get("type") or "").lower()
        if kind in ("dnat", "port-forward", "rdr"):
            kind = "port-forward" if r.get("destination_port") else "dnat"
        elif kind in ("snat", "nat"):
            kind = "snat"
        elif kind not in ("snat", "dnat", "port-forward", "hairpin", "1:1"):
            kind = "snat"
        out.append({
            "nat_id": str(r.get("uuid") or r.get("id") or ""),
            "kind": kind,
            "source": str(r.get("source") or "any"),
            "destination": str(r.get("destination") or "any"),
            "translated": str(r.get("target") or r.get("translated") or ""),
            "port": str(r.get("destination_port") or r.get("port") or "any"),
            "enabled": _bool(r.get("enabled"), True),
        })
    return out


def parse_opnsense_objects(payload) -> list[dict]:
    out: list[dict] = []
    for r in _rows(payload):
        kind = str(r.get("kind") or r.get("type") or "alias").lower()
        if kind not in ("alias", "address-group", "service-group"):
            kind = "alias"
        members = r.get("members") or r.get("content") or r.get("addresses") or []
        if isinstance(members, str):
            members = [m.strip() for m in members.split(",") if m.strip()]
        out.append({"kind": kind, "name": str(r.get("name") or ""),
                    "members": list(members)})
    return out


def parse_opnsense_vpn(payload) -> list[dict]:
    """VPN status payloads: one row per tunnel. ``status`` is
    normalised to up/down; anything unrecognised is 'down' (a tunnel
    whose state cannot be proven up is not shown as up)."""
    out: list[dict] = []
    for r in _rows(payload):
        kind = str(r.get("kind") or r.get("type") or "").lower()
        if kind not in ("ipsec", "wireguard", "openvpn"):
            kind = "ipsec"
        status = str(r.get("status") or r.get("state") or "").lower()
        status = "up" if status in ("up", "established", "connected",
                                     "active") else "down"
        out.append({
            "tunnel_id": str(r.get("tunnel_id") or r.get("id")
                             or r.get("name") or ""),
            "kind": kind,
            "peer": str(r.get("peer") or r.get("remote") or ""),
            "status": status,
            "uptime_seconds": r.get("uptime_seconds"),
            "bytes_in": r.get("bytes_in"),
            "bytes_out": r.get("bytes_out"),
        })
    return out


# ---------------------------------------------------------------------------
# Analysis (pure — findings, not just a dump)
# ---------------------------------------------------------------------------

def analyse_rules(rules: list[dict], unused_days: int = 30,
                  now: datetime | None = None) -> list[dict]:
    """Flag findings per rule. Each finding: {template_id, source,
    severity, rule_uuid, description}. Severity by rule, no invented
    CVSS. ``now`` is injectable for tests."""
    now = now or datetime.now(timezone.utc)
    findings: list[dict] = []
    seen_signatures: dict[str, dict] = {}
    for rule in rules:
        uid = rule.get("rule_uuid") or ""
        src, dst = rule.get("source"), rule.get("destination")
        ports = _norm_ports(rule.get("port"))
        action = (rule.get("action") or "").lower()
        # Any-any (high): allow, any source, any destination, any port.
        if action == "allow" and _is_any(src) and _is_any(dst) and not ports:
            findings.append({
                "template_id": "firewall-any-any-rule",
                "source": "firewall-rules", "severity": "high",
                "rule_uuid": uid,
                "description": ("Rule allows any source to any "
                                "destination on any port — it matches "
                                "everything.")})
        # Management reachable from WAN (high): any/WAN source to a
        # management port. Destination 'any' counts (it includes WAN).
        if action == "allow" and ports & MGMT_PORTS and \
                (_is_any(src) or "wan" in str(src).lower()):
            findings.append({
                "template_id": "firewall-wan-management",
                "source": "firewall-rules", "severity": "high",
                "rule_uuid": uid,
                "description": ("A management port "
                                f"({sorted(ports & MGMT_PORTS)}) is "
                                "reachable from WAN/any source.")})
        # Shadowed / duplicate: an earlier rule whose source,
        # destination and ports cover this one makes it unreachable.
        signature = (str(src).lower(), str(dst).lower(),
                     str(rule.get("port")).lower(),
                     str(rule.get("protocol")).lower(), action)
        for earlier_uid, earlier in seen_signatures.items():
            if _net_covers(earlier["source"], src) and \
                    _net_covers(earlier["destination"], dst) and \
                    _ports_cover(_norm_ports(earlier["port"]), ports) and \
                    (earlier["protocol"] in ("any", rule.get("protocol"))
                     or rule.get("protocol") == "any"):
                findings.append({
                    "template_id": "firewall-shadowed-rule",
                    "source": "firewall-rules", "severity": "medium",
                    "rule_uuid": uid,
                    "description": (f"Rule is shadowed by earlier rule "
                                    f"{earlier_uid} and can never match.")})
                break
        # Duplicate: identical match fields + action as an earlier rule.
        dup_key = signature
        for earlier_uid, earlier in seen_signatures.items():
            if (str(earlier["source"]).lower(), str(earlier["destination"]).lower(),
                    str(earlier["port"]).lower(),
                    str(earlier["protocol"]).lower(),
                    earlier["action"]) == dup_key:
                findings.append({
                    "template_id": "firewall-duplicate-rule",
                    "source": "firewall-rules", "severity": "low",
                    "rule_uuid": uid,
                    "description": ("Rule duplicates earlier rule "
                                    f"{earlier_uid}.")})
                break
        seen_signatures[uid or str(len(seen_signatures))] = {
            "source": src, "destination": dst, "port": rule.get("port"),
            "protocol": str(rule.get("protocol") or "any").lower(),
            "action": action}
        # Unused: 0 hits and no hit in unused_days (or never hit).
        last_hit = rule.get("last_hit_at")
        last_dt = None
        if isinstance(last_hit, datetime):
            last_dt = last_hit
        elif isinstance(last_hit, str) and last_hit:
            try:
                last_dt = datetime.fromisoformat(last_hit)
            except ValueError:
                last_dt = None
        hits = rule.get("hit_count") or 0
        stale = False
        if hits == 0:
            if last_dt is None:
                stale = True
            else:
                seen = last_dt.replace(tzinfo=last_dt.tzinfo or timezone.utc)
                stale = (now - seen).days >= unused_days
        if stale and rule.get("enabled"):
            findings.append({
                "template_id": "firewall-unused-rule",
                "source": "firewall-rules", "severity": "low",
                "rule_uuid": uid,
                "description": (f"Rule has 0 hits in {unused_days} days.")})
        # Logging off (low).
        if rule.get("enabled") and not rule.get("log"):
            findings.append({
                "template_id": "firewall-logging-off",
                "source": "firewall-rules", "severity": "low",
                "rule_uuid": uid,
                "description": "Rule has logging off."})
        # Disabled but still present.
        if rule.get("enabled") is False:
            findings.append({
                "template_id": "firewall-disabled-rule",
                "source": "firewall-rules", "severity": "low",
                "rule_uuid": uid,
                "description": "Rule is disabled but still present."})
    return findings


def nat_without_matching_rule(nats: list[dict], rules: list[dict]) -> list[dict]:
    """NAT rules with no matching firewall rule (medium each). A NAT
    matches a rule when the rule's destination/port cover the NAT's
    translated destination/port (or the rule is any-any)."""
    findings: list[dict] = []
    for nat in nats:
        matched = False
        for rule in rules:
            if (rule.get("action") or "").lower() != "allow":
                continue
            if not rule.get("enabled", True):
                continue
            dst_ok = _is_any(rule.get("destination")) or \
                _net_covers(rule.get("destination"), nat.get("translated") or
                            nat.get("destination"))
            port_ok = (not _norm_ports(rule.get("port"))) or \
                _ports_cover(_norm_ports(rule.get("port")),
                             _norm_ports(nat.get("port")))
            if dst_ok and port_ok:
                matched = True
                break
        if not matched:
            findings.append({
                "template_id": "firewall-nat-no-rule",
                "source": "firewall-nat", "severity": "medium",
                "nat_id": nat.get("nat_id"),
                "description": ("NAT rule has no matching firewall rule — "
                                "traffic it translates may be dropped.")})
    return findings


def vpn_down_findings(vpns: list[dict]) -> list[dict]:
    return [{
        "template_id": "firewall-vpn-down",
        "source": "firewall-vpn", "severity": "high",
        "tunnel_id": v.get("tunnel_id"),
        "description": f"VPN tunnel down: {v.get('peer') or v.get('tunnel_id')}",
    } for v in vpns if (v.get("status") or "").lower() == "down"]


# ---------------------------------------------------------------------------
# DB upsert + topology contribution
# ---------------------------------------------------------------------------

def upsert_firewall_state(db: Session, device_id, *, rules=None, nats=None,
                          objects=None, vpns=None,
                          vendor: str = "opnsense") -> dict:
    """Upsert the current firewall state (one firewall run's parsed
    output). Rows not seen in this run are left in place — removal
    is a change-detection decision (§6), never a silent delete here.
    Returns counts per table."""
    now = datetime.utcnow()
    counts = {"rules": 0, "nats": 0, "objects": 0, "vpns": 0}
    for parsed in (rules or []):
        row = None
        if parsed.get("rule_uuid"):
            row = (db.query(FirewallRule)
                   .filter(FirewallRule.device_id == device_id,
                           FirewallRule.rule_uuid == parsed["rule_uuid"])
                   .first())
        if row is None:
            row = FirewallRule(device_id=device_id, vendor=vendor)
            db.add(row)
        for key in ("rule_uuid", "order_index", "source", "destination",
                    "service", "port", "protocol", "action", "enabled",
                    "log", "hit_count", "description"):
            if key in parsed:
                setattr(row, key, parsed[key])
        last_hit = parsed.get("last_hit_at")
        if isinstance(last_hit, str) and last_hit:
            try:
                row.last_hit_at = datetime.fromisoformat(last_hit)
            except ValueError:
                row.last_hit_at = None
        elif isinstance(last_hit, datetime):
            row.last_hit_at = last_hit
        row.vendor = vendor
        row.last_seen_at = now
        counts["rules"] += 1
    for parsed in (nats or []):
        row = None
        if parsed.get("nat_id"):
            row = (db.query(FirewallNat)
                   .filter(FirewallNat.device_id == device_id,
                           FirewallNat.nat_id == parsed["nat_id"]).first())
        if row is None:
            row = FirewallNat(device_id=device_id)
            db.add(row)
        for key in ("nat_id", "kind", "source", "destination", "translated",
                    "port", "enabled"):
            if key in parsed:
                setattr(row, key, parsed[key])
        row.last_seen_at = now
        counts["nats"] += 1
    for parsed in (objects or []):
        row = (db.query(FirewallObject)
               .filter(FirewallObject.device_id == device_id,
                       FirewallObject.name == parsed.get("name"),
                       FirewallObject.kind == parsed.get("kind")).first())
        if row is None:
            row = FirewallObject(device_id=device_id)
            db.add(row)
        row.kind = parsed.get("kind")
        row.name = parsed.get("name")
        row.members = parsed.get("members") or []
        row.last_seen_at = now
        counts["objects"] += 1
    for parsed in (vpns or []):
        row = None
        if parsed.get("tunnel_id"):
            row = (db.query(FirewallVpn)
                   .filter(FirewallVpn.device_id == device_id,
                           FirewallVpn.tunnel_id == parsed["tunnel_id"])
                   .first())
        if row is None:
            row = FirewallVpn(device_id=device_id)
            db.add(row)
        for key in ("tunnel_id", "kind", "peer", "status",
                    "uptime_seconds", "bytes_in", "bytes_out"):
            if key in parsed:
                setattr(row, key, parsed[key])
        row.last_seen_at = now
        counts["vpns"] += 1
    db.flush()
    return counts


def firewall_topology(db: Session, device_id) -> dict:
    """Topology contribution: the firewall as L3 boundary — zones
    (per-VLAN interface groups), interfaces, VPN tunnels as links.
    Derived at request time from the stored rows."""
    from ..models import DeviceInterface
    interfaces = (db.query(DeviceInterface)
                  .filter(DeviceInterface.device_id == device_id).all())
    zones: dict = {}
    for iface in interfaces:
        zones.setdefault(iface.vlan_id, []).append(iface.name)
    vpns = (db.query(FirewallVpn)
            .filter(FirewallVpn.device_id == device_id).all())
    rules = (db.query(FirewallRule)
             .filter(FirewallRule.device_id == device_id).count())
    vendor_row = (db.query(FirewallRule.vendor)
                  .filter(FirewallRule.device_id == device_id,
                          FirewallRule.vendor.isnot(None)).first())
    return {
        "device_id": str(device_id),
        "vendor": (vendor_row[0] if vendor_row else SUPPORTED_VENDOR),
        "zones": [{"vlan_id": vlan, "interfaces": names}
                  for vlan, names in sorted(
                      zones.items(), key=lambda kv: str(kv[0]))],
        "interfaces": [{"name": i.name, "status": i.status,
                        "vlan_id": i.vlan_id,
                        "ip_addresses": i.ip_addresses or []}
                       for i in interfaces],
        "vpn_tunnels": [{"tunnel_id": v.tunnel_id, "kind": v.kind,
                         "peer": v.peer, "status": v.status}
                        for v in vpns],
        "rule_count": rules,
    }


def rule_to_dict(row: FirewallRule) -> dict:
    return {
        "id": str(row.id), "rule_uuid": row.rule_uuid,
        "order_index": row.order_index, "source": row.source,
        "destination": row.destination, "service": row.service,
        "port": row.port, "protocol": row.protocol,
        "action": row.action, "enabled": row.enabled, "log": row.log,
        "hit_count": row.hit_count,
        "last_hit_at": row.last_hit_at.isoformat() if row.last_hit_at else None,
        "description": row.description, "vendor": row.vendor,
        "last_seen_at": row.last_seen_at.isoformat() if row.last_seen_at else None,
    }


def nat_to_dict(row: FirewallNat) -> dict:
    return {
        "id": str(row.id), "nat_id": row.nat_id, "kind": row.kind,
        "source": row.source, "destination": row.destination,
        "translated": row.translated, "port": row.port,
        "enabled": row.enabled,
        "last_seen_at": row.last_seen_at.isoformat() if row.last_seen_at else None,
    }


def vpn_to_dict(row: FirewallVpn) -> dict:
    return {
        "id": str(row.id), "tunnel_id": row.tunnel_id, "kind": row.kind,
        "peer": row.peer, "status": row.status,
        "uptime_seconds": row.uptime_seconds,
        "bytes_in": row.bytes_in, "bytes_out": row.bytes_out,
        "last_seen_at": row.last_seen_at.isoformat() if row.last_seen_at else None,
    }


def object_to_dict(row: FirewallObject) -> dict:
    return {
        "id": str(row.id), "kind": row.kind, "name": row.name,
        "members": row.members or [],
        "last_seen_at": row.last_seen_at.isoformat() if row.last_seen_at else None,
    }
