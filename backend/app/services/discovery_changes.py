"""Change detection (Deep Discovery 1.27.0, brief §6).

Poll-compare, NOT event-driven: each poll stores a snapshot (the
current table rows); the poller diffs the new snapshot against the
previous one and writes one discovery_changes row per difference.
Traps (§2.1) and flow anomalies may SUGGEST a change, but a change
is only recorded when a poll confirms it — a trap alone never
writes a change row (traps can be spoofed; polls cannot).

Detected (severity defaults per brief §6):
  new_device (info), device_disappeared (medium),
  port_up (info) / port_down (medium), vlan_changed (medium),
  neighbour_changed (medium), firmware_changed (medium),
  interface_changed (low), firewall_rule_changed (high when a rule
  is removed, medium when added/changed), nat_changed (medium),
  vpn_down (high), ha_changed (high), correlation_conflict (per
  conflict severity).

Each change maps to a notification event through
deliver_event_notifications (§6) and is a timeline entry. Changes
can be acknowledged; acknowledged changes stay visible but stop
alerting.
"""
from __future__ import annotations

from datetime import datetime

from sqlalchemy.orm import Session

from ..models import (Device, DeviceHistory, DeviceInterface,
                      DeviceNeighbour, DeviceRoute, DeviceVlan,
                      DiscoveryChange)

CHANGE_EVENT_MAP: dict[str, str] = {
    "new_device": "discovery_device_new",
    "device_disappeared": "discovery_device_disappeared",
    "port_down": "discovery_port_down",
    "port_up": "discovery_port_down",
    "neighbour_changed": "discovery_neighbour_changed",
    "vlan_changed": "discovery_vlan_changed",
    "firmware_changed": "discovery_firmware_changed",
    "interface_changed": "discovery_port_down",
    "firewall_rule_changed": "discovery_firewall_rule_changed",
    "nat_changed": "discovery_firewall_rule_changed",
    "vpn_down": "discovery_vpn_down",
    "ha_changed": "discovery_vpn_down",
    "correlation_conflict": "discovery_correlation_conflict",
}

SEVERITY_DEFAULTS: dict[str, str] = {
    "new_device": "info",
    "device_disappeared": "medium",
    "port_up": "info",
    "port_down": "medium",
    "neighbour_changed": "medium",
    "vlan_changed": "medium",
    "firmware_changed": "medium",
    "interface_changed": "low",
    "firewall_rule_changed": "medium",
    "nat_changed": "medium",
    "vpn_down": "high",
    "ha_changed": "high",
    "correlation_conflict": "medium",
}

# A snapshot is plain dicts, keyed so a diff is a dict comparison:
# {"interfaces": {name: {...}}, "vlans": {vlan_id: {...}},
#  "routes": {destination: {...}}, "neighbours": {(proto, ip): {...}},
#  "firewall_rules": {rule_uuid: {...}}, "firewall_vpn": {tunnel: {...}},
#  "firmware": str|None}
EMPTY_SNAPSHOT: dict = {
    "interfaces": {}, "vlans": {}, "routes": {}, "neighbours": {},
    "firewall_rules": {}, "firewall_vpn": {}, "firmware": None,
}


def _norm(value) -> str | None:
    return None if value is None else str(value)


def diff_snapshots(old: dict, new: dict, device_label: str = "") -> list[dict]:
    """Pure snapshot diff. Returns change dicts {change_type,
    description, old_value, new_value, severity} — no DB, no side
    effects, unit-tested directly."""
    old = {**EMPTY_SNAPSHOT, **(old or {})}
    new = {**EMPTY_SNAPSHOT, **(new or {})}
    changes: list[dict] = []
    label = f" {device_label}" if device_label else ""

    def _add(change_type, description, old_value=None, new_value=None,
             severity=None):
        changes.append({
            "change_type": change_type, "description": description,
            "old_value": _norm(old_value), "new_value": _norm(new_value),
            "severity": severity or SEVERITY_DEFAULTS.get(change_type,
                                                          "medium")})

    # Interfaces: status (port up/down), speed/duplex.
    for name, cur in (new.get("interfaces") or {}).items():
        prev = (old.get("interfaces") or {}).get(name)
        if prev is None:
            continue  # a brand-new interface row is inventory, not a change
        if (prev.get("status") or "").lower() != (cur.get("status") or "").lower():
            if (cur.get("status") or "").lower() == "down":
                _add("port_down",
                     f"Port {name}{label} went down",
                     prev.get("status"), cur.get("status"))
            elif (prev.get("status") or "").lower() == "down":
                _add("port_up",
                     f"Port {name}{label} came up",
                     prev.get("status"), cur.get("status"))
        for key in ("speed", "duplex"):
            if prev.get(key) != cur.get(key):
                _add("interface_changed",
                     f"Interface {name}{label} {key} changed "
                     f"from {prev.get(key)} to {cur.get(key)}",
                     prev.get(key), cur.get(key), severity="low")
    for name in (old.get("interfaces") or {}):
        if name not in (new.get("interfaces") or {}):
            _add("port_down", f"Port {name}{label} disappeared from polling",
                 "present", "absent")

    # VLANs: added / removed / renamed.
    for vid, cur in (new.get("vlans") or {}).items():
        prev = (old.get("vlans") or {}).get(vid)
        if prev is None:
            _add("vlan_changed", f"VLAN {vid}{label} appeared",
                 None, cur.get("name"))
        elif prev.get("name") != cur.get("name") or prev.get("ports") != cur.get("ports"):
            _add("vlan_changed",
                 f"VLAN {vid}{label} changed",
                 str(prev), str(cur))
    for vid in (old.get("vlans") or {}):
        if vid not in (new.get("vlans") or {}):
            _add("vlan_changed", f"VLAN {vid}{label} disappeared",
                 "present", "absent")

    # Routes: added / removed / gateway change.
    for dest, cur in (new.get("routes") or {}).items():
        prev = (old.get("routes") or {}).get(dest)
        if prev is None:
            _add("interface_changed",
                 f"Route to {dest}{label} appeared",
                 None, str(cur), severity="low")
        elif prev.get("gateway") != cur.get("gateway"):
            _add("interface_changed",
                 f"Route to {dest}{label} gateway changed from "
                 f"{prev.get('gateway')} to {cur.get('gateway')}",
                 prev.get("gateway"), cur.get("gateway"), severity="low")
    for dest in (old.get("routes") or {}):
        if dest not in (new.get("routes") or {}):
            _add("interface_changed",
                 f"Route to {dest}{label} disappeared",
                 "present", "absent", severity="low")

    # Neighbours: new / lost / port move.
    for key, cur in (new.get("neighbours") or {}).items():
        prev = (old.get("neighbours") or {}).get(key)
        if prev is None:
            _add("neighbour_changed",
                 f"New neighbour{label}: {cur.get('name') or cur.get('ip')}",
                 None, str(cur))
        elif prev.get("local_port") != cur.get("local_port"):
            _add("neighbour_changed",
                 f"Neighbour {cur.get('name') or cur.get('ip')}{label} "
                 f"moved port {prev.get('local_port')} → {cur.get('local_port')}",
                 prev.get("local_port"), cur.get("local_port"))
    for key in (old.get("neighbours") or {}):
        if key not in (new.get("neighbours") or {}):
            _add("neighbour_changed",
                 f"Neighbour lost{label}: {key}", "present", "absent")

    # Firmware / software: sysDescr / OS build diff.
    if (old.get("firmware") or None) != (new.get("firmware") or None):
        if old.get("firmware") and new.get("firmware"):
            _add("firmware_changed",
                 f"Firmware/software{label} changed",
                 old.get("firmware"), new.get("firmware"))

    # Firewall rules: added / removed (high) / changed.
    for uid, cur in (new.get("firewall_rules") or {}).items():
        prev = (old.get("firewall_rules") or {}).get(uid)
        if prev is None:
            _add("firewall_rule_changed",
                 f"Firewall rule added{label}: {cur.get('description') or uid}",
                 None, str(cur))
        elif prev != cur:
            _add("firewall_rule_changed",
                 f"Firewall rule changed{label}: {cur.get('description') or uid}",
                 str(prev), str(cur))
    for uid, prev in (old.get("firewall_rules") or {}).items():
        if uid not in (new.get("firewall_rules") or {}):
            _add("firewall_rule_changed",
                 f"Firewall rule removed{label}: {prev.get('description') or uid}",
                 str(prev), None, severity="high")

    # NAT: added / removed / changed.
    for nid, cur in (new.get("firewall_nat") or {}).items():
        prev = (old.get("firewall_nat") or {}).get(nid)
        if prev is None:
            _add("nat_changed", f"NAT rule added{label}: {nid}",
                 None, str(cur))
        elif prev != cur:
            _add("nat_changed", f"NAT rule changed{label}: {nid}",
                 str(prev), str(cur))
    for nid in (old.get("firewall_nat") or {}):
        if nid not in (new.get("firewall_nat") or {}):
            _add("nat_changed", f"NAT rule removed{label}: {nid}",
                 "present", "absent")

    # VPN tunnels: up -> down is high; down -> up is a recovery note.
    for tunnel, cur in (new.get("firewall_vpn") or {}).items():
        prev = (old.get("firewall_vpn") or {}).get(tunnel)
        if prev is None:
            continue
        if (prev.get("status") or "").lower() == "up" and \
                (cur.get("status") or "").lower() == "down":
            _add("vpn_down",
                 f"VPN tunnel down{label}: {tunnel} "
                 f"({cur.get('peer') or ''})".rstrip(),
                 "up", "down", severity="high")
        elif (prev.get("status") or "").lower() == "down" and \
                (cur.get("status") or "").lower() == "up":
            _add("vpn_down",
                 f"VPN tunnel recovered{label}: {tunnel}",
                 "down", "up", severity="info")
    return changes


def snapshot_device_state(db: Session, device_id) -> dict:
    """Current table rows for one device, as a snapshot dict (the
    shape diff_snapshots expects). Missing/empty tables are an empty
    section — a visibility note upstream, never proof of absence."""
    from .. import models as _models
    snap: dict = {k: dict(v) if isinstance(v, dict) else v
                  for k, v in EMPTY_SNAPSHOT.items()}
    snap["interfaces"] = {
        (r.name or f"if{r.if_index}"): {
            "status": r.status, "speed": r.speed, "duplex": r.duplex,
            "vlan_id": r.vlan_id}
        for r in db.query(DeviceInterface)
        .filter(DeviceInterface.device_id == device_id).all()}
    snap["vlans"] = {
        str(r.vlan_id): {"name": r.name, "ports": r.ports or []}
        for r in db.query(DeviceVlan)
        .filter(DeviceVlan.device_id == device_id).all()}
    snap["routes"] = {
        str(r.destination): {"gateway": r.gateway,
                             "protocol": r.protocol,
                             "interface": r.interface}
        for r in db.query(DeviceRoute)
        .filter(DeviceRoute.device_id == device_id).all()}
    snap["neighbours"] = {
        (r.protocol, r.neighbour_ip or r.neighbour_name): {
            "ip": r.neighbour_ip, "name": r.neighbour_name,
            "local_port": r.local_port, "remote_port": r.neighbour_port}
        for r in db.query(DeviceNeighbour)
        .filter(DeviceNeighbour.device_id == device_id).all()}
    FirewallRule = getattr(_models, "FirewallRule", None)
    FirewallNat = getattr(_models, "FirewallNat", None)
    FirewallVpn = getattr(_models, "FirewallVpn", None)
    if FirewallRule is not None:
        snap["firewall_rules"] = {
            (r.rule_uuid or str(r.id)): {
                "source": r.source, "destination": r.destination,
                "port": r.port, "action": r.action,
                "enabled": r.enabled, "description": r.description}
            for r in db.query(FirewallRule)
            .filter(FirewallRule.device_id == device_id).all()}
    if FirewallNat is not None:
        snap["firewall_nat"] = {
            (r.nat_id or str(r.id)): {
                "kind": r.kind, "source": r.source,
                "destination": r.destination,
                "translated": r.translated, "port": r.port,
                "enabled": r.enabled}
            for r in db.query(FirewallNat)
            .filter(FirewallNat.device_id == device_id).all()}
    if FirewallVpn is not None:
        snap["firewall_vpn"] = {
            (r.tunnel_id or str(r.id)): {"status": r.status,
                                         "peer": r.peer, "kind": r.kind}
            for r in db.query(FirewallVpn)
            .filter(FirewallVpn.device_id == device_id).all()}
    device = db.query(Device).filter(Device.id == device_id).first()
    snap["firmware"] = device.snmp_sysdescr if device else None
    return snap


def detect_changes(db: Session, device_id, new_snapshot: dict,
                   run_id=None, notify: bool = True) -> list[DiscoveryChange]:
    """Diff a fresh poll snapshot against the CURRENT table rows
    (the previous snapshot — call this BEFORE upserting the new
    rows), write one DiscoveryChange row per difference + a
    DeviceHistory timeline row, and fan each change out as a
    notification event. Traps/flow may suggest a change; only this
    poll-compare records one. Returns the change rows written."""
    old_snapshot = snapshot_device_state(db, device_id)
    device = db.query(Device).filter(Device.id == device_id).first()
    label = (device.hostname or device.ip) if device else str(device_id)
    found = diff_snapshots(old_snapshot, new_snapshot, device_label=label)
    rows: list[DiscoveryChange] = []
    for change in found:
        row = DiscoveryChange(
            device_id=device_id, change_type=change["change_type"],
            description=change["description"],
            old_value=change["old_value"],
            new_value=change["new_value"], run_id=run_id,
            severity=change["severity"], acknowledged=False)
        db.add(row)
        rows.append(row)
        db.add(DeviceHistory(
            device_id=device_id, event_type=change["change_type"],
            description=change["description"],
            old_value=change["old_value"],
            new_value=change["new_value"]))
    db.flush()
    if notify:
        for row in rows:
            notify_change(db, row)
    return rows


def notify_change(db: Session, change: DiscoveryChange) -> dict:
    """Map one change to its notification event (§6) and deliver it.
    Best-effort: delivery failures never fail the poll. No secrets
    in any payload — descriptions carry IPs/hostnames only."""
    event = CHANGE_EVENT_MAP.get(change.change_type)
    if not event:
        return {"delivered": 0, "event": None}
    try:
        from ..services.notifications import deliver_event_notifications
        device = None
        if change.device_id:
            device = db.query(Device).filter(
                Device.id == change.device_id).first()
        return deliver_event_notifications(db, event, {
            "change_id": str(change.id),
            "change_type": change.change_type,
            "description": change.description,
            "severity": change.severity,
            "device_id": str(change.device_id) if change.device_id else None,
            "device_ip": device.ip if device else None,
            "device_hostname": device.hostname if device else None,
        })
    except Exception:
        return {"delivered": 0, "event": event, "error": "delivery failed"}


def record_new_device(db: Session, device: Device, run_id=None) -> DiscoveryChange:
    """First-seen change row for a new device (info; the rogue alert
    is separate, per §5.1)."""
    row = DiscoveryChange(
        device_id=device.id, change_type="new_device",
        description=(f"New device discovered: "
                     f"{device.hostname or device.ip} ({device.ip})"),
        old_value=None, new_value=device.ip, run_id=run_id,
        severity="info", acknowledged=False)
    db.add(row)
    db.flush()
    notify_change(db, row)
    return row


def record_disappeared(db: Session, device: Device,
                       polls_missed: int, run_id=None) -> DiscoveryChange:
    """A device is only 'disappeared' after N consecutive missed
    polls (default 3) — never on a single missed poll."""
    row = DiscoveryChange(
        device_id=device.id, change_type="device_disappeared",
        description=(f"Device disappeared: "
                     f"{device.hostname or device.ip} ({device.ip}) — "
                     f"not seen for {polls_missed} consecutive polls"),
        old_value="present", new_value="absent", run_id=run_id,
        severity="medium", acknowledged=False)
    db.add(row)
    db.flush()
    notify_change(db, row)
    return row


def acknowledge_change(db: Session, change_id, user=None,
                       username: str | None = None) -> DiscoveryChange:
    """Acknowledge one change (stays visible, stops alerting).
    Audit-logged."""
    row = db.query(DiscoveryChange).filter(
        DiscoveryChange.id == change_id).first()
    if row is None:
        raise ValueError(f"change not found: {change_id}")
    row.acknowledged = True
    db.commit()
    try:
        from ..services.audit import write_audit
        write_audit(db, action="discovery_change_acknowledged",
                    component="discovery_changes",
                    description=(f"Discovery change acknowledged: "
                                 f"{row.change_type} — {row.description}"),
                    user=user, username=username)
    except Exception:
        pass
    return row


def change_to_dict(row: DiscoveryChange) -> dict:
    return {
        "id": str(row.id),
        "device_id": str(row.device_id) if row.device_id else None,
        "change_type": row.change_type,
        "description": row.description,
        "old_value": row.old_value,
        "new_value": row.new_value,
        "run_id": str(row.run_id) if row.run_id else None,
        "severity": row.severity,
        "acknowledged": bool(row.acknowledged),
        "created_at": row.created_at.isoformat() if row.created_at else None,
        "event": CHANGE_EVENT_MAP.get(row.change_type),
    }
