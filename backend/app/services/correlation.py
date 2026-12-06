"""Correlation Engine (Deep Discovery 1.27.0, brief §5.4).

Two modes, one engine:
  * Correlate — runs on every ingest (any engine run finishing, any
    poll, any ARP-sync run, any import), on demand, on schedule.
    Merges evidence into the unified inventory, writes provenance,
    opens conflicts where sources disagree.
  * Standalone — "Run Deep Discovery alone": correlates its own
    evidence (MAC suck + ARP suck + SNMP + CDP/LLDP) the same way
    and still builds a full inventory/topology from that alone.

Identity — merge key, in order, never a fourth key:
  (1) MAC, (2) IP, (3) hostname. Never auto-merge on a single weak
  signal. A merge of two device rows is audit-logged.

Confidence (by rule, not feel):
  high   = device itself via auth/read-only channel (WMI, SNMP,
           CDP/LLDP, firewall API)
  medium = infra table (ARP, FDB, DHCP, DNS)
  low    = inferred/banner/flow/Nmap guess

Precedence (highest first): WMI > SNMP > CDP/LLDP > ARP/FDB/DHCP/DNS
> Nmap > sweep > banner > flow. Agreement wins; higher confidence
wins ties; recency breaks same-confidence ties. EVERY disagreement
opens a correlation_conflicts row; the losing value is kept in
provenance + the conflict row. NO silent overwrite, ever.

Auto-resolve is OFF in v1 for EVERY conflict type (Rev. 3) — the
per-type flag mechanism is kept (``AUTO_RESOLVE_FLAGS`` /
``should_auto_resolve``) defaulting OFF, never deleted. Every
conflict waits for a human: Accept new / Keep old / Merge devices
(duplicate_device only) / Dismiss (reason, audit-logged).

Never: invent a device from a single flow record; create a device
from a bare ICMP reply; auto-merge two devices; silently upgrade
an inferred link.
"""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy.orm import Session

from ..models import (CorrelationConflict, CorrelationRun, Device,
                      DeviceFieldProvenance, DeviceNeighbour)

# ---------------------------------------------------------------------------
# Rules (pure data — the brief's rules, in code)
# ---------------------------------------------------------------------------

# Precedence, highest first. Engine slugs map to ranks; CDP/LLDP are
# the protocols behind the `neighbours` engine slug.
PRECEDENCE = ["wmi", "snmp", "neighbours", "cdp", "lldp", "arp-sync",
              "arp", "fdb", "dhcp", "dns", "nmap", "sweep", "banner",
              "flow", "zeroconf", "firewall", "deep-discovery"]
_RANK = {name: len(PRECEDENCE) - i for i, name in enumerate(PRECEDENCE)}

CONFIDENCE_BY_SOURCE: dict[str, str] = {
    "wmi": "high", "snmp": "high", "neighbours": "high", "cdp": "high",
    "lldp": "high", "firewall": "high",
    "arp-sync": "medium", "arp": "medium", "fdb": "medium",
    "dhcp": "medium", "dns": "medium",
    "nmap": "low", "sweep": "low", "banner": "low", "flow": "low",
    "zeroconf": "low", "deep-discovery": "low",
}
_CONF_RANK = {"high": 3, "medium": 2, "low": 1}

# Fields correlation tracks, and the Device column each one writes
# (None = provenance + conflicts only, no device column).
FIELD_TO_COLUMN: dict[str, str | None] = {
    "ip": "ip",
    "mac": "mac_address",
    "hostname": "hostname",
    "vendor": "mac_vendor",
    "os": "os_name",
    "firmware": None,
    "model": None,
    "serial": None,
    "switch_port": None,
    "vlan": None,
    "neighbour": None,
}

CONFLICT_TYPES = ("mac_moved_ip", "ip_changed_mac", "hostname_mismatch",
                  "vendor_os_mismatch", "port_vlan_mismatch",
                  "neighbour_mismatch", "device_disappeared", "new_device",
                  "duplicate_device")

CONFLICT_SEVERITY: dict[str, str] = {
    "mac_moved_ip": "low",
    "ip_changed_mac": "medium",
    "hostname_mismatch": "low",
    "vendor_os_mismatch": "medium",
    "port_vlan_mismatch": "medium",
    "neighbour_mismatch": "medium",
    "device_disappeared": "medium",
    "new_device": "info",
    "duplicate_device": "medium",
}

# Rev. 3: auto-resolve OFF entirely in v1, for EVERY type. The
# per-type flag is kept so Mo can switch a type on later — it
# defaults OFF and is never deleted.
AUTO_RESOLVE_FLAGS: dict[str, bool] = {t: False for t in CONFLICT_TYPES}

RESOLUTION_ACTIONS = ("accept_new", "keep_old", "merge", "dismiss")

# Sources the standalone mode can produce on its own (MAC suck +
# ARP suck + SNMP + CDP/LLDP). A standalone run with no other engine
# data is a complete discovery, not a partial one.
STANDALONE_SOURCES = {"snmp", "neighbours", "cdp", "lldp", "arp-sync",
                      "arp", "fdb", "dhcp", "dns"}


def confidence_for(source_engine: str) -> str:
    """Confidence by rule for a source engine slug."""
    return CONFIDENCE_BY_SOURCE.get((source_engine or "").lower(), "low")


def precedence_rank(source_engine: str) -> int:
    """Higher = wins ties. Unknown sources rank lowest (never win
    over a known source on precedence alone)."""
    return _RANK.get((source_engine or "").lower(), 0)


def should_auto_resolve(conflict_type: str, flags: dict | None = None) -> bool:
    """Per-type auto-resolve flag. v1 policy: OFF for every type.
    ``flags`` is the stored per-type setting (e.g. from Settings);
    an absent flag defaults OFF. The mechanism is kept, never
    deleted — a type can be switched on later if Mo asks."""
    merged = dict(AUTO_RESOLVE_FLAGS)
    if flags:
        merged.update({k: bool(v) for k, v in flags.items()
                       if k in merged})
    return bool(merged.get(conflict_type, False))


def choose_value(candidates: list[dict]) -> dict:
    """Pick the stored value from per-source candidates, brief §5.4
    rules 1–3, in order. Each candidate: {value, source_engine,
    seen_at (datetime|None)}. Returns {value, winners, losers,
    reason}: agreement wins (most independent sources); then higher
    confidence; then recency. Losers are never deleted — the caller
    keeps them in provenance + the conflict row."""
    if not candidates:
        raise ValueError("choose_value needs at least one candidate")
    # Rule 1: agreement — group by value, count independent sources.
    by_value: dict[str, list[dict]] = {}
    for c in candidates:
        by_value.setdefault(str(c["value"]), []).append(c)
    best_value, best_group = max(
        by_value.items(),
        key=lambda kv: (len({c["source_engine"] for c in kv[1]}),
                        max(_CONF_RANK[confidence_for(c["source_engine"])]
                            for c in kv[1]),
                        max(precedence_rank(c["source_engine"])
                            for c in kv[1]),
                        max(_seen_ts(c) for c in kv[1])))
    winners = best_group
    losers = [c for c in candidates if str(c["value"]) != best_value]
    if len({c["source_engine"] for c in winners}) > 1:
        reason = "agreement"
    elif losers:
        reason = "precedence"
    else:
        reason = "only-source"
    return {"value": best_value, "winners": winners, "losers": losers,
            "reason": reason}


def _seen_ts(candidate: dict) -> float:
    seen = candidate.get("seen_at")
    if isinstance(seen, datetime):
        return seen.replace(tzinfo=seen.tzinfo or timezone.utc).timestamp()
    return 0.0


def classify_mac_ip_change(old_mac: str | None, new_mac: str | None,
                           old_ip: str | None, new_ip: str | None,
                           old_mac_seen_at=None) -> dict | None:
    """MAC-anchor rules (§5.4 rule 5). Returns a conflict descriptor
    or None when nothing changed. Same MAC + new IP = mac_moved_ip
    (low, likely DHCP — never a new device). New MAC on a known IP =
    ip_changed_mac (medium, high if the old MAC was seen < 24 h)."""
    old_mac = (old_mac or "").upper() or None
    new_mac = (new_mac or "").upper() or None
    if old_mac and new_mac and old_mac == new_mac and old_ip and new_ip \
            and old_ip != new_ip:
        return {"conflict_type": "mac_moved_ip", "field": "ip",
                "severity": "low"}
    if old_ip and new_ip and old_ip == new_ip and old_mac and new_mac \
            and old_mac != new_mac:
        severity = "medium"
        if isinstance(old_mac_seen_at, datetime):
            seen = old_mac_seen_at.replace(
                tzinfo=old_mac_seen_at.tzinfo or timezone.utc)
            age_h = ((datetime.now(timezone.utc) - seen)
                     .total_seconds() / 3600)
            if age_h < 24:
                severity = "high"
        return {"conflict_type": "ip_changed_mac", "field": "mac",
                "severity": severity}
    return None


# ---------------------------------------------------------------------------
# DB helpers
# ---------------------------------------------------------------------------

def _audit(db: Session, action: str, description: str, user=None,
           username: str | None = None) -> None:
    """Best-effort audit (never fails the correlation itself)."""
    try:
        from ..services.audit import write_audit
        write_audit(db, action=action, component="correlation",
                    description=description, user=user,
                    username=username)
    except Exception:
        pass


def _device_sources_map(device: Device) -> dict:
    return dict(getattr(device, "device_sources", None) or {})


def record_provenance(db: Session, device_id, field: str, value,
                      source_engine: str, source_run_id=None,
                      seen_at: datetime | None = None) -> DeviceFieldProvenance:
    """Upsert one (device, field, source) provenance row. The value
    is stored verbatim; confidence is assigned by rule."""
    now = seen_at or datetime.utcnow()
    row = (db.query(DeviceFieldProvenance)
           .filter(DeviceFieldProvenance.device_id == device_id,
                   DeviceFieldProvenance.field == field,
                   DeviceFieldProvenance.source_engine == source_engine)
           .first())
    if row is None:
        row = DeviceFieldProvenance(
            device_id=device_id, field=field, value=str(value),
            source_engine=source_engine, source_run_id=source_run_id,
            confidence=confidence_for(source_engine),
            first_seen_at=now, last_seen_at=now)
        db.add(row)
    else:
        row.value = str(value)
        row.source_run_id = source_run_id or row.source_run_id
        row.confidence = confidence_for(source_engine)
        row.last_seen_at = now
    db.flush()
    return row


def open_conflict(db: Session, device_id, conflict_type: str, field: str,
                  values: dict, sources: list, severity: str | None = None,
                  correlation_run_id=None) -> CorrelationConflict:
    """Open a conflict row, deduped: an already-open row for the same
    (device, type, field) is returned, not duplicated."""
    existing = (db.query(CorrelationConflict)
                .filter(CorrelationConflict.device_id == device_id,
                        CorrelationConflict.conflict_type == conflict_type,
                        CorrelationConflict.field == field,
                        CorrelationConflict.status == "open")
                .first())
    if existing is not None:
        return existing
    row = CorrelationConflict(
        device_id=device_id, conflict_type=conflict_type, field=field,
        values=dict(values), sources=list(sources),
        severity=severity or CONFLICT_SEVERITY.get(conflict_type, "medium"),
        status="open", correlation_run_id=correlation_run_id)
    db.add(row)
    db.flush()
    return row


def find_device_for_evidence(db: Session, mac: str | None = None,
                             ip: str | None = None,
                             hostname: str | None = None) -> Device | None:
    """Merge-key lookup, in order: (1) MAC, (2) IP, (3) hostname.
    Never a fourth key."""
    if mac:
        row = (db.query(Device)
               .filter(Device.mac_address.ilike(mac.strip()))
               .first())
        if row is not None:
            return row
    if ip:
        row = db.query(Device).filter(Device.ip == ip.strip()).first()
        if row is not None:
            return row
    if hostname:
        row = (db.query(Device)
               .filter(Device.hostname.ilike(hostname.strip()))
               .first())
        if row is not None:
            return row
    return None


def correlate_device(db: Session, device: Device, evidence: list[dict],
                     correlation_run_id=None) -> dict:
    """Merge one device's new evidence. ``evidence`` items:
    {field, value, source_engine, source_run_id?, seen_at?}.
    Writes provenance, applies the winning value per field, opens a
    conflict for EVERY disagreement, updates device_sources +
    correlation_status. Returns {fields_merged, conflicts_opened}."""
    fields_merged = 0
    conflicts_opened = 0
    sources_map = _device_sources_map(device)
    for item in evidence:
        field = str(item["field"])
        value = item["value"]
        source = str(item["source_engine"])
        if value is None or str(value) == "":
            continue
        record_provenance(db, device.id, field, value, source,
                          item.get("source_run_id"), item.get("seen_at"))
        sources = sources_map.setdefault(field, [])
        if source not in sources:
            sources.append(source)
        # All provenance for this field, as choose_value candidates.
        rows = (db.query(DeviceFieldProvenance)
                .filter(DeviceFieldProvenance.device_id == device.id,
                        DeviceFieldProvenance.field == field).all())
        candidates = [{"value": r.value, "source_engine": r.source_engine,
                       "seen_at": r.last_seen_at} for r in rows]
        picked = choose_value(candidates)
        column = FIELD_TO_COLUMN.get(field)
        if column is not None:
            current = getattr(device, column, None)
            if str(current or "") != picked["value"]:
                setattr(device, column, picked["value"])
                fields_merged += 1
        if picked["losers"]:
            values = {c["source_engine"]: str(c["value"])
                      for c in candidates}
            sources_list = sorted({c["source_engine"] for c in candidates})
            ctype = _conflict_type_for_field(field, device, picked)
            already_open = (db.query(CorrelationConflict)
                            .filter(CorrelationConflict.device_id == device.id,
                                    CorrelationConflict.conflict_type == ctype,
                                    CorrelationConflict.field == field,
                                    CorrelationConflict.status == "open")
                            .first())
            open_conflict(
                db, device.id, ctype, field, values, sources_list,
                correlation_run_id=correlation_run_id)
            if already_open is None:
                conflicts_opened += 1
    if hasattr(device, "device_sources"):
        device.device_sources = sources_map
    if hasattr(device, "last_discovery_at"):
        device.last_discovery_at = datetime.utcnow()
    open_count = (db.query(CorrelationConflict)
                  .filter(CorrelationConflict.device_id == device.id,
                          CorrelationConflict.status == "open").count())
    if hasattr(device, "correlation_status"):
        device.correlation_status = ("conflict" if open_count else "clean")
    db.flush()
    return {"fields_merged": fields_merged,
            "conflicts_opened": conflicts_opened}


def _conflict_type_for_field(field: str, device: Device,
                            picked: dict) -> str:
    """Conflict type for a field disagreement. MAC/IP anchor rules
    take precedence over the generic hostname/vendor types."""
    if field == "ip":
        return "mac_moved_ip"
    if field == "mac":
        return "ip_changed_mac"
    if field == "hostname":
        return "hostname_mismatch"
    if field in ("os", "vendor"):
        return "vendor_os_mismatch"
    if field in ("switch_port", "vlan"):
        return "port_vlan_mismatch"
    if field == "neighbour":
        return "neighbour_mismatch"
    return "hostname_mismatch"


def run_correlation(db: Session, trigger: str, device_ids=None,
                    standalone: bool = False, username: str | None = None,
                    auto_resolve_flags: dict | None = None) -> dict:
    """One correlation pass over the inventory (or a subset).
    Re-evaluates every provenance row per device: the stored value is
    re-chosen by the rules, and any disagreement still present opens
    (or keeps) a conflict. Auto-resolve is OFF in v1 — the flags are
    accepted and honoured per type, but default OFF for every type,
    so conflicts_resolved_auto stays 0 unless a flag is explicitly
    switched on later. Returns the run summary dict."""
    if trigger not in ("ingest", "manual", "standalone", "poll", "schedule"):
        raise ValueError(f"unknown correlation trigger: {trigger!r}")
    run = CorrelationRun(trigger=("standalone" if standalone else trigger),
                         started_at=datetime.utcnow(), status="running")
    db.add(run)
    db.flush()
    devices_checked = 0
    fields_merged = 0
    devices_merged = 0
    conflicts_opened = 0
    conflicts_auto = 0
    try:
        q = db.query(Device).filter(Device.archived == False)  # noqa: E712
        if device_ids:
            q = q.filter(Device.id.in_(list(device_ids)))
        devices = q.all()
        for device in devices:
            devices_checked += 1
            rows = (db.query(DeviceFieldProvenance)
                    .filter(DeviceFieldProvenance.device_id == device.id)
                    .all())
            if standalone:
                rows = [r for r in rows
                        if r.source_engine in STANDALONE_SOURCES]
                if not rows:
                    continue
            evidence = [{"field": r.field, "value": r.value,
                         "source_engine": r.source_engine,
                         "source_run_id": r.source_run_id,
                         "seen_at": r.last_seen_at} for r in rows]
            # Re-correlating from provenance alone must not count a
            # re-applied identical value as a merge; correlate_device
            # only counts actual changes.
            result = correlate_device(db, device, evidence,
                                      correlation_run_id=run.id)
            fields_merged += result["fields_merged"]
            conflicts_opened += result["conflicts_opened"]
        # Auto-resolve pass (v1: every flag OFF, so this is a no-op
        # unless a per-type flag was explicitly switched on).
        for conflict in (db.query(CorrelationConflict)
                         .filter(CorrelationConflict.status == "open").all()):
            if should_auto_resolve(conflict.conflict_type,
                                   auto_resolve_flags):
                resolve_conflict(db, conflict, "accept_new",
                                 username=username, auto=True,
                                 correlation_run_id=run.id)
                conflicts_auto += 1
        run.status = "completed"
    except Exception as e:
        run.status = "failed"
        run.notes = str(e)[:500]
        raise
    finally:
        run.devices_checked = devices_checked
        run.fields_merged = fields_merged
        run.devices_merged = devices_merged
        run.conflicts_opened = conflicts_opened
        run.conflicts_resolved_auto = conflicts_auto
        run.ended_at = datetime.utcnow()
        if standalone:
            run.notes = ((run.notes + "; " if run.notes else "")
                         + "standalone mode: correlated from Deep "
                           "Discovery's own evidence alone (MAC suck + "
                           "ARP suck + SNMP + CDP/LLDP)")
        db.commit()
    _audit(db, "correlation_run_completed",
           f"Correlation run ({run.trigger}) completed: "
           f"{devices_checked} device(s) checked, {fields_merged} field(s) "
           f"merged, {conflicts_opened} conflict(s) opened",
           username=username or "system")
    return {"run_id": str(run.id), "trigger": run.trigger,
            "devices_checked": devices_checked,
            "fields_merged": fields_merged,
            "devices_merged": devices_merged,
            "conflicts_opened": conflicts_opened,
            "conflicts_resolved_auto": conflicts_auto,
            "status": run.status}


def resolve_conflict(db: Session, conflict: CorrelationConflict,
                     action: str, user=None, username: str | None = None,
                     reason: str | None = None,
                     merge_into_id=None, auto: bool = False,
                     correlation_run_id=None) -> CorrelationConflict:
    """Resolve one conflict. Actions: accept_new / keep_old / merge
    (duplicate_device only) / dismiss (reason required, audit-logged).
    Resolving never deletes provenance rows. Merge moves the losing
    device's provenance + neighbours onto the surviving device and
    deletes the duplicate row (audit: devices_merged +
    correlation_devices_merged)."""
    if action not in RESOLUTION_ACTIONS:
        raise ValueError(f"unknown resolution action: {action!r}")
    if conflict.status != "open":
        raise ValueError(f"conflict {conflict.id} is already "
                         f"{conflict.status}")
    if action == "dismiss" and not (reason or "").strip():
        raise ValueError("dismissing a conflict needs a reason")
    if action == "merge" and conflict.conflict_type != "duplicate_device":
        raise ValueError("merge is only for duplicate_device conflicts")
    device = None
    if conflict.device_id:
        device = db.query(Device).filter(
            Device.id == conflict.device_id).first()
    resolution: dict = {"action": action, "auto": auto}
    if reason:
        resolution["reason"] = reason
    if action == "accept_new" and device is not None:
        # The newest losing value becomes the stored value: pick the
        # most recent candidate that is not the current stored value.
        values = dict(conflict.values or {})
        column = FIELD_TO_COLUMN.get(conflict.field or "")
        if column is not None and values:
            newest_source = max(
                values, key=lambda s: precedence_rank(s))
            setattr(device, column, values[newest_source])
            resolution["chosen_source"] = newest_source
            resolution["chosen_value"] = values[newest_source]
    if action == "merge":
        if merge_into_id is None:
            raise ValueError("merge needs merge_into_id (surviving device)")
        survivor = db.query(Device).filter(
            Device.id == merge_into_id).first()
        if survivor is None:
            raise ValueError(f"merge target device not found: {merge_into_id}")
        if device is None or device.id == survivor.id:
            raise ValueError("merge needs two different device rows")
        merged = merge_devices(db, device, survivor, user=user,
                               username=username)
        resolution["merged_device_id"] = str(device.id)
        resolution["surviving_device_id"] = str(survivor.id)
        resolution["merged"] = merged
    conflict.status = ("resolved_auto" if auto else
                       "accepted_new" if action == "accept_new" else
                       "kept_old" if action == "keep_old" else
                       "dismissed")
    if action == "merge":
        conflict.status = "accepted_new"
    conflict.resolution = resolution
    conflict.resolved_by = user.id if user is not None else None
    conflict.resolved_at = datetime.utcnow()
    if correlation_run_id:
        conflict.correlation_run_id = correlation_run_id
    if device is not None and hasattr(device, "correlation_status"):
        open_count = (db.query(CorrelationConflict)
                      .filter(CorrelationConflict.device_id == device.id,
                              CorrelationConflict.status == "open").count())
        device.correlation_status = ("conflict" if open_count else "clean")
    db.commit()
    _audit(db, "correlation_conflict_resolved",
           f"Correlation conflict {conflict.conflict_type} on device "
           f"{conflict.device_id} resolved: {action}"
           + (f" — {reason}" if reason else ""),
           user=user, username=username)
    return conflict


def merge_devices(db: Session, loser: Device, survivor: Device,
                  user=None, username: str | None = None) -> dict:
    """Merge two device rows into one (the survivor). Provenance and
    neighbour rows move; the loser row is deleted. Audit-logged as
    devices_merged. Never called automatically in v1."""
    moved_prov = (db.query(DeviceFieldProvenance)
                  .filter(DeviceFieldProvenance.device_id == loser.id).all())
    for row in moved_prov:
        row.device_id = survivor.id
    moved_nb = (db.query(DeviceNeighbour)
                .filter(DeviceNeighbour.device_id == loser.id).all())
    for row in moved_nb:
        row.device_id = survivor.id
    # Fill gaps on the survivor from the loser (never overwrite a
    # value the survivor already has — the precedence rules already
    # chose the survivor's values).
    for column in ("mac_address", "hostname", "os_name", "mac_vendor",
                   "snmp_sysdescr", "wmi_os_name"):
        if not getattr(survivor, column, None) and getattr(loser, column, None):
            setattr(survivor, column, getattr(loser, column))
    loser_ip, loser_mac = loser.ip, loser.mac_address
    db.delete(loser)
    db.flush()
    _audit(db, "devices_merged",
           f"Devices merged: {loser_ip} ({loser_mac or 'no MAC'}) into "
           f"{survivor.ip} (correlation merge)",
           user=user, username=username)
    _audit(db, "correlation_devices_merged",
           f"Correlation merged duplicate device {loser_ip} into "
           f"{survivor.ip}", user=user, username=username)
    return {"provenance_moved": len(moved_prov),
            "neighbours_moved": len(moved_nb),
            "loser_ip": loser_ip, "survivor_ip": survivor.ip}


def standalone_summary(db: Session) -> dict:
    """What standalone mode can build from its own evidence alone:
    devices with provenance from standalone sources only, and which
    sources contributed vs were absent. 'No other engine data' is
    the normal case here, not an error."""
    rows = db.query(DeviceFieldProvenance).all()
    by_device: dict = {}
    for r in rows:
        by_device.setdefault(r.device_id, set()).add(r.source_engine)
    standalone_devices = sum(
        1 for sources in by_device.values() if sources & STANDALONE_SOURCES)
    contributed = sorted({r.source_engine for r in rows
                          if r.source_engine in STANDALONE_SOURCES})
    absent = sorted(STANDALONE_SOURCES - set(contributed))
    return {"devices_with_standalone_evidence": standalone_devices,
            "devices_with_any_provenance": len(by_device),
            "sources_contributed": contributed,
            "sources_absent": absent,
            "note": ("Standalone mode builds inventory/topology from "
                     "its own MAC suck + ARP suck + SNMP + CDP/LLDP "
                     "evidence alone; absent sources are reported, "
                     "never treated as proof a device does not exist.")}
