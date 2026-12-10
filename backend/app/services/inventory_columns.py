"""User-selectable Inventory columns (1.17.12, inventory-columns-brief.md).

The column registry is the server-side source of truth (brief D2):
the frontend renders its picker from GET /inventory/columns and never
hardcodes its own list, so a later engine adding a column cannot drift
the two copies apart. Each entry carries the data permission that
gates it (D10) and the engine slugs that must be enabled (D4).

Validation (§3.1) lives here too and is called from
validate_user_setting() for the `inventory_columns` key — one
validation path, shared by PUT /my-settings and any future caller.
The legacy `mac` key is retired: on import/validation it expands to
`mac_address` + `mac_vendor` in its place (D5, §3.2).

Aggregates (§6.2) are computed in bulk, one query per aggregate per
page load, never N+1: findings from vulnerability_findings, DNS
counts from completed massdns/subfinder runs matched by the reports
rule (hostname, then extra.answers IPs).
"""
from __future__ import annotations

import json
import uuid

from sqlalchemy.orm import Session

from ..models import ArpEntry, ArpSource, Device, Setting, VulnerabilityFinding
from ..models import engine_result_model, engine_run_model

# ---------------------------------------------------------------------------
# Registry (§2)
# ---------------------------------------------------------------------------
# Order is display order within each group; groups render in this order:
# Identity, Network, Discovery, Posture & risk, Organisation, Activity.
# `permission` is the data permission gating the column (D10);
# `requires` is the engine slugs that must be enabled for the column
# to be usable (D4); `sort` is the backend sort key, or None.
COLUMNS = [
    {"key": "ip", "label": "IP address", "group": "Identity",
     "permission": "inventory.view", "sort": "ip", "requires": []},
    {"key": "hostname", "label": "Hostname", "group": "Identity",
     "permission": "inventory.view", "sort": "hostname", "requires": []},
    {"key": "first_seen", "label": "First seen", "group": "Identity",
     "permission": "inventory.view", "sort": "first_seen", "requires": []},
    {"key": "notes", "label": "Notes", "group": "Identity",
     "permission": "inventory.view", "sort": None, "requires": []},
    {"key": "os", "label": "OS", "group": "Identity",
     "permission": "inventory.view", "sort": "os_name", "requires": []},
    {"key": "mac_address", "label": "MAC address", "group": "Network",
     "permission": "inventory.view", "sort": None, "requires": []},
    {"key": "mac_vendor", "label": "Vendor", "group": "Network",
     "permission": "inventory.view", "sort": "mac_vendor", "requires": []},
    {"key": "mac_source", "label": "MAC source", "group": "Network",
     "permission": "arpsync.view", "sort": None, "requires": []},
    {"key": "arp_last_seen", "label": "ARP last seen", "group": "Network",
     "permission": "arpsync.view", "sort": None, "requires": []},
    {"key": "arp_interface", "label": "ARP interface", "group": "Network",
     "permission": "arpsync.view", "sort": None, "requires": []},
    {"key": "snmp", "label": "SNMP", "group": "Network",
     "permission": "snmp.view", "sort": None, "requires": ["snmp"]},
    {"key": "wmi", "label": "WMI", "group": "Network",
     "permission": "inventory.view", "sort": None, "requires": []},
    {"key": "findings", "label": "Findings", "group": "Discovery",
     "permission": "findings.view", "sort": None, "requires": []},
    {"key": "resolved_names", "label": "Resolved names", "group": "Discovery",
     "permission": "massdns.view", "sort": None, "requires": ["massdns"]},
    {"key": "subdomains", "label": "Subdomains", "group": "Discovery",
     "permission": "subfinder.view", "sort": None,
     "requires": ["subfinder", "massdns"]},
    {"key": "score", "label": "Score", "group": "Posture & risk",
     "permission": "inventory.view", "sort": None, "requires": []},
    {"key": "status", "label": "Status", "group": "Posture & risk",
     "permission": "inventory.view", "sort": "status", "requires": []},
    {"key": "trusted", "label": "Trust", "group": "Posture & risk",
     "permission": "inventory.view", "sort": None, "requires": []},
    {"key": "type", "label": "Type", "group": "Organisation",
     "permission": "inventory.view", "sort": None, "requires": []},
    {"key": "class", "label": "Class", "group": "Organisation",
     "permission": "inventory.view", "sort": None, "requires": []},
    {"key": "tags", "label": "Tags", "group": "Organisation",
     "permission": "inventory.view", "sort": None, "requires": []},
    {"key": "open_ports", "label": "Open ports", "group": "Activity",
     "permission": "inventory.view", "sort": None, "requires": []},
    {"key": "last_seen", "label": "Last seen", "group": "Activity",
     "permission": "inventory.view", "sort": "last_seen", "requires": []},
]

COLUMN_BY_KEY = {c["key"]: c for c in COLUMNS}
MAX_COLUMNS = 23

# Today's 11 columns mapped through the `mac` split (D14): the default
# for a user with no saved choice — visually identical to today.
DEFAULT_COLUMNS = ["ip", "hostname", "type", "class", "os", "mac_address",
                   "mac_vendor", "status", "open_ports", "score",
                   "last_seen", "tags"]

# The retired combined key (D5): expands to its two halves in place
# wherever a stored list or a view still names it.
LEGACY_MAC_KEY = "mac"

# Severity ordering for the findings aggregate (critical worst).
SEVERITY_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}


def default_columns() -> list[str]:
    """The 12-key default (D14)."""
    return list(DEFAULT_COLUMNS)


def expand_legacy_columns(columns) -> list[str]:
    """Expand the retired `mac` key to `mac_address` + `mac_vendor`
    in its place; every other key passes through unchanged."""
    out = []
    for key in columns or []:
        if key == LEGACY_MAC_KEY:
            out.extend(["mac_address", "mac_vendor"])
        else:
            out.append(key)
    return out


def engines_enabled(db: Session | None) -> dict[str, bool]:
    """Toggle state for the engines columns depend on, from the
    settings table (missing row = off, the same default GET /engines
    uses). Only snmp / massdns / subfinder have `{slug}_enabled`
    toggles: the ARP columns are permission-gated only (brief §4.3 —
    there is no arp_sync toggle; sync is per-source), and WMI has no
    toggle at all (plain device data)."""
    enabled = {"snmp": False, "massdns": False, "subfinder": False}
    if db is None:
        return enabled
    try:
        rows = (db.query(Setting)
                .filter(Setting.key.in_(
                    ("snmp_enabled", "massdns_enabled", "subfinder_enabled")))
                .all())
    except Exception:
        return enabled
    for r in rows:
        slug = r.key[:-len("_enabled")]
        enabled[slug] = str(r.value or "").strip().lower() == "true"
    return enabled


def _unavailable_reason(entry: dict, enabled: dict[str, bool]) -> str | None:
    """Why an engine-gated column cannot be used right now (D4) —
    None when it is available."""
    requires = entry.get("requires") or []
    if not requires:
        return None
    # subdomains needs massdns as well as subfinder; name massdns
    # when that is the missing half (brief §4.2).
    if entry["key"] == "subdomains":
        if not enabled.get("massdns"):
            return "Needs massdns to resolve names to devices"
        if not enabled.get("subfinder"):
            return "Turn on subfinder in Settings to use this column"
        return None
    for slug in requires:
        if not enabled.get(slug):
            return f"Turn on {slug} in Settings to use this column"
    return None


def available_columns(db: Session | None, permissions) -> list[dict]:
    """The registry entries the caller may see (D10: a column whose
    data permission the caller lacks is never offered), each with an
    `available` flag and `unavailable_reason` for engine-off columns.
    The frontend renders the picker from this and never hardcodes
    its own copy."""
    perms = set(permissions or [])
    enabled = engines_enabled(db)
    out = []
    for entry in COLUMNS:
        if entry["permission"] not in perms:
            continue
        reason = _unavailable_reason(entry, enabled)
        out.append({
            "key": entry["key"],
            "label": entry["label"],
            "group": entry["group"],
            "permission": entry["permission"],
            "sort": entry["sort"],
            "requires": list(entry["requires"]),
            "available": reason is None,
            "unavailable_reason": reason,
        })
    return out


def validate_columns(value, permissions) -> list[str]:
    """Validate an `inventory_columns` value (§3.1); returns the
    canonical ordered list of keys. Raises ValueError (400) naming
    the problem. `permissions` is the caller's permission keys: every
    entry must be a registry key the caller could see (§7)."""
    raw = value
    if isinstance(raw, str):
        try:
            raw = json.loads(raw) if raw.strip() else {}
        except ValueError:
            raise ValueError(
                "inventory_columns must be an object {\"columns\": [...]}")
    if isinstance(raw, dict):
        raw = raw.get("columns")
    if raw is None:
        raise ValueError(
            "inventory_columns must be an object {\"columns\": [...]}")
    if not isinstance(raw, (list, tuple)):
        raise ValueError("inventory_columns.columns must be a list of column keys")
    expanded = expand_legacy_columns([str(c) for c in raw])
    unknown = sorted(set(expanded) - set(COLUMN_BY_KEY))
    if unknown:
        raise ValueError(
            f"inventory_columns has unknown column(s): {', '.join(unknown)} "
            f"(valid: {', '.join(c['key'] for c in COLUMNS)})")
    if "ip" not in expanded:
        raise ValueError(
            "inventory_columns must include 'ip' (the IP column is always shown)")
    if not expanded:
        raise ValueError(
            "inventory_columns must include at least the IP column")
    perms = set(permissions or [])
    gated = sorted({k for k in expanded
                    if COLUMN_BY_KEY[k]["permission"] not in perms})
    if gated:
        raise ValueError(
            "inventory_columns names column(s) you do not have permission "
            f"to see: {', '.join(gated)} "
            f"(requires {COLUMN_BY_KEY[gated[0]]['permission']})")
    out: list[str] = []
    seen: set[str] = set()
    for key in expanded:
        if key not in seen:
            seen.add(key)
            out.append(key)
    if len(out) > MAX_COLUMNS:
        raise ValueError(
            f"inventory_columns has more than {MAX_COLUMNS} columns")
    return out


# ---------------------------------------------------------------------------
# Aggregates (§6.2)
# ---------------------------------------------------------------------------

def _completed_run_ids(db: Session, slug: str) -> set:
    """Ids of completed runs for a table engine (only completed runs
    count for the DNS aggregates)."""
    try:
        run_model = engine_run_model(slug)
    except KeyError:
        return set()
    rows = (db.query(run_model.id)
            .filter(run_model.status == "completed").all())
    return {r[0] for r in rows}


def _massdns_name_to_ips(db: Session) -> dict[str, set[str]]:
    """Queried name (lowercased) -> answer IPs, from completed
    massdns A/AAAA rows. One query; matched in Python by the reports
    rule (services/reports.py engine_discovered: hostname, then
    extra.answers IPs)."""
    try:
        result_model = engine_result_model("massdns")
    except KeyError:
        return {}
    completed = _completed_run_ids(db, "massdns")
    if not completed:
        return {}
    rows = (db.query(result_model)
            .filter(result_model.run_id.in_(completed),
                    result_model.kind.in_(("a", "aaaa"))).all())
    name_to_ips: dict[str, set[str]] = {}
    for r in rows:
        name = (r.value or "").strip().lower()
        if not name:
            continue
        answers = (r.extra or {}).get("answers") or []
        ips = {str(a) for a in answers if a}
        if ips:
            name_to_ips.setdefault(name, set()).update(ips)
    return name_to_ips


def compute_aggregates(db: Session, device_ids, permissions) -> dict[str, dict]:
    """One batched aggregate per requested device id (§6.2):
    {device_id: {findings_total, findings_worst, resolved_names,
    subdomains}}. A field is None when the caller may not see it
    (D10) — the frontend renders "—" for null, "0" for a real zero.
    Devices with no rows get 0 / null as specified."""
    ids = [uuid.UUID(str(i)) for i in device_ids]
    perms = set(permissions or [])
    enabled = engines_enabled(db)
    out: dict[str, dict] = {
        str(i): {"findings_total": None, "findings_worst": None,
                 "resolved_names": None, "subdomains": None} for i in ids
    }
    if not ids:
        return out
    devices = db.query(Device).filter(Device.id.in_(ids)).all()
    by_ip = {d.ip: d for d in devices}
    by_hostname = {(d.hostname or "").strip().lower(): d
                   for d in devices if d.hostname}

    # Findings: one GROUP BY over the requested ids, folded in Python.
    if "findings.view" in perms:
        from sqlalchemy import func
        rows = (db.query(VulnerabilityFinding.device_id,
                         VulnerabilityFinding.severity,
                         func.count(VulnerabilityFinding.id))
                .filter(VulnerabilityFinding.device_id.in_(ids))
                .group_by(VulnerabilityFinding.device_id,
                          VulnerabilityFinding.severity).all())
        totals: dict[str, int] = {}
        worst: dict[str, tuple[int, str]] = {}
        for device_id, severity, count in rows:
            key = str(device_id)
            totals[key] = totals.get(key, 0) + int(count)
            rank = SEVERITY_RANK.get(str(severity or "").lower(), 0)
            if key not in worst or rank > worst[key][0]:
                worst[key] = (rank, str(severity))
        for key in out:
            out[key]["findings_total"] = totals.get(key, 0)
            out[key]["findings_worst"] = worst[key][1] if key in worst else None

    # Resolved names: massdns A/AAAA names resolving to the device IP.
    if "massdns.view" in perms and enabled.get("massdns"):
        name_to_ips = _massdns_name_to_ips(db)
        resolved: dict[str, set[str]] = {str(d.id): set() for d in devices}
        for name, ips in name_to_ips.items():
            if name in by_hostname:
                resolved[str(by_hostname[name].id)].add(name)
            for ip in ips:
                if ip in by_ip:
                    resolved[str(by_ip[ip].id)].add(name)
        for key in out:
            out[key]["resolved_names"] = len(resolved.get(key, set()))

    # Subdomains: subfinder hostnames resolving (through massdns) to
    # the device IP. A subdomain never resolved to a device shows in
    # no device's count — that is correct (§12).
    if "subfinder.view" in perms and enabled.get("subfinder") and enabled.get("massdns"):
        name_to_ips = _massdns_name_to_ips(db)
        try:
            result_model = engine_result_model("subfinder")
            completed = _completed_run_ids(db, "subfinder")
            sub_rows = []
            if completed:
                sub_rows = (db.query(result_model)
                            .filter(result_model.run_id.in_(completed),
                                    result_model.kind == "host").all())
        except KeyError:
            sub_rows = []
        subs: dict[str, set[str]] = {str(d.id): set() for d in devices}
        for r in sub_rows:
            name = (r.value or "").strip().lower()
            if not name:
                continue
            for ip in name_to_ips.get(name, set()):
                if ip in by_ip:
                    subs[str(by_ip[ip].id)].add(name)
        for key in out:
            out[key]["subdomains"] = len(subs.get(key, set()))
    return out


def latest_arp_by_ip(db: Session, ips: list[str]) -> dict[str, dict]:
    """Latest arp_entries row per IP (by last_seen_at), with the
    source name (§6.2): {ip: {source, last_seen_at, interface}}.
    1.35.3: one max-per-IP join returning only the winning rows
    (was: every ARP row for the page's IPs, newest-first, deduped
    in Python) with the source name joined in the same query."""
    out: dict[str, dict] = {}
    uniq = list(dict.fromkeys(ip for ip in (ips or []) if ip))
    if not uniq:
        return out
    from sqlalchemy import func
    latest = (db.query(ArpEntry.ip.label("ip"),
                       func.max(ArpEntry.last_seen_at).label("mx"))
              .filter(ArpEntry.ip.in_(uniq))
              .group_by(ArpEntry.ip).subquery())
    rows = (db.query(ArpEntry.ip, ArpEntry.last_seen_at,
                     ArpEntry.interface, ArpSource.name)
            .join(latest, (ArpEntry.ip == latest.c.ip)
                  & (ArpEntry.last_seen_at == latest.c.mx))
            .outerjoin(ArpSource, ArpSource.id == ArpEntry.source_id)
            .all())
    for ip, last_seen_at, interface, source_name in rows:
        if ip in out:
            continue  # exact-timestamp tie: first wins (as before)
        out[ip] = {"source": source_name, "last_seen_at": last_seen_at,
                   "interface": interface}
    return out
