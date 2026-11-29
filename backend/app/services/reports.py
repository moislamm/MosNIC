"""Report exports: PDF (reportlab) and CSV only.

Reworked 2026-11-28: reports used to be all identical —
_rows() ignored report_type and scan_id and always dumped every device,
and the PDF always appended the same device + findings tables. Now each
report_type renders its own content, scoped honestly, in one of three
detail tiers, with only the requested sections.

Formats: PDF and CSV ONLY. xlsx/json/xml were removed in this rework
(the API rejects them with 400); their branches are deleted, not
left callable.

No-truncation rules (from the 2026-11-28 PDF fix — do not regress):
landscape A4, explicit column widths summing to the printable width,
wrapping Paragraph cells (XML-escaped user text), repeatRows=1,
NumberedCanvas "Page X of Y" footer + "continued" marker. Every table
paginates. CSVs carry complete rows, one row per item, full strings,
no slicing.

Options sidecar: Report has no options columns (no migration).
POST /reports writes the options JSON to
{REPORTS_DIR}/{report.id}.options.json BEFORE enqueueing; this module
reads it back in generate_report_file(), so the Celery worker and the
download endpoint's on-demand regeneration both honour the same
options. Legacy rows without a sidecar use the defaults.

Graceful degradation: when vulnerability_findings has no rows — or the
table is absent in some environment (live DB was stamped at 0002
before migration 0003 landed) — the vulnerability report says "No
vulnerability findings in scope" and still renders its summary. Never
500, never fake rows. Same for port-change history.
"""
from __future__ import annotations

import csv
import json
import os
import re
import uuid
from datetime import datetime

from sqlalchemy.orm import Session

from ..config import get_settings
from ..models import Device, DeviceHistory, Port, Report, Scan, ScanStatus, VulnerabilityFinding
from .branding import load_branding, pdf_logo_path
from .cvss import enrich_finding

settings = get_settings()

SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEVERITIES = ("critical", "high", "medium", "low", "info")
TIER_LABELS = {
    "executive": "For leadership",
    "senior": "For team leads",
    "junior": "For engineers",
}
# Colour words for the risk-posture counts (executive tier): plain
# language, no raw CVE/port data.
SEV_COLOUR_WORDS = {
    "critical": "critical — act now (red)",
    "high": "high — urgent (orange)",
    "medium": "medium — plan a fix (amber)",
    "low": "low — fix when convenient (yellow)",
    "info": "informational (grey)",
}
REPORT_TYPES = {"inventory", "scan", "scan_summary", "vulnerability", "executive",
                "ports", "port-changes", "port_changes"}
ALL_SECTIONS = ("summary", "devices", "ports", "services", "vulnerabilities",
                "port_changes", "recommendations", "risks", "changes", "trends")
# Default sections per type (tier senior/junior). Executive tier always
# uses the executive set, whatever the type — it is a summary tier.
_TYPE_SECTIONS = {
    "inventory": ["summary", "devices", "ports", "services"],
    "scan": ["summary", "devices", "ports", "services", "vulnerabilities",
             "port_changes", "recommendations"],
    "vulnerability": ["summary", "vulnerabilities", "recommendations"],
    "executive": ["summary", "risks", "changes", "recommendations"],
    "ports": ["summary", "ports", "services"],
    "port-changes": ["summary", "port_changes", "recommendations"],
}
_EXEC_SECTIONS = ["summary", "risks", "changes", "recommendations"]
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)

DEFAULT_OPTIONS = {
    "tier": "senior",
    "scope": "all",
    "device_id": None,
    "scan_id": None,
    # A10: asset-class / tag filters. These MUST be here — the sidecar
    # writer and loader only keep keys listed in this dict, so without
    # them a class/tag-filtered report silently generated unfiltered.
    "asset_class": None,
    "tag": None,
    "date_from": None,
    "date_to": None,
    "sections": None,
    "min_severity": None,
}


# --------------------------------------------------------------------------
# Options sidecar (no migration — see module docstring)
# --------------------------------------------------------------------------

def options_sidecar_path(report: Report) -> str:
    return os.path.join(settings.REPORTS_DIR, f"{report.id}.options.json")


def write_report_options(report: Report, options: dict) -> str:
    """Persist the report options next to the report file. Called by
    POST /reports BEFORE the Celery task is enqueued, so the worker
    (which only ever sees the report id) can read them. Best-effort:
    a write failure is logged, not fatal — generation then falls back
    to the defaults rather than failing the whole request."""
    os.makedirs(settings.REPORTS_DIR, exist_ok=True)
    path = options_sidecar_path(report)
    clean = {k: (v.isoformat() if hasattr(v, "isoformat") else str(v)
                 if isinstance(v, uuid.UUID) else v)
             for k, v in (options or {}).items() if k in DEFAULT_OPTIONS}
    clean["report_type"] = getattr(report, "report_type", None)
    clean["title"] = getattr(report, "title", None)
    try:
        with open(path, "w") as f:
            json.dump(clean, f)
    except Exception:
        import logging
        logging.getLogger("mosnic.reports").warning(
            "Could not write report options sidecar %s", path, exc_info=True)
    return path


def load_report_options(report: Report) -> dict:
    """Options for a report: sidecar when present, defaults otherwise
    (legacy rows created before the sidecar existed). The sidecar's
    stored format is ignored — the format always comes from the Report
    row, so a download-time regeneration in another format keeps the
    report's other options but uses the requested format."""
    opts = dict(DEFAULT_OPTIONS)
    try:
        path = options_sidecar_path(report)
        if os.path.exists(path):
            with open(path) as f:
                stored = json.load(f)
            if isinstance(stored, dict):
                for k, v in stored.items():
                    if k in DEFAULT_OPTIONS:
                        opts[k] = v
    except Exception:
        pass  # corrupt sidecar: fall back to defaults, never fail the report
    if opts.get("tier") not in TIER_LABELS:
        opts["tier"] = "senior"
    if opts.get("min_severity") is not None and opts["min_severity"] not in SEVERITIES:
        opts["min_severity"] = None
    if opts.get("scope") not in ("all", "scan", "device"):
        opts["scope"] = "all"
    # The Report row itself is the authority for scan_id when no
    # sidecar (or an old sidecar) says otherwise.
    if not opts.get("scan_id") and getattr(report, "scan_id", None):
        opts["scan_id"] = str(report.scan_id)
    return opts


def normalise_report_type(report_type: str | None) -> str:
    rt = (report_type or "scan_summary").lower().replace("_", "-")
    if rt == "scan-summary":
        return "scan"
    if rt == "port-changes":
        return "port-changes"
    return (report_type or "scan_summary").lower()


def _resolve_sections(report_type: str, tier: str, requested) -> list[str]:
    """Which sections appear, in order. None = the defaults for this
    type+tier. An explicit list is honoured, except the executive tier
    never renders raw detail sections (devices/ports/vulnerabilities)
    — those are dropped, which is what makes executive reports fit
    their 1–2 page budget and contain no raw ports/CVEs."""
    if tier == "executive":
        allowed = set(_EXEC_SECTIONS)
        base = list(_EXEC_SECTIONS)
    else:
        allowed = set(ALL_SECTIONS)
        base = list(_TYPE_SECTIONS.get(report_type, _TYPE_SECTIONS["scan"]))
        if tier == "junior" and report_type in ("inventory", "scan"):
            for s in ("trends", "recommendations"):
                if s not in base:
                    base.append(s)
    if requested is None:
        return base
    return [s for s in requested if s in allowed]


# --------------------------------------------------------------------------
# Data collection
# --------------------------------------------------------------------------

def _ips_from_scan_xml(xml_text: str | None) -> list[str]:
    """Host IPs recorded in a scan's stored nmap XML. Pure ET parse;
    [] when there is no XML (scan never ran / XML not stored)."""
    import xml.etree.ElementTree as ET

    if not xml_text or not xml_text.strip():
        return []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return []
    ips = []
    for host in root.findall("host"):
        for addr in host.findall("address"):
            if addr.get("addrtype") in ("ipv4", "ipv6") and addr.get("addr"):
                ips.append(addr.get("addr"))
    return ips


def _ip_in_targets(ip: str, targets) -> bool:
    import ipaddress

    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for t in targets or []:
        try:
            if addr in ipaddress.ip_network(str(t), strict=False):
                return True
        except ValueError:
            continue
    return False


def scan_device_linkage(db: Session, scan: Scan) -> tuple[list[str], str]:
    """How a scan links to devices — the honest linkage, in order:

    1. The scan's stored nmap XML (scan.xml_output): the exact hosts
       nmap reported for THIS scan. This is the strongest evidence.
    2. Devices whose IP is inside the scan's targets AND whose
       last_seen falls inside the scan window (start_time..end_time,
       or created_at onwards when the scan never finished).
    3. Devices whose IP is inside the scan's targets (no timing
       evidence — stated as such in the scope note).

    Returns (ips, method) where method names the evidence used, so the
    report can say what its scope is instead of pretending certainty.
    """
    xml_ips = _ips_from_scan_xml(getattr(scan, "xml_output", None))
    if xml_ips:
        return sorted(set(xml_ips)), "hosts recorded in this scan's nmap XML"
    start = getattr(scan, "start_time", None) or getattr(scan, "created_at", None)
    end = getattr(scan, "end_time", None)
    devices = db.query(Device).all()
    in_targets = [d for d in devices if _ip_in_targets(d.ip, scan.targets or [])]
    if start:
        windowed = [d for d in in_targets
                    if d.last_seen and d.last_seen >= start
                    and (end is None or d.last_seen <= end)]
        if windowed:
            return sorted(d.ip for d in windowed), (
                "devices in the scan's targets seen during the scan window")
    if in_targets:
        return sorted(d.ip for d in in_targets), (
            "devices in the scan's targets (no scan XML or timing evidence)")
    return [], "no devices linked to this scan"


def _rows(db: Session, report: Report, options: dict, scan=None) -> list[dict]:
    """Device/port rows, scoped by report type + options.

    * inventory / executive / ports: all devices (or the scope below).
    * scan: ONLY the devices linked to that scan (see
      scan_device_linkage); with no scan_id, all devices + a scope note
      saying so.
    * scope "device": the single device. Date range: devices whose
      last_seen falls inside it.
    """
    q = db.query(Device)
    scope_note = "All devices in the inventory."
    # A10: limit the report's devices to one asset class and/or tag
    # (names; combined = AND). A bad class name is a report error
    # (raised, not silently empty — the caller asked for something
    # that does not exist); an unknown tag simply matches nothing.
    if options.get("asset_class"):
        from backend.app.services.classification import resolve_asset_class
        try:
            cls = resolve_asset_class(db, options["asset_class"])
        except ValueError as e:
            raise ValueError(str(e))
        q = q.filter(Device.asset_class_id == cls.id)
        scope_note = f"Devices in asset class {cls.name}."
    if options.get("tag"):
        from backend.app.models import DeviceTag, Tag
        q = q.filter(Device.id.in_(
            db.query(DeviceTag.device_id).join(Tag, Tag.id == DeviceTag.tag_id)
            .filter(Tag.name.ilike(str(options["tag"]).strip()))))
        scope_note += f" Tagged {options['tag']}."
    if options.get("scope") == "device" and options.get("device_id"):
        try:
            dev_id = uuid.UUID(str(options["device_id"]))
            q = q.filter(Device.id == dev_id)
            scope_note = "One device (scoped by device_id)."
        except ValueError:
            pass
    elif report and normalise_report_type(report.report_type) == "scan":
        if scan is not None:
            ips, method = scan_device_linkage(db, scan)
            scope_note = f"Devices from scan {scan.id} — {method}."
            if ips:
                q = q.filter(Device.ip.in_(ips))
            else:
                q = q.filter(Device.ip.in_([]))
        elif getattr(report, "scan_id", None):
            scope_note = "Scan requested but not found — showing all devices."
        else:
            scope_note = "No scan selected for this scan report — showing all devices."
    elif options.get("scope") == "scan" and scan is not None:
        ips, method = scan_device_linkage(db, scan)
        scope_note = f"Devices from scan {scan.id} — {method}."
        q = q.filter(Device.ip.in_(ips)) if ips else q.filter(Device.ip.in_([]))
    date_from = _parse_dt(options.get("date_from"))
    date_to = _parse_dt(options.get("date_to"))
    if date_from:
        q = q.filter(Device.last_seen >= date_from)
        scope_note += f" Last seen from {date_from.date()}."
    if date_to:
        q = q.filter(Device.last_seen <= date_to)
        scope_note += f" Last seen up to {date_to.date()}."
    devices = q.order_by(Device.ip).all()
    out = []
    for d in devices:
        ports = db.query(Port).filter(Port.device_id == d.id).all()
        out.append({
            "device_id": str(d.id),
            "ip": d.ip, "hostname": d.hostname or "", "mac": d.mac_address or "",
            "os": d.os_name or "", "status": d.status,
            "first_seen": d.first_seen.isoformat() if d.first_seen else "",
            "last_seen": d.last_seen.isoformat() if d.last_seen else "",
            "ports": ", ".join(f"{p.port}/{p.protocol} {p.service_name or ''}".strip() for p in ports),
            "open_ports": len([p for p in ports if p.state == "open"]),
            "port_rows": [{
                "ip": d.ip, "hostname": d.hostname or "", "port": p.port,
                "protocol": p.protocol, "state": p.state,
                "service": p.service_name or "",
                "product": p.service_product or "",
                "version": p.service_version or "",
            } for p in ports],
        })
    return out, scope_note


def _parse_dt(value):
    if not value:
        return None
    if isinstance(value, datetime):
        return value
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")).replace(tzinfo=None)
    except ValueError:
        return None


def _finding_rows(db: Session, report: Report, options: dict, scan=None,
                   allow_fetch: bool = True) -> list[dict]:
    """Findings in scope, ordered by severity then host. Scoped to the
    report's scan when set, to one device when scope=device, and to the
    date range when given. Findings below min_severity are excluded.
    Returns [] — never raises — when the vulnerability_findings table
    has no rows or does not exist in this environment.

    Every row is CVE/CVSS-enriched (services/cvss.py): cve_ids,
    cvss_score/severity (NVD, cached, lazy fetch when allow_fetch),
    nvd_link, affected_software (Port join), remediation_links,
    remediation + remediation_source ('vendor' | 'general'). A finding
    with no CVE gets cvss_score None and no invented score."""
    try:
        q = db.query(VulnerabilityFinding)
    except Exception:
        return []
    try:
        if getattr(report, "scan_id", None):
            q = q.filter(VulnerabilityFinding.scan_id == report.scan_id)
        elif options.get("scope") == "scan" and scan is not None:
            q = q.filter(VulnerabilityFinding.scan_id == scan.id)
        if options.get("scope") == "device" and options.get("device_id"):
            try:
                dev_id = uuid.UUID(str(options["device_id"]))
                q = q.filter(VulnerabilityFinding.device_id == dev_id)
            except ValueError:
                pass
        # A10: limit findings to devices of one class and/or tag
        # (same rule as _rows above).
        if options.get("asset_class") or options.get("tag"):
            from backend.app.services.classification import devices_matching
            try:
                ids = devices_matching(db, asset_class=options.get("asset_class"),
                                       tag=options.get("tag"))
            except ValueError:
                ids = []
            q = q.filter(VulnerabilityFinding.device_id.in_(ids)) if ids \
                else q.filter(VulnerabilityFinding.device_id.in_([]))
        date_from = _parse_dt(options.get("date_from"))
        date_to = _parse_dt(options.get("date_to"))
        if date_from:
            q = q.filter(VulnerabilityFinding.created_at >= date_from)
        if date_to:
            q = q.filter(VulnerabilityFinding.created_at <= date_to)
        rows = q.all()
    except Exception:
        # Table absent (live DB pre-0003) or any other read failure:
        # degrade to "no findings", never 500.
        return []
    min_sev = options.get("min_severity")
    if min_sev in SEV_RANK:
        rows = [f for f in rows if SEV_RANK.get(f.severity, 5) <= SEV_RANK[min_sev]]
    rows.sort(key=lambda f: (SEV_RANK.get(f.severity, 5), f.host, f.template_id))
    budget = [0]  # shared per-report NVD fetch budget (see cvss.py)
    out = []
    for f in rows:
        row = {
            "template_id": f.template_id,
            "name": f.name,
            "severity": f.severity,
            "source": getattr(f, "source", None) or "nuclei",
            "host": f.host,
            "port": f.port,
            "protocol": f.protocol or "tcp",
            "host_port": f"{f.host}:{f.port}" if f.port else f.host,
            "matched_at": f.matched_at or "",
            "reference": f.reference or "",
            "description": f.description or "",
            "plain_summary": getattr(f, "plain_summary", None) or "",
            "remediation": getattr(f, "remediation", None) or "",
            "module": getattr(f, "module", None) or "",
            "session_id": getattr(f, "session_id", None),
        }
        out.append(enrich_finding(row, db, allow_fetch=allow_fetch, _budget=budget))
    return out


def _port_change_rows(db: Session, options: dict, scan=None) -> list[dict]:
    """Port/host change events from DeviceHistory — the SAME source the
    /devices/{id}/history endpoint reads, so the report and the UI can
    never disagree. port_opened / port_closed / new_host / new_device /
    host_lost. (new_device is the WS-A event type; pre-0011 rows say
    new_host — both are read as a new-device event.)
    Scoped by device / date range / scan window when given. [] when
    there is no history — never an error."""
    try:
        q = db.query(DeviceHistory).filter(DeviceHistory.event_type.in_(
            ("port_opened", "port_closed", "new_host", "new_device", "host_lost")))
        if options.get("scope") == "device" and options.get("device_id"):
            try:
                q = q.filter(DeviceHistory.device_id == uuid.UUID(str(options["device_id"])))
            except ValueError:
                pass
        date_from = _parse_dt(options.get("date_from"))
        date_to = _parse_dt(options.get("date_to"))
        if scan is not None and not (date_from or date_to):
            if getattr(scan, "start_time", None):
                date_from = scan.start_time
            if getattr(scan, "end_time", None):
                date_to = scan.end_time
        if date_from:
            q = q.filter(DeviceHistory.created_at >= date_from)
        if date_to:
            q = q.filter(DeviceHistory.created_at <= date_to)
        rows = q.order_by(DeviceHistory.created_at.desc()).all()
    except Exception:
        return []
    devices = {d.id: d for d in db.query(Device).all()}
    return [{
        "device_ip": (devices[r.device_id].ip if r.device_id in devices else ""),
        "hostname": (devices[r.device_id].hostname or "" if r.device_id in devices else ""),
        "event_type": r.event_type,
        "description": r.description or "",
        "old_value": r.old_value or "",
        "new_value": r.new_value or "",
        "created_at": r.created_at.isoformat() if r.created_at else "",
    } for r in rows]


def _recommendations(ctx: dict) -> list[str]:
    """Prioritised, plain-language next steps derived from the actual
    counts in this report — never generic filler, never invented
    findings."""
    counts = ctx["sev_counts"]
    recs = []
    if counts["critical"]:
        n = counts["critical"]
        recs.append(
            f"Act first on the {n} critical finding{'s' if n != 1 else ''}: "
            "patch or isolate the affected hosts before anything else, "
            "then re-scan to confirm the fix.")
    if counts["high"]:
        n = counts["high"]
        recs.append(
            f"Schedule fixes for the {n} high-severity finding{'s' if n != 1 else ''} "
            "within the next patching window.")
    if counts["medium"]:
        recs.append(
            f"Review the {counts['medium']} medium-severity findings and add "
            "them to the normal patching queue.")
    opened = ctx["changes_opened"]
    closed = ctx["changes_closed"]
    if opened:
        recs.append(
            f"Review the {opened} newly opened port{'s' if opened != 1 else ''} "
            "in this report — confirm each one is an intended service.")
    if closed:
        recs.append(
            f"{closed} port{'s' if closed != 1 else ''} closed since the last "
            "check; confirm no service was lost unintentionally.")
    if not counts["critical"] and not counts["high"] and not ctx["findings"]:
        recs.append(
            "No vulnerability findings were in scope for this report. "
            "Keep the regular scan schedule so new issues are caught.")
    recs.append("Re-run a vulnerability scan after patching to confirm the fixes took effect.")
    return recs


def _effective_sections(report_type: str, options: dict, branding: dict):
    """Sections requested for this report: the explicit per-report
    option wins; else the branding defaults for this report type (A7);
    else None (built-in defaults for the type+tier). Branding keys
    accept both "port-changes" and "port_changes" spellings."""
    if options.get("sections") is not None:
        return options.get("sections")
    sections_map = branding.get("sections") or {}
    for key in (report_type, report_type.replace("-", "_"),
                report_type.replace("_", "-")):
        if sections_map.get(key):
            return sections_map[key]
    return None


def build_report_context(db: Session, report: Report, options: dict) -> dict:
    """All data a report needs, computed once and shared by PDF + CSV
    so the two formats can never disagree."""
    report_type = normalise_report_type(report.report_type)
    scan = None
    scan_id = options.get("scan_id") or getattr(report, "scan_id", None)
    if scan_id:
        try:
            scan = db.query(Scan).filter(Scan.id == uuid.UUID(str(scan_id))).first()
        except ValueError:
            scan = None
    rows, scope_note = _rows(db, report, options, scan=scan)
    findings = _finding_rows(db, report, options, scan=scan)
    changes = _port_change_rows(db, options, scan=scan if report_type in ("scan", "port-changes") else None)
    sev_counts = {sev: 0 for sev in SEVERITIES}
    for f in findings:
        if f["severity"] in sev_counts:
            sev_counts[f["severity"]] += 1
    # Services across the scoped devices (from the port rows, not a
    # second query — same data as the devices table).
    services: dict[str, dict] = {}
    total_open = 0
    for r in rows:
        total_open += r["open_ports"]
        for p in r["port_rows"]:
            if p["state"] != "open" or not p["service"]:
                continue
            entry = services.setdefault(p["service"], {"service": p["service"], "count": 0, "hosts": set()})
            entry["count"] += 1
            entry["hosts"].add(p["ip"])
    service_rows = [{"service": s["service"], "count": s["count"],
                     "hosts": len(s["hosts"])}
                    for s in sorted(services.values(), key=lambda e: -e["count"])]
    # "What changed since last time": port/host history events after
    # the previous completed scan's end (or, with no previous scan, an
    # honest statement that there is nothing to compare with).
    prev_note = "No previous scan to compare with."
    changes_since_prev: list[dict] = []
    if scan is not None:
        prev = (db.query(Scan).filter(Scan.status == ScanStatus.COMPLETED,
                                       Scan.id != scan.id)
                .order_by(Scan.end_time.desc()).first())
        if prev is not None and getattr(prev, "end_time", None):
            try:
                since = db.query(DeviceHistory).filter(
                    DeviceHistory.created_at > prev.end_time,
                    DeviceHistory.event_type.in_(
                        ("port_opened", "port_closed", "new_host", "new_device", "host_lost"))).all()
                changes_since_prev = [{
                    "event_type": r.event_type, "description": r.description or "",
                    "created_at": r.created_at.isoformat() if r.created_at else "",
                } for r in since]
                prev_note = (f"Compared with the previous completed scan "
                             f"({prev.id}, ended {prev.end_time.isoformat()}): "
                             f"{len(changes_since_prev)} change(s) since.")
            except Exception:
                prev_note = "Previous-scan comparison unavailable."
    branding = load_branding(db)
    ctx = {
        "report_type": report_type,
        "title": report.title or f"MosNIC {report_type} report",
        "tier": options.get("tier") or "senior",
        "tier_label": TIER_LABELS.get(options.get("tier") or "senior", "For team leads"),
        # Sections: an explicit per-report `sections` option wins; else
        # the branding defaults for this type (A7); else the built-in
        # defaults for the type+tier (see _resolve_sections).
        "sections": _resolve_sections(
            report_type, options.get("tier") or "senior",
            _effective_sections(report_type, options, branding)),
        "branding": branding,
        "scope_note": scope_note,
        "scan": scan,
        "rows": rows,
        "findings": findings,
        "sev_counts": sev_counts,
        "changes": changes,
        "changes_opened": len([c for c in changes if c["event_type"] == "port_opened"]),
        "changes_closed": len([c for c in changes if c["event_type"] == "port_closed"]),
        "services": service_rows,
        "total_open": total_open,
        "prev_note": prev_note,
        "changes_since_prev": changes_since_prev,
        "generated_at": datetime.utcnow().isoformat(),
    }
    ctx["recommendations"] = _recommendations(ctx)
    return ctx


# --------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------

def generate_report_file(db: Session, report: Report, options: dict | None = None) -> str:
    """Generate the report file (PDF or CSV). Options come from the
    sidecar (see load_report_options) unless passed explicitly. Raises
    ValueError for any other format — the API rejects those with 400
    before this is reached."""
    fmt = (report.format or "pdf").lower()
    if fmt not in ("pdf", "csv"):
        raise ValueError(
            f"unsupported report format: {fmt!r} — only 'pdf' and 'csv' are supported")
    opts = options if options is not None else load_report_options(report)
    os.makedirs(settings.REPORTS_DIR, exist_ok=True)
    ctx = build_report_context(db, report, opts)
    stamp = datetime.utcnow().strftime("%Y%m%d-%H%M%S")
    path = os.path.join(settings.REPORTS_DIR, f"{report.id}-{stamp}.{fmt}")
    if fmt == "pdf":
        _pdf(path, ctx)
    else:
        _csv(path, ctx)
    report.file_path = path
    report.status = "completed"
    db.commit()
    return path


# --------------------------------------------------------------------------
# PDF
# --------------------------------------------------------------------------

def _strip_cve(text: str) -> str:
    """Remove CVE ids (and the empty parens they leave) for the
    executive tier, which must contain no raw CVEs."""
    out = _CVE_RE.sub("", text or "")
    return re.sub(r"\(\s*\)", "", out).strip(" ,")


def _cvss_cell(f: dict) -> str:
    """CVSS cell text: the score, or an honest 'no CVE' / 'score
    unavailable' — never an invented number."""
    if not f.get("cve_ids"):
        return "No CVE"
    if f.get("cvss_score") is None:
        return "Score unavailable"
    return str(f["cvss_score"])


def _pdf(path, ctx):
    """Landscape A4 PDF. Same no-truncation rules as the 2026-11-28 fix:
    explicit column widths summing to the printable width, wrapping
    Paragraph cells (XML-escaped), repeatRows=1, NumberedCanvas footer
    ("Page X of Y" + continued marker). Every table paginates.

    The executive tier renders only summary / top risks / changes /
    recommendations — no device, port or finding tables — so it stays
    within its 1–2 page budget; the content is kept tight rather than
    silently dropping rows.
    """
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.pdfgen import canvas as pdfcanvas
    from reportlab.platypus import Image, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
    from reportlab.lib import colors
    from xml.sax.saxutils import escape

    page_w, page_h = landscape(A4)
    margin = 36
    usable_w = page_w - 2 * margin  # 769.89 pt

    # Report branding (A7): organisation name + header text at the top
    # of every PDF, the logo in the header when a raster logo is set,
    # the accent colour for table headers, and the footer text on every
    # page. With no customisation set these are the stock MosNIC values
    # and the PDF renders exactly as before.
    branding = ctx.get("branding") or {}
    accent = branding.get("accent_color") or "#1f2937"
    footer_text = branding.get("footer_text") or "MosNIC network report"
    logo_path = pdf_logo_path(branding)

    class NumberedCanvas(pdfcanvas.Canvas):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self._saved_page_states = []

        def showPage(self):
            self._saved_page_states.append(dict(self.__dict__))
            self._startPage()

        def save(self):
            total = len(self._saved_page_states)
            for state in self._saved_page_states:
                self.__dict__.update(state)
                self._draw_footer(total)
                super().showPage()
            super().save()

        def _draw_footer(self, total):
            self.saveState()
            self.setFont("Helvetica", 8)
            self.setFillColor(colors.HexColor("#6b7280"))
            self.drawString(margin, 22, footer_text)
            if self._pageNumber < total:
                self.drawCentredString(page_w / 2, 22, "Table continued on next page")
            self.drawRightString(page_w - margin, 22, f"Page {self._pageNumber} of {total}")
            self.restoreState()

    styles = getSampleStyleSheet()
    body = ParagraphStyle("MosNICBody", parent=styles["Normal"], fontName="Helvetica",
                          fontSize=8, leading=10.5)
    header_style = ParagraphStyle("MosNICHeader", parent=styles["Normal"], fontName="Helvetica-Bold",
                                  fontSize=8.5, leading=11, textColor=colors.white)
    small = ParagraphStyle("MosNICSmall", parent=styles["Normal"], fontName="Helvetica",
                           fontSize=8, leading=10.5, textColor=colors.HexColor("#374151"))
    doc = SimpleDocTemplate(path, pagesize=landscape(A4),
                            leftMargin=margin, rightMargin=margin,
                            topMargin=margin, bottomMargin=margin,
                            title=ctx["title"], author="MosNIC")
    sections = ctx["sections"]
    rows, findings, scan = ctx["rows"], ctx["findings"], ctx["scan"]

    def _table(data, widths, header_bg=None):
        if header_bg is None:
            header_bg = accent
        assert sum(widths) <= usable_w, (sum(widths), usable_w)
        t = Table(data, colWidths=widths, repeatRows=1, splitByRow=1)
        t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor(header_bg)),
                               ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                               ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                               ("FONTSIZE", (0, 0), (-1, -1), 8),
                               ("VALIGN", (0, 0), (-1, -1), "TOP"),
                               ("LEFTPADDING", (0, 0), (-1, -1), 4),
                               ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                               ("TOPPADDING", (0, 0), (-1, -1), 3),
                               ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                               ("ROWBACKGROUNDS", (0, 1), (-1, -1),
                                [colors.white, colors.HexColor("#f3f4f6")])]))
        return t

    def _head(text):
        return [Paragraph(h, header_style) for h in text]

    org_style = ParagraphStyle("MosNICOrg", parent=styles["Normal"], fontName="Helvetica-Bold",
                               fontSize=14, leading=17, textColor=colors.HexColor(accent))
    story = []
    # Branded header (A7): logo + organisation name + optional header
    # text, above the report title. The logo is drawn at most 120 pt
    # wide / 36 pt high, aspect preserved; a bad logo file never fails
    # the report — it is skipped and the name still renders.
    if logo_path:
        try:
            from reportlab.lib.utils import ImageReader
            iw, ih = ImageReader(logo_path).getSize()
            scale = min(120 / iw, 36 / ih, 1.0)
            story.append(Image(logo_path, width=iw * scale, height=ih * scale))
            story.append(Spacer(1, 2 * mm))
        except Exception:
            pass
    story.append(Paragraph(escape(branding.get("org_name") or "MosNIC"), org_style))
    if branding.get("header_text"):
        story.append(Paragraph(escape(branding["header_text"]), small))
    story.append(Spacer(1, 2 * mm))
    story += [Paragraph(escape(ctx["title"]), styles["Title"]),
             Paragraph(
                 f"{escape(ctx['tier_label'])} | Type: {escape(ctx['report_type'])} | "
                 f"Generated: {escape(ctx['generated_at'])}", styles["Normal"]),
             Paragraph(escape(f"Scope: {ctx['scope_note']}"), small),
             Spacer(1, 6 * mm)]

    if scan:
        story.append(Paragraph(
            f"Scan: {escape(str(scan.id))} ({escape(scan.scan_type)}, {escape(scan.status)}) "
            f"targets: {escape(', '.join(scan.targets or []))}"
            + (f" | started {escape(scan.start_time.isoformat())}" if scan.start_time else "")
            + (f" | ended {escape(scan.end_time.isoformat())}" if scan.end_time else "")
            + (f" | duration {scan.elapsed_seconds:.1f}s" if scan.elapsed_seconds else "")
            + (f" | hosts found: {scan.hosts_discovered}, ports found: {scan.ports_found}"),
            styles["Normal"]))
        story.append(Spacer(1, 4 * mm))

    # -- Summary (headline numbers + risk posture) -------------------------
    if "summary" in sections:
        story.append(Paragraph("Summary", styles["Heading2"]))
        story.append(Paragraph(
            f"Devices: {len(rows)} | Open ports: {ctx['total_open']} | "
            f"Vulnerability findings: {len(findings)} | "
            f"Port changes in scope: {len(ctx['changes'])} "
            f"({ctx['changes_opened']} opened, {ctx['changes_closed']} closed)",
            styles["Normal"]))
        story.append(Spacer(1, 3 * mm))
        sev_data = [_head(("Severity", "Count", "What it means"))]
        for sev in SEVERITIES:
            sev_data.append([Paragraph(escape(sev), body),
                             Paragraph(str(ctx["sev_counts"][sev]), body),
                             Paragraph(escape(SEV_COLOUR_WORDS[sev]), body)])
        story.append(_table(sev_data, [120, 60, 589], header_bg="#7f1d1d"))
        story.append(Spacer(1, 4 * mm))

    # -- Executive top risks (plain language: names + hosts only, no
    #    CVE ids, no port numbers) -----------------------------------------
    if "risks" in sections:
        story.append(Paragraph("Top risks", styles["Heading2"]))
        top = findings[:5]
        if not top:
            story.append(Paragraph("No vulnerability findings in scope — nothing to rank.", styles["Normal"]))
        else:
            for f in top:
                summary = _strip_cve(f["plain_summary"] or f["name"])
                cvss = ""
                if f.get("cvss_score") is not None:
                    cvss = f" — CVSS {f['cvss_score']}" + (
                        f" ({f['cvss_severity']})" if f.get("cvss_severity") else "")
                story.append(Paragraph(
                    f"\u2022 {escape(f['severity'].title())}: {escape(f['name'])} "
                    f"on {escape(f['host'])}{escape(cvss)}"
                    + (f" — {escape(summary)}" if summary and summary != f["name"] else ""),
                    styles["Normal"]))
        story.append(Spacer(1, 4 * mm))

    # -- What changed -------------------------------------------------------
    if "changes" in sections:
        story.append(Paragraph("What changed since last time", styles["Heading2"]))
        story.append(Paragraph(escape(ctx["prev_note"]), styles["Normal"]))
        if ctx["changes_since_prev"]:
            for c in ctx["changes_since_prev"][:10]:
                story.append(Paragraph(
                    f"\u2022 {escape(c['event_type'])}: {escape(c['description'])}",
                    styles["Normal"]))
        else:
            story.append(Paragraph(
                f"In this report's scope: {ctx['changes_opened']} port(s) opened, "
                f"{ctx['changes_closed']} port(s) closed.",
                styles["Normal"]))
        story.append(Spacer(1, 4 * mm))

    # -- Trends (senior/junior) --------------------------------------------
    if "trends" in sections:
        story.append(Paragraph("Trends", styles["Heading2"]))
        story.append(Paragraph(
            f"Devices in scope: {len(rows)}; open ports: {ctx['total_open']}; "
            f"findings by severity — "
            + ", ".join(f"{sev} {ctx['sev_counts'][sev]}" for sev in SEVERITIES)
            + f"; port changes in scope: {ctx['changes_opened']} opened, "
            f"{ctx['changes_closed']} closed.",
            styles["Normal"]))
        story.append(Spacer(1, 4 * mm))

    # -- Devices ------------------------------------------------------------
    if "devices" in sections:
        story.append(Paragraph(f"Devices ({len(rows)})", styles["Heading2"]))
        if not rows:
            story.append(Paragraph("No devices in this report.", styles["Normal"]))
        else:
            col_widths = [92, 148, 128, 52, 52, 297]
            data = [_head(("IP", "Hostname", "OS", "Status", "Open ports", "Ports"))]
            for r in rows:
                data.append([Paragraph(escape(r["ip"]), body),
                             Paragraph(escape(r["hostname"]), body),
                             Paragraph(escape(r["os"]), body),
                             Paragraph(escape(r["status"]), body),
                             Paragraph(str(r["open_ports"]), body),
                             Paragraph(escape(r["ports"]), body)])
            story.append(_table(data, col_widths))
        story.append(Spacer(1, 4 * mm))

    # -- Ports (one row per open port) ---------------------------------------
    if "ports" in sections:
        port_rows = [p for r in rows for p in r["port_rows"] if p["state"] == "open"]
        story.append(Paragraph(f"Open ports ({len(port_rows)})", styles["Heading2"]))
        if not port_rows:
            story.append(Paragraph("No open ports in this report.", styles["Normal"]))
        else:
            data = [_head(("IP", "Hostname", "Port", "Protocol", "Service", "Product", "Version"))]
            for p in port_rows:
                data.append([Paragraph(escape(p["ip"]), body),
                             Paragraph(escape(p["hostname"]), body),
                             Paragraph(str(p["port"]), body),
                             Paragraph(escape(p["protocol"]), body),
                             Paragraph(escape(p["service"]), body),
                             Paragraph(escape(p["product"]), body),
                             Paragraph(escape(p["version"]), body)])
            story.append(_table(data, [100, 140, 50, 60, 120, 150, 149]))
        story.append(Spacer(1, 4 * mm))

    # -- Services ------------------------------------------------------------
    if "services" in sections:
        story.append(Paragraph(f"Services ({len(ctx['services'])})", styles["Heading2"]))
        if not ctx["services"]:
            story.append(Paragraph("No services in this report.", styles["Normal"]))
        else:
            data = [_head(("Service", "Open ports", "Hosts"))]
            for s in ctx["services"]:
                data.append([Paragraph(escape(s["service"]), body),
                             Paragraph(str(s["count"]), body),
                             Paragraph(str(s["hosts"]), body)])
            story.append(_table(data, [300, 120, 349]))
        story.append(Spacer(1, 4 * mm))

    # -- Vulnerabilities (grouped by severity, then host) --------------------
    if "vulnerabilities" in sections:
        story.append(Paragraph(f"Vulnerability Findings ({len(findings)})", styles["Heading2"]))
        if not findings:
            story.append(Paragraph("No vulnerability findings in scope.", styles["Normal"]))
        else:
            junior = ctx["tier"] == "junior"
            for sev in SEVERITIES:
                group = [f for f in findings if f["severity"] == sev]
                if not group:
                    continue
                story.append(Paragraph(f"{sev.title()} ({len(group)})", styles["Heading3"]))
                if junior:
                    # Full detail: template, CVSS, evidence, references,
                    # affected software, mitigation + clickable NVD links.
                    f_widths = [95, 105, 40, 40, 85, 105, 299]
                    f_data = [_head(("Template ID", "Name", "Sev.", "CVSS", "Host:Port",
                                     "Affected software", "Evidence / mitigation / links"))]
                    for f in group:
                        evidence = f["description"] or f["plain_summary"] or ""
                        cell = escape(evidence)
                        if f.get("cve_ids"):
                            link_parts = []
                            for c in f["cve_ids"]:
                                if c == f["cve_ids"][0] and f.get("nvd_link"):
                                    link_parts.append(
                                        f'<link href="{escape(f["nvd_link"])}">'
                                        f'NVD: {escape(c)}</link>')
                                else:
                                    link_parts.append(escape(c))
                            cell += "<br/>CVE: " + " ".join(link_parts)
                        else:
                            cell += "<br/>No CVE — no CVSS applies; tool severity shown."
                        if f.get("cvss_score") is None and f.get("cve_ids"):
                            cell += "<br/>CVSS score unavailable (NVD unreachable or no score published)."
                        label = "" if f.get("remediation_source") == "vendor" else "General guidance: "
                        if f.get("remediation"):
                            cell += f"<br/>Fix: {escape(label + f['remediation'])}"
                        # Matched URL/line is the evidence for the finding
                        # (contract: PDF shows template_id, name, severity,
                        # host:port, matched_at) — the reports rework dropped
                        # this column; restored here (pass 2, 2026-11-28).
                        if f.get("matched_at"):
                            cell += "<br/>Matched: " + escape(f["matched_at"])
                        f_data.append([Paragraph(escape(f["template_id"]), body),
                                       Paragraph(escape(f["name"]), body),
                                       Paragraph(escape(f["severity"]), body),
                                       Paragraph(_cvss_cell(f), body),
                                       Paragraph(escape(f["host_port"]), body),
                                       Paragraph(escape(f.get("affected_software")
                                                        or "Not recorded — no service data for this host/port"), body),
                                       Paragraph(cell, body)])
                    story.append(_table(f_data, f_widths, header_bg="#7f1d1d"))
                else:
                    # Senior: score + source + software + one-line mitigation.
                    f_widths = [95, 115, 40, 40, 55, 80, 95, 249]
                    f_data = [_head(("Template ID", "Name", "Severity", "CVSS", "Source",
                                     "Host:Port", "Affected software", "Mitigation"))]
                    for f in group:
                        label = "" if f.get("remediation_source") == "vendor" else "General guidance: "
                        mitigation = escape(label + (f.get("remediation") or ""))
                        # CVE + clickable NVD link (same as the junior
                        # evidence cell): a senior reader must be able to
                        # look the CVE up — a bare CVSS score is not enough.
                        # Findings with no CVE say so plainly.
                        if f.get("cve_ids"):
                            link_parts = []
                            for c in f["cve_ids"]:
                                if c == f["cve_ids"][0] and f.get("nvd_link"):
                                    link_parts.append(
                                        f'<link href="{escape(f["nvd_link"])}">'
                                        f'NVD: {escape(c)}</link>')
                                else:
                                    link_parts.append(escape(c))
                            mitigation += "<br/>CVE: " + " ".join(link_parts)
                        else:
                            mitigation += "<br/>No CVE — no CVSS applies; tool severity shown."
                        if f.get("cvss_score") is None and f.get("cve_ids"):
                            mitigation += "<br/>CVSS score unavailable (NVD unreachable or no score published)."
                        # Matched URL/line is the evidence for the finding
                        # (contract: PDF shows template_id, name, severity,
                        # host:port, matched_at) — the reports rework dropped
                        # this column; restored here (pass 2, 2026-11-28).
                        if f.get("matched_at"):
                            mitigation += "<br/>Matched: " + escape(f["matched_at"])
                        f_data.append([Paragraph(escape(f["template_id"]), body),
                                       Paragraph(escape(f["name"]), body),
                                       Paragraph(escape(f["severity"]), body),
                                       Paragraph(_cvss_cell(f), body),
                                       Paragraph(escape(f.get("source") or "nuclei"), body),
                                       Paragraph(escape(f["host_port"]), body),
                                       Paragraph(escape(f.get("affected_software")
                                                        or "Not recorded"), body),
                                       Paragraph(mitigation, body)])
                    story.append(_table(f_data, f_widths, header_bg="#7f1d1d"))
                story.append(Spacer(1, 3 * mm))

    # -- Port changes ---------------------------------------------------------
    if "port_changes" in sections:
        story.append(Paragraph(f"Port changes ({len(ctx['changes'])})", styles["Heading2"]))
        if not ctx["changes"]:
            story.append(Paragraph("No port or host changes in scope.", styles["Normal"]))
        else:
            data = [_head(("When", "Device", "Event", "Detail"))]
            for c in ctx["changes"]:
                data.append([Paragraph(escape(c["created_at"]), body),
                             Paragraph(escape(c["device_ip"]), body),
                             Paragraph(escape(c["event_type"]), body),
                             Paragraph(escape(c["description"] or c["new_value"]), body)])
            story.append(_table(data, [140, 110, 100, 419]))
        story.append(Spacer(1, 4 * mm))

    # -- Recommendations -------------------------------------------------------
    if "recommendations" in sections:
        story.append(Paragraph("Recommended next steps", styles["Heading2"]))
        for i, rec in enumerate(ctx["recommendations"], 1):
            story.append(Paragraph(f"{i}. {escape(rec)}", styles["Normal"]))
        story.append(Spacer(1, 4 * mm))

    doc.build(story, canvasmaker=NumberedCanvas)


# --------------------------------------------------------------------------
# CSV — one row per item, full strings, no truncation
# --------------------------------------------------------------------------

def _csv(path, ctx):
    """Sectioned CSV. The first block is the report meta (title, type,
    tier, scope, generated). Then, per report type, the primary table:

    * inventory / scan: device rows, then a Findings section when
      findings exist (unchanged header — existing consumers keep
      working; byte-identical layout when there are no findings).
    * vulnerability: one row per finding (findings table only).
    * ports: one row per open port.
    * port-changes: one row per history event.
    * executive: summary key/value rows + top risks (plain language,
      no CVE ids, no port numbers).
    """
    sections = ctx["sections"]
    report_type = ctx["report_type"]
    branding = ctx.get("branding") or {}
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["title", ctx["title"]])
        # Branding (A7): the organisation name rides in the meta block
        # so a CSV carries the same identity as the PDF; the header
        # text follows when set. The section layout below is unchanged.
        w.writerow(["organisation", branding.get("org_name") or "MosNIC"])
        if branding.get("header_text"):
            w.writerow(["header_text", branding["header_text"]])
        w.writerow(["type", report_type])
        w.writerow(["tier", f"{ctx['tier']} ({ctx['tier_label']})"])
        w.writerow(["scope", ctx["scope_note"]])
        w.writerow(["generated", ctx["generated_at"]])
        w.writerow([])

        def _devices_block():
            w.writerow(["Devices"])
            dw = csv.DictWriter(f, fieldnames=["ip", "hostname", "mac", "os", "status",
                                               "open_ports", "ports"])
            dw.writeheader()
            dw.writerows([{k: r[k] for k in
                           ("ip", "hostname", "mac", "os", "status", "open_ports", "ports")}
                          for r in ctx["rows"]])

        def _ports_block():
            w.writerow(["Ports"])
            pw = csv.DictWriter(f, fieldnames=["ip", "hostname", "port", "protocol",
                                               "state", "service", "product", "version"])
            pw.writeheader()
            for r in ctx["rows"]:
                pw.writerows([p for p in r["port_rows"] if p["state"] == "open"])

        def _findings_block(header_note="Findings", extended=False):
            """One row per finding. The legacy header (scan/inventory
            reports) is unchanged for existing consumers; the
            vulnerability report uses the extended header with the
            CVE/CVSS columns (cvss_score, cve_ids, nvd_link,
            affected_software, remediation)."""
            w.writerow([header_note])
            if extended:
                fw = csv.DictWriter(f, fieldnames=[
                    "template_id", "name", "severity", "source", "host", "port",
                    "protocol", "matched_at", "reference", "description",
                    "plain_summary", "cvss_score", "cvss_severity", "cve_ids",
                    "nvd_link", "affected_software", "remediation",
                    "remediation_source"])
                fw.writeheader()
                for fnd in ctx["findings"]:
                    row = {k: fnd.get(k, "") for k in
                           ("template_id", "name", "severity", "source", "host", "port",
                            "protocol", "matched_at", "reference", "description",
                            "plain_summary", "cvss_score", "cvss_severity",
                            "affected_software", "remediation", "remediation_source")}
                    row["cve_ids"] = "; ".join(fnd.get("cve_ids") or [])
                    row["nvd_link"] = fnd.get("nvd_link") or ""
                    fw.writerow(row)
                return
            fw = csv.DictWriter(f, fieldnames=["template_id", "name", "severity", "source",
                                               "host", "port", "protocol", "matched_at",
                                               "reference", "description", "plain_summary"])
            fw.writeheader()
            fw.writerows([{k: fnd.get(k, "") for k in
                           ("template_id", "name", "severity", "source", "host", "port",
                            "protocol", "matched_at", "reference", "description",
                            "plain_summary")} for fnd in ctx["findings"]])

        def _changes_block():
            w.writerow(["Port changes"])
            cw = csv.DictWriter(f, fieldnames=["created_at", "device_ip", "hostname",
                                               "event_type", "description",
                                               "old_value", "new_value"])
            cw.writeheader()
            cw.writerows(ctx["changes"])

        if report_type == "vulnerability":
            if "summary" in sections:
                w.writerow(["Summary"])
                w.writerow(["devices", len(ctx["rows"])])
                w.writerow(["findings", len(ctx["findings"])])
                for sev in SEVERITIES:
                    w.writerow([f"findings_{sev}", ctx["sev_counts"][sev]])
                w.writerow([])
            if ctx["findings"]:
                _findings_block(extended=True)
            else:
                w.writerow(["No vulnerability findings in scope"])
            if "recommendations" in sections:
                w.writerow([])
                w.writerow(["Recommendations"])
                for i, rec in enumerate(ctx["recommendations"], 1):
                    w.writerow([i, rec])
            return

        if report_type == "executive":
            w.writerow(["Summary"])
            w.writerow(["devices", len(ctx["rows"])])
            w.writerow(["open_ports", ctx["total_open"]])
            w.writerow(["findings", len(ctx["findings"])])
            for sev in SEVERITIES:
                w.writerow([f"findings_{sev}", ctx["sev_counts"][sev],
                            SEV_COLOUR_WORDS[sev]])
            w.writerow(["port_changes_opened", ctx["changes_opened"]])
            w.writerow(["port_changes_closed", ctx["changes_closed"]])
            w.writerow([])
            if "risks" in sections:
                w.writerow(["Top risks"])
                rw = csv.writer(f)
                rw.writerow(["severity", "finding", "host", "cvss_score", "summary"])
                for fnd in ctx["findings"][:5]:
                    rw.writerow([fnd["severity"], fnd["name"], fnd["host"],
                                 fnd.get("cvss_score") if fnd.get("cvss_score") is not None else "",
                                 _strip_cve(fnd["plain_summary"] or fnd["name"])])
                w.writerow([])
            if "changes" in sections:
                w.writerow(["What changed since last time", ctx["prev_note"]])
                w.writerow([])
            if "recommendations" in sections:
                w.writerow(["Recommendations"])
                for i, rec in enumerate(ctx["recommendations"], 1):
                    w.writerow([i, rec])
            return

        if report_type == "ports":
            if "ports" in sections:
                _ports_block()
            if "services" in sections:
                w.writerow([])
                w.writerow(["Services"])
                sw = csv.DictWriter(f, fieldnames=["service", "count", "hosts"])
                sw.writeheader()
                sw.writerows(ctx["services"])
            return

        if report_type == "port-changes":
            if "port_changes" in sections or "changes" in sections:
                _changes_block()
            if "recommendations" in sections:
                w.writerow([])
                w.writerow(["Recommendations"])
                for i, rec in enumerate(ctx["recommendations"], 1):
                    w.writerow([i, rec])
            return

        # inventory / scan (default): devices, then ports/services when
        # requested, then findings when any exist.
        if "devices" in sections:
            _devices_block()
        if "ports" in sections:
            w.writerow([])
            _ports_block()
        if "services" in sections:
            w.writerow([])
            w.writerow(["Services"])
            sw = csv.DictWriter(f, fieldnames=["service", "count", "hosts"])
            sw.writeheader()
            sw.writerows(ctx["services"])
        if "vulnerabilities" in sections and ctx["findings"]:
            w.writerow([])
            _findings_block()
        if "port_changes" in sections and ctx["changes"]:
            w.writerow([])
            _changes_block()
        if "recommendations" in sections:
            w.writerow([])
            w.writerow(["Recommendations"])
            for i, rec in enumerate(ctx["recommendations"], 1):
                w.writerow([i, rec])
