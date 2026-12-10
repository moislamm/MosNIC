"""Report exports: PDF (reportlab) and CSV only.

Reworked 2026-11-28 (see the project notes): reports used to be all identical —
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

Options sidecar: Report has no options columns (no migration — see
the project notes). POST /reports writes the options JSON to
{REPORTS_DIR}/{report.id}.options.json BEFORE enqueueing; this module
reads it back in generate_report_file(), so the Celery worker and the
download endpoint's on-demand regeneration both honour the same
options. Legacy rows without a sidecar use the defaults.

Engine scope (1.10.1, Alembic 0028): a report may cover ONE engine
run (scope "engine", engine slug + engine_run_id). The Report row
carries engine/engine_run_id columns (the sidecar mirrors them);
resolve_engine_run() is the single place that maps (engine, run id)
to a run row, raising LookupError when the run does not exist or
does not belong to that engine. Masscan/ZMap runs ARE scans rows
(scan_id is set to the run id so the existing scan linkage works);
the seven table engines link by the IPs the run touched
(_engine_device_ips) and by (source == engine, host) for findings —
the runners store no per-run id on findings, so the scope note says
so honestly. Engine results render in the shared "engine_results"
section (PDF + CSV, same context), and discovered hostnames with no
device row are listed as discovered-not-in-inventory, never dropped
and never invented as devices.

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
from datetime import datetime, timedelta

from sqlalchemy import func
from sqlalchemy.orm import Session

from ..config import get_settings
from ..engines import ALL_ENGINES, ENGINE_SPECS, SCAN_ENGINES
from ..models import (
    ArpEntry, ArpSource, ArpSyncRun, AssetClass, AuditLog, Device,
    DeviceHistory, Port, PostureHistory, Report, Scan, ScanStatus,
    VulnerabilityFinding,
    engine_result_model, engine_run_model,
)
from .branding import load_branding_for_report, pdf_logo_path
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
                "ports", "port-changes", "port_changes",
                "arp-inventory", "arp-changes", "arp-conflicts", "arp-sources",
                "syslog",
                # 1.30.5 NetFlow traffic analysis (netflow-brief.md §5.3):
                # whole-network scope — top talkers, apps, domains,
                # busiest hours, unidentified devices, IOC flow matches.
                "traffic",
                # 1.27.0 Deep Discovery (brief §7): topology, device-detail,
                # change, correlation, firewall-rules, firewall-nat,
                # firewall-security. PDF + CSV only, same tiers/branding.
                "topology", "device-detail", "change", "correlation",
                "firewall-rules", "firewall-nat", "firewall-security",
                # 1.28.0 authenticated deep scan: patch tracking.
                "patch",
                # 1.29.0 Config drift.
                "config_drift",
                # 1.30.11 Master Scan (brief §7.1): the combined
                # master report — one section per stage + funnel.
                "master"}
# Deep Discovery report types (1.27.0, brief §7).
DISCOVERY_TYPES = {"topology", "device-detail", "change", "correlation",
                   "firewall-rules", "firewall-nat", "firewall-security"}
# ARP report types (1.16.0, arp-reports-brief.md): one slug per genuinely
# different report. They share the reports machinery (creation,
# scheduling, PDF/CSV, tiers) and add a dual RBAC gate (reports key AND
# arpsync.view) enforced in the API, not here.
ARP_TYPES = {"arp-inventory", "arp-changes", "arp-conflicts", "arp-sources"}
# 1.28.0 patch tracking (authenticated deep scan, brief §9): one
# slug. Shares the reports machinery (creation, scheduling, PDF/CSV,
# tiers) and adds a dual RBAC gate (reports key AND patch.view)
# enforced in the API, not here.
PATCH_TYPES = {"patch"}
# 1.29.0 Config drift: one slug. Same machinery, dual RBAC gate
# (reports key AND config_drift.view) enforced in the API, not here.
DRIFT_TYPES = {"config_drift"}
# ARP group-by / sort-by options (brief §4.4). Anything outside these
# falls back to the per-type default in load_report_options.
ARP_GROUP_BY = {
    "arp-inventory": ("source", "interface", "vendor"),
    "arp-changes": ("day", "source"),
    "arp-conflicts": ("source",),
    "arp-sources": (),
}
ARP_SORT_BY = {
    "arp-inventory": ("ip", "first_seen", "vendor"),
    "arp-changes": ("seen_at", "ip"),
    "arp-conflicts": ("first_seen",),
    "arp-sources": ("last_sync", "name"),
}
ARP_GROUP_BY_DEFAULT = {"arp-inventory": "source", "arp-changes": "day",
                        "arp-conflicts": "source", "arp-sources": ""}
ARP_SORT_BY_DEFAULT = {"arp-inventory": "ip", "arp-changes": "seen_at",
                       "arp-conflicts": "first_seen", "arp-sources": "last_sync"}
ALL_SECTIONS = ("summary", "devices", "ports", "services", "vulnerabilities",
                "port_changes", "recommendations", "risks", "changes", "trends",
                "engine_results",
                "arp_entries", "arp_changes", "arp_conflicts", "arp_sources",
                "arp_vendors",
                # Syslog ingest (1.18.0): the syslog report's own
                # sections, plus "log_ingest" — the executive tier's
                # "Log ingest" summary section (§10.2).
                "syslog_summary", "syslog_talkers", "syslog_alerts",
                "syslog_reviews", "log_ingest",
                # Report charts (1.17.16, report-charts-brief.md): predefined
                # charts, toggleable as sections. chart_stages is specified
                # for Master Scan and NOT added here — the master report
                # type does not exist yet.
                "chart_severity", "chart_posture", "chart_services",
                "chart_outcome", "chart_os", "chart_class", "chart_cvss",
                "chart_source", "chart_hosts", "chart_ports", "chart_changes",
                "chart_trend", "chart_vendors", "chart_interfaces",
                "chart_arp_changes", "chart_arp_sources",
                "chart_arp_change_sources", "chart_conflicts", "chart_age",
                # 1.27.0 Deep Discovery (brief §7).
                "topology_summary", "topology_neighbours", "device_detail",
                "discovery_changes", "correlation_conflicts",
                "firewall_rules", "firewall_nat", "firewall_security",
                # 1.28.0 patch tracking.
                "patch_summary", "patch_devices", "patch_unknown", "patch_cves",
                # 1.29.0 Config drift.
                "config_drift_summary", "config_drift_devices",
                # 1.30.1 D7 (executive roll-up): the flow summary
                # section — counts + top talkers only, no per-record
                # detail. Rendered only on the executive roll-up.
                "flow_summary",
                # 1.30.5 NetFlow traffic analysis: the Traffic
                # report's own sections (whole-network scope).
                "traffic_summary", "traffic_talkers", "traffic_apps",
                "traffic_domains", "traffic_unidentified", "traffic_ioc",
                "chart_runs",
                # 1.30.11 Master Scan: the funnel summary (one line
                # per stage, reconciling exactly with the stage
                # counts) and the per-stage table.
                "master_funnel", "master_stages",
                # 1.32.0 NetExec: executive counts block only
                # (guest/blank, weak-password, signing-off counts —
                # never a username or credential).
                "netexec_summary",
                # 1.33.0 BloodHound: executive counts block only
                # (paths/DCSync/Kerberoastable counts — never an
                # account name or a path, brief §6).
                "bloodhound_summary",
                # 1.34.0 Traceroute: executive counts block only
                # (runs/reached/public-destination counts — never a
                # hop IP or a destination name, brief §10).
                "traceroute_summary",
                # 1.35.0 NetBox write-back: executive counts only
                # (runs/applied/unresolved/links — no IPs or names).
                "netbox_writeback_summary",
                # RADIUS server (1.37.0): counts only.
                "radius_server_summary",
                # TACACS+ server (1.38.0): counts only.
                "tacacs_server_summary")
CHART_KEYS = tuple(k for k in ALL_SECTIONS if k.startswith("chart_"))
# Plain-words caption title per chart (brief §2 "What it shows").
CHART_TITLES = {
    "chart_severity": "Findings by severity",
    "chart_posture": "Posture score over time",
    "chart_services": "Top services",
    "chart_outcome": "Scan outcome",
    "chart_os": "Devices by operating system",
    "chart_class": "Devices by asset class",
    "chart_cvss": "Findings by CVSS band",
    "chart_source": "Findings by source",
    "chart_hosts": "Top hosts by findings",
    "chart_ports": "Top open ports",
    "chart_changes": "Ports opened vs closed",
    "chart_trend": "Port changes per day",
    "chart_vendors": "Top vendors",
    "chart_interfaces": "ARP entries per interface",
    "chart_arp_changes": "ARP changes per day",
    "chart_arp_sources": "ARP entries per source",
    "chart_arp_change_sources": "ARP changes per source",
    "chart_conflicts": "Conflicts per source",
    "chart_age": "Conflicts by age",
    "chart_runs": "Sync runs per source",
}
# Empty-state sentences (brief §7, verbatim). A chart with no data
# renders its sentence in the PDF, on screen, and as the CSV block's
# single row — never an empty axis, never invented data.
CHART_EMPTY = {
    "chart_severity": "No findings in this report.",
    "chart_cvss": "No findings in this report.",
    "chart_source": "No findings in this report.",
    "chart_hosts": "No findings in this report.",
    "chart_posture": ("No posture scores recorded in this period — scores "
                      "are recorded when a scan completes."),
    "chart_outcome": "No scans in this report.",
    "chart_os": "No devices in this report.",
    "chart_class": "No devices in this report.",
    "chart_services": "No open ports in this report.",
    "chart_ports": "No open ports in this report.",
    "chart_changes": "No port changes in this scope.",
    "chart_trend": "No port changes in this scope.",
    "chart_vendors": "No ARP entries in this report.",
    "chart_arp_sources": "No ARP entries in this report.",
    "chart_interfaces": "No ARP entries in this report.",
    "chart_arp_changes": "No ARP changes in this period.",
    "chart_arp_change_sources": "No ARP changes in this period.",
    "chart_conflicts": "No conflicts — nothing needs a decision.",
    "chart_age": "No conflicts — nothing needs a decision.",
    "chart_runs": "No ARP sources in this report.",
}
CHART_POSTURE_ONE_POINT = ("Only one posture score in this period — "
                           "a trend needs at least two.")
# Colours (brief §4.3, D11): severity charts use SEVERITY_HEX (the same
# hex values as frontend/src/components/Findings.tsx); single-series bars
# use the branding accent; multi-category bars use this fixed 10-colour
# palette, assigned in data order.
SEVERITY_HEX = {"critical": "#dc2626", "high": "#ea580c", "medium": "#d97706",
                "low": "#0284c7", "info": "#64748b"}
CHART_CATEGORICAL = ["#1f2937", "#2563eb", "#0891b2", "#059669", "#d97706",
                     "#dc2626", "#7c3aed", "#db2777", "#65a30d", "#0284c7"]
# Executive-allowed chart keys per type, in render order (brief §4.2).
# A chart is executive-legal only if every value on it is tier-legal —
# counts, band labels, vendor names, OS names, service names. Port
# numbers, hostnames and CVE ids are never executive-legal, so
# chart_ports / chart_hosts / chart_cvss are senior/junior only. Every
# type has at most 2 (the executive cap, enforced again in
# _resolve_sections with [:2]).
_EXEC_CHARTS = {
    "inventory": ["chart_os"],
    "scan": ["chart_severity", "chart_posture"],
    "vulnerability": ["chart_severity"],
    "executive": ["chart_severity", "chart_posture"],
    "ports": ["chart_services"],
    "port-changes": ["chart_changes"],
    "arp-inventory": ["chart_vendors"],
    "arp-changes": ["chart_arp_changes"],
    "arp-conflicts": [],
    "arp-sources": [],
    # 1.18.0 syslog ingest: the executive tier carries the log_ingest
    # section (a summary, not charts) — no executive charts.
    "syslog": [],
    # 1.27.0 Deep Discovery: none of the seven new types has a chart
    # section (their sections are detail tables, dropped for the
    # executive tier), so no executive charts — the entries exist so
    # every _TYPE_SECTIONS key has an _EXEC_CHARTS entry.
    "topology": [],
    "device-detail": [],
    "change": [],
    "correlation": [],
    "firewall-rules": [],
    "firewall-nat": [],
    "firewall-security": [],
    # 1.28.0 patch tracking: the executive tier carries counts +
    # sentences only (no charts — the state counts are the summary).
    "patch": [],
    # 1.29.0 Config drift: executive carries counts only.
    "config_drift": [],
    # 1.30.5 NetFlow: the executive tier carries the one-line traffic
    # summary (inside the summary section), no charts.
    "traffic": [],
    # 1.30.11 Master Scan: executive tier carries the funnel summary
    # only, no charts.
    "master": [],
}
# Default sections per type (tier senior/junior). Executive tier always
# uses the executive set, whatever the type — it is a summary tier.
# "engine_results" is in the inventory/scan/vulnerability defaults so
# an engine-scoped report shows its run's results without the caller
# having to tick it; the PDF/CSV renderers only emit the section when
# the report actually has an engine scope, so non-engine reports are
# byte-identical to before.
_TYPE_SECTIONS = {
    "inventory": ["summary", "devices", "engine_results", "ports", "services",
                  "chart_os", "chart_class", "chart_services"],
    "scan": ["summary", "devices", "ports", "services", "vulnerabilities",
             "engine_results", "port_changes", "recommendations",
             "chart_severity", "chart_posture", "chart_services",
             "chart_outcome"],
    "vulnerability": ["summary", "vulnerabilities", "engine_results",
                      "recommendations", "chart_severity", "chart_cvss",
                      "chart_source", "chart_hosts"],
    "executive": ["summary", "risks", "changes", "recommendations",
                  "chart_severity", "chart_posture", "chart_changes"],
    "ports": ["summary", "ports", "services",
              "chart_services", "chart_ports", "chart_os"],
    "port-changes": ["summary", "port_changes", "recommendations",
                     "chart_changes", "chart_trend"],
    "arp-inventory": ["summary", "arp_entries", "arp_vendors",
                      "recommendations", "chart_vendors", "chart_arp_sources",
                      "chart_interfaces"],
    "arp-changes": ["summary", "arp_changes", "recommendations",
                    "chart_arp_changes", "chart_arp_change_sources"],
    "arp-conflicts": ["summary", "arp_conflicts", "recommendations",
                      "chart_conflicts", "chart_age"],
    "arp-sources": ["summary", "arp_sources", "recommendations",
                    "chart_arp_sources", "chart_runs"],
    # Syslog ingest (1.18.0, §10.1): summary, top talkers, rule hits,
    # alerts in range, reviews pending. PDF/CSV only.
    "syslog": ["syslog_summary", "syslog_talkers", "syslog_alerts",
               "syslog_reviews"],
    # 1.30.5 NetFlow traffic analysis (brief §7): summary, top
    # talkers, top apps, top domains, unidentified devices, IOC
    # flow matches. Whole-network scope. PDF/CSV only.
    "traffic": ["traffic_summary", "traffic_talkers", "traffic_apps",
                "traffic_domains", "traffic_unidentified", "traffic_ioc"],
    # 1.27.0 Deep Discovery (brief §7): senior defaults. The executive
    # tier drops the detail sections in _resolve_sections, so an
    # executive firewall-security report carries counts only, never
    # rule contents — by design, like CVE IDs.
    "topology": ["summary", "devices", "ports", "engine_results",
                 "topology_summary", "topology_neighbours"],
    "device-detail": ["summary", "devices", "ports", "services",
                      "vulnerabilities", "changes", "device_detail"],
    "change": ["summary", "changes", "discovery_changes",
               "recommendations"],
    "correlation": ["summary", "devices", "changes", "recommendations",
                    "correlation_conflicts"],
    "firewall-rules": ["summary", "devices", "vulnerabilities",
                       "recommendations", "firewall_rules"],
    "firewall-nat": ["summary", "devices", "recommendations",
                     "firewall_nat"],
    "firewall-security": ["summary", "recommendations", "firewall_security"],
    # 1.28.0 patch tracking (brief §9): summary, per-device rows,
    # not-covered/unknown, per-CVE appendix. Executive tier drops
    # the detail sections in _resolve_sections (counts + sentences
    # only — zero IPs, zero version strings, zero CVE ids).
    "patch": ["summary", "patch_devices", "patch_unknown", "patch_cves",
              "recommendations"],
    # 1.29.0 Config drift (brief §11): summary, per-finding rows.
    # Executive tier drops the detail section in _resolve_sections
    # (counts + sentences only — zero IPs, zero config text).
    "config_drift": ["summary", "config_drift_devices", "recommendations"],
    # 1.30.11 Master Scan (brief §7.1): the funnel summary opens the
    # report, then one section per stage in execution order, then
    # the shared devices/ports/services/vulnerabilities tables
    # (scoped to the run's stages) + recommendations. The executive
    # tier drops the detail sections in _resolve_sections — the
    # funnel lines ride in the summary block, so an executive
    # master report is funnel + top risks + what to do next, no
    # raw ports/CVEs.
    "master": ["summary", "master_funnel", "master_stages", "devices",
               "ports", "services", "vulnerabilities", "recommendations"],
}
_EXEC_SECTIONS = ["summary", "risks", "changes", "recommendations",
                  # 1.18.0: the executive "Log ingest" section (§10.2) —
                  # top 5 external talkers, alert count, owned/external
                  # split, busiest source. A summary, not the full
                  # top-20 table (that lives in the syslog report type).
                  "log_ingest",
                  # 1.30.1 D7 (Mo 2026-12-05 ~09:15: "roll up"): the
                  # executive report rolls up ALL engines in one place.
                  # Each new section is a compact counts block only —
                  # no IPs, no version strings, no CVE ids, no config
                  # text — reusing the existing per-engine summary
                  # builders (patch counts, drift counts, flow counts).
                  # "config_drift_summary" and "patch_summary" already
                  # existed in ALL_SECTIONS (unused until now);
                  # "flow_summary" is new. The syslog leg is the
                  # existing "log_ingest" section above.
                  "config_drift_summary", "patch_summary", "flow_summary",
                  "netexec_summary", "bloodhound_summary",
                  "traceroute_summary", "netbox_writeback_summary",
                  "radius_server_summary",
                  "tacacs_server_summary"]
# 1.30.1 D7 (Mo 2026-12-05 ~09:15: "roll up"): the three roll-up
# sections above belong to the EXECUTIVE report type only. They are
# listed in _EXEC_SECTIONS so the executive-type checks (charts test,
# deep-discovery "not in _EXEC_SECTIONS" guards) see the full set,
# but _resolve_sections strips them for every other report type —
# their renderers only run when ctx["exec_rollup"] is set, which
# happens for report_type == "executive" at the executive tier only,
# so any other type would carry dead sections in its list. The
# per-engine report types keep their own executive tiers unchanged.
# 1.29.0 Config drift — DECIDED, not omitted silently: NO drift
# section was added to the executive report type (drift already had
# its own report type with an executive tier, like patch). REVERSED
# 2026-12-05 ~09:15 by Mo's D7 answer ("roll up"): the executive
# report now rolls up drift + patch + syslog + flow (see
# _EXEC_SECTIONS above and _exec_rollup). The per-engine report types
# keep their own executive tiers unchanged.
_EXEC_ROLLUP_SECTIONS = ["config_drift_summary", "patch_summary",
                         "flow_summary", "netexec_summary",
                         "bloodhound_summary", "traceroute_summary",
                         "netbox_writeback_summary",
                         "radius_server_summary",
                         "tacacs_server_summary"]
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
    # Engine scope (1.10.1): engine slug + run id (both None for a
    # non-engine report). Kept in the sidecar alongside the Report
    # row's own engine columns so the Celery worker — which only ever
    # sees the report id — reads the same scope the caller asked for.
    "engine": None,
    "engine_run_id": None,
    # ARP scope (1.16.0, arp-reports-brief.md §5.3): all optional;
    # every one changes the generated output. arp_source_ids None =
    # all enabled sources; arp_stale_days is the stale threshold in
    # days (default 7). These MUST be here — the sidecar writer and
    # loader only keep keys listed in this dict, so without them a
    # filtered ARP report silently generated unfiltered (the same
    # failure mode the asset_class/tag comment above warns about).
    "arp_source_ids": None,
    "arp_interface": None,
    "arp_stale_days": 7,
    "arp_no_mac_only": False,
    "arp_unknown_vendor_only": False,
    "arp_group_by": None,
    "arp_sort_by": None,
    # Syslog ingest scope (1.18.0, §10.1): None = all sources. These
    # MUST be here — the sidecar writer and loader only keep keys
    # listed in this dict, so without them a filtered syslog report
    # silently generated unfiltered (the A10 lesson). The range reuses
    # the existing date_from / date_to keys.
    "syslog_source_ids": None,
    # Branding template (1.26.0): the template this report was
    # generated with (None = the Default). Kept in the sidecar so the
    # Celery worker — which only ever sees the report id — reads the
    # same template the caller picked.
    "template_id": None,
    # Deep Discovery scope (1.27.0, brief §7): view (l2|l3|combined,
    # topology reports), vlan (VLAN filter), change_type (change
    # reports), conflict_type (correlation reports), firewall_id
    # (firewall reports). These MUST be here — the sidecar writer and
    # loader only keep keys listed in this dict.
    "view": None,
    "vlan": None,
    "change_type": None,
    "conflict_type": None,
    "firewall_id": None,
    # Master Scan scope (1.30.11, brief §7.1): the master run this
    # report covers. MUST be here — without it the sidecar writer
    # silently drops the option (the A10 lesson) and the report
    # generates unscoped.
    "master_run_id": None,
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
    if opts.get("scope") not in ("all", "scan", "device", "engine", "syslog"):
        opts["scope"] = "all"
    # Engine scope: the sidecar wins when it has one; the Report row's
    # own columns are the fallback (same pattern as scan_id below) —
    # a report created before the sidecar existed, or whose sidecar
    # was lost, still resolves its engine run from the row.
    if not opts.get("engine") and getattr(report, "engine", None):
        opts["engine"] = getattr(report, "engine")
    if not opts.get("engine_run_id") and getattr(report, "engine_run_id", None):
        opts["engine_run_id"] = str(getattr(report, "engine_run_id"))
    if opts.get("engine") and opts.get("engine") not in ALL_ENGINES:
        opts["engine"] = None
        opts["engine_run_id"] = None
    if opts.get("engine") and not opts.get("engine_run_id"):
        opts["engine"] = None
    if opts.get("engine"):
        opts["scope"] = "engine"
    # The Report row itself is the authority for scan_id when no
    # sidecar (or an old sidecar) says otherwise.
    if not opts.get("scan_id") and getattr(report, "scan_id", None):
        opts["scan_id"] = str(report.scan_id)
    # Master Scan scope (1.30.11): the Report row's master_run_id is
    # the fallback, same pattern as scan_id above.
    if not opts.get("master_run_id") and getattr(report, "master_run_id", None):
        opts["master_run_id"] = str(getattr(report, "master_run_id"))
    if opts.get("master_run_id") is not None:
        try:
            uuid.UUID(str(opts["master_run_id"]))
        except (ValueError, AttributeError, TypeError):
            opts["master_run_id"] = None
    # ARP options (1.16.0, brief §5.3): unknown values fall back to
    # the defaults, never fail the report. A sidecar written before
    # this feature (or a corrupt one) generates with the defaults.
    src_ids = opts.get("arp_source_ids")
    if src_ids is None:
        pass
    elif isinstance(src_ids, list):
        clean_ids = []
        for v in src_ids:
            try:
                clean_ids.append(str(uuid.UUID(str(v))))
            except (ValueError, AttributeError, TypeError):
                continue
        opts["arp_source_ids"] = clean_ids or None
    else:
        opts["arp_source_ids"] = None
    iface = opts.get("arp_interface")
    opts["arp_interface"] = str(iface).strip() or None if iface is not None else None
    try:
        stale = int(opts.get("arp_stale_days"))
    except (TypeError, ValueError):
        stale = 7
    opts["arp_stale_days"] = max(1, min(365, stale))
    opts["arp_no_mac_only"] = bool(opts.get("arp_no_mac_only"))
    opts["arp_unknown_vendor_only"] = bool(opts.get("arp_unknown_vendor_only"))
    rt = normalise_report_type(getattr(report, "report_type", None))
    for key, defaults in (("arp_group_by", ARP_GROUP_BY_DEFAULT),
                          ("arp_sort_by", ARP_SORT_BY_DEFAULT)):
        allowed = (ARP_GROUP_BY if key == "arp_group_by" else ARP_SORT_BY).get(rt, ())
        val = opts.get(key)
        opts[key] = val if isinstance(val, str) and val in allowed else defaults.get(rt, "")
    return opts


def normalise_report_type(report_type: str | None) -> str:
    rt = (report_type or "scan_summary").lower().replace("_", "-")
    if rt == "scan-summary":
        return "scan"
    if rt == "port-changes":
        return "port-changes"
    if rt in ARP_TYPES:
        return rt
    return (report_type or "scan_summary").lower()


def _is_arp_type(report_type: str | None) -> bool:
    """True for the four ARP report slugs (after normalisation)."""
    return normalise_report_type(report_type) in ARP_TYPES


def _is_patch_type(report_type: str | None) -> bool:
    """True for the patch report slug (after normalisation)."""
    return normalise_report_type(report_type) in PATCH_TYPES


def _is_drift_type(report_type: str | None) -> bool:
    """True for the config-drift report slug (after normalisation)."""
    return normalise_report_type(report_type) in DRIFT_TYPES


def _resolve_sections(report_type: str, tier: str, requested) -> list[str]:
    """Which sections appear, in order. None = the defaults for this
    type+tier. An explicit list is honoured, except the executive tier
    never renders raw detail sections (devices/ports/vulnerabilities)
    — those are dropped, which is what makes executive reports fit
    their 1–2 page budget and contain no raw ports/CVEs."""
    if tier == "executive":
        # Report charts (1.17.16, brief §4.2): the executive base is the
        # four executive sections PLUS this type's executive-allowed
        # chart keys (at most 2). A chart key the tier forbids is dropped
        # by the requested-list filter below, exactly as devices/ports/
        # vulnerabilities are.
        # 1.30.1 D7: the roll-up sections belong to the executive
        # report type only — every other type's executive tier keeps
        # its pre-D7 sections (their roll-up renderers never run:
        # ctx["exec_rollup"] is set for report_type == "executive"
        # only, so the sections would be dead entries in the list).
        exec_sections = list(_EXEC_SECTIONS)
        if report_type != "executive":
            exec_sections = [s for s in exec_sections
                             if s not in _EXEC_ROLLUP_SECTIONS]
        exec_charts = _EXEC_CHARTS.get(report_type, [])[:2]
        allowed = set(exec_sections) | set(exec_charts)
        base = exec_sections + list(exec_charts)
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


def _is_ip(value: str) -> bool:
    import ipaddress

    try:
        ipaddress.ip_address(str(value).strip())
        return True
    except ValueError:
        return False


def _host_from_target(target: str) -> str:
    """The hostname/IP a run targeted, from its stored target string
    (a URL for the web engines, a bare host/IP for SNMP, a domain for
    the OSINT engines)."""
    from urllib.parse import urlparse

    t = (target or "").strip()
    if "://" in t:
        return urlparse(t).hostname or t
    return t.split("/")[0].split(":")[0] or t


def resolve_engine_run(db: Session, engine: str, run_id) -> dict:
    """Resolve one engine run, or raise LookupError (the API maps it
    to 404; generation maps it to a failed report, never to another
    run's data). For masscan/zmap the run IS the scans-table row and
    its scan_type must match the engine slug — a masscan id passed
    as a zmap run is a 404, not a masscan report. For the seven table
    engines the run row lives in that engine's own run table.

    Returns {engine, label, run, target, status, results_count,
    progress_note, started_at, ended_at, created_at, scan} where
    `scan` is the Scan row for the scan-engines and None otherwise.
    """
    if engine not in ALL_ENGINES:
        raise LookupError(f"unknown engine: {engine!r}")
    spec = ENGINE_SPECS[engine]
    # 1.18.0: syslog_ingest is kind "ingest" — a collector, not a
    # runner. It has no runs table, so an engine-scoped report for
    # it is a 404, never a KeyError 500 from engine_run_model.
    if spec.get("kind") == "ingest":
        raise LookupError(f"{engine} has no runs (it collects logs, it does not run scans)")
    try:
        rid = uuid.UUID(str(run_id))
    except (ValueError, AttributeError, TypeError):
        raise LookupError(f"invalid engine run id: {run_id!r}")
    if engine in SCAN_ENGINES:
        scan = db.query(Scan).filter(Scan.id == rid).first()
        if scan is None or scan.scan_type != engine:
            raise LookupError(
                f"no {engine} run with id {rid} (no scan of that type)")
        return {"engine": engine, "label": spec["label"], "run": scan,
                "target": ", ".join(scan.targets or []) or str(scan.id),
                "status": str(scan.status.value if hasattr(scan.status, "value") else scan.status),
                "results_count": int(getattr(scan, "ports_found", 0) or 0),
                "progress_note": getattr(scan, "progress_note", None),
                "started_at": getattr(scan, "start_time", None),
                "ended_at": getattr(scan, "end_time", None),
                "created_at": getattr(scan, "created_at", None),
                "scan": scan}
    model = engine_run_model(engine)
    run = db.query(model).filter(model.id == rid).first()
    if run is None:
        raise LookupError(f"no {engine} run with id {rid}")
    return {"engine": engine, "label": spec["label"], "run": run,
            "target": run.target,
            "status": str(run.status),
            "results_count": int(getattr(run, "results_count", 0) or 0),
            "progress_note": getattr(run, "progress_note", None),
            "started_at": getattr(run, "started_at", None),
            "ended_at": getattr(run, "ended_at", None),
            "created_at": getattr(run, "created_at", None),
            "scan": None}


def engine_results(db: Session, engine: str, run_id) -> list[dict]:
    """The stored result rows for one table-engine run, in a stable
    order. Scan-engines have no result table — their results are the
    devices/ports on the scan row, so this returns [] for them.
    Ingest engines (1.18.0 syslog_ingest) have no runs at all — []."""
    if engine in SCAN_ENGINES:
        return []
    from backend.app.engines import ENGINE_SPECS as _SPECS
    if _SPECS.get(engine, {}).get("kind") == "ingest":
        return []
    try:
        rid = uuid.UUID(str(run_id))
    except (ValueError, AttributeError, TypeError):
        return []
    model = engine_result_model(engine)
    rows = (db.query(model).filter(model.run_id == rid)
            .order_by(model.kind, model.value).all())
    out = [{"kind": r.kind, "value": r.value, "source": r.source or "",
            "extra": dict(r.extra or {}),
            "created_at": r.created_at.isoformat() if r.created_at else ""}
           for r in rows]
    if engine == "traceroute":
        # 1.34.0: hops are a path — TTL order, not kind/value order
        # (which would scramble the route by responder IP). Rows
        # without a numeric ttl keep their relative order at the end.
        def _ttl(row):
            try:
                return (0, int((row["extra"] or {}).get("ttl")))
            except (TypeError, ValueError):
                return (1, 0)
        out.sort(key=_ttl)
    return out


def _engine_device_ips(engine: str, run_target: str, results: list[dict]) -> list[str]:
    """IPs this engine run is known to have touched — the device
    linkage for an engine-scoped report. Harvester/Amass: kind=ip
    rows + Amass extra.ips pairings. SNMP: community-hit hosts and
    walked hosts (extra.host). Web/content engines: the target host
    when it is an IP. Hostnames are NOT resolved here (no DNS at
    report time for linkage); the discovered-names table in the
    report lists them separately."""
    ips: set[str] = set()
    if engine == "traceroute":
        # 1.34.0: intermediate hops are other people's routers —
        # observed path evidence, never inventory linkage (brief
        # §8.2). Only the destination itself may link to a device.
        host = _host_from_target(run_target)
        return [host] if _is_ip(host) else []
    for r in results:
        v = str(r["value"] or "")
        if r["kind"] == "ip" and _is_ip(v):
            ips.add(v)
        for ip in (r.get("extra") or {}).get("ips") or []:
            if _is_ip(str(ip)):
                ips.add(str(ip))
        # massdns: the answer IPs live in extra.answers.
        for ip in (r.get("extra") or {}).get("answers") or []:
            if _is_ip(str(ip)):
                ips.add(str(ip))
        host = (r.get("extra") or {}).get("host")
        if host and _is_ip(str(host)):
            ips.add(str(host))
        if r["kind"] in ("community",) and _is_ip(v):
            ips.add(v)
        # 1.32.0 NetExec: host rows name the touched host.
        if engine == "netexec" and r["kind"] == "host" and _is_ip(v):
            ips.add(v)
    host = _host_from_target(run_target)
    if _is_ip(host):
        ips.add(host)
    return sorted(ips)


def engine_discovered(db: Session, engine: str, run_target: str,
                      results: list[dict]) -> list[dict]:
    """Discovered host/IP names for one run, each marked honestly
    against the inventory: in_inventory True only when a Device row
    exists for that IP, hostname, or one of the resolved IPs Amass /
    theHarvester recorded. A name with no device row is listed as
    discovered-but-not-in-inventory — never silently dropped, never
    invented as a device. Emails/URLs/paths are not devices and are
    not listed here (they appear in the engine-results table)."""
    out = []
    # massdns rows are names too: record-type rows (a/aaaa/cname/mx/
    # txt/ns) carry the queried name, and nxdomain/timeout rows are
    # names that resolved to nothing — both belong in the discovered
    # list (the 1.10.1 harvester/Amass rule: discovered-not-in-
    # inventory, never dropped or invented).
    if engine == "traceroute":
        # 1.34.0: hop responders are not discovered hosts (brief
        # §8.2) — the path table lists them; inventory does not.
        return []
    massdns_kinds = {"a", "aaaa", "cname", "mx", "txt", "ns",
                     "nxdomain", "timeout"}
    for r in results:
        if engine == "massdns":
            if r["kind"] not in massdns_kinds:
                continue
            value = r["value"]
            dev = db.query(Device).filter(Device.hostname == value).first()
            if dev is None:
                for ip in (r.get("extra") or {}).get("answers") or []:
                    dev = db.query(Device).filter(Device.ip == str(ip)).first()
                    if dev is not None:
                        break
            out.append({"kind": "host", "value": value,
                        "source": r["source"] or "",
                        "in_inventory": dev is not None,
                        "device_ip": dev.ip if dev is not None else "",
                        "device_hostname": (dev.hostname or "") if dev is not None else ""})
            continue
        if r["kind"] not in ("host", "ip"):
            continue
        value = r["value"]
        device_ip = None
        dev = None
        if _is_ip(value):
            dev = db.query(Device).filter(Device.ip == value).first()
        else:
            dev = db.query(Device).filter(Device.hostname == value).first()
            if dev is None:
                for ip in (r.get("extra") or {}).get("ips") or []:
                    dev = db.query(Device).filter(Device.ip == str(ip)).first()
                    if dev is not None:
                        break
        if dev is not None:
            device_ip = dev.ip
        out.append({"kind": r["kind"], "value": value,
                    "source": r["source"] or "",
                    "in_inventory": dev is not None,
                    "device_ip": device_ip or "",
                    "device_hostname": (dev.hostname or "") if dev is not None else ""})
    return out


def _engine_finding_hosts(engine: str, run_target: str, results: list[dict]) -> list[str]:
    """Hosts whose VulnerabilityFinding rows belong to this run, as
    far as the stored data allows. Engine findings DO carry a run id
    since Alembic 0048 (store_findings_for_engine fills
    engine_run_id), but the single-engine report path keeps the
    host attribution so findings written before 0048 still appear:
    attribution is by (source == engine) AND (host in this set):
    the target host as typed, its resolved IPs (best-effort, via
    MosNIC's own resolver), and any IP the run's own results name.
    Two runs of the same engine against the same host therefore
    share findings — the report's scope note says so, rather than
    pretending per-run attribution the data cannot support. Master
    reports (1.30.11) use the exact engine_run_id instead — see
    _finding_rows."""
    hosts: set[str] = set()
    if engine == "traceroute":
        # 1.34.0: traceroute is diagnostic — it writes no findings
        # and has no CVSS (brief §5.4). _finding_rows short-circuits
        # on the slug so an empty host set never widens to all rows.
        return []
    if engine == "netexec":
        # host_list target: every named host (comma/space separated).
        import re as _re
        for tok in _re.split(r"[\s,;]+", run_target or ""):
            if tok.strip():
                hosts.add(tok.strip())
    host = _host_from_target(run_target)
    if engine == "prowler":
        # Prowler findings are stored with host = "provider:account"
        # (the run target) — _host_from_target would strip it to the
        # bare provider, so add the full target.
        hosts.add(run_target)
    if host:
        hosts.add(host)
        if not _is_ip(host):
            try:
                from .scope import default_resolver, dns_config_for_scope, load_scope
                cfg = dns_config_for_scope(load_scope(None))
                for ip in default_resolver(host, cfg) or []:
                    hosts.add(str(ip))
            except Exception:
                pass
    for r in results:
        v = str(r["value"] or "")
        if _is_ip(v):
            hosts.add(v)
        host_extra = (r.get("extra") or {}).get("host")
        if host_extra and _is_ip(str(host_extra)):
            hosts.add(str(host_extra))
    return sorted(hosts)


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

    Hostname targets are matched via the scan's stored
    `expanded_targets` (the IPs the typed names resolved to at
    create/run time) — the raw targets alone can never match a
    device IP, so a masscan/ZMap run by hostname would otherwise
    link to nothing and its ports report would come out empty
    (found live 2026-11-29: masscan run ab475584 on example.com
    found 1 host / 1 port, device 208.91.197.27 exists with open
    ports, but the report said "no devices linked to this scan").

    Returns (ips, method) where method names the evidence used, so the
    report can say what its scope is instead of pretending certainty.
    """
    xml_ips = _ips_from_scan_xml(getattr(scan, "xml_output", None))
    if xml_ips:
        return sorted(set(xml_ips)), "hosts recorded in this scan's nmap XML"
    start = getattr(scan, "start_time", None) or getattr(scan, "created_at", None)
    end = getattr(scan, "end_time", None)
    devices = db.query(Device).all()
    match_targets = list(scan.targets or []) + list(
        getattr(scan, "expanded_targets", None) or [])
    in_targets = [d for d in devices if _ip_in_targets(d.ip, match_targets)]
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


def _rows(db: Session, report: Report, options: dict, scan=None,
          engine_info: dict | None = None,
          master_info: dict | None = None) -> list[dict]:
    """Device/port rows, scoped by report type + options.

    * inventory / executive / ports: all devices (or the scope below).
    * scan: ONLY the devices linked to that scan (see
      scan_device_linkage); with no scan_id, all devices + a scope note
      saying so.
    * scope "device": the single device. Date range: devices whose
      last_seen falls inside it.
    * scope "engine": masscan/zmap behave like a scan scope (the
      scan row IS the run — see scan_device_linkage; masscan/ZMap
      scans have no nmap XML, so linkage falls back to devices in
      the scan's targets seen during the scan window, which
      _upsert_results refreshes at run time). Table engines link by
      the IPs the run is known to have touched
      (_engine_device_ips); discovered hostnames with no device row
      are NOT devices and are listed separately in the report's
      engine-results section, never invented here.
    * master (1.30.11): ONLY the devices whose IP is in the master
      run's stage targets (expanded targets + rule-passed IPs).
    """
    q = db.query(Device)
    scope_note = "All devices in the inventory."
    if master_info is not None:
        ips = master_info.get("device_ips") or []
        scope_note = (f"Devices from master scan {master_info['run_id']} — "
                      f"{len(ips)} device IP(s) in scope.")
        q = q.filter(Device.ip.in_(ips)) if ips else q.filter(Device.ip.in_([]))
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
    elif engine_info is not None:
        if scan is not None:
            # Scan-engine (masscan/zmap): same linkage as a scan scope.
            ips, method = scan_device_linkage(db, scan)
            scope_note = (f"Devices from {engine_info['label']} run "
                          f"{engine_info['run'].id} — {method}.")
            q = q.filter(Device.ip.in_(ips)) if ips else q.filter(Device.ip.in_([]))
        else:
            ips = engine_info.get("device_ips") or []
            scope_note = (f"Devices linked to {engine_info['label']} run "
                          f"{engine_info['run'].id} ({engine_info['target']}) — "
                          f"{len(ips)} device(s) in the inventory by IP; "
                          f"discovered names with no device record are listed "
                          f"separately as discovered, not as devices.")
            q = q.filter(Device.ip.in_(ips)) if ips else q.filter(Device.ip.in_([]))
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
                   allow_fetch: bool = True, engine_info: dict | None = None,
                   master_info: dict | None = None) -> list[dict]:
    """Findings in scope, ordered by severity then host. Scoped to the
    report's scan when set, to one device when scope=device, and to the
    date range when given. Findings below min_severity are excluded.
    Returns [] — never raises — when the vulnerability_findings table
    has no rows or does not exist in this environment.

    Engine scope: findings are attributed by (source == engine) AND
    host in the run's hosts (see _engine_finding_hosts) — the runners
    store no per-run id on findings, so this is the honest
    attribution the data supports, and the scope note says so.
    Engines with no finding rows at all (ffuf writes none; harvester
    / Amass write none) simply return [] here and the report says
    so instead of inventing findings. Masscan/ZMap write no findings
    either — their scan_id filter below finds none, as it should.

    Master scope (1.30.11): findings are attributed EXACTLY — by
    engine_run_id (engine stages, written by
    store_findings_for_engine since 0048) or by scan_id (Nmap
    stages). Each row also carries its stage engine as "stage".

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
        if master_info is not None:
            from sqlalchemy import or_ as _or
            run_ids = [uuid.UUID(str(r)) for r in
                       (master_info.get("engine_run_ids") or [])]
            scan_ids = [uuid.UUID(str(s)) for s in
                        (master_info.get("scan_ids") or [])]
            clauses = []
            if run_ids:
                clauses.append(VulnerabilityFinding.engine_run_id.in_(run_ids))
            if scan_ids:
                clauses.append(VulnerabilityFinding.scan_id.in_(scan_ids))
            if clauses:
                q = q.filter(_or(*clauses))
            else:
                q = q.filter(VulnerabilityFinding.id.in_([]))
        elif engine_info is not None:
            if engine_info.get("scan") is not None:
                # Scan-engine: findings stamped with this scan's id
                # (none are written by masscan/zmap themselves, but a
                # later stage could stamp them — read what is there).
                q = q.filter(VulnerabilityFinding.scan_id == engine_info["scan"].id)
            elif engine_info["engine"] == "traceroute":
                # 1.34.0: no findings exist for a path diagnostic —
                # match none, never every traceroute-sourced row.
                q = q.filter(VulnerabilityFinding.id.in_([]))
            else:
                q = q.filter(VulnerabilityFinding.source == engine_info["engine"])
                hosts = engine_info.get("finding_hosts") or []
                if hosts:
                    q = q.filter(VulnerabilityFinding.host.in_(hosts))
        elif getattr(report, "scan_id", None):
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
    # Master scope (1.30.11): each finding names its stage engine
    # (engine_run_id -> stage, else scan_id -> stage) so the CSV
    # carries a `stage` column and the counts re-derive.
    stage_by_run: dict[str, str] = {}
    stage_by_scan: dict[str, str] = {}
    if master_info is not None:
        for s in (master_info.get("stages") or []):
            if s.get("run_id"):
                stage_by_run[str(s["run_id"])] = s["engine"]
            if s.get("scan_id"):
                stage_by_scan[str(s["scan_id"])] = s["engine"]
    for f in rows:
        row = {
            "template_id": f.template_id,
            "name": f.name,
            "severity": f.severity,
            "source": getattr(f, "source", None) or "nuclei",
            "full_mode": bool(getattr(f, "full_mode", False)),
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
            "stage": (stage_by_run.get(str(getattr(f, "engine_run_id", None) or ""))
                      or stage_by_scan.get(str(getattr(f, "scan_id", None) or ""))
                      or ""),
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


# --------------------------------------------------------------------------
# ARP reports (1.16.0, arp-reports-brief.md)
# --------------------------------------------------------------------------
# Every row an ARP report needs already exists (arp_sources,
# arp_sync_runs, arp_entries, devices, audit_logs) — no migration.
# One query function per type, each taking the same (db, options)
# shape, returning plain dicts the PDF + CSV renderers share so the
# two formats can never disagree. All queries are read-only.

ARP_KIND_LABELS = {"opnsense": "OPNsense", "cisco-ios": "Cisco IOS",
                   "cisco-asa": "Cisco ASA", "cisco-catalyst": "Cisco Catalyst",
                   "cisco-nxos": "Cisco NX-OS"}
# Exact empty-state wording (brief §7) — a report with no data still
# generates successfully and still carries its header lines, so the
# reader can tell *why* it is empty. No report ever invents data.
ARP_EMPTY_NO_SOURCES = (
    "No ARP sources configured — add one in System settings → ARP sources "
    "(superadmin only). No ARP data exists yet, so this report has nothing to list.")
ARP_EMPTY_NEVER_SYNCED = (
    "Sources are configured but none has synced yet — press Sync now on the "
    "ARP sync page. The last sync time for each source is listed below.")
ARP_EMPTY_ALL_MAC = "Every device in the inventory has a MAC."
ARP_EMPTY_NO_CONFLICTS = "No conflicts — nothing needs a decision."
ARP_EMPTY_NO_RESOLVED = "No conflicts were resolved in this period"
ARP_NO_MAC = "No MAC seen yet"
ARP_UNKNOWN_VENDOR = "Unknown vendor"
ARP_ORIGIN_UNKNOWN = "Origin not recorded"


def _arp_ip_key(ip: str):
    """Numeric sort key for an IP (v4/v6), falling back to the string
    so an unparseable value still sorts deterministically."""
    import ipaddress

    try:
        return (0, int(ipaddress.ip_address(str(ip).strip())))
    except ValueError:
        return (1, str(ip or ""))


def _arp_range(options: dict, report_type: str) -> tuple:
    """(date_from, date_to) datetimes for this ARP report. arp-changes
    and arp-conflicts default to the last 7 days when the caller gave
    no range (brief §4.2); arp-inventory / arp-sources take the given
    range or none — the range never filters their rows."""
    date_from = _parse_dt(options.get("date_from"))
    date_to = _parse_dt(options.get("date_to"))
    if report_type in ("arp-changes", "arp-conflicts") and date_from is None:
        date_from = datetime.utcnow() - timedelta(days=7)
    if date_to is None and date_from is not None:
        date_to = datetime.utcnow()
    return date_from, date_to


def _arp_sources_in_scope(db: Session, options: dict) -> list:
    """ArpSource rows in scope: the explicitly picked ids (a disabled
    source is included when explicitly picked), else all enabled
    sources, ordered by name. Unknown ids are ignored."""
    wanted = options.get("arp_source_ids")
    if wanted:
        rows = []
        for sid in wanted:
            try:
                src = db.query(ArpSource).filter(
                    ArpSource.id == uuid.UUID(str(sid))).first()
            except (ValueError, AttributeError, TypeError):
                continue
            if src is not None:
                rows.append(src)
        return sorted(rows, key=lambda s: s.name or "")
    return (db.query(ArpSource).filter(ArpSource.enabled == True)  # noqa: E712
            .order_by(ArpSource.name).all())


def _arp_device_ids(db: Session, options: dict) -> list | None:
    """Device ids for the asset-class / tag filter (names; combined =
    AND), or None for no filter. A bad class name is a report error
    (raised, not silently empty — the same rule as _rows)."""
    if not (options.get("asset_class") or options.get("tag")):
        return None
    from backend.app.services.classification import devices_matching
    try:
        return devices_matching(db, asset_class=options.get("asset_class"),
                                tag=options.get("tag"))
    except ValueError as e:
        raise ValueError(str(e))


def _arp_verification_lines(sources: list) -> list[str]:
    """Per-source live-vs-stub status (brief §2.5, D11): OPNsense is
    the live-verified path; every Cisco kind is stub-verified only —
    no live Cisco device exists on this network. The line goes in the
    report header so a printed copy cannot mistake stub data for
    live proof."""
    lines = []
    for s in sources:
        label = ARP_KIND_LABELS.get(s.kind, s.kind)
        if s.kind == "opnsense":
            lines.append(f"{s.name} ({label}): live-verified — OPNsense API")
        else:
            lines.append(
                f"{s.name} ({label}): stub-verified only — no live {label} "
                f"device on this network")
    return lines


def _arp_scope_note(options: dict, sources: list, date_from, date_to) -> str:
    """The scope line: every filter applied, so a filtered report
    cannot be mistaken for a full one (brief §4.2)."""
    parts = []
    if options.get("arp_source_ids"):
        parts.append("Sources: " + ", ".join(s.name for s in sources))
    else:
        parts.append("All enabled ARP sources")
    if options.get("arp_interface"):
        parts.append(f"Interface: {options['arp_interface']}")
    if options.get("asset_class"):
        parts.append(f"Asset class: {options['asset_class']}")
    if options.get("tag"):
        parts.append(f"Tag: {options['tag']}")
    if options.get("scope") == "device" and options.get("device_id"):
        parts.append("One device (scoped by device_id)")
    if date_from or date_to:
        parts.append("Date range: "
                     f"{date_from.date() if date_from else '…'} → "
                     f"{date_to.date() if date_to else '…'}")
    parts.append(f"Stale threshold: {options.get('arp_stale_days', 7)} days")
    if options.get("arp_no_mac_only"):
        parts.append("Devices without a MAC only")
    if options.get("arp_unknown_vendor_only"):
        parts.append("Unknown vendor only")
    return "; ".join(parts) + "."


def _arp_entry_rows(db: Session, options: dict, sources: list,
                    device_ids: list | None, stale_cutoff) -> list[dict]:
    """The census: one row per (IP, source) pair — never merged across
    sources, or the disagreement arp-conflicts exists to surface
    would be hidden (brief §5.2). The vendor lives on the device row
    (filled at merge time by the OUI lookup); an entry whose device
    has no vendor renders 'Unknown vendor'."""
    source_ids = [s.id for s in sources]
    names = {s.id: s.name for s in sources}
    q = db.query(ArpEntry)
    if source_ids:
        q = q.filter(ArpEntry.source_id.in_(source_ids))
    else:
        q = q.filter(ArpEntry.source_id.in_([]))
    if options.get("arp_interface"):
        q = q.filter(ArpEntry.interface == options["arp_interface"])
    if options.get("scope") == "device" and options.get("device_id"):
        try:
            dev = db.query(Device).filter(
                Device.id == uuid.UUID(str(options["device_id"]))).first()
            q = q.filter(ArpEntry.ip == dev.ip) if dev is not None \
                else q.filter(ArpEntry.ip == "")
        except (ValueError, AttributeError, TypeError):
            pass
    entries = q.all()
    devices = {d.ip: d for d in db.query(Device).all()}
    if device_ids is not None:
        keep_ips = {d.ip for d in db.query(Device).filter(
            Device.id.in_(device_ids)).all()} if device_ids else set()
        entries = [e for e in entries if e.ip in keep_ips]
    rows = []
    for e in entries:
        dev = devices.get(e.ip)
        vendor = (dev.mac_vendor or "") if dev is not None else ""
        if options.get("arp_unknown_vendor_only") and vendor:
            continue
        rows.append({
            "ip": e.ip, "mac": e.mac, "vendor": vendor or ARP_UNKNOWN_VENDOR,
            "source_id": str(e.source_id),
            "source_name": names.get(e.source_id, "Unknown source"),
            "interface": e.interface or "",
            "hostname": e.hostname or "",
            "first_seen": e.first_seen_at,
            "last_seen": e.last_seen_at,
            "conflict_status": e.conflict_status or "",
            "stale": bool(stale_cutoff and e.last_seen_at
                          and e.last_seen_at < stale_cutoff),
        })
    group_by = options.get("arp_group_by") or "source"
    sort_by = options.get("arp_sort_by") or "ip"

    def group_key(r):
        if group_by == "interface":
            return r["interface"] or "(no interface)"
        if group_by == "vendor":
            return r["vendor"]
        return r["source_name"]

    def sort_key(r):
        if sort_by == "first_seen":
            return (r["first_seen"] or datetime.min, _arp_ip_key(r["ip"]))
        if sort_by == "vendor":
            return (r["vendor"], _arp_ip_key(r["ip"]))
        return _arp_ip_key(r["ip"])

    rows.sort(key=lambda r: (group_key(r), sort_key(r)))
    return rows


def _arp_no_mac_devices(db: Session, options: dict,
                        device_ids: list | None) -> list[dict]:
    """Devices in the inventory with no MAC seen yet — never 'has no
    MAC', never a blank that could be read as 'checked and absent'."""
    q = db.query(Device).filter(Device.mac_address.is_(None))
    if device_ids is not None:
        q = q.filter(Device.id.in_(device_ids)) if device_ids \
            else q.filter(Device.id.in_([]))
    if options.get("scope") == "device" and options.get("device_id"):
        try:
            q = q.filter(Device.id == uuid.UUID(str(options["device_id"])))
        except (ValueError, AttributeError, TypeError):
            pass
    return [{"device_id": str(d.id), "ip": d.ip,
             "hostname": d.hostname or ""}
            for d in q.order_by(Device.ip).all()]


_ACCEPT_RE = re.compile(
    r"Accepted ARP MAC (\S+) for (\S+) \(stored MAC was (\S+)\)")
_KEEP_RE = re.compile(
    r"Kept stored MAC (\S+) for (\S+); ignored ARP MAC (\S+)")


def _parse_conflict_audit(row: AuditLog) -> dict | None:
    """One arp_conflict_resolved audit row -> a resolved-change dict.
    The entry row itself has no resolved timestamp, so the audit log
    IS the history (brief D5 — no resolved_at column was added).
    Returns None when the description does not match either format
    the resolver writes (an old or hand-written row is never guessed
    at — the caller keeps the raw description instead)."""
    desc = row.description or ""
    m = _ACCEPT_RE.search(desc)
    if m:
        new_mac, ip, old_mac = m.groups()
        return {"ip": ip, "old_mac": "" if old_mac == "None" else old_mac,
                "new_mac": new_mac, "decision": "accepted",
                "resolved_at": row.created_at, "description": desc}
    m = _KEEP_RE.search(desc)
    if m:
        old_mac, ip, new_mac = m.groups()
        return {"ip": ip, "old_mac": "" if old_mac == "None" else old_mac,
                "new_mac": new_mac, "decision": "kept",
                "resolved_at": row.created_at, "description": desc}
    return None


def _arp_resolved_history(db: Session, date_from, date_to) -> list[dict]:
    """Conflict resolutions in the date range, from the audit log.
    Unparseable rows are kept with their raw description and no
    MACs, rather than dropped."""
    q = db.query(AuditLog).filter(AuditLog.action == "arp_conflict_resolved")
    if date_from:
        q = q.filter(AuditLog.created_at >= date_from)
    if date_to:
        q = q.filter(AuditLog.created_at <= date_to)
    out = []
    for row in q.order_by(AuditLog.created_at.desc()).all():
        parsed = _parse_conflict_audit(row)
        if parsed is not None:
            parsed["source_name"] = _arp_source_name_for_ip(db, parsed["ip"])
            out.append(parsed)
        else:
            out.append({"ip": "", "old_mac": "", "new_mac": "",
                        "decision": "resolved",
                        "resolved_at": row.created_at,
                        "description": row.description or "",
                        "source_name": "not recorded"})
    return out


def _arp_source_name_for_ip(db: Session, ip: str) -> str:
    """The source that holds the (accepted/kept) conflict entry for
    this IP, or 'not recorded' when no entry says so."""
    entry = (db.query(ArpEntry)
             .filter(ArpEntry.ip == ip,
                     ArpEntry.conflict_status.in_(("accepted", "kept")))
             .order_by(ArpEntry.last_seen_at.desc()).first())
    if entry is None:
        return "not recorded"
    src = db.query(ArpSource).filter(ArpSource.id == entry.source_id).first()
    return src.name if src is not None else "not recorded"


def _arp_changes_rows(db: Session, options: dict, sources: list,
                      device_ids: list | None,
                      date_from, date_to) -> tuple[list[dict], list[dict]]:
    """The delta over the date range: hosts first seen in the range,
    MAC changes in the range (from the audit log), entries that went
    stale in the range (last seen before the range start, still in
    the table). Plus per-day counts from the same three sets.
    Returns (changes, daily_counts)."""
    source_ids = [s.id for s in sources]
    names = {s.id: s.name for s in sources}
    q = db.query(ArpEntry)
    q = q.filter(ArpEntry.source_id.in_(source_ids)) if source_ids \
        else q.filter(ArpEntry.source_id.in_([]))
    if options.get("arp_interface"):
        q = q.filter(ArpEntry.interface == options["arp_interface"])
    entries = q.all()
    if device_ids is not None:
        keep_ips = {d.ip for d in db.query(Device).filter(
            Device.id.in_(device_ids)).all()} if device_ids else set()
        entries = [e for e in entries if e.ip in keep_ips]
    changes: list[dict] = []
    for e in entries:
        if (date_from and e.first_seen_at and e.first_seen_at >= date_from
                and (date_to is None or e.first_seen_at <= date_to)):
            changes.append({"kind": "new", "ip": e.ip, "old_mac": "",
                            "new_mac": e.mac,
                            "source_name": names.get(e.source_id, "Unknown source"),
                            "seen_at": e.first_seen_at, "decision": None,
                            "description": ""})
        if (date_from and e.last_seen_at and e.last_seen_at < date_from):
            changes.append({"kind": "stale", "ip": e.ip, "old_mac": "",
                            "new_mac": e.mac,
                            "source_name": names.get(e.source_id, "Unknown source"),
                            "seen_at": e.last_seen_at, "decision": None,
                            "description": ""})
    for h in _arp_resolved_history(db, date_from, date_to):
        changes.append({"kind": "changed", "ip": h["ip"],
                        "old_mac": h["old_mac"], "new_mac": h["new_mac"],
                        "source_name": h.get("source_name") or "not recorded",
                        "seen_at": h["resolved_at"], "decision": h["decision"],
                        "description": h["description"]})
    group_by = options.get("arp_group_by") or "day"
    sort_by = options.get("arp_sort_by") or "seen_at"

    def group_key(c):
        if group_by == "source":
            return c["source_name"]
        return (c["seen_at"].date().isoformat()
                if c.get("seen_at") else "undated")

    if sort_by == "ip":
        # Group first, then IP order inside each group.
        changes.sort(key=lambda c: (group_key(c), _arp_ip_key(c["ip"])))
    else:
        # Newest first inside each group; groups in day order (newest
        # day first) or source-name order. Two stable sorts: seen_at
        # desc first, then the group key.
        changes.sort(key=lambda c: c["seen_at"] or datetime.min, reverse=True)
        if group_by == "day":
            changes.sort(key=lambda c: group_key(c), reverse=True)
        else:
            changes.sort(key=lambda c: group_key(c))
    daily: dict[str, dict] = {}
    for c in changes:
        day = c["seen_at"].date().isoformat() if c.get("seen_at") else "undated"
        bucket = daily.setdefault(day, {"date": day, "new": 0, "changed": 0, "stale": 0})
        bucket[c["kind"]] += 1
    daily_counts = [daily[d] for d in sorted(daily)]
    return changes, daily_counts


def _arp_conflict_rows(db: Session, options: dict, sources: list,
                       device_ids: list | None) -> list[dict]:
    """The review queue: pending conflicts only. The stored MAC comes
    from the device row; its origin is not recorded anywhere, so the
    report says 'Origin not recorded' rather than guessing (brief
    §5.2). Longest-waiting decision first."""
    source_ids = [s.id for s in sources]
    q = db.query(ArpEntry).filter(ArpEntry.conflict_status == "pending")
    q = q.filter(ArpEntry.source_id.in_(source_ids)) if source_ids \
        else q.filter(ArpEntry.source_id.in_([]))
    if options.get("arp_interface"):
        q = q.filter(ArpEntry.interface == options["arp_interface"])
    entries = q.all()
    devices = {d.ip: d for d in db.query(Device).all()}
    if device_ids is not None:
        keep_ips = {d.ip for d in db.query(Device).filter(
            Device.id.in_(device_ids)).all()} if device_ids else set()
        entries = [e for e in entries if e.ip in keep_ips]
    names = {s.id: s.name for s in sources}
    rows = []
    for e in entries:
        dev = devices.get(e.ip)
        rows.append({
            "entry_id": str(e.id),
            "device_id": str(dev.id) if dev is not None else "",
            "ip": e.ip,
            "stored_mac": (dev.mac_address or "") if dev is not None else "",
            "stored_origin": ARP_ORIGIN_UNKNOWN,
            "new_mac": e.mac,
            "source_name": names.get(e.source_id, "Unknown source"),
            "first_seen": e.first_seen_at,
        })
    rows.sort(key=lambda r: (r["source_name"],
                             r["first_seen"] or datetime.min,
                             _arp_ip_key(r["ip"])))
    return rows


def _arp_source_rows(db: Session, options: dict, sources: list,
                     junior: bool) -> list[dict]:
    """One row per source: status, last sync, rows on the last run,
    failures in the last 10 runs, entries held, interfaces covered.
    A source with no runs renders 'Never synced'. Junior tier also
    carries the run history (last 50 runs, as on the ARP sync page)
    and the exact last-error text per failed run."""
    rows = []
    for s in sources:
        runs = (db.query(ArpSyncRun).filter(ArpSyncRun.source_id == s.id)
                .order_by(ArpSyncRun.started_at.desc()).limit(50).all())
        last_10 = runs[:10]
        failed_10 = len([r for r in last_10 if r.status == "failed"])
        entry_count = db.query(ArpEntry).filter(
            ArpEntry.source_id == s.id).count()
        interfaces = sorted({e.interface for e in
                             db.query(ArpEntry.interface).filter(
                                 ArpEntry.source_id == s.id).all()
                             if e.interface})
        last_good = None
        for r in runs:
            if r.status == "completed":
                last_good = r.started_at
                break
        rows.append({
            "id": str(s.id), "name": s.name,
            "kind": s.kind, "kind_label": ARP_KIND_LABELS.get(s.kind, s.kind),
            "method": s.method, "host": s.host, "enabled": bool(s.enabled),
            "last_sync_status": s.last_sync_status or "never",
            "last_sync_at": s.last_sync_at,
            "last_sync_rows": s.last_sync_rows or 0,
            "last_error": s.last_error or "",
            "last_good_sync": last_good,
            "entries_count": entry_count,
            "interfaces": interfaces,
            "failed_last_10": failed_10,
            "runs": [{
                "started_at": r.started_at, "ended_at": r.ended_at,
                "status": r.status, "rows_seen": r.rows_seen,
                "rows_new_mac": r.rows_new_mac, "rows_updated": r.rows_updated,
                "rows_conflicted": r.rows_conflicted,
                "rows_skipped": r.rows_skipped, "error": r.error or "",
            } for r in runs] if junior else [],
        })
    sort_by = options.get("arp_sort_by") or "last_sync"
    if sort_by == "name":
        rows.sort(key=lambda r: (r["name"] or "").lower())
    else:
        # Most recent sync first; a source that never synced sorts last.
        rows.sort(key=lambda r: (r["last_sync_at"] is None,
                                 -(r["last_sync_at"].timestamp()
                                   if r["last_sync_at"] else 0),
                                 (r["name"] or "").lower()))
    return rows


def _arp_build(db: Session, report_type: str, options: dict) -> dict:
    """The whole ARP context for one report: sources in scope, the
    'data as of' + verification header lines, the per-type rows, and
    the §7 empty state that applies (if any)."""
    date_from, date_to = _arp_range(options, report_type)
    sources = _arp_sources_in_scope(db, options)
    device_ids = _arp_device_ids(db, options)
    stale_cutoff = date_from or (datetime.utcnow()
                                 - timedelta(days=options.get("arp_stale_days", 7)))
    synced = [s for s in sources if s.last_sync_at is not None]
    as_of = max((s.last_sync_at for s in synced), default=None)
    scope_note = _arp_scope_note(options, sources, date_from, date_to)
    filters_applied = bool(
        options.get("arp_source_ids") or options.get("arp_interface")
        or options.get("asset_class") or options.get("tag")
        or options.get("arp_no_mac_only") or options.get("arp_unknown_vendor_only")
        or (options.get("scope") == "device" and options.get("device_id")))
    filters_text = "; ".join(
        [p for p in scope_note.rstrip(".").split("; ") if p
         and not p.startswith("Stale threshold")])
    arp: dict = {
        "sources": [{"id": str(s.id), "name": s.name, "kind": s.kind,
                     "method": s.method, "host": s.host,
                     "enabled": bool(s.enabled),
                     "last_sync_at": s.last_sync_at,
                     "last_sync_status": s.last_sync_status or "never",
                     "last_sync_rows": s.last_sync_rows or 0,
                     "last_error": s.last_error or ""}
                    for s in sources],
        "as_of": as_of,
        "as_of_text": (
            f"Data as of {as_of.isoformat()} (newest sync among the "
            f"sources in scope)"
            if as_of is not None else
            "Data as of — no source has synced yet"),
        "verification": _arp_verification_lines(sources),
        "scope_note": scope_note,
        "filters_applied": filters_applied,
        "filters_text": filters_text,
        "date_from": date_from, "date_to": date_to,
        "stale_days": options.get("arp_stale_days", 7),
        "stale_cutoff": stale_cutoff,
        "group_by": options.get("arp_group_by")
                    or ARP_GROUP_BY_DEFAULT.get(report_type, ""),
        "sort_by": options.get("arp_sort_by")
                   or ARP_SORT_BY_DEFAULT.get(report_type, ""),
        "no_mac_only": bool(options.get("arp_no_mac_only")),
        "entries": [], "vendors": [], "no_mac_devices": [],
        "changes": [], "daily_counts": [], "conflicts": [], "resolved": [],
        "source_rows": [], "empty_cause": None, "empty_state": None,
    }
    total_sources = db.query(ArpSource).count()
    if total_sources == 0:
        arp["empty_cause"] = "no_sources"
        arp["empty_state"] = ARP_EMPTY_NO_SOURCES
        return arp
    if not synced:
        arp["empty_cause"] = "never_synced"
        arp["empty_state"] = ARP_EMPTY_NEVER_SYNCED
        if report_type == "arp-sources":
            arp["source_rows"] = _arp_source_rows(
                db, options, sources, options.get("tier") == "junior")
        return arp
    if report_type == "arp-inventory":
        if options.get("arp_no_mac_only"):
            arp["no_mac_devices"] = _arp_no_mac_devices(db, options, device_ids)
            if not arp["no_mac_devices"]:
                arp["empty_cause"] = "all_mac"
                arp["empty_state"] = ARP_EMPTY_ALL_MAC
        else:
            arp["entries"] = _arp_entry_rows(db, options, sources, device_ids,
                                             stale_cutoff)
            arp["no_mac_devices"] = _arp_no_mac_devices(db, options, device_ids)
            vendor_counts: dict[str, int] = {}
            for r in arp["entries"]:
                vendor_counts[r["vendor"]] = vendor_counts.get(r["vendor"], 0) + 1
            arp["vendors"] = [{"vendor": v, "count": c}
                              for v, c in sorted(vendor_counts.items(),
                                                 key=lambda kv: -kv[1])]
            if not arp["entries"]:
                if filters_applied:
                    arp["empty_cause"] = "filter_empty"
                    arp["empty_state"] = (
                        f"No entries match the selected filters ({filters_text}). "
                        "Try widening the sources, interface, or date range.")
                else:
                    newest = synced[0]
                    for s in synced:
                        if s.last_sync_at and newest.last_sync_at \
                                and s.last_sync_at > newest.last_sync_at:
                            newest = s
                    arp["empty_cause"] = "zero_entries"
                    arp["empty_state"] = (
                        f"The last sync ({newest.name}, "
                        f"{newest.last_sync_at.isoformat()}) found no ARP entries — "
                        "the ARP table was empty at that time. This is a result, "
                        "not an error: a table can legitimately be empty.")
    elif report_type == "arp-changes":
        arp["changes"], arp["daily_counts"] = _arp_changes_rows(
            db, options, sources, device_ids, date_from, date_to)
        if not arp["changes"]:
            if filters_applied:
                arp["empty_cause"] = "filter_empty"
                arp["empty_state"] = (
                    f"No entries match the selected filters ({filters_text}). "
                    "Try widening the sources, interface, or date range.")
            else:
                known = db.query(ArpEntry).filter(
                    ArpEntry.source_id.in_([s.id for s in sources])).count() \
                    if sources else 0
                rng = (f"{date_from.date()} – {date_to.date()}"
                       if date_from and date_to else "this period")
                arp["empty_cause"] = "no_changes"
                arp["empty_state"] = (
                    f"No MAC changes in this period ({rng}). {known} hosts "
                    "were already known and unchanged.")
    elif report_type == "arp-conflicts":
        arp["conflicts"] = _arp_conflict_rows(db, options, sources, device_ids)
        arp["resolved"] = _arp_resolved_history(db, date_from, date_to)
        if not arp["conflicts"]:
            arp["empty_cause"] = "no_conflicts"
            arp["empty_state"] = ARP_EMPTY_NO_CONFLICTS
    elif report_type == "arp-sources":
        arp["source_rows"] = _arp_source_rows(
            db, options, sources, options.get("tier") == "junior")
    return arp


def _arp_counts(arp: dict) -> dict:
    """Headline counts for the summary, per type."""
    entries = arp.get("entries") or []
    return {
        "hosts_known": len(entries),
        "macs_held": len({r["mac"] for r in entries}),
        "no_mac_devices": len(arp.get("no_mac_devices") or []),
        "unknown_vendors": len([r for r in entries
                                if r["vendor"] == ARP_UNKNOWN_VENDOR]),
        "stale_entries": len([r for r in entries if r.get("stale")]),
        "sources_reporting": len([s for s in arp.get("sources") or []
                                  if s["last_sync_status"] == "ok"]),
        "sources_total": len(arp.get("sources") or []),
        "sources_failing": len([s for s in arp.get("sources") or []
                                if s["last_sync_status"] == "failed"]),
        "new_hosts": len([c for c in arp.get("changes") or []
                          if c["kind"] == "new"]),
        "macs_changed": len([c for c in arp.get("changes") or []
                             if c["kind"] == "changed"]),
        "went_stale": len([c for c in arp.get("changes") or []
                           if c["kind"] == "stale"]),
        "conflicts_pending": len(arp.get("conflicts") or []),
        "conflicts_resolved": len(arp.get("resolved") or []),
    }


def _syslog_range(options: dict) -> tuple:
    """(date_from, date_to) datetimes for a syslog report: the given
    range, defaulting to the last 24 h (brief §9.3)."""
    date_from = _parse_dt(options.get("date_from"))
    date_to = _parse_dt(options.get("date_to"))
    if date_from is None:
        date_from = datetime.utcnow() - timedelta(hours=24)
    if date_to is None:
        date_to = datetime.utcnow()
    return date_from, date_to


def _syslog_sources_in_scope(db: Session, options: dict) -> list:
    """SyslogIngestSource rows in scope: the explicitly picked ids
    (a disabled source is included when explicitly picked), else all
    enabled sources, ordered by name. Unknown ids are ignored."""
    from backend.app.models import SyslogIngestSource
    wanted = options.get("syslog_source_ids")
    if wanted:
        rows = []
        for sid in wanted:
            try:
                src = db.query(SyslogIngestSource).filter(
                    SyslogIngestSource.id == uuid.UUID(str(sid))).first()
            except (ValueError, AttributeError, TypeError):
                continue
            if src is not None:
                rows.append(src)
        return sorted(rows, key=lambda s: s.name or "")
    return (db.query(SyslogIngestSource).filter(
        SyslogIngestSource.enabled == True)  # noqa: E712
        .order_by(SyslogIngestSource.name).all())


def _syslog_build(db: Session, options: dict) -> dict:
    """The whole syslog context for one report (§10.1): summary
    (range, sources, totals, owned/external/unknown split), top
    talkers (top 20 by count, with ASN + device match from the DNS
    cache only — no live DNS at report time), rate series (per-hour
    totals, rendered as a table in the PDF), rule hits, alerts in
    range, reviews pending. PDF/CSV only."""
    from backend.app.models import (Device, SyslogAlert,
                                    SyslogDnsCache, SyslogIngestSource,
                                    SyslogMinuteRollup, SyslogReview)
    # Per-hour bucket, portable Postgres/SQLite (see _hour_bucket in
    # services/syslog_ingest.py — date_trunc 500s on SQLite).
    from backend.app.services.syslog_ingest import _hour_bucket
    date_from, date_to = _syslog_range(options)
    sources = _syslog_sources_in_scope(db, options)
    source_ids = [s.id for s in sources]
    base = db.query(SyslogMinuteRollup).filter(
        SyslogMinuteRollup.minute >= date_from,
        SyslogMinuteRollup.minute < date_to)
    if source_ids:
        base = base.filter(SyslogMinuteRollup.source_id.in_(source_ids))
    total = base.with_entities(
        func.sum(SyslogMinuteRollup.count)).scalar() or 0
    ownership_rows = base.with_entities(
        SyslogMinuteRollup.ownership,
        func.sum(SyslogMinuteRollup.count)).group_by(
        SyslogMinuteRollup.ownership).all()
    ownership = {o: int(c or 0) for o, c in ownership_rows}
    talkers = base.with_entities(
        SyslogMinuteRollup.src_ip, SyslogMinuteRollup.ownership,
        SyslogMinuteRollup.device_id,
        func.sum(SyslogMinuteRollup.count).label("total")).group_by(
        SyslogMinuteRollup.src_ip, SyslogMinuteRollup.ownership,
        SyslogMinuteRollup.device_id).order_by(
        func.sum(SyslogMinuteRollup.count).desc()).limit(20).all()
    talker_ips = [t[0] for t in talkers]
    cache = {}
    if talker_ips:
        for row in db.query(SyslogDnsCache).filter(
                SyslogDnsCache.ip.in_(talker_ips)).all():
            cache[row.ip] = row
    device_ids = {str(t[2]) for t in talkers if t[2]}
    devices = {}
    if device_ids:
        for d in db.query(Device).filter(Device.id.in_(device_ids)).all():
            devices[str(d.id)] = d
    top_talkers = [{
        "src_ip": t[0], "ownership": t[1],
        "device_id": str(t[2]) if t[2] else None,
        "device_hostname": (devices.get(str(t[2])).hostname
                            if t[2] and devices.get(str(t[2])) else None),
        "asn": (cache[t[0]].asn if t[0] in cache else None),
        "asn_org": (cache[t[0]].asn_org if t[0] in cache else None),
        "count": int(t[3] or 0)} for t in talkers]
    series = base.with_entities(
        _hour_bucket(db, SyslogMinuteRollup.minute).label("hour"),
        func.sum(SyslogMinuteRollup.count).label("total")).group_by(
        _hour_bucket(db, SyslogMinuteRollup.minute)).order_by(
        _hour_bucket(db, SyslogMinuteRollup.minute)).all()
    actions = base.with_entities(
        SyslogMinuteRollup.action,
        func.sum(SyslogMinuteRollup.count).label("total")).filter(
        SyslogMinuteRollup.action.isnot(None)).group_by(
        SyslogMinuteRollup.action).order_by(
        func.sum(SyslogMinuteRollup.count).desc()).limit(10).all()
    alerts_q = db.query(SyslogAlert).filter(
        SyslogAlert.started_at >= date_from,
        SyslogAlert.started_at < date_to)
    if source_ids:
        alerts_q = alerts_q.filter(
            SyslogAlert.source_id.in_(source_ids))
    alerts = alerts_q.order_by(SyslogAlert.started_at.desc()).all()
    reviews = db.query(SyslogReview).filter(
        SyslogReview.status == "pending").order_by(
        SyslogReview.created_at.desc()).all()
    total_sources = db.query(SyslogIngestSource).count()
    scope_note = (f"Syslog ingest, {date_from.date()} – {date_to.date()}"
                  + (f"; sources: {', '.join(s.name for s in sources)}"
                     if sources else "; no sources in scope"))
    return {
        "sources": [{"id": str(s.id), "name": s.name, "kind": s.kind,
                     "protocol": s.protocol, "host": s.host,
                     "enabled": bool(s.enabled),
                     "status": s.status or "never",
                     "last_seen_at": s.last_seen_at,
                     "messages_received": s.messages_received or 0}
                    for s in sources],
        "date_from": date_from, "date_to": date_to,
        "scope_note": scope_note,
        "total": int(total),
        "ownership": ownership,
        "top_talkers": top_talkers,
        "series": [{"hour": _parse_dt(r[0]), "count": int(r[1] or 0)} for r in series],
        "actions": [{"action": a[0], "count": int(a[1] or 0)}
                    for a in actions],
        "alerts": [{"kind": a.kind, "src_ip": a.src_ip,
                    "threshold": a.threshold, "observed": a.observed,
                    "status": a.status,
                    "started_at": a.started_at} for a in alerts],
        "reviews_pending": [{"kind": r.kind, "src_ip": r.src_ip,
                             "created_at": r.created_at} for r in reviews],
        "empty_cause": ("no_sources" if total_sources == 0 else
                        ("no_data" if int(total) == 0 else None)),
        "empty_state": (
            "No syslog sources are configured yet — add one on the "
            "Syslog ingest page before generating this report."
            if total_sources == 0 else
            ("No log lines were ingested in this period."
             if int(total) == 0 else None)),
    }


def _syslog_exec_summary(db: Session, options: dict) -> dict:
    """The executive "Log ingest" section (§10.2): top 5 external
    talkers, alert count in range, owned/external split, busiest
    source. A summary — the full top-20 table lives in the syslog
    report type."""
    syslog = _syslog_build(db, options)
    external = [t for t in syslog["top_talkers"]
                if t["ownership"] == "external"][:5]
    busiest = None
    if syslog["sources"]:
        busiest = max(syslog["sources"],
                      key=lambda s: s["messages_received"] or 0)
    return {
        "top_external": external,
        "alert_count": len(syslog["alerts"]),
        "ownership": syslog["ownership"],
        "total": syslog["total"],
        "busiest_source": (busiest["name"] if busiest else None),
        "busiest_count": (busiest["messages_received"] if busiest else 0),
        "date_from": syslog["date_from"], "date_to": syslog["date_to"],
    }


def _is_traffic_type(report_type: str | None) -> bool:
    """True for the traffic report slug (after normalisation)."""
    return normalise_report_type(report_type) == "traffic"


def _traffic_build(db: Session, options: dict) -> dict:
    """The whole traffic context for one report (§7): summary
    (range, totals, ownership split), top talkers (top 20 by
    bytes, with device match), top apps (with the guess/observed
    label), top domains (matched flows only), unidentified devices,
    IOC flow matches (misp-ioc findings whose text says they were
    seen in traffic flows). Whole-network scope. PDF/CSV only. No
    raw flow records ever appear in a report — rollups only."""
    from backend.app.models import TrafficRollup5m, VulnerabilityFinding
    from backend.app.services import traffic as traffic_svc
    date_from, date_to = _syslog_range(options)
    ov = traffic_svc.overview(db, start=date_from, end=date_to)
    talkers = ov["top_talkers"][:20]
    unidentified = traffic_svc.unidentified_devices(
        db, start=date_from, end=date_to, limit=20)
    ioc_q = db.query(VulnerabilityFinding).filter(
        VulnerabilityFinding.source == "misp-ioc",
        VulnerabilityFinding.archived == False,  # noqa: E712
        VulnerabilityFinding.description.like("%traffic flows%"),
        VulnerabilityFinding.created_at >= date_from,
        VulnerabilityFinding.created_at < date_to)
    ioc_rows = ioc_q.order_by(
        VulnerabilityFinding.created_at.desc()).limit(20).all()
    scope_note = (f"Traffic (NetFlow), {date_from.date()} – "
                  f"{date_to.date()}: whole-network scope.")
    return {
        "date_from": date_from, "date_to": date_to,
        "scope_note": scope_note,
        "total_bytes": ov["total_bytes"],
        "total_packets": ov["total_packets"],
        "total_flows": ov["total_flows"],
        "rollup_rows": ov["rollup_rows"],
        "unknown_app_bytes": ov["unknown_app_bytes"],
        "top_talkers": talkers,
        "top_apps": ov["top_apps"],
        "top_domains": ov["top_domains"],
        "series": ov["series"],
        "unidentified": unidentified,
        "ioc_matches": [{
            "name": f.name, "host": f.host, "severity": f.severity,
            "matched_at": f.matched_at,
            "plain_summary": f.plain_summary or f.description or "",
        } for f in ioc_rows],
        "ioc_count": ioc_q.count(),
        "empty_state": (
            "No traffic rollups in this period — enable Traffic in "
            "Settings and check the OPNsense NetFlow export is "
            "pointing at this host."
            if ov["total_flows"] == 0 else None),
    }


def _traceroute_rollup(db: Session) -> dict:
    """Traceroute executive counts (1.34.0, brief §10): runs,
    reached / not reached, distinct public destinations, silent
    hops and the average final-hop latency — counts and one
    aggregate only. No hop IP and no destination name/IP ever
    leaves this function; the destination string is read only to
    count distinct public destinations.

    Source of truth is the generic run row: status plus
    options.summary (reached / final_avg_ms / silent_hops /
    destination_scope, written by the runner) with the validated
    request fields on options as fallback. A missing table (engine
    not migrated yet) or unregistered model reads as all-zero —
    the executive report must still render."""
    out = {"runs_total": 0, "completed": 0, "reached": 0,
           "not_reached": 0, "public_destinations": 0,
           "silent_hops": 0, "avg_final_latency_ms": None}
    try:
        from sqlalchemy import inspect as _sa_inspect
        bind = db.get_bind()
        if "traceroute_runs" not in _sa_inspect(bind).get_table_names():
            return out
        model = engine_run_model("traceroute")
        rows = (db.query(model.target, model.status, model.options)
                .filter(model.archived == False).all())  # noqa: E712
    except Exception:
        try:
            db.rollback()
        except Exception:
            pass
        return out
    public_dests: set = set()
    final_avgs: list[float] = []
    for target, status, options in rows:
        opts = options if isinstance(options, dict) else {}
        summary = opts.get("summary")
        summary = summary if isinstance(summary, dict) else {}
        out["runs_total"] += 1
        if status == "completed":
            out["completed"] += 1
        reached = summary.get("reached", opts.get("reached"))
        if reached is True:
            out["reached"] += 1
        elif status == "completed":
            # A completed run that did not record reached=True did
            # not reach its destination (partial path, brief §5.2).
            out["not_reached"] += 1
        scope = summary.get("destination_scope") or opts.get(
            "destination_scope")
        if scope == "public" or summary.get("public_destination") is True:
            public_dests.add(str(target or ""))
        silent = summary.get("silent_hops", opts.get("silent_hops"))
        if isinstance(silent, (list, tuple, set)):
            out["silent_hops"] += len(silent)
        elif isinstance(silent, int) and not isinstance(silent, bool):
            out["silent_hops"] += silent
        for key in ("final_avg_ms", "final_latency_ms",
                    "avg_final_latency_ms", "destination_avg_ms",
                    "final_rtt_avg_ms"):
            value = summary.get(key, opts.get(key))
            if isinstance(value, (int, float)) and not isinstance(
                    value, bool):
                final_avgs.append(float(value))
                break
    out["public_destinations"] = len(public_dests)
    if final_avgs:
        out["avg_final_latency_ms"] = round(
            sum(final_avgs) / len(final_avgs), 1)
    return out


def _exec_rollup(db: Session, options: dict, syslog_exec: dict | None = None) -> dict:
    """The executive roll-up (1.30.1 D7, Mo 2026-12-05 ~09:15): one
    compact counts block per engine family for the executive report
    type — drift + patch + syslog + flow, alongside what executive
    already carries. Counts and plain words only: no CVE ids (the
    patch counts carry none — build_patch_report empties the detail
    rows at executive tier), no version strings, no config text, no
    per-device rows. Flow top talkers carry IPs, matching the existing
    log_ingest precedent (top external talkers are IPs too).

    Reuses the existing builders: _config_drift_build (open findings
    by severity + devices with open findings, derived from its rows),
    _patch_build (patch-state counts), and the already-computed
    syslog_exec summary (alerts in range + messages in range) plus a
    direct SyslogIngestSource count for sources up/down. Flow is new
    here — a counts query over FlowRecord in the same date range the
    syslog leg uses (default: last 24 h)."""
    from backend.app.models import FlowRecord, SyslogIngestSource

    # -- Drift: open findings by severity + devices with open findings.
    drift = _config_drift_build(db, options)
    open_by_severity = {s: 0 for s in SEVERITIES}
    devices_with_open: set = set()
    for row in drift.get("rows") or []:
        if row.get("status") != "open":
            continue
        if row.get("severity") in open_by_severity:
            open_by_severity[row["severity"]] += 1
        # Rows carry the display string "hostname (ip)"; distinct
        # strings are distinct devices (a "device removed" row counts
        # once — the count is of findings' devices, not live devices).
        devices_with_open.add(row.get("device") or "")
    drift_rollup = {
        "open_count": drift.get("open_count", 0),
        "open_by_severity": open_by_severity,
        "devices_with_open": len(devices_with_open),
        "total": drift.get("total", 0),
    }
    # -- Patch: patch-state counts only.
    patch = _patch_build(db, options)
    patch_rollup = {
        "counts": dict(patch.get("counts") or {}),
        "devices_total": patch.get("devices_total", 0),
    }
    # -- Syslog: sources up/down + alerts in range. The message total
    # and alert count ride on the already-computed syslog_exec summary
    # (which ran _syslog_build once); sources are a direct count.
    sources = db.query(SyslogIngestSource).all()
    enabled = [s for s in sources if s.enabled]
    syslog_rollup = {
        "sources_total": len(sources),
        "sources_up": len([s for s in enabled if (s.status or "") == "ok"]),
        "sources_down": len([s for s in enabled if (s.status or "") != "ok"]),
        "sources_disabled": len(sources) - len(enabled),
        "alerts_in_range": (syslog_exec or {}).get("alert_count", 0),
        "total_messages": (syslog_exec or {}).get("total", 0),
    }
    # -- Flow: records in range + top talkers. Same window as the
    # syslog leg (default last 24 h) so the two legs agree.
    date_from, date_to = _syslog_range(options)
    flow_q = db.query(FlowRecord).filter(
        FlowRecord.created_at >= date_from,
        FlowRecord.created_at < date_to)
    records = flow_q.count()
    total_bytes = flow_q.with_entities(
        func.coalesce(func.sum(FlowRecord.bytes), 0)).scalar() or 0
    talker_rows = (
        db.query(FlowRecord.src_ip,
                 func.count(FlowRecord.id).label("records"),
                 func.coalesce(func.sum(FlowRecord.bytes), 0).label("bytes"))
        .filter(FlowRecord.created_at >= date_from,
                FlowRecord.created_at < date_to)
        .group_by(FlowRecord.src_ip)
        .order_by(func.sum(FlowRecord.bytes).desc())
        .limit(5).all())
    flow_rollup = {
        "records": records,
        "total_bytes": int(total_bytes),
        "exporters": flow_q.with_entities(
            func.count(func.distinct(FlowRecord.exporter_ip))).scalar() or 0,
        "top_talkers": [{"src_ip": t[0], "records": int(t[1] or 0),
                         "bytes": int(t[2] or 0)} for t in talker_rows],
        "date_from": date_from, "date_to": date_to,
    }
    # -- Traffic (1.30.5, brief §5.3/§7): the executive one-liner's
    # data — busiest device (name + GB), top application, known-bad
    # addresses seen in traffic (misp-ioc findings whose text says
    # they were seen in traffic flows). Same window as the syslog
    # and flow legs so the three legs agree. Counts and plain words
    # only: no CVE ids, no version strings, no config text.
    from backend.app.services import traffic as traffic_svc
    traffic_rollup = traffic_svc.traffic_exec_summary(
        db, start=date_from, end=date_to)
    # -- NetExec (1.32.0, brief §6): counts only — guest/blank
    # access, weak passwords, signing off, readable/writable
    # shares, admin logins. No usernames, no credentials, ever.
    from backend.app.models import VulnerabilityFinding as _VF
    nx_rows = db.query(_VF.template_id, _VF.host).filter(
        _VF.source == "netexec").all()
    def _nx_count(*templates):
        return sum(1 for t, _h in nx_rows if t in templates)
    netexec_rollup = {
        "findings_total": len(nx_rows),
        "hosts": len({h for _t, h in nx_rows if h}),
        "guest_or_blank": _nx_count("netexec-guest-access",
                                    "netexec-blank-password"),
        "weak_password": _nx_count("netexec-weak-password"),
        "signing_off": _nx_count("netexec-smb-signing-off"),
        "smbv1": _nx_count("netexec-smbv1-enabled"),
        "shares_exposed": _nx_count("netexec-share-readable",
                                    "netexec-share-writable"),
        "admin_access": _nx_count("netexec-admin-access"),
    }
    # -- BloodHound (1.33.0, brief §6): counts only — paths to
    # Domain Admin, DCSync, Kerberoastable, AS-REP, unconstrained
    # delegation, privileged sessions, stale privilege, cert
    # templates, new privileged members/paths. No account name,
    # no path, ever (template/host columns only, host unused
    # beyond a distinct count).
    bh_rows = db.query(_VF.template_id, _VF.host).filter(
        _VF.source == "bloodhound").all()
    def _bh_count(*templates):
        return sum(1 for t, _h in bh_rows if t in templates)
    bloodhound_rollup = {
        "findings_total": len(bh_rows),
        "hosts": len({h for _t, h in bh_rows if h}),
        "paths_to_da": _bh_count("bloodhound-path-to-da"),
        "dcsync": _bh_count("bloodhound-dcsync"),
        "genericall_domain": _bh_count("bloodhound-genericall-domain"),
        "kerberoastable": _bh_count("bloodhound-kerberoastable"),
        "asrep_roastable": _bh_count("bloodhound-asrep-roastable"),
        "unconstrained_delegation": _bh_count(
            "bloodhound-unconstrained-delegation"),
        "privileged_sessions": _bh_count(
            "bloodhound-privileged-session"),
        "stale_privilege": _bh_count("bloodhound-stale-privilege"),
        "password_never_expires": _bh_count(
            "bloodhound-password-never-expires"),
        "cert_template_abuse": _bh_count(
            "bloodhound-cert-template-abuse"),
        "new_privileged_members": _bh_count(
            "bloodhound-new-privileged-member"),
        "new_paths_to_da": _bh_count("bloodhound-new-path-to-da"),
    }
    # -- Traceroute (1.34.0, brief §10): counts only — runs,
    # reached, public destinations. No hop IP, no destination name.
    traceroute_rollup = _traceroute_rollup(db)
    # -- NetBox write-back (1.35.0): counts only.
    try:
        from .netbox_writeback import report_summary as _nb_summary
        netbox_rollup = _nb_summary(db)
    except Exception:
        try:
            db.rollback()
        except Exception:
            pass
        netbox_rollup = {"runs": 0, "applied": 0, "partial": 0,
                         "dry_runs": 0, "unresolved_open": 0,
                         "object_links": 0, "mapping_rules": 0}
    # -- RADIUS server (1.37.0): counts only, no names/IPs.
    try:
        from .radius_server import report_summary as _radius_summary
        radius_rollup = _radius_summary(db)
    except Exception:
        try:
            db.rollback()
        except Exception:
            pass
        radius_rollup = {"enabled": False, "clients": 0, "users": 0}
    # -- TACACS+ server (1.38.0): counts only.
    try:
        from .tacacs_server import report_summary as _tacacs_summary
        tacacs_rollup = _tacacs_summary(db)
    except Exception:
        try:
            db.rollback()
        except Exception:
            pass
        tacacs_rollup = {"enabled": False, "clients": 0, "users": 0}
    return {"drift": drift_rollup, "patch": patch_rollup,
            "syslog": syslog_rollup, "flow": flow_rollup,
            "traffic": traffic_rollup, "netexec": netexec_rollup,
            "bloodhound": bloodhound_rollup,
            "traceroute": traceroute_rollup,
            "netbox_writeback": netbox_rollup,
            "radius_server": radius_rollup,
            "tacacs_server": tacacs_rollup}


def _arp_age_text(dt):
    """Plain-language age ('3 days ago', 'less than an hour ago') for
    an executive-tier sentence. Never a raw timestamp."""
    if dt is None:
        return "an unknown time ago"
    delta = datetime.utcnow() - dt
    if delta.days >= 1:
        return f"{delta.days} day{'s' if delta.days != 1 else ''} ago"
    hours = delta.seconds // 3600
    if hours >= 1:
        return f"{hours} hour{'s' if hours != 1 else ''} ago"
    return "less than an hour ago"


def _arp_attention_lines(arp: dict, report_type: str) -> list[str]:
    """Plain-language 'what needs doing' sentences for the executive
    tier (and the risks section): counts and consequences, never raw
    identifiers — the executive tier must contain no IP, MAC or
    hostname (brief §3, D7)."""
    counts = _arp_counts(arp)
    lines = []
    if counts["conflicts_pending"]:
        n = counts["conflicts_pending"]
        lines.append(
            f"{n} MAC disagreement{'s' if n != 1 else ''} need{'s' if n == 1 else ''} "
            "your decision on the ARP sync page — until then the stored MAC stays.")
    if counts["sources_failing"]:
        n = counts["sources_failing"]
        lines.append(
            f"{n} ARP source{'s' if n != 1 else ''} failed the last sync — "
            "its data is from the last good sync, not from now. Check the "
            "source and press Sync now.")
    if counts["no_mac_devices"]:
        n = counts["no_mac_devices"]
        lines.append(
            f"{n} device{'s' if n != 1 else ''} still {'has' if n == 1 else 'have'} "
            "no MAC seen yet — see the inventory to find them.")
    if counts["stale_entries"]:
        n = counts["stale_entries"]
        lines.append(
            f"{n} ARP {'entry' if n == 1 else 'entries'} {'has' if n == 1 else 'have'} "
            f"not been seen in the last {arp.get('stale_days', 7)} days — "
            "a host that has not spoken recently ages out of the ARP table.")
    if not lines:
        lines.append("Nothing needs a decision — no conflicts are waiting, "
                     "every source is reporting, and every device has a MAC.")
    return lines



def _arp_recommendations(ctx: dict) -> list[str]:
    """ARP next steps, from the ARP counts only — a vulnerability
    report's 're-run a vulnerability scan' line would be nonsense
    here, so ARP reports never inherit the generic recommendations."""
    arp = ctx.get("arp") or {}
    counts = ctx.get("arp_counts") or _arp_counts(arp)
    recs = []
    if counts["conflicts_pending"]:
        n = counts["conflicts_pending"]
        recs.append(
            f"Decide the {n} MAC disagreement{'s' if n != 1 else ''} on the "
            "ARP sync page — accept the new MAC or keep the stored one. "
            "Until then the stored MAC stays.")
    if counts["sources_failing"]:
        n = counts["sources_failing"]
        recs.append(
            f"Check the {n} failing ARP source{'s' if n != 1 else ''} "
            "(credentials, network path, or the box itself) and press Sync "
            "now — the data in this report is from the last good sync, "
            "not from now.")
    if counts["no_mac_devices"]:
        n = counts["no_mac_devices"]
        recs.append(
            f"{n} device{'s' if n != 1 else ''} still {'has' if n == 1 else 'have'} "
            "no MAC seen yet — confirm each one is meant to be silent "
            "(powered off, or on a network no ARP source covers), or add "
            "a source that sees it.")
    if counts["stale_entries"]:
        n = counts["stale_entries"]
        recs.append(
            f"{n} ARP {'entry' if n == 1 else 'entries'} "
            f"{'has' if n == 1 else 'have'} not been seen in the last "
            f"{arp.get('stale_days', 7)} days — a host that has not spoken "
            "recently ages out of the ARP table, so re-check before "
            "treating one as gone.")
    if counts["new_hosts"]:
        n = counts["new_hosts"]
        recs.append(
            f"{n} new host{'s' if n != 1 else ''} appeared in this period — "
            "confirm each one is a device you own.")
    if not recs:
        recs.append(
            "No ARP issues in this report — no conflicts are waiting, "
            "every source is reporting, and every device has a MAC.")
    return recs


def _recommendations(ctx: dict) -> list[str]:
    """Prioritised, plain-language next steps derived from the actual
    counts in this report — never generic filler, never invented
    findings."""
    if ctx.get("arp") is not None:
        return _arp_recommendations(ctx)
    if ctx.get("patch") is not None:
        # 1.28.0 patch tracking: plain-language next steps from the
        # state counts — patch the KEV devices first, then the rest.
        patch = ctx["patch"]
        counts = patch.get("counts") or {}
        recs = []
        kev = counts.get("vulnerable-kev", 0)
        vuln = counts.get("vulnerable", 0)
        if kev:
            recs.append(
                f"{kev} device{'s' if kev != 1 else ''} run software "
                "with a known-exploited CVE (CISA KEV) — patch those "
                "first, before anything else.")
        if vuln:
            recs.append(
                f"{vuln} device{'s' if vuln != 1 else ''} have a known "
                "fix available — apply the listed fixed-in versions in "
                "the next patching window.")
        unknown = counts.get("unknown", 0)
        if unknown:
            recs.append(
                f"{unknown} device{'s' if unknown != 1 else ''} could "
                "not be judged — run an SSH/WMI scan to collect a "
                "version, or check the tracker data.")
        not_cov = counts.get("not-covered", 0)
        if not_cov:
            recs.append(
                f"{not_cov} device{'s' if not_cov != 1 else ''} run "
                "products outside the patch map — nothing was judged "
                "for them; extend the map if a device matters.")
        if not recs:
            recs.append(
                "Every judged device is up to date — keep the nightly "
                "advisory refresh running so new CVEs are caught.")
        return recs
    if ctx.get("syslog") is not None:
        syslog = ctx["syslog"]
        recs = []
        pending = syslog.get("reviews_pending") or []
        if pending:
            recs.append(
                f"{len(pending)} classification review item{'s' if len(pending) != 1 else ''} "
                "need a decision on the Syslog ingest page (Reviews tab) — "
                "an owned IP with no device, or an external IP inside an "
                "owned range.")
        active = [a for a in (syslog.get("alerts") or [])
                  if a.get("status") == "active"]
        if active:
            recs.append(
                f"{len(active)} syslog alert{'s' if len(active) != 1 else ''} "
                "are still active in this period — check the Alerts tab "
                "for the IPs and thresholds behind them.")
        external = [t for t in (syslog.get("top_talkers") or [])
                    if t.get("ownership") == "external"]
        if external:
            recs.append(
                f"The busiest external talker is {external[0]['src_ip']} "
                f"({external[0]['count']:,} messages) — confirm it is a "
                "service you expect to hear from, not a scanner.")
        silent = [s for s in (syslog.get("sources") or [])
                  if s.get("status") in ("silent", "never")]
        if silent:
            recs.append(
                f"{len(silent)} source{'s' if len(silent) != 1 else ''} "
                "have not sent logs recently "
                f"({', '.join(s['name'] for s in silent)}) — check the "
                "forwarding on those devices.")
        if not recs:
            recs.append(
                "Log ingest looks healthy for this period — no pending "
                "reviews, no active alerts, no silent sources.")
        return recs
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
    # Engine scope: say what this run actually found, in plain words.
    engine_results = ctx.get("engine_results") or []
    discovered = ctx.get("engine_discovered") or []
    if ctx.get("engine"):
        label = ctx.get("engine_label") or ctx["engine"]
        if not engine_results and ctx["engine"] not in ("masscan", "zmap"):
            recs.append(
                f"This {label} run found no results — that means the tool "
                f"reported nothing for its target, not that the target is "
                f"clear. Re-run it if you expected results.")
        not_in_inv = [d for d in discovered if not d["in_inventory"]]
        if not_in_inv:
            recs.append(
                f"{len(not_in_inv)} discovered name(s) from this run are not "
                f"in the inventory yet — review them in the engine results "
                f"and add the ones you own.")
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


def _chart_scope_suffix(options: dict) -> str:
    """Scope suffix for chart captions, so a filtered chart cannot be
    mistaken for a full one (brief §4.3)."""
    bits = []
    if options.get("min_severity"):
        bits.append(f"{options['min_severity']} and above only")
    if options.get("scope") == "device":
        bits.append("one device")
    if options.get("scope") == "scan":
        bits.append("one scan")
    if options.get("asset_class"):
        bits.append(f"class {options['asset_class']}")
    if options.get("tag"):
        bits.append(f"tagged {options['tag']}")
    return ("; " + ", ".join(bits)) if bits else ""


def _chart_dataset(kind, title, labels, values=None, series=None,
                   colours=None, caption="", empty=None):
    # Grouped/stacked charts: the series names ride in the caption, in
    # series order (the same order the bars appear in each group) —
    # there is no room for an in-drawing legend above the tallest bar.
    if series:
        caption = caption + " — " + ", ".join(s["name"] for s in series)
    return {"kind": kind, "title": title, "labels": list(labels),
            "values": list(values) if values is not None else None,
            "series": series, "colours": list(colours or []),
            "caption": caption, "empty": empty}


def _sorted_counts(counts: dict) -> list[tuple]:
    """Determinism rule (brief §5.2): count descending, ties
    alphabetical, so the same report generates the same chart."""
    return sorted(counts.items(), key=lambda kv: (-kv[1], str(kv[0])))


def _chart_datasets(db: Session, report: Report, options: dict, rows,
                    findings, services, changes, sev_counts, scan, arp,
                    accent: str = "#1f2937"):
    """One dataset per chart key (brief §5.2), all from the same scoped
    rows the tables read — the PDF, the CSV and the charts endpoint all
    read these values, so the formats can never disagree. A dataset's
    ``empty`` is its §7 sentence when there is nothing to draw; the
    renderers show the sentence instead of a chart. `accent` is the
    report's template accent colour (1.26.0, §2.5): it is the first
    colour of the multi-category palette and the posture line colour,
    so charts follow the template. The Default accent IS the old
    palette's first entry (#1f2937), so Default charts are unchanged.
    """
    suffix = _chart_scope_suffix(options)
    # The categorical palette, led by the template accent.
    categorical = [accent, *CHART_CATEGORICAL[1:]]
    total_findings = len(findings)
    out: dict[str, dict] = {}

    def _cap(title, total):
        # The chart's Heading3 carries the title; the caption line
        # under the chart states only the scope (brief §4.3).
        return f"{total} in scope{suffix}"

    # -- Findings charts -------------------------------------------------
    sev_values = [sev_counts[s] for s in SEVERITIES]
    out["chart_severity"] = _chart_dataset(
        "bar", CHART_TITLES["chart_severity"],
        [s.title() for s in SEVERITIES], sev_values,
        colours=[SEVERITY_HEX[s] for s in SEVERITIES],
        caption=_cap(CHART_TITLES["chart_severity"], total_findings),
        empty=CHART_EMPTY["chart_severity"] if total_findings == 0 else None)

    # Posture: whole-network scores (device_id IS NULL), in the report's
    # date range or the last 30 points. Never a flat line at 100 for a
    # period with no scores, never interpolated across a gap.
    try:
        pq = db.query(PostureHistory).filter(
            PostureHistory.device_id.is_(None))
        df = _parse_dt(options.get("date_from"))
        dt = _parse_dt(options.get("date_to"))
        if df:
            pq = pq.filter(PostureHistory.computed_at >= df)
        if dt:
            pq = pq.filter(PostureHistory.computed_at <= dt)
        points = pq.order_by(PostureHistory.computed_at).all()
        if not df and not dt:
            points = points[-30:]
    except Exception:
        points = []
    p_labels = [p.computed_at.date().isoformat() if p.computed_at else ""
                for p in points]
    p_values = [p.score for p in points]
    if not points:
        p_empty = CHART_EMPTY["chart_posture"]
    elif len(points) == 1:
        p_empty = CHART_POSTURE_ONE_POINT
    else:
        p_empty = None
    out["chart_posture"] = _chart_dataset(
        "line", CHART_TITLES["chart_posture"], p_labels,
        series=[{"name": "Posture score", "values": p_values}],
        colours=[accent],
        caption=_cap(CHART_TITLES["chart_posture"], len(points)),
        empty=p_empty)

    # Scans in scope, grouped by status. Scan-scoped report: that scan
    # only; otherwise every scan (in the date range when one is set).
    try:
        if scan is not None:
            scope_scans = [scan]
        else:
            sq = db.query(Scan)
            df = _parse_dt(options.get("date_from"))
            dt = _parse_dt(options.get("date_to"))
            if df:
                sq = sq.filter(Scan.created_at >= df)
            if dt:
                sq = sq.filter(Scan.created_at <= dt)
            scope_scans = sq.all()
    except Exception:
        scope_scans = []
    outcome_counts: dict[str, int] = {}
    for s in scope_scans:
        st = str(getattr(s.status, "value", s.status) or "")
        if st in ("completed", "failed", "running"):
            outcome_counts[st] = outcome_counts.get(st, 0) + 1
    o_labels = [s.title() for s in ("completed", "failed", "running")
                if outcome_counts.get(s, 0) > 0]
    o_values = [outcome_counts[s] for s in ("completed", "failed", "running")
                if outcome_counts.get(s, 0) > 0]
    o_colours = {"completed": "#22c55e", "failed": "#ef4444",
                 "running": "#f59e0b"}
    out["chart_outcome"] = _chart_dataset(
        "donut", CHART_TITLES["chart_outcome"], o_labels, o_values,
        colours=[o_colours[s] for s in ("completed", "failed", "running")
                 if outcome_counts.get(s, 0) > 0],
        caption=_cap(CHART_TITLES["chart_outcome"],
                     sum(outcome_counts.values())),
        empty=CHART_EMPTY["chart_outcome"]
        if not outcome_counts else None)

    # -- Device / port charts --------------------------------------------
    os_counts: dict[str, int] = {}
    for r in rows:
        os_counts[r["os"] or "Unknown"] = os_counts.get(r["os"] or "Unknown", 0) + 1
    os_sorted = _sorted_counts(os_counts)
    out["chart_os"] = _chart_dataset(
        "pie", CHART_TITLES["chart_os"],
        [k for k, _ in os_sorted], [v for _, v in os_sorted],
        colours=[categorical[i % len(categorical)]
                 for i in range(len(os_sorted))],
        caption=_cap(CHART_TITLES["chart_os"], len(rows)),
        empty=CHART_EMPTY["chart_os"] if not rows else None)

    # Asset class: rows carry device_id; one lookup maps them to their
    # class, labelled by class name, NULL → "Unclassified".
    class_counts: dict[str, int] = {}
    if rows:
        try:
            ids = [uuid.UUID(r["device_id"]) for r in rows if r.get("device_id")]
            devs = db.query(Device).filter(Device.id.in_(ids)).all() if ids else []
            cls_ids = {d.id: d.asset_class_id for d in devs}
            names = {}
            want = {c for c in cls_ids.values() if c is not None}
            if want:
                names = {c.id: c.name for c in
                         db.query(AssetClass).filter(AssetClass.id.in_(list(want))).all()}
            for r in rows:
                cid = cls_ids.get(uuid.UUID(r["device_id"])) if r.get("device_id") else None
                label = names.get(cid, "Unclassified") if cid else "Unclassified"
                class_counts[label] = class_counts.get(label, 0) + 1
        except Exception:
            class_counts = {}
    cl_sorted = _sorted_counts(class_counts)
    out["chart_class"] = _chart_dataset(
        "bar", CHART_TITLES["chart_class"],
        [k for k, _ in cl_sorted], [v for _, v in cl_sorted],
        colours=[categorical[i % len(categorical)]
                 for i in range(len(cl_sorted))],
        caption=_cap(CHART_TITLES["chart_class"], len(rows)),
        empty=CHART_EMPTY["chart_class"] if not rows else None)

    top_services = (services or [])[:10]
    out["chart_services"] = _chart_dataset(
        "bar", CHART_TITLES["chart_services"],
        [s["service"] for s in top_services],
        [s["count"] for s in top_services],
        colours=[categorical[i % len(categorical)]
                 for i in range(len(top_services))],
        caption=_cap(CHART_TITLES["chart_services"],
                     sum(s["count"] for s in top_services)),
        empty=CHART_EMPTY["chart_services"] if not top_services else None)

    port_counts: dict[int, set] = {}
    for r in rows:
        for p in r.get("port_rows") or []:
            if p["state"] != "open":
                continue
            port_counts.setdefault(p["port"], set()).add(p["ip"])
    port_sorted = sorted(port_counts.items(),
                         key=lambda kv: (-len(kv[1]), kv[0]))[:10]
    out["chart_ports"] = _chart_dataset(
        "bar", CHART_TITLES["chart_ports"],
        [str(p) for p, _ in port_sorted],
        [len(hosts) for _, hosts in port_sorted],
        colours=[categorical[i % len(categorical)]
                 for i in range(len(port_sorted))],
        caption=_cap(CHART_TITLES["chart_ports"],
                     sum(len(h) for _, h in port_sorted)),
        empty=CHART_EMPTY["chart_ports"] if not port_sorted else None)

    # -- Vulnerability detail charts --------------------------------------
    cvss_bands = ["9.0–10", "7.0–8.9", "4.0–6.9", "0.1–3.9", "No CVE"]
    band_counts = {b: 0 for b in cvss_bands}
    for f in findings:
        score = f.get("cvss_score")
        if score is None:
            band_counts["No CVE"] += 1
        elif score >= 9.0:
            band_counts["9.0–10"] += 1
        elif score >= 7.0:
            band_counts["7.0–8.9"] += 1
        elif score >= 4.0:
            band_counts["4.0–6.9"] += 1
        else:
            band_counts["0.1–3.9"] += 1
    out["chart_cvss"] = _chart_dataset(
        "bar", CHART_TITLES["chart_cvss"], cvss_bands,
        [band_counts[b] for b in cvss_bands],
        colours=["#dc2626", "#ea580c", "#d97706", "#0284c7", "#64748b"],
        caption=_cap(CHART_TITLES["chart_cvss"], total_findings),
        empty=CHART_EMPTY["chart_cvss"] if total_findings == 0 else None)

    source_labels = {"nuclei": "Nuclei", "zap": "ZAP",
                     "metasploit": "Metasploit", "nse": "NSE",
                     "default-creds": "Default creds"}
    src_counts: dict[str, int] = {}
    for f in findings:
        s = str(f.get("source") or "nuclei").lower()
        if s not in source_labels:
            s = "nuclei"
        src_counts[source_labels[s]] = src_counts.get(source_labels[s], 0) + 1
    src_sorted = _sorted_counts(src_counts)
    out["chart_source"] = _chart_dataset(
        "bar", CHART_TITLES["chart_source"],
        [k for k, _ in src_sorted], [v for _, v in src_sorted],
        colours=[categorical[i % len(categorical)]
                 for i in range(len(src_sorted))],
        caption=_cap(CHART_TITLES["chart_source"], total_findings),
        empty=CHART_EMPTY["chart_source"] if total_findings == 0 else None)

    host_counts: dict[str, int] = {}
    for f in findings:
        h = f.get("host") or "Unknown"
        host_counts[h] = host_counts.get(h, 0) + 1
    host_sorted = _sorted_counts(host_counts)[:10]
    out["chart_hosts"] = _chart_dataset(
        "bar", CHART_TITLES["chart_hosts"],
        [k for k, _ in host_sorted], [v for _, v in host_sorted],
        colours=[categorical[i % len(categorical)]
                 for i in range(len(host_sorted))],
        caption=_cap(CHART_TITLES["chart_hosts"], total_findings),
        empty=CHART_EMPTY["chart_hosts"] if total_findings == 0 else None)

    # -- Port-change charts -----------------------------------------------
    opened = len([c for c in changes if c["event_type"] == "port_opened"])
    closed = len([c for c in changes if c["event_type"] == "port_closed"])
    out["chart_changes"] = _chart_dataset(
        "bar", CHART_TITLES["chart_changes"], ["Opened", "Closed"],
        [opened, closed], colours=["#059669", "#dc2626"],
        caption=_cap(CHART_TITLES["chart_changes"], opened + closed),
        empty=CHART_EMPTY["chart_changes"]
        if opened + closed == 0 else None)

    per_day: dict[str, dict] = {}
    for c in changes:
        if c["event_type"] not in ("port_opened", "port_closed"):
            continue
        day = str(c.get("created_at") or "")[:10] or "undated"
        per_day.setdefault(day, {"opened": 0, "closed": 0})
        per_day[day]["opened" if c["event_type"] == "port_opened"
                    else "closed"] += 1
    t_days = sorted(per_day)
    out["chart_trend"] = _chart_dataset(
        "grouped", CHART_TITLES["chart_trend"], t_days,
        series=[{"name": "Opened",
                 "values": [per_day[d]["opened"] for d in t_days]},
                {"name": "Closed",
                 "values": [per_day[d]["closed"] for d in t_days]}],
        colours=["#059669", "#dc2626"],
        caption=_cap(CHART_TITLES["chart_trend"], opened + closed),
        empty=CHART_EMPTY["chart_trend"] if not t_days else None)

    # -- ARP charts (read ctx["arp"] only) ---------------------------------
    if arp is not None:
        vendors = (arp.get("vendors") or [])[:10]
        out["chart_vendors"] = _chart_dataset(
            "bar", CHART_TITLES["chart_vendors"],
            [v["vendor"] for v in vendors],
            [v["count"] for v in vendors],
            colours=[categorical[i % len(categorical)]
                     for i in range(len(vendors))],
            caption=_cap(CHART_TITLES["chart_vendors"],
                         sum(v["count"] for v in vendors)),
            empty=CHART_EMPTY["chart_vendors"] if not vendors else None)

        entries = arp.get("entries") or []
        src_counts2: dict[str, int] = {}
        if_counts: dict[str, int] = {}
        for e in entries:
            src_counts2[e.get("source_name") or "Unknown source"] = \
                src_counts2.get(e.get("source_name") or "Unknown source", 0) + 1
            iface = e.get("interface") or "No interface"
            if_counts[iface] = if_counts.get(iface, 0) + 1
        s2_sorted = _sorted_counts(src_counts2)
        out["chart_arp_sources"] = _chart_dataset(
            "bar", CHART_TITLES["chart_arp_sources"],
            [k for k, _ in s2_sorted], [v for _, v in s2_sorted],
            colours=[categorical[i % len(categorical)]
                     for i in range(len(s2_sorted))],
            caption=_cap(CHART_TITLES["chart_arp_sources"], len(entries)),
            empty=CHART_EMPTY["chart_arp_sources"] if not entries else None)
        i_sorted = _sorted_counts(if_counts)
        out["chart_interfaces"] = _chart_dataset(
            "bar", CHART_TITLES["chart_interfaces"],
            [k for k, _ in i_sorted], [v for _, v in i_sorted],
            colours=[categorical[i % len(categorical)]
                     for i in range(len(i_sorted))],
            caption=_cap(CHART_TITLES["chart_interfaces"], len(entries)),
            empty=CHART_EMPTY["chart_interfaces"] if not entries else None)

        daily = arp.get("daily_counts") or []
        out["chart_arp_changes"] = _chart_dataset(
            "grouped", CHART_TITLES["chart_arp_changes"],
            [d["date"] for d in daily],
            series=[{"name": "New hosts",
                     "values": [d["new"] for d in daily]},
                    {"name": "MACs changed",
                     "values": [d["changed"] for d in daily]},
                    {"name": "Gone stale",
                     "values": [d["stale"] for d in daily]}],
            colours=["#2563eb", "#d97706", "#64748b"],
            caption=_cap(CHART_TITLES["chart_arp_changes"],
                         sum(d["new"] + d["changed"] + d["stale"]
                             for d in daily)),
            empty=CHART_EMPTY["chart_arp_changes"] if not daily else None)

        chg_src: dict[str, int] = {}
        for c in arp.get("changes") or []:
            s = c.get("source_name") or "Unknown source"
            chg_src[s] = chg_src.get(s, 0) + 1
        cs_sorted = _sorted_counts(chg_src)
        out["chart_arp_change_sources"] = _chart_dataset(
            "bar", CHART_TITLES["chart_arp_change_sources"],
            [k for k, _ in cs_sorted], [v for _, v in cs_sorted],
            colours=[categorical[i % len(categorical)]
                     for i in range(len(cs_sorted))],
            caption=_cap(CHART_TITLES["chart_arp_change_sources"],
                         len(arp.get("changes") or [])),
            empty=CHART_EMPTY["chart_arp_change_sources"]
            if not (arp.get("changes") or []) else None)

        conf = arp.get("conflicts") or []
        resolved = arp.get("resolved") or []
        conf_src: dict[str, dict] = {}
        for r in conf:
            s = r.get("source_name") or "Unknown source"
            conf_src.setdefault(s, {"pending": 0, "resolved": 0})["pending"] += 1
        for r in resolved:
            s = r.get("source_name") or "not recorded"
            conf_src.setdefault(s, {"pending": 0, "resolved": 0})["resolved"] += 1
        conf_labels = [k for k, v in
                       sorted(conf_src.items(),
                              key=lambda kv: (-(kv[1]["pending"] + kv[1]["resolved"]),
                                              kv[0]))]
        out["chart_conflicts"] = _chart_dataset(
            "stacked", CHART_TITLES["chart_conflicts"], conf_labels,
            series=[{"name": "Pending",
                     "values": [conf_src[s]["pending"] for s in conf_labels]},
                    {"name": "Resolved",
                     "values": [conf_src[s]["resolved"] for s in conf_labels]}],
            colours=["#d97706", "#059669"],
            caption=_cap(CHART_TITLES["chart_conflicts"],
                         len(conf) + len(resolved)),
            empty=CHART_EMPTY["chart_conflicts"]
            if not conf and not resolved else None)

        now = datetime.utcnow()
        age_counts = {"< 1 day": 0, "1–7 days": 0, "> 7 days": 0}
        for r in conf:
            fs = r.get("first_seen")
            if not fs:
                continue
            try:
                age = (now - fs.replace(tzinfo=None)).days
            except Exception:
                continue
            if age < 1:
                age_counts["< 1 day"] += 1
            elif age <= 7:
                age_counts["1–7 days"] += 1
            else:
                age_counts["> 7 days"] += 1
        out["chart_age"] = _chart_dataset(
            "bar", CHART_TITLES["chart_age"],
            list(age_counts), list(age_counts.values()),
            colours=["#2563eb", "#d97706", "#dc2626"],
            caption=_cap(CHART_TITLES["chart_age"], len(conf)),
            empty=CHART_EMPTY["chart_age"] if not conf else None)

        sources = arp.get("sources") or []
        run_labels, run_ok, run_fail = [], [], []
        try:
            src_ids = [uuid.UUID(s["id"]) for s in sources if s.get("id")]
            all_runs = (db.query(ArpSyncRun)
                        .filter(ArpSyncRun.source_id.in_(src_ids))
                        .order_by(ArpSyncRun.started_at.desc()).all()
                        if src_ids else [])
        except Exception:
            all_runs = []
        for s in sources:
            try:
                sid = uuid.UUID(s["id"])
            except Exception:
                continue
            last10 = [r for r in all_runs if r.source_id == sid][:10]
            run_labels.append(s["name"])
            run_ok.append(len([r for r in last10 if r.status == "completed"]))
            run_fail.append(len([r for r in last10 if r.status == "failed"]))
        out["chart_runs"] = _chart_dataset(
            "grouped", CHART_TITLES["chart_runs"], run_labels,
            series=[{"name": "Succeeded", "values": run_ok},
                    {"name": "Failed", "values": run_fail}],
            colours=["#059669", "#dc2626"],
            caption=_cap(CHART_TITLES["chart_runs"],
                         sum(run_ok) + sum(run_fail)),
            empty=CHART_EMPTY["chart_runs"] if not sources else None)
    return out


def _is_discovery_type(report_type: str | None) -> bool:
    return report_type in DISCOVERY_TYPES


def _patch_build(db: Session, options: dict) -> dict:
    """The patch context for one report (1.28.0, brief §9): summary
    counts, per-device rows, not-covered/unknown rows and the
    per-CVE appendix, from services/patch.py (cache-only — a report
    never blocks on NVD)."""
    from .patch import build_patch_report

    return build_patch_report(db, options)


def _config_drift_build(db: Session, options: dict) -> dict:
    """The drift context for one report (1.29.0, brief §11): open
    drift by severity, per-finding rows, scope note. Counts and
    summaries only — no secret values, no raw configs."""
    from .config_drift import build_config_drift_report

    return build_config_drift_report(db, options)


def _discovery_range(options: dict):
    """(date_from, date_to) datetimes from the report options, or None."""
    from datetime import datetime as _dt
    out = []
    for key in ("date_from", "date_to"):
        raw = options.get(key)
        if not raw:
            out.append(None)
            continue
        try:
            out.append(_dt.fromisoformat(str(raw).replace("Z", "+00:00")))
        except ValueError:
            out.append(None)
    return out[0], out[1]


def _discovery_build(db: Session, report: Report, report_type: str,
                     options: dict) -> dict:
    """Deep Discovery report data (1.27.0, brief §7). One builder for
    the seven new types; each type reads only its own keys. Empty
    tables produce honest empty states, never invented rows."""
    from ..models import (CorrelationConflict, CorrelationRun, Device,
                          DeviceInterface, DeviceNeighbour, DeviceRoute,
                          DeviceVlan, DiscoveryChange, FirewallNat,
                          FirewallRule, FirewallVpn, FlowRecord)
    date_from, date_to = _discovery_range(options)
    view = (options.get("view") or "combined").strip().lower()
    vlan = options.get("vlan")
    change_type = options.get("change_type")
    conflict_type = options.get("conflict_type")
    firewall_id = options.get("firewall_id")
    ctx: dict = {"type": report_type, "view": view}
    scope_bits = []
    if date_from or date_to:
        scope_bits.append(f"range {date_from or '…'} to {date_to or '…'}")
    if view:
        scope_bits.append(f"view {view}")
    if vlan is not None:
        scope_bits.append(f"VLAN {vlan}")
    if change_type:
        scope_bits.append(f"change type {change_type}")
    if conflict_type:
        scope_bits.append(f"conflict type {conflict_type}")
    if firewall_id:
        scope_bits.append(f"firewall {firewall_id}")
    ctx["scope_note"] = ("Deep Discovery report"
                         + (": " + "; ".join(scope_bits) if scope_bits else
                            " — whole network"))
    if report_type == "topology":
        devices = db.query(Device).filter(Device.archived == False).all()  # noqa: E712
        neighbours = db.query(DeviceNeighbour).order_by(
            DeviceNeighbour.discovered_at.desc()).limit(500).all()
        interfaces = db.query(DeviceInterface).count()
        routes = db.query(DeviceRoute).count()
        vlans = sorted({v.vlan_id for v in db.query(DeviceVlan).all()
                        if v.vlan_id is not None})
        subnets = sorted({f"{r.destination}/{r.netmask}"
                          for r in db.query(DeviceRoute).all()
                          if r.destination} | {
                          f"{r.destination}"
                          for r in db.query(DeviceRoute).all()
                          if r.destination and not r.netmask})
        flow_pairs = db.query(FlowRecord.src_ip, FlowRecord.dst_ip).distinct().count()
        confirmed = len([n for n in neighbours
                         if (n.link_type or "confirmed") == "confirmed"])
        inferred = len([n for n in neighbours
                        if n.link_type == "inferred"])
        by_id = {str(d.id): d for d in devices}
        nb_rows = []
        for n in neighbours:
            src = by_id.get(str(n.device_id))
            nb_rows.append({
                "device": (src.ip if src else "?"),
                "neighbour": n.neighbour_ip or n.neighbour_name or "?",
                "protocol": (n.protocol or "").upper(),
                "local_port": n.local_port or "—",
                "remote_port": n.neighbour_port or "—",
                "link_type": n.link_type or "confirmed",
                "source": n.source or "snmp"})
        ctx.update({
            "device_count": len(devices), "interface_count": interfaces,
            "route_count": routes, "vlans": vlans, "subnets": subnets,
            "confirmed_edges": confirmed, "inferred_edges": inferred,
            "observed_edges": flow_pairs, "neighbours": nb_rows,
            "empty_state": ("No neighbour or interface data yet — run "
                            "SNMP deep discovery or a neighbours run first."),
        })
    elif report_type == "device-detail":
        device_id = options.get("device_id") or getattr(report, "device_id", None)
        if not device_id:
            raise ValueError(
                "device-detail report needs a device — pick one first")
        try:
            device = db.query(Device).filter(
                Device.id == uuid.UUID(str(device_id))).first()
        except ValueError:
            device = None
        if device is None:
            raise ValueError(f"device {device_id!r} not found")
        ctx["device"] = {
            "ip": device.ip, "hostname": device.hostname,
            "mac": device.mac_address, "os": device.os_name,
            "vendor": device.mac_vendor, "status": device.status,
            "sources": device.device_sources or {},
            "correlation_status": device.correlation_status or "unverified",
            "sysdescr": device.snmp_sysdescr,
            "wmi_os": device.wmi_os_name, "wmi_hostname": device.wmi_hostname}
        ctx["interfaces"] = [{
            "name": i.name or "—", "description": i.description or "—",
            "mac": i.mac_address or "—",
            "ips": ", ".join(i.ip_addresses or []) or "—",
            "speed": i.speed or "—", "status": i.status or "—",
            "vlan": i.vlan_id if i.vlan_id is not None else "—",
            "poe": i.poe_status or "—"} for i in
            db.query(DeviceInterface).filter(
                DeviceInterface.device_id == device.id).all()]
        ctx["vlans"] = [{
            "vlan": v.vlan_id, "name": v.name or "—",
            "ports": ", ".join(str(p) for p in (v.ports or [])) or "—",
            "status": v.status or "—"} for v in
            db.query(DeviceVlan).filter(
                DeviceVlan.device_id == device.id).all()]
        ctx["routes"] = [{
            "destination": r.destination, "netmask": r.netmask or "—",
            "gateway": r.gateway or "—", "interface": r.interface or "—",
            "protocol": r.protocol or "—"} for r in
            db.query(DeviceRoute).filter(
                DeviceRoute.device_id == device.id).all()]
        ctx["neighbours"] = [{
            "neighbour": n.neighbour_ip or n.neighbour_name or "?",
            "protocol": (n.protocol or "").upper(),
            "local_port": n.local_port or "—",
            "remote_port": n.neighbour_port or "—",
            "link_type": n.link_type or "confirmed"} for n in
            db.query(DeviceNeighbour).filter(
                DeviceNeighbour.device_id == device.id).all()]
        ctx["changes"] = [{
            "type": c.change_type, "description": c.description,
            "old": c.old_value or "—", "new": c.new_value or "—",
            "severity": c.severity or "—",
            "at": c.created_at.isoformat() if c.created_at else "—"}
            for c in db.query(DiscoveryChange).filter(
                DiscoveryChange.device_id == device.id)
            .order_by(DiscoveryChange.created_at.desc()).limit(100).all()]
    elif report_type == "change":
        q = db.query(DiscoveryChange)
        if change_type:
            q = q.filter(DiscoveryChange.change_type == change_type)
        if date_from:
            q = q.filter(DiscoveryChange.created_at >= date_from)
        if date_to:
            q = q.filter(DiscoveryChange.created_at < date_to)
        rows = q.order_by(DiscoveryChange.created_at.desc()).limit(1000).all()
        dev_ids = {str(c.device_id) for c in rows if c.device_id}
        devs = {str(d.id): d.ip for d in db.query(Device).filter(
            Device.id.in_([uuid.UUID(i) for i in dev_ids])).all()} if dev_ids else {}
        ctx["changes"] = [{
            "device": devs.get(str(c.device_id), "—"),
            "type": c.change_type, "description": c.description,
            "old": c.old_value or "—", "new": c.new_value or "—",
            "severity": c.severity or "—",
            "at": c.created_at.isoformat() if c.created_at else "—",
            "acknowledged": "yes" if c.acknowledged else "no"} for c in rows]
        ctx["change_count"] = len(rows)
        by_type: dict[str, int] = {}
        for c in rows:
            by_type[c.change_type] = by_type.get(c.change_type, 0) + 1
        ctx["by_type"] = sorted(by_type.items(), key=lambda kv: -kv[1])
    elif report_type == "correlation":
        q = db.query(CorrelationConflict)
        if conflict_type:
            q = q.filter(CorrelationConflict.conflict_type == conflict_type)
        if date_from:
            q = q.filter(CorrelationConflict.created_at >= date_from)
        if date_to:
            q = q.filter(CorrelationConflict.created_at < date_to)
        conflicts = q.order_by(CorrelationConflict.created_at.desc()).limit(500).all()
        dev_ids = {str(c.device_id) for c in conflicts if c.device_id}
        devs = {str(d.id): d.ip for d in db.query(Device).filter(
            Device.id.in_([uuid.UUID(i) for i in dev_ids])).all()} if dev_ids else {}
        ctx["conflicts"] = [{
            "device": devs.get(str(c.device_id), "—"),
            "type": c.conflict_type, "field": c.field or "—",
            "values": c.values or {}, "sources": c.sources or [],
            "severity": c.severity or "—", "status": c.status,
            "at": c.created_at.isoformat() if c.created_at else "—"}
            for c in conflicts]
        ctx["open_conflicts"] = len([c for c in conflicts if c.status == "open"])
        ctx["runs"] = [{
            "trigger": r.trigger, "devices_checked": r.devices_checked,
            "fields_merged": r.fields_merged,
            "devices_merged": r.devices_merged,
            "conflicts_opened": r.conflicts_opened,
            "status": r.status,
            "at": r.started_at.isoformat() if r.started_at else "—"}
            for r in db.query(CorrelationRun).order_by(
                CorrelationRun.started_at.desc()).limit(10).all()]
        from ..models import DeviceFieldProvenance
        prov = db.query(DeviceFieldProvenance).all()
        per_field: dict[tuple, set] = {}
        for p in prov:
            per_field.setdefault((str(p.device_id), p.field), set()).add(
                p.source_engine)
        coverage = {"0 sources": 0, "1 source": 0, "2+ sources": 0}
        for _key, sources in per_field.items():
            coverage["2+ sources" if len(sources) >= 2 else "1 source"] += 1
        ctx["provenance_coverage"] = coverage
        ctx["provenance_fields"] = len(per_field)
    elif report_type in ("firewall-rules", "firewall-nat", "firewall-security"):
        rule_q = db.query(FirewallRule)
        nat_q = db.query(FirewallNat)
        if firewall_id:
            try:
                fid = uuid.UUID(str(firewall_id))
                rule_q = rule_q.filter(FirewallRule.device_id == fid)
                nat_q = nat_q.filter(FirewallNat.device_id == fid)
            except ValueError:
                pass
        rules = rule_q.order_by(FirewallRule.order_index).all()
        dev_ids = {str(r.device_id) for r in rules}
        devs = {str(d.id): d.ip for d in db.query(Device).filter(
            Device.id.in_([uuid.UUID(i) for i in dev_ids])).all()} if dev_ids else {}
        seen_keys: set = set()
        rule_rows = []
        for r in rules:
            key = (r.source, r.destination, r.service, r.action)
            shadowed = key in seen_keys
            seen_keys.add(key)
            any_any = (r.source or "").strip().lower() in ("any", "0.0.0.0/0", "*", "") and \
                (r.destination or "").strip().lower() in ("any", "0.0.0.0/0", "*", "")
            wan_mgmt = any_any and (r.port or "") and any(
                p.strip() in ("22", "443", "8443") for p in str(r.port).split(","))
            rule_rows.append({
                "device": devs.get(str(r.device_id), "—"),
                "order": r.order_index if r.order_index is not None else "—",
                "source": r.source or "—", "destination": r.destination or "—",
                "service": r.service or "—", "port": r.port or "—",
                "action": r.action or "—",
                "enabled": "yes" if r.enabled else "no",
                "log": "yes" if r.log else "no",
                "hits": r.hit_count if r.hit_count is not None else "—",
                "flags": ", ".join(f for f, on in (
                    ("any-any", any_any), ("WAN management", wan_mgmt),
                    ("shadowed", shadowed),
                    ("unused", (r.hit_count or 0) == 0),
                    ("logging off", not r.log)) if on) or "—"})
        ctx["rules"] = rule_rows
        ctx["any_any_count"] = len([r for r in rule_rows if "any-any" in r["flags"]])
        ctx["wan_mgmt_count"] = len([r for r in rule_rows if "WAN management" in r["flags"]])
        ctx["unused_count"] = len([r for r in rule_rows if "unused" in r["flags"]])
        ctx["shadowed_count"] = len([r for r in rule_rows if "shadowed" in r["flags"]])
        rule_dests = {r.destination for r in rules if r.destination}
        nat_rows = []
        for n in nat_q.all():
            nat_rows.append({
                "device": devs.get(str(n.device_id), "—"),
                "kind": n.kind or "—", "source": n.source or "—",
                "destination": n.destination or "—",
                "translated": n.translated or "—", "port": n.port or "—",
                "enabled": "yes" if n.enabled else "no",
                "matching_rule": "yes" if (n.destination in rule_dests) else "NO — no matching firewall rule"})
        ctx["nat"] = nat_rows
        ctx["nat_no_rule_count"] = len([n for n in nat_rows
                                        if n["matching_rule"].startswith("NO")])
        vpns = db.query(FirewallVpn).all()
        if firewall_id:
            try:
                fid = uuid.UUID(str(firewall_id))
                vpns = [v for v in vpns if str(v.device_id) == str(fid)]
            except ValueError:
                pass
        ctx["vpn_down_count"] = len([v for v in vpns if (v.status or "") == "down"])
        ctx["vpn_total"] = len(vpns)
        ctx["rule_count"] = len(rule_rows)
        ctx["nat_count"] = len(nat_rows)
    return ctx


def build_report_context(db: Session, report: Report, options: dict) -> dict:
    """All data a report needs, computed once and shared by PDF + CSV
    so the two formats can never disagree."""
    report_type = normalise_report_type(report.report_type)
    # ARP reports (1.16.0): an engine value on an ARP report is a
    # 400 at the API — generation fails honestly too, never silently
    # ignoring the scope.
    if _is_arp_type(report_type) and (
            options.get("engine") or getattr(report, "engine", None)):
        raise ValueError(
            "ARP reports do not take an engine scope")
    # Engine scope (1.10.1): resolve the run first — a missing run is
    # a loud failure (LookupError), never a report for another run.
    # For masscan/zmap the run id IS the scan id, so the existing
    # scan linkage below works unchanged once scan is set.
    engine_info = None
    engine = options.get("engine") or getattr(report, "engine", None)
    engine_run_id = options.get("engine_run_id") or getattr(report, "engine_run_id", None)
    if engine:
        if not engine_run_id:
            raise ValueError(f"engine report for {engine!r} has no engine_run_id")
        engine_info = resolve_engine_run(db, engine, engine_run_id)
        if engine_info["scan"] is not None:
            options = {**options, "scan_id": str(engine_info["scan"].id)}
        results = engine_results(db, engine, engine_run_id)
        engine_info["results"] = results
        engine_info["device_ips"] = _engine_device_ips(
            engine, engine_info["target"], results)
        engine_info["discovered"] = engine_discovered(
            db, engine, engine_info["target"], results)
        engine_info["finding_hosts"] = _engine_finding_hosts(
            engine, engine_info["target"], results)
    # Master Scan scope (1.30.11, brief §7.1): resolve the master run
    # first — a missing run is a loud failure (LookupError), never a
    # report for another run's data. The run's stages give the exact
    # finding attribution (engine_run_id / scan_id) and the device
    # IPs the report covers.
    master_info = None
    if report_type == "master":
        master_run_id = options.get("master_run_id") or getattr(
            report, "master_run_id", None)
        if not master_run_id:
            raise ValueError("master report needs a master_run_id")
        from ..services.master_scan import (
            build_master_funnel, resolve_master_run, stages_of)
        try:
            master_run = resolve_master_run(db, master_run_id)
        except LookupError as e:
            raise ValueError(str(e))
        master_stages = stages_of(db, master_run)
        run_ids = [str(s.run_id) for s in master_stages if s.run_id]
        scan_ids = [str(s.scan_id) for s in master_stages if s.scan_id]
        device_ips: list[str] = []
        for s in master_stages:
            for t in (s.targets or []):
                if _is_ip(str(t)) and str(t) not in device_ips:
                    device_ips.append(str(t))
            detail = dict(s.trigger_detail or {})
            for key in ("ips", "hosts"):
                for t in (detail.get(key) or []):
                    if _is_ip(str(t)) and str(t) not in device_ips:
                        device_ips.append(str(t))
        for t in (master_run.expanded_targets or []):
            if _is_ip(str(t)) and str(t) not in device_ips:
                device_ips.append(str(t))
        master_info = {
            "run_id": str(master_run.id),
            "run": master_run,
            "stages": [{
                "seq": s.seq, "engine": s.engine,
                "trigger": s.trigger or "plan",
                "status": s.status,
                "run_id": str(s.run_id) if s.run_id else None,
                "scan_id": str(s.scan_id) if s.scan_id else None,
                "targets": list(s.targets or []),
                "counts": dict(s.result_counts or {}),
                "error": s.error,
                "elapsed_seconds": s.elapsed_seconds,
            } for s in master_stages],
            "funnel": build_master_funnel(db, master_run),
            "engine_run_ids": run_ids,
            "scan_ids": scan_ids,
            "device_ips": device_ips,
        }
    scan = None
    scan_id = options.get("scan_id") or getattr(report, "scan_id", None)
    if scan_id:
        try:
            scan = db.query(Scan).filter(Scan.id == uuid.UUID(str(scan_id))).first()
        except ValueError:
            scan = None
    rows, scope_note = _rows(db, report, options, scan=scan, engine_info=engine_info,
                             master_info=master_info)
    findings = _finding_rows(db, report, options, scan=scan, engine_info=engine_info,
                             master_info=master_info)
    if engine_info is not None:
        if engine_info["scan"] is not None:
            # Scan-engine: port changes are the history events inside
            # this run's own window (port_opened rows _upsert_results
            # wrote while the run ran) — not all history.
            changes = _port_change_rows(db, options, scan=scan)
        else:
            # Table engines write no ports and no DeviceHistory rows,
            # so there are no port changes to report for them — [] and
            # an honest note, never the whole inventory's history.
            changes = []
        if engine_info["engine"] == "traceroute":
            scope_note += (" This is the forward path from this MosNIC "
                           "server; replies may return by a different "
                           "route. A hop that does not reply is not "
                           "necessarily down, and intermediate hops are "
                           "path evidence, not inventory devices.")
        elif engine_info["scan"] is None:
            scope_note += (" Findings are attributed by engine and host: "
                           "the runners store no per-run id on findings, so "
                           "findings from other runs of the same engine "
                           "against the same host are included.")
    else:
        changes = _port_change_rows(db, options, scan=scan if report_type in ("scan", "port-changes") else None)
    if master_info is not None:
        # A master report has no single-scan window to compare
        # against — port changes are the stages' own Port rows,
        # already in the devices/ports tables. Never show the
        # whole-network history here.
        changes = []
        prev_note = ("No previous-run comparison for master scans — "
                     "this report lists what this run found.")
    sev_counts = {sev: 0 for sev in SEVERITIES}
    for f in findings:
        if f["severity"] in sev_counts:
            sev_counts[f["severity"]] += 1
    # 1.23.0 IOC findings (source="misp-ioc", scan_id NULL): they are
    # already in `findings` above on the whole-network path — the
    # query has no scan_id filter there, so no query fix was needed.
    # The executive summary names them explicitly below.
    ioc_findings = [f for f in findings if f.get("source") == "misp-ioc"]
    ioc_critical = len([f for f in ioc_findings
                        if f.get("severity") == "critical"])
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
    if engine_info is not None and engine_info["scan"] is not None:
        prev_note = f"No previous {engine_info['label']} run to compare with."
    changes_since_prev: list[dict] = []
    if engine_info is not None and engine_info["scan"] is None:
        # Table engines: no per-run port history exists, so there is
        # nothing honest to compare against — say so.
        prev_note = (f"No previous-run comparison for {engine_info['label']} "
                     f"runs — this report lists what this run found.")
    elif scan is not None:
        prev_q = db.query(Scan).filter(Scan.status == ScanStatus.COMPLETED,
                                       Scan.id != scan.id)
        if engine_info is not None:
            # Same-engine comparison only: a masscan report compares
            # with the previous masscan run, not with an unrelated
            # nmap scan that happened in between.
            prev_q = prev_q.filter(Scan.scan_type == engine_info["engine"])
        prev = prev_q.order_by(Scan.end_time.desc()).first()
        if prev is not None and getattr(prev, "end_time", None):
            try:
                since_q = db.query(DeviceHistory).filter(
                    DeviceHistory.created_at > prev.end_time,
                    DeviceHistory.event_type.in_(
                        ("port_opened", "port_closed", "new_host", "new_device", "host_lost")))
                if getattr(scan, "end_time", None):
                    since_q = since_q.filter(DeviceHistory.created_at <= scan.end_time)
                since = since_q.all()
                changes_since_prev = [{
                    "event_type": r.event_type, "description": r.description or "",
                    "created_at": r.created_at.isoformat() if r.created_at else "",
                } for r in since]
                prev_label = (f"the previous {engine_info['label']} run"
                              if engine_info is not None
                              else "the previous completed scan")
                prev_note = (f"Compared with {prev_label} "
                             f"({prev.id}, ended {prev.end_time.isoformat()}): "
                             f"{len(changes_since_prev)} change(s) since.")
            except Exception:
                prev_note = "Previous-scan comparison unavailable."
    # Branding (1.26.0): the template this report names — the
    # report's own template_id first, then the generation options,
    # then the Default. A report keeps its look even when its
    # template is later edited.
    branding = load_branding_for_report(db, report, options)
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
        "engine": engine_info["engine"] if engine_info else None,
        "engine_label": engine_info["label"] if engine_info else None,
        "engine_run": engine_info if engine_info else None,
        "engine_results": engine_info["results"] if engine_info else [],
        "engine_discovered": engine_info["discovered"] if engine_info else [],
        "rows": rows,
        "findings": findings,
        "sev_counts": sev_counts,
        "ioc_known_bad": len(ioc_findings),
        "ioc_known_bad_critical": ioc_critical,
        "ioc_top": ioc_findings[:3],
        "changes": changes,
        "changes_opened": len([c for c in changes if c["event_type"] == "port_opened"]),
        "changes_closed": len([c for c in changes if c["event_type"] == "port_closed"]),
        "services": service_rows,
        "total_open": total_open,
        "prev_note": prev_note,
        "changes_since_prev": changes_since_prev,
        "generated_at": datetime.utcnow().isoformat(),
    }
    # Master Scan reports (1.30.11, brief §7.1): the master context
    # carries the run, its stages and the funnel. The device/finding
    # rows above are already scoped to the run's stages (see
    # master_info); the scope note is replaced by the master one.
    if report_type == "master" and master_info is not None:
        ctx["master"] = master_info
        ctx["scope_note"] = (
            f"Master scan {master_info['run_id']} "
            f"({master_info['run'].mode}, {master_info['run'].status}) — "
            f"{len(master_info['stages'])} stage(s).")
    # ARP reports (1.16.0): the ARP context carries the census /
    # changes / conflicts / sources rows, the header lines and the
    # §7 empty state. The device/finding rows above are unused by
    # the ARP renderers; the scope note is replaced by the ARP one
    # (which lists every filter applied).
    if _is_arp_type(report_type):
        arp_ctx = _arp_build(db, report_type, options)
        ctx["arp"] = arp_ctx
        ctx["arp_counts"] = _arp_counts(arp_ctx)
        ctx["scope_note"] = arp_ctx["scope_note"]
    # Syslog reports (1.18.0, §10.1): the syslog context carries the
    # summary / top talkers / rate series / rule hits / alerts /
    # reviews. The device/finding rows above are unused by the syslog
    # renderers (same as ARP).
    if report_type == "syslog":
        syslog_ctx = _syslog_build(db, options)
        ctx["syslog"] = syslog_ctx
        ctx["scope_note"] = syslog_ctx["scope_note"]
    # Traffic reports (1.30.5, §7): the traffic context carries the
    # summary / top talkers / apps / domains / unidentified / IOC
    # matches. The device/finding rows above are unused by the
    # traffic renderers (same as syslog).
    if report_type == "traffic":
        traffic_ctx = _traffic_build(db, options)
        ctx["traffic"] = traffic_ctx
        ctx["scope_note"] = traffic_ctx["scope_note"]
    # Executive reports (1.18.0, §10.2): the "Log ingest" summary.
    if report_type == "executive":
        ctx["syslog_exec"] = _syslog_exec_summary(db, options)
    # 1.30.1 D7: the executive roll-up — drift + patch + syslog +
    # flow counts for the executive report type at the executive
    # tier. Deliberately NOT ctx["patch"]/ctx["drift"]/ctx["syslog"]:
    # those keys switch the summary/risks/changes branches to the
    # per-engine renderers, and the executive report must keep its
    # own summary plus one compact block per engine. Senior/junior
    # executive-type reports are unchanged (no roll-up key).
    if report_type == "executive" and ctx["tier"] == "executive":
        ctx["exec_rollup"] = _exec_rollup(db, options, ctx.get("syslog_exec"))
    # Deep Discovery reports (1.27.0, §7): topology / device-detail /
    # change / correlation / firewall-* context. The device/finding
    # rows above are reused by the shared sections; the discovery
    # keys below feed the discovery-only sections.
    if _is_discovery_type(report_type):
        disc_ctx = _discovery_build(db, report, report_type, options)
        ctx["discovery"] = disc_ctx
        ctx["scope_note"] = disc_ctx["scope_note"]
    # Patch reports (1.28.0, brief §9): the patch context carries
    # the state counts, per-device rows, not-covered/unknown rows
    # and the per-CVE appendix. The device/finding rows above are
    # unused by the patch renderers (same as ARP/syslog). The scope
    # note carries the "Data as of" line (newest advisory fetched_at)
    # so a scheduled emailed report says how fresh its data is.
    if _is_patch_type(report_type):
        patch_ctx = _patch_build(db, options)
        ctx["patch"] = patch_ctx
        ctx["scope_note"] = (
            "Patch status across the inventory — versions judged "
            "against NVD advisories and distro trackers. "
            + patch_ctx["as_of_text"] + ".")
    # Config drift reports (1.29.0, brief §11): the drift context
    # carries the severity counts and per-finding rows. The
    # device/finding rows above are unused by the drift renderers
    # (same as ARP/syslog/patch).
    if _is_drift_type(report_type):
        drift_ctx = _config_drift_build(db, options)
        ctx["drift"] = drift_ctx
        ctx["scope_note"] = drift_ctx["scope_note"]
    # Report charts (1.17.16): one dataset per chart key, from the same
    # scoped rows above — the PDF, the CSV and the charts endpoint all
    # read these values. The chart colours follow the report's
    # template accent (1.26.0, §2.5): the accent is the first colour
    # of the categorical palette and the posture line colour.
    ctx["charts"] = _chart_datasets(db, report, options, rows, findings,
                                    service_rows, changes, sev_counts, scan,
                                    ctx.get("arp"),
                                    accent=branding.get("accent_color") or "#1f2937")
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


def _engine_result_detail(engine: str, r: dict) -> str:
    """One-line detail for an engine result row, from its stored
    `extra` JSON only — never guessed. SNMP community strings are
    never stored (only fingerprints), so there is nothing secret to
    leak here; the fingerprint + default flag is what is shown."""
    extra = r.get("extra") or {}
    if engine == "traceroute":
        # 1.34.0 hop row: ttl, responder, ASN/ISP, geo, probe-reply
        # loss and latency stats from extra — stored facts only.
        # A silent hop says so; jitter is omitted when unmeasured
        # (fewer than two samples), never shown as zero.
        bits: list[str] = []
        if extra.get("ttl") is not None:
            bits.append(f"Hop {extra['ttl']}")
        responder = extra.get("responder_name") or extra.get(
            "responder_ip") or r.get("value")
        if responder and responder != "*":
            bits.append(str(responder))
        elif extra.get("received") in (0, None):
            bits.append("No reply")
        asn = extra.get("asn_org") or extra.get("asn")
        if asn:
            if extra.get("asn") and extra.get("asn_org"):
                _asn = str(extra["asn"])
                bits.append(f"{_asn if _asn.upper().startswith('AS') else 'AS' + _asn} "
                            f"{extra['asn_org']}")
            else:
                bits.append(str(asn))
        place = ", ".join(str(extra[k]) for k in
                          ("city", "country_name", "country_code")
                          if extra.get(k))
        if place:
            bits.append(place)
        if extra.get("sent") is not None:
            bits.append(f"{extra.get('received', 0)}/{extra['sent']} replies")
        if extra.get("loss_pct") is not None:
            bits.append(f"loss {extra['loss_pct']}%")
        for label, keys in (
                ("avg", ("avg_ms", "avg_rtt_ms", "rtt_avg_ms", "avg")),
                ("best", ("best_ms", "best_rtt_ms", "min_ms", "best")),
                ("worst", ("worst_ms", "worst_rtt_ms", "max_ms", "worst")),
                ("last", ("last_ms", "last_rtt_ms", "last")),
                ("jitter", ("jitter_ms", "jitter"))):
            value = next((extra[k] for k in keys
                          if extra.get(k) is not None), None)
            if value is not None:
                bits.append(f"{label} {value} ms")
        if extra.get("is_destination"):
            bits.append("destination")
        if extra.get("is_private") or extra.get("scope") in (
                "private", "cgnat", "local"):
            bits.append(str(extra.get("scope") or "private"))
        return "; ".join(bits)
    parts: list[str] = []
    if extra.get("ips"):
        parts.append("IPs: " + ", ".join(str(i) for i in extra["ips"]))
    if extra.get("sources"):
        parts.append("Sources: " + ", ".join(str(s) for s in extra["sources"]))
    if extra.get("status") is not None:
        parts.append(f"Status: {extra['status']}")
    if extra.get("size") is not None:
        parts.append(f"Size: {extra['size']}")
    if extra.get("length") is not None:
        parts.append(f"Length: {extra['length']}")
    if extra.get("url"):
        parts.append(str(extra["url"]))
    if extra.get("redirect"):
        parts.append(f"Redirects to: {extra['redirect']}")
    if extra.get("host"):
        parts.append(f"Host: {extra['host']}")
    if extra.get("name"):
        parts.append(str(extra["name"]))
    if extra.get("value"):
        parts.append(str(extra["value"]))
    if extra.get("is_default") is True:
        parts.append("Default community — change it")
    elif extra.get("is_default") is False:
        parts.append("Non-default community")
    if extra.get("community_fingerprint"):
        parts.append(f"Community fingerprint: {extra['community_fingerprint'][:16]}…")
    if extra.get("sysdescr"):
        parts.append(str(extra["sysdescr"]))
    if extra.get("values"):
        vals = extra["values"]
        bits = []
        for k in ("version", "string", "os", "module"):
            if vals.get(k):
                bits.append(f"{k}: {', '.join(str(v) for v in vals[k])}")
        parts.extend(bits)
    if extra.get("description"):
        parts.append(str(extra["description"]))
    if extra.get("severity"):
        parts.append(f"Severity: {extra['severity']}")
    return "; ".join(parts)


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

    # -- Report charts (1.17.16, report-charts-brief.md §5.3) -------------
    # Three helpers, no more: one generic bar builder (simple, grouped
    # and stacked via the series shape), one pie/donut builder, one
    # line builder. Each returns a Drawing; the caller wraps it in
    # KeepTogether with its Heading3 + caption, so a chart never splits
    # across pages and never floats to a page of its own. A helper that
    # cannot draw its data returns None and the caller renders the
    # section's empty-state sentence instead.
    from reportlab.graphics.charts.barcharts import VerticalBarChart
    from reportlab.graphics.charts.legends import Legend
    from reportlab.graphics.charts.linecharts import HorizontalLineChart
    from reportlab.graphics.charts.piecharts import Pie
    from reportlab.graphics.shapes import Drawing
    from reportlab.platypus import KeepTogether

    def _chart_axis_label(label, limit=12):
        """Axis labels are shortened for the drawing only — the full
        label is in the section table and the CSV, so nothing is lost."""
        label = str(label)
        return label if len(label) <= limit else label[: limit - 1] + "…"

    def _nice_max(value):
        if value <= 0:
            return 1
        top = int(value * 1.15) + 1
        return max(top, 1)

    def _bar_chart(ds, width, height):
        d = Drawing(width, height)
        bc = VerticalBarChart()
        bc.x = 38
        bc.y = 24
        bc.width = width - 48
        bc.height = height - 52
        bc.valueAxis.valueMin = 0
        bc.valueAxis.labelTextFormat = "%d"
        bc.valueAxis.labels.fontSize = 7.5
        bc.categoryAxis.labels.fontSize = 7.5
        if ds["kind"] == "bar":
            bc.data = [ds["values"]]
            bc.categoryAxis.categoryNames = [
                _chart_axis_label(l) for l in ds["labels"]]
            bc.valueAxis.valueMax = _nice_max(max(ds["values"] or [0]))
            bc.valueAxis.valueStep = max(1, bc.valueAxis.valueMax // 4)
            bc.bars[0].fillColor = colors.HexColor(
                ds["colours"][0] if len(ds["colours"]) == 1 else "#1f2937")
            # Multi-category bars: one colour per bar (brief §4.3 —
            # the categorical palette, assigned in data order).
            if len(ds["colours"]) > 1:
                for j, c in enumerate(ds["colours"]):
                    bc.bars[(0, j)].fillColor = colors.HexColor(c)
        else:
            bc.data = [s["values"] for s in ds["series"]]
            bc.categoryAxis.categoryNames = [
                _chart_axis_label(l) for l in ds["labels"]]
            if ds["kind"] == "stacked":
                bc.categoryAxis.style = "stacked"
            top = 0
            for i in range(len(ds["labels"])):
                col = sum(s["values"][i] for s in ds["series"])
                top = max(top, col) if ds["kind"] == "stacked" else max(
                    top, max((s["values"][i] for s in ds["series"]),
                             default=0))
            bc.valueAxis.valueMax = _nice_max(top)
            bc.valueAxis.valueStep = max(1, bc.valueAxis.valueMax // 4)
            for i, c in enumerate(ds["colours"]):
                bc.bars[i].fillColor = colors.HexColor(c)
            # No in-drawing legend: the strip above the chart is where
            # the tallest bars reach. The series names ride in the
            # caption instead (see _chart_dataset), in series order.
        # Thin crowded category labels (trend charts with many days):
        # show every kth label, the rest blank — the CSV has them all.
        names = list(bc.categoryAxis.categoryNames or [])
        if len(names) > 12:
            step = -(-len(names) // 12)
            bc.categoryAxis.categoryNames = [
                n if i % step == 0 else "" for i, n in enumerate(names)]
        bc.barLabels.nudge = 6
        bc.barLabels.fontSize = 7.5
        bc.barLabels.fontName = "Helvetica"
        d.add(bc)
        return d

    def _pie_chart(ds, width, height, donut=False):
        d = Drawing(width, height)
        # Zero-value slices are omitted (a zero slice is not a slice) —
        # the legend then lists exactly the slices drawn.
        pairs = [(l, v, c) for l, v, c in
                 zip(ds["labels"], ds["values"], ds["colours"]) if v > 0]
        pie = Pie()
        pie.x = 20
        pie.y = 10
        pie.width = height - 20
        pie.height = height - 20
        pie.data = [v for _, v, _ in pairs]
        if donut:
            pie.innerRadiusFraction = 0.45
        for i, (_, _, c) in enumerate(pairs):
            pie.slices[i].fillColor = colors.HexColor(c)
        d.add(pie)
        leg = Legend()
        leg.x = height + 10
        leg.y = height - 30
        leg.dx = 8
        leg.dy = 8
        leg.fontSize = 7.5
        # Counts in the legend, never percentages alone (brief §5.3).
        leg.colorNamePairs = [
            (colors.HexColor(c), f"{l}: {v}") for l, v, c in pairs]
        d.add(leg)
        return d

    def _line_chart(ds, width, height):
        d = Drawing(width, height)
        lc = HorizontalLineChart()
        lc.x = 38
        lc.y = 24
        lc.width = width - 48
        lc.height = height - 52
        lc.data = [s["values"] for s in ds["series"]]
        names = [_chart_axis_label(l, limit=10) for l in ds["labels"]]
        if len(names) > 10:
            step = -(-len(names) // 10)
            names = [n if i % step == 0 else ""
                     for i, n in enumerate(names)]
        lc.categoryAxis.categoryNames = names
        lc.categoryAxis.labels.fontSize = 7.5
        # Posture axis is fixed 0–100: a rescaled axis would turn a
        # 2-point change into a cliff (brief §5.3).
        lc.valueAxis.valueMin = 0
        lc.valueAxis.valueMax = 100
        lc.valueAxis.valueStep = 20
        lc.valueAxis.labelTextFormat = "%d"
        lc.valueAxis.labels.fontSize = 7.5
        lc.joinedLines = 1
        lc.lines[0].strokeWidth = 2
        lc.lines[0].strokeColor = colors.HexColor(
            ds["colours"][0] if ds["colours"] else "#2563eb")
        d.add(lc)
        return d

    # Chart placement (brief §4.3): each chart renders as a titled
    # sub-block immediately after its related section block, in the
    # same section flow — _pdf's section blocks are monolithic
    # (heading + table in one `if`), so the chart sits after the
    # section rather than between its heading and its table; it is
    # still in-flow, wrapped in KeepTogether, never split and never
    # on a page of its own. The executive tier is the exception: its
    # charts render as a side-by-side pair after the summary block
    # (§4.3). `chart_done` guards keys shared by two types.
    chart_done: set = set()

    def _render_chart(key, width=520, height=190):
        """Flowables for one chart key, or [] when it is not in this
        report's resolved sections or was already rendered."""
        if key not in sections or key in chart_done:
            return []
        ds = (ctx.get("charts") or {}).get(key)
        if ds is None:
            return []
        chart_done.add(key)
        head = Paragraph(escape(CHART_TITLES[key]), styles["Heading3"])
        if ds["empty"] is not None:
            return [KeepTogether([
                head, Paragraph(escape(ds["empty"]), styles["Normal"]),
                Spacer(1, 4 * mm)])]
        if ds["kind"] in ("bar", "grouped", "stacked"):
            drawing = _bar_chart(ds, width, height)
        elif ds["kind"] in ("pie", "donut"):
            drawing = _pie_chart(ds, width, height,
                                 donut=(ds["kind"] == "donut"))
        else:
            drawing = _line_chart(ds, width, height)
        return [KeepTogether([
            head, drawing,
            Paragraph(escape(ds["caption"]), small),
            Spacer(1, 4 * mm)])]

    def _render_exec_charts():
        """Executive tier: at most 2 charts, at most 360×140 each,
        side by side in a two-column table where both fit (brief
        §4.3). Returns flowables or []."""
        if ctx["tier"] != "executive":
            return []
        keys = [k for k in _EXEC_CHARTS.get(ctx["report_type"], [])
                if k in sections and k not in chart_done]
        if not keys:
            return []
        cells = []
        for key in keys:
            ds = (ctx.get("charts") or {}).get(key)
            if ds is None:
                continue
            chart_done.add(key)
            cell = [Paragraph(escape(CHART_TITLES[key]),
                              styles["Heading3"])]
            if ds["empty"] is not None:
                cell.append(Paragraph(escape(ds["empty"]),
                                      styles["Normal"]))
            else:
                if ds["kind"] in ("bar", "grouped", "stacked"):
                    cell.append(_bar_chart(ds, 360, 140))
                elif ds["kind"] in ("pie", "donut"):
                    cell.append(_pie_chart(ds, 360, 140,
                                           donut=(ds["kind"] == "donut")))
                else:
                    cell.append(_line_chart(ds, 360, 140))
                cell.append(Paragraph(escape(ds["caption"]), small))
            cells.append(cell)
        if not cells:
            return []
        if len(cells) == 1:
            table = Table([[cells[0]]], colWidths=[380])
        else:
            table = Table([cells], colWidths=[380, 380])
        table.setStyle(TableStyle([
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 4),
            ("RIGHTPADDING", (0, 0), (-1, -1), 4),
            ("TOPPADDING", (0, 0), (-1, -1), 2),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
        ]))
        return [KeepTogether([table, Spacer(1, 4 * mm)])]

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

    # Engine run this report covers (1.10.1): label, target, run id
    # and status, plus the run's own progress note when it has one
    # (e.g. Amass's honest "0 subdomains" note). For masscan/zmap
    # the scan block above already names the scan row; this line
    # still says which engine it was.
    if ctx.get("engine_run"):
        er = ctx["engine_run"]
        story.append(Paragraph(
            f"Engine: {escape(ctx['engine_label'])} — target: "
            f"{escape(er['target'])} — run {escape(str(er['run'].id))} "
            f"({escape(er['status'])})"
            + (f" | results: {er['results_count']}" if ctx.get("engine") in ("masscan", "zmap") else f" | results: {len(ctx['engine_results'])}")
            + (f" | started {escape(er['started_at'].isoformat())}" if er.get("started_at") else "")
            + (f" | ended {escape(er['ended_at'].isoformat())}" if er.get("ended_at") else ""),
            styles["Normal"]))
        if er.get("progress_note"):
            story.append(Paragraph(escape(er["progress_note"]), small))
        story.append(Spacer(1, 4 * mm))

    # -- ARP header lines (1.16.0, brief §2.5, D11) ----------------------
    # Every ARP report carries these two lines so a reader of a
    # printed copy cannot mistake stub data for live proof: the
    # newest sync across the sources in scope, and the per-source
    # live-vs-stub verification status.
    if ctx.get("arp") is not None:
        arp = ctx["arp"]
        story.append(Paragraph(escape(arp["as_of_text"]), small))
        if arp["verification"]:
            story.append(Paragraph(
                escape("Verification: " + "; ".join(arp["verification"])), small))
        else:
            story.append(Paragraph(escape("Verification: no ARP sources in scope"), small))
        story.append(Spacer(1, 4 * mm))

    # -- Patch "Data as of" line (1.28.0, brief §9) --------------------
    # Newest advisory fetched_at, so a printed copy cannot be
    # mistaken for live data; the products checked ride with it.
    if ctx.get("patch") is not None:
        patch = ctx["patch"]
        story.append(Paragraph(escape(patch["as_of_text"]), small))
        story.append(Paragraph(
            escape("Products checked: " + ", ".join(patch["products_covered"])),
            small))
        story.append(Spacer(1, 4 * mm))

    # -- Summary (headline numbers + risk posture) -------------------------
    if "summary" in sections and ctx.get("patch") is not None:
        patch = ctx["patch"]
        counts = patch["counts"]
        story.append(Paragraph("Summary", styles["Heading2"]))
        story.append(Paragraph(
            f"Devices judged: {patch['devices_total']} | "
            f"Up to date: {counts.get('ok', 0)} | "
            f"Vulnerable: {counts.get('vulnerable', 0)} | "
            f"Vulnerable (known exploited): {counts.get('vulnerable-kev', 0)} | "
            f"Could not be judged: {counts.get('unknown', 0)} | "
            f"Not covered: {counts.get('not-covered', 0)}",
            styles["Normal"]))
        story.append(Spacer(1, 4 * mm))
    elif "summary" in sections and ctx.get("arp") is not None:
        arp = ctx["arp"]
        counts = ctx["arp_counts"]
        rt = ctx["report_type"]
        story.append(Paragraph("Summary", styles["Heading2"]))
        if arp.get("empty_state") and arp.get("empty_cause") in ("no_sources", "never_synced"):
            story.append(Paragraph(escape(arp["empty_state"]), styles["Normal"]))
        elif rt == "arp-inventory":
            story.append(Paragraph(
                f"Hosts known: {counts['hosts_known']} | MACs held: {counts['macs_held']} | "
                f"Devices with no MAC seen yet: {counts['no_mac_devices']} | "
                f"Unknown vendors: {counts['unknown_vendors']} | "
                f"Stale entries: {counts['stale_entries']} | "
                f"Sources reporting: {counts['sources_reporting']} of {counts['sources_total']}",
                styles["Normal"]))
            if arp.get("empty_state"):
                story.append(Paragraph(escape(arp["empty_state"]), styles["Normal"]))
        elif rt == "arp-changes":
            n, m, k = counts["new_hosts"], counts["macs_changed"], counts["went_stale"]
            story.append(Paragraph(
                f"{n} new host{'s' if n != 1 else ''} appeared, "
                f"{m} MAC{'s' if m != 1 else ''} changed, "
                f"{k} {'entry' if k == 1 else 'entries'} went stale.",
                styles["Normal"]))
            if arp.get("empty_state"):
                story.append(Paragraph(escape(arp["empty_state"]), styles["Normal"]))
        elif rt == "arp-conflicts":
            n = counts["conflicts_pending"]
            if n:
                oldest = min((c["first_seen"] for c in arp["conflicts"]
                              if c.get("first_seen")), default=None)
                story.append(Paragraph(
                    f"{n} MAC disagreement{'s' if n != 1 else ''} "
                    f"{'needs' if n == 1 else 'need'} your decision — the oldest "
                    f"is from {_arp_age_text(oldest)}. "
                    f"{counts['conflicts_resolved']} resolved in this period.",
                    styles["Normal"]))
            else:
                story.append(Paragraph(
                    escape(arp.get("empty_state") or ARP_EMPTY_NO_CONFLICTS),
                    styles["Normal"]))
        elif rt == "arp-sources":
            total = counts["sources_total"]
            failing = counts["sources_failing"]
            if failing:
                worst = None
                for s in arp["source_rows"]:
                    if s["last_sync_status"] == "failed":
                        worst = s
                        break
                good = _arp_age_text(worst["last_good_sync"]) if worst else "never"
                story.append(Paragraph(
                    f"{failing} of {total} source{'s' if total != 1 else ''} failing — "
                    f"last good sync {good}. The data below is from then, not from now.",
                    styles["Normal"]))
            else:
                story.append(Paragraph(
                    f"All {total} source{'s' if total != 1 else ''} reporting.",
                    styles["Normal"]))
        story.append(Spacer(1, 4 * mm))
    elif "summary" in sections and ctx.get("drift") is not None:
        # 1.29.0 Config drift: counts only — no IPs, no config text,
        # so the executive tier (summary section only) stays clean.
        drift = ctx["drift"]
        counts = drift["counts"]
        story.append(Paragraph("Summary", styles["Heading2"]))
        story.append(Paragraph(
            f"Devices with a stored config: {drift['devices_checked']} | "
            f"Drift findings in range: {drift['total']} | "
            f"Open: {drift['open_count']} | "
            f"Critical: {counts.get('critical', 0)} | "
            f"High: {counts.get('high', 0)} | "
            f"Medium: {counts.get('medium', 0)} | "
            f"Low: {counts.get('low', 0)} | "
            f"Info: {counts.get('info', 0)}",
            styles["Normal"]))
        story.append(Spacer(1, 4 * mm))
    elif "summary" in sections:
        story.append(Paragraph("Summary", styles["Heading2"]))
        story.append(Paragraph(
            f"Devices: {len(rows)} | Open ports: {ctx['total_open']} | "
            f"Vulnerability findings: {len(findings)} "
            f"({sum(1 for f in findings if f.get('full_mode'))} Full-mode) | "
            f"Port changes in scope: {len(ctx['changes'])} "
            f"({ctx['changes_opened']} opened, {ctx['changes_closed']} closed)",
            styles["Normal"]))
        story.append(Spacer(1, 3 * mm))
        # 1.23.0 executive: one line naming the known-bad addresses
        # found, with the top IOC findings in plain language (no CVE
        # ids — IOC findings carry none, and the summary is stripped
        # anyway). Shown even at zero: "0 found" is a real result.
        if ctx["report_type"] == "executive":
            story.append(Paragraph(
                f"Known bad addresses found: {ctx['ioc_known_bad']} "
                f"({ctx['ioc_known_bad_critical']} critical).",
                styles["Normal"]))
            for f in ctx.get("ioc_top") or []:
                story.append(Paragraph(
                    f"\u2022 {escape(f['name'])} on {escape(f['host'])} — "
                    f"{escape(_strip_cve(f['plain_summary'] or ''))}",
                    styles["Normal"]))
            # 1.30.5 NetFlow (brief §5.3/§7): the executive one-liner
            # — busiest device (GB), top application, known-bad
            # addresses seen in traffic. Executive tier only
            # (ctx["exec_rollup"] is set there and nowhere else).
            _tr = (ctx.get("exec_rollup") or {}).get("traffic")
            if _tr is not None:
                story.append(Paragraph(
                    f"Traffic: busiest device "
                    f"{escape(str(_tr.get('busiest_device') or '—'))} "
                    f"({_tr.get('busiest_gb', 0)} GB); top application "
                    f"{escape(str(_tr.get('top_application') or '—'))}; "
                    f"known-bad addresses seen in traffic: "
                    f"{_tr.get('ioc_flow_matches', 0)} "
                    f"({_tr.get('ioc_flow_critical', 0)} critical).",
                    styles["Normal"]))
            story.append(Spacer(1, 3 * mm))
        sev_data = [_head(("Severity", "Count", "What it means"))]
        for sev in SEVERITIES:
            sev_data.append([Paragraph(escape(sev), body),
                             Paragraph(str(ctx["sev_counts"][sev]), body),
                             Paragraph(escape(SEV_COLOUR_WORDS[sev]), body)])
        story.append(_table(sev_data, [120, 60, 589], header_bg="#7f1d1d"))
        story.append(Spacer(1, 4 * mm))

    # -- Master Scan funnel + stages (1.30.11, brief §7.1) --------------
    # The funnel lines ride in the summary block's flow so the
    # executive tier (which drops the detail sections) still shows
    # the funnel — an executive master report is funnel + top risks
    # + what to do next. The per-stage table is a senior/junior
    # section ("master_stages").
    if ctx.get("master") is not None and "summary" in sections:
        master = ctx["master"]
        funnel = master.get("funnel") or {}
        story.append(Paragraph("Master scan funnel", styles["Heading2"]))
        for line in funnel.get("lines") or []:
            story.append(Paragraph(f"\u2022 {escape(line)}", styles["Normal"]))
        totals = funnel.get("totals") or {}
        story.append(Paragraph(
            f"Totals: {totals.get('hosts', 0)} hosts, {totals.get('ips', 0)} IPs, "
            f"{totals.get('ports', 0)} open ports, "
            f"{totals.get('results', 0)} results.",
            styles["Normal"]))
        story.append(Spacer(1, 4 * mm))
    if ctx.get("master") is not None and "master_stages" in sections:
        master = ctx["master"]
        story.append(Paragraph(f"Stages ({len(master.get('stages') or [])})",
                               styles["Heading2"]))
        if not master.get("stages"):
            story.append(Paragraph("No stages in this master run.",
                                   styles["Normal"]))
        else:
            data = [_head(("Seq", "Engine", "Trigger", "Status", "Counts", "Duration"))]
            for s in master["stages"]:
                counts = s.get("counts") or {}
                counts_text = "; ".join(
                    f"{k} {v}" for k, v in counts.items()) or "—"
                elapsed = s.get("elapsed_seconds")
                data.append([Paragraph(str(s.get("seq", "")), body),
                             Paragraph(escape(str(s.get("engine", ""))), body),
                             Paragraph(escape(str(s.get("trigger", ""))), body),
                             Paragraph(escape(str(s.get("status", ""))), body),
                             Paragraph(escape(counts_text), body),
                             Paragraph(f"{elapsed:.1f}s" if elapsed is not None else "—", body)])
            story.append(_table(data, [40, 110, 110, 90, 260, 159]))
        story.append(Spacer(1, 4 * mm))

    # -- Report charts after the summary (1.17.16) -------------------------
    # Executive tier: the side-by-side pair (§4.3). Senior/junior:
    # severity, posture and outcome sit with the summary they summarise.
    story += _render_exec_charts()
    for _ck in ("chart_severity", "chart_posture", "chart_outcome"):
        story += _render_chart(_ck)

    # -- Executive top risks (plain language: names + hosts only, no
    #    CVE ids, no port numbers) -----------------------------------------
    if "risks" in sections and ctx.get("patch") is not None:
        # Patch executive tier: counts + sentences only — zero IPs,
        # zero version strings, zero CVE ids (brief §9). The detail
        # rows never reach the context at executive tier either
        # (build_patch_report empties them) — defence in depth.
        from .patch import patch_attention_lines

        story.append(Paragraph("What needs attention", styles["Heading2"]))
        for line in patch_attention_lines(ctx["patch"]):
            story.append(Paragraph(f"\u2022 {escape(line)}", styles["Normal"]))
        story.append(Spacer(1, 4 * mm))
    elif "risks" in sections and ctx.get("arp") is not None:
        # ARP executive tier: counts and consequences only — no IP,
        # MAC or hostname ever reaches a leadership report (brief §3).
        story.append(Paragraph("What needs attention", styles["Heading2"]))
        for line in _arp_attention_lines(ctx["arp"], ctx["report_type"]):
            story.append(Paragraph(f"\u2022 {escape(line)}", styles["Normal"]))
        story.append(Spacer(1, 4 * mm))
    elif "risks" in sections:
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
    if "changes" in sections and ctx.get("patch") is not None:
        story.append(Paragraph("What changed since last time", styles["Heading2"]))
        story.append(Paragraph(
            "This report is a snapshot of the current patch state — "
            "advisory data is refreshed nightly at 03:00, so compare "
            "with the previous patch report to see what changed. "
            + escape(ctx["patch"]["as_of_text"]) + ".",
            styles["Normal"]))
        story.append(Spacer(1, 4 * mm))
    elif "changes" in sections and ctx.get("arp") is not None:
        story.append(Paragraph("What changed since last time", styles["Heading2"]))
        arp = ctx["arp"]
        if ctx["report_type"] == "arp-changes":
            counts = ctx["arp_counts"]
            n, m, k = counts["new_hosts"], counts["macs_changed"], counts["went_stale"]
            story.append(Paragraph(
                f"{n} new host{'s' if n != 1 else ''} appeared, "
                f"{m} MAC{'s' if m != 1 else ''} changed, "
                f"{k} {'entry' if k == 1 else 'entries'} went stale.",
                styles["Normal"]))
            if arp["daily_counts"]:
                story.append(Paragraph(
                    "Per day: " + "; ".join(
                        f"{d['date']}: {d['new']} new, {d['changed']} changed, "
                        f"{d['stale']} stale" for d in arp["daily_counts"]),
                    styles["Normal"]))
        else:
            story.append(Paragraph(
                "This report is a snapshot of the current state — what "
                "changed over time is in the ARP changes report.",
                styles["Normal"]))
        story.append(Spacer(1, 4 * mm))
    elif "changes" in sections:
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
    # Report charts (1.17.16): opened vs closed, with the changes.
    story += _render_chart("chart_changes")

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
    # Report charts (1.17.16): OS and class, with the devices.
    for _ck in ("chart_os", "chart_class"):
        story += _render_chart(_ck)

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
    # Report charts (1.17.16): top ports, with the ports.
    story += _render_chart("chart_ports")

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
    # Report charts (1.17.16): top services, with the services.
    story += _render_chart("chart_services")

    # -- Engine results (1.10.1) -------------------------------------------
    # The run's own result rows, exactly as stored — never summarised
    # away, never invented. Masscan/ZMap have no result table (their
    # ports are the Ports section above), so this section is empty
    # for them by design and renders nothing. Discovered host/IP
    # names are listed again here with their inventory status, so a
    # name with no device row is visible as discovered-not-in-
    # inventory rather than silently absent.
    if "engine_results" in sections and ctx.get("engine"):
        eres = ctx["engine_results"]
        story.append(Paragraph(
            f"{escape(ctx['engine_label'])} results ({len(eres)})", styles["Heading2"]))
        if not eres:
            story.append(Paragraph(
                f"This {escape(ctx['engine_label'])} run found no results. "
                f"That means the tool reported nothing for its target — "
                f"not that the target is clear.",
                styles["Normal"]))
        else:
            data = [_head(("Kind", "Result", "Source", "Detail"))]
            for r in eres:
                detail = _engine_result_detail(ctx["engine"], r)
                data.append([Paragraph(escape(r["kind"]), body),
                             Paragraph(escape(r["value"]), body),
                             Paragraph(escape(r["source"]), body),
                             Paragraph(escape(detail), body)])
            story.append(_table(data, [90, 260, 90, 329]))
        disc = ctx.get("engine_discovered") or []
        if disc:
            not_inv = [d for d in disc if not d["in_inventory"]]
            story.append(Spacer(1, 3 * mm))
            story.append(Paragraph(
                f"Discovered hosts ({len(disc)} — "
                f"{len(not_inv)} not in the inventory)", styles["Heading3"]))
            data = [_head(("Kind", "Name", "In inventory", "Device"))]
            for d in disc:
                data.append([Paragraph(escape(d["kind"]), body),
                             Paragraph(escape(d["value"]), body),
                             Paragraph("Yes" if d["in_inventory"] else "No — discovered only", body),
                             Paragraph(escape(d["device_ip"] or "—"), body)])
            story.append(_table(data, [90, 300, 140, 239]))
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

    # Report charts (1.17.16): CVSS bands, sources and top hosts, with
    # the findings.
    for _ck in ("chart_cvss", "chart_source", "chart_hosts"):
        story += _render_chart(_ck)

    # -- Port changes ---------------------------------------------------------
    if "port_changes" in sections:
        story.append(Paragraph(f"Port changes ({len(ctx['changes'])})", styles["Heading2"]))
        # The comparison basis for this report: which previous run (if
        # any) the changes are measured against, or the honest
        # statement that there is nothing to compare with.
        story.append(Paragraph(escape(ctx["prev_note"]), styles["Normal"]))
        story.append(Spacer(1, 3 * mm))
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
    # Report charts (1.17.16): changes per day, with the port changes.
    story += _render_chart("chart_trend")

    # -- Deep Discovery sections (1.27.0) ------------------------------------
    # Senior/junior only, except firewall-security (counts only, no rule
    # contents — safe for the executive tier by design, like CVE IDs).
    if ctx.get("discovery") is not None:
        disc = ctx["discovery"]
        rtype = ctx["report_type"]
        fmt_dt = lambda d: d.strftime("%Y-%m-%d %H:%M") if d else "—"  # noqa: E731
        if rtype == "topology":
            if "topology_summary" in sections:
                story.append(Paragraph("Topology summary", styles["Heading2"]))
                data = [_head(("Metric", "Count"))]
                for label, value in (
                        ("Devices", disc["device_count"]),
                        ("Interfaces", disc["interface_count"]),
                        ("Routes", disc["route_count"]),
                        ("Confirmed edges (CDP/LLDP or FDB)",
                         disc["confirmed_edges"]),
                        ("Inferred edges (ARP only)", disc["inferred_edges"]),
                        ("Observed edges (flow only)", disc["observed_edges"])):
                    data.append([Paragraph(escape(str(label)), body),
                                 Paragraph(escape(str(value)), body)])
                story.append(_table(data, [420, 349]))
                story.append(Paragraph(
                    escape("VLANs: " + (", ".join(str(v) for v in disc["vlans"]) or "none found")),
                    styles["Normal"]))
                story.append(Paragraph(
                    escape("Subnets: " + (", ".join(disc["subnets"]) or "none found")),
                    styles["Normal"]))
                story.append(Spacer(1, 4 * mm))
            if "topology_neighbours" in sections:
                story.append(Paragraph(
                    f"Neighbours ({len(disc['neighbours'])})", styles["Heading2"]))
                if not disc["neighbours"]:
                    story.append(Paragraph(escape(disc["empty_state"]), styles["Normal"]))
                else:
                    data = [_head(("Device", "Neighbour", "Protocol", "Local port",
                                   "Remote port", "Link", "Source"))]
                    for n in disc["neighbours"]:
                        data.append([Paragraph(escape(n["device"]), body),
                                     Paragraph(escape(n["neighbour"]), body),
                                     Paragraph(escape(n["protocol"]), body),
                                     Paragraph(escape(n["local_port"]), body),
                                     Paragraph(escape(n["remote_port"]), body),
                                     Paragraph(escape(n["link_type"]), body),
                                     Paragraph(escape(n["source"]), body)])
                    story.append(_table(data, [100, 130, 70, 90, 90, 90, 99]))
                story.append(Spacer(1, 4 * mm))
        elif rtype == "device-detail" and "device_detail" in sections:
            d = disc["device"]
            story.append(Paragraph(
                f"Device — {escape(d['ip'])} ({escape(d['hostname'] or 'no name')})",
                styles["Heading2"]))
            data = [_head(("Field", "Value", "Source"))]
            for field, value, src in (
                    ("IP", d["ip"], "—"),
                    ("Hostname", d["hostname"] or "—", "—"),
                    ("MAC", d["mac"] or "—", "—"),
                    ("OS", d["os"] or "—", "—"),
                    ("Vendor", d["vendor"] or "—", "—"),
                    ("Status", d["status"], "—"),
                    ("Correlation", d["correlation_status"], "—"),
                    ("SNMP description", d["sysdescr"] or "—", "snmp"),
                    ("WMI OS", d["wmi_os"] or "—", "wmi")):
                data.append([Paragraph(escape(field), body),
                             Paragraph(escape(str(value)), body),
                             Paragraph(escape(str(src)), body)])
            story.append(_table(data, [150, 419, 200]))
            story.append(Spacer(1, 4 * mm))
            story.append(Paragraph(f"Interfaces ({len(disc['interfaces'])})",
                                   styles["Heading3"]))
            if disc["interfaces"]:
                data = [_head(("Name", "Description", "MAC", "IPs", "Speed",
                               "Status", "VLAN", "PoE"))]
                for i in disc["interfaces"]:
                    data.append([Paragraph(escape(str(i["name"])), body),
                                 Paragraph(escape(str(i["description"])), body),
                                 Paragraph(escape(str(i["mac"])), body),
                                 Paragraph(escape(str(i["ips"])), body),
                                 Paragraph(escape(str(i["speed"])), body),
                                 Paragraph(escape(str(i["status"])), body),
                                 Paragraph(escape(str(i["vlan"])), body),
                                 Paragraph(escape(str(i["poe"])), body)])
                story.append(_table(data, [80, 140, 100, 140, 70, 70, 60, 109]))
            story.append(Spacer(1, 4 * mm))
            story.append(Paragraph(f"Routes ({len(disc['routes'])})",
                                   styles["Heading3"]))
            if disc["routes"]:
                data = [_head(("Destination", "Netmask", "Gateway", "Interface",
                               "Protocol"))]
                for r in disc["routes"]:
                    data.append([Paragraph(escape(str(r["destination"])), body),
                                 Paragraph(escape(str(r["netmask"])), body),
                                 Paragraph(escape(str(r["gateway"])), body),
                                 Paragraph(escape(str(r["interface"])), body),
                                 Paragraph(escape(str(r["protocol"])), body)])
                story.append(_table(data, [150, 150, 150, 150, 169]))
            story.append(Spacer(1, 4 * mm))
        elif rtype == "change" and "discovery_changes" in sections:
            story.append(Paragraph(
                f"Changes ({disc['change_count']})", styles["Heading2"]))
            if not disc["changes"]:
                story.append(Paragraph(
                    escape("No discovery changes in scope."), styles["Normal"]))
            else:
                for label, count in disc["by_type"]:
                    story.append(Paragraph(f"{escape(label)}: {count}",
                                           styles["Normal"]))
                data = [_head(("When", "Device", "Type", "Description",
                               "Old", "New", "Severity", "Ack"))]
                for c in disc["changes"]:
                    data.append([Paragraph(escape(c["at"]), body),
                                 Paragraph(escape(c["device"]), body),
                                 Paragraph(escape(c["type"]), body),
                                 Paragraph(escape(c["description"]), body),
                                 Paragraph(escape(c["old"]), body),
                                 Paragraph(escape(c["new"]), body),
                                 Paragraph(escape(c["severity"]), body),
                                 Paragraph(escape(c["acknowledged"]), body)])
                story.append(_table(data, [90, 90, 90, 199, 80, 80, 70, 70]))
            story.append(Spacer(1, 4 * mm))
        elif rtype == "correlation" and "correlation_conflicts" in sections:
            story.append(Paragraph(
                f"Correlation conflicts ({len(disc['conflicts'])}, "
                f"{disc['open_conflicts']} open)", styles["Heading2"]))
            story.append(Paragraph(
                escape(f"Provenance coverage: {disc['provenance_fields']} "
                       f"device fields tracked — "
                       + ", ".join(f"{k}: {v}" for k, v in
                                  disc["provenance_coverage"].items())
                       + ". Nothing auto-resolves in v1 — every conflict "
                         "waits for a human."),
                styles["Normal"]))
            if disc["conflicts"]:
                data = [_head(("Device", "Type", "Field", "Values", "Sources",
                               "Severity", "Status", "When"))]
                for c in disc["conflicts"]:
                    vals = "; ".join(f"{k}={v}" for k, v in
                                    (c["values"] or {}).items()) or "—"
                    data.append([Paragraph(escape(c["device"]), body),
                                 Paragraph(escape(c["type"]), body),
                                 Paragraph(escape(c["field"]), body),
                                 Paragraph(escape(vals), body),
                                 Paragraph(escape(", ".join(c["sources"])), body),
                                 Paragraph(escape(c["severity"]), body),
                                 Paragraph(escape(c["status"]), body),
                                 Paragraph(escape(c["at"]), body)])
                story.append(_table(data, [90, 100, 80, 179, 90, 70, 70, 90]))
            story.append(Spacer(1, 4 * mm))
        elif rtype == "firewall-rules" and "firewall_rules" in sections:
            story.append(Paragraph(
                f"Firewall rules ({disc['rule_count']})", styles["Heading2"]))
            if not disc["rules"]:
                story.append(Paragraph(
                    escape("No firewall rules in scope — run firewall discovery first."),
                    styles["Normal"]))
            else:
                data = [_head(("Order", "Device", "Source", "Destination",
                               "Service", "Port", "Action", "Enabled", "Log",
                               "Hits", "Flags"))]
                for r in disc["rules"]:
                    data.append([Paragraph(escape(str(r["order"])), body),
                                 Paragraph(escape(r["device"]), body),
                                 Paragraph(escape(r["source"]), body),
                                 Paragraph(escape(r["destination"]), body),
                                 Paragraph(escape(r["service"]), body),
                                 Paragraph(escape(r["port"]), body),
                                 Paragraph(escape(r["action"]), body),
                                 Paragraph(escape(r["enabled"]), body),
                                 Paragraph(escape(r["log"]), body),
                                 Paragraph(escape(str(r["hits"])), body),
                                 Paragraph(escape(r["flags"]), body)])
                story.append(_table(data, [45, 90, 90, 100, 80, 60, 60, 55, 45, 50, 94]))
            story.append(Spacer(1, 4 * mm))
        elif rtype == "firewall-nat" and "firewall_nat" in sections:
            story.append(Paragraph(
                f"NAT rules ({disc['nat_count']})", styles["Heading2"]))
            if not disc["nat"]:
                story.append(Paragraph(
                    escape("No NAT rules in scope."), styles["Normal"]))
            else:
                data = [_head(("Device", "Kind", "Source", "Destination",
                               "Translated", "Port", "Enabled",
                               "Matching firewall rule"))]
                for n in disc["nat"]:
                    data.append([Paragraph(escape(n["device"]), body),
                                 Paragraph(escape(n["kind"]), body),
                                 Paragraph(escape(n["source"]), body),
                                 Paragraph(escape(n["destination"]), body),
                                 Paragraph(escape(n["translated"]), body),
                                 Paragraph(escape(n["port"]), body),
                                 Paragraph(escape(n["enabled"]), body),
                                 Paragraph(escape(n["matching_rule"]), body)])
                story.append(_table(data, [90, 80, 100, 100, 100, 60, 60, 179]))
            story.append(Spacer(1, 4 * mm))
        elif rtype == "firewall-security":
            # Counts only, no rule contents — safe for the executive tier.
            story.append(Paragraph("Firewall security summary",
                                   styles["Heading2"]))
            data = [_head(("Metric", "Count"))]
            for label, value in (
                    ("Firewall rules", disc["rule_count"]),
                    ("Any-any rules", disc["any_any_count"]),
                    ("Management reachable from WAN", disc["wan_mgmt_count"]),
                    ("Unused rules (0 hits)", disc["unused_count"]),
                    ("Shadowed rules", disc["shadowed_count"]),
                    ("NAT rules", disc["nat_count"]),
                    ("NAT rules with no matching firewall rule",
                     disc["nat_no_rule_count"]),
                    ("VPN tunnels down", disc["vpn_down_count"]),
                    ("VPN tunnels total", disc["vpn_total"])):
                data.append([Paragraph(escape(str(label)), body),
                             Paragraph(escape(str(value)), body)])
            story.append(_table(data, [420, 349]))
            story.append(Spacer(1, 4 * mm))

    # -- ARP sections (1.16.0) ----------------------------------------------
    # Senior/junior only: the executive tier drops these sections in
    # _resolve_sections, so no raw IP/MAC/hostname can reach a
    # leadership report through them. Group subheadings follow the
    # report's group_by; rows arrive pre-sorted by (group, sort).
    if ctx.get("arp") is not None:
        arp = ctx["arp"]
        junior = ctx["tier"] == "junior"
        fmt_dt = lambda d: d.strftime("%Y-%m-%d %H:%M") if d else "—"  # noqa: E731

        def _arp_groups(rows, key_fn):
            out: list = []
            for r in rows:
                label = key_fn(r)
                if out and out[-1][0] == label:
                    out[-1][1].append(r)
                else:
                    out.append((label, [r]))
            return out

        if "arp_entries" in sections:
            if arp.get("no_mac_only"):
                story.append(Paragraph(
                    f"Devices without a MAC ({len(arp['no_mac_devices'])})",
                    styles["Heading2"]))
                if not arp["no_mac_devices"]:
                    story.append(Paragraph(escape(ARP_EMPTY_ALL_MAC), styles["Normal"]))
                else:
                    data = [_head(("IP", "Hostname"))]
                    for d in arp["no_mac_devices"]:
                        data.append([Paragraph(escape(d["ip"]), body),
                                     Paragraph(escape(d["hostname"] or "—"), body)])
                    story.append(_table(data, [200, 569]))
                story.append(Spacer(1, 4 * mm))
            else:
                story.append(Paragraph(
                    f"ARP entries ({len(arp['entries'])})", styles["Heading2"]))
                if not arp["entries"]:
                    story.append(Paragraph(
                        escape(arp.get("empty_state") or "No ARP entries in scope."),
                        styles["Normal"]))
                else:
                    gb = arp.get("group_by") or "source"
                    if gb == "interface":
                        gkey = lambda r: f"Interface: {r['interface'] or '(no interface)'}"  # noqa: E731
                    elif gb == "vendor":
                        gkey = lambda r: f"Vendor: {r['vendor']}"  # noqa: E731
                    else:
                        gkey = lambda r: f"Source: {r['source_name']}"  # noqa: E731
                    for label, group in _arp_groups(arp["entries"], gkey):
                        story.append(Paragraph(
                            f"{escape(label)} ({len(group)})", styles["Heading3"]))
                        data = [_head(("IP", "MAC", "Vendor", "Source", "Interface",
                                       "Hostname", "First seen", "Last seen", "Status"))]
                        for r in group:
                            status = r["conflict_status"] or ""
                            if r.get("stale"):
                                status = (status + " — stale").strip(" —")
                            data.append([Paragraph(escape(r["ip"]), body),
                                         Paragraph(escape(r["mac"]), body),
                                         Paragraph(escape(r["vendor"]), body),
                                         Paragraph(escape(r["source_name"]), body),
                                         Paragraph(escape(r["interface"] or "—"), body),
                                         Paragraph(escape(r["hostname"] or "—"), body),
                                         Paragraph(fmt_dt(r["first_seen"]), body),
                                         Paragraph(fmt_dt(r["last_seen"]), body),
                                         Paragraph(escape(status or "—"), body)])
                        story.append(_table(
                            data, [80, 95, 95, 80, 65, 95, 70, 70, 119]))
                        story.append(Spacer(1, 2 * mm))
                # "Devices without a MAC" — junior lists every one;
                # senior gets the count only (brief §3).
                story.append(Paragraph(
                    f"Devices without a MAC ({len(arp['no_mac_devices'])})",
                    styles["Heading3"]))
                if not arp["no_mac_devices"]:
                    story.append(Paragraph(escape(ARP_EMPTY_ALL_MAC), styles["Normal"]))
                elif junior:
                    data = [_head(("IP", "Hostname"))]
                    for d in arp["no_mac_devices"]:
                        data.append([Paragraph(escape(d["ip"]), body),
                                     Paragraph(escape(d["hostname"] or "—"), body)])
                    story.append(_table(data, [200, 569]))
                else:
                    story.append(Paragraph(
                        "See the inventory for the list — "
                        f"{len(arp['no_mac_devices'])} device(s) have "
                        "no MAC seen yet.",
                        styles["Normal"]))
                story.append(Spacer(1, 4 * mm))
        # Report charts (1.17.16): entries per source / interface, with
        # the ARP entries.
        for _ck in ("chart_arp_sources", "chart_interfaces"):
            story += _render_chart(_ck)

        if "arp_vendors" in sections:
            story.append(Paragraph(
                f"Vendors ({len(arp['vendors'])})", styles["Heading2"]))
            if not arp["vendors"]:
                story.append(Paragraph(
                    "No vendor data — no ARP entries in scope.", styles["Normal"]))
            else:
                data = [_head(("Vendor", "Entries"))]
                for v in arp["vendors"]:
                    data.append([Paragraph(escape(v["vendor"]), body),
                                 Paragraph(str(v["count"]), body)])
                story.append(_table(data, [569, 200]))
            story.append(Spacer(1, 4 * mm))
        # Report charts (1.17.16): top vendors, with the vendors.
        story += _render_chart("chart_vendors")

        if "arp_changes" in sections:
            story.append(Paragraph(
                f"MAC changes ({len(arp['changes'])})", styles["Heading2"]))
            if not arp["changes"]:
                story.append(Paragraph(
                    escape(arp.get("empty_state") or "No MAC changes in scope."),
                    styles["Normal"]))
            else:
                gb = arp.get("group_by") or "day"
                if gb == "source":
                    gkey = lambda c: f"Source: {c['source_name']}"  # noqa: E731
                else:
                    gkey = lambda c: ("Day: " + (c["seen_at"].date().isoformat()  # noqa: E731
                                                if c.get("seen_at") else "undated"))
                for label, group in _arp_groups(arp["changes"], gkey):
                    story.append(Paragraph(
                        f"{escape(label)} ({len(group)})", styles["Heading3"]))
                    data = [_head(("When", "Change", "IP", "Old MAC", "New MAC", "Source"))]
                    for c in group:
                        if c["kind"] == "new":
                            change = "New host"
                        elif c["kind"] == "stale":
                            change = "Gone stale"
                        else:
                            change = ("MAC changed "
                                      f"({c['decision'] or 'resolved'})")
                        data.append([Paragraph(fmt_dt(c["seen_at"]), body),
                                     Paragraph(escape(change), body),
                                     Paragraph(escape(c["ip"]), body),
                                     Paragraph(escape(c["old_mac"] or "—"), body),
                                     Paragraph(escape(c["new_mac"] or "—"), body),
                                     Paragraph(escape(c["source_name"]), body)])
                    story.append(_table(data, [110, 130, 100, 110, 110, 209]))
                    story.append(Spacer(1, 2 * mm))
                if arp["daily_counts"]:
                    story.append(Paragraph("Changes per day", styles["Heading3"]))
                    data = [_head(("Day", "New hosts", "MACs changed", "Gone stale"))]
                    for d in arp["daily_counts"]:
                        data.append([Paragraph(escape(d["date"]), body),
                                     Paragraph(str(d["new"]), body),
                                     Paragraph(str(d["changed"]), body),
                                     Paragraph(str(d["stale"]), body)])
                    story.append(_table(data, [300, 150, 150, 169]))
            story.append(Spacer(1, 4 * mm))
        # Report charts (1.17.16): changes per day / per source, with
        # the MAC changes.
        for _ck in ("chart_arp_changes", "chart_arp_change_sources"):
            story += _render_chart(_ck)

        if "arp_conflicts" in sections:
            story.append(Paragraph(
                f"Conflicts to review ({len(arp['conflicts'])})", styles["Heading2"]))
            if not arp["conflicts"]:
                story.append(Paragraph(
                    escape(arp.get("empty_state") or ARP_EMPTY_NO_CONFLICTS),
                    styles["Normal"]))
            else:
                for label, group in _arp_groups(
                        arp["conflicts"],
                        lambda r: f"Source: {r['source_name']}"):  # noqa: E731
                    story.append(Paragraph(
                        f"{escape(label)} ({len(group)})", styles["Heading3"]))
                    data = [_head(("IP", "Stored MAC", "Origin", "New MAC",
                                   "Source", "First seen"))]
                    for r in group:
                        data.append([Paragraph(escape(r["ip"]), body),
                                     Paragraph(escape(r["stored_mac"] or ARP_NO_MAC), body),
                                     Paragraph(escape(r["stored_origin"]), body),
                                     Paragraph(escape(r["new_mac"]), body),
                                     Paragraph(escape(r["source_name"]), body),
                                     Paragraph(fmt_dt(r["first_seen"]), body)])
                    story.append(_table(data, [90, 105, 110, 105, 100, 259]))
                    story.append(Spacer(1, 2 * mm))
            # Resolved history: junior always; senior when the queue
            # itself is empty (brief §7 — the report still says what
            # was decided in the period).
            if junior or not arp["conflicts"]:
                story.append(Paragraph(
                    f"Resolved in this period ({len(arp['resolved'])})",
                    styles["Heading3"]))
                if not arp["resolved"]:
                    story.append(Paragraph(escape(ARP_EMPTY_NO_RESOLVED),
                                           styles["Normal"]))
                else:
                    data = [_head(("IP", "Decision", "Old MAC", "New MAC",
                                   "Source", "Resolved at"))]
                    for h in arp["resolved"]:
                        data.append([Paragraph(escape(h["ip"] or "—"), body),
                                     Paragraph(escape(h["decision"] or "resolved"), body),
                                     Paragraph(escape(h["old_mac"] or "—"), body),
                                     Paragraph(escape(h["new_mac"] or "—"), body),
                                     Paragraph(escape(h.get("source_name")
                                                      or "not recorded"), body),
                                     Paragraph(fmt_dt(h["resolved_at"]), body)])
                    story.append(_table(data, [90, 80, 105, 105, 110, 279]))
            story.append(Spacer(1, 4 * mm))
        # Report charts (1.17.16): conflicts per source / by age, with
        # the conflicts.
        for _ck in ("chart_conflicts", "chart_age"):
            story += _render_chart(_ck)

        if "arp_sources" in sections:
            story.append(Paragraph(
                f"Sync sources ({len(arp['source_rows'])})", styles["Heading2"]))
            if not arp["source_rows"]:
                story.append(Paragraph(
                    escape(arp.get("empty_state") or "No ARP sources in scope."),
                    styles["Normal"]))
            else:
                data = [_head(("Source", "Kind", "Status", "Last sync",
                               "Rows", "Failed / 10", "Entries", "Interfaces"))]
                for s in arp["source_rows"]:
                    data.append([Paragraph(escape(s["name"]), body),
                                 Paragraph(escape(s["kind_label"]), body),
                                 Paragraph(escape(s["last_sync_status"]), body),
                                 Paragraph(fmt_dt(s["last_sync_at"]), body),
                                 Paragraph(str(s["last_sync_rows"]), body),
                                 Paragraph(str(s["failed_last_10"]), body),
                                 Paragraph(str(s["entries_count"]), body),
                                 Paragraph(escape(", ".join(s["interfaces"]) or "—"), body)])
                story.append(_table(data, [110, 80, 70, 110, 45, 60, 60, 234]))
                story.append(Spacer(1, 3 * mm))
                for s in arp["source_rows"]:
                    if s["last_sync_status"] == "failed":
                        good = (_arp_age_text(s["last_good_sync"])
                                if s["last_good_sync"] else "never")
                        story.append(Paragraph(
                            f"{escape(s['name'])}: Last error: "
                            f"{escape(s['last_error'] or 'not recorded')}. "
                            f"Last good sync {good} — the data below is from "
                            "then, not from now.",
                            styles["Normal"]))
                    elif s["last_sync_status"] == "never":
                        story.append(Paragraph(
                            f"{escape(s['name'])}: Never synced.",
                            styles["Normal"]))
                if junior:
                    for s in arp["source_rows"]:
                        runs = s.get("runs") or []
                        story.append(Paragraph(
                            f"Recent runs — {escape(s['name'])} ({len(runs)})",
                            styles["Heading3"]))
                        if not runs:
                            story.append(Paragraph(
                                "No sync runs yet for this source.", styles["Normal"]))
                        else:
                            data = [_head(("Started", "Status", "Seen", "New MACs",
                                           "Updated", "Conflicts", "Skipped", "Error"))]
                            for r in runs:
                                data.append([Paragraph(fmt_dt(r["started_at"]), body),
                                             Paragraph(escape(r["status"]), body),
                                             Paragraph(str(r["rows_seen"]), body),
                                             Paragraph(str(r["rows_new_mac"]), body),
                                             Paragraph(str(r["rows_updated"]), body),
                                             Paragraph(str(r["rows_conflicted"]), body),
                                             Paragraph(str(r["rows_skipped"]), body),
                                             Paragraph(escape(r["error"] or "—"), body)])
                            story.append(_table(
                                data, [110, 70, 50, 65, 65, 65, 55, 289]))
                            story.append(Spacer(1, 2 * mm))
            story.append(Spacer(1, 4 * mm))
        # Report charts (1.17.16): entries per source / sync runs, with
        # the sync sources.
        for _ck in ("chart_arp_sources", "chart_runs"):
            story += _render_chart(_ck)

    # -- Syslog sections (1.18.0, §10.1) ----------------------------------
    # The syslog report's own sections. The rate series renders as a
    # table (hour, count) — the brief's "table + simple SVG" shape,
    # table first; no raw log lines ever appear in a report (§10.3).
    if ctx.get("syslog") is not None:
        syslog = ctx["syslog"]
        fmt_dt = lambda d: d.strftime("%Y-%m-%d %H:%M") if d else "—"  # noqa: E731
        if "syslog_summary" in sections:
            story.append(Paragraph("Log ingest summary", styles["Heading2"]))
            if syslog.get("empty_state"):
                story.append(Paragraph(escape(syslog["empty_state"]), styles["Normal"]))
            else:
                own = syslog["ownership"]
                story.append(Paragraph(
                    f"Messages ingested: {syslog['total']:,} | "
                    f"Owned (yours): {own.get('owned', 0):,} | "
                    f"External: {own.get('external', 0):,} | "
                    f"Unclassified: {own.get('unknown', 0):,} | "
                    f"Blocked: {own.get('blocked', 0):,} | "
                    f"Sources: {len(syslog['sources'])} | "
                    f"Alerts in range: {len(syslog['alerts'])} | "
                    f"Reviews pending: {len(syslog['reviews_pending'])}",
                    styles["Normal"]))
                if syslog.get("series"):
                    story.append(Paragraph("Messages per hour", styles["Heading3"]))
                    data = [_head(("Hour", "Messages"))]
                    for point in syslog["series"][:24]:
                        data.append([Paragraph(fmt_dt(point["hour"]), body),
                                     Paragraph(str(point["count"]), body)])
                    story.append(_table(data, [200, 569]))
            story.append(Spacer(1, 4 * mm))
        if "syslog_talkers" in sections:
            story.append(Paragraph("Top talkers (top 20 by message count)", styles["Heading2"]))
            if not syslog["top_talkers"]:
                story.append(Paragraph("No talkers in this period.", styles["Normal"]))
            else:
                data = [_head(("Source IP", "Ownership", "Device", "ASN / organisation", "Messages"))]
                for t in syslog["top_talkers"]:
                    asn = t.get("asn") or "—"
                    if t.get("asn_org"):
                        asn = f"{asn} ({t['asn_org']})"
                    data.append([Paragraph(escape(t["src_ip"]), body),
                                 Paragraph(escape(t["ownership"]), body),
                                 Paragraph(escape(t.get("device_hostname") or "unknown"), body),
                                 Paragraph(escape(asn), body),
                                 Paragraph(str(t["count"]), body)])
                story.append(_table(data, [120, 90, 150, 280, 129]))
            story.append(Spacer(1, 4 * mm))
        if "syslog_alerts" in sections:
            story.append(Paragraph(f"Alerts in range ({len(syslog['alerts'])})", styles["Heading2"]))
            if not syslog["alerts"]:
                story.append(Paragraph("No alerts fired in this period.", styles["Normal"]))
            else:
                data = [_head(("Kind", "Source IP", "Threshold", "Observed", "Status", "Started"))]
                for a in syslog["alerts"]:
                    data.append([Paragraph(escape(a["kind"]), body),
                                 Paragraph(escape(a.get("src_ip") or "—"), body),
                                 Paragraph(str(a.get("threshold") or "—"), body),
                                 Paragraph(str(a.get("observed") or 0), body),
                                 Paragraph(escape(a.get("status") or ""), body),
                                 Paragraph(fmt_dt(a.get("started_at")), body)])
                story.append(_table(data, [110, 130, 80, 80, 100, 269]))
            story.append(Spacer(1, 4 * mm))
        if "syslog_reviews" in sections:
            story.append(Paragraph(f"Reviews pending ({len(syslog['reviews_pending'])})", styles["Heading2"]))
            if not syslog["reviews_pending"]:
                story.append(Paragraph("No classification reviews pending.", styles["Normal"]))
            else:
                data = [_head(("Kind", "Source IP", "Raised"))]
                for r in syslog["reviews_pending"]:
                    data.append([Paragraph(escape(r["kind"]), body),
                                 Paragraph(escape(r["src_ip"]), body),
                                 Paragraph(fmt_dt(r.get("created_at")), body)])
                story.append(_table(data, [220, 180, 369]))
            story.append(Spacer(1, 4 * mm))
        if syslog.get("actions"):
            story.append(Paragraph("Rule hits (actions in range)", styles["Heading3"]))
            data = [_head(("Action", "Messages"))]
            for a in syslog["actions"]:
                data.append([Paragraph(escape(a["action"] or "—"), body),
                             Paragraph(str(a["count"]), body)])
            story.append(_table(data, [400, 369]))
            story.append(Spacer(1, 4 * mm))

    # -- Traffic sections (1.30.5, §7) --------------------------------------
    # The Traffic report's own sections. Rollups only — no raw flow
    # records ever appear in a report. Domains are matched flows
    # only; the URL limit is stated on the Domains block.
    if ctx.get("traffic") is not None:
        tr = ctx["traffic"]
        fmt_dt = lambda d: d.strftime("%Y-%m-%d %H:%M") if d else "—"  # noqa: E731
        if "traffic_summary" in sections:
            story.append(Paragraph("Traffic summary", styles["Heading2"]))
            if tr.get("empty_state"):
                story.append(Paragraph(escape(tr["empty_state"]), styles["Normal"]))
            else:
                story.append(Paragraph(
                    f"Total bytes: {tr['total_bytes']:,} | "
                    f"Total packets: {tr['total_packets']:,} | "
                    f"Flows: {tr['total_flows']:,} | "
                    f"Rollup rows: {tr['rollup_rows']:,} | "
                    f"Unknown-app bytes: {tr['unknown_app_bytes']:,}",
                    styles["Normal"]))
                if tr.get("series"):
                    story.append(Paragraph("Bytes over time", styles["Heading3"]))
                    data = [_head(("Bucket", "Bytes"))]
                    for point in tr["series"][:48]:
                        data.append([Paragraph(escape(str(point["bucket"])), body),
                                     Paragraph(f"{point['bytes']:,}", body)])
                    story.append(_table(data, [200, 569]))
            story.append(Spacer(1, 4 * mm))
        if "traffic_talkers" in sections:
            story.append(Paragraph("Top talkers (by bytes)", styles["Heading2"]))
            if not tr["top_talkers"]:
                story.append(Paragraph("No talkers in this period.", styles["Normal"]))
            else:
                data = [_head(("Source IP", "Device", "Bytes", "Flows"))]
                for t in tr["top_talkers"]:
                    data.append([Paragraph(escape(t["src_ip"]), body),
                                 Paragraph(escape(t.get("device_name") or "unknown"), body),
                                 Paragraph(f"{t['bytes']:,}", body),
                                 Paragraph(str(t["flow_count"]), body)])
                story.append(_table(data, [130, 200, 200, 239]))
            story.append(Spacer(1, 4 * mm))
        if "traffic_apps" in sections:
            story.append(Paragraph("Top applications (by bytes)", styles["Heading2"]))
            if not tr["top_apps"]:
                story.append(Paragraph("No applications in this period.", styles["Normal"]))
            else:
                data = [_head(("Application", "How labelled", "Bytes"))]
                for a in tr["top_apps"]:
                    data.append([Paragraph(escape(a["app_label"] or "—"), body),
                                 Paragraph(escape(a.get("app_source") or "—"), body),
                                 Paragraph(f"{a['bytes']:,}", body)])
                story.append(_table(data, [300, 200, 269]))
            story.append(Spacer(1, 4 * mm))
        if "traffic_domains" in sections:
            story.append(Paragraph("Top domains (matched flows only)", styles["Heading2"]))
            story.append(Paragraph(
                "Domains only — ranked over flows where a DNS answer or "
                "TLS SNI matched. Flows with no match show the bare IP "
                "and are not counted here. Full URLs are never shown: "
                "once a connection is secure, everything after the "
                "domain is encrypted.", styles["Normal"]))
            if not tr["top_domains"]:
                story.append(Paragraph("No domains matched in this period.", styles["Normal"]))
            else:
                data = [_head(("Domain", "Learned via", "Bytes"))]
                for d in tr["top_domains"]:
                    data.append([Paragraph(escape(d["domain"] or "—"), body),
                                 Paragraph(escape(d.get("domain_source") or "—"), body),
                                 Paragraph(f"{d['bytes']:,}", body)])
                story.append(_table(data, [300, 200, 269]))
            story.append(Spacer(1, 4 * mm))
        if "traffic_unidentified" in sections:
            story.append(Paragraph(
                f"Unidentified devices ({len(tr['unidentified'])})", styles["Heading2"]))
            story.append(Paragraph(
                "Devices seen in traffic that are not in the inventory. "
                "Review-first: nothing here was auto-added to the "
                "inventory.", styles["Normal"]))
            if not tr["unidentified"]:
                story.append(Paragraph("No unidentified devices in this period.", styles["Normal"]))
            else:
                data = [_head(("IP", "Bytes", "First seen", "Last seen", "Top ports"))]
                for u in tr["unidentified"]:
                    data.append([Paragraph(escape(u["ip"]), body),
                                 Paragraph(f"{u['bytes']:,}", body),
                                 Paragraph(fmt_dt(_parse_dt(u.get("first_seen"))), body),
                                 Paragraph(fmt_dt(_parse_dt(u.get("last_seen"))), body),
                                 Paragraph(", ".join(str(p) for p in u.get("top_ports") or []) or "—", body)])
                story.append(_table(data, [120, 130, 130, 130, 259]))
            story.append(Spacer(1, 4 * mm))
        if "traffic_ioc" in sections:
            story.append(Paragraph(
                f"IOC flow matches ({tr['ioc_count']})", styles["Heading2"]))
            if not tr["ioc_matches"]:
                story.append(Paragraph("No known-bad addresses seen in traffic in this period.", styles["Normal"]))
            else:
                data = [_head(("Finding", "Host", "Severity", "Matched"))]
                for m in tr["ioc_matches"]:
                    data.append([Paragraph(escape(m["name"]), body),
                                 Paragraph(escape(m["host"]), body),
                                 Paragraph(escape(m["severity"]), body),
                                 Paragraph(escape(m.get("matched_at") or "—"), body)])
                story.append(_table(data, [220, 130, 80, 339]))
            story.append(Spacer(1, 4 * mm))

    # -- Executive "Log ingest" section (1.18.0, §10.2) -------------------
    # Top 5 external talkers, alert count, owned/external split,
    # busiest source. A summary — the full top-20 table lives in the
    # syslog report type. Only renders on executive-tier reports.
    # 1.30.1 D7: the sources up/down line comes from the roll-up
    # (ctx["exec_rollup"]["syslog"]) — same sentence block, no extra
    # paragraph, so the executive 2-page budget is not threatened.
    if "log_ingest" in sections and ctx.get("syslog_exec") is not None:
        sx = ctx["syslog_exec"]
        _rollup_syslog = (ctx.get("exec_rollup") or {}).get("syslog")
        _sources_line = ""
        if _rollup_syslog is not None:
            _sources_line = (
                f" Sources: {_rollup_syslog['sources_total']} configured — "
                f"{_rollup_syslog['sources_up']} up, "
                f"{_rollup_syslog['sources_down']} down, "
                f"{_rollup_syslog['sources_disabled']} disabled.")
        story.append(Paragraph("Log ingest", styles["Heading2"]))
        own = sx.get("ownership") or {}
        if not sx.get("total"):
            story.append(Paragraph(
                "No logs were ingested in this period — either no syslog "
                "sources are configured, or nothing sent logs."
                + _sources_line,
                styles["Normal"]))
        else:
            story.append(Paragraph(
                f"{sx['total']:,} log messages ingested. "
                f"Owned (yours): {own.get('owned', 0):,} | "
                f"External: {own.get('external', 0):,} | "
                f"Unclassified: {own.get('unknown', 0):,}. "
                f"{sx['alert_count']} alert(s) fired. "
                + (f"Busiest source: {sx['busiest_source']} "
                   f"({sx['busiest_count']:,} messages)."
                   if sx.get("busiest_source") else "")
                + _sources_line,
                styles["Normal"]))
            if sx.get("top_external"):
                data = [_head(("External talker", "Messages"))]
                for t in sx["top_external"]:
                    data.append([Paragraph(escape(t["src_ip"]), body),
                                 Paragraph(str(t["count"]), body)])
                story.append(_table(data, [400, 369]))
        story.append(Spacer(1, 4 * mm))

    # -- Executive roll-up (1.30.1 D7) ------------------------------------
    # One compact counts block per engine family, on the executive
    # report type at the executive tier only (ctx["exec_rollup"] is
    # set only there). Each block is a heading + one paragraph (flow
    # adds one small top-talkers table, max 5 rows) so the roll-up
    # stays within the executive 1–2 page budget — the budget is a
    # design budget, not enforced in code; these blocks are kept
    # tight rather than detailed (1.5 mm spacers since 1.34.0 —
    # seven blocks must still fit the executive 2-page budget).
    # Counts and plain words only: no
    # CVE ids, no version strings, no config text. Flow top talkers
    # carry IPs, like the log_ingest top-external table above.
    if ctx.get("exec_rollup") is not None:
        rollup = ctx["exec_rollup"]
        if "config_drift_summary" in sections:
            dr = rollup["drift"]
            obs = dr["open_by_severity"]
            story.append(Paragraph("Config drift", styles["Heading2"]))
            if not dr["open_count"]:
                story.append(Paragraph(
                    "No open config drift — every recorded config "
                    "change is approved or dismissed.",
                    styles["Normal"]))
            else:
                story.append(Paragraph(
                    f"{dr['open_count']} open drift finding(s) across "
                    f"{dr['devices_with_open']} device(s). "
                    f"Critical: {obs.get('critical', 0)} | "
                    f"High: {obs.get('high', 0)} | "
                    f"Medium: {obs.get('medium', 0)} | "
                    f"Low: {obs.get('low', 0)} | "
                    f"Info: {obs.get('info', 0)}.",
                    styles["Normal"]))
            story.append(Spacer(1, 1.5 * mm))
        if "patch_summary" in sections:
            pc = rollup["patch"]
            counts = pc["counts"]
            story.append(Paragraph("Patch status", styles["Heading2"]))
            story.append(Paragraph(
                f"Devices judged: {pc['devices_total']} | "
                f"Up to date: {counts.get('ok', 0)} | "
                f"Vulnerable: {counts.get('vulnerable', 0)} | "
                f"Vulnerable (known exploited): "
                f"{counts.get('vulnerable-kev', 0)} | "
                f"Could not be judged: {counts.get('unknown', 0)} | "
                f"Not covered: {counts.get('not-covered', 0)}.",
                styles["Normal"]))
            story.append(Spacer(1, 1.5 * mm))
        if "flow_summary" in sections:
            fl = rollup["flow"]
            story.append(Paragraph("Network flows", styles["Heading2"]))
            if not fl["records"]:
                story.append(Paragraph(
                    "No flow records in this period — either the "
                    "listener is not running, or no exporter is "
                    "sending flows.",
                    styles["Normal"]))
            else:
                story.append(Paragraph(
                    f"{fl['records']:,} flow records from "
                    f"{fl['exporters']} exporter(s), "
                    f"{fl['total_bytes']:,} bytes in total.",
                    styles["Normal"]))
                data = [_head(("Top talker", "Records", "Bytes"))]
                for t in fl["top_talkers"]:
                    data.append([Paragraph(escape(t["src_ip"]), body),
                                 Paragraph(str(t["records"]), body),
                                 Paragraph(f"{t['bytes']:,}", body)])
                story.append(_table(data, [400, 169, 200]))
            story.append(Spacer(1, 1.5 * mm))
        if "netexec_summary" in sections:
            nx = rollup.get("netexec") or {}
            if not nx.get("findings_total"):
                pass  # omit empty: executive two-page budget
            else:
                story.append(Paragraph(
                    f"<b>Windows / AD (NetExec):</b> "
                    f"{nx['findings_total']} finding(s) across "
                    f"{nx.get('hosts', 0)} computer(s). Guest/blank "
                    f"access: {nx.get('guest_or_blank', 0)} | Weak "
                    f"passwords: {nx.get('weak_password', 0)} | SMB "
                    f"signing off: {nx.get('signing_off', 0)} | SMBv1 "
                    f"on: {nx.get('smbv1', 0)} | Exposed shares: "
                    f"{nx.get('shares_exposed', 0)} | Admin logins: "
                    f"{nx.get('admin_access', 0)}.",
                    styles["Normal"]))
        if "bloodhound_summary" in sections:
            bh = rollup.get("bloodhound") or {}
            if not bh.get("findings_total"):
                pass  # omit empty: executive two-page budget
            else:
                # Counts only — no account names, no paths
                # (brief §6). Detail lives in the senior report.
                story.append(Paragraph(
                    f"<b>Active Directory (BloodHound):</b> "
                    f"{bh['findings_total']} finding(s). Paths to "
                    f"Domain Admin: {bh.get('paths_to_da', 0)} | "
                    f"DCSync rights: {bh.get('dcsync', 0)} | "
                    f"Full domain control: "
                    f"{bh.get('genericall_domain', 0)} | "
                    f"Kerberoastable: {bh.get('kerberoastable', 0)} "
                    f"| AS-REP roastable: "
                    f"{bh.get('asrep_roastable', 0)} | Unconstrained "
                    f"delegation: "
                    f"{bh.get('unconstrained_delegation', 0)} | "
                    f"Privileged sessions: "
                    f"{bh.get('privileged_sessions', 0)} | Stale "
                    f"privilege: {bh.get('stale_privilege', 0)} | "
                    f"Certificate template abuse: "
                    f"{bh.get('cert_template_abuse', 0)}.",
                    styles["Normal"]))
        if "traceroute_summary" in sections:
            # Compact one-paragraph roll-up (no heading/spacer): the
            # executive tier has a hard two-page budget and this is
            # the newest of several summary sections.
            tr = rollup.get("traceroute") or {}
            if not tr.get("runs_total"):
                pass  # omit empty section: executive two-page budget
            else:
                # Counts only — no hop IPs, no destination names
                # (brief §10). Detail lives in the engine report.
                _avg = tr.get("avg_final_latency_ms")
                story.append(Paragraph(
                    f"<b>Traceroute (traffic path):</b> "
                    f"{tr['runs_total']} path check(s): "
                    f"{tr.get('reached', 0)} reached the destination, "
                    f"{tr.get('not_reached', 0)} did not. "
                    f"Public destinations checked: "
                    f"{tr.get('public_destinations', 0)}. "
                    f"Silent hops: {tr.get('silent_hops', 0)}."
                    + (f" Average final-hop latency: {_avg} ms."
                       if _avg is not None else ""),
                    styles["Normal"]))

        if "netbox_writeback_summary" in sections:
            nb = rollup.get("netbox_writeback") or {}
            if nb.get("runs"):
                story.append(Paragraph(
                    f"<b>NetBox write-back:</b> {nb.get('runs', 0)} run(s): "
                    f"{nb.get('applied', 0)} applied, "
                    f"{nb.get('partial', 0)} partial, "
                    f"{nb.get('dry_runs', 0)} dry-run(s). "
                    f"Unresolved items: {nb.get('unresolved_open', 0)}. "
                    f"Stored NetBox links: {nb.get('object_links', 0)}. "
                    f"Write-back object types: "
                    f"{', '.join(nb.get('effective_object_types') or []) or 'none'}. "
                    f"Scan-IP scope presets: {nb.get('scope_presets', 0)}; "
                    f"scoped runs: {nb.get('scoped_runs', 0)}; "
                    f"runs with a site chosen on the Write-back page: "
                    f"{nb.get('site_selected_runs', 0)}; "
                    f"runs with slugs chosen on the page: "
                    f"{nb.get('slug_selected_runs', 0)}; "
                    f"scheduled runs: {nb.get('scheduled_runs', 0)} "
                    f"(schedule {'on' if nb.get('schedule_enabled') else 'off'}, "
                    f"{'auto-apply on' if nb.get('schedule_auto_apply') else 'dry-run only'}).",
                    styles["Normal"]))
        if "radius_server_summary" in sections:
            rs = rollup.get("radius_server") or {}
            story.append(Paragraph(
                f"<b>RADIUS server:</b> "
                f"{'enabled' if rs.get('enabled') else 'off'}; "
                f"{rs.get('clients', 0)} NAS client(s), "
                f"{rs.get('users', 0)} network user(s), "
                f"{rs.get('policies', 0)} policy(ies), "
                f"{rs.get('active_sessions', 0)} active session(s), "
                f"{rs.get('certificates_expiring_30d', 0)} "
                f"certificate(s) expiring within 30 days.",
                styles["Normal"]))
        if "tacacs_server_summary" in sections:
            ts = rollup.get("tacacs_server") or {}
            story.append(Paragraph(
                f"<b>TACACS+ server:</b> "
                f"{'enabled' if ts.get('enabled') else 'off'}; "
                f"{ts.get('clients', 0)} device client(s), "
                f"{ts.get('users', 0)} device-admin user(s), "
                f"{ts.get('command_policies', 0)} command policy(ies), "
                f"{ts.get('recent_auth_failures_24h', 0)} auth "
                f"failure(s) in 24h.",
                styles["Normal"]))

    # -- Patch detail sections (1.28.0, brief §9) ------------------------
    # Senior/junior only: the executive tier never resolves these
    # sections (_resolve_sections) and the context rows are emptied
    # at executive tier anyway. Per-device rows (device, product,
    # version, state, top CVE, fixed-in, source), the
    # not-covered/unknown section, and the per-CVE appendix.
    if ctx.get("patch") is not None:
        patch = ctx["patch"]
        if "patch_devices" in sections:
            story.append(Paragraph(
                f"Patch status by device ({len(patch['rows'])})",
                styles["Heading2"]))
            if not patch["rows"]:
                story.append(Paragraph(
                    "No version signals collected — run an SSH/WMI scan "
                    "so devices can be judged, or check the nightly "
                    "advisory refresh.",
                    styles["Normal"]))
            else:
                data = [_head(("Device", "Product", "Version", "State",
                               "Top CVE", "Fixed in", "Source"))]
                for r in patch["rows"]:
                    data.append([Paragraph(escape(r["device"]), body),
                                 Paragraph(escape(r["product"]), body),
                                 Paragraph(escape(r["version"]), body),
                                 Paragraph(escape(r["state"]), body),
                                 Paragraph(escape(r["top_cve"] or "—"), body),
                                 Paragraph(escape(r["fixed_in"] or "—"), body),
                                 Paragraph(escape(r["source"] or "—"), body)])
                story.append(_table(
                    data, [170, 110, 100, 95, 110, 85, 99]))
            story.append(Spacer(1, 4 * mm))
        if "patch_unknown" in sections:
            story.append(Paragraph(
                f"Not covered / could not be judged "
                f"({len(patch['unknown_rows'])})",
                styles["Heading2"]))
            if not patch["unknown_rows"]:
                story.append(Paragraph(
                    "Every device was judged — nothing is unjudged or "
                    "outside the patch map.",
                    styles["Normal"]))
            else:
                data = [_head(("Device", "State", "Why"))]
                for r in patch["unknown_rows"]:
                    data.append([Paragraph(
                                     escape(f"{r['hostname'] or r['ip']} ({r['ip']})"), body),
                                 Paragraph(escape(r["state"]), body),
                                 Paragraph(escape(r["reason"] or "—"), body)])
                story.append(_table(data, [220, 110, 439]))
            story.append(Spacer(1, 4 * mm))
        if "patch_cves" in sections:
            story.append(Paragraph(
                f"Vulnerabilities by CVE ({len(patch['cves'])})",
                styles["Heading2"]))
            if not patch["cves"]:
                story.append(Paragraph(
                    "No CVEs matched any judged version in this report.",
                    styles["Normal"]))
            else:
                data = [_head(("CVE", "CVSS", "Band", "KEV",
                               "Fixed in", "Devices"))]
                for c in patch["cves"]:
                    data.append([Paragraph(escape(c["id"]), body),
                                 Paragraph(str(c["cvss"]) if c.get("cvss") is not None else "—", body),
                                 Paragraph(escape(c.get("band") or "—"), body),
                                 Paragraph("yes" if c.get("kev") else "no", body),
                                 Paragraph(escape(c.get("fixed_in") or "—"), body),
                                 Paragraph(escape(", ".join(c["devices"])), body)])
                story.append(_table(data, [130, 55, 80, 45, 110, 349]))
            story.append(Spacer(1, 4 * mm))

    # -- Config drift findings (1.29.0, brief §11) ----------------------
    # Per-finding rows (device, severity, status, summary, first/last
    # seen). Summaries only — no raw config text, no secrets. The
    # section is dropped at executive tier by _resolve_sections, so
    # a printed executive copy carries counts only.
    if ctx.get("drift") is not None:
        drift = ctx["drift"]
        if "config_drift_devices" in sections:
            story.append(Paragraph(
                f"Config drift findings ({len(drift['rows'])})",
                styles["Heading2"]))
            if not drift["rows"]:
                story.append(Paragraph(
                    "No drift in this range — every collected config "
                    "matches its approved baseline.",
                    styles["Normal"]))
            else:
                data = [_head(("Device", "Severity", "Status", "Summary",
                               "First seen", "Last seen"))]
                for r in drift["rows"]:
                    data.append([Paragraph(escape(r["device"]), body),
                                 Paragraph(escape(r["severity"]), body),
                                 Paragraph(escape(r["status"]), body),
                                 Paragraph(escape(r["summary"] or "—"), body),
                                 Paragraph(escape((r["first_seen"] or "")[:10] or "—"), body),
                                 Paragraph(escape((r["last_seen"] or "")[:10] or "—"), body)])
                story.append(_table(
                    data, [150, 70, 70, 249, 65, 65]))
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
        if ctx.get("engine"):
            er = ctx["engine_run"]
            w.writerow(["engine", ctx["engine_label"]])
            w.writerow(["engine_run", str(er["run"].id)])
            w.writerow(["engine_target", er["target"]])
            w.writerow(["engine_status", er["status"]])
        w.writerow(["scope", ctx["scope_note"]])
        w.writerow(["generated", ctx["generated_at"]])
        # ARP header lines (1.16.0, brief §2.5, D11): the same 'data
        # as of' + verification lines as the PDF, so a CSV reader can
        # tell how fresh the data is and whether it is live or stub.
        if ctx.get("arp") is not None:
            arp = ctx["arp"]
            w.writerow(["data_as_of", arp["as_of_text"]])
            w.writerow(["verification",
                        "; ".join(arp["verification"])
                        if arp["verification"] else "no ARP sources in scope"])
        # 1.28.0 patch tracking: the same "data as of" line as the PDF
        # (newest advisory fetched_at) so a CSV reader can tell how
        # fresh the data is.
        if ctx.get("patch") is not None:
            w.writerow(["data_as_of", ctx["patch"]["as_of_text"]])
        w.writerow([])

        def _engine_block():
            """One row per stored result of this run, with the same
            detail as the PDF section — plus the discovered-hosts
            table with inventory status, so a discovered name with
            no device row is visible, never dropped."""
            eres = ctx.get("engine_results") or []
            w.writerow(["Engine results"])
            if not eres:
                w.writerow([f"This {ctx.get('engine_label') or ctx.get('engine')} "
                            f"run found no results"])
            else:
                ew = csv.DictWriter(f, fieldnames=["kind", "value", "source", "detail"])
                ew.writeheader()
                for r in eres:
                    ew.writerow({"kind": r["kind"], "value": r["value"],
                                 "source": r["source"],
                                 "detail": _engine_result_detail(ctx["engine"], r)})
            disc = ctx.get("engine_discovered") or []
            if disc:
                w.writerow([])
                w.writerow(["Discovered hosts"])
                dw = csv.DictWriter(f, fieldnames=["kind", "value", "source",
                                                   "in_inventory", "device_ip"])
                dw.writeheader()
                for d in disc:
                    dw.writerow({"kind": d["kind"], "value": d["value"],
                                 "source": d["source"],
                                 "in_inventory": "yes" if d["in_inventory"] else "no",
                                 "device_ip": d["device_ip"]})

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
                    "template_id", "name", "severity", "source", "full_mode", "host", "port",
                    "protocol", "matched_at", "reference", "description",
                    "plain_summary", "cvss_score", "cvss_severity", "cve_ids",
                    "nvd_link", "affected_software", "remediation",
                    "remediation_source"])
                fw.writeheader()
                for fnd in ctx["findings"]:
                    row = {k: fnd.get(k, "") for k in
                           ("template_id", "name", "severity", "source", "full_mode", "host", "port",
                            "protocol", "matched_at", "reference", "description",
                            "plain_summary", "cvss_score", "cvss_severity",
                            "affected_software", "remediation", "remediation_source")}
                    row["full_mode"] = str(bool(fnd.get("full_mode"))).lower()
                    row["cve_ids"] = "; ".join(fnd.get("cve_ids") or [])
                    row["nvd_link"] = fnd.get("nvd_link") or ""
                    fw.writerow(row)
                return
            stage_fields = ("stage",) if ctx.get("master") else ()
            fw = csv.DictWriter(f, fieldnames=["template_id", "name", "severity", "source", "full_mode",
                                               "host", "port", "protocol", "matched_at",
                                               "reference", "description", "plain_summary"]
                                + list(stage_fields))
            fw.writeheader()
            fw.writerows([{**{k: fnd.get(k, "") for k in
                           ("template_id", "name", "severity", "source", "full_mode", "host", "port",
                            "protocol", "matched_at", "reference", "description",
                            "plain_summary") + stage_fields},
                           "full_mode": str(bool(fnd.get("full_mode"))).lower()}
                          for fnd in ctx["findings"]])

        def _changes_block():
            w.writerow(["Port changes"])
            cw = csv.DictWriter(f, fieldnames=["created_at", "device_ip", "hostname",
                                               "event_type", "description",
                                               "old_value", "new_value"])
            cw.writeheader()
            cw.writerows(ctx["changes"])

        def _chart_block(key):
            """One CSV block per chart section (brief §4.4): the chart's
            numbers as a table, in the same order as the PDF chart —
            both read the same ctx['charts'] values, so the formats
            never disagree. Tier rules apply: a chart the tier forbids
            is not in ctx['sections'] at that tier, so it has no block.
            A chart with no data writes its §7 sentence as the block's
            single row, never an empty block."""
            if key not in sections:
                return
            ds = (ctx.get("charts") or {}).get(key)
            if ds is None:
                return
            w.writerow([])
            w.writerow([CHART_TITLES[key]])
            if ds["empty"] is not None:
                w.writerow([ds["empty"]])
                return
            if ds["kind"] in ("grouped", "stacked"):
                cw = csv.DictWriter(f, fieldnames=["label", "series", "count"])
                cw.writeheader()
                for i, label in enumerate(ds["labels"]):
                    for s in ds["series"]:
                        cw.writerow({"label": label, "series": s["name"],
                                     "count": s["values"][i]})
            elif ds["kind"] == "line":
                lw = csv.DictWriter(f, fieldnames=["date", "score"])
                lw.writeheader()
                for label, value in zip(ds["labels"],
                                        ds["series"][0]["values"]):
                    lw.writerow({"date": label, "score": value})
            else:
                bw = csv.DictWriter(f, fieldnames=["label", "count"])
                bw.writeheader()
                for label, value in zip(ds["labels"], ds["values"]):
                    bw.writerow({"label": label, "count": value})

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
            if ctx.get("engine") and "engine_results" in sections:
                w.writerow([])
                _engine_block()
            for _ck in ("chart_severity", "chart_cvss", "chart_source",
                        "chart_hosts"):
                _chart_block(_ck)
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
            # 1.23.0 executive: known-bad addresses, with the top IOC
            # findings in plain language.
            w.writerow(["known_bad_addresses", ctx["ioc_known_bad"]])
            w.writerow(["known_bad_critical",
                        ctx["ioc_known_bad_critical"]])
            for fnd in ctx.get("ioc_top") or []:
                w.writerow(["known_bad_top", fnd["name"], fnd["host"],
                            _strip_cve(fnd["plain_summary"] or fnd["name"])])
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
            if "log_ingest" in sections and ctx.get("syslog_exec") is not None:
                sx = ctx["syslog_exec"]
                w.writerow(["Log ingest"])
                w.writerow(["total_messages", sx.get("total", 0)])
                # 1.30.1 D7: sources up/down from the roll-up (same
                # values as the PDF "Sources:" line above).
                _rollup_syslog = (ctx.get("exec_rollup") or {}).get("syslog")
                if _rollup_syslog is not None:
                    for _k in ("sources_total", "sources_up",
                               "sources_down", "sources_disabled"):
                        w.writerow([f"log_ingest_{_k}",
                                    _rollup_syslog.get(_k, 0)])
                own = sx.get("ownership") or {}
                for cls in ("owned", "external", "unknown", "blocked"):
                    w.writerow([f"log_ingest_{cls}", own.get(cls, 0)])
                w.writerow(["log_ingest_alerts", sx.get("alert_count", 0)])
                w.writerow(["log_ingest_busiest_source",
                           sx.get("busiest_source") or "—",
                           sx.get("busiest_count", 0)])
                tw = csv.DictWriter(f, fieldnames=["src_ip", "count"])
                tw.writeheader()
                for t in sx.get("top_external") or []:
                    tw.writerow({"src_ip": t["src_ip"], "count": t["count"]})
                w.writerow([])
            # 1.30.1 D7: executive roll-up — one compact counts block
            # per engine family. Same values as the PDF blocks above;
            # counts only, no CVE ids, no version strings, no config
            # text. Flow top talkers carry IPs, like log_ingest above.
            rollup = ctx.get("exec_rollup")
            if rollup is not None:
                if "config_drift_summary" in sections:
                    dr = rollup["drift"]
                    w.writerow(["Config drift"])
                    w.writerow(["drift_open", dr["open_count"]])
                    for sev in SEVERITIES:
                        w.writerow([f"drift_open_{sev}",
                                    dr["open_by_severity"].get(sev, 0)])
                    w.writerow(["drift_devices_with_open",
                                dr["devices_with_open"]])
                    w.writerow([])
                if "patch_summary" in sections:
                    pc = rollup["patch"]
                    counts = pc["counts"]
                    w.writerow(["Patch status"])
                    w.writerow(["patch_devices_total",
                                pc["devices_total"]])
                    for state in ("ok", "vulnerable", "vulnerable-kev",
                                  "unknown", "not-covered"):
                        w.writerow([f"patch_devices_{state}",
                                    counts.get(state, 0)])
                    w.writerow([])
                if "flow_summary" in sections:
                    fl = rollup["flow"]
                    w.writerow(["Network flows"])
                    w.writerow(["flow_records", fl["records"]])
                    w.writerow(["flow_bytes", fl["total_bytes"]])
                    w.writerow(["flow_exporters", fl["exporters"]])
                    fw = csv.DictWriter(f, fieldnames=["src_ip", "records",
                                                       "bytes"])
                    fw.writeheader()
                    for t in fl.get("top_talkers") or []:
                        fw.writerow({"src_ip": t["src_ip"],
                                     "records": t["records"],
                                     "bytes": t["bytes"]})
                    w.writerow([])
                if "netexec_summary" in sections:
                    nx = rollup.get("netexec") or {}
                    w.writerow(["Windows / AD (NetExec)"])
                    for _k in ("findings_total", "hosts", "guest_or_blank",
                               "weak_password", "signing_off", "smbv1",
                               "shares_exposed", "admin_access"):
                        w.writerow([f"netexec_{_k}", nx.get(_k, 0)])
                    w.writerow([])
                if "bloodhound_summary" in sections:
                    bh = rollup.get("bloodhound") or {}
                    w.writerow(["Active Directory (BloodHound)"])
                    for _k in ("findings_total", "hosts", "paths_to_da",
                               "dcsync", "genericall_domain",
                               "kerberoastable", "asrep_roastable",
                               "unconstrained_delegation",
                               "privileged_sessions", "stale_privilege",
                               "password_never_expires",
                               "cert_template_abuse",
                               "new_privileged_members",
                               "new_paths_to_da"):
                        w.writerow([f"bloodhound_{_k}", bh.get(_k, 0)])
                    w.writerow([])
                if "traceroute_summary" in sections:
                    tr = rollup.get("traceroute") or {}
                    w.writerow(["Traceroute (traffic path)"])
                    for _k in ("runs_total", "completed", "reached",
                               "not_reached", "public_destinations",
                               "silent_hops"):
                        w.writerow([f"traceroute_{_k}", tr.get(_k, 0)])
                    w.writerow(["traceroute_avg_final_latency_ms",
                                tr.get("avg_final_latency_ms")
                                if tr.get("avg_final_latency_ms")
                                is not None else ""])
                    w.writerow([])
                if "netbox_writeback_summary" in sections:
                    nb = rollup.get("netbox_writeback") or {}
                    w.writerow(["NetBox write-back"])
                    for _k in ("runs", "applied", "partial", "dry_runs",
                               "unresolved_open", "object_links",
                               "mapping_rules"):
                        w.writerow([f"netbox_writeback_{_k}", nb.get(_k, 0)])
                    w.writerow(["netbox_writeback_object_types",
                                ",".join(nb.get("object_types") or [])])
                    w.writerow(["netbox_writeback_effective_object_types",
                                ",".join(nb.get("effective_object_types")
                                         or [])])
                    w.writerow(["netbox_writeback_scope_presets",
                                nb.get("scope_presets", 0)])
                    w.writerow(["netbox_writeback_scoped_runs",
                                nb.get("scoped_runs", 0)])
                    w.writerow(["netbox_writeback_site_selected_runs",
                                nb.get("site_selected_runs", 0)])
                    w.writerow(["netbox_writeback_slug_selected_runs",
                                nb.get("slug_selected_runs", 0)])
                    w.writerow(["netbox_writeback_scheduled_runs",
                                nb.get("scheduled_runs", 0)])
                    w.writerow(["netbox_writeback_schedule_enabled",
                                bool(nb.get("schedule_enabled"))])
                    w.writerow(["netbox_writeback_schedule_auto_apply",
                                bool(nb.get("schedule_auto_apply"))])
                    w.writerow([])
                if "radius_server_summary" in sections:
                    rs = rollup.get("radius_server") or {}
                    w.writerow(["RADIUS server"])
                    for _k in ("enabled", "clients", "users", "groups",
                               "policies", "certificates",
                               "active_sessions", "sessions",
                               "recent_accepts", "recent_rejects",
                               "certificates_expiring_30d",
                               "certificates_expired"):
                        w.writerow([f"radius_server_{_k}", rs.get(_k, 0)])
                    w.writerow([])
                if "tacacs_server_summary" in sections:
                    ts = rollup.get("tacacs_server") or {}
                    w.writerow(["TACACS+ server"])
                    for _k in ("enabled", "clients", "enabled_clients",
                               "users", "enabled_users", "groups",
                               "command_policies", "av_profiles",
                               "events", "recent_auth_failures_24h"):
                        w.writerow([f"tacacs_server_{_k}", ts.get(_k, 0)])
                    w.writerow([])
                # 1.30.5 NetFlow: the executive one-liner's values.
                _tr = rollup.get("traffic") or {}
                w.writerow(["traffic_busiest_device",
                            _tr.get("busiest_device") or "—"])
                w.writerow(["traffic_busiest_gb", _tr.get("busiest_gb", 0)])
                w.writerow(["traffic_top_application",
                            _tr.get("top_application") or "—"])
                w.writerow(["traffic_ioc_flow_matches",
                            _tr.get("ioc_flow_matches", 0)])
                w.writerow(["traffic_ioc_flow_critical",
                            _tr.get("ioc_flow_critical", 0)])
                w.writerow([])
            for _ck in ("chart_severity", "chart_posture", "chart_changes"):
                _chart_block(_ck)
            if "recommendations" in sections:
                w.writerow(["Recommendations"])
                for i, rec in enumerate(ctx["recommendations"], 1):
                    w.writerow([i, rec])
            return

        if report_type == "patch":
            # 1.28.0 (brief §9): summary counts + "Data as of", then
            # per-device rows, not-covered/unknown rows and the
            # per-CVE appendix. Executive tier: summary key/values +
            # attention lines only — zero IPs, zero version strings,
            # zero CVE ids (the context rows are emptied at executive
            # tier; the tier check here is defence in depth).
            from .patch import patch_attention_lines

            patch = ctx.get("patch") or {}
            counts = patch.get("counts") or {}
            w.writerow(["Summary"])
            w.writerow(["devices_judged", patch.get("devices_total", 0)])
            for state in ("ok", "vulnerable", "vulnerable-kev",
                          "unknown", "not-covered"):
                w.writerow([f"devices_{state}", counts.get(state, 0)])
            w.writerow(["products_checked",
                        ", ".join(patch.get("products_covered") or [])])
            w.writerow([])
            if ctx["tier"] == "executive":
                w.writerow(["What needs attention"])
                for line in patch_attention_lines(patch):
                    w.writerow([line])
                w.writerow([])
            else:
                if "patch_devices" in sections:
                    w.writerow(["Patch status by device"])
                    dw = csv.DictWriter(f, fieldnames=[
                        "device", "ip", "hostname", "product", "version",
                        "state", "top_cve", "fixed_in", "source"])
                    dw.writeheader()
                    for r in patch.get("rows") or []:
                        dw.writerow({"device": r["device"], "ip": r["ip"],
                                     "hostname": r["hostname"],
                                     "product": r["product"],
                                     "version": r["version"],
                                     "state": r["state"],
                                     "top_cve": r.get("top_cve") or "",
                                     "fixed_in": r.get("fixed_in") or "",
                                     "source": r.get("source") or ""})
                    w.writerow([])
                if "patch_unknown" in sections:
                    w.writerow(["Not covered / could not be judged"])
                    uw = csv.DictWriter(f, fieldnames=[
                        "ip", "hostname", "state", "reason"])
                    uw.writeheader()
                    for r in patch.get("unknown_rows") or []:
                        uw.writerow({"ip": r["ip"],
                                     "hostname": r["hostname"],
                                     "state": r["state"],
                                     "reason": r.get("reason") or ""})
                    w.writerow([])
                if "patch_cves" in sections:
                    w.writerow(["Vulnerabilities by CVE"])
                    cw = csv.DictWriter(f, fieldnames=[
                        "cve", "cvss", "band", "kev", "fixed_in",
                        "devices"])
                    cw.writeheader()
                    for c in patch.get("cves") or []:
                        cw.writerow({"cve": c["id"],
                                     "cvss": c.get("cvss") if c.get("cvss") is not None else "",
                                     "band": c.get("band") or "",
                                     "kev": "yes" if c.get("kev") else "no",
                                     "fixed_in": c.get("fixed_in") or "",
                                     "devices": ", ".join(c["devices"])})
                    w.writerow([])
            if "recommendations" in sections:
                w.writerow(["Recommendations"])
                for i, rec in enumerate(ctx["recommendations"], 1):
                    w.writerow([i, rec])
            return

        if report_type == "config_drift":
            # 1.29.0 (brief §11): summary counts, then one row per
            # drift finding (device, severity, status, summary,
            # first/last seen). Summaries only — no raw config text,
            # no secrets. Executive tier: summary key/values +
            # attention lines only — the detail rows are emptied at
            # executive tier (defence in depth: the tier check here).
            drift = ctx.get("drift") or {}
            counts = drift.get("counts") or {}
            w.writerow(["Summary"])
            w.writerow(["devices_with_stored_config",
                        drift.get("devices_checked", 0)])
            w.writerow(["drift_findings", drift.get("total", 0)])
            w.writerow(["open_findings", drift.get("open_count", 0)])
            for sev in ("critical", "high", "medium", "low", "info"):
                w.writerow([f"findings_{sev}", counts.get(sev, 0)])
            w.writerow([])
            if ctx["tier"] != "executive":
                if "config_drift_devices" in sections:
                    w.writerow(["Config drift findings"])
                    dw = csv.DictWriter(f, fieldnames=[
                        "device", "ip", "severity", "status", "summary",
                        "first_seen", "last_seen"])
                    dw.writeheader()
                    for r in drift.get("rows") or []:
                        dw.writerow({"device": r["device"], "ip": r["ip"],
                                     "severity": r["severity"],
                                     "status": r["status"],
                                     "summary": r.get("summary") or "",
                                     "first_seen": r.get("first_seen") or "",
                                     "last_seen": r.get("last_seen") or ""})
                    w.writerow([])
            if "recommendations" in sections:
                w.writerow(["Recommendations"])
                for i, rec in enumerate(ctx["recommendations"], 1):
                    w.writerow([i, rec])
            return

        if report_type == "syslog":
            # 1.18.0 (§10.1): summary key/values, top talkers (top 20
            # with ASN + device), rate series (hour, count), rule
            # hits, alerts in range, reviews pending. No raw log
            # lines ever appear in a report (§10.3).
            syslog = ctx.get("syslog") or {}
            if syslog.get("empty_state"):
                w.writerow([syslog["empty_state"]])
                return
            w.writerow(["Summary"])
            w.writerow(["total_messages", syslog.get("total", 0)])
            own = syslog.get("ownership") or {}
            for cls in ("owned", "external", "unknown", "blocked"):
                w.writerow([cls, own.get(cls, 0)])
            w.writerow(["sources", len(syslog.get("sources") or [])])
            w.writerow(["alerts_in_range", len(syslog.get("alerts") or [])])
            w.writerow(["reviews_pending", len(syslog.get("reviews_pending") or [])])
            w.writerow([])
            w.writerow(["Top talkers"])
            tw = csv.DictWriter(f, fieldnames=[
                "src_ip", "ownership", "device_hostname", "asn",
                "asn_org", "count"])
            tw.writeheader()
            for t in syslog.get("top_talkers") or []:
                tw.writerow({"src_ip": t["src_ip"],
                             "ownership": t["ownership"],
                             "device_hostname": t.get("device_hostname") or "",
                             "asn": t.get("asn") or "",
                             "asn_org": t.get("asn_org") or "",
                             "count": t["count"]})
            w.writerow([])
            w.writerow(["Messages per hour"])
            hw = csv.DictWriter(f, fieldnames=["hour", "count"])
            hw.writeheader()
            for point in syslog.get("series") or []:
                hw.writerow({"hour": point["hour"].isoformat()
                             if hasattr(point["hour"], "isoformat")
                             else point["hour"],
                             "count": point["count"]})
            w.writerow([])
            w.writerow(["Rule hits"])
            aw = csv.DictWriter(f, fieldnames=["action", "count"])
            aw.writeheader()
            for a in syslog.get("actions") or []:
                aw.writerow({"action": a["action"] or "", "count": a["count"]})
            w.writerow([])
            w.writerow(["Alerts in range"])
            alw = csv.DictWriter(f, fieldnames=[
                "kind", "src_ip", "threshold", "observed", "status",
                "started_at"])
            alw.writeheader()
            for a in syslog.get("alerts") or []:
                alw.writerow({"kind": a["kind"],
                              "src_ip": a.get("src_ip") or "",
                              "threshold": a.get("threshold") or "",
                              "observed": a.get("observed") or 0,
                              "status": a.get("status") or "",
                              "started_at": a["started_at"].isoformat()
                              if hasattr(a.get("started_at"), "isoformat")
                              else a.get("started_at")})
            w.writerow([])
            w.writerow(["Reviews pending"])
            rw = csv.DictWriter(f, fieldnames=["kind", "src_ip", "created_at"])
            rw.writeheader()
            for r in syslog.get("reviews_pending") or []:
                rw.writerow({"kind": r["kind"], "src_ip": r["src_ip"],
                             "created_at": r["created_at"].isoformat()
                             if hasattr(r.get("created_at"), "isoformat")
                             else r.get("created_at")})
            return

        if report_type == "traffic":
            # 1.30.5 (§7): summary key/values, top talkers (top 10
            # by bytes, with device), top apps (with the
            # guess/observed label), top domains (matched flows
            # only), unidentified devices, IOC flow matches. No raw
            # flow records ever appear in a report — rollups only.
            tr = ctx.get("traffic") or {}
            if tr.get("empty_state"):
                w.writerow([tr["empty_state"]])
                return
            w.writerow(["Summary"])
            w.writerow(["total_bytes", tr.get("total_bytes", 0)])
            w.writerow(["total_packets", tr.get("total_packets", 0)])
            w.writerow(["total_flows", tr.get("total_flows", 0)])
            w.writerow(["rollup_rows", tr.get("rollup_rows", 0)])
            w.writerow(["unknown_app_bytes", tr.get("unknown_app_bytes", 0)])
            w.writerow([])
            if "traffic_talkers" in sections:
                w.writerow(["Top talkers"])
                tw = csv.DictWriter(f, fieldnames=[
                    "src_ip", "device_id", "device_name", "bytes",
                    "flow_count"])
                tw.writeheader()
                for t in tr.get("top_talkers") or []:
                    tw.writerow({"src_ip": t["src_ip"],
                                 "device_id": t.get("device_id") or "",
                                 "device_name": t.get("device_name") or "",
                                 "bytes": t["bytes"],
                                 "flow_count": t["flow_count"]})
                w.writerow([])
            if "traffic_apps" in sections:
                w.writerow(["Top applications"])
                aw = csv.DictWriter(f, fieldnames=[
                    "app_label", "app_source", "bytes"])
                aw.writeheader()
                for a in tr.get("top_apps") or []:
                    aw.writerow({"app_label": a["app_label"],
                                 "app_source": a.get("app_source") or "",
                                 "bytes": a["bytes"]})
                w.writerow([])
            if "traffic_domains" in sections:
                w.writerow(["Top domains (matched flows only)"])
                dw = csv.DictWriter(f, fieldnames=[
                    "domain", "domain_source", "bytes"])
                dw.writeheader()
                for d in tr.get("top_domains") or []:
                    dw.writerow({"domain": d["domain"],
                                 "domain_source": d.get("domain_source") or "",
                                 "bytes": d["bytes"]})
                w.writerow([])
            if "traffic_unidentified" in sections:
                w.writerow(["Unidentified devices"])
                uw = csv.DictWriter(f, fieldnames=[
                    "ip", "bytes", "first_seen", "last_seen", "top_ports"])
                uw.writeheader()
                for u in tr.get("unidentified") or []:
                    uw.writerow({"ip": u["ip"], "bytes": u["bytes"],
                                 "first_seen": u.get("first_seen") or "",
                                 "last_seen": u.get("last_seen") or "",
                                 "top_ports": ",".join(
                                     str(p) for p in u.get("top_ports") or [])})
                w.writerow([])
            if "traffic_ioc" in sections:
                w.writerow(["IOC flow matches"])
                iw = csv.DictWriter(f, fieldnames=[
                    "name", "host", "severity", "matched_at"])
                iw.writeheader()
                for m in tr.get("ioc_matches") or []:
                    iw.writerow({"name": m["name"], "host": m["host"],
                                 "severity": m["severity"],
                                 "matched_at": m.get("matched_at") or ""})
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
            for _ck in ("chart_services", "chart_ports", "chart_os"):
                _chart_block(_ck)
            if ctx.get("engine") and "engine_results" in sections:
                w.writerow([])
                _engine_block()
            return

        if report_type == "port-changes":
            w.writerow(["Comparison", ctx["prev_note"]])
            w.writerow([])
            if "port_changes" in sections or "changes" in sections:
                _changes_block()
            for _ck in ("chart_changes", "chart_trend"):
                _chart_block(_ck)
            if "recommendations" in sections:
                w.writerow([])
                w.writerow(["Recommendations"])
                for i, rec in enumerate(ctx["recommendations"], 1):
                    w.writerow([i, rec])
            return

        if report_type in ARP_TYPES:
            # ARP reports (1.16.0): one block per section, one row per
            # entry/change/conflict/source at junior tier, grouped rows
            # at senior, counts only at executive (brief §3, §5.4).
            # The CSV follows the PDF's grouping and sorting exactly —
            # both read the same ctx["arp"] rows in the same order.
            # An empty report still writes its header rows and zero
            # data rows, so a consumer can tell empty from broken.
            arp = ctx["arp"]
            counts = ctx["arp_counts"]
            junior = ctx["tier"] == "junior"
            executive = ctx["tier"] == "executive"

            def _arp_summary_block():
                w.writerow(["Summary"])
                if report_type == "arp-inventory":
                    w.writerow(["hosts_known", counts["hosts_known"]])
                    w.writerow(["macs_held", counts["macs_held"]])
                    w.writerow(["devices_no_mac", counts["no_mac_devices"]])
                    w.writerow(["unknown_vendors", counts["unknown_vendors"]])
                    w.writerow(["stale_entries", counts["stale_entries"]])
                    w.writerow(["sources_reporting", counts["sources_reporting"]])
                    w.writerow(["sources_total", counts["sources_total"]])
                elif report_type == "arp-changes":
                    w.writerow(["new_hosts", counts["new_hosts"]])
                    w.writerow(["macs_changed", counts["macs_changed"]])
                    w.writerow(["went_stale", counts["went_stale"]])
                elif report_type == "arp-conflicts":
                    w.writerow(["conflicts_pending", counts["conflicts_pending"]])
                    w.writerow(["conflicts_resolved", counts["conflicts_resolved"]])
                elif report_type == "arp-sources":
                    w.writerow(["sources_total", counts["sources_total"]])
                    w.writerow(["sources_reporting", counts["sources_reporting"]])
                    w.writerow(["sources_failing", counts["sources_failing"]])
                if arp.get("empty_state"):
                    w.writerow(["note", arp["empty_state"]])

            def _arp_recs():
                if "recommendations" in sections:
                    w.writerow([])
                    w.writerow(["Recommendations"])
                    for i, rec in enumerate(ctx["recommendations"], 1):
                        w.writerow([i, rec])

            if "summary" in sections:
                _arp_summary_block()
            if executive:
                # Executive tier: counts + plain-language attention
                # lines only — no IP, MAC or hostname anywhere.
                w.writerow([])
                w.writerow(["What needs attention"])
                for line in _arp_attention_lines(arp, report_type):
                    w.writerow([line])
                for _ck in ("chart_vendors", "chart_arp_changes"):
                    _chart_block(_ck)
                _arp_recs()
                return
            if report_type == "arp-inventory":
                if arp.get("no_mac_only"):
                    w.writerow([])
                    w.writerow(["Devices without a MAC"])
                    dw = csv.DictWriter(f, fieldnames=["ip", "hostname"])
                    dw.writeheader()
                    dw.writerows([{k: d[k] for k in ("ip", "hostname")}
                                  for d in arp["no_mac_devices"]])
                else:
                    if "arp_entries" in sections:
                        w.writerow([])
                        w.writerow(["ARP entries"])
                        ew = csv.DictWriter(f, fieldnames=[
                            "ip", "mac", "vendor", "source", "interface",
                            "hostname", "first_seen", "last_seen",
                            "conflict_status", "stale"])
                        ew.writeheader()
                        for r in arp["entries"]:
                            ew.writerow({
                                "ip": r["ip"], "mac": r["mac"],
                                "vendor": r["vendor"],
                                "source": r["source_name"],
                                "interface": r["interface"],
                                "hostname": r["hostname"],
                                "first_seen": r["first_seen"].isoformat()
                                if r["first_seen"] else "",
                                "last_seen": r["last_seen"].isoformat()
                                if r["last_seen"] else "",
                                "conflict_status": r["conflict_status"],
                                "stale": "yes" if r.get("stale") else "no"})
                    if "arp_vendors" in sections:
                        w.writerow([])
                        w.writerow(["Vendors"])
                        vw = csv.DictWriter(f, fieldnames=["vendor", "count"])
                        vw.writeheader()
                        vw.writerows(arp["vendors"])
                    # "Devices without a MAC": junior lists every one;
                    # senior gets the count (brief §3).
                    w.writerow([])
                    w.writerow(["Devices without a MAC"])
                    if junior:
                        dw = csv.DictWriter(f, fieldnames=["ip", "hostname"])
                        dw.writeheader()
                        dw.writerows([{k: d[k] for k in ("ip", "hostname")}
                                      for d in arp["no_mac_devices"]])
                    else:
                        w.writerow(["count", len(arp["no_mac_devices"])])
                for _ck in ("chart_vendors", "chart_arp_sources",
                            "chart_interfaces"):
                    _chart_block(_ck)
            elif report_type == "arp-changes":
                if "arp_changes" in sections:
                    w.writerow([])
                    w.writerow(["ARP changes"])
                    cw = csv.DictWriter(f, fieldnames=[
                        "kind", "seen_at", "ip", "old_mac", "new_mac",
                        "source", "decision"])
                    cw.writeheader()
                    for c in arp["changes"]:
                        cw.writerow({
                            "kind": c["kind"],
                            "seen_at": c["seen_at"].isoformat()
                            if c.get("seen_at") else "",
                            "ip": c["ip"], "old_mac": c["old_mac"],
                            "new_mac": c["new_mac"],
                            "source": c["source_name"],
                            "decision": c["decision"] or ""})
                    w.writerow([])
                    w.writerow(["Changes per day"])
                    dw = csv.DictWriter(f, fieldnames=["date", "new", "changed", "stale"])
                    dw.writeheader()
                    dw.writerows(arp["daily_counts"])
                for _ck in ("chart_arp_changes", "chart_arp_change_sources"):
                    _chart_block(_ck)
            elif report_type == "arp-conflicts":
                if "arp_conflicts" in sections:
                    w.writerow([])
                    w.writerow(["Conflicts"])
                    cw = csv.DictWriter(f, fieldnames=[
                        "ip", "stored_mac", "stored_origin", "new_mac",
                        "source", "first_seen"])
                    cw.writeheader()
                    for r in arp["conflicts"]:
                        cw.writerow({
                            "ip": r["ip"],
                            "stored_mac": r["stored_mac"] or ARP_NO_MAC,
                            "stored_origin": r["stored_origin"],
                            "new_mac": r["new_mac"],
                            "source": r["source_name"],
                            "first_seen": r["first_seen"].isoformat()
                            if r["first_seen"] else ""})
                    # Resolved history: junior always; senior when the
                    # queue itself is empty (brief §7, same as the PDF).
                    if junior or not arp["conflicts"]:
                        w.writerow([])
                        w.writerow(["Resolved history"])
                        rw = csv.DictWriter(f, fieldnames=[
                            "ip", "decision", "old_mac", "new_mac",
                            "source", "resolved_at"])
                        rw.writeheader()
                        for h in arp["resolved"]:
                            rw.writerow({
                                "ip": h["ip"], "decision": h["decision"],
                                "old_mac": h["old_mac"],
                                "new_mac": h["new_mac"],
                                "source": h.get("source_name") or "not recorded",
                                "resolved_at": h["resolved_at"].isoformat()
                                if h.get("resolved_at") else ""})
                for _ck in ("chart_conflicts", "chart_age"):
                    _chart_block(_ck)
            elif report_type == "arp-sources":
                if "arp_sources" in sections:
                    w.writerow([])
                    w.writerow(["Sources"])
                    sw = csv.DictWriter(f, fieldnames=[
                        "name", "kind", "method", "host", "enabled", "status",
                        "last_sync_at", "last_sync_rows", "failed_last_10",
                        "entries", "interfaces"])
                    sw.writeheader()
                    for s in arp["source_rows"]:
                        sw.writerow({
                            "name": s["name"], "kind": s["kind_label"],
                            "method": s["method"], "host": s["host"],
                            "enabled": "yes" if s["enabled"] else "no",
                            "status": s["last_sync_status"],
                            "last_sync_at": s["last_sync_at"].isoformat()
                            if s["last_sync_at"] else "",
                            "last_sync_rows": s["last_sync_rows"],
                            "failed_last_10": s["failed_last_10"],
                            "entries": s["entries_count"],
                            "interfaces": ", ".join(s["interfaces"])})
                    if junior:
                        w.writerow([])
                        w.writerow(["Sync runs"])
                        rw = csv.DictWriter(f, fieldnames=[
                            "source", "started_at", "status", "rows_seen",
                            "rows_new_mac", "rows_updated", "rows_conflicted",
                            "rows_skipped", "error"])
                        rw.writeheader()
                        for s in arp["source_rows"]:
                            for r in s.get("runs") or []:
                                rw.writerow({
                                    "source": s["name"],
                                    "started_at": r["started_at"].isoformat()
                                    if r["started_at"] else "",
                                    "status": r["status"],
                                    "rows_seen": r["rows_seen"],
                                    "rows_new_mac": r["rows_new_mac"],
                                    "rows_updated": r["rows_updated"],
                                    "rows_conflicted": r["rows_conflicted"],
                                    "rows_skipped": r["rows_skipped"],
                                    "error": r["error"]})
                for _ck in ("chart_arp_sources", "chart_runs"):
                    _chart_block(_ck)
            _arp_recs()
            return

        # Deep Discovery reports (1.27.0): one block per type, same
        # data as the PDF — the two formats never disagree.
        if ctx.get("discovery") is not None:
            disc = ctx["discovery"]
            rtype = ctx["report_type"]
            if rtype == "topology":
                if "topology_summary" in sections:
                    w.writerow([])
                    w.writerow(["Topology summary"])
                    for label, value in (
                            ("devices", disc["device_count"]),
                            ("interfaces", disc["interface_count"]),
                            ("routes", disc["route_count"]),
                            ("confirmed_edges", disc["confirmed_edges"]),
                            ("inferred_edges", disc["inferred_edges"]),
                            ("observed_edges", disc["observed_edges"])):
                        w.writerow([label, value])
                    w.writerow(["vlans", ", ".join(str(v) for v in disc["vlans"])])
                    w.writerow(["subnets", ", ".join(disc["subnets"])])
                if "topology_neighbours" in sections:
                    w.writerow([])
                    w.writerow(["Neighbours"])
                    nw = csv.DictWriter(f, fieldnames=[
                        "device", "neighbour", "protocol", "local_port",
                        "remote_port", "link_type", "source"])
                    nw.writeheader()
                    nw.writerows(disc["neighbours"])
            elif rtype == "device-detail":
                if "device_detail" in sections:
                    d = disc["device"]
                    w.writerow([])
                    w.writerow(["Device"])
                    for k in ("ip", "hostname", "mac", "os", "vendor",
                              "status", "correlation_status", "sysdescr",
                              "wmi_os", "wmi_hostname"):
                        w.writerow([k, d.get(k) or ""])
                    w.writerow([])
                    w.writerow(["Interfaces"])
                    iw = csv.DictWriter(f, fieldnames=[
                        "name", "description", "mac", "ips", "speed",
                        "status", "vlan", "poe"])
                    iw.writeheader()
                    iw.writerows(disc["interfaces"])
                    w.writerow([])
                    w.writerow(["Routes"])
                    rw = csv.DictWriter(f, fieldnames=[
                        "destination", "netmask", "gateway", "interface",
                        "protocol"])
                    rw.writeheader()
                    rw.writerows(disc["routes"])
            elif rtype == "change":
                if "discovery_changes" in sections:
                    w.writerow([])
                    w.writerow(["Changes"])
                    cw = csv.DictWriter(f, fieldnames=[
                        "at", "device", "type", "description", "old", "new",
                        "severity", "acknowledged"])
                    cw.writeheader()
                    cw.writerows(disc["changes"])
            elif rtype == "correlation":
                if "correlation_conflicts" in sections:
                    w.writerow([])
                    w.writerow(["Correlation conflicts"])
                    cw = csv.DictWriter(f, fieldnames=[
                        "device", "type", "field", "values", "sources",
                        "severity", "status", "at"])
                    cw.writeheader()
                    for c in disc["conflicts"]:
                        cw.writerow({
                            "device": c["device"], "type": c["type"],
                            "field": c["field"],
                            "values": "; ".join(
                                f"{k}={v}" for k, v in
                                (c["values"] or {}).items()),
                            "sources": ", ".join(c["sources"]),
                            "severity": c["severity"], "status": c["status"],
                            "at": c["at"]})
                    w.writerow([])
                    w.writerow(["Provenance coverage"])
                    for k, v in disc["provenance_coverage"].items():
                        w.writerow([k, v])
            elif rtype == "firewall-rules":
                if "firewall_rules" in sections:
                    w.writerow([])
                    w.writerow(["Firewall rules"])
                    rw = csv.DictWriter(f, fieldnames=[
                        "order", "device", "source", "destination",
                        "service", "port", "action", "enabled", "log",
                        "hits", "flags"])
                    rw.writeheader()
                    rw.writerows(disc["rules"])
            elif rtype == "firewall-nat":
                if "firewall_nat" in sections:
                    w.writerow([])
                    w.writerow(["NAT rules"])
                    nw = csv.DictWriter(f, fieldnames=[
                        "device", "kind", "source", "destination",
                        "translated", "port", "enabled", "matching_rule"])
                    nw.writeheader()
                    nw.writerows(disc["nat"])
            elif rtype == "firewall-security":
                w.writerow([])
                w.writerow(["Firewall security summary"])
                for label, value in (
                        ("rules", disc["rule_count"]),
                        ("any_any_rules", disc["any_any_count"]),
                        ("wan_management", disc["wan_mgmt_count"]),
                        ("unused_rules", disc["unused_count"]),
                        ("shadowed_rules", disc["shadowed_count"]),
                        ("nat_rules", disc["nat_count"]),
                        ("nat_no_rule", disc["nat_no_rule_count"]),
                        ("vpn_down", disc["vpn_down_count"]),
                        ("vpn_total", disc["vpn_total"])):
                    w.writerow([label, value])
            if "recommendations" in sections:
                w.writerow([])
                w.writerow(["Recommendations"])
                for i, rec in enumerate(ctx["recommendations"], 1):
                    w.writerow([i, rec])
            return

        # Master Scan (1.30.11, brief §7.1): the funnel + per-stage
        # table open the CSV; the shared blocks below (devices /
        # ports / services / findings-with-stage-column /
        # recommendations) follow, so the counts re-derive from the
        # same rows the PDF renders.
        if report_type == "master" and ctx.get("master") is not None:
            master = ctx["master"]
            funnel = master.get("funnel") or {}
            if "master_funnel" in sections:
                w.writerow(["Master scan funnel"])
                for line in funnel.get("lines") or []:
                    w.writerow([line])
                totals = funnel.get("totals") or {}
                w.writerow(["totals", f"hosts {totals.get('hosts', 0)}",
                            f"ips {totals.get('ips', 0)}",
                            f"ports {totals.get('ports', 0)}",
                            f"results {totals.get('results', 0)}"])
                w.writerow([])
            if "master_stages" in sections:
                w.writerow(["Stages"])
                sw = csv.DictWriter(f, fieldnames=["seq", "engine", "trigger",
                                                   "status", "counts",
                                                   "elapsed_seconds"])
                sw.writeheader()
                for s in master.get("stages") or []:
                    counts = s.get("counts") or {}
                    sw.writerow({
                        "seq": s.get("seq", ""), "engine": s.get("engine", ""),
                        "trigger": s.get("trigger", ""),
                        "status": s.get("status", ""),
                        "counts": "; ".join(f"{k} {v}" for k, v in counts.items()),
                        "elapsed_seconds": s.get("elapsed_seconds") or ""})
                w.writerow([])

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
        if ctx.get("engine") and "engine_results" in sections:
            w.writerow([])
            _engine_block()
        if "vulnerabilities" in sections and ctx["findings"]:
            w.writerow([])
            _findings_block()
        if "port_changes" in sections and ctx["changes"]:
            w.writerow([])
            _changes_block()
        for _ck in ("chart_severity", "chart_posture", "chart_os",
                    "chart_class", "chart_services", "chart_outcome",
                    "chart_ports"):
            _chart_block(_ck)
        if "recommendations" in sections:
            w.writerow([])
            w.writerow(["Recommendations"])
            for i, rec in enumerate(ctx["recommendations"], 1):
                w.writerow([i, rec])
