"""Dashboard widgets (1.13.0, dashboard-widgets brief §2.2/§3/§6.2).

The WIDGETS registry is the single source of truth for the dashboard:
the frontend renders from GET /dashboard/widgets, never from a
hardcoded list, and validate_user_setting() checks dashboard_layout
against this registry. Sizes are [cols, rows] pairs with
plain-language labels (§2.5); a widget's smallest allowed size is its
minimum. `permission` is the data permission — a user who lacks it
cannot enable the widget. Two special cases (brief §4.1/§4.3):

- `engine-status`: permission is per engine, not per widget — the
  registry entry carries `engine_permissions` and the widget can be
  enabled when the caller holds at least one of them.
- `master-scan-progress`: Master Scan landed in 1.30.11 and
  `masterscan.view` is granted, so (1.30.20) the widget is available
  like any other and IS permission-gated at save time; with the
  engine off its data endpoint 403s and the card renders its
  off-state.

This module is pure (no DB imports at module level) so the validator
and the tests can use it without a session. `validate_layout` needs
the caller's permission keys; pass them in — it never reads the DB.

Empty by default (1.15.0, brief §2.6): every registry entry is
`"default": "off"` and `default_layout()` hides all 54 — a user with
no saved layout starts with an empty dashboard and adds only the
widgets they want. A saved layout (or an explicit full-visible save)
is untouched; reset returns to this empty default.
"""
from __future__ import annotations

import json
import re
import uuid
from datetime import datetime, timedelta, timezone

# --- Size catalogue (§2.5): label -> [cols, rows] ----------------------
SIZE_LABELS = {
    "Compact": "Compact — 1 column × 1 row",
    "Wide": "Wide — 2 columns × 1 row",
    "Tall": "Tall — 1 column × 2 rows",
    "Large": "Large — 2 columns × 2 rows",
    "Extra wide": "Extra wide — 3 columns × 1 row",
    "Grand": "Grand — 3 columns × 2 rows",
    "Tower": "Tower — 3 columns × 3 rows",
    "Full width": "Full width — all 6 columns × 1 row",
    "Banner": "Banner — all 6 columns × 2 rows",
}
SIZES = {
    "Compact": [1, 1],
    "Wide": [2, 1],
    "Tall": [1, 2],
    "Large": [2, 2],
    "Extra wide": [3, 1],
    "Grand": [3, 2],
    "Tower": [3, 3],
    "Full width": [6, 1],
    "Banner": [6, 2],
}


def _sz(*names: str) -> list[list[int]]:
    return [list(SIZES[n]) for n in names]


# --- Display modes + text sizes (1.24.0, dashboard-ux-brief.md §3/§4;
# 1.26.0: numeric sizes) ------------------------------------------------
# A widget's display modes are declared in the registry (see WIDGETS
# below): chartable widgets offer all three; everything else is
# stats-only. Text size is a point size in px, one of 10/12/14/16/18/20
# (steps of 2, agreed with the user 2026-12-03 — the 1.24.0 S/M/L steps
# felt flat); 14 is the default, exactly today's sizes. Layouts saved
# under 1.24.0/1.25.x carry 'small'/'medium'/'large': they are read
# through LEGACY_TEXT_SIZE_MAP (S→12, M→14, L→16) and re-stored as
# numbers on the next save — never a 400, never silently dropped.
DISPLAY_MODES = ("stats", "graphical", "both")
TEXT_SIZES = (10, 12, 14, 16, 18, 20)
DEFAULT_TEXT_SIZE = 14
LEGACY_TEXT_SIZE_MAP = {"small": 12, "medium": 14, "large": 16}


def normalise_text_size(value):
    """One text-size value to its numeric px size, or None when the
    value is not a size at all. Accepts the 1.26.0 numbers and the
    1.24.0 S/M/L strings (mapped, not rejected — a layout saved
    before 1.26.0 must keep working). Booleans are not sizes."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int) and value in TEXT_SIZES:
        return value
    if isinstance(value, str) and value.strip().lower() in LEGACY_TEXT_SIZE_MAP:
        return LEGACY_TEXT_SIZE_MAP[value.strip().lower()]
    return None


# --- Dashboard tabs (1.17.7, multi-dashboard-tabs-brief.md) ----------------
# Firefox-style tabs: Global first, then one tab per engine in this fixed
# order (the v1 set; ZAP and Metasploit have no tab). The order is the
# nav order of the brief's §2.2 — it is also the order the tab strip
# renders, and the order GET /dashboard/tabs returns.
# 1.30.1 D2: one "Deep Discovery" tab, last — a GROUP tab, not an
# engine tab. It holds the scoped summary widgets below (the three
# 1.30.0 widgets plus, since 1.30.20, neighbours/firewall/sweep/wmi/
# zeroconf/banner/correlation — ten in all); it has no engine-summary
# widget and no /dashboard/engine/ summary (see api/v1/dashboard.py).
# Its permission is dashboard.view (tab_permission special case);
# GET /dashboard/tabs shows it when the caller holds at least one of
# the ten widgets' permissions and at least one of the ten engines
# is on.
TAB_ORDER = [
    "nmap", "masscan", "zmap", "amass", "subfinder", "massdns",
    "harvester", "whatweb", "nikto", "gobuster", "ffuf", "snmp", "prowler",
    "netexec", "bloodhound", "traceroute", "deep-discovery",
]
TAB_LABELS = {
    "nmap": "Nmap", "masscan": "Masscan", "zmap": "ZMap", "amass": "Amass",
    "subfinder": "subfinder", "massdns": "massdns", "harvester": "theHarvester",
    "whatweb": "WhatWeb", "nikto": "Nikto", "gobuster": "Gobuster",
    "ffuf": "ffuf", "snmp": "SNMP", "prowler": "Prowler", "netexec": "NetExec",
    "bloodhound": "BloodHound CE", "traceroute": "Traceroute",
    "deep-discovery": "Deep Discovery",
}
# The Deep Discovery tab's ten scoped widgets (1.30.1 D2, expanded
# 1.30.20): the engines behind them, and the permissions that gate
# them, in matching order. GET /dashboard/tabs shows the tab when any
# engine here is on and the caller holds any of these permissions.
DEEP_DISCOVERY_ENGINES = (
    "config_drift", "syslog_ingest", "flow", "neighbours", "firewall",
    "sweep", "wmi", "zeroconf", "banner", "correlation")
DEEP_DISCOVERY_PERMISSIONS = (
    "config_drift.view", "syslog_ingest.view", "flow.view",
    "neighbours.view", "firewall.view", "sweep.view", "wmi.view",
    "zeroconf.view", "banner.view", "correlation.view")
DEEP_DISCOVERY_WIDGETS = (
    "config-drift-summary", "syslog-ingest", "flow-summary",
    "neighbours-summary", "firewall-summary", "sweep-summary",
    "wmi-summary", "zeroconf-summary", "banner-summary",
    "correlation-summary")


def tab_permission(slug: str) -> str:
    """The permission that gates a tab: Nmap is `scans.create` (it has
    no `<slug>.view` key); the Deep Discovery group tab is
    `dashboard.view` (its widgets carry their own permissions);
    every other engine tab is `<slug>.view`."""
    if slug == "deep-discovery":
        return "dashboard.view"
    return "scans.create" if slug == "nmap" else f"{slug}.view"


def widget_scope(widget: dict) -> str:
    """Which tab(s) a registry widget belongs to: "global" (the KPI
    strip, Global only), "all" (every tab), or an engine slug (that
    tab, and Global where it is also addable). Absent means "all"."""
    return widget.get("scope", "all")


# --- Registry (§3): built-in widgets + one engine-summary per tab ------
# (1.17.7; 55 in all since 1.35.0), all "default": "off" (§2.6,
# 1.15.0). A fresh user starts with an EMPTY dashboard — every widget
# hidden until they add it. The default is computed from this
# registry at runtime (default_layout), never a literal list, so a
# newly added widget stays hidden for no-row users too. `scope` (see
# widget_scope) says which tab a widget belongs to: the seven KPIs
# are Global-only, the ten Deep Discovery widgets belong to that tab
# (and Global), each engine-summary widget belongs to its own tab
# (and Global), and the rest belong everywhere. Chartable widgets
# (1.30.20) also carry `chart_types` / `default_chart_type` — only
# the forms their data can honestly draw.
WIDGETS = [
    {"key": "kpi-total-devices", "title": "Total Devices", "permission": "dashboard.view",
     "kind": "current-state", "default": "off", "sizes": _sz("Compact", "Wide"), "default_size": [1, 1],
     "scope": "global"},
    {"key": "kpi-active-hosts", "title": "Active Hosts", "permission": "dashboard.view",
     "kind": "current-state", "default": "off", "sizes": _sz("Compact", "Wide"), "default_size": [1, 1],
     "scope": "global"},
    {"key": "kpi-open-ports", "title": "Open Ports", "permission": "dashboard.view",
     "kind": "current-state", "default": "off", "sizes": _sz("Compact", "Wide"), "default_size": [1, 1],
     "scope": "global"},
    {"key": "kpi-services", "title": "Services", "permission": "dashboard.view",
     "kind": "current-state", "default": "off", "sizes": _sz("Compact", "Wide"), "default_size": [1, 1],
     "scope": "global"},
    {"key": "kpi-scans", "title": "Scans", "permission": "dashboard.view",
     "kind": "range-aware", "default": "off", "sizes": _sz("Compact", "Wide"), "default_size": [1, 1],
     "scope": "global"},
    {"key": "kpi-vulnerabilities", "title": "Vulnerabilities", "permission": "dashboard.view",
     "kind": "range-aware", "default": "off", "sizes": _sz("Compact", "Wide"), "default_size": [1, 1],
     "scope": "global"},
    {"key": "kpi-unknown-devices", "title": "Unknown Devices", "permission": "dashboard.view",
     "kind": "current-state", "default": "off", "sizes": _sz("Compact", "Wide"), "default_size": [1, 1],
     "scope": "global"},
    {"key": "posture", "title": "Security posture", "permission": "dashboard.view",
     "kind": "current-state", "default": "off",
     "sizes": _sz("Large", "Grand", "Tower", "Banner"), "default_size": [3, 2],
     "modes": ["stats", "graphical", "both"], "default_display": "both",
     "chart_types": ["trend", "line", "bar"], "default_chart_type": "trend"},
    {"key": "vuln-summary", "title": "Vulnerabilities (summary + by source)",
     "permission": "findings.view", "kind": "range-aware", "default": "off",
     "sizes": _sz("Large", "Grand", "Tower", "Banner"), "default_size": [3, 2]},
    {"key": "chart-hosts-discovered", "title": "Hosts discovered", "permission": "dashboard.view",
     "kind": "range-aware", "default": "off",
     "sizes": _sz("Wide", "Extra wide", "Grand", "Full width"), "default_size": [3, 2],
     "modes": ["stats", "graphical", "both"], "default_display": "graphical",
     "chart_types": ["trend", "line", "bar"], "default_chart_type": "trend"},
    {"key": "chart-top-ports", "title": "Top open ports", "permission": "dashboard.view",
     "kind": "current-state", "default": "off",
     "sizes": _sz("Wide", "Extra wide", "Grand", "Full width"), "default_size": [3, 2],
     "modes": ["stats", "graphical", "both"], "default_display": "graphical",
     "chart_types": ["bar", "pie"], "default_chart_type": "bar"},
    {"key": "chart-os", "title": "OS distribution", "permission": "dashboard.view",
     "kind": "current-state", "default": "off",
     "sizes": _sz("Wide", "Extra wide", "Grand", "Full width"), "default_size": [3, 2],
     "modes": ["stats", "graphical", "both"], "default_display": "graphical",
     "chart_types": ["pie", "bar"], "default_chart_type": "pie"},
    {"key": "chart-scan-outcomes", "title": "Scan outcomes", "permission": "dashboard.view",
     "kind": "range-aware", "default": "off",
     "sizes": _sz("Wide", "Extra wide", "Grand", "Full width"), "default_size": [3, 2],
     "modes": ["stats", "graphical", "both"], "default_display": "graphical",
     "chart_types": ["pie", "bar"], "default_chart_type": "pie"},
    {"key": "chart-severity-donut", "title": "Findings by severity", "permission": "findings.view",
     "kind": "range-aware", "default": "off",
     "sizes": _sz("Wide", "Extra wide", "Grand", "Full width"), "default_size": [3, 2],
     "modes": ["stats", "graphical", "both"], "default_display": "graphical",
     "chart_types": ["pie", "bar"], "default_chart_type": "pie"},
    {"key": "chart-top-services", "title": "Top services", "permission": "dashboard.view",
     "kind": "current-state", "default": "off",
     "sizes": _sz("Wide", "Extra wide", "Grand", "Full width"), "default_size": [3, 2],
     "modes": ["stats", "graphical", "both"], "default_display": "graphical",
     "chart_types": ["bar", "pie"], "default_chart_type": "bar"},
    {"key": "activity-feed", "title": "Recent activity", "permission": "dashboard.view",
     "kind": "range-aware", "default": "off",
     "sizes": _sz("Tall", "Large", "Grand", "Tower", "Banner"), "default_size": [3, 3]},
    {"key": "latest-devices", "title": "Latest devices", "permission": "dashboard.view",
     "kind": "current-state", "default": "off",
     "sizes": _sz("Tall", "Large", "Grand"), "default_size": [3, 2]},
    {"key": "engine-status", "title": "Engine status", "permission": "dashboard.view",
     "kind": "range-aware", "default": "off",
     "sizes": _sz("Large", "Grand", "Tower"), "default_size": [3, 2],
     "engine_permissions": ["whatweb.view", "nikto.view", "findings.view", "scans.view"]},
    {"key": "netbox-lookup", "title": "NetBox lookup", "permission": "inventory.view",
     "kind": "tool", "default": "off",
     "sizes": _sz("Wide", "Grand", "Full width"), "default_size": [3, 2]},
    # 1.35.0 NetBox write-back status (off by default like the feature).
    {"key": "netbox-writeback", "title": "NetBox write-back", "permission": "netbox.view",
     "kind": "current-state", "default": "off",
     "sizes": _sz("Large", "Grand", "Tower"), "default_size": [3, 2]},
    # RADIUS server (1.37.0): off by default like the service.
    {"key": "radius-server", "title": "RADIUS server", "permission": "radius_server.view",
     "kind": "current-state", "default": "off",
     "sizes": _sz("Large", "Grand", "Tower"), "default_size": [3, 2]},
    # TACACS+ server (1.38.0): off by default like the service.
    {"key": "tacacs-server", "title": "TACACS+ server", "permission": "tacacs.view",
     "kind": "current-state", "default": "off",
     "sizes": _sz("Large", "Grand", "Tower"), "default_size": [3, 2]},
    {"key": "master-scan-progress", "title": "Master Scan progress",
     "permission": "masterscan.view", "kind": "range-aware", "default": "off",
     "sizes": _sz("Large", "Grand", "Tower"), "default_size": [3, 2],
     "feature": "master_scan"},
    {"key": "upcoming-scans", "title": "Upcoming scheduled scans", "permission": "schedules.manage",
     "kind": "current-state", "default": "off",
     "sizes": _sz("Wide", "Large", "Grand"), "default_size": [3, 2]},
    # 1.28.0 patch tracking: counts by state (ok / vulnerable /
    # vulnerable-kev / unknown / not-covered), gated by patch.view.
    # The data comes from GET /patch/summary — the registry entry
    # is metadata + permission only, like vuln-summary's counts
    # which come from the findings endpoint.
    {"key": "patch-status", "title": "Patch status", "permission": "patch.view",
     "kind": "current-state", "default": "off",
     "sizes": _sz("Large", "Grand", "Tower"), "default_size": [3, 2],
     "modes": ["stats", "graphical", "both"], "default_display": "stats",
     "chart_types": ["pie", "bar"], "default_chart_type": "pie"},
    # 1.30.0 audit G10 (widgets only — NO tab changes): the three
    # engines the audit found with no dashboard presence. The data
    # comes from the engines' own endpoints — GET
    # /config-drift/devices, GET /syslog-ingest/status + overview,
    # GET /flow/status + /flow/records — the registry entries are
    # metadata + permission only, like patch-status.
    # 1.30.1 D2: all three are scoped to the "Deep Discovery" tab
    # (and addable on Global, like an engine-summary widget) — no
    # other tab shows them.
    {"key": "config-drift-summary", "title": "Config drift", "permission": "config_drift.view",
     "kind": "current-state", "default": "off",
     "sizes": _sz("Large", "Grand", "Tower"), "default_size": [3, 2],
     "scope": "deep-discovery",
     "modes": ["stats", "graphical", "both"], "default_display": "stats",
     "chart_types": ["pie", "bar"], "default_chart_type": "pie"},
    {"key": "syslog-ingest", "title": "Syslog ingest", "permission": "syslog_ingest.view",
     "kind": "current-state", "default": "off",
     "sizes": _sz("Large", "Grand", "Tower"), "default_size": [3, 2],
     "scope": "deep-discovery",
     "modes": ["stats", "graphical", "both"], "default_display": "stats",
     "chart_types": ["trend", "line", "bar"], "default_chart_type": "trend"},
    {"key": "flow-summary", "title": "Flow", "permission": "flow.view",
     "kind": "current-state", "default": "off",
     "sizes": _sz("Large", "Grand", "Tower"), "default_size": [3, 2],
     "scope": "deep-discovery",
     "modes": ["stats", "graphical", "both"], "default_display": "stats",
     "chart_types": ["trend", "line", "bar"], "default_chart_type": "trend"},
    # 1.30.20 dashboard widgets: the seven remaining Deep Discovery
    # methods, scoped to the Deep Discovery tab like the three above
    # (data from each engine's own runs/conflicts endpoints), plus
    # threat feeds and the network map, scoped "all". All reuse an
    # existing .view permission — no new RBAC keys. Stats-only: a
    # latest-run summary has no chartable series.
    {"key": "neighbours-summary", "title": "Neighbours", "permission": "neighbours.view",
     "kind": "current-state", "default": "off",
     "sizes": _sz("Large", "Grand", "Tower"), "default_size": [3, 2],
     "scope": "deep-discovery"},
    {"key": "firewall-summary", "title": "Firewall", "permission": "firewall.view",
     "kind": "current-state", "default": "off",
     "sizes": _sz("Large", "Grand", "Tower"), "default_size": [3, 2],
     "scope": "deep-discovery"},
    {"key": "sweep-summary", "title": "LAN sweep", "permission": "sweep.view",
     "kind": "current-state", "default": "off",
     "sizes": _sz("Large", "Grand", "Tower"), "default_size": [3, 2],
     "scope": "deep-discovery"},
    {"key": "wmi-summary", "title": "WMI", "permission": "wmi.view",
     "kind": "current-state", "default": "off",
     "sizes": _sz("Large", "Grand", "Tower"), "default_size": [3, 2],
     "scope": "deep-discovery"},
    {"key": "zeroconf-summary", "title": "mDNS / SSDP", "permission": "zeroconf.view",
     "kind": "current-state", "default": "off",
     "sizes": _sz("Large", "Grand", "Tower"), "default_size": [3, 2],
     "scope": "deep-discovery"},
    {"key": "banner-summary", "title": "Banner", "permission": "banner.view",
     "kind": "current-state", "default": "off",
     "sizes": _sz("Large", "Grand", "Tower"), "default_size": [3, 2],
     "scope": "deep-discovery"},
    {"key": "correlation-summary", "title": "Correlation", "permission": "correlation.view",
     "kind": "current-state", "default": "off",
     "sizes": _sz("Large", "Grand", "Tower"), "default_size": [3, 2],
     "scope": "deep-discovery"},
    {"key": "ioc-summary", "title": "Threat feeds", "permission": "findings.view",
     "kind": "current-state", "default": "off",
     "sizes": _sz("Large", "Grand", "Tower"), "default_size": [3, 2],
     "scope": "all"},
    {"key": "topology-summary", "title": "Network map", "permission": "inventory.view",
     "kind": "current-state", "default": "off",
     "sizes": _sz("Large", "Grand", "Tower"), "default_size": [3, 2],
     "scope": "all"},
    # 1.30.5 NetFlow traffic analysis (netflow-brief.md §5.3): four
    # widgets ADDITIONAL to flow-summary, gated by traffic.view.
    # They use the standard chart components (GenericBarChart /
    # GenericLineChart); 1.30.20's per-widget chart-type picker
    # adopts them (bar/pie for the ranked lists, trend/line/bar for
    # over-time, preserving the line default). Scope is the default
    # ("all"): they are NOT deep-discovery-scoped.
    # Data comes from GET /traffic/overview, like flow-summary
    # reads GET /flow/status.
    {"key": "traffic-top-talkers", "title": "Top talkers (traffic)", "permission": "traffic.view",
     "kind": "range-aware", "default": "off",
     "sizes": _sz("Large", "Grand", "Tower"), "default_size": [3, 2],
     "modes": ["stats", "graphical", "both"], "default_display": "both",
     "chart_types": ["bar", "pie"], "default_chart_type": "bar"},
    {"key": "traffic-top-apps", "title": "Top applications (traffic)", "permission": "traffic.view",
     "kind": "range-aware", "default": "off",
     "sizes": _sz("Large", "Grand", "Tower"), "default_size": [3, 2],
     "modes": ["stats", "graphical", "both"], "default_display": "both",
     "chart_types": ["bar", "pie"], "default_chart_type": "bar"},
    {"key": "traffic-over-time", "title": "Traffic over time", "permission": "traffic.view",
     "kind": "range-aware", "default": "off",
     "sizes": _sz("Wide", "Extra wide", "Grand", "Full width"), "default_size": [3, 2],
     "modes": ["stats", "graphical", "both"], "default_display": "graphical",
     "chart_types": ["trend", "line", "bar"], "default_chart_type": "line"},
    {"key": "traffic-top-domains", "title": "Top domains (traffic)", "permission": "traffic.view",
     "kind": "range-aware", "default": "off",
     "sizes": _sz("Large", "Grand", "Tower"), "default_size": [3, 2],
     "modes": ["stats", "graphical", "both"], "default_display": "both",
     "chart_types": ["bar", "pie"], "default_chart_type": "bar"},
]

# --- Engine summary widgets (1.17.7, multi-dashboard-tabs-brief.md §3) --
# One per tabbed engine: a card that summarises that engine's runs,
# findings and totals for the tab's range. Scoped to its own tab (and
# addable on Global). Appended after the literal above so the registry
# stays readable; WIDGET_BY_KEY below covers them like any other.
# 1.30.1 D2: the Deep Discovery group tab gets NO engine-summary
# widget — its tab holds the ten scoped widgets above instead, so
# the loop skips it (55 widgets in all since 1.35.0).
for _slug in TAB_ORDER:
    if _slug == "deep-discovery":
        continue
    WIDGETS.append({
        "key": f"engine-{_slug}-summary",
        "title": f"{TAB_LABELS[_slug]} summary",
        "permission": tab_permission(_slug),
        "kind": "range-aware", "default": "off",
        "sizes": _sz("Large", "Grand", "Tower", "Banner"),
        "default_size": [3, 2], "scope": _slug,
    })

WIDGET_BY_KEY = {w["key"]: w for w in WIDGETS}


def widget_modes(widget: dict) -> list[str]:
    """Display modes a widget offers (1.24.0): the registry's `modes`
    when declared, else stats-only. A widget that has no chart to
    show offers no graphical mode — the frontend hides the control
    there instead of inventing a chart."""
    modes = widget.get("modes") or ["stats"]
    return [m for m in modes if m in DISPLAY_MODES] or ["stats"]


def widget_default_display(widget: dict) -> str:
    """The mode a widget renders with when the layout stores none:
    graphical for chart widgets, both for posture, stats otherwise."""
    default = widget.get("default_display", "stats")
    return default if default in widget_modes(widget) else "stats"


CHART_TYPES = ("pie", "bar", "line", "trend")


def widget_chart_types(widget: dict) -> list[str]:
    """Chart forms a widget offers (1.30.20): the registry's
    `chart_types` filtered to the known forms, else [] — a widget
    with no chartable data offers no choice and the frontend hides
    the control."""
    types = widget.get("chart_types") or []
    out: list[str] = []
    for t in types:
        if t in CHART_TYPES and t not in out:
            out.append(t)
    return out


def widget_default_chart_type(widget: dict) -> str | None:
    """The chart form a widget renders with when the layout stores
    none: its declared default when offered, else the first offered
    form, else None (no chart choice)."""
    types = widget_chart_types(widget)
    if not types:
        return None
    default = widget.get("default_chart_type")
    return default if default in types else types[0]


def default_layout() -> dict:
    """The empty default (§2.6): every registered widget hidden.

    Computed from the registry at runtime, never a literal list — a
    newly added widget stays hidden for no-row users too. `hidden`
    is sorted so the stored JSON is stable. `display`/`text_size`/
    `chart_type` entries are absent by design: a missing entry means
    the widget's default."""
    return {"hidden": sorted(WIDGET_BY_KEY), "sizes": {}, "labels": {},
            "order": [], "display": {}, "text_size": {}, "chart_type": {}}


DEFAULT_LAYOUT = default_layout()
DEFAULT_RANGE = {"preset": "24h", "from": None, "to": None}
RANGE_PRESETS = ("24h", "7d", "30d", "custom")
MAX_HIDDEN = 100  # 55 widgets since 1.35.0 — the empty default hides all
MAX_LABEL_CHARS = 60
MAX_RANGE_DAYS = 365


def get_widget(key: str) -> dict | None:
    return WIDGET_BY_KEY.get(key)


def widget_available(widget: dict) -> bool:
    """False only for a widget whose feature has not landed yet (no
    registry entry is unavailable since Master Scan landed and its
    widget was enabled in 1.30.20). A feature that is deployed but
    toggled off renders its off-state, not unavailability."""
    return bool(widget.get("available", True))


def widget_permitted(widget: dict, permissions) -> bool:
    """True when the caller may see this widget's data. engine-status
    is per engine (§4.1): any one engine permission is enough for the
    card; rows for engines the caller may not see are omitted by the
    frontend. A not-yet-deployed widget (none currently) would
    never be permission-gated — it renders "not available yet" for
    everyone. Master Scan's widget IS gated now: masterscan.view is
    granted (1.30.11) and the widget is available (1.30.20)."""
    if not widget_available(widget):
        return True
    perms = set(permissions or [])
    engine_perms = widget.get("engine_permissions")
    if engine_perms:
        return bool(perms & set(engine_perms))
    return widget["permission"] in perms


def _as_dict(value, what: str) -> dict:
    if isinstance(value, dict):
        return value
    if isinstance(value, str):
        try:
            parsed = json.loads(value) if value.strip() else {}
        except ValueError:
            raise ValueError(f"{what} must be a JSON object")
        if not isinstance(parsed, dict):
            raise ValueError(f"{what} must be a JSON object")
        return parsed
    raise ValueError(f"{what} must be a JSON object")


def _as_list(value, what: str) -> list:
    if isinstance(value, list):
        return value
    if isinstance(value, str):
        try:
            parsed = json.loads(value) if value.strip() else []
        except ValueError:
            raise ValueError(f"{what} must be a JSON list")
        if not isinstance(parsed, list):
            raise ValueError(f"{what} must be a JSON list")
        return parsed
    raise ValueError(f"{what} must be a JSON list")


def _check_size(widget: dict, size) -> list[int]:
    """Validate one [cols, rows] pair against a widget's allowed list."""
    if (not isinstance(size, (list, tuple)) or len(size) != 2
            or not all(isinstance(v, int) and not isinstance(v, bool) for v in size)):
        raise ValueError(
            f"Widget '{widget['key']}' size must be a [columns, rows] pair, "
            f"e.g. [3, 2]")
    pair = [int(size[0]), int(size[1])]
    if pair[0] < 1 or pair[0] > 6 or pair[1] < 1 or pair[1] > 3:
        raise ValueError(
            f"Widget '{widget['key']}' size {pair} is out of range — "
            f"columns must be 1–6 and rows 1–3")
    if pair not in [list(s) for s in widget["sizes"]]:
        allowed = ", ".join(
            f"{s[0]}×{s[1]}" for s in widget["sizes"])
        raise ValueError(
            f"Widget '{widget['key']}' cannot use size {pair} — "
            f"allowed sizes are: {allowed}")
    return pair


def _normalise_order(order_in, *, strict: bool) -> list[str]:
    """Dashboard widget order (1.17.4, brief §3.1): the stored
    `order` is the display order of the built-in widgets. Unknown
    keys are dropped and any key not listed is appended in registry
    order, so the result always covers every widget exactly once.
    At save time (strict) a duplicate is a 400; at read time it is
    silently dropped (first occurrence wins)."""
    registry = [w["key"] for w in WIDGETS]
    if order_in is None:
        return list(registry)
    if not isinstance(order_in, list):
        if strict:
            raise ValueError("dashboard_layout.order must be a list of widget keys")
        return list(registry)
    order: list[str] = []
    seen: set[str] = set()
    for key in order_in:
        if not isinstance(key, str) or key not in WIDGET_BY_KEY:
            continue  # unknown keys dropped, never a 400
        if key in seen:
            if strict:
                raise ValueError(
                    f"dashboard_layout.order repeats widget: {key!r}")
            continue
        seen.add(key)
        order.append(key)
    order.extend(k for k in registry if k not in seen)
    return order


def validate_layout(value, permissions, scope: str | None = None) -> str:
    """Validate a dashboard_layout object (§2.1/§7.1); returns the
    canonical JSON string to store. Raises ValueError (400).

    Save-time gating: the visible set is registry minus hidden; any
    visible widget requiring a permission the caller lacks → 400
    naming it. Hiding a widget the caller lacks is always allowed
    (it is already invisible to them). Labels ≤ 60 chars; an empty
    label deletes the override. Max 100 hidden entries.

    `scope` (1.17.7) is the tab the layout belongs to: when it is an
    engine slug, a visible widget must belong to that tab — a KPI
    (Global-only) or another engine's summary widget in the visible
    set → 400. None means the Global layout, where any scope may be
    visible."""
    layout = _as_dict(value, "dashboard_layout")
    unknown = sorted(set(layout) - {"hidden", "sizes", "labels", "order",
                                    "display", "text_size", "chart_type"})
    if unknown:
        raise ValueError(
            f"dashboard_layout has unknown field(s): {', '.join(unknown)} "
            f"(allowed: hidden, sizes, labels, order, display, text_size, "
            f"chart_type)")
    hidden = layout.get("hidden", [])
    if not isinstance(hidden, list) or not all(isinstance(h, str) for h in hidden):
        raise ValueError("dashboard_layout.hidden must be a list of widget keys")
    if len(hidden) > MAX_HIDDEN:
        raise ValueError(
            f"dashboard_layout.hidden has more than {MAX_HIDDEN} entries")
    bad = sorted(set(hidden) - set(WIDGET_BY_KEY))
    if bad:
        raise ValueError(
            f"dashboard_layout.hidden names unknown widget(s): {', '.join(bad)}")
    hidden_set = set(hidden)
    # Save-time gating (§7.1): the complement of hidden is visible.
    for widget in WIDGETS:
        if widget["key"] in hidden_set:
            continue
        if not widget_permitted(widget, permissions):
            raise ValueError(
                f"You do not have permission to show the "
                f"'{widget['title']}' widget")
        if scope is not None and scope != "global":
            widget_scope = widget.get("scope", "all")
            if widget_scope not in ("all", scope):
                raise ValueError(
                    f"The '{widget['title']}' widget does not belong "
                    f"on the {TAB_LABELS[scope]} tab")
    sizes_in = layout.get("sizes", {})
    if not isinstance(sizes_in, dict):
        raise ValueError("dashboard_layout.sizes must be an object of widget key to [columns, rows]")
    sizes: dict[str, list[int]] = {}
    for key, size in sizes_in.items():
        widget = WIDGET_BY_KEY.get(key)
        if widget is None:
            raise ValueError(f"dashboard_layout.sizes names unknown widget: {key!r}")
        sizes[key] = _check_size(widget, size)
    labels_in = layout.get("labels", {})
    if not isinstance(labels_in, dict):
        raise ValueError("dashboard_layout.labels must be an object of widget key to label")
    labels: dict[str, str] = {}
    for key, label in labels_in.items():
        if key not in WIDGET_BY_KEY:
            raise ValueError(f"dashboard_layout.labels names unknown widget: {key!r}")
        text = str(label or "").strip()
        if not text:
            continue  # empty deletes the override (§2.1)
        if len(text) > MAX_LABEL_CHARS:
            raise ValueError(
                f"Label for widget '{key}' must be at most "
                f"{MAX_LABEL_CHARS} characters")
        labels[key] = text
    # Display modes + text sizes (1.24.0, dashboard-ux-brief.md §5):
    # a bad entry is DROPPED, never a 400 for the whole save — one
    # widget's bad value must not lose the user's whole layout.
    # Unknown widget key, unknown value, a mode the widget does not
    # offer, or a value equal to the widget's default (defaults are
    # implicit, not stored) all drop silently.
    display_in = layout.get("display", {})
    if not isinstance(display_in, dict):
        raise ValueError("dashboard_layout.display must be an object of widget key to display mode")
    display: dict[str, str] = {}
    for key, mode in display_in.items():
        widget = WIDGET_BY_KEY.get(key)
        if widget is None:
            continue
        if mode not in DISPLAY_MODES or mode not in widget_modes(widget):
            continue
        if mode == widget_default_display(widget):
            continue
        display[key] = mode
    text_size_in = layout.get("text_size", {})
    if not isinstance(text_size_in, dict):
        raise ValueError("dashboard_layout.text_size must be an object of widget key to text size")
    text_size: dict[str, int] = {}
    for key, size in text_size_in.items():
        if key not in WIDGET_BY_KEY:
            continue
        # 1.26.0: a legacy S/M/L string maps to its number; a value
        # equal to the default (14, or 'medium') is not stored.
        size = normalise_text_size(size)
        if size is None or size == DEFAULT_TEXT_SIZE:
            continue
        text_size[key] = size
    # Chart types (1.30.20): the display field's exact drop rules —
    # unknown widget, unknown value, a form the widget does not
    # offer, or the widget's default (implicit, not stored) all drop
    # silently; only a non-object chart_type is a 400, like display.
    chart_type_in = layout.get("chart_type", {})
    if not isinstance(chart_type_in, dict):
        raise ValueError("dashboard_layout.chart_type must be an object of widget key to chart type")
    chart_type: dict[str, str] = {}
    for key, ctype in chart_type_in.items():
        widget = WIDGET_BY_KEY.get(key)
        if widget is None:
            continue
        if ctype not in CHART_TYPES or ctype not in widget_chart_types(widget):
            continue
        if ctype == widget_default_chart_type(widget):
            continue
        chart_type[key] = ctype
    order = _normalise_order(layout.get("order"), strict=True)
    return json.dumps({"hidden": sorted(hidden_set), "sizes": sizes,
                       "labels": labels, "order": order,
                       "display": display, "text_size": text_size,
                       "chart_type": chart_type},
                      sort_keys=True)


def parse_layout(value) -> dict:
    """Stored layout string/object -> dict with defaults merged.
    Tolerates a corrupt stored value by returning the defaults."""
    try:
        layout = _as_dict(value, "dashboard_layout")
    except ValueError:
        return dict(DEFAULT_LAYOUT)
    hidden = [h for h in layout.get("hidden", []) if h in WIDGET_BY_KEY]
    # A widget added to the registry AFTER this layout was saved stays
    # hidden until the user adds it (1.17.7): a stored layout from
    # before the 13 engine-summary widgets existed lists none of them
    # in `hidden`, and without this they would all appear visible. The
    # rule only applies when the stored layout carries an `order`
    # (saved by 1.17.4+, when order was introduced) — a layout without
    # one keeps the old visible-unless-hidden behaviour. A key is
    # "known" to the stored layout when it appears in hidden, sizes,
    # labels or the stored order (a save always lists every widget
    # known at save time in `order`).
    raw_order = layout.get("order")
    if isinstance(raw_order, list):
        known = set(hidden)
        known.update(k for k in (layout.get("sizes", {}) or {})
                     if k in WIDGET_BY_KEY)
        known.update(k for k in (layout.get("labels", {}) or {})
                     if k in WIDGET_BY_KEY)
        known.update(k for k in (layout.get("display", {}) or {})
                     if k in WIDGET_BY_KEY)
        known.update(k for k in (layout.get("text_size", {}) or {})
                     if k in WIDGET_BY_KEY)
        if isinstance(layout.get("chart_type"), dict):
            known.update(k for k in layout["chart_type"]
                         if k in WIDGET_BY_KEY)
        known.update(k for k in raw_order if k in WIDGET_BY_KEY)
        hidden.extend(k for k in WIDGET_BY_KEY if k not in known)
    sizes = {}
    for key, size in (layout.get("sizes", {}) or {}).items():
        widget = WIDGET_BY_KEY.get(key)
        if widget is None:
            continue
        try:
            sizes[key] = _check_size(widget, size)
        except ValueError:
            continue
    labels = {}
    for key, label in (layout.get("labels", {}) or {}).items():
        if key in WIDGET_BY_KEY and isinstance(label, str) and label.strip() \
                and len(label.strip()) <= MAX_LABEL_CHARS:
            labels[key] = label.strip()
    # Display modes + text sizes (1.24.0): same drop rules as the
    # validator — unknown key/value, unoffered mode, or a default
    # value is dropped silently, never a corrupt read.
    display = {}
    for key, mode in (layout.get("display", {}) or {}).items():
        widget = WIDGET_BY_KEY.get(key)
        if widget is None:
            continue
        if (mode in DISPLAY_MODES and mode in widget_modes(widget)
                and mode != widget_default_display(widget)):
            display[key] = mode
    text_size = {}
    for key, size in (layout.get("text_size", {}) or {}).items():
        # 1.26.0: same mapping as the validator — legacy S/M/L strings
        # become numbers, the default (14) is not stored.
        size = normalise_text_size(size)
        if (key in WIDGET_BY_KEY and size is not None
                and size != DEFAULT_TEXT_SIZE):
            text_size[key] = size
    # Chart types (1.30.20): same drop rules as the validator.
    chart_type = {}
    raw_chart_type = layout.get("chart_type")
    if isinstance(raw_chart_type, dict):
        for key, ctype in raw_chart_type.items():
            widget = WIDGET_BY_KEY.get(key)
            if widget is None:
                continue
            if (ctype in CHART_TYPES
                    and ctype in widget_chart_types(widget)
                    and ctype != widget_default_chart_type(widget)):
                chart_type[key] = ctype
    return {"hidden": hidden, "sizes": sizes, "labels": labels,
            "order": _normalise_order(layout.get("order"), strict=False),
            "display": display, "text_size": text_size,
            "chart_type": chart_type}


# --- Dashboard tabs (1.17.7) ------------------------------------------------
def validate_dashboard_tabs(value, permissions) -> str:
    """Validate a dashboard_tabs envelope (§2.1/§7.1); returns the
    canonical JSON string to store. Raises ValueError (400).

    Shape: {"active": "global" | <slug>, "tabs": {<slug>: {"layout",
    "range"}}, "seen": {<slug|"global">: <ISO 8601 timestamp>}}.
    Each tab's layout is validated with that tab's scope gate, so a
    tab can never show a KPI or another engine's summary widget; each
    tab's range uses the same presets as dashboard_range. A tab entry
    with a missing or empty layout means the empty default (a tab
    with no entry starts EMPTY) — unlike the Global layout, where an
    empty object means "show everything"."""
    tabs = _as_dict(value, "dashboard_tabs")
    unknown = sorted(set(tabs) - {"active", "tabs", "seen"})
    if unknown:
        raise ValueError(
            f"dashboard_tabs has unknown field(s): {', '.join(unknown)} "
            f"(allowed: active, tabs, seen)")
    active = tabs.get("active", "global")
    if active != "global" and active not in TAB_ORDER:
        raise ValueError(f"Unknown dashboard tab: {active!r}")
    tabs_in = tabs.get("tabs", {})
    if not isinstance(tabs_in, dict):
        raise ValueError("dashboard_tabs.tabs must be an object of tab to layout")
    out_tabs: dict[str, dict] = {}
    for slug, entry in tabs_in.items():
        if slug not in TAB_ORDER:
            raise ValueError(f"Unknown dashboard tab: {slug!r}")
        if not isinstance(entry, dict):
            raise ValueError(f"dashboard_tabs.tabs.{slug} must be an object")
        unknown_e = sorted(set(entry) - {"layout", "range"})
        if unknown_e:
            raise ValueError(
                f"dashboard_tabs.tabs.{slug} has unknown field(s): "
                f"{', '.join(unknown_e)} (allowed: layout, range)")
        layout_in = entry.get("layout")
        if layout_in in (None, {}, ""):
            layout = json.loads(json.dumps(DEFAULT_LAYOUT))
        else:
            layout = json.loads(validate_layout(layout_in, permissions, scope=slug))
        out_tabs[slug] = {
            "layout": layout,
            "range": json.loads(validate_range(entry.get("range", {}))),
        }
    seen_in = tabs.get("seen", {})
    if not isinstance(seen_in, dict):
        raise ValueError("dashboard_tabs.seen must be an object of tab to timestamp")
    seen: dict[str, str] = {}
    for slug, ts in seen_in.items():
        if slug != "global" and slug not in TAB_ORDER:
            raise ValueError(f"Unknown dashboard tab: {slug!r}")
        if not isinstance(ts, str):
            raise ValueError(
                f"dashboard_tabs.seen.{slug} must be an ISO 8601 timestamp")
        try:
            datetime.fromisoformat(ts.replace("Z", "+00:00"))
        except ValueError:
            raise ValueError(
                f"dashboard_tabs.seen.{slug} is not a valid ISO 8601 timestamp")
        seen[slug] = ts
    return json.dumps({"active": active, "tabs": out_tabs, "seen": seen},
                      sort_keys=True)


def parse_dashboard_tabs(value) -> dict:
    """Stored dashboard_tabs string/object -> dict with defaults.
    Tolerates a corrupt stored value by returning the defaults.
    Unknown tabs are dropped; a tab entry with a corrupt layout or
    range falls back to that tab's empty default."""
    try:
        tabs = _as_dict(value, "dashboard_tabs")
    except ValueError:
        return {"active": "global", "tabs": {}, "seen": {}}
    active = tabs.get("active")
    if active != "global" and active not in TAB_ORDER:
        active = "global"
    out_tabs: dict[str, dict] = {}
    raw_tabs = tabs.get("tabs")
    if isinstance(raw_tabs, dict):
        for slug, entry in raw_tabs.items():
            if slug not in TAB_ORDER or not isinstance(entry, dict):
                continue
            layout_in = entry.get("layout")
            layout = (parse_layout(layout_in) if layout_in
                      else json.loads(json.dumps(DEFAULT_LAYOUT)))
            out_tabs[slug] = {"layout": layout,
                              "range": parse_range(entry.get("range"))}
    seen: dict[str, str] = {}
    raw_seen = tabs.get("seen")
    if isinstance(raw_seen, dict):
        for slug, ts in raw_seen.items():
            if (slug == "global" or slug in TAB_ORDER) and isinstance(ts, str):
                try:
                    datetime.fromisoformat(ts.replace("Z", "+00:00"))
                except ValueError:
                    continue
                seen[slug] = ts
    return {"active": active, "tabs": out_tabs, "seen": seen}


# --- Custom widgets (§4.6–§4.8) -------------------------------------------
CUSTOM_WIDGET_TYPES = {
    "note": {
        "title": "Note",
        "description": "A free-text note for reminders",
        "sizes": _sz("Compact", "Wide", "Tall", "Large", "Grand", "Tower",
                     "Full width", "Banner"),
        "default_size": [3, 2],
    },
    "rss": {
        "title": "RSS feed",
        "description": "Latest items from a website feed",
        "sizes": _sz("Wide", "Extra wide", "Grand", "Tower", "Full width"),
        "default_size": [3, 2],
    },
    "links": {
        "title": "Links",
        "description": "Quick links to pages you open often",
        "sizes": _sz("Compact", "Wide", "Tall", "Large", "Grand"),
        "default_size": [2, 1],
    },
}
MAX_CUSTOM_WIDGETS = 20
MAX_NOTE_CHARS = 5000
MAX_LINKS = 20
MAX_LINK_URL_CHARS = 2048
_URL_RE = re.compile(r"^https?://\S+$", re.IGNORECASE)


def _validate_http_url(url, what: str) -> str:
    text = str(url or "").strip()
    if not text:
        raise ValueError(f"{what} is required")
    if len(text) > MAX_LINK_URL_CHARS:
        raise ValueError(f"{what} must be at most {MAX_LINK_URL_CHARS} characters")
    if not _URL_RE.match(text):
        raise ValueError(f"{what} must start with http:// or https://")
    return text


def validate_custom_widget_config(widget_type: str, config) -> dict:
    """Validate one custom widget's config against its type's schema
    (§4.6–§4.8). Returns the canonical config dict. Raises ValueError."""
    spec = CUSTOM_WIDGET_TYPES.get(widget_type)
    if spec is None:
        raise ValueError(
            f"Unknown custom widget type: {widget_type!r} "
            f"(valid types: {', '.join(CUSTOM_WIDGET_TYPES)})")
    cfg = _as_dict(config, f"{widget_type} widget config")
    if widget_type == "note":
        text = cfg.get("text", "")
        if not isinstance(text, str):
            raise ValueError("Note text must be plain text")
        if len(text) > MAX_NOTE_CHARS:
            raise ValueError(
                f"Note text must be at most {MAX_NOTE_CHARS} characters")
        return {"text": text}
    if widget_type == "rss":
        url = _validate_http_url(cfg.get("url"), "RSS feed URL")
        refresh = cfg.get("refresh_minutes", 60)
        if isinstance(refresh, bool) or not isinstance(refresh, int):
            try:
                refresh = int(refresh)
            except (TypeError, ValueError):
                raise ValueError("refresh_minutes must be a number of minutes (15–1440)")
        if refresh < 15 or refresh > 1440:
            raise ValueError("refresh_minutes must be between 15 and 1440")
        max_items = cfg.get("max_items", 5)
        if isinstance(max_items, bool) or not isinstance(max_items, int):
            try:
                max_items = int(max_items)
            except (TypeError, ValueError):
                raise ValueError("max_items must be a number (1–10)")
        if max_items < 1 or max_items > 10:
            raise ValueError("max_items must be between 1 and 10")
        return {"url": url, "refresh_minutes": refresh, "max_items": max_items}
    # links
    links_in = cfg.get("links", [])
    if not isinstance(links_in, list):
        raise ValueError("Links widget config must have a 'links' list")
    if len(links_in) > MAX_LINKS:
        raise ValueError(f"A links widget holds at most {MAX_LINKS} links")
    links = []
    for entry in links_in:
        if not isinstance(entry, dict):
            raise ValueError("Each link must have a label and a URL")
        label = str(entry.get("label", "") or "").strip()
        if not label:
            raise ValueError("Each link needs a label")
        if len(label) > MAX_LABEL_CHARS:
            raise ValueError(
                f"Link label must be at most {MAX_LABEL_CHARS} characters")
        links.append({"label": label,
                      "url": _validate_http_url(entry.get("url"), "Link URL")})
    return {"links": links}


def validate_custom_widget_instance(payload, *, existing: dict | None = None) -> dict:
    """Validate one custom-widget create/update payload (§4.6).
    Create: `id` must NOT be supplied (server-generated). Update:
    `existing` is the stored instance being patched; only the sent
    fields change. Returns the canonical instance dict."""
    if not isinstance(payload, dict):
        raise ValueError("Custom widget must be a JSON object")
    if existing is None and "id" in payload and payload.get("id") not in (None, ""):
        raise ValueError(
            "Custom widget id is generated by the server — do not send one")
    widget_type = payload.get("type", existing["type"] if existing else None)
    if widget_type not in CUSTOM_WIDGET_TYPES:
        raise ValueError(
            f"Unknown custom widget type: {widget_type!r} "
            f"(valid types: {', '.join(CUSTOM_WIDGET_TYPES)})")
    spec = CUSTOM_WIDGET_TYPES[widget_type]
    if existing is not None and widget_type != existing["type"]:
        raise ValueError("A custom widget's type cannot be changed")
    label = payload.get("label", existing["label"] if existing else None)
    if label is None or (isinstance(label, str) and not label.strip()):
        label = spec["title"]
    label = str(label).strip()
    if len(label) > MAX_LABEL_CHARS:
        raise ValueError(
            f"Custom widget label must be at most {MAX_LABEL_CHARS} characters")
    size = payload.get("size", existing["size"] if existing else None)
    if size is None:
        size = list(spec["default_size"])
    if (not isinstance(size, (list, tuple)) or len(size) != 2
            or not all(isinstance(v, int) and not isinstance(v, bool) for v in size)):
        raise ValueError("Custom widget size must be a [columns, rows] pair")
    pair = [int(size[0]), int(size[1])]
    if pair not in [list(s) for s in spec["sizes"]]:
        allowed = ", ".join(f"{s[0]}×{s[1]}" for s in spec["sizes"])
        raise ValueError(
            f"A {widget_type} widget cannot use size {pair} — "
            f"allowed sizes are: {allowed}")
    config = payload.get("config",
                         existing["config"] if existing else {})
    config = validate_custom_widget_config(widget_type, config)
    # Text size (1.24.0, dashboard-ux-brief.md §5; 1.26.0 numeric):
    # custom widgets gain text_size only — no display mode (a
    # note/rss/links widget has no chart). Invalid value → 400, like
    # a bad size. A legacy S/M/L string maps to its number.
    text_size = payload.get("text_size",
                            existing.get("text_size") if existing else None)
    if text_size is None:
        text_size = DEFAULT_TEXT_SIZE
    text_size = normalise_text_size(text_size)
    if text_size is None:
        raise ValueError(
            "Custom widget text size must be one of: "
            f"{', '.join(str(s) for s in TEXT_SIZES)}")
    # The tab a custom widget lives on (1.17.7): "global" or one engine
    # slug. A widget without one lives on Global, as before.
    tab = payload.get("tab", existing["tab"] if existing else None)
    if tab is None:
        tab = "global"
    if tab != "global" and tab not in TAB_ORDER:
        raise ValueError(
            f"Unknown dashboard tab: {tab!r} "
            f"(valid tabs: global, {', '.join(TAB_ORDER)})")
    return {
        "id": existing["id"] if existing else str(uuid.uuid4()),
        "type": widget_type, "label": label, "size": pair, "config": config,
        "tab": tab, "text_size": text_size,
    }


def validate_custom_widgets(value) -> str:
    """Validate a whole dashboard_custom_widgets list (§2.1); returns
    the canonical JSON string to store. A client-supplied id → 400
    (ids are server-generated — the CRUD endpoints own creation)."""
    instances = _as_list(value, "dashboard_custom_widgets")
    if len(instances) > MAX_CUSTOM_WIDGETS:
        raise ValueError(
            f"At most {MAX_CUSTOM_WIDGETS} custom widgets are allowed")
    out = []
    for inst in instances:
        if not isinstance(inst, dict):
            raise ValueError("Each custom widget must be a JSON object")
        if "id" in inst and inst.get("id") not in (None, ""):
            raise ValueError(
                "Custom widget id is generated by the server — do not send one")
        out.append(validate_custom_widget_instance(inst))
    return json.dumps(out, sort_keys=True)


def parse_custom_widgets(value) -> list:
    """Stored custom-widgets string/list -> list of instances.
    Tolerates a corrupt stored value by returning []."""
    try:
        instances = _as_list(value, "dashboard_custom_widgets")
    except ValueError:
        return []
    out = []
    for inst in instances:
        if not isinstance(inst, dict) or inst.get("type") not in CUSTOM_WIDGET_TYPES:
            continue
        try:
            out.append(validate_custom_widget_instance(
                {k: v for k, v in inst.items() if k != "id"},
                existing=None) | {"id": str(inst.get("id") or uuid.uuid4())})
        except ValueError:
            continue
    return out


# --- Range (§2.1, §6.2) ----------------------------------------------------
def _parse_iso(raw, what: str) -> datetime:
    text = str(raw or "").strip()
    if not text:
        raise ValueError(f"{what} must be an ISO 8601 date/time")
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        raise ValueError(
            f"{what} is not a valid ISO 8601 date/time: {raw!r}")
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
    return parsed


def validate_range(value) -> str:
    """Validate a dashboard_range object (§2.1); returns the canonical
    JSON string to store. Raises ValueError (400) with a plain-language
    message."""
    rng = _as_dict(value, "dashboard_range")
    unknown = sorted(set(rng) - {"preset", "from", "to"})
    if unknown:
        raise ValueError(
            f"dashboard_range has unknown field(s): {', '.join(unknown)} "
            f"(allowed: preset, from, to)")
    preset = str(rng.get("preset", "24h") or "24h").strip()
    if preset not in RANGE_PRESETS:
        raise ValueError(
            f"dashboard_range preset must be one of: {', '.join(RANGE_PRESETS)}")
    from_raw, to_raw = rng.get("from"), rng.get("to")
    if preset == "custom":
        if from_raw is None or to_raw is None:
            raise ValueError(
                "A custom date range needs both a start and an end date/time")
        start, end = _parse_iso(from_raw, "Range start"), _parse_iso(to_raw, "Range end")
        _check_span(start, end)
        return json.dumps({"preset": preset, "from": start.isoformat() + "Z",
                           "to": end.isoformat() + "Z"}, sort_keys=True)
    start = _parse_iso(from_raw, "Range start") if from_raw else None
    end = _parse_iso(to_raw, "Range end") if to_raw else None
    if start is not None and end is not None:
        _check_span(start, end)
    return json.dumps({"preset": preset,
                       "from": start.isoformat() + "Z" if start else None,
                       "to": end.isoformat() + "Z" if end else None},
                      sort_keys=True)


def _check_span(start: datetime, end: datetime) -> None:
    if start >= end:
        raise ValueError("The range start must be before the range end")
    if (end - start) > timedelta(days=MAX_RANGE_DAYS):
        raise ValueError(
            f"The date range must be at most {MAX_RANGE_DAYS} days")


def parse_range(value) -> dict:
    """Stored range string/object -> dict with defaults merged.
    Tolerates a corrupt stored value by returning the defaults."""
    try:
        rng = _as_dict(value, "dashboard_range")
    except ValueError:
        return dict(DEFAULT_RANGE)
    try:
        canonical = json.loads(validate_range(rng))
    except ValueError:
        return dict(DEFAULT_RANGE)
    return canonical


def parse_range_params(from_raw, to_raw) -> tuple[datetime | None, datetime | None]:
    """Shared `from`/`to` query-parameter validation (§6.2): ISO 8601
    UTC, from < to, span ≤ 365 days. Both absent → (None, None) (no
    filtering — existing behaviour unchanged). A missing `to` means
    "now"; a missing `from` means unbounded start. Raises ValueError
    with a plain-language message (the API turns it into a 400)."""
    if from_raw is None and to_raw is None:
        return None, None
    end = _parse_iso(to_raw, "to") if to_raw is not None else datetime.utcnow()
    start = _parse_iso(from_raw, "from") if from_raw is not None else None
    if start is not None:
        _check_span(start, end)
    elif (datetime.utcnow() - end).days > MAX_RANGE_DAYS:
        raise ValueError(
            f"The date range must be at most {MAX_RANGE_DAYS} days")
    return start, end


def range_preset_bounds(preset: str, now: datetime | None = None) -> tuple[datetime, datetime]:
    """[from, to) for a stored preset — what the picker sends as query
    parameters. `now` is injectable for tests."""
    now = now or datetime.utcnow()
    days = {"24h": 1, "7d": 7, "30d": 30}.get(preset, 1)
    return now - timedelta(days=days), now
