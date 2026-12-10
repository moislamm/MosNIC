"""Engine re-arrangement 1.30.12 — nav grouping, mode routes, search
registry sync (engine-rearrangement-brief.md Rev. 2).

Frontend-source assertions in the parity-test style: NAV_ITEMS /
NAV_GROUP_DEFS are parsed as text from Layout.tsx, the mode routes
from App.tsx, and the pre-selection permission gates from
NewScan.tsx (behavioural coverage is in
frontend/src/pages/NewScan.test.tsx). No migration, no new RBAC key.
"""
import re
from pathlib import Path

from backend.app.services.search import PAGE_REGISTRY

ROOT = Path(__file__).resolve().parents[1]

PASSIVE = [
    "/nmap", "/nuclei-safe", "/nikto", "/whatweb", "/prowler", "/snmp",
    "/neighbours", "/wmi", "/bloodhound", "/traceroute", "/ssh", "/sweep", "/zeroconf", "/banner",
    "/flow", "/correlation", "/firewall", "/masscan", "/zmap",
    "/harvester", "/amass", "/subfinder", "/massdns", "/syslog-ingest",
    "/traffic", "/config-drift", "/patches", "/metasploit-check",
]
ACTIVE = [
    "/nuclei-full", "/zap-active", "/metasploit-prove", "/metasploit-full",
    "/default-creds", "/netexec", "/gobuster", "/ffuf",
]
MODE_PERMS = {
    "/nuclei-safe": "vuln.run",
    "/nuclei-full": "vuln.nuclei.full",
    "/zap-active": "pentest.zap",
    "/metasploit-check": "pentest.metasploit.check",
    "/metasploit-prove": "pentest.metasploit.prove",
    "/metasploit-full": "pentest.metasploit.full",
    "/default-creds": "vuln.run",
}


def _layout():
    return (ROOT / "frontend/src/components/Layout.tsx").read_text()


def _nav_items():
    out = {}
    for line in _layout().splitlines():
        m = re.search(r"\{\s*to:\s*'([^']+)',\s*label:\s*'([^']+)'", line)
        if m:
            perm = re.search(r"perm:\s*'([^']+)'", line)
            out[m.group(1)] = {"label": m.group(2),
                               "perm": perm.group(1) if perm else None}
    return out


def _groups():
    """[(label, [paths])] in NAV_GROUP_DEFS order."""
    out = []
    for m in re.finditer(
            r"label:\s*'([^']+)',\s*icon:\s*'[^']*',\s*paths:\s*\[([^\]]+)\]",
            _layout()):
        out.append((m.group(1), re.findall(r"'([^']+)'", m.group(2))))
    return out


def test_group_order_and_removed_groups():
    labels = [label for label, _ in _groups()]
    assert labels == ["Scans", "Discovery", "Passive Discovery",
                      "Active Discovery", "Reports", "Administration",
                      "System"]
    # The Deep Discovery and Logs groups are gone (their rows moved).
    assert "Deep Discovery" not in labels
    assert "Logs" not in labels


def test_passive_and_active_membership_exact():
    groups = dict(_groups())
    assert groups["Passive Discovery"] == PASSIVE
    assert groups["Active Discovery"] == ACTIVE
    # Discovery keeps the results/inventory pages + Master Scan
    # (where 1.30.11 placed it); no engine page remains there.
    assert groups["Discovery"] == [
        "/master-scans", "/inventory", "/tags", "/topology", "/timeline",
        "/ports", "/services", "/vulnerabilities", "/cve-watch", "/exposure",
        "/netbox", "/arp-sync"]


def test_every_nav_item_in_exactly_one_group():
    nav = _nav_items()
    grouped = [p for _, paths in _groups() for p in paths]
    assert len(grouped) == len(set(grouped)), "a route is in two groups"
    # Only Dashboard / My settings / Help index are top-level.
    assert set(nav) - set(grouped) == {"/", "/my-settings", "/help"}
    assert set(grouped) <= set(nav), "group path with no nav item"
    assert len(nav) == 70  # + Traceroute 1.34.0 + RADIUS server 1.37.0 + TACACS+ server 1.38.0


def test_no_placeholder_mode_entries():
    nav = _nav_items()
    # Deferred modes / unbuilt engines get no row (brief §4.3).
    for route in ("/zap-passive", "/wifite"):  # /nuclei-full built in 1.33.1
        assert route not in nav
    labels = {i["label"] for i in nav.values()}
    assert "Nuclei (Full)" in labels
    assert "ZAP (Passive scan)" not in labels


def test_mode_entry_permissions_match_underlying_toggle():
    nav = _nav_items()
    for route, perm in MODE_PERMS.items():
        assert nav[route]["perm"] == perm, route


def test_search_registry_mode_entries_and_groups():
    registry = {e["to"]: e for e in PAGE_REGISTRY}
    for route, perm in MODE_PERMS.items():
        assert registry[route]["perm"] == perm, route
    for route in PASSIVE:
        assert registry[route]["group"] == "Passive Discovery", route
    for route in ACTIVE:
        assert registry[route]["group"] == "Active Discovery", route
    # No registry entry still claims a removed group.
    assert not [e for e in PAGE_REGISTRY
                if e["group"] in ("Deep Discovery", "Logs")]


def test_mode_routes_render_newscan_with_preset():
    app = (ROOT / "frontend/src/App.tsx").read_text()
    for route in MODE_PERMS:
        preset = route.lstrip("/")
        assert f'path="{route}"' in app, route
        assert f'<NewScan preset="{preset}" />' in app, route
        # Same Guard as /scans/new — the mode permission gates the
        # toggle itself, pre-selection grants nothing.
        line = [ln for ln in app.splitlines() if f'path="{route}"' in ln][0]
        assert 'perm="scans.create"' in line, route


def test_preselection_is_permission_gated_in_source():
    """The behavioural proof is NewScan.test.tsx; this pins the gate
    shape so a refactor cannot quietly drop a permission check."""
    src = (ROOT / "frontend/src/pages/NewScan.tsx").read_text()
    assert "preset === 'nuclei-safe' && canVuln" in src
    assert "preset === 'zap-active' && canZap" in src
    assert "preset === 'default-creds' ? canVuln" in src
    assert "msTierAllowed[presetMsTier]" in src
    # Nuclei (Safe) must not imply the active default-creds check.
    assert "preset === 'nuclei-safe' ? false" in src


def test_master_scan_picker_grouping():
    src = (ROOT / "frontend/src/pages/MasterScan.tsx").read_text()
    assert "{ label: 'Passive Discovery', slugs: ['nmap', 'nikto', " \
           "'whatweb', 'prowler', 'snmp', 'masscan', 'zmap', " \
           "'harvester', 'amass', 'subfinder', 'massdns'] }" in src
    assert "{ label: 'Active Discovery', slugs: ['gobuster', 'ffuf'] }" in src
    # The old D5 subgroup labels are gone from the picker.
    for label in ("Port scanning", "DNS & domains", "'Web'", "'Network'",
                  "'Cloud'"):
        assert f"label: {label}" not in src
