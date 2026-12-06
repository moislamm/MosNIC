"""Report-type parity (1.30.0 audit G2/G6/G16).

The on-demand Reports page and the ScheduledReports page used to
carry their own REPORT_TYPES lists and they drifted: the scheduled
list was missing 14 types and mislabelled 'ports' as 'Port changes',
and neither page offered 'config_drift' although the backend has
generated it since 1.29.0. Both pages now import the ONE shared
list from frontend/src/api/reportTypes.ts.

This test pins that the shared frontend list equals the backend
set (backend/app/services/reports.py REPORT_TYPES), minus the two
backend aliases that are NOT distinct types:
- 'scan_summary' normalises to 'scan' (reports.py
  normalise_report_type), and
- 'port_changes' normalises to 'port-changes'.
It also pins that neither page carries its own local list any more,
and that config_drift is accepted for scheduled reports.
"""
from __future__ import annotations

import re
from pathlib import Path

from backend.app.services.reports import REPORT_TYPES as BACKEND_TYPES

ROOT = Path(__file__).resolve().parents[1]
SHARED = ROOT / "frontend" / "src" / "api" / "reportTypes.ts"
REPORTS_PAGE = ROOT / "frontend" / "src" / "pages" / "Reports.tsx"
SCHEDULED_PAGE = ROOT / "frontend" / "src" / "pages" / "ScheduledReports.tsx"

# Backend entries that are aliases, not distinct report types.
ALIASES = {"scan_summary", "port_changes"}


def _frontend_types() -> list[str]:
    src = SHARED.read_text()
    # The shared list is the only `value: '...'` block in the file.
    values = re.findall(r"\{\s*value:\s*'([^']+)'", src)
    assert values, "no report types found in reportTypes.ts — check the parse"
    return values


def test_frontend_list_equals_backend_set_minus_aliases():
    frontend = _frontend_types()
    # No duplicates, and config_drift sits right after patch
    # (mirroring the backend order in REPORT_TYPES).
    assert len(frontend) == len(set(frontend)), f"duplicate types: {frontend}"
    assert frontend.index("config_drift") == frontend.index("patch") + 1, frontend
    expected = set(BACKEND_TYPES) - ALIASES
    assert set(frontend) == expected, (
        f"frontend {sorted(set(frontend))} != backend {sorted(expected)}")
    # The backend set is exactly the frontend list plus the aliases.
    assert set(BACKEND_TYPES) == expected | ALIASES


def test_pages_import_the_shared_list_not_a_local_copy():
    for page in (REPORTS_PAGE, SCHEDULED_PAGE):
        src = page.read_text()
        assert "from '../api/reportTypes'" in src, f"{page.name} does not import reportTypes"
        assert "const REPORT_TYPES" not in src, (
            f"{page.name} still carries its own REPORT_TYPES — the shared "
            "list is the only source of truth")
    # The scheduled page's old mislabel ('ports' labelled 'Port
    # changes') is gone with the local list — no local 'ports'
    # entry at all, and no 'Port changes' label anywhere except
    # the comment above explaining the fix.
    src = SCHEDULED_PAGE.read_text()
    assert "{ value: 'ports'" not in src
    assert "label: 'Port changes'" not in src


def test_shared_list_covers_the_backend_sections_for_config_drift():
    """The on-demand form offers the backend's config_drift sections
    (reports.py _TYPE_SECTIONS), and the section key is in the
    backend ALL_SECTIONS so the requested list survives
    _resolve_sections."""
    from backend.app.services.reports import (
        ALL_SECTIONS, _TYPE_SECTIONS)
    assert _TYPE_SECTIONS["config_drift"] == [
        "summary", "config_drift_devices", "recommendations"]
    assert "config_drift_devices" in ALL_SECTIONS
    src = REPORTS_PAGE.read_text()
    assert "config_drift: ['summary', 'config_drift_devices', 'recommendations']" in src
    assert "key: 'config_drift_devices'" in src


def test_config_drift_accepted_for_scheduled_reports(client, auth_headers):
    """The backend already accepted config_drift for scheduled
    reports (it validates against REPORT_TYPES); the UI just never
    offered it. Pin the server side so the new shared list entry
    cannot 400 at creation."""
    r = client.post("/api/v1/scheduled-reports", headers=auth_headers, json={
        "name": "drift weekly", "report_type": "config_drift",
        "tier": "senior", "schedule_type": "weekly", "day_of_week": 0,
        "recipients": ["mo@example.invalid"]})
    assert r.status_code == 201, r.text
    row = r.json()
    assert row["report_type"] == "config_drift"
