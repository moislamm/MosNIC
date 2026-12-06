"""Settings condensation (1.17.14, settings-condensed-brief.md §9).

Frontend-only build: no backend change, no migration, no new RBAC
keys. These tests assert the CONDENSED markers are in the BUILT
bundle (frontend/dist/assets/index-*.js) — skipped when no dist
exists (e.g. a backend-only checkout) — plus source-level checks
that the 12 engine rows keep their deep-link anchors and default
collapsed.

Markers asserted:
- the Engines group (id `section-engines`) with the in-page filter
  ("Find an engine", "N of M engines shown", "No engines match",
  "Clear filter"), which never changes collapse state;
- Collapse all / Expand all beside the sticky Save;
- the My Settings Dashboard card's four groups (KPI strip, In
  range, Live now, Shortcut) and the click-to-edit rename;
- the old per-engine section titles are GONE (the rows carry the
  bare engine name + a one-line summary instead).
"""
from __future__ import annotations

import glob
import os
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SETTINGS_TSX = ROOT / "frontend/src/pages/Settings.tsx"
MY_SETTINGS_TSX = ROOT / "frontend/src/pages/MySettings.tsx"

ENGINE_IDS = [
    "engine-harvester", "engine-masscan", "engine-amass",
    "engine-whatweb", "engine-nikto", "engine-gobuster",
    "engine-ffuf", "engine-snmp", "engine-zmap",
    "engine-prowler", "engine-massdns", "engine-subfinder",
]


def _bundle_text() -> str:
    """The built frontend bundle, or skip when there is no dist."""
    matches = sorted(glob.glob(str(ROOT / "frontend/dist/assets/index-*.js")))
    if not matches:
        pytest.skip("no built frontend bundle (run npm run build first)")
    return Path(matches[0]).read_text(encoding="utf-8", errors="ignore")


# --- the Engines group + filter (brief §3.2, §3.6) -----------------------

def test_engines_group_anchor_in_bundle():
    assert "section-engines" in _bundle_text()


def test_engine_filter_markers_in_bundle():
    bundle = _bundle_text()
    for marker in ("Find an engine", "engines shown", "No engines match", "Clear filter"):
        assert marker in bundle, f"missing engine-filter marker: {marker!r}"


def test_collapse_expand_all_in_bundle():
    bundle = _bundle_text()
    assert "Collapse all" in bundle
    assert "Expand all" in bundle


def test_sticky_save_header_in_bundle():
    # The header row carrying "Save settings" is sticky below the
    # app header (top-16); the class string survives minification.
    assert "sticky top-16 z-20" in _bundle_text()


def test_old_engine_section_titles_gone():
    bundle = _bundle_text()
    for gone in ("theHarvester (OSINT)", "Masscan (fast port scanner)",
                 "Amass (subdomain enumeration)", "WhatWeb (web fingerprinting)",
                 "Nikto (web vulnerability scanner)", "ZMap (fast single-port scanner)",
                 "Prowler (cloud security checks)", "massdns (bulk DNS resolution)",
                 "subfinder (passive subdomain discovery)"):
        assert gone not in bundle, f"old section title still shipped: {gone!r}"


def test_engine_rows_keep_deep_link_anchors():
    """Every engine row keeps its #section-<id> anchor (1.17.0 global
    search deep links land on the same engine as before)."""
    src = SETTINGS_TSX.read_text(encoding="utf-8")
    assert 'id={`section-${id}`}' in src, "EngineRow must render the section anchor"
    for eid in ENGINE_IDS:
        assert f"'{eid}'" in src, f"engine row missing: {eid}"


def test_engine_rows_default_collapsed():
    """Brief §11: a user who keeps all engines expanded today sees
    12 collapsed rows instead — a row is collapsed unless the stored
    state explicitly says false.
    1.25.0: the default lives in the shared useCollapseAll hook
    (defaultCollapsed for engine-* ids) and isEngineCollapsed
    delegates to the hook's effective state — the old
    `collapsedSections[id] !== false` expression is gone, and with
    it the first-click no-op (toggling a never-touched row stored
    `true` and the row stayed shut)."""
    src = SETTINGS_TSX.read_text(encoding="utf-8")
    assert "defaultCollapsed: (id) => id.startsWith('engine-')" in src
    assert "return isCollapsed(id)" in src
    assert "collapsedSections[id] !== false" not in src


def test_engine_filter_never_changes_collapse_state():
    """§3.6: the filter only hides rows; Expand all while a filter
    is active must not touch the hidden rows' collapse state."""
    src = SETTINGS_TSX.read_text(encoding="utf-8")
    assert "Hidden rows keep the collapse state they had" in src
    assert "visibleEngineRows" in src


def test_engine_summaries_are_plain_job_words():
    """The row summaries say the engine's job in plain words plus
    its key defaults — that is what the filter matches on."""
    bundle = _bundle_text()
    for marker in ("Fast port scanner", "Bulk DNS resolution",
                   "Cloud security checks", "Web vulnerability scanner",
                   "Subdomain enumeration"):
        assert marker in bundle, f"missing engine summary: {marker!r}"


# --- My Settings Dashboard card (brief §4.2) ------------------------------

def test_dashboard_groups_in_bundle():
    bundle = _bundle_text()
    for marker in ("KPI strip", "In range", "Live now", "Shortcut"):
        assert marker in bundle, f"missing dashboard group: {marker!r}"


def test_dashboard_rename_is_click_to_edit():
    """The rename is a pencil button that opens an inline input —
    no always-visible rename input on every row."""
    src = MY_SETTINGS_TSX.read_text(encoding="utf-8")
    assert "renamingWidget" in src
    assert "Rename ${w.title}" in src
    assert "setRenamingWidget(null)" in src


def test_notification_rules_are_a_table():
    """The rules list is a compact table with a header row, not a
    wrapping flex list."""
    src = MY_SETTINGS_TSX.read_text(encoding="utf-8")
    assert "<table" in src and "Status" in src and "Actions" in src
    assert 'scope="col"' in src


def test_rbac_catalogue_210_after_config_drift():
    """1.18.0 adds migration 0036 + 9 syslog ingest keys (128 ->
    137); 1.27.0 adds migration 0038 + 56 Deep Discovery keys
    (137 -> 193); 1.28.0 adds migration 0039 + 7 ssh keys
    (193 -> 200) and the parallel matching-engine build adds
    patch.view (200 -> 201). 1.29.0 adds migration 0041 + 8 config
    drift keys (201 -> 209). 1.30.0 adds migration 0042 + the
    updates.manage key (209 -> 210) and catalogues masterscan.view
    as UNGRANTED (not in ALL_PERMISSIONS — see permissions.py,
    1.30.0 audit G11). 1.30.1 adds migrations 0043 (D3+D5) + 0044
    (D4) with RBAC unchanged at 210. 1.30.2 adds no migration and
    no RBAC change (deploy fixes only). 1.30.3 adds migration 0045
    (Default executive backfill) with RBAC unchanged at 210. 1.30.4
    adds the help-guides feature with RBAC unchanged at 210.
    1.30.5 is the /help 390px overflow fix, no migration and no
    RBAC change. 1.30.6 adds migration 0047 (traffic RBAC backfill
    for the 1.30.5 defect — the keys were already catalogued, so
    RBAC is unchanged at 212 grantable). 1.30.7 adds no migration
    and no RBAC change (Celery routing fix only: the traffic
    aggregator + discovery poller routed to `notifications`). 1.30.8
    adds no migration and no RBAC change (Applications/Domains tab
    crash fix + aggregator time-limit tuning). 1.30.9 adds no
    migration and no RBAC change (backend memory fix: compact IOC
    cache, chunked aggregators, Celery-dispatched manual
    aggregates, streaming import, superadmin diagnostics endpoint;
    RBAC stays at 212 grantable). 1.30.10 adds no migration and
    no RBAC change (diagnostics fix: /process-metrics no longer
    traverses the 130k IOC store on every call — structural size
    estimate instead; RBAC stays at 212 grantable). The
    version pin tracks
    the CURRENT version (1.30.10 now) — the file name keeps the
    build that introduced the feature."""
    from backend.app.permissions import ALL_PERMISSIONS
    from backend.app.version import get_app_version

    assert get_app_version() == "1.30.10"
    assert len(ALL_PERMISSIONS) == 212
    assert "inventory.customise" in ALL_PERMISSIONS
    assert "patch.view" in ALL_PERMISSIONS
    assert "config_drift.view" in ALL_PERMISSIONS
    assert "config.approve" in ALL_PERMISSIONS


def test_version_is_current():
    from backend.app.version import get_app_version

    assert get_app_version() == "1.30.10"
    version_file = ROOT / "VERSION"
    assert version_file.read_text(encoding="utf-8").strip() == "1.30.10"


# ----------------------------------------------------------------------
# 1.17.14 patch: verification found real defects in 1.17.13. These
# tests pin the fixes at the source level; the live browser pass
# re-proves them in the rendered page.
# ----------------------------------------------------------------------

ENGINE_IDS = [
    "engine-harvester", "engine-masscan", "engine-amass",
    "engine-whatweb", "engine-nikto", "engine-gobuster",
    "engine-ffuf", "engine-snmp", "engine-zmap",
    "engine-prowler", "engine-massdns", "engine-subfinder",
]


def test_engine_filter_actually_filters_rows():
    """1.17.13 showed the right count ("2 of 12 engines shown") but
    rendered all 12 rows — the rows div never consulted
    visibleEngineRows. Every literal EngineRow must now be wrapped
    in a visibleEngineIds.has('<id>') condition."""
    settings = (ROOT / "frontend/src/pages/Settings.tsx").read_text(encoding="utf-8")
    assert "visibleEngineIds" in settings
    for eid in ENGINE_IDS:
        assert f"visibleEngineIds.has('{eid}') && (" in settings, f"{eid} not wrapped"


def test_engine_rows_are_compact():
    """Engine rows dropped from 58px to ~48px (py-2.5 -> py-1.5)."""
    settings = (ROOT / "frontend/src/pages/Settings.tsx").read_text(encoding="utf-8")
    assert 'className="flex items-center gap-3 px-3 py-1.5"' in settings


def test_size_select_has_no_w_full():
    """The widget size select must NOT carry inputCls (which starts
    with w-full — w-full beat the appended w-auto in the built CSS,
    so the select filled its container and pushed the rename pencil
    onto a second line, making every non-KPI row 81px tall). It
    uses selectAutoCls, and the controls span no longer wraps
    internally."""
    mysettings = (ROOT / "frontend/src/pages/MySettings.tsx").read_text(encoding="utf-8")
    ui = (ROOT / "frontend/src/components/ui.tsx").read_text(encoding="utf-8")
    assert "selectAutoCls" in ui
    assert "w-full" not in ui.split("selectAutoCls =")[1].split("`")[1]
    assert "${inputCls} w-auto" not in mysettings
    assert "className={selectAutoCls}" in mysettings
    assert 'className="ml-auto flex items-center gap-2"' in mysettings


def test_mobile_overflow_min_widths():
    """1.17.13 made 390px /settings WORSE (innerWidth 814 vs baseline
    561): the fieldset min-w-0 didn't help because the grid ITEMS
    (cards) had min-width:auto. Every grid level must allow its
    children to shrink, and the engine-row summary span must too."""
    settings = (ROOT / "frontend/src/pages/Settings.tsx").read_text(encoding="utf-8")
    assert '[&>*]:min-w-0' in settings
    assert 'className="grid min-w-0 gap-4 border-0 p-0 lg:grid-cols-2 [&>*]:min-w-0"' in settings
    assert 'className="min-w-0 truncate text-sm text-slate-500 dark:text-slate-400"' in settings
    assert "grid gap-4 sm:grid-cols-2 [&>*]:min-w-0" in settings


def test_totp_merged_card_below_grid():
    """1.25.0 (settings-ux-brief.md D1): TOTP is ONE card with two
    labelled halves — the roles policy ("Who has to use it", saved
    via saveSection('totp')) and the signed-in user's own setup
    (TotpSection bare). It sits outside the form (half of it is
    per-user, not a system setting) and below the grid, full width;
    the old roles-only card that packed beside Syslog is gone, and
    the card reuses collapse id 'totp' so a stored preference for
    the old card carries over."""
    settings = (ROOT / "frontend/src/pages/Settings.tsx").read_text(encoding="utf-8")
    assert 'id="section-totp"' in settings
    assert "<h2 className=\"text-base font-semibold\">Two-factor authentication</h2>" in settings
    assert "<TotpSection bare />" in settings
    assert "Who has to use it" in settings
    assert "Your own setup" in settings
    assert "1.25.0 (D1)" in settings
    # Outside the form: the form closes before the card opens.
    assert settings.index("</form>") < settings.index('id="section-totp"')
    # The old roles-only card title is gone.
    assert "Two-factor authentication (roles)" not in settings
    # Collapse id 'totp' reused, in the collapse-all lists.
    assert "toggleSection('totp')" in settings
    assert "matchesSection('totp')" in settings
