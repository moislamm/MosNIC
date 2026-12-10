"""Settings UX (1.25.0, settings-ux-brief.md).

Frontend-only tidy-up: no backend change, no migration, no new RBAC
keys. Source-level checks that the collapse pattern, the page filter,
the merged TOTP card, the My Settings dashboard controls and the
Roles collapse are in the tree — plus the built-bundle markers
(skipped when no dist exists).

Markers asserted:
- the shared useCollapseAll hook, used by Settings (key
  mosnic.settingsCollapsed, engine rows default collapsed), My
  Settings (mosnic.mySettingsCollapsed) and Roles
  (mosnic.rolesCollapsed);
- the System Settings page filter (14 units: 13 SectionCards +
  the Engines container) with its "N of 14 sections shown" count;
- the merged single TOTP card (brief D1) with the two halves;
- the My Settings Dashboard card's per-widget display-mode
  (stats / graphical / both) and text-size (small / medium / large)
  controls, using the same field names 1.24.0 shipped in
  dashboard_layout;
- the engine first-click fix: isEngineCollapsed delegates to the
  hook's effective state, so the first click on a never-touched
  engine row expands it.
"""
from __future__ import annotations

import glob
import os
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SETTINGS_TSX = ROOT / "frontend/src/pages/Settings.tsx"
MY_SETTINGS_TSX = ROOT / "frontend/src/pages/MySettings.tsx"
ROLES_TSX = ROOT / "frontend/src/pages/Roles.tsx"
HOOK_TSX = ROOT / "frontend/src/components/useCollapseAll.ts"


def _bundle_text() -> str:
    """Concatenated built JS (all route chunks — 1.35.3 lazy
    splitting moved page code out of the index chunk), or skip
    when no dist exists."""
    files = sorted(glob.glob(str(ROOT / "frontend/dist/assets/*.js")))
    if not files:
        pytest.skip("no built frontend bundle (run npm run build first)")
    return "\n".join(Path(f).read_text(encoding="utf-8", errors="ignore")
                     for f in files)


def test_shared_collapse_hook_exists():
    """The hook lives in its own module and exports useCollapseAll
    with the collapse-all / expand-all API the three pages share."""
    assert HOOK_TSX.exists(), "useCollapseAll.ts missing"
    src = HOOK_TSX.read_text(encoding="utf-8")
    assert "useCollapseAll" in src
    assert "collapseAll" in src
    assert "expandAll" in src
    assert "defaultCollapsed" in src


def test_settings_uses_shared_hook():
    """Settings adopts the hook with its own storage key; engine
    rows default collapsed via the hook, not a local map."""
    src = SETTINGS_TSX.read_text(encoding="utf-8")
    assert "useCollapseAll(SETTINGS_COLLAPSED_KEY" in src
    assert "mosnic.settingsCollapsed" in src
    assert "defaultCollapsed: (id) => id.startsWith('engine-')" in src
    assert "collapsedSections" not in src
    assert "setCollapsedSections" not in src


def test_settings_page_filter():
    """The page filter (§5, D6) searches titles + labels, shows a
    count over 14 units, and never persists the transient state."""
    src = SETTINGS_TSX.read_text(encoding="utf-8")
    assert "pageFilter" in src
    assert "SECTION_SEARCH_TEXT" in src
    assert "FILTERABLE_IDS = [...SECTION_IDS, 'engines']" in src
    assert "matchingSectionCount" in src
    assert "sections shown" in src
    assert "matchesSection" in src
    assert "effectiveCollapsed" in src


def test_engines_container_collapsible():
    """The Engines container itself collapses (id 'engines') and
    joins the collapse-all lists."""
    src = SETTINGS_TSX.read_text(encoding="utf-8")
    assert 'id="section-engines"' in src
    assert "toggleSection('engines')" in src
    assert "matchesSection('engines')" in src


def test_merged_totp_card():
    """1.36.0: TOTP policy in the unified Authentication section;
    own-setup card below the form."""
    src = SETTINGS_TSX.read_text(encoding="utf-8")
    assert 'id="section-totp-own"' in src
    assert "<TotpSection bare />" in src
    assert "Who has to use it" not in src
    assert "Roles that require two-factor authentication" in src
    assert src.index("</form>") < src.index('id="section-totp-own"')
    assert "Two-factor authentication (roles)" not in src


def test_my_settings_dashboard_controls():
    """The My Settings Dashboard card offers per-widget display
    modes and text sizes with 1.24.0's field names/values
    (stats / graphical / both; small / medium / large)."""
    src = MY_SETTINGS_TSX.read_text(encoding="utf-8")
    assert "useCollapseAll" in src
    assert "mosnic.mySettingsCollapsed" in src
    assert "setDashboardWidgetMode" in src
    assert "setDashboardWidgetTextSize" in src
    assert "DISPLAY_MODE_LABELS" in src
    # Same field names 1.24.0 shipped in dashboard_layout.
    assert "dashLayout.display" in src
    assert "dashLayout.text_size" in src
    assert "entryModes(w)" in src
    assert "DISPLAY_MODE_LABELS[m]" in src


def test_roles_collapse():
    """Roles collapses per role via the shared hook, with a
    Collapse all / Expand all row."""
    src = ROLES_TSX.read_text(encoding="utf-8")
    assert "useCollapseAll" in src
    assert "mosnic.rolesCollapsed" in src
    assert "CollapseToggle" in src


def test_engine_first_click_fix():
    """The 1.17.13 first-click no-op is fixed: isEngineCollapsed
    delegates to the hook's effective state, so toggling a
    never-touched engine row expands it on the first click."""
    src = SETTINGS_TSX.read_text(encoding="utf-8")
    assert "return isCollapsed(id)" in src
    assert "collapsedSections[id] !== false" not in src


def test_auth_declared_before_filter_block():
    """1.25.1 regression: the page-filter block reads isAdmin /
    canPurge while the component renders (visibleFilterableIds is
    a .filter() that runs immediately). Declaring useAuth() AFTER
    it threw "Cannot access 'Cf' before initialization" and the
    whole Settings page crashed behind the error boundary — the
    browser pass caught it live on 1.25.0. The auth lines must sit
    above the filter block, declared exactly once.
    1.25.2 regression: the SAME crash, one step later — typing in
    the filter called sectionSearchText('engines'), which maps over
    ENGINE_ROWS, and that const sat ~450 lines BELOW the filter
    block ("Cannot access '$f' before initialization", found by
    the 1.25.1 browser pass — the page loaded, then crashed on the
    first keystroke). ENGINE_ROWS must sit above the filter block
    too, declared exactly once."""
    src = SETTINGS_TSX.read_text(encoding="utf-8")
    assert src.count("const { hasPermission, isAdmin } = useAuth()") == 1
    assert src.count("const canPurge = hasPermission('purge.run')") == 1
    assert src.index("const { hasPermission, isAdmin } = useAuth()") < src.index(
        "const visibleFilterableIds = FILTERABLE_IDS.filter(")
    assert src.index("const canPurge = hasPermission('purge.run')") < src.index(
        "const visibleFilterableIds = FILTERABLE_IDS.filter(")
    assert src.count("const ENGINE_ROWS") == 1
    assert src.index("const ENGINE_ROWS") < src.index(
        "const visibleFilterableIds = FILTERABLE_IDS.filter(")


def test_settings_ux_markers_in_bundle():
    """The built bundle carries the 1.25.0 markers (skipped when
    no dist exists)."""
    bundle = _bundle_text()
    assert "mosnic.settingsCollapsed" in bundle
    assert "mosnic.mySettingsCollapsed" in bundle
    assert "mosnic.rolesCollapsed" in bundle
    assert "Two-factor authentication" in bundle
