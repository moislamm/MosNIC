"""1.30.3 — backfill the Default executive template (Mo 2026-12-05
~16:10: backfill it with a migration).

The live Default branding template row pins its executive section
list to ["recommendations", "summary"], so a default executive
report renders Summary + Recommendations only — even though the
1.30.1 D7 roll-up code works (proven with explicit sections in
1.30.2). The template wins over the built-in defaults:
services/reports.py `_effective_sections` returns the branding
list verbatim when the template names one (it REPLACES, never
merges), and `_resolve_sections` then filters that list to the
executive-allowed set — so the fix is to put the missing sections
in the template's list, not to change the code.

Revision ID: 0045
Revises: 0044 (single head)

What it does — Default row only, executive list only, append-only:

* Reads the Default row of `report_branding_templates` (the row
  with is_default true, falling back to name 'Default' — the two
  agree on every real install; 0037 seeds both). No-op if there
  is no Default row yet (a fresh DB gets the row from
  ensure_default_template instead).
* Appends, in built-in `_EXEC_SECTIONS` order, every section of
  ["risks", "changes", "log_ingest", "config_drift_summary",
  "patch_summary", "flow_summary"] that is absent — "risks" and
  "changes" are included because the template REPLACES the
  built-ins, so without them a default executive report would
  still lack the Risks and Changes blocks the built-in defaults
  carry. Existing entries keep their order and position; nothing
  is deleted, reordered or added to any other report type, and
  no other template row is touched.
* Mirrors the same JSON into the `branding_sections` settings
  key — the key is the Default row's mirror (0037 §3 D4: the API
  writes both on every Default edit), and ensure_default_template
  would recreate a missing Default row from it, so leaving the
  mirror stale would resurrect the old list. Same append-only
  rule; the key is created if absent.
* A corrupt sections value (invalid JSON, or an executive entry
  that is not a list) is treated as an empty mapping / empty list
  rather than failing the migration — the 0037 seed convention.

Final Default executive list on the live row:
["recommendations", "summary", "risks", "changes", "log_ingest",
 "config_drift_summary", "patch_summary", "flow_summary"].

Idempotent: a second upgrade appends nothing (every section is
already present) and writes nothing.

Downgrade: strips the six appended sections back out of the
Default executive list (and the mirror), restoring the previous
list. It removes by name, so a section a user added by hand after
the upgrade with one of those six names would also be removed —
documented here, not hidden.
"""
revision = "0045"
down_revision = "0044"

import json
from datetime import datetime

import sqlalchemy as sa
from alembic import op
from sqlalchemy import text

# Built-in executive order (services/reports.py _EXEC_SECTIONS):
# "summary" and "recommendations" are the two the live Default row
# already carries, so only the other six are appended here.
APPEND_SECTIONS = ["risks", "changes", "log_ingest",
                   "config_drift_summary", "patch_summary", "flow_summary"]
SETTINGS_KEY = "branding_sections"


def _parse_sections(raw):
    """Sections JSON text -> dict; corrupt or non-dict -> {}."""
    try:
        parsed = json.loads(raw or "{}")
    except ValueError:
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _append_missing(sections):
    """Append the six sections to the executive list, preserving
    existing entries and order. Returns (new_sections, changed)."""
    current = sections.get("executive")
    if not isinstance(current, list):
        current = []
    missing = [s for s in APPEND_SECTIONS if s not in current]
    if not missing:
        return sections, False
    updated = dict(sections)
    updated["executive"] = list(current) + missing
    return updated, True


def _strip_appended(sections):
    """Inverse of _append_missing: drop the six sections from the
    executive list, preserving everything else. Returns
    (new_sections, changed)."""
    current = sections.get("executive")
    if not isinstance(current, list):
        return sections, False
    kept = [s for s in current if s not in APPEND_SECTIONS]
    if kept == current:
        return sections, False
    updated = dict(sections)
    updated["executive"] = kept
    return updated, True


def _default_row(bind):
    """The Default template row (id, sections), or None."""
    rows = list(bind.execute(text(
        "SELECT id, name, is_default, sections "
        "FROM report_branding_templates")).fetchall())
    for row in rows:
        if row.is_default:
            return row
    for row in rows:
        if row.name == "Default":
            return row
    return None


def _mirror_sections(bind):
    """The branding_sections settings value as a dict, or None if
    the settings table / key does not exist."""
    try:
        row = bind.execute(text(
            "SELECT value FROM settings WHERE key = :key"),
            {"key": SETTINGS_KEY}).fetchone()
    except Exception:
        return None
    if row is None:
        return {}
    return _parse_sections(row.value)


def upgrade():
    bind = op.get_bind()
    insp = sa.inspect(bind)
    if "report_branding_templates" not in insp.get_table_names():
        return
    row = _default_row(bind)
    if row is None:
        return
    sections = _parse_sections(row.sections)
    updated, changed = _append_missing(sections)
    if not changed:
        return
    now = datetime.utcnow()
    bind.execute(text(
        "UPDATE report_branding_templates SET sections = :sections, "
        "updated_at = :now WHERE id = :id"),
        {"sections": json.dumps(updated, sort_keys=True),
         "now": now, "id": str(row.id)})
    # Mirror: the branding_sections settings key is the Default
    # row's mirror (0037) — keep it in step, same append-only rule.
    if "settings" in insp.get_table_names():
        mirror = _mirror_sections(bind)
        if mirror is not None:
            m_updated, m_changed = _append_missing(mirror)
            if m_changed:
                existing = bind.execute(text(
                    "SELECT value FROM settings WHERE key = :key"),
                    {"key": SETTINGS_KEY}).fetchone()
                if existing is None:
                    bind.execute(text(
                        "INSERT INTO settings (key, value) "
                        "VALUES (:key, :value)"),
                        {"key": SETTINGS_KEY,
                         "value": json.dumps(m_updated, sort_keys=True)})
                else:
                    bind.execute(text(
                        "UPDATE settings SET value = :value "
                        "WHERE key = :key"),
                        {"key": SETTINGS_KEY,
                         "value": json.dumps(m_updated, sort_keys=True)})


def downgrade():
    bind = op.get_bind()
    insp = sa.inspect(bind)
    if "report_branding_templates" not in insp.get_table_names():
        return
    row = _default_row(bind)
    if row is None:
        return
    sections = _parse_sections(row.sections)
    updated, changed = _strip_appended(sections)
    if not changed:
        return
    now = datetime.utcnow()
    bind.execute(text(
        "UPDATE report_branding_templates SET sections = :sections, "
        "updated_at = :now WHERE id = :id"),
        {"sections": json.dumps(updated, sort_keys=True),
         "now": now, "id": str(row.id)})
    if "settings" in insp.get_table_names():
        mirror = _mirror_sections(bind)
        if mirror is not None:
            m_updated, m_changed = _strip_appended(mirror)
            if m_changed:
                bind.execute(text(
                    "UPDATE settings SET value = :value WHERE key = :key"),
                    {"key": SETTINGS_KEY,
                     "value": json.dumps(m_updated, sort_keys=True)})
