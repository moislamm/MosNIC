"""Migration 0045 regression (1.30.3 — Mo 2026-12-05 ~16:10:
backfill the Default executive template with a migration).

Seeds the pre-1.30.3 live state and applies 0045:
1. `test_migration_0045_upgrade_backfills_default_executive` —
   the Default row's executive list gains the six missing
   sections (risks, changes, log_ingest, config_drift_summary,
   patch_summary, flow_summary) appended after the existing
   ["recommendations", "summary"], in built-in order; every other
   report type in the same row is untouched; a non-default
   template row is untouched; the branding_sections settings
   mirror is updated identically.
2. `test_migration_0045_upgrade_is_idempotent` — applying
   upgrade twice passes and leaves the state unchanged.
3. `test_migration_0045_upgrade_no_default_is_noop` — with no
   Default row (and no mirror key) the upgrade passes and
   changes nothing.
4. `test_migration_0045_downgrade_restores_previous_list` —
   downgrade strips the six appended sections back out of the
   Default executive list and the mirror, and up again restores
   the upgraded state.
"""
from __future__ import annotations

import importlib.util
import json
import uuid
from pathlib import Path

from sqlalchemy import create_engine, text as sa_text
from alembic.operations import Operations
from alembic.runtime.migration import MigrationContext

ROOT = Path(__file__).resolve().parents[1]

PRE_SECTIONS = {"executive": ["recommendations", "summary"],
                "inventory": ["summary", "devices"]}
POST_EXECUTIVE = ["recommendations", "summary", "risks", "changes",
                  "log_ingest", "config_drift_summary", "patch_summary",
                  "flow_summary"]
DEFAULT_ID = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
OTHER_ID = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"


def _load_migration():
    path = ROOT / "backend" / "alembic" / "versions" / (
        "0045_default_executive_rollup_1_30.py")
    spec = importlib.util.spec_from_file_location(
        "mig_0045_exec_rollup", str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _stub_schema(engine, with_default=True):
    with engine.begin() as conn:
        conn.execute(sa_text(
            "CREATE TABLE report_branding_templates ("
            "id VARCHAR(36) PRIMARY KEY, name VARCHAR(100), "
            "sections TEXT, is_default BOOLEAN, "
            "updated_at DATETIME)"))
        conn.execute(sa_text(
            "CREATE TABLE settings (key VARCHAR(100) PRIMARY KEY, "
            "value TEXT)"))
        if with_default:
            # Pre-1.30.3 live state: the Default pins executive to
            # recommendations + summary only; inventory has its own
            # list that must survive; the mirror key holds the same
            # JSON. A second, non-default template must be untouched.
            conn.execute(sa_text(
                "INSERT INTO report_branding_templates "
                "(id, name, sections, is_default, updated_at) VALUES "
                "(:id, 'Default', :sections, 1, '2026-12-05 12:00:00')"),
                {"id": DEFAULT_ID,
                 "sections": json.dumps(PRE_SECTIONS, sort_keys=True)})
            conn.execute(sa_text(
                "INSERT INTO report_branding_templates "
                "(id, name, sections, is_default, updated_at) VALUES "
                "(:id, 'Dark', :sections, 0, '2026-12-05 12:00:00')"),
                {"id": OTHER_ID,
                 "sections": json.dumps(
                     {"executive": ["summary"]}, sort_keys=True)})
            conn.execute(sa_text(
                "INSERT INTO settings (key, value) VALUES "
                "('branding_sections', :value)"),
                {"value": json.dumps(PRE_SECTIONS, sort_keys=True)})


def _run(engine, mod, direction):
    with engine.connect() as conn:
        ctx = MigrationContext.configure(conn)
        with ctx.begin_transaction(_per_migration=True):
            with Operations.context(ctx):
                getattr(mod, direction)()


def _templates(engine):
    with engine.connect() as conn:
        rows = conn.execute(sa_text(
            "SELECT id, sections FROM report_branding_templates")
        ).fetchall()
    return {r[0]: json.loads(r[1]) for r in rows}


def _mirror(engine):
    with engine.connect() as conn:
        row = conn.execute(sa_text(
            "SELECT value FROM settings WHERE key = 'branding_sections'")
        ).fetchone()
    return json.loads(row[0]) if row else None


def _engine_and_migration(with_default=True):
    engine = create_engine("sqlite://")
    _stub_schema(engine, with_default=with_default)
    mod = _load_migration()
    assert mod.revision == "0045" and mod.down_revision == "0044"
    return engine, mod


def test_migration_0045_upgrade_backfills_default_executive():
    engine, mod = _engine_and_migration()
    _run(engine, mod, "upgrade")
    rows = _templates(engine)
    # The Default executive list is the full built-in set, existing
    # entries first in their original order.
    assert rows[DEFAULT_ID]["executive"] == POST_EXECUTIVE
    # Every other report type in the same row is untouched.
    assert rows[DEFAULT_ID]["inventory"] == ["summary", "devices"]
    # No other template row is touched.
    assert rows[OTHER_ID] == {"executive": ["summary"]}
    # The settings mirror matches the row.
    assert _mirror(engine) == rows[DEFAULT_ID]


def test_migration_0045_upgrade_is_idempotent():
    engine, mod = _engine_and_migration()
    _run(engine, mod, "upgrade")
    first_rows = _templates(engine)
    first_mirror = _mirror(engine)
    _run(engine, mod, "upgrade")
    assert _templates(engine) == first_rows
    assert _mirror(engine) == first_mirror


def test_migration_0045_upgrade_no_default_is_noop():
    engine, mod = _engine_and_migration(with_default=False)
    _run(engine, mod, "upgrade")
    assert _templates(engine) == {}
    assert _mirror(engine) is None


def test_migration_0045_downgrade_restores_previous_list():
    engine, mod = _engine_and_migration()
    _run(engine, mod, "upgrade")
    assert _templates(engine)[DEFAULT_ID]["executive"] == POST_EXECUTIVE
    _run(engine, mod, "downgrade")
    rows = _templates(engine)
    assert rows[DEFAULT_ID]["executive"] == ["recommendations", "summary"]
    assert rows[DEFAULT_ID]["inventory"] == ["summary", "devices"]
    assert rows[OTHER_ID] == {"executive": ["summary"]}
    assert _mirror(engine)["executive"] == ["recommendations", "summary"]
    # And up again restores the upgraded state.
    _run(engine, mod, "upgrade")
    assert _templates(engine)[DEFAULT_ID]["executive"] == POST_EXECUTIVE
    assert _mirror(engine)["executive"] == POST_EXECUTIVE
