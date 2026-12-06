"""Migration 0043 regression (1.30.1 audit follow-up D3 + D5).

Seeds the pre-1.30.1 state and applies 0043:
1. `test_migration_0043_upgrade_removes_host_keys_and_per_source_cap`
   — the `ssh_accepted_host_keys` settings row is gone; the
   `syslog_ingest_per_source_rate_cap` row is RENAMED (not deleted)
   to `syslog_ingest_global_rate_cap` with its value preserved, so
   the enforced global cap keeps working; the `rate_cap_override`
   column on `syslog_sources` is gone; every other setting row is
   untouched.
2. `test_migration_0043_upgrade_is_idempotent` — applying upgrade
   twice passes and leaves the state unchanged.
3. `test_migration_0043_downgrade_restores_both` — downgrade
   re-inserts `ssh_accepted_host_keys` with the default empty value,
   renames the cap key back (value preserved), and re-adds
   `rate_cap_override` nullable; up again restores the upgraded
   state.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path

from sqlalchemy import create_engine, inspect, text as sa_text
from alembic.operations import Operations
from alembic.runtime.migration import MigrationContext

ROOT = Path(__file__).resolve().parents[1]


def _load_migration():
    path = ROOT / "backend" / "alembic" / "versions" / (
        "0043_remove_ssh_host_keys_and_per_source_rate_cap_1_30.py")
    spec = importlib.util.spec_from_file_location(
        "mig_0043_d3d5", str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _stub_schema(engine):
    with engine.begin() as conn:
        conn.execute(sa_text(
            "CREATE TABLE settings (key VARCHAR(100) PRIMARY KEY, "
            "value TEXT)"))
        conn.execute(sa_text(
            "CREATE TABLE syslog_sources (id VARCHAR(36) PRIMARY KEY, "
            "name VARCHAR(255), rate_cap_override INTEGER)"))
        # Pre-1.30.1 live state: a populated host-keys row (the
        # verified live row held fingerprints), a NON-default cap
        # value (2500 — the rename must preserve it, not reset it
        # to the 5000 default), and an unrelated row that must
        # survive untouched.
        conn.execute(sa_text(
            "INSERT INTO settings (key, value) VALUES "
            "('ssh_accepted_host_keys', "
            "'{\"192.168.1.23\": \"SHA256:abc\"}')"))
        conn.execute(sa_text(
            "INSERT INTO settings (key, value) VALUES "
            "('syslog_ingest_per_source_rate_cap', '2500')"))
        conn.execute(sa_text(
            "INSERT INTO settings (key, value) VALUES "
            "('syslog_ingest_enabled', 'true')"))
        conn.execute(sa_text(
            "INSERT INTO syslog_sources (id, name, rate_cap_override) "
            "VALUES ('11111111-1111-1111-1111-111111111111', "
            "'opnsense-fw', 100)"))


def _run(engine, mod, direction):
    with engine.connect() as conn:
        ctx = MigrationContext.configure(conn)
        with ctx.begin_transaction(_per_migration=True):
            with Operations.context(ctx):
                getattr(mod, direction)()


def _settings(engine):
    with engine.connect() as conn:
        return dict(conn.execute(
            sa_text("SELECT key, value FROM settings")).fetchall())


def _source_columns(engine):
    return [c["name"] for c in inspect(engine).get_columns("syslog_sources")]


def _engine_and_migration():
    engine = create_engine("sqlite://")
    _stub_schema(engine)
    mod = _load_migration()
    assert mod.revision == "0043" and mod.down_revision == "0042"
    return engine, mod


def test_migration_0043_upgrade_removes_host_keys_and_per_source_cap():
    engine, mod = _engine_and_migration()
    _run(engine, mod, "upgrade")
    rows = _settings(engine)
    # D3: the host-keys row is gone.
    assert "ssh_accepted_host_keys" not in rows
    # D5: the cap setting is RENAMED, value preserved — the global
    # cap stays enforced with Mo's configured value, not the 5000
    # default. The old per-source name is gone.
    assert "syslog_ingest_per_source_rate_cap" not in rows
    assert rows.get("syslog_ingest_global_rate_cap") == "2500"
    # Unrelated rows untouched.
    assert rows.get("syslog_ingest_enabled") == "true"
    # D5: the per-source override column is gone.
    assert "rate_cap_override" not in _source_columns(engine)
    assert "name" in _source_columns(engine)


def test_migration_0043_upgrade_is_idempotent():
    engine, mod = _engine_and_migration()
    _run(engine, mod, "upgrade")
    first_rows = _settings(engine)
    first_cols = _source_columns(engine)
    _run(engine, mod, "upgrade")
    assert _settings(engine) == first_rows
    assert _source_columns(engine) == first_cols


def test_migration_0043_downgrade_restores_both():
    engine, mod = _engine_and_migration()
    _run(engine, mod, "upgrade")
    _run(engine, mod, "downgrade")
    rows = _settings(engine)
    # D3: the host-keys row is back with the default empty value.
    assert rows.get("ssh_accepted_host_keys") == ""
    # D5: the cap key is renamed back, value preserved.
    assert rows.get("syslog_ingest_per_source_rate_cap") == "2500"
    assert "syslog_ingest_global_rate_cap" not in rows
    # D5: the override column is back, nullable.
    cols = _source_columns(engine)
    assert "rate_cap_override" in cols
    with engine.connect() as conn:
        nullable = [c for c in inspect(engine).get_columns("syslog_sources")
                    if c["name"] == "rate_cap_override"][0]["nullable"]
    assert nullable is True
    # And up again restores the upgraded state.
    _run(engine, mod, "upgrade")
    rows = _settings(engine)
    assert "ssh_accepted_host_keys" not in rows
    assert rows.get("syslog_ingest_global_rate_cap") == "2500"
    assert "rate_cap_override" not in _source_columns(engine)
