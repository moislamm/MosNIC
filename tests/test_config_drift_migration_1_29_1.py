"""Migration 0041 checkfirst regression (1.29.1).

The 1.29.0 retry failed at the migrate step: migration 0041 issued six
plain `op.create_table(...)` calls with no tolerance for existing tables, and all
six drift tables already existed live — created by the running 1.29.0
code's startup `create_all` after the attempt-2 rollback (the rollback
downgrade drops them, then the restarted backend recreates them, so
the trap persists for ANY same-version retry). Worse, four of the
migration's nine indexes ALSO collide with `create_all` auto-indexes
(`ix_config_drift_findings_severity`, `ix_config_drift_findings_created_at`,
`ix_config_credentials_name`, `ix_config_drift_runs_status` — the models'
`index=True` columns auto-create indexes under those exact names), so
a create_table-only fix would still have failed on the first
`create_index`. The fix: `if_not_exists=True` on all six `create_table` and all nine
`create_index`, and `if_exists=True` on the six `drop_table` calls
(Alembic 1.14's spelling — the old `checkfirst` kwarg is rejected by
this Alembic; it renders CREATE TABLE / INDEX IF NOT EXISTS on Postgres).

These tests pin the fix against the exact live condition, on SQLite:
1. `test_migration_0041_over_create_all_tables` — the six tables
   already exist (created via the ORM models' `create_all`, empty),
   with their auto-indexes; applying 0041 must pass, must leave the
   migration's indexes in place, must run the RBAC backfill, and the
   ORM models must then work (insert + read back).
2. `test_migration_0041_fresh_db` — fresh DB apply still works, and
   the migration-created columns match the model columns exactly
   (names, types, nullability, FKs, unique constraints), plus
   up -> down -> up.
3. `test_migration_0041_upgrade_is_idempotent` — applying upgrade
   twice over pre-existing tables passes (the live retry shape).
"""
from __future__ import annotations

import importlib.util
import json
import uuid
from pathlib import Path

from sqlalchemy import create_engine, inspect, text as sa_text
from alembic.operations import Operations
from alembic.runtime.migration import MigrationContext

from backend.app import models

ROOT = Path(__file__).resolve().parents[1]

DRIFT_MODELS = (
    models.DeviceConfig, models.ConfigBaseline, models.ConfigDriftFinding,
    models.ConfigCredential, models.ConfigDriftRun, models.ConfigDriftAssignment,
)
DRIFT_TABLES = {m.__tablename__ for m in DRIFT_MODELS}
MIGRATION_INDEXES = {
    "ix_device_configs_device_collected", "ix_device_configs_hash",
    "ix_config_baselines_device_type", "ix_config_drift_findings_device_status",
    "ix_config_drift_findings_severity", "ix_config_drift_findings_created_at",
    "ix_config_credentials_name", "ix_config_drift_runs_status",
    "ix_config_drift_assignments_device",
}
# The four migration indexes create_all already creates from the
# models' index=True columns (same names) — the second half of the trap.
COLLIDING_INDEXES = {
    "ix_config_drift_findings_severity", "ix_config_drift_findings_created_at",
    "ix_config_credentials_name", "ix_config_drift_runs_status",
}


def _load_migration():
    path = ROOT / "backend" / "alembic" / "versions" / "0041_config_drift_1_29.py"
    spec = importlib.util.spec_from_file_location("mig_0041_config_drift_1_29", str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _stub_schema(engine):
    with engine.begin() as conn:
        conn.execute(sa_text(
            "CREATE TABLE roles (id CHAR(32) PRIMARY KEY, name VARCHAR(100), "
            "permissions JSON)"))
        conn.execute(sa_text(
            "CREATE TABLE users (id CHAR(32) PRIMARY KEY)"))
        conn.execute(sa_text(
            "CREATE TABLE devices (id CHAR(32) PRIMARY KEY)"))
        conn.execute(sa_text(
            "INSERT INTO roles (id, name, permissions) VALUES "
            "('11111111111111111111111111111111', 'junior', '[]'),"
            "('22222222222222222222222222222222', 'senior', '[]'),"
            "('33333333333333333333333333333333', 'manager', '[]'),"
            "('44444444444444444444444444444444', 'superadmin', '[]'),"
            "('55555555555555555555555555555555', 'custom-ops', '[\"scans.view\"]')"))


def _run(engine, mod, direction):
    with engine.connect() as conn:
        ctx = MigrationContext.configure(conn)
        with ctx.begin_transaction(_per_migration=True):
            with Operations.context(ctx):
                getattr(mod, direction)()


def _role_perms(engine):
    with engine.connect() as conn:
        return {r[0]: json.loads(r[1]) for r in conn.execute(
            sa_text("SELECT name, permissions FROM roles"))}


def _assert_backfill(engine):
    perms = _role_perms(engine)
    assert perms["junior"] == ["config_drift.view"]
    assert perms["senior"] == ["config_drift.view", "config_drift.run",
                               "config_drift.cancel", "config_drift.import",
                               "config_drift.export", "config_drift.archive"]
    assert perms["manager"] == ["config_drift.view", "config_drift.run",
                                "config_drift.cancel", "config_drift.import",
                                "config_drift.export", "config_drift.archive",
                                "config.approve"]
    assert perms["superadmin"] == [
        "config_drift.view", "config_drift.run", "config_drift.cancel",
        "config_drift.import", "config_drift.export", "config_drift.archive",
        "config_drift.delete", "config.approve"]
    assert perms["custom-ops"] == ["scans.view"]  # custom roles untouched


def _assert_migration_indexes(engine):
    insp = inspect(engine)
    present = set()
    for table in DRIFT_TABLES:
        present |= {ix["name"] for ix in insp.get_indexes(table)}
    assert MIGRATION_INDEXES <= present, (
        f"missing migration indexes: {sorted(MIGRATION_INDEXES - present)}")


def _assert_models_work(engine):
    """Exercise the ORM models against the post-migration schema."""
    from sqlalchemy.orm import Session
    device_id = uuid.uuid4()
    with engine.begin() as conn:
        conn.execute(sa_text("INSERT INTO devices (id) VALUES (:id)"),
                     {"id": device_id.hex})
    with Session(engine) as s:
        cfg = models.DeviceConfig(device_id=device_id, collector_family="opnsense",
                                  config_hash="a" * 64)
        s.add(cfg)
        s.flush()
        finding = models.ConfigDriftFinding(
            device_id=device_id, device_config_id=cfg.id, severity="high",
            change_summary="test drift", status="open")
        s.add(finding)
        baseline = models.ConfigBaseline(device_id=device_id, baseline_type="golden",
                                         baseline_hash="b" * 64)
        s.add(baseline)
        s.commit()
        assert s.query(models.DeviceConfig).count() == 1
        assert s.query(models.ConfigDriftFinding).filter_by(severity="high").count() == 1
        assert s.query(models.ConfigBaseline).filter_by(baseline_type="golden").count() == 1


def test_migration_0041_over_create_all_tables():
    """THE live condition: six empty drift tables already exist via
    create_all (with auto-indexes, incl. the four colliding names).
    0041 must apply cleanly over them."""
    mod = _load_migration()
    assert mod.revision == "0041" and mod.down_revision == "0040"
    engine = create_engine("sqlite://")
    _stub_schema(engine)
    # Exact live seed: the running code's startup create_all.
    for cls in DRIFT_MODELS:
        cls.__table__.create(engine)
    insp = inspect(engine)
    assert DRIFT_TABLES <= set(insp.get_table_names())
    assert all(insp.get_table_names() and
               engine.connect().execute(
                   sa_text(f"SELECT COUNT(*) FROM {t}")).scalar() == 0
               for t in DRIFT_TABLES)
    auto = {ix["name"] for t in DRIFT_TABLES
            for ix in insp.get_indexes(t)}
    assert COLLIDING_INDEXES <= auto  # the trap is really armed

    _run(engine, mod, "upgrade")

    assert DRIFT_TABLES <= set(inspect(engine).get_table_names())
    _assert_migration_indexes(engine)
    _assert_backfill(engine)
    _assert_models_work(engine)


def test_migration_0041_upgrade_is_idempotent():
    """Applying upgrade twice over pre-existing tables passes — the
    shape a same-version retry takes after a rollback + restart."""
    mod = _load_migration()
    engine = create_engine("sqlite://")
    _stub_schema(engine)
    for cls in DRIFT_MODELS:
        cls.__table__.create(engine)
    _run(engine, mod, "upgrade")
    _run(engine, mod, "upgrade")  # second apply: everything pre-exists
    assert DRIFT_TABLES <= set(inspect(engine).get_table_names())
    _assert_migration_indexes(engine)
    _assert_backfill(engine)
    _assert_models_work(engine)


def test_migration_0041_fresh_db_and_column_parity():
    """Fresh-DB apply still works, the migration's columns match the
    models exactly, and up -> down -> up round-trips."""
    mod = _load_migration()
    engine = create_engine("sqlite://")
    _stub_schema(engine)
    _run(engine, mod, "upgrade")
    assert DRIFT_TABLES <= set(inspect(engine).get_table_names())
    _assert_migration_indexes(engine)
    _assert_backfill(engine)

    # Column parity: migration-created tables vs the ORM models.
    insp = inspect(engine)
    for cls in DRIFT_MODELS:
        table = cls.__tablename__
        mig_cols = {c["name"]: c for c in insp.get_columns(table)}
        model_cols = {c.name: c for c in cls.__table__.columns}
        assert set(mig_cols) == set(model_cols), (
            f"{table}: migration columns {sorted(mig_cols)} != "
            f"model columns {sorted(model_cols)}")
        for name, mcol in model_cols.items():
            got = mig_cols[name]
            # Compare the type as the dialect stores it: the model's
            # UUID type is emitted as CHAR(32) on SQLite, which is
            # what reflection reports for the migration's sa.Uuid().
            model_type = str(mcol.type)
            if engine.dialect.name == "sqlite":
                model_type = model_type.replace("UUID", "CHAR(32)")
            assert str(got["type"]) == model_type, (
                f"{table}.{name}: migration type {got['type']} != "
                f"model type {model_type}")
            assert got["nullable"] == mcol.nullable, (
                f"{table}.{name}: migration nullable {got['nullable']} != "
                f"model nullable {mcol.nullable}")
        mig_fks = {(tuple(fk["constrained_columns"]), fk["referred_table"])
                   for fk in insp.get_foreign_keys(table)}
        model_fks = {(tuple(fk.parent.name for fk in c.foreign_keys),
                      list(c.foreign_keys)[0].column.table.name)
                     for c in cls.__table__.columns if c.foreign_keys}
        assert mig_fks == model_fks, (
            f"{table}: migration FKs {mig_fks} != model FKs {model_fks}")
        mig_uq = {tuple(sorted(u["column_names"]))
                  for u in insp.get_unique_constraints(table)}
        # Table-level UniqueConstraints plus column-level unique=True
        # flags (which render as UNIQUE in DDL but live on the Column,
        # not in __table__.constraints).
        model_uq = {tuple(sorted(c.name for c in con.columns))
                    for con in cls.__table__.constraints
                    if isinstance(con, __import__("sqlalchemy").UniqueConstraint)}
        model_uq |= {(c.name,) for c in cls.__table__.columns if c.unique}
        assert mig_uq == model_uq, (
            f"{table}: migration unique {mig_uq} != model unique {model_uq}")
    _assert_models_work(engine)

    _run(engine, mod, "downgrade")
    assert not (DRIFT_TABLES & set(inspect(engine).get_table_names()))
    perms = _role_perms(engine)
    assert all("config_drift" not in p and "config.approve" not in p
               for p in perms.values())
    _run(engine, mod, "upgrade")
    assert DRIFT_TABLES <= set(inspect(engine).get_table_names())
    _assert_backfill(engine)
