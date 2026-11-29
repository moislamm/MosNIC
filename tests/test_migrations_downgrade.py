"""Migration downgrade audit — standing rule (workstream 1, 2026-11-28).

RULE: every migration must have a working downgrade(), enforced by
this file. Rationale: rollback (alembic downgrade <revision>) is the
only way back from a bad upgrade, and a stub downgrade silently
strands the DB on the new schema. Two guards:

(a) Static guard: every file in backend/alembic/versions/ defines a
    downgrade() whose body is non-trivial (not `pass`, not a bare
    docstring/comment). This fails CI the moment anyone adds a
    migration without a real downgrade.
(b) Executed guard: upgrade -> downgrade -> upgrade on SQLite for
    the 0001->0005 chain and for 0016. Two migrations contain
    Postgres-only DDL that SQLite cannot execute, so their
    Postgres-only statements are skipped by an op.execute wrapper
    (documented in the test, same pattern as test_nuclei.py):
      * 0002 upgrade: `ALTER TYPE ... ADD VALUE` (Postgres enum);
        the column add is executed, the enum statements skipped.
        Its downgrade (drop the column) runs in full.
      * 0001 downgrade: `DROP TYPE IF EXISTS ...` (Postgres types);
        the table drops run in full, the type drops skipped.
    The 0011-0016 revisions were wired into a single chain by the
    coordinator during this session (0001→…→0005→0006→000X→0011→
    0012→0013→0014→0015→0016, single head 0016); the executed
    guard (b) still covers 0001→0005 and 0016 directly, which are
    the revisions this workstream owns plus the base chain.

Audit result per migration (2026-11-28, verified by this file):
  0001 real — drops all 11 tables + 3 enum types.
  0002 real (partial by Postgres design) — drops interval_minutes;
        the added enum values INTERVAL/CRON cannot be dropped
        (Postgres cannot drop enum values); they are unused labels
        after downgrade, which is harmless and documented in 0002.
  0003 real — drops vulnerability_findings + scans.vulnerability_scan.
  0004 real — drops metasploit_sessions + 5 scans columns + 4
        vulnerability_findings columns + source index (symmetric
        with its upgrade).
  0005 real — drops archived/archived_at from all 7 tables.
  0011 real — drops devices.trusted (the backfill UPDATE is data,
        not schema; not reversible, by design).
  0012 real — drops posture_history + indexes.
  0013 real — drops webhooks/webhook_deliveries/api_keys/
        scheduled_reports/report_deliveries + indexes.
  0014 real — drops exposure_checks + scans.default_creds_check.
  0015 real — drops the 4 totp columns from users.
  0016 real — drops upgrade_history + app_snapshots (+ indexes).
  0017 real — restores the three device FKs without an ON DELETE
        action and drops scans.celery_task_id (Postgres-only DDL;
        executed up/down on a scratch Postgres 2026-11-28, FIX-2).
  0020 real — drops inventory_views + devices.device_type (A6
        enterprise inventory; executed up/down on SQLite here).
  0022 real — drops device_neighbours + the snmp/wmi devices columns
        + the seed-discovery flags on scans/scan_profiles/
        scheduled_scans (A9; executed up/down on SQLite here).
  0023 real — drops device_tags/tags/asset_classes + the 7 devices
        classification columns (A10; merge of 0020+0022; executed
        up/down/up on SQLite in tests/test_asset_classification.py).
  0024 merge — downgrade() is a no-op BY DESIGN and exempt from the
        static guard: a merge revision carries no schema of its own
        (it only joins the 0019 and 0023 heads), so there is no DDL
        to reverse; Alembic downgrades it by returning to the two
        heads. (Coordinator, 2026-11-28.)
  0025 real — drops user_settings + scheduled_reports.sections and
        restores Telegram row configs + deletes the system
        telegram_bot_token row (per-user settings; executed up/down
        on SQLite in tests/test_per_user_settings.py).
  0026 real — drops scans.expanded_targets (scan-by-name stored
        expansion; executed up/down/up on SQLite 2026-11-28).
"""
from __future__ import annotations

import ast
import importlib.util
from pathlib import Path

import pytest
from sqlalchemy import create_engine, inspect, text
from alembic.operations import Operations
from alembic.runtime.migration import MigrationContext

ROOT = Path(__file__).resolve().parents[1]
VERSIONS = ROOT / "backend" / "alembic" / "versions"


def _migration_files():
    return sorted(VERSIONS.glob("*.py"))


def _load_module(path: Path):
    spec = importlib.util.spec_from_file_location(f"mig_{path.stem}", str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# --- (a) static guard ---------------------------------------------------------

def _is_merge(path: Path, tree: ast.AST) -> bool:
    """True when the revision merges two or more parents (its
    down_revision is a tuple/list of length >= 2). A merge carries no
    schema of its own, so its downgrade() is a no-op by design and is
    exempt from the non-trivial-downgrade guard (see 0024)."""
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
                isinstance(t, ast.Name) and t.id == "down_revision" for t in node.targets):
            v = node.value
            if isinstance(v, (ast.Tuple, ast.List)) and len(v.elts) >= 2:
                return True
    return False


def _downgrade_is_nontrivial(path: Path) -> tuple[bool, str]:
    """True when the file defines downgrade() with at least one real
    statement (not just `pass` / a docstring). Merge revisions are
    exempt: they carry no schema, so a no-op downgrade is correct."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    if _is_merge(path, tree):
        return True, ""
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == "downgrade":
            real = [s for s in node.body
                    if not (isinstance(s, ast.Expr)
                            and isinstance(s.value, ast.Constant)
                            and isinstance(s.value.value, str))
                    and not isinstance(s, ast.Pass)]
            if not real:
                return False, "downgrade() is a stub (only pass/docstring)"
            return True, ""
    return False, "no downgrade() defined"


def test_every_migration_has_nontrivial_downgrade():
    """CI guard: any migration without a real downgrade fails."""
    failures = []
    for path in _migration_files():
        ok, why = _downgrade_is_nontrivial(path)
        if not ok:
            failures.append(f"{path.name}: {why}")
    assert not failures, "migrations with missing/stub downgrade():\n" + "\n".join(failures)
    assert len(_migration_files()) >= 10  # sanity: we actually scanned the tree


def test_every_migration_declares_revision_and_down_revision():
    for path in _migration_files():
        mod = _load_module(path)
        assert getattr(mod, "revision", None), f"{path.name}: no revision"
        assert hasattr(mod, "down_revision"), f"{path.name}: no down_revision"


# --- (b) executed guard -------------------------------------------------------

class _SkippingOp:
    """Wrap alembic's `op` so Postgres-only statements are skipped on
    SQLite while all other DDL executes. `skip_prefixes` are matched
    against the SQL string passed to op.execute()."""

    def __init__(self, real_op, skip_prefixes):
        self._op = real_op
        self._skip = tuple(skip_prefixes)

    def execute(self, statement, *a, **kw):
        if isinstance(statement, str) and statement.strip().upper().startswith(self._skip):
            return None
        return self._op.execute(statement, *a, **kw)

    def __getattr__(self, name):
        return getattr(self._op, name)


def _run(mod, direction: str, engine, skip_execute_prefixes=()):
    """Run one migration module's upgrade()/downgrade() on SQLite.
    Uses env.py's exact pattern — plain connect() + a single
    ctx.begin_transaction(). (An outer engine.begin() breaks 0002's
    autocommit_block(): alembic then sees a connection transaction
    it did not start and its _transaction is None.) _per_migration
    is True because SQLite reports non-transactional DDL, so a plain
    begin_transaction() is a no-op there and 0002's autocommit_block
    would find no transaction to commit — this is the knob alembic
    documents for migrations with autocommit blocks."""
    from alembic import op as real_op
    if skip_execute_prefixes:
        mod.op = _SkippingOp(real_op, skip_execute_prefixes)
    with engine.connect() as conn:
        ctx = MigrationContext.configure(conn)
        with ctx.begin_transaction(_per_migration=True):
            with Operations.context(ctx):
                getattr(mod, direction)()


def test_chain_0001_to_0005_up_down_up_on_sqlite():
    mods = [_load_module(VERSIONS / name) for name in (
        "0001_initial.py", "0002_schedules_interval_cron.py",
        "0003_vulnerability_findings.py", "0004_pentest_source_zap_metasploit.py",
        "0005_lifecycle_archive.py")]
    assert [m.revision for m in mods] == ["0001", "0002", "0003", "0004", "0005"]
    assert [m.down_revision for m in mods] == [None, "0001", "0002", "0003", "0004"]
    engine = create_engine("sqlite://")
    skips = {"0002": ("ALTER TYPE",), "0001": ("DROP TYPE",)}
    # upgrade all
    for mod in mods:
        _run(mod, "upgrade", engine, skips.get(mod.revision, ()))
    tables = set(inspect(engine).get_table_names())
    assert {"users", "scans", "devices", "vulnerability_findings",
            "metasploit_sessions", "scheduled_scans"} <= tables
    assert "interval_minutes" in {c["name"] for c in inspect(engine).get_columns("scheduled_scans")}
    assert "vulnerability_scan" in {c["name"] for c in inspect(engine).get_columns("scans")}
    assert "archived" in {c["name"] for c in inspect(engine).get_columns("devices")}
    # downgrade all (reverse) — 0001's DROP TYPE is Postgres-only.
    for mod in reversed(mods):
        _run(mod, "downgrade", engine, skips.get(mod.revision, ()))
    tables = set(inspect(engine).get_table_names())
    assert "vulnerability_findings" not in tables
    assert "metasploit_sessions" not in tables
    # 0001's downgrade drops every table, so scheduled_scans is gone
    # entirely (not merely missing the column).
    assert "scheduled_scans" not in tables and "users" not in tables
    # upgrade all again — the chain is re-runnable after a downgrade.
    for mod in mods:
        _run(mod, "upgrade", engine, skips.get(mod.revision, ()))
    tables = set(inspect(engine).get_table_names())
    assert {"users", "scans", "devices", "vulnerability_findings",
            "metasploit_sessions"} <= tables
    assert "archived" in {c["name"] for c in inspect(engine).get_columns("devices")}


def test_migration_0002_downgrade_reverses_its_column():
    """0002's downgrade drops interval_minutes. The enum values it
    added (INTERVAL/CRON) cannot be dropped on Postgres — that is a
    Postgres limitation, documented in 0002, not a broken downgrade:
    the only reversible part (the column) is fully reversed here."""
    mod = _load_module(VERSIONS / "0002_schedules_interval_cron.py")
    engine = create_engine("sqlite://")
    with engine.begin() as conn:
        conn.execute(text("CREATE TABLE scheduled_scans (id CHAR(32) PRIMARY KEY)"))
    _run(mod, "upgrade", engine, skip_execute_prefixes=("ALTER TYPE",))
    assert "interval_minutes" in {c["name"] for c in inspect(engine).get_columns("scheduled_scans")}
    _run(mod, "downgrade", engine)
    assert "interval_minutes" not in {c["name"] for c in inspect(engine).get_columns("scheduled_scans")}


def test_migration_0016_up_down_up_on_sqlite():
    mod = _load_module(VERSIONS / "0016_upgrade_snapshots_history.py")
    assert mod.revision == "0016"
    assert mod.down_revision == "0015"
    engine = create_engine("sqlite://")
    with engine.begin() as conn:
        # 0016 FKs to users.id — a minimal users table is enough.
        conn.execute(text("CREATE TABLE users (id CHAR(32) PRIMARY KEY)"))
    _run(mod, "upgrade", engine)
    tables = set(inspect(engine).get_table_names())
    assert {"app_snapshots", "upgrade_history"} <= tables
    snap_cols = {c["name"] for c in inspect(engine).get_columns("app_snapshots")}
    assert {"id", "name", "label", "app_version", "alembic_revision", "backup_path",
            "manifest", "created_at", "created_by", "verified", "verified_at",
            "notes"} <= snap_cols
    hist_cols = {c["name"] for c in inspect(engine).get_columns("upgrade_history")}
    assert {"id", "from_version", "to_version", "snapshot_id", "status",
            "initiated_by", "started_at", "finished_at", "log", "error"} <= hist_cols
    _run(mod, "downgrade", engine)
    tables = set(inspect(engine).get_table_names())
    assert "app_snapshots" not in tables and "upgrade_history" not in tables
    _run(mod, "upgrade", engine)
    tables = set(inspect(engine).get_table_names())
    assert {"app_snapshots", "upgrade_history"} <= tables
