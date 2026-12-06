"""Migration 0046 (1.30.5, netflow-brief.md Rev. 2 §3.1/§6.2): up /
down / up on SQLite, executed (not just static).

New tables ONLY: traffic_rollups_5m, traffic_rollups_hourly,
traffic_collectors, traffic_meta. The raw store stays the EXISTING
flow_records table — traffic_flows_raw is NOT created. The upgrade
copies the live Flow listener values onto the traffic_* settings
(one-toggle reconciliation) without overwriting a traffic_* row Mo
already set; the downgrade drops the four tables + the traffic_*
keys and touches nothing else.
"""
import importlib.util
from pathlib import Path

from sqlalchemy import create_engine, inspect, text

ROOT = Path(__file__).resolve().parents[1]
VERSIONS = ROOT / "backend" / "alembic" / "versions"

FOUR_TABLES = {"traffic_rollups_5m", "traffic_rollups_hourly",
               "traffic_collectors", "traffic_meta"}


def _load_module(path: Path):
    spec = importlib.util.spec_from_file_location(path.stem, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _run(mod, direction, engine):
    """The downgrade test's executed-guard pattern (env.py's exact
    shape: plain connect() + ctx.begin_transaction)."""
    from alembic import op as real_op
    from alembic.operations import Operations
    from alembic.runtime.migration import MigrationContext
    with engine.connect() as conn:
        ctx = MigrationContext.configure(conn)
        with ctx.begin_transaction(_per_migration=True):
            with Operations.context(ctx):
                getattr(mod, direction)()


def _engine_with_settings(flow_rows=None):
    engine = create_engine("sqlite://")
    with engine.begin() as conn:
        conn.execute(text(
            "CREATE TABLE settings (key VARCHAR PRIMARY KEY, value TEXT)"))
        for key, value in (flow_rows or []):
            conn.execute(
                text("INSERT INTO settings (key, value) VALUES (:k, :v)"),
                {"k": key, "v": value})
    return engine


def _settings(engine):
    with engine.connect() as conn:
        return {r[0]: r[1] for r in conn.execute(
            text("SELECT key, value FROM settings")).fetchall()}


def test_0046_revision_chain():
    mod = _load_module(VERSIONS / "0046_traffic_netflow_1_30_5.py")
    assert mod.revision == "0046"
    assert mod.down_revision == "0045"


def test_0046_up_creates_four_tables_and_copies_settings():
    mod = _load_module(VERSIONS / "0046_traffic_netflow_1_30_5.py")
    engine = _engine_with_settings([
        ("flow_enabled", "true"),
        ("flow_retention_days", "7"),
        ("flow_max_rows", "1000000"),
        ("flow_ports", "2055,6343,4739"),
    ])
    _run(mod, "upgrade", engine)
    tables = set(inspect(engine).get_table_names())
    assert FOUR_TABLES <= tables
    # The raw store is REUSED, not created — no traffic_flows_raw.
    assert "traffic_flows_raw" not in tables
    assert "flow_records" not in tables  # belongs to the listener
    # One-toggle reconciliation: the live listener values carried
    # over, so an upgrade never silently stops a running listener.
    got = _settings(engine)
    assert got["traffic_enabled"] == "true"
    assert got["traffic_raw_retention_hours"] == "168"  # 7 days * 24
    assert got["traffic_raw_cap_rows"] == "1000000"
    # The old flow_* rows stay as dormant history.
    assert got["flow_enabled"] == "true"
    assert got["flow_retention_days"] == "7"
    assert got["flow_max_rows"] == "1000000"
    # Rollup key columns exist (the §3.2 key).
    cols = {c["name"] for c in inspect(engine).get_columns("traffic_rollups_5m")}
    assert {"collector_id", "bucket_5m", "src_ip", "dst_ip", "dst_port",
            "protocol", "src_device_id", "ownership", "app_label",
            "domain"} <= cols


def test_0046_up_without_flow_settings_defaults():
    """No flow_* rows at all: traffic_enabled defaults off, the raw
    ring defaults map onto the live 7-day / 1M ring (168h / 1M)."""
    mod = _load_module(VERSIONS / "0046_traffic_netflow_1_30_5.py")
    engine = _engine_with_settings()
    _run(mod, "upgrade", engine)
    got = _settings(engine)
    assert got["traffic_enabled"] == "false"
    assert got["traffic_raw_retention_hours"] == "168"
    assert got["traffic_raw_cap_rows"] == "1000000"


def test_0046_up_never_overwrites_existing_traffic_settings():
    """A re-run (or an upgrade after Mo already set a traffic_*
    value) never overwrites it."""
    mod = _load_module(VERSIONS / "0046_traffic_netflow_1_30_5.py")
    engine = _engine_with_settings([
        ("flow_enabled", "false"),
        ("traffic_enabled", "true"),
        ("traffic_raw_retention_hours", "72"),
    ])
    _run(mod, "upgrade", engine)
    got = _settings(engine)
    assert got["traffic_enabled"] == "true"
    assert got["traffic_raw_retention_hours"] == "72"


def test_0046_down_drops_tables_and_settings_only():
    mod = _load_module(VERSIONS / "0046_traffic_netflow_1_30_5.py")
    engine = _engine_with_settings([
        ("flow_enabled", "true"),
        ("flow_retention_days", "7"),
        ("flow_max_rows", "1000000"),
    ])
    _run(mod, "upgrade", engine)
    with engine.begin() as conn:
        conn.execute(text(
            "INSERT INTO traffic_collectors (id, name, kind, created_at) "
            "VALUES ('00000000-0000-0000-0000-000000000001', 'OPNsense', "
            "'opnsense', '2026-12-06 00:00:00')"))
        conn.execute(text(
            "INSERT INTO traffic_meta (key, value) "
            "VALUES ('watermark', '{\"at\": \"2026-12-06T00:00:00\"}')"))
    _run(mod, "downgrade", engine)
    tables = set(inspect(engine).get_table_names())
    assert not (FOUR_TABLES & tables)
    got = _settings(engine)
    assert not any(k.startswith("traffic_") for k in got)
    # The flow_* history rows survive the downgrade.
    assert got["flow_enabled"] == "true"
    assert got["flow_retention_days"] == "7"


def test_0046_up_down_up_on_sqlite():
    """The chain is re-runnable after a downgrade, with the
    settings copy running again."""
    mod = _load_module(VERSIONS / "0046_traffic_netflow_1_30_5.py")
    engine = _engine_with_settings([
        ("flow_enabled", "true"),
        ("flow_retention_days", "7"),
        ("flow_max_rows", "1000000"),
    ])
    _run(mod, "upgrade", engine)
    assert FOUR_TABLES <= set(inspect(engine).get_table_names())
    _run(mod, "downgrade", engine)
    assert not (FOUR_TABLES & set(inspect(engine).get_table_names()))
    assert _settings(engine).get("traffic_enabled") is None
    _run(mod, "upgrade", engine)
    assert FOUR_TABLES <= set(inspect(engine).get_table_names())
    assert _settings(engine)["traffic_enabled"] == "true"
