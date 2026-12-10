"""Migration 0050 (BloodHound 1.33.0): parent 0049, tables,
RBAC backfill (junior view only), executive section append,
downgrade strips only BloodHound."""
import importlib.util
import json
from pathlib import Path

from alembic.operations import Operations
from alembic.runtime.migration import MigrationContext
from sqlalchemy import create_engine, inspect as sa_inspect
from sqlalchemy import text as sa_text

from backend.app.permissions import BASE_ROLES

ROOT = Path(__file__).resolve().parents[1]


def _load():
    path = (ROOT / "backend" / "alembic" / "versions"
            / "0050_bloodhound_1_33.py")
    spec = importlib.util.spec_from_file_location("mig_0050", str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_migration_0050_upgrade_downgrade():
    mod = _load()
    assert mod.revision == "0050"
    assert mod.down_revision == "0049"
    assert len(mod.ALL_NEW_KEYS) == 10
    assert mod.JUNIOR_KEYS == ["bloodhound.view"]
    engine = create_engine("sqlite://")
    new_keys = set(mod.ALL_NEW_KEYS)
    with engine.begin() as conn:
        conn.execute(sa_text(
            "CREATE TABLE roles (id CHAR(32) PRIMARY KEY, "
            "name VARCHAR(100), permissions JSON)"))
        conn.execute(sa_text(
            "CREATE TABLE engine_credentials (id CHAR(32) PRIMARY KEY, "
            "name VARCHAR(255), kind VARCHAR(50))"))
        conn.execute(sa_text(
            "INSERT INTO engine_credentials VALUES "
            "('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'bh', 'bloodhound'), "
            "('bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', 'nx', 'netexec')"))
        conn.execute(sa_text(
            "CREATE TABLE report_branding_templates ("
            "id CHAR(32) PRIMARY KEY, name VARCHAR(100), "
            "is_default BOOLEAN, sections TEXT, updated_at DATETIME)"))
        conn.execute(sa_text(
            "INSERT INTO report_branding_templates VALUES "
            "('cccccccccccccccccccccccccccccccc', 'Default', 1, "
            ":sections, NULL)"),
            {"sections": json.dumps(
                {"executive": ["summary", "netexec_summary"]})})
        conn.execute(sa_text(
            "CREATE TABLE settings (key VARCHAR(100) PRIMARY KEY, "
            "value TEXT)"))
        conn.execute(sa_text(
            "INSERT INTO settings VALUES ('branding_sections', "
            ":value)"),
            {"value": json.dumps(
                {"executive": ["summary", "netexec_summary"]})})
        for i, name in enumerate(
                ("junior", "senior", "manager", "superadmin")):
            stale = [k for k in BASE_ROLES[name]["permissions"]
                     if k not in new_keys]
            conn.execute(sa_text(
                "INSERT INTO roles VALUES (:id, :name, :perms)"),
                {"id": f"{i + 1}" * 32, "name": name,
                 "perms": json.dumps(stale)})
        conn.execute(sa_text(
            "INSERT INTO roles VALUES "
            "('55555555555555555555555555555555', 'custom-ops', "
            "'[\"scans.view\"]')"))

    def run(direction):
        with engine.connect() as conn:
            ctx = MigrationContext.configure(conn)
            with ctx.begin_transaction(_per_migration=True):
                with Operations.context(ctx):
                    getattr(mod, direction)()

    def perms():
        with engine.connect() as conn:
            return {r[0]: json.loads(r[1]) for r in conn.execute(
                sa_text("SELECT name, permissions FROM roles"))}

    run("upgrade")
    tables = set(sa_inspect(engine).get_table_names())
    assert {"bloodhound_runs", "bloodhound_results",
            "bloodhound_domains"} <= tables
    cols = {c["name"] for c in
            sa_inspect(engine).get_columns("bloodhound_domains")}
    assert {"domain", "dc_host", "dc_ip", "scope_default",
            "schedule", "credential_set_id",
            "last_collect_at"} <= cols
    got = perms()
    for name in ("junior", "senior", "manager", "superadmin"):
        assert sorted(got[name]) == sorted(
            BASE_ROLES[name]["permissions"]), name
    assert got["custom-ops"] == ["scans.view"]
    with engine.connect() as conn:
        sections = json.loads(conn.execute(sa_text(
            "SELECT sections FROM report_branding_templates")
        ).scalar())
    assert sections["executive"][-1] == "bloodhound_summary"

    run("downgrade")
    tables = set(sa_inspect(engine).get_table_names())
    assert not ({"bloodhound_runs", "bloodhound_results",
                 "bloodhound_domains"} & tables)
    got = perms()
    assert all(not new_keys.intersection(p) for p in got.values())
    with engine.connect() as conn:
        kinds = [r[0] for r in conn.execute(sa_text(
            "SELECT kind FROM engine_credentials"))]
        sections = json.loads(conn.execute(sa_text(
            "SELECT sections FROM report_branding_templates")
        ).scalar())
    assert kinds == ["netexec"]
    assert "bloodhound_summary" not in sections["executive"]
