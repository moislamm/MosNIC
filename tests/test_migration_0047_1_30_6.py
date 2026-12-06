"""Migration 0047 regression (1.30.6 patch — traffic RBAC backfill).

Seeds the exact live 1.30.5 defect state (migration 0046 created the
traffic tables and catalogued traffic.view / traffic.manage, but
never backfilled the roles rows: 0 roles held traffic.view, so
GET /api/v1/traffic/status 403s for everyone including superadmin)
and applies 0047:
1. `test_migration_0047_backfills_traffic_keys` — every built-in
   role gains traffic.view, superadmin alone gains traffic.manage;
   afterwards every built-in role's DB row equals BASE_ROLES exactly
   (39/185/198/212), so a future delta backfill cannot recur
   silently. A custom role is untouched.
2. `test_migration_0047_upgrade_is_idempotent` — applying upgrade
   twice passes and leaves the rows unchanged.
3. `test_migration_0047_downgrade_strips_only_new_keys` — downgrade
   removes exactly the 5 backfilled keys (4 x traffic.view +
   1 x traffic.manage) and nothing else; up again restores them.

This is the test that would have caught the 0046 defect: the suite
missed it because the RBAC tests assert the catalogue from code
(BASE_ROLES / ALL_PERMISSIONS), never the DB rows after migration.
"""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

from sqlalchemy import create_engine, text as sa_text
from alembic.operations import Operations
from alembic.runtime.migration import MigrationContext

from backend.app.permissions import BASE_ROLES

ROOT = Path(__file__).resolve().parents[1]

# The keys migration 0047 backfills (must match the migration).
VIEW_KEYS = ["traffic.view"]
SUPERADMIN_KEYS = ["traffic.manage"]
ALL_NEW_KEYS = VIEW_KEYS + SUPERADMIN_KEYS
assert len(ALL_NEW_KEYS) == 2
assert len(set(ALL_NEW_KEYS)) == 2


def _load_migration():
    path = ROOT / "backend" / "alembic" / "versions" / "0047_traffic_rbac_backfill_1_30_6.py"
    spec = importlib.util.spec_from_file_location("mig_0047_traffic_rbac_backfill_1_30_6", str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _stub_schema(engine):
    with engine.begin() as conn:
        conn.execute(sa_text(
            "CREATE TABLE roles (id CHAR(32) PRIMARY KEY, name VARCHAR(100), "
            "permissions JSON)"))
        # The exact live 1.30.5 defect state: the traffic keys are
        # catalogued in code but in NO role's DB row — junior/senior/
        # manager are BASE_ROLES minus traffic.view, superadmin is
        # BASE_ROLES minus traffic.view and traffic.manage.
        stale = {
            "junior": [k for k in BASE_ROLES["junior"]["permissions"]
                       if k != "traffic.view"],
            "senior": [k for k in BASE_ROLES["senior"]["permissions"]
                       if k != "traffic.view"],
            "manager": [k for k in BASE_ROLES["manager"]["permissions"]
                        if k != "traffic.view"],
            "superadmin": [k for k in BASE_ROLES["superadmin"]["permissions"]
                           if k not in ("traffic.view", "traffic.manage")],
        }
        assert len(stale["junior"]) == 38
        assert len(stale["senior"]) == 184
        assert len(stale["manager"]) == 197
        assert len(stale["superadmin"]) == 210
        assert all("traffic.view" not in p for p in stale.values())
        assert all("traffic.manage" not in p for p in stale.values())
        for i, (name, perms) in enumerate(stale.items()):
            conn.execute(sa_text(
                "INSERT INTO roles (id, name, permissions) VALUES "
                "(:id, :name, :perms)"),
                {"id": f"{i + 1}" * 32, "name": name,
                 "perms": json.dumps(perms)})
        conn.execute(sa_text(
            "INSERT INTO roles (id, name, permissions) VALUES "
            "('55555555555555555555555555555555', 'custom-ops', "
            "'[\"scans.view\"]')"))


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


def _engine_and_migration():
    engine = create_engine("sqlite://")
    _stub_schema(engine)
    return engine, _load_migration()


def test_migration_0047_backfills_traffic_keys():
    engine, mod = _engine_and_migration()
    _run(engine, mod, "upgrade")
    perms = _role_perms(engine)
    # Every built-in role holds traffic.view; ONLY superadmin holds
    # traffic.manage.
    assert all("traffic.view" in p for p in
               (perms["junior"], perms["senior"], perms["manager"],
                perms["superadmin"]))
    assert "traffic.manage" in perms["superadmin"]
    assert "traffic.manage" not in perms["junior"]
    assert "traffic.manage" not in perms["senior"]
    assert "traffic.manage" not in perms["manager"]
    # Every built-in role's DB row now equals BASE_ROLES exactly.
    assert len(perms["junior"]) == 39
    assert len(perms["senior"]) == 185
    assert len(perms["manager"]) == 198
    assert len(perms["superadmin"]) == 212
    assert sorted(perms["junior"]) == sorted(BASE_ROLES["junior"]["permissions"])
    assert sorted(perms["senior"]) == sorted(BASE_ROLES["senior"]["permissions"])
    assert sorted(perms["manager"]) == sorted(BASE_ROLES["manager"]["permissions"])
    assert sorted(perms["superadmin"]) == sorted(BASE_ROLES["superadmin"]["permissions"])
    # Custom roles are untouched.
    assert perms["custom-ops"] == ["scans.view"]


def test_migration_0047_upgrade_is_idempotent():
    engine, mod = _engine_and_migration()
    _run(engine, mod, "upgrade")
    first = _role_perms(engine)
    _run(engine, mod, "upgrade")
    assert _role_perms(engine) == first


def test_migration_0047_downgrade_strips_only_new_keys():
    engine, mod = _engine_and_migration()
    _run(engine, mod, "upgrade")
    _run(engine, mod, "downgrade")
    perms = _role_perms(engine)
    assert len(perms["junior"]) == 38
    assert len(perms["senior"]) == 184
    assert len(perms["manager"]) == 197
    assert len(perms["superadmin"]) == 210
    assert all("traffic.view" not in p for p in perms.values())
    assert all("traffic.manage" not in p for p in perms.values())
    assert perms["custom-ops"] == ["scans.view"]
    _run(engine, mod, "upgrade")
    assert len(_role_perms(engine)["superadmin"]) == 212
