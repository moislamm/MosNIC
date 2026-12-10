"""Migration 0042 regression (1.30.0 audit G3 + G11).

Seeds the exact live stale state (phase-4 §1, re-based on the
current BASE_ROLES by the stub: junior 40 / senior 183 /
manager 152 / superadmin 218) and applies 0042:
1. `test_migration_0042_backfills_stale_roles` — senior gains the 9
   Deep Discovery + SSH view keys, manager gains all 53, superadmin
   gains updates.manage; afterwards every built-in role's DB row
   equals BASE_ROLES exactly (42/202/215/229), so a future delta
   backfill cannot recur silently. A custom role is untouched.
   0042 neither adds nor removes any masterscan key (Master Scan
   landed in 1.30.11 — the stub seeds the masterscan keys from
   BASE_ROLES and they survive the migration untouched).
2. `test_migration_0042_upgrade_is_idempotent` — applying upgrade
   twice passes and leaves the rows unchanged.
3. `test_migration_0042_downgrade_strips_only_new_keys` — downgrade
   removes exactly the 63 backfilled keys (9 + 53 + 1) and nothing
   else; up again restores them.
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

# The 63 keys migration 0042 backfills (must match the migration).
SENIOR_9 = [
    "banner.view", "correlation.view", "firewall.view", "flow.view",
    "neighbours.view", "ssh.view", "sweep.view", "wmi.view",
    "zeroconf.view",
]
MANAGER_53 = SENIOR_9 + [
    "neighbours.run", "neighbours.cancel", "neighbours.import",
    "neighbours.export", "neighbours.archive",
    "wmi.run", "wmi.cancel", "wmi.import", "wmi.export", "wmi.archive",
    "sweep.run", "sweep.cancel", "sweep.import", "sweep.export",
    "sweep.archive",
    "zeroconf.run", "zeroconf.cancel", "zeroconf.import",
    "zeroconf.export", "zeroconf.archive",
    "banner.run", "banner.cancel", "banner.import", "banner.export",
    "banner.archive",
    "firewall.run", "firewall.cancel", "firewall.import",
    "firewall.export", "firewall.archive", "firewall.rules",
    "flow.run", "flow.cancel", "flow.import", "flow.export",
    "flow.archive",
    "correlation.review", "correlation.export", "discovery.credentials",
    "ssh.run", "ssh.cancel", "ssh.import", "ssh.export", "ssh.archive",
]
assert len(SENIOR_9) == 9
assert len(MANAGER_53) == 53
assert len(set(MANAGER_53)) == 53


def _load_migration():
    path = ROOT / "backend" / "alembic" / "versions" / "0042_rbac_backfill_1_30.py"
    spec = importlib.util.spec_from_file_location("mig_0042_rbac_backfill_1_30", str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _stub_schema(engine):
    with engine.begin() as conn:
        conn.execute(sa_text(
            "CREATE TABLE roles (id CHAR(32) PRIMARY KEY, name VARCHAR(100), "
            "permissions JSON)"))
        # The exact live stale state: junior already correct (40),
        # senior 183 (BASE_ROLES senior minus the 9 view keys),
        # manager 152 (BASE_ROLES manager minus the 53), superadmin
        # 218 (all current keys — missing updates.manage).
        stale = {
            "junior": list(BASE_ROLES["junior"]["permissions"]),
            "senior": [k for k in BASE_ROLES["senior"]["permissions"]
                       if k not in SENIOR_9],
            "manager": [k for k in BASE_ROLES["manager"]["permissions"]
                        if k not in MANAGER_53],
            "superadmin": [k for k in BASE_ROLES["superadmin"]["permissions"]
                           if k != "updates.manage"],
        }
        assert len(stale["junior"]) == 48  # + traffic.view (1.30.5), masterscan.view (1.30.11)
        assert len(stale["senior"]) == 216  # + traffic.view (1.30.5), masterscan.* (1.30.11)
        assert len(stale["manager"]) == 193  # + traffic.view (1.30.5), masterscan.* (1.30.11)
        assert len(stale["superadmin"]) == 262  # + traffic.view/.manage, masterscan.*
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


def test_migration_0042_backfills_stale_roles():
    engine, mod = _engine_and_migration()
    _run(engine, mod, "upgrade")
    perms = _role_perms(engine)
    # Every built-in role's DB row now equals BASE_ROLES exactly.
    assert len(perms["junior"]) == 48  # + traffic.view (1.30.5), masterscan.view (1.30.11)
    assert len(perms["senior"]) == 225  # + traffic.view (1.30.5), masterscan.* (1.30.11)
    assert len(perms["manager"]) == 246  # + traffic.view (1.30.5), masterscan.* (1.30.11)
    assert len(perms["superadmin"]) == 263  # + traffic.view/.manage, masterscan.*
    assert sorted(perms["junior"]) == sorted(BASE_ROLES["junior"]["permissions"])
    assert sorted(perms["senior"]) == sorted(BASE_ROLES["senior"]["permissions"])
    assert sorted(perms["manager"]) == sorted(BASE_ROLES["manager"]["permissions"])
    assert sorted(perms["superadmin"]) == sorted(BASE_ROLES["superadmin"]["permissions"])
    # G11: updates.manage is superadmin-only. 0042 neither adds nor
    # removes any masterscan key — the stub seeded them from
    # BASE_ROLES and they survive untouched.
    assert "updates.manage" in perms["superadmin"]
    assert "updates.manage" not in perms["manager"]
    assert "masterscan.view" in perms["junior"]
    assert "masterscan.run" in perms["senior"]
    assert "masterscan.delete" in perms["senior"]
    # Custom roles are untouched.
    assert perms["custom-ops"] == ["scans.view"]


def test_migration_0042_upgrade_is_idempotent():
    engine, mod = _engine_and_migration()
    _run(engine, mod, "upgrade")
    first = _role_perms(engine)
    _run(engine, mod, "upgrade")
    assert _role_perms(engine) == first


def test_migration_0042_downgrade_strips_only_new_keys():
    engine, mod = _engine_and_migration()
    _run(engine, mod, "upgrade")
    _run(engine, mod, "downgrade")
    perms = _role_perms(engine)
    assert len(perms["junior"]) == 48  # + traffic.view (1.30.5), masterscan.view (1.30.11)
    assert len(perms["senior"]) == 216  # + traffic.view (1.30.5), masterscan.* (1.30.11)
    assert len(perms["manager"]) == 193  # + traffic.view (1.30.5), masterscan.* (1.30.11)
    assert len(perms["superadmin"]) == 262  # + traffic.view/.manage, masterscan.*
    assert all(k not in perms["senior"] for k in SENIOR_9)
    assert all(k not in perms["manager"] for k in MANAGER_53)
    assert "updates.manage" not in perms["superadmin"]
    assert perms["custom-ops"] == ["scans.view"]
    _run(engine, mod, "upgrade")
    assert len(_role_perms(engine)["manager"]) == 246  # + traffic.view (1.30.5), masterscan.* (1.30.11)
