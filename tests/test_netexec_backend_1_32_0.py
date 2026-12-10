"""NetExec backend (1.32.0, migration 0049).

RBAC counts/role rows, migration shape + backfill + downgrade,
factory validation (tier 403, forbidden 422, confirmation gate,
scope refusal, credential never persisted), saved credential set
resolution, import refusal of credential exports, settings
defaults, and Master Scan R19 wiring (check tier only, P1, OFF by
default, never a credential).

The scanner policy is stubbed via sys.modules (the scanner worker
owns scanner/netexec_policy.py; the contract is NETEXEC_MODES,
PRESETS, validate_netexec_request(options, targets) -> normalized
dict raising ValueError). The stub echoes options back — including
any password — so the tests prove the factory strips secrets from
what is stored even when the policy echoes them.
"""
from __future__ import annotations

import importlib.util
import json
import sys
import types
from pathlib import Path

import pytest
from fastapi import HTTPException
from sqlalchemy import create_engine, inspect as sa_inspect, text as sa_text
from alembic.operations import Operations
from alembic.runtime.migration import MigrationContext

from backend.app.database import SessionLocal
from backend.app.engines import ENGINE_SETTINGS, ENGINE_SPECS
from backend.app.models import User, engine_run_model
from backend.app.permissions import ALL_PERMISSIONS, BASE_ROLES

ROOT = Path(__file__).resolve().parents[1]
TARGET = "192.168.1.50"
SECRET = "Sup3rSecretPW!"


@pytest.fixture()
def stub_policy(monkeypatch):
    mod = types.ModuleType("scanner.netexec_policy")
    mod.NETEXEC_MODES = ("check", "prove", "full")
    mod.PRESETS = {f"P{i}": {} for i in range(1, 11)}

    def validate_netexec_request(options, targets):
        blob = json.dumps(options, default=str)
        for forbidden in ("--sam", "--lsa", "--ntds", "lsassy", "-x "):
            if forbidden in blob:
                raise ValueError(f"forbidden NetExec item: {forbidden}")
        return dict(options)

    mod.validate_netexec_request = validate_netexec_request
    mod.validate_netexec_targets = lambda targets, resolver=None: None
    monkeypatch.setitem(sys.modules, "scanner.netexec_policy", mod)
    return mod


@pytest.fixture()
def captured_enqueue(monkeypatch):
    captured = {}

    def fake_enqueue(slug, run_id, db, secrets=None):
        captured["slug"] = slug
        captured["run_id"] = str(run_id)
        captured["secrets"] = secrets
        return "fake-task-id"

    from backend.app.api.v1 import _engine_factory
    monkeypatch.setattr(_engine_factory, "_enqueue_engine_run", fake_enqueue)
    return captured


def _enable(client, auth_headers):
    r = client.put("/api/v1/settings", json={"netexec_enabled": True},
                   headers=auth_headers)
    assert r.status_code == 200, r.text


def _make_user(client, auth_headers, username, role):
    r = client.post("/api/v1/users", json={
        "username": username, "email": f"{username}@example.com",
        "password": "Str0ngPass!", "role": role}, headers=auth_headers)
    assert r.status_code == 201, r.text
    r = client.post("/api/v1/auth/login",
                    data={"username": username, "password": "Str0ngPass!"})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _user(db, username):
    return db.query(User).filter(User.username == username).first()


# --- RBAC + settings defaults ----------------------------------------------

def test_rbac_counts_and_role_rows():
    assert len(ALL_PERMISSIONS) == 263
    assert len(set(ALL_PERMISSIONS)) == 263
    assert len(BASE_ROLES["junior"]["permissions"]) == 48
    assert len(BASE_ROLES["senior"]["permissions"]) == 225
    assert len(BASE_ROLES["manager"]["permissions"]) == 246
    assert len(BASE_ROLES["superadmin"]["permissions"]) == 263
    junior = [k for k in BASE_ROLES["junior"]["permissions"]
              if "netexec" in k]
    assert sorted(junior) == ["netexec.view", "pentest.netexec.check"]
    for role in ("senior", "manager", "superadmin"):
        keys = [k for k in BASE_ROLES[role]["permissions"]
                if "netexec" in k]
        assert len(keys) == 10, role


def test_engine_spec_and_settings_defaults():
    spec = ENGINE_SPECS["netexec"]
    assert spec["kind"] == "table"
    assert spec["target_kind"] == "host_list"
    assert spec["run_table"] == "netexec_runs"
    assert spec["result_table"] == "netexec_results"
    settings = ENGINE_SETTINGS["netexec"]
    assert settings["netexec_enabled"] == "false"
    assert settings["netexec_default_tier"] == "check"
    assert settings["netexec_timeout_seconds"] == "0"
    assert settings["netexec_spray_gfail_limit"] == "3"
    assert settings["netexec_spray_ufail_limit"] == "3"
    assert settings["netexec_wordlist"] == "default"


def test_settings_validation(client, auth_headers):
    r = client.put("/api/v1/settings",
                   json={"netexec_default_tier": "bogus"},
                   headers=auth_headers)
    assert r.status_code == 400, r.text
    r = client.put("/api/v1/settings",
                   json={"netexec_spray_gfail_limit": -1},
                   headers=auth_headers)
    assert r.status_code == 400, r.text
    r = client.put("/api/v1/settings",
                   json={"netexec_default_tier": "prove",
                         "netexec_spray_gfail_limit": 5},
                   headers=auth_headers)
    assert r.status_code == 200, r.text


# --- migration 0049 ---------------------------------------------------------

def _load_migration():
    path = (ROOT / "backend" / "alembic" / "versions"
            / "0049_netexec_1_32.py")
    spec = importlib.util.spec_from_file_location("mig_0049", str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_migration_0049_shape_backfill_downgrade():
    mod = _load_migration()
    assert mod.revision == "0049"
    assert mod.down_revision == "0048"
    engine = create_engine("sqlite://")
    new_keys = set(mod.ALL_NEW_KEYS)
    assert len(new_keys) == 10
    with engine.begin() as conn:
        conn.execute(sa_text(
            "CREATE TABLE roles (id CHAR(32) PRIMARY KEY, "
            "name VARCHAR(100), permissions JSON)"))
        conn.execute(sa_text(
            "CREATE TABLE engine_credentials (id CHAR(32) PRIMARY KEY, "
            "name VARCHAR(255), kind VARCHAR(50))"))
        conn.execute(sa_text(
            "INSERT INTO engine_credentials VALUES "
            "('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'nx', 'netexec'), "
            "('bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', 'ssh', 'ssh_password')"))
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
    assert "netexec_runs" in tables and "netexec_results" in tables
    cols = {c["name"] for c in sa_inspect(engine).get_columns("netexec_runs")}
    assert {"target", "options", "status", "celery_task_id",
            "hosts_found", "results_count", "archived"} <= cols
    # DB role rows themselves carry the keys (1.30.5 lesson).
    got = perms()
    for name in ("junior", "senior", "manager", "superadmin"):
        assert sorted(got[name]) == sorted(
            BASE_ROLES[name]["permissions"]), name
    assert got["custom-ops"] == ["scans.view"]

    run("downgrade")
    tables = set(sa_inspect(engine).get_table_names())
    assert "netexec_runs" not in tables
    assert "netexec_results" not in tables
    got = perms()
    assert all(not new_keys.intersection(p) for p in got.values())
    with engine.connect() as conn:
        kinds = [r[0] for r in conn.execute(sa_text(
            "SELECT kind FROM engine_credentials"))]
    assert kinds == ["ssh_password"]  # only netexec sets deleted


# --- factory validation ------------------------------------------------------

def test_factory_tier_403_forbidden_422_confirmation(
        client, auth_headers, stub_policy):
    _enable(client, auth_headers)
    _make_user(client, auth_headers, "nx-junior", "junior")
    _make_user(client, auth_headers, "nx-senior", "senior")
    from backend.app.api.v1._engine_factory import _validate_options
    db = SessionLocal()
    try:
        junior = _user(db, "nx-junior")
        senior = _user(db, "nx-senior")
        # Junior prove -> 403 naming the tier key.
        with pytest.raises(HTTPException) as ei:
            _validate_options("netexec", {"tier": "prove", "presets": ["P3"]},
                              db, user=junior, targets=[TARGET])
        assert ei.value.status_code == 403
        assert "pentest.netexec.prove" in ei.value.detail
        # Junior check is allowed by the tier gate.
        out = _validate_options("netexec", {"tier": "check",
                                            "presets": ["P1"]},
                                db, user=junior, targets=[TARGET])
        assert out["tier"] == "check"
        # Forbidden item -> 422 from the policy.
        with pytest.raises(HTTPException) as ei:
            _validate_options(
                "netexec",
                {"tier": "check", "presets": ["P1"], "module": "--sam"},
                db, user=senior, targets=[TARGET])
        assert ei.value.status_code == 422
        # Prove without confirmation -> 422.
        with pytest.raises(HTTPException) as ei:
            _validate_options("netexec", {"tier": "prove", "presets": ["P3"]},
                              db, user=senior, targets=[TARGET])
        assert ei.value.status_code == 422
        assert "confirm" in ei.value.detail
        # Confirm target not naming a run target -> 422.
        with pytest.raises(HTTPException) as ei:
            _validate_options(
                "netexec",
                {"tier": "prove", "presets": ["P3"],
                 "netexec_confirmed": True,
                 "netexec_confirm_target": "192.168.1.99"},
                db, user=senior, targets=[TARGET])
        assert ei.value.status_code == 422
        # Prove with confirmation naming the target passes, and the
        # password is stripped from the stored options.
        out = _validate_options(
            "netexec",
            {"tier": "prove", "presets": ["P3"], "username": "alice",
             "password": SECRET, "spray_passwords": [SECRET],
             "netexec_confirmed": True,
             "netexec_confirm_target": TARGET},
            db, user=senior, targets=[TARGET])
        assert SECRET not in json.dumps(out)
        assert "password" not in out and "spray_passwords" not in out
    finally:
        db.close()


def test_create_run_credential_not_persisted_and_scope_refusal(
        client, auth_headers, stub_policy, captured_enqueue):
    _enable(client, auth_headers)
    # Scope: loopback in the host list refuses the whole run.
    r = client.post("/api/v1/netexec/runs", json={
        "target": f"{TARGET},127.0.0.1",
        "options": {"tier": "check", "presets": ["P1"]}},
        headers=auth_headers)
    assert r.status_code == 400, r.text
    # Prove run with typed credential: secret only in the task arg.
    r = client.post("/api/v1/netexec/runs", json={
        "target": TARGET,
        "options": {"tier": "prove", "presets": ["P3"],
                    "username": "alice", "password": SECRET,
                    "spray_passwords": [SECRET],
                    "netexec_confirmed": True,
                    "netexec_confirm_target": TARGET}},
        headers=auth_headers)
    assert r.status_code == 201, r.text
    assert SECRET not in r.text
    cred = captured_enqueue["secrets"]["netexec_credential"]
    assert cred["password"] == SECRET
    assert cred["username"] == "alice"
    db = SessionLocal()
    try:
        run = db.query(engine_run_model("netexec")).first()
        assert SECRET not in json.dumps(run.options)
        assert "password" not in run.options
    finally:
        db.close()


def test_saved_credential_set_masked_and_resolved(
        client, auth_headers, stub_policy, captured_enqueue):
    _enable(client, auth_headers)
    r = client.post("/api/v1/engine-credentials", json={
        "name": "nx-test-account", "kind": "netexec",
        "identifiers": {"username": "bob", "domain": "WORKGROUP",
                        "local_auth": True},
        "secret": SECRET}, headers=auth_headers)
    assert r.status_code == 201, r.text
    assert SECRET not in r.text
    assert r.json()["secret"] == "********"
    cred_id = r.json()["id"]
    r = client.post("/api/v1/netexec/runs", json={
        "target": TARGET,
        "options": {"tier": "prove", "presets": ["P5"],
                    "credential_set_id": cred_id,
                    "netexec_confirmed": True,
                    "netexec_confirm_target": TARGET}},
        headers=auth_headers)
    assert r.status_code == 201, r.text
    assert SECRET not in r.text
    cred = captured_enqueue["secrets"]["netexec_credential"]
    assert cred["password"] == SECRET
    assert cred["username"] == "bob"
    assert cred["local_auth"] is True


# --- import ------------------------------------------------------------------

def test_import_refuses_credential_exports_and_scrubs_log(
        client, auth_headers, stub_policy):
    _enable(client, auth_headers)
    # Credential CSV refused.
    r = client.post("/api/v1/netexec/import", files={
        "file": ("creds.csv",
                 "username,password,domain\nalice,hunter2,WORKGROUP\n",
                 "text/csv")}, headers=auth_headers)
    assert r.status_code == 400, r.text
    assert "credential" in r.json()["detail"]
    # Hash list refused.
    r = client.post("/api/v1/netexec/import", files={
        "file": ("dump.txt",
                 "alice:1000:" + "a" * 32 + ":" + "b" * 32 + ":::\n",
                 "text/plain")}, headers=auth_headers)
    assert r.status_code == 400, r.text
    # Stdout log imports; the login password is scrubbed.
    log = (
        f"SMB {TARGET} 445 WINPC [*] Windows 10 (name:WINPC) "
        f"(domain:WORKGROUP) (signing:False) (SMBv1:False)\n"
        f"SMB {TARGET} 445 WINPC [+] WORKGROUP\\alice:{SECRET} (Pwn3d!)\n"
    )
    r = client.post("/api/v1/netexec/import", files={
        "file": ("nxc.log", log, "text/plain")}, headers=auth_headers)
    assert r.status_code == 201, r.text
    assert SECRET not in r.text
    run_id = r.json()["id"]
    r = client.get(f"/api/v1/netexec/runs/{run_id}/results",
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    assert SECRET not in r.text
    kinds = {row["kind"] for row in r.json()}
    assert kinds == {"host", "login"}
    # Out-of-scope host in a log refuses the import.
    bad = ("SMB 127.0.0.1 445 WINPC [*] Windows 10 (name:WINPC) "
           "(domain:WORKGROUP) (signing:True) (SMBv1:False)\n")
    r = client.post("/api/v1/netexec/import", files={
        "file": ("nxc.log", bad, "text/plain")}, headers=auth_headers)
    assert r.status_code == 400, r.text


# --- Master Scan R19 ----------------------------------------------------------

def test_master_scan_r19_wiring(client, auth_headers, stub_policy):
    from backend.app.engines import (
        MASTER_SCAN_HANDOFF_DEFAULTS, MASTER_SCAN_UNWIRED_RULES)
    from backend.app.models import Device, Port, Scan, ScanStatus
    from backend.app.services.master_scan import (
        create_master_run, evaluate_rules, stages_of, validate_plan)
    assert "R19" not in MASTER_SCAN_UNWIRED_RULES
    assert MASTER_SCAN_HANDOFF_DEFAULTS["R19"] is False
    r = client.put("/api/v1/settings", json={
        "masterscan_enabled": True, "netexec_enabled": True}, headers=auth_headers)
    assert r.status_code == 200, r.text
    db = SessionLocal()
    try:
        admin = _user(db, "admin")
        # R19 can be enabled now; prove tier / credentials refused.
        plan = validate_plan(db, {
            "targets": [TARGET], "engines": ["nmap", "netexec"],
            "handoffs": {"R19": True}}, admin)
        assert plan["handoffs"]["R19"] is True
        assert plan["engine_options"]["netexec"]["tier"] == "check"
        assert plan["engine_options"]["netexec"]["presets"] == ["P1"]
        with pytest.raises(HTTPException) as ei:
            validate_plan(db, {
                "targets": [TARGET], "engines": ["netexec"],
                "engine_options": {"netexec": {"tier": "prove"}}}, admin)
        assert ei.value.status_code == 400
        with pytest.raises(HTTPException) as ei:
            validate_plan(db, {
                "targets": [TARGET], "engines": ["netexec"],
                "engine_options": {"netexec": {"password": SECRET}}}, admin)
        assert ei.value.status_code == 400
        # Rule fires on 445 with check/P1 and no credential.
        run = create_master_run(db, plan, admin)
        stage = [s for s in stages_of(db, run) if s.engine == "nmap"]
        if not stage:
            # Smart head may start with netexec; build the nmap
            # stage row directly for the rule evaluation.
            from backend.app.models import MasterStage
            stage = MasterStage(master_run_id=run.id, seq=99,
                                engine="nmap", kind="scan",
                                status="completed", targets=[TARGET],
                                trigger="plan")
            db.add(stage)
            db.commit()
            db.refresh(stage)
        else:
            stage = stage[0]
        dev = Device(ip=TARGET, hostname="winpc")
        db.add(dev)
        db.commit()
        db.add(Port(device_id=dev.id, port=445, protocol="tcp",
                    state="open", service_name="microsoft-ds"))
        scan = Scan(scan_type="service", targets=[TARGET],
                    status=ScanStatus.COMPLETED, created_by=admin.id)
        db.add(scan)
        db.commit()
        stage.status = "completed"
        stage.run_id = scan.id
        stage.scan_id = scan.id
        db.commit()
        actions = evaluate_rules(db, run, stage)
        r19 = [a for a in actions if a.get("trigger") == "R19"]
        assert len(r19) == 1, actions
        assert r19[0]["engine"] == "netexec"
        assert r19[0]["targets"] == [TARGET]
        assert r19[0]["options"]["tier"] == "check"
        assert r19[0]["options"]["presets"] == ["P1"]
        assert SECRET not in json.dumps(r19)
    finally:
        db.close()


def test_real_scanner_policy_contract(
        client, auth_headers, captured_enqueue):
    """Against the real scanner/netexec_policy.py (no stub): check
    P1 and prove with a saved credential set validate, and the
    stored options carry no secret and no threads=0."""
    pytest.importorskip("scanner.netexec_policy")
    _enable(client, auth_headers)
    r = client.post("/api/v1/netexec/runs", json={
        "target": TARGET,
        "options": {"tier": "check", "presets": ["P1"]}},
        headers=auth_headers)
    assert r.status_code == 201, r.text
    assert r.json()["options"].get("threads") in (None,)
    r = client.post("/api/v1/engine-credentials", json={
        "name": "nx-real-policy", "kind": "netexec",
        "identifiers": {"username": "carol", "domain": "WORKGROUP",
                        "local_auth": True},
        "secret": SECRET}, headers=auth_headers)
    assert r.status_code == 201, r.text
    r = client.post("/api/v1/netexec/runs", json={
        "target": TARGET,
        "options": {"tier": "prove", "presets": ["P3"],
                    "credential_set_id": r.json()["id"],
                    "confirmed": True, "confirm_target": TARGET}},
        headers=auth_headers)
    assert r.status_code == 201, r.text
    assert SECRET not in r.text
    assert captured_enqueue["secrets"]["netexec_credential"]["password"] \
        == SECRET
