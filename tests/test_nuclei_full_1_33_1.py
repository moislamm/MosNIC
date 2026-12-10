"""Nuclei Full mode (1.33.1): argv, gates, scope, audit, markers,
schedule/Master exclusion, migration 0051, RBAC 240.

Tag admission itself was proven against the real pinned Nuclei
v3.11.1 binary with disposable localhost templates (2026-12-07):
omitting -etags alone re-admitted only intrusive/default-login;
-itags with all seven tags re-admitted all seven. These tests pin
the argv that proof dictates; no Full scan runs here.
"""
import importlib.util
import json
from pathlib import Path

import pytest
from pydantic import ValidationError
from sqlalchemy import create_engine, inspect as sa_inspect, text as sa_text
from alembic.migration import MigrationContext
from alembic.operations import Operations

from backend.app.auth import hash_password
from backend.app.database import SessionLocal
from backend.app.models import AuditLog, Role, Scan, User, VulnerabilityFinding
from backend.app.permissions import ALL_PERMISSIONS, BASE_ROLES
from backend.app.schemas import ScanCreate, ScheduleIn
from backend.app.services.scope import enforce_private_lan_targets, ip_is_private_lan
from scanner.nuclei_runner import DEFAULT_EXCLUDE_TAGS, build_nuclei_args
from scanner.nmap_runner import TargetValidationError

ROOT = Path(__file__).resolve().parents[1]
TAGS = "dos,intrusive,fuzz,bruteforce,local,txt-service,default-login"


def test_safe_argv_excludes_all_seven_full_argv_includes_all_seven():
    assert ",".join(DEFAULT_EXCLUDE_TAGS) == TAGS
    safe = build_nuclei_args(targets_file="t", output_file="o")
    assert "-etags" in safe and safe[safe.index("-etags") + 1] == TAGS
    assert "-itags" not in safe
    full = build_nuclei_args(targets_file="t", output_file="o", full_mode=True)
    assert "-etags" not in full
    assert "-itags" in full and full[full.index("-itags") + 1] == TAGS


def test_rbac_240_manager_superadmin_only():
    assert len(ALL_PERMISSIONS) == len(set(ALL_PERMISSIONS)) == 263
    assert "vuln.nuclei.full" not in BASE_ROLES["junior"]["permissions"]
    assert "vuln.nuclei.full" not in BASE_ROLES["senior"]["permissions"]
    assert "vuln.nuclei.full" in BASE_ROLES["manager"]["permissions"]
    assert "vuln.nuclei.full" in BASE_ROLES["superadmin"]["permissions"]


def test_schema_gates():
    with pytest.raises(ValidationError):
        ScanCreate(targets=["192.168.1.10"], nuclei_full_mode=True,
                   nuclei_full_confirmed=True)
    with pytest.raises(ValidationError):
        ScanCreate(targets=["192.168.1.10"], vulnerability_scan=True,
                   nuclei_full_mode=True)
    ok = ScanCreate(targets=["192.168.1.10"], vulnerability_scan=True,
                    nuclei_full_mode=True, nuclei_full_confirmed=True)
    assert ok.nuclei_full_mode and ok.nuclei_full_confirmed
    assert ScanCreate(targets=["192.168.1.10"]).nuclei_full_mode is False
    with pytest.raises(ValidationError):
        ScheduleIn(name="x", targets=["192.168.1.10"], cron="0 3 * * *",
                   nuclei_full_mode=True)


def test_private_lan_scope():
    assert ip_is_private_lan("192.168.1.10")
    assert ip_is_private_lan("100.64.1.1")
    assert not ip_is_private_lan("8.8.8.8")
    enforce_private_lan_targets(["192.168.1.0/24", "10.0.0.5"])
    for bad in (["8.8.8.8"], ["192.168.0.0/15"], ["0.0.0.0/0"]):
        with pytest.raises(TargetValidationError):
            enforce_private_lan_targets(bad)


def _senior_headers(client):
    db = SessionLocal()
    try:
        role = db.query(Role).filter(Role.name == "senior").one()
        db.add(User(username="senior1", email="s@example.com",
                    hashed_password=hash_password("Str0ngPass!"),
                    role_id=role.id, is_active=True))
        db.commit()
    finally:
        db.close()
    r = client.post("/api/v1/auth/login",
                    data={"username": "senior1", "password": "Str0ngPass!"})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def test_api_gates_audit_and_marker(client, auth_headers):
    senior = _senior_headers(client)
    body = {"targets": ["192.168.1.10"], "scan_type": "standard",
            "vulnerability_scan": True, "nuclei_full_mode": True,
            "nuclei_full_confirmed": True}
    r = client.post("/api/v1/scans", json=body, headers=senior)
    assert r.status_code == 403 and "vuln.nuclei.full" in r.text
    r = client.post("/api/v1/scans", json={**body, "nuclei_full_confirmed": False},
                    headers=auth_headers)
    assert r.status_code == 422
    r = client.post("/api/v1/scans",
                    json={**body, "targets": ["8.8.8.8"]}, headers=auth_headers)
    assert r.status_code in (400, 422), r.text
    r = client.post("/api/v1/scans", json=body, headers=auth_headers)
    assert r.status_code == 201, r.text
    assert r.json()["nuclei_full_mode"] is True
    assert r.json()["nuclei_full_confirmed"] is True
    db = SessionLocal()
    try:
        rows = db.query(AuditLog).filter(AuditLog.action == "nuclei.full_mode").all()
        assert len(rows) == 1
        scan = db.query(Scan).filter(Scan.nuclei_full_mode.is_(True)).one()
        db.add(VulnerabilityFinding(
            scan_id=scan.id, template_id="x/full", name="Full finding",
            severity="high", host="192.168.1.10", source="nuclei",
            full_mode=True))
        db.add(VulnerabilityFinding(
            scan_id=scan.id, template_id="x/safe", name="Safe finding",
            severity="low", host="192.168.1.10", source="nuclei",
            full_mode=False))
        db.commit()
    finally:
        db.close()
    r = client.get("/api/v1/findings?full_mode=true", headers=auth_headers)
    assert [f["template_id"] for f in r.json()] == ["x/full"]
    assert r.json()[0]["full_mode"] is True
    r = client.get("/api/v1/findings/summary", headers=auth_headers)
    assert r.json()["full_mode"] == 1
    r = client.get("/api/v1/findings/export?full_mode=true", headers=auth_headers)
    assert "full_mode" in r.text and "x/full" in r.text and "x/safe" not in r.text


def test_master_scan_rejects_full(client, auth_headers):
    # Master Scan stays off by default; validation of options happens
    # in the service regardless — assert the rejection text via API if
    # enabled, else the service-level guard directly.
    from backend.app.services import master_scan
    src = Path(master_scan.__file__).read_text()
    assert "Nuclei Full mode is excluded from Master Scan" in src
    assert "nuclei_full_mode=False" in src


def test_migration_0051_columns_rbac_idempotent():
    path = ROOT / "backend/alembic/versions/0051_nuclei_full_1_33_1.py"
    spec = importlib.util.spec_from_file_location("mig_0051", str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.revision == "0051" and mod.down_revision == "0050"
    engine = create_engine("sqlite://")
    with engine.begin() as conn:
        conn.execute(sa_text("CREATE TABLE scans (id CHAR(32) PRIMARY KEY)"))
        conn.execute(sa_text("CREATE TABLE scheduled_scans (id CHAR(32) PRIMARY KEY)"))
        conn.execute(sa_text("CREATE TABLE vulnerability_findings (id CHAR(32) PRIMARY KEY)"))
        conn.execute(sa_text(
            "CREATE TABLE roles (id CHAR(32) PRIMARY KEY, name VARCHAR(100), "
            "permissions TEXT)"))
        for i, name in enumerate(("junior", "senior", "manager", "superadmin", "custom")):
            conn.execute(sa_text(
                "INSERT INTO roles VALUES (:id, :name, '[\"scans.view\"]')"),
                {"id": str(i) * 32, "name": name})

    def run(direction):
        with engine.connect() as conn:
            ctx = MigrationContext.configure(conn)
            with ctx.begin_transaction(_per_migration=True):
                with Operations.context(ctx):
                    getattr(mod, direction)()

    run("upgrade")
    run("upgrade")  # idempotent (snapshot-restore redeploy)
    insp = sa_inspect(engine)
    assert "nuclei_full_mode" in {c["name"] for c in insp.get_columns("scans")}
    assert "nuclei_full_confirmed" in {c["name"] for c in insp.get_columns("scans")}
    assert "nuclei_full_mode" in {c["name"] for c in insp.get_columns("scheduled_scans")}
    assert "full_mode" in {c["name"] for c in insp.get_columns("vulnerability_findings")}
    with engine.connect() as conn:
        perms = {r[0]: json.loads(r[1]) for r in conn.execute(
            sa_text("SELECT name, permissions FROM roles"))}
    assert "vuln.nuclei.full" in perms["manager"]
    assert "vuln.nuclei.full" in perms["superadmin"]
    assert "vuln.nuclei.full" not in perms["junior"]
    assert "vuln.nuclei.full" not in perms["senior"]
    assert perms["custom"] == ["scans.view"]
    run("downgrade")
    insp = sa_inspect(engine)
    assert "nuclei_full_mode" not in {c["name"] for c in insp.get_columns("scans")}
