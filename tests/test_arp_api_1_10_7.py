"""ARP sync backend core tests (MosNIC 1.10.7, migration 0031).

Covers: the 0031 migration up/down on a scratch SQLite DB (tables,
RBAC backfill, downgrade keeps device MACs), the shared Fernet vault
(round-trip, wrong-key -> None, fingerprint, TOTP wrappers intact),
RBAC on the API (junior cannot create, senior can, unauth 401),
the ASA+SNMP 400, secrets masked on GET / never in audit rows,
"********" means unchanged on PUT, and delete keeping device MACs.

Service-backed endpoints (test / sync-now success / sync-all /
conflicts / resolve) call services/arp_sync.py, owned by agent B2:
when that module has not landed yet they answer 503, and the tests
below assert exactly that instead of stubbing the service. The
permission/validation checks on those endpoints (403/400/404/409)
run before the service call, so they are asserted unconditionally.

Fake credential values only ("test-community" etc.); own-network
fixture IPs only (192.168.x / 10.x).
"""
from __future__ import annotations

import importlib.util
import json
import uuid
from pathlib import Path

import pytest
from sqlalchemy import create_engine, inspect, text
from alembic.operations import Operations
from alembic.runtime.migration import MigrationContext

from backend.app.database import Base, SessionLocal, engine
from backend.app.models import ArpSource, ArpSyncRun, AuditLog, Device
from backend.app.permissions import ALL_PERMISSIONS, BASE_ROLES
from backend.app.services.secrets import (
    decrypt_secret, encrypt_secret, secret_fingerprint,
)
from backend.app.services.seed import seed_profiles

ROOT = Path(__file__).resolve().parents[1]
MIGRATION_PATH = ROOT / "backend" / "alembic" / "versions" / "0031_arp_sync_1_10_7.py"


def _load_migration():
    spec = importlib.util.spec_from_file_location("mig_0031_arp_sync", MIGRATION_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _run(mod, direction: str, eng):
    """Run one migration module's upgrade()/downgrade() on SQLite —
    the test_migrations_downgrade.py pattern (plain connect() +
    ctx.begin_transaction(_per_migration=True))."""
    from alembic import op as real_op
    with eng.connect() as conn:
        ctx = MigrationContext.configure(conn)
        with ctx.begin_transaction(_per_migration=True):
            with Operations.context(ctx):
                getattr(mod, direction)()


# --- migration (scratch DB) -------------------------------------------------

def test_migration_0031_up_down_up_on_sqlite():
    mod = _load_migration()
    assert mod.revision == "0031"
    assert mod.down_revision == "0030"
    eng = create_engine("sqlite://")
    with eng.begin() as conn:
        conn.execute(text(
            "CREATE TABLE roles (id CHAR(32) PRIMARY KEY, name VARCHAR(100),"
            " permissions TEXT)"))
        conn.execute(text(
            "CREATE TABLE devices (id CHAR(32) PRIMARY KEY,"
            " mac_address VARCHAR(17), mac_vendor VARCHAR(255))"))
        for name, perms in (
                ("junior", ["dashboard.view"]),
                ("senior", ["dashboard.view", "scans.view"]),
                ("manager", ["dashboard.view"]),
                ("superadmin", ["dashboard.view"]),
                ("custom-role", [])):
            conn.execute(text(
                "INSERT INTO roles (id, name, permissions) VALUES (:id, :name, :perms)"),
                {"id": uuid.uuid4().hex, "name": name,
                 "perms": json.dumps(perms)})
        conn.execute(text(
            "INSERT INTO devices (id, mac_address, mac_vendor)"
            " VALUES (:id, 'AA:BB:CC:DD:EE:FF', 'Epson')"),
            {"id": uuid.uuid4().hex})

    _run(mod, "upgrade", eng)
    tables = set(inspect(eng).get_table_names())
    assert {"arp_sources", "arp_sync_runs", "arp_entries"} <= tables
    src_cols = {c["name"] for c in inspect(eng).get_columns("arp_sources")}
    assert {"id", "name", "kind", "method", "host", "port", "username",
            "api_key", "secret_encrypted", "auth_protocol", "priv_protocol",
            "security_level", "context", "engine_id", "ssh_key_encrypted",
            "tls_fingerprint", "enabled", "priority", "interval_minutes",
            "last_sync_at", "last_sync_status", "last_sync_rows",
            "last_error", "created_by", "created_at"} <= src_cols
    run_cols = {c["name"] for c in inspect(eng).get_columns("arp_sync_runs")}
    assert {"id", "source_id", "status", "started_at", "ended_at",
            "rows_seen", "rows_new_mac", "rows_updated", "rows_conflicted",
            "rows_skipped", "error"} <= run_cols
    entry_cols = {c["name"] for c in inspect(eng).get_columns("arp_entries")}
    # conflict_status is the 0031 addition beyond the brief's key
    # columns (the conflict record, brief §4.2 rule 3).
    assert {"id", "ip", "mac", "source_id", "interface", "hostname",
            "first_seen_at", "last_seen_at", "conflict_status"} <= entry_cols

    # RBAC backfill: junior gets view only; senior/manager/superadmin
    # get all three; custom roles untouched.
    with eng.connect() as conn:
        perms = {r.name: json.loads(r.permissions) for r in
                 conn.execute(text("SELECT name, permissions FROM roles"))}
    assert perms["junior"] == ["dashboard.view", "arpsync.view"]
    assert perms["senior"] == ["dashboard.view", "scans.view",
                               "arpsync.view", "arpsync.manage", "arpsync.sync"]
    assert perms["manager"] == ["dashboard.view",
                                "arpsync.view", "arpsync.manage", "arpsync.sync"]
    assert perms["superadmin"] == ["dashboard.view",
                                   "arpsync.view", "arpsync.manage", "arpsync.sync"]
    assert perms["custom-role"] == []

    _run(mod, "downgrade", eng)
    tables = set(inspect(eng).get_table_names())
    assert not ({"arp_sources", "arp_sync_runs", "arp_entries"} & tables)
    with eng.connect() as conn:
        perms = {r.name: json.loads(r.permissions) for r in
                 conn.execute(text("SELECT name, permissions FROM roles"))}
        assert all("arpsync." not in p for ps in perms.values() for p in ps)
        # Downgrade must NOT null device MACs (brief §10 layer 2).
        dev = conn.execute(text("SELECT mac_address, mac_vendor FROM devices")).one()
        assert dev.mac_address == "AA:BB:CC:DD:EE:FF"
        assert dev.mac_vendor == "Epson"

    # Re-runnable after a downgrade.
    _run(mod, "upgrade", eng)
    assert {"arp_sources", "arp_sync_runs", "arp_entries"} <= set(
        inspect(eng).get_table_names())


# --- vault ------------------------------------------------------------------

def test_vault_round_trip_wrong_key_and_fingerprint():
    enc = encrypt_secret("test-community")
    assert enc != "test-community"
    assert decrypt_secret(enc) == "test-community"
    assert decrypt_secret(None) is None
    assert decrypt_secret("") is None
    assert decrypt_secret("not-a-fernet-token") is None
    # A ciphertext made under a different key must fail, not raise.
    from cryptography.fernet import Fernet
    other = Fernet(Fernet.generate_key()).encrypt(b"test-community").decode()
    assert decrypt_secret(other) is None
    # Fingerprint is stable and 12 hex chars.
    assert secret_fingerprint("test-community") == secret_fingerprint("test-community")
    assert len(secret_fingerprint("test-community")) == 12
    assert secret_fingerprint("test-community") != secret_fingerprint("other-value")
    # TOTP wrappers still round-trip through the shared derivation.
    from backend.app.services.totp import decrypt_totp_secret, encrypt_totp_secret
    assert decrypt_totp_secret(encrypt_totp_secret("JBSWY3DPEHPK3PXP")) == "JBSWY3DPEHPK3PXP"
    assert decrypt_totp_secret("not-a-fernet-token") is None


# --- HTTP: one shared app + four base-role users (test_rbac pattern) --------

def _db():
    return SessionLocal()


def _headers_for(client, username, password="Str0ngPass!"):
    r = client.post("/api/v1/auth/login", data={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


@pytest.fixture(scope="module")
def env():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    s = SessionLocal()
    seed_profiles(s)
    s.close()
    from fastapi.testclient import TestClient

    from backend.app.main import app

    with TestClient(app) as client:
        r = client.post("/api/v1/setup", json={
            "username": "admin", "email": "admin@example.com", "password": "Str0ngPass!"})
        assert r.status_code in (200, 201), r.text
        admin_headers = _headers_for(client, "admin")
        headers = {"superadmin": admin_headers}
        for role in ("junior", "senior", "manager"):
            username = f"arp_{role}"
            r = client.post("/api/v1/users", json={
                "username": username, "email": f"{username}@example.com",
                "password": "Str0ngPass!", "role": role}, headers=admin_headers)
            assert r.status_code == 201, r.text
            headers[role] = _headers_for(client, username)
        yield {"client": client, "headers": headers}
    Base.metadata.drop_all(bind=engine)


def _mk_source(client, headers, name=None, **overrides):
    payload = {"name": name or f"src-{uuid.uuid4().hex[:8]}",
               "kind": "opnsense", "method": "api", "host": "192.168.1.1"}
    payload.update(overrides)
    return client.post("/api/v1/arp-sources", json=payload, headers=headers)


def _service_present() -> bool:
    return importlib.util.find_spec("backend.app.services.arp_sync") is not None


def test_rbac_catalogue_has_arpsync_keys():
    assert {"arpsync.view", "arpsync.manage", "arpsync.sync"} <= set(ALL_PERMISSIONS)
    assert "arpsync.view" in BASE_ROLES["junior"]["permissions"]
    assert "arpsync.manage" not in BASE_ROLES["junior"]["permissions"]
    assert "arpsync.sync" not in BASE_ROLES["junior"]["permissions"]
    assert {"arpsync.manage", "arpsync.sync"} <= set(BASE_ROLES["senior"]["permissions"])
    assert {"arpsync.view", "arpsync.manage", "arpsync.sync"} <= set(
        BASE_ROLES["manager"]["permissions"])
    assert {"arpsync.view", "arpsync.manage", "arpsync.sync"} <= set(
        BASE_ROLES["superadmin"]["permissions"])


def test_rbac_list_create_and_unauth(env):
    client, headers = env["client"], env["headers"]
    # Unauthenticated -> 401.
    r = client.get("/api/v1/arp-sources")
    assert r.status_code == 401, r.text
    # Junior can list (view) but cannot create.
    r = client.get("/api/v1/arp-sources", headers=headers["junior"])
    assert r.status_code == 200, r.text
    assert r.json() == []
    r = client.post("/api/v1/arp-sources",
                    json={"name": "junior-nope", "kind": "opnsense",
                          "method": "api", "host": "192.168.1.1"},
                    headers=headers["junior"])
    assert r.status_code == 403, r.text
    # Senior can create; manager too.
    r = _mk_source(client, headers["senior"], name="senior-ok")
    assert r.status_code == 201, r.text
    assert r.json()["name"] == "senior-ok"
    r = _mk_source(client, headers["manager"], name="manager-ok")
    assert r.status_code == 201, r.text


def test_kind_method_validation(env):
    client, headers = env["client"], env["headers"]
    senior = headers["senior"]
    # ASA + SNMP is forbidden by the brief (ASA exposes no ARP over SNMP).
    r = _mk_source(client, senior, name="asa-snmp", kind="cisco-asa", method="snmp",
                   host="192.168.1.2")
    assert r.status_code == 400, r.text
    assert "ASA" in r.text and "SNMP" in r.text
    # ASA + SSH is the only ASA method.
    r = _mk_source(client, senior, name="asa-ssh", kind="cisco-asa", method="ssh",
                   host="192.168.1.2", username="mosnic")
    assert r.status_code == 201, r.text
    # OPNsense accepts all three methods; IOS rejects api.
    for method in ("api", "ssh", "snmp"):
        r = _mk_source(client, senior, kind="opnsense", method=method,
                       host="192.168.1.1")
        assert r.status_code == 201, (method, r.text)
    r = _mk_source(client, senior, kind="cisco-ios", method="api", host="192.168.1.3")
    assert r.status_code == 400, r.text
    r = _mk_source(client, senior, kind="not-a-kind", method="ssh", host="192.168.1.3")
    assert r.status_code == 400, r.text
    # Duplicate name is a 400; interval under 5 minutes is a 400.
    r = _mk_source(client, senior, name="asa-ssh")
    assert r.status_code == 400, r.text
    r = _mk_source(client, senior, interval_minutes=2)
    assert r.status_code == 400, r.text
    r = _mk_source(client, senior, interval_minutes=15)
    assert r.status_code == 201, r.text


def test_secrets_masked_and_never_in_audit(env):
    client, headers = env["client"], env["headers"]
    senior = headers["senior"]
    r = _mk_source(client, senior, name="masked-src",
                   api_key="test-api-key", secret="test-api-secret")
    assert r.status_code == 201, r.text
    body = r.json()
    # Create returns the masked placeholder only — never the real value.
    assert body["secret"] == "********"
    assert body["api_key"] == "********"
    assert "test-api-secret" not in r.text and "test-api-key" not in r.text
    sid = body["id"]
    # GET list and GET one: masked, never the real value.
    for resp in (client.get("/api/v1/arp-sources", headers=senior),
                 client.get(f"/api/v1/arp-sources/{sid}", headers=headers["junior"])):
        assert resp.status_code == 200, resp.text
        assert "test-api-secret" not in resp.text
        assert "test-api-key" not in resp.text
        row = resp.json() if isinstance(resp.json(), dict) else resp.json()[0]
        assert row["secret"] == "********"
    # No audit description ever contains a secret.
    s = _db()
    try:
        descs = [a.description for a in
                 s.query(AuditLog).filter(AuditLog.component == "arp_sync").all()]
    finally:
        s.close()
    assert descs, "expected arp_sync audit rows"
    assert not any("test-api-secret" in d or "test-api-key" in d for d in descs)
    # The stored value does decrypt back (vault works end to end).
    s = _db()
    try:
        row = s.query(ArpSource).filter(ArpSource.id == uuid.UUID(sid)).one()
        assert decrypt_secret(row.secret_encrypted) == "test-api-secret"
        assert row.api_key == "test-api-key"
    finally:
        s.close()


def test_put_masked_means_unchanged(env):
    client, headers = env["client"], env["headers"]
    senior = headers["senior"]
    r = _mk_source(client, senior, name="put-src", secret="test-community",
                   api_key="test-api-key")
    assert r.status_code == 201, r.text
    sid = r.json()["id"]

    def _stored():
        s = _db()
        try:
            row = s.query(ArpSource).filter(ArpSource.id == uuid.UUID(sid)).one()
            return decrypt_secret(row.secret_encrypted), row.api_key
        finally:
            s.close()

    assert _stored() == ("test-community", "test-api-key")
    # Masked values on PUT leave the stored credential alone.
    r = client.put(f"/api/v1/arp-sources/{sid}",
                   json={"name": "put-src-renamed", "secret": "********",
                         "api_key": "********"}, headers=senior)
    assert r.status_code == 200, r.text
    assert r.json()["name"] == "put-src-renamed"
    assert r.json()["secret"] == "********"
    assert _stored() == ("test-community", "test-api-key")
    # A new value re-encrypts; an empty string clears.
    r = client.put(f"/api/v1/arp-sources/{sid}",
                   json={"secret": "test-community-2"}, headers=senior)
    assert r.status_code == 200, r.text
    assert _stored()[0] == "test-community-2"
    r = client.put(f"/api/v1/arp-sources/{sid}",
                   json={"secret": ""}, headers=senior)
    assert r.status_code == 200, r.text
    assert r.json()["secret"] is None
    assert _stored()[0] is None


def test_delete_keeps_device_macs(env):
    client, headers = env["client"], env["headers"]
    senior = headers["senior"]
    r = _mk_source(client, senior, name="del-src")
    assert r.status_code == 201, r.text
    sid = r.json()["id"]
    s = _db()
    try:
        dev = Device(ip="192.168.1.99", hostname="del-test.local",
                     mac_address="AA:BB:CC:DD:EE:99", mac_vendor="Epson",
                     status="active")
        run = ArpSyncRun(source_id=uuid.UUID(sid), status="completed",
                         rows_seen=1, rows_new_mac=1)
        s.add_all([dev, run])
        s.commit()
        run_id = str(run.id)
    finally:
        s.close()
    r = client.delete(f"/api/v1/arp-sources/{sid}", headers=senior)
    assert r.status_code == 200, r.text
    assert "stay in the inventory" in r.json()["message"]
    s = _db()
    try:
        assert s.query(ArpSource).filter(ArpSource.id == uuid.UUID(sid)).first() is None
        assert s.query(ArpSyncRun).filter(ArpSyncRun.id == uuid.UUID(run_id)).first() is None
        dev = s.query(Device).filter(Device.ip == "192.168.1.99").one()
        assert dev.mac_address == "AA:BB:CC:DD:EE:99"
        assert dev.mac_vendor == "Epson"
    finally:
        s.close()
    # Junior cannot delete; unknown id is a 404.
    r = _mk_source(client, senior, name="del-src-2")
    sid2 = r.json()["id"]
    r = client.delete(f"/api/v1/arp-sources/{sid2}", headers=headers["junior"])
    assert r.status_code == 403, r.text
    r = client.delete(f"/api/v1/arp-sources/{uuid.uuid4()}", headers=senior)
    assert r.status_code == 404, r.text


def test_runs_pagination_and_filter(env):
    client, headers = env["client"], env["headers"]
    senior = headers["senior"]
    r1 = _mk_source(client, senior, name="runs-src-1")
    r2 = _mk_source(client, senior, name="runs-src-2")
    sid1, sid2 = r1.json()["id"], r2.json()["id"]
    s = _db()
    try:
        for sid, n in ((sid1, 3), (sid2, 1)):
            for _ in range(n):
                s.add(ArpSyncRun(source_id=uuid.UUID(sid), status="completed",
                                 rows_seen=5))
        s.commit()
    finally:
        s.close()
    r = client.get(f"/api/v1/arp-sources/runs?source_id={sid1}",
                   headers=headers["junior"])
    assert r.status_code == 200, r.text
    assert r.headers["X-Total-Count"] == "3"
    assert len(r.json()) == 3
    assert all(row["source_id"] == sid1 for row in r.json())
    r = client.get("/api/v1/arp-sources/runs?skip=3&limit=1", headers=senior)
    assert r.status_code == 200, r.text
    assert r.headers["X-Total-Count"] == "4"
    assert len(r.json()) == 1
    # Unknown source -> 404; malformed UUID -> 400.
    r = client.get(f"/api/v1/arp-sources/runs?source_id={uuid.uuid4()}", headers=senior)
    assert r.status_code == 404, r.text
    r = client.get("/api/v1/arp-sources/runs?source_id=nope", headers=senior)
    assert r.status_code == 400, r.text


def test_sync_now_409_when_already_running(env):
    client, headers = env["client"], env["headers"]
    r = _mk_source(client, headers["senior"], name="busy-src")
    sid = r.json()["id"]
    s = _db()
    try:
        s.add(ArpSyncRun(source_id=uuid.UUID(sid), status="running"))
        s.commit()
    finally:
        s.close()
    r = client.post(f"/api/v1/arp-sources/{sid}/sync-now", headers=headers["junior"])
    assert r.status_code == 403, r.text  # permission is checked first
    r = client.post(f"/api/v1/arp-sources/{sid}/sync-now", headers=headers["senior"])
    assert r.status_code == 409, r.text
    assert "already running" in r.text


def test_service_backed_paths_through_api(env, monkeypatch):
    """End-to-end through the API once B2's service has landed:
    test / sync-now / conflicts / resolve / sync-all, with the
    fetch stubbed at the service boundary (B2's own stub shape).
    Key assertion: exactly ONE audit row per sync and per conflict
    resolution — the service owns those audit rows, the API does
    not re-audit them."""
    if not _service_present():
        pytest.skip("services/arp_sync.py has not landed yet")
    from backend.app.models import ArpEntry
    from backend.app.services import arp_sync
    from backend.app.services.arp_clients import ArpRow, FetchResult

    client, headers = env["client"], env["headers"]
    senior = headers["senior"]
    PI_MAC = "B8:27:EB:00:11:22"

    def _audit_count(action):
        s = _db()
        try:
            return s.query(AuditLog).filter(AuditLog.action == action).count()
        finally:
            s.close()

    r = _mk_source(client, senior, name="svc-live-src")
    assert r.status_code == 201, r.text
    sid = r.json()["id"]
    s = _db()
    try:
        s.add(Device(ip="192.168.1.50", hostname="svc-live.local", status="active"))
        s.commit()
    finally:
        s.close()
    monkeypatch.setattr(
        arp_sync, "fetch_rows_for_source",
        lambda source, **kw: FetchResult(
            rows=[ArpRow(ip="192.168.1.50", mac=PI_MAC, interface="lan")]))
    # Test: ok, 1 row, exactly one audit row.
    before = _audit_count("arp_source_tested")
    r = client.post(f"/api/v1/arp-sources/{sid}/test", headers=senior)
    assert r.status_code == 200, r.text
    assert r.json()["ok"] is True
    assert r.json()["rows_would_return"] == 1
    assert _audit_count("arp_source_tested") == before + 1
    # Sync now: completed, 1 new MAC, exactly one audit row.
    before = _audit_count("arp_sync_completed")
    r = client.post(f"/api/v1/arp-sources/{sid}/sync-now", headers=senior)
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "completed"
    assert (r.json()["rows_seen"], r.json()["rows_new_mac"]) == (1, 1)
    assert _audit_count("arp_sync_completed") == before + 1
    s = _db()
    try:
        dev = s.query(Device).filter(Device.ip == "192.168.1.50").one()
        assert dev.mac_address == PI_MAC
        assert dev.mac_vendor == "Raspberry Pi Foundation"
    finally:
        s.close()
    # Conflict: device with a different stored MAC + pending entry.
    s = _db()
    try:
        s.add(Device(ip="192.168.1.51", hostname="conflict.local",
                     mac_address="AA:BB:CC:DD:EE:51", status="active"))
        s.add(ArpEntry(ip="192.168.1.51", mac=PI_MAC,
                       source_id=uuid.UUID(sid), interface="lan",
                       conflict_status="pending"))
        s.commit()
        entry_id = str(s.query(ArpEntry).filter(
            ArpEntry.ip == "192.168.1.51").one().id)
    finally:
        s.close()
    r = client.get("/api/v1/arp-sources/conflicts", headers=headers["junior"])
    assert r.status_code == 200, r.text
    assert any(item["entry_id"] == entry_id for item in r.json())
    before = _audit_count("arp_conflict_resolved")
    r = client.post(f"/api/v1/arp-sources/conflicts/{entry_id}/resolve",
                    json={"action": "accept"}, headers=senior)
    assert r.status_code == 200, r.text
    assert r.json()["action"] == "accept"
    assert _audit_count("arp_conflict_resolved") == before + 1
    s = _db()
    try:
        dev = s.query(Device).filter(Device.ip == "192.168.1.51").one()
        assert dev.mac_address == PI_MAC
    finally:
        s.close()
    # Unknown entry resolves to 404, not a 500.
    r = client.post(f"/api/v1/arp-sources/conflicts/{uuid.uuid4()}/resolve",
                    json={"action": "accept"}, headers=senior)
    assert r.status_code == 404, r.text
    # Sync all: one run per enabled source. Every run completes —
    # except a source that already has a running run left over by
    # test_sync_now_409_when_already_running, whose existing running
    # run is returned by design (service docstring).
    s = _db()
    try:
        enabled = s.query(ArpSource).filter(ArpSource.enabled.is_(True)).count()
        busy = {str(row.source_id) for row in s.query(ArpSyncRun).filter(
            ArpSyncRun.status == "running").all()}
    finally:
        s.close()
    r = client.post("/api/v1/arp-sources/sync-all", headers=senior)
    assert r.status_code == 200, r.text
    assert len(r.json()["runs"]) == enabled
    assert all(run["status"] == "completed"
               for run in r.json()["runs"] if run["source_id"] not in busy)


def test_service_endpoints_503_until_b2_lands(env):
    """test / sync-all / conflicts / resolve call the B2 service.
    Until it exists they answer 503 (never a stubbed result); the
    permission/validation gates in front of them are asserted too."""
    if _service_present():
        pytest.skip("services/arp_sync.py has landed — B2-owned paths apply")
    client, headers = env["client"], env["headers"]
    senior, junior = headers["senior"], headers["junior"]
    r = _mk_source(client, senior, name="svc-src")
    sid = r.json()["id"]
    # Permission gates still fire before the service is reached.
    # (conflicts is a view endpoint, so junior passes its gate and
    # reaches the missing service instead.)
    assert client.post(f"/api/v1/arp-sources/{sid}/test", headers=junior).status_code == 403
    assert client.post("/api/v1/arp-sources/sync-all", headers=junior).status_code == 403
    assert client.get("/api/v1/arp-sources/conflicts", headers=junior).status_code == 503
    # With the right permission, the missing service is an honest 503.
    assert client.post(f"/api/v1/arp-sources/{sid}/test", headers=senior).status_code == 503
    assert client.post("/api/v1/arp-sources/sync-all", headers=senior).status_code == 503
    assert client.get("/api/v1/arp-sources/conflicts", headers=senior).status_code == 503
    # Resolve validates the action before touching the service.
    assert client.post(f"/api/v1/arp-sources/conflicts/{uuid.uuid4()}/resolve",
                       json={"action": "bogus"}, headers=senior).status_code == 400
    assert client.post(f"/api/v1/arp-sources/conflicts/{uuid.uuid4()}/resolve",
                       json={"action": "accept"}, headers=senior).status_code == 503
    # Unknown source is a 404 even with the service missing.
    assert client.post(f"/api/v1/arp-sources/{uuid.uuid4()}/test",
                       headers=senior).status_code == 404
