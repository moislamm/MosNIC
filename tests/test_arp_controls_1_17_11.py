"""ARP sync controls tests (MosNIC 1.17.11, arp-sync-controls-brief.md).

Covers: the arp_runs_keep_last setting (default 5, validation 0–100,
manager cannot PUT it — scope_keys defence), retention keep-last-N
per source (keeps the newest N completed/failed runs, never a
running run, never entries; 0 = keep all; a failed sync does not
prune), the entries list filters (§5.1), the runs filters (§5.2),
the scoped purges (§4 — unscoped is a 400, missing purge.run is a
403, pending conflicts and running runs are skipped and counted,
audit rows name the scope, devices keep their MACs), the retention
endpoint, global-search parity for the new key, and the §10.10
hard-constraint grep test (the retention prune is reachable only
from run_sync_for_source's completion path; no purge endpoint is
called from anywhere but the API module).

Fixture IPs are 192.168.99.x / 10.x — RFC1918, never the real
inventory. Tests seed through SessionLocal directly (the conftest
`db` fixture would drop the module env's users) and use unique
source names/IPs per test so tests do not interfere.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from backend.app.database import Base, SessionLocal, engine
from backend.app.models import (
    ArpEntry, ArpSource, ArpSyncRun, AuditLog, Device, Setting,
)
from backend.app.services.arp_clients import ArpRow, FetchResult
from backend.app.services import arp_sync
from backend.app.services.arp_sync import run_sync_for_source
from backend.app.services.secrets import encrypt_secret
from backend.app.services.seed import seed_profiles

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime.utcnow()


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
            username = f"ctl_{role}"
            r = client.post("/api/v1/users", json={
                "username": username, "email": f"{username}@example.com",
                "password": "Str0ngPass!", "role": role}, headers=admin_headers)
            assert r.status_code == 201, r.text
            headers[role] = _headers_for(client, username)
        yield {"client": client, "headers": headers}
    Base.metadata.drop_all(bind=engine)


def _source(db, name=None, **overrides):
    src = ArpSource(name=name or f"ctl-{uuid.uuid4().hex[:8]}", kind="opnsense",
                    method="api", host="192.168.1.1", port=443,
                    api_key="<redacted>",
                    secret_encrypted=encrypt_secret("<redacted>"),
                    enabled=True, priority=0)
    for k, v in overrides.items():
        setattr(src, k, v)
    db.add(src)
    db.commit()
    db.refresh(src)
    return src


def _device(db, ip, mac=None, hostname=None, vendor=None):
    dev = Device(ip=ip, mac_address=mac, hostname=hostname, mac_vendor=vendor,
                 status="active")
    db.add(dev)
    db.commit()
    db.refresh(dev)
    return dev


def _entry(db, source, ip, mac, *, interface=None, hostname=None,
           seen_hours_ago=1, conflict_status=None):
    seen = NOW - timedelta(hours=seen_hours_ago)
    row = ArpEntry(ip=ip, mac=mac, source_id=source.id, interface=interface,
                   hostname=hostname, first_seen_at=seen - timedelta(hours=1),
                   last_seen_at=seen, conflict_status=conflict_status)
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def _run(db, source, *, status="completed", started_hours_ago=1,
         ended_hours_ago=None):
    started = NOW - timedelta(hours=started_hours_ago)
    run = ArpSyncRun(source_id=source.id, status=status, started_at=started,
                     ended_at=(NOW - timedelta(hours=ended_hours_ago))
                     if ended_hours_ago is not None else started,
                     rows_seen=1, rows_new_mac=0, rows_updated=0,
                     rows_conflicted=0, rows_skipped=0)
    db.add(run)
    db.commit()
    db.refresh(run)
    return run


def _stub_fetch(monkeypatch, rows):
    result = FetchResult(rows=[ArpRow(**r) if isinstance(r, dict) else r
                               for r in rows])
    monkeypatch.setattr(arp_sync, "fetch_rows_for_source",
                        lambda source, **kw: result)
    return result


def _set_keep(client, headers, value):
    r = client.put("/api/v1/settings", json={"arp_runs_keep_last": str(value)},
                   headers=headers)
    assert r.status_code == 200, r.text
    return r


def _audit(db, action):
    return db.query(AuditLog).filter(AuditLog.action == action).all()


# --- settings ---------------------------------------------------------------

def test_setting_default_and_validation(env):
    client, headers = env["client"], env["headers"]
    # Default is "5" (brief §3.1).
    r = client.get("/api/v1/settings", headers=headers["superadmin"])
    assert r.status_code == 200, r.text
    assert r.json()["arp_runs_keep_last"] == "5"
    # Valid values save.
    for value in ("5", "0", "100", "2"):
        r = client.put("/api/v1/settings", json={"arp_runs_keep_last": value},
                       headers=headers["superadmin"])
        assert r.status_code == 200, r.text
        assert r.json()["arp_runs_keep_last"] == value
    _set_keep(client, headers["superadmin"], 5)
    # Out of range / not an integer is a 400.
    for bad in ("101", "-1", "x", "1.5"):
        r = client.put("/api/v1/settings", json={"arp_runs_keep_last": bad},
                       headers=headers["superadmin"])
        assert r.status_code == 400, (bad, r.text)
    # Junior cannot read /settings at all (settings.view is
    # manager+); manager cannot PUT settings at all (settings.edit
    # is superadmin-only) — the section Save is disabled for them
    # in the UI, and the API refuses here too.
    r = client.get("/api/v1/settings", headers=headers["junior"])
    assert r.status_code == 403, r.text
    r = client.put("/api/v1/settings", json={"arp_runs_keep_last": "3"},
                   headers=headers["manager"])
    assert r.status_code == 403, r.text
    assert "settings.edit" in r.text
    # The value survived the rejected writes.
    r = client.get("/api/v1/settings", headers=headers["superadmin"])
    assert r.json()["arp_runs_keep_last"] == "5"


def test_retention_endpoint(env):
    client, headers = env["client"], env["headers"]
    # Junior holds arpsync.view but not settings.view — the retention
    # value is readable here (brief §3.5).
    r = client.get("/api/v1/arp-sources/retention", headers=headers["junior"])
    assert r.status_code == 200, r.text
    assert r.json() == {"arp_runs_keep_last": 5}
    _set_keep(client, headers["superadmin"], 2)
    r = client.get("/api/v1/arp-sources/retention", headers=headers["junior"])
    assert r.json() == {"arp_runs_keep_last": 2}
    _set_keep(client, headers["superadmin"], 5)
    r = client.get("/api/v1/arp-sources/retention")
    assert r.status_code == 401, r.text


# --- retention --------------------------------------------------------------

def test_retention_keeps_last_n_and_never_prunes_running_or_entries(env, monkeypatch):
    client, headers = env["client"], env["headers"]
    db = _db()
    src = _source(db, name="ctl-retention")
    # Five completed runs, oldest first.
    old = [_run(db, src, status="completed", started_hours_ago=h)
           for h in (50, 40, 30, 20, 10)]
    e1 = _entry(db, src, "192.168.98.10", "AA:BB:CC:DD:EE:01", seen_hours_ago=1)
    e2 = _entry(db, src, "192.168.98.11", "AA:BB:CC:DD:EE:02", seen_hours_ago=2)
    _set_keep(client, headers["superadmin"], 2)
    _stub_fetch(monkeypatch, [])
    run = run_sync_for_source(db, src, triggered_by="test")
    assert run.status == "completed"
    remaining = (db.query(ArpSyncRun).filter(ArpSyncRun.source_id == src.id)
                 .order_by(ArpSyncRun.started_at.desc()).all())
    # Newest 2 completed (the new run + the newest old one).
    assert [r.status for r in remaining] == ["completed", "completed"]
    assert remaining[0].id == run.id
    assert remaining[1].id == old[-1].id
    # The three older completed runs are gone.
    assert db.query(ArpSyncRun).filter(ArpSyncRun.id.in_(
        [r.id for r in old[:3]])).count() == 0
    # Entries are live state — untouched by retention.
    assert db.query(ArpEntry).filter(ArpEntry.id.in_([e1.id, e2.id])).count() == 2
    # One audit row, naming the source and the keep count.
    rows = _audit(db, "arp_runs_pruned")
    assert len(rows) >= 1
    assert "ctl-retention" in rows[-1].description
    assert "keeping the last 2" in rows[-1].description
    # Clean up this test's own entries so later tests in the file
    # see only their own data.
    db.delete(e1)
    db.delete(e2)
    db.commit()
    db.close()
    _set_keep(client, headers["superadmin"], 5)


def test_prune_never_deletes_a_running_run(env):
    """The running-row bound, tested against prune_old_runs directly:
    run_sync_for_source refuses to start a sync while a run is
    already running for that source, so the prune's running-skip can
    only be exercised below the sync entry point."""
    db = _db()
    src = _source(db, name="ctl-prune-running")
    old = [_run(db, src, status="completed", started_hours_ago=h)
           for h in (50, 40, 30, 20, 10)]
    running = _run(db, src, status="running", started_hours_ago=60)
    deleted = arp_sync.prune_old_runs(db, src, 2, "test")
    assert deleted == 3
    remaining = (db.query(ArpSyncRun).filter(ArpSyncRun.source_id == src.id)
                 .order_by(ArpSyncRun.started_at.desc()).all())
    # Newest 2 completed + the running run (older than all of them).
    assert [r.status for r in remaining] == ["completed", "completed", "running"]
    assert remaining[2].id == running.id
    db.close()


def test_retention_zero_keeps_all(env, monkeypatch):
    client, headers = env["client"], env["headers"]
    db = _db()
    src = _source(db, name="ctl-retention-zero")
    old = [_run(db, src, status="completed", started_hours_ago=h)
           for h in (30, 20, 10)]
    before = len(_audit(db, "arp_runs_pruned"))
    _set_keep(client, headers["superadmin"], 0)
    _stub_fetch(monkeypatch, [])
    run = run_sync_for_source(db, src, triggered_by="test")
    assert run.status == "completed"
    remaining = db.query(ArpSyncRun).filter(ArpSyncRun.source_id == src.id).all()
    assert len(remaining) == 4  # 3 old + the new one, nothing pruned
    assert len(_audit(db, "arp_runs_pruned")) == before
    db.close()
    _set_keep(client, headers["superadmin"], 5)


def test_retention_failed_sync_does_not_prune(env, monkeypatch):
    client, headers = env["client"], env["headers"]
    db = _db()
    src = _source(db, name="ctl-retention-failed")
    old = [_run(db, src, status="completed", started_hours_ago=h)
           for h in (30, 20, 10)]
    before = len(_audit(db, "arp_runs_pruned"))
    _set_keep(client, headers["superadmin"], 1)

    def _boom(source, **kw):
        raise RuntimeError("no such box")

    monkeypatch.setattr(arp_sync, "fetch_rows_for_source", _boom)
    run = run_sync_for_source(db, src, triggered_by="test")
    assert run.status == "failed"
    remaining = db.query(ArpSyncRun).filter(ArpSyncRun.source_id == src.id).all()
    assert len(remaining) == 4  # 3 old + the failed run, nothing pruned
    assert len(_audit(db, "arp_runs_pruned")) == before
    db.close()
    _set_keep(client, headers["superadmin"], 5)


def test_retention_garbage_setting_falls_back_to_default(env, monkeypatch):
    client, headers = env["client"], env["headers"]
    db = _db()
    src = _source(db, name="ctl-retention-garbage")
    # A hand-edited garbage row (bypassing the API's validation)
    # must fall back to the default 5, never disable the prune.
    row = db.query(Setting).filter(Setting.key == "arp_runs_keep_last").first()
    row.value = "not-a-number"
    db.commit()
    assert arp_sync.get_keep_last(db) == 5
    db.close()
    _set_keep(client, headers["superadmin"], 5)

# --- entries filters (§5.1) -------------------------------------------------

def _seed_entries(env):
    """Two sources + four entries + one device. Returns the ids."""
    db = _db()
    src_a = _source(db, name="ctl-entries-a")
    src_b = _source(db, name="ctl-entries-b")
    dev = _device(db, "192.168.99.10", mac="AA:BB:CC:DD:EE:01",
                  hostname="printer", vendor="Test Vendor")
    e1 = _entry(db, src_a, "192.168.99.10", "AA:BB:CC:DD:EE:01",
                interface="lan", hostname="printer", seen_hours_ago=1,
                conflict_status="pending")
    e2 = _entry(db, src_a, "192.168.99.11", "AA:BB:CC:DD:EE:02",
                interface="lan", hostname="ha", seen_hours_ago=2)
    e3 = _entry(db, src_b, "192.168.99.12", "AA:BB:CC:DD:EE:03",
                interface="opt1", hostname="laptop", seen_hours_ago=25,
                conflict_status="accepted")
    e4 = _entry(db, src_a, "10.0.0.5", "AA:BB:CC:DD:EE:04",
                interface="lan", hostname="other", seen_hours_ago=3,
                conflict_status="kept")
    out = {"src_a": str(src_a.id), "src_b": str(src_b.id),
           "dev": str(dev.id),
           "e1": str(e1.id), "e2": str(e2.id),
           "e3": str(e3.id), "e4": str(e4.id)}
    db.close()
    return out


def _entry_ids(client, headers, params):
    r = client.get("/api/v1/arp-sources/entries", params=params,
                   headers=headers)
    assert r.status_code == 200, r.text
    return [row["id"] for row in r.json()], r.headers.get("X-Total-Count")


def test_entries_list_and_filters(env):
    client, headers = env["client"], env["headers"]
    ids = _seed_entries(env)
    h = headers["junior"]  # view works for every role
    # Whole list: newest last_seen_at first, with the device join.
    r = client.get("/api/v1/arp-sources/entries", headers=h)
    assert r.status_code == 200, r.text
    assert r.headers["X-Total-Count"] == "4"
    rows = r.json()
    assert [row["id"] for row in rows] == [ids["e1"], ids["e2"], ids["e4"], ids["e3"]]
    e1 = rows[0]
    assert e1["device_id"] == ids["dev"] and e1["vendor"] == "Test Vendor"
    assert e1["conflict_status"] == "pending"
    assert rows[1]["device_id"] is None and rows[1]["vendor"] == "Unknown vendor"
    # q: IP / hostname / MAC substring, case-insensitive.
    got, total = _entry_ids(client, h, {"q": "printer"})
    assert got == [ids["e1"]] and total == "1"
    got, _ = _entry_ids(client, h, {"q": "192.168.99."})
    assert got == [ids["e1"], ids["e2"], ids["e3"]]
    got, _ = _entry_ids(client, h, {"q": "aa:bb:cc:dd:ee:02"})
    assert got == [ids["e2"]]
    # mac: aa-bb-cc, aa:bb:cc and aabbcc all match the same entry.
    for form in ("aa-bb-cc-dd-ee-01", "aa:bb:cc:dd:ee:01", "AABBCCDDEE01"):
        got, _ = _entry_ids(client, h, {"mac": form})
        assert got == [ids["e1"]], form
    got, _ = _entry_ids(client, h, {"mac": "aabb"})
    assert got == [ids["e1"], ids["e2"], ids["e4"], ids["e3"]]
    r = client.get("/api/v1/arp-sources/entries", params={"mac": "!!!"},
                   headers=h)
    assert r.status_code == 400, r.text
    assert "MAC address" in r.json()["detail"]
    # ip substring.
    got, _ = _entry_ids(client, h, {"ip": "192.168.99."})
    assert got == [ids["e1"], ids["e2"], ids["e3"]]
    got, _ = _entry_ids(client, h, {"ip": "10.0.0.5"})
    assert got == [ids["e4"]]
    # interface (exact) and conflict_status.
    got, _ = _entry_ids(client, h, {"interface": "lan"})
    assert got == [ids["e1"], ids["e2"], ids["e4"]]
    got, _ = _entry_ids(client, h, {"interface": "opt1"})
    assert got == [ids["e3"]]
    for status, want in (("pending", ["e1"]), ("accepted", ["e3"]),
                         ("kept", ["e4"]), ("none", ["e2"])):
        got, _ = _entry_ids(client, h, {"conflict_status": status})
        assert got == [ids[w] for w in want], status
    r = client.get("/api/v1/arp-sources/entries",
                   params={"conflict_status": "bogus"}, headers=h)
    assert r.status_code == 400, r.text
    # Dates: inclusive on last_seen_at; reversed is a 400.
    from_dt = (NOW - timedelta(minutes=90)).isoformat()
    to_dt = (NOW - timedelta(minutes=90)).isoformat()
    got, _ = _entry_ids(client, h, {"date_from": from_dt})
    assert got == [ids["e1"]]
    got, _ = _entry_ids(client, h, {"date_to": to_dt})
    assert got == [ids["e2"], ids["e4"], ids["e3"]]
    r = client.get("/api/v1/arp-sources/entries",
                   params={"date_from": (NOW - timedelta(minutes=30)).isoformat(),
                           "date_to": (NOW - timedelta(minutes=90)).isoformat()},
                   headers=h)
    assert r.status_code == 400, r.text
    assert "start date" in r.json()["detail"]
    r = client.get("/api/v1/arp-sources/entries",
                   params={"date_from": "not-a-date"}, headers=h)
    assert r.status_code == 400, r.text
    # device_id and source_id (unknown -> 404); filters combine.
    got, _ = _entry_ids(client, h, {"device_id": ids["dev"]})
    assert got == [ids["e1"]]
    r = client.get("/api/v1/arp-sources/entries",
                   params={"device_id": str(uuid.uuid4())}, headers=h)
    assert r.status_code == 404, r.text
    got, _ = _entry_ids(client, h, {"source_id": ids["src_b"]})
    assert got == [ids["e3"]]
    r = client.get("/api/v1/arp-sources/entries",
                   params={"source_id": str(uuid.uuid4())}, headers=h)
    assert r.status_code == 404, r.text
    got, _ = _entry_ids(client, h, {"source_id": ids["src_a"], "interface": "lan",
                                    "conflict_status": "kept"})
    assert got == [ids["e4"]]
    # Pagination: pages stitch back together in order.
    r = client.get("/api/v1/arp-sources/entries",
                   params={"limit": 2}, headers=h)
    assert r.headers["X-Total-Count"] == "4" and len(r.json()) == 2
    first = [row["id"] for row in r.json()]
    r = client.get("/api/v1/arp-sources/entries",
                   params={"limit": 2, "skip": 2}, headers=h)
    assert first + [row["id"] for row in r.json()] == \
        [ids["e1"], ids["e2"], ids["e4"], ids["e3"]]
    # Unauthenticated is a 401.
    r = client.get("/api/v1/arp-sources/entries")
    assert r.status_code == 401, r.text


# --- runs filters (§5.2) ----------------------------------------------------

def test_runs_filters(env):
    client, headers = env["client"], env["headers"]
    db = _db()
    src = _source(db, name="ctl-runs-filters")
    r_done = _run(db, src, status="completed", started_hours_ago=10)
    r_failed = _run(db, src, status="failed", started_hours_ago=30)
    r_running = _run(db, src, status="running", started_hours_ago=1)
    src_id = str(src.id)
    done_id = str(r_done.id)
    failed_id = str(r_failed.id)
    running_id = str(r_running.id)
    db.close()
    h = headers["junior"]

    def _run_ids(params):
        r = client.get("/api/v1/arp-sources/runs", params=params, headers=h)
        assert r.status_code == 200, r.text
        return [row["id"] for row in r.json()], r.headers.get("X-Total-Count")

    got, _ = _run_ids({"source_id": src_id})
    assert got == [running_id, done_id, failed_id]
    got, _ = _run_ids({"source_id": src_id, "status": "completed"})
    assert got == [done_id]
    got, _ = _run_ids({"source_id": src_id, "status": "failed"})
    assert got == [failed_id]
    r = client.get("/api/v1/arp-sources/runs",
                   params={"status": "bogus"}, headers=h)
    assert r.status_code == 400, r.text
    from_dt = (NOW - timedelta(hours=20)).isoformat()
    to_dt = (NOW - timedelta(hours=20)).isoformat()
    got, _ = _run_ids({"source_id": src_id, "started_from": from_dt})
    assert got == [running_id, done_id]
    got, _ = _run_ids({"source_id": src_id, "started_to": to_dt})
    assert got == [failed_id]
    r = client.get("/api/v1/arp-sources/runs",
                   params={"started_from": (NOW - timedelta(hours=10)).isoformat(),
                           "started_to": (NOW - timedelta(hours=20)).isoformat()},
                   headers=h)
    assert r.status_code == 400, r.text
    assert "start date" in r.json()["detail"]
    r = client.get("/api/v1/arp-sources/runs",
                   params={"source_id": str(uuid.uuid4())}, headers=h)
    assert r.status_code == 404, r.text


# --- purges (§4) ------------------------------------------------------------

def _seed_purge_entries(env):
    db = _db()
    src = _source(db, name="ctl-purge-entries")
    other = _source(db, name="ctl-purge-entries-other")
    dev = _device(db, "192.168.99.20", mac="AA:BB:CC:DD:EE:20",
                  hostname="stale-one")
    stale = _entry(db, src, "192.168.99.20", "AA:BB:CC:DD:EE:20",
                   seen_hours_ago=24 * 10)
    fresh = _entry(db, src, "192.168.99.21", "AA:BB:CC:DD:EE:21",
                   seen_hours_ago=1)
    pending = _entry(db, src, "192.168.99.22", "AA:BB:CC:DD:EE:22",
                     seen_hours_ago=24 * 10, conflict_status="pending")
    lan = _entry(db, src, "192.168.99.23", "AA:BB:CC:DD:EE:23",
                 interface="ctl-lan", seen_hours_ago=2)
    other_row = _entry(db, other, "192.168.99.24", "AA:BB:CC:DD:EE:24",
                       seen_hours_ago=24 * 10)
    out = {"src": str(src.id), "other": str(other.id), "dev": str(dev.id),
           "stale": str(stale.id), "fresh": str(fresh.id),
           "pending": str(pending.id), "lan": str(lan.id),
           "other_row": str(other_row.id)}
    db.close()
    return out


def test_purge_entries(env):
    client, headers = env["client"], env["headers"]
    ids = _seed_purge_entries(env)
    db = _db()
    before = len(_audit(db, "arp_entries_purged"))
    # Unscoped is a 400 with the brief's wording — no typed-confirm
    # escape hatch. stale_only without an age is a 400 too.
    r = client.post("/api/v1/arp-sources/entries/purge", json={},
                    headers=headers["manager"])
    assert r.status_code == 400, r.text
    assert "needs a scope" in r.json()["detail"]
    r = client.post("/api/v1/arp-sources/entries/purge",
                    json={"stale_only": True}, headers=headers["manager"])
    assert r.status_code == 400, r.text
    # Senior does not hold purge.run.
    r = client.post("/api/v1/arp-sources/entries/purge",
                    json={"source_id": ids["src"], "older_than_days": 7},
                    headers=headers["senior"])
    assert r.status_code == 403, r.text
    assert "purge.run" in r.text
    # Stale purge: the stale row goes, the fresh row stays, the
    # pending conflict is skipped and counted, the other source is
    # untouched.
    r = client.post("/api/v1/arp-sources/entries/purge",
                    json={"source_id": ids["src"], "older_than_days": 7,
                          "stale_only": True},
                    headers=headers["manager"])
    assert r.status_code == 200, r.text
    assert r.json() == {"deleted": 1, "skipped": 0, "skipped_conflicts": 1}
    assert db.query(ArpEntry).filter(ArpEntry.id == uuid.UUID(ids["stale"])).count() == 0
    assert db.query(ArpEntry).filter(ArpEntry.id == uuid.UUID(ids["pending"])).count() == 1
    assert db.query(ArpEntry).filter(ArpEntry.id == uuid.UUID(ids["fresh"])).count() == 1
    assert db.query(ArpEntry).filter(ArpEntry.id == uuid.UUID(ids["other_row"])).count() == 1
    # The device keeps its MAC — purging entries never touches
    # devices.
    assert db.query(Device).filter(Device.id == uuid.UUID(ids["dev"])).one().mac_address == \
        "AA:BB:CC:DD:EE:20"
    # Audit row names the scope.
    rows = _audit(db, "arp_entries_purged")
    assert len(rows) == before + 1
    assert "ctl-purge-entries" in rows[-1].description
    assert "older_than_days=7" in rows[-1].description
    # Filter purge: only the ctl-lan-interface row goes.
    r = client.post("/api/v1/arp-sources/entries/purge",
                    json={"filter": {"interface": "ctl-lan"}},
                    headers=headers["manager"])
    assert r.json() == {"deleted": 1, "skipped": 0, "skipped_conflicts": 0}
    assert db.query(ArpEntry).filter(ArpEntry.id == uuid.UUID(ids["lan"])).count() == 0
    # Specific ids: exactly those rows.
    r = client.post("/api/v1/arp-sources/entries/purge",
                    json={"entry_ids": [ids["fresh"], ids["other_row"]]},
                    headers=headers["manager"])
    assert r.json()["deleted"] == 2
    assert db.query(ArpEntry).filter(ArpEntry.id.in_(
        [uuid.UUID(ids["fresh"]), uuid.UUID(ids["other_row"])])).count() == 0
    # A purge that matches nothing deletes nothing and writes no
    # audit row.
    r = client.post("/api/v1/arp-sources/entries/purge",
                    json={"filter": {"interface": "no-such-interface"}},
                    headers=headers["manager"])
    assert r.json() == {"deleted": 0, "skipped": 0, "skipped_conflicts": 0}
    assert len(_audit(db, "arp_entries_purged")) == before + 3
    db.close()


def test_purge_runs(env):
    client, headers = env["client"], env["headers"]
    db = _db()
    src = _source(db, name="ctl-purge-runs")
    other = _source(db, name="ctl-purge-runs-other")
    old_done = _run(db, src, status="completed", started_hours_ago=24 * 10)
    old_failed = _run(db, src, status="failed", started_hours_ago=24 * 9)
    recent = _run(db, src, status="completed", started_hours_ago=1)
    running = _run(db, src, status="running", started_hours_ago=24 * 8)
    other_run = _run(db, other, status="completed", started_hours_ago=24 * 10)
    # Capture ids now: once the API deletes a row, touching its ORM
    # object raises ObjectDeletedError.
    old_ids = [old_done.id, old_failed.id]
    recent_id, running_id, other_id = recent.id, running.id, other_run.id
    before = len(_audit(db, "arp_runs_purged"))
    # Unscoped is a 400; senior is a 403.
    r = client.post("/api/v1/arp-sources/runs/purge", json={},
                    headers=headers["manager"])
    assert r.status_code == 400, r.text
    assert "needs a scope" in r.json()["detail"]
    r = client.post("/api/v1/arp-sources/runs/purge",
                    json={"source_id": str(src.id), "older_than_days": 7},
                    headers=headers["senior"])
    assert r.status_code == 403, r.text
    # Age purge for one source: old completed + old failed go, the
    # running run is skipped and counted, the recent run and the
    # other source stay.
    r = client.post("/api/v1/arp-sources/runs/purge",
                    json={"source_id": str(src.id), "older_than_days": 7},
                    headers=headers["manager"])
    assert r.status_code == 200, r.text
    assert r.json() == {"deleted": 2, "skipped": 1}
    assert db.query(ArpSyncRun).filter(ArpSyncRun.id.in_(old_ids)).count() == 0
    assert db.query(ArpSyncRun).filter(ArpSyncRun.id == running_id).count() == 1
    assert db.query(ArpSyncRun).filter(ArpSyncRun.id == recent_id).count() == 1
    assert db.query(ArpSyncRun).filter(ArpSyncRun.id == other_id).count() == 1
    rows = _audit(db, "arp_runs_purged")
    assert len(rows) == before + 1
    assert "ctl-purge-runs" in rows[-1].description
    # Specific ids: exactly those rows.
    r = client.post("/api/v1/arp-sources/runs/purge",
                    json={"run_ids": [str(recent_id), str(other_id)]},
                    headers=headers["manager"])
    assert r.json() == {"deleted": 2, "skipped": 0}
    assert db.query(ArpSyncRun).filter(ArpSyncRun.id.in_(
        [recent_id, other_id])).count() == 0
    db.close()


# --- search + hard constraint (§10.10) --------------------------------------

def test_search_finds_retention_key(env):
    client, headers = env["client"], env["headers"]
    # The search matches the whole query as one phrase against
    # titles, key names and keywords — the key itself is the exact
    # phrase that finds the purge section.
    r = client.get("/api/v1/search", params={"q": "arp_runs_keep_last"},
                   headers=headers["manager"])
    assert r.status_code == 200, r.text
    groups = {g["kind"]: g for g in r.json()["groups"]}
    assert "setting" in groups, r.json()
    hits = [h for h in groups["setting"]["results"]
            if h.get("anchor") == "purge"]
    assert hits, r.json()
    assert hits[0]["to"] == "/settings"


def test_no_other_purge_callers_and_prune_only_from_completed_sync():
    """Brief §10.10: no scheduled job / beat task / background
    process calls a purge endpoint, and the retention prune is
    reachable only from run_sync_for_source's completion path."""
    backend = ROOT / "backend" / "app"
    purge_hits = []
    for path in backend.rglob("*.py"):
        src = path.read_text()
        if "arp-sources/entries/purge" in src or "arp-sources/runs/purge" in src:
            purge_hits.append(str(path.relative_to(ROOT)))
    assert purge_hits == ["backend/app/api/v1/arp_sources.py"], purge_hits
    prune_files = []
    for path in backend.rglob("*.py"):
        if "prune_old_runs" in path.read_text():
            prune_files.append(str(path.relative_to(ROOT)))
    assert prune_files == ["backend/app/services/arp_sync.py"], prune_files
    service = (ROOT / "backend/app/services/arp_sync.py").read_text()
    calls = [line.strip() for line in service.splitlines()
             if "prune_old_runs(" in line
             and "def prune_old_runs" not in line]
    # Exactly one real call site: the end of a completed sync, and
    # it lives inside run_sync_for_source.
    assert calls == ["prune_old_runs(db, source, get_keep_last(db), triggered_by)"], calls
    body = service.split("def run_sync_for_source", 1)[1].split("\ndef ", 1)[0]
    assert "prune_old_runs(db, source, get_keep_last(db)" in body
