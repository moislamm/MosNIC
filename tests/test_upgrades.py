"""Safe upgrades (workstream 1): versioning, snapshot service,
disk guard, state machine, upgrade/rollback API, JWT role claim.
"""
from __future__ import annotations

import json
import tarfile
import uuid
from pathlib import Path

import pytest

from backend.app.database import SessionLocal
from backend.app.models import AppSnapshot, Scan, ScanStatus, UpgradeHistory, User
from backend.app.version import get_app_version

# The VERSION file is the single source of truth for the current
# version (see backend/app/version.py): every assertion below derives
# its expected value from it, so the next version bump does not break
# these tests again.
CURRENT_VERSION = get_app_version()


# --- helpers -----------------------------------------------------------------

def _make_user_headers(client, auth_headers, username, role):
    """Create a user via the Users API, then mint their JWT directly
    (create_access_token) instead of POST /auth/login: the login
    endpoint is rate-limited (30/min, shared in-memory bucket across
    the whole pytest process), and tests that log in repeatedly trip
    it with 429s in full-suite runs — a harness artifact, not an app
    bug. Minting also keeps these tests independent of the login
    path (only test_login_token_carries_superadmin_role_claim
    exercises a real login, which is what it is testing)."""
    from backend.app.auth import create_access_token
    r = client.post("/api/v1/users",
                    json={"username": username, "email": f"{username}@example.com",
                          "password": "Str0ngPass!", "role": role},
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    # Canonical new role name for the claim (legacy names map:
    # readonly -> junior, network_admin -> senior, admin -> superadmin).
    from backend.app.permissions import canonical_role_name
    claimed = canonical_role_name(role) or role
    return {"Authorization": f"Bearer {create_access_token(username, role=claimed)}"}


def _seed_snapshot(db=None, name="snap-20261128-000000", version="1.5.0"):
    s = SessionLocal()
    row = AppSnapshot(name=name, label="test", app_version=version,
                      alembic_revision="0015", backup_path=f"/tmp/{name}.tar.gz",
                      manifest={"snapshot_id": name, "version": version},
                      verified=True)
    s.add(row)
    s.commit()
    row_id = str(row.id)
    s.close()
    return row_id, name


# --- versioning ---------------------------------------------------------------

def test_version_file_and_version_py_agree():
    from backend.app.version import get_app_version
    assert Path("VERSION").read_text().strip().splitlines()[-1] == CURRENT_VERSION
    assert get_app_version() == CURRENT_VERSION


def test_python_dockerfiles_copy_version_file():
    """Deploy fix 2026-11-28: the version endpoint reported "dev"
    live because no Dockerfile copied the repo-root VERSION file
    into the image (version.py reads /app/VERSION there). Every
    image that bakes backend/ must COPY it."""
    root = Path(__file__).resolve().parents[1]
    for dockerfile in ("backend/Dockerfile", "worker/Dockerfile", "scanner/Dockerfile"):
        text = (root / dockerfile).read_text()
        assert "COPY VERSION ./VERSION" in text, dockerfile


def test_version_info_payload_shape():
    from backend.app.version import get_version_info
    info = get_version_info()
    assert set(info) == {"version", "alembic_head", "alembic_current",
                         "git_sha", "image_digest", "deployed_at"}
    assert info["version"] == CURRENT_VERSION
    # No git checkout on the build environment (and no digest env) -> nulls, not errors.
    assert info["git_sha"] is None
    assert info["image_digest"] is None


def test_system_version_endpoint(client, auth_headers):
    r = client.get("/api/v1/system/version", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["version"] == CURRENT_VERSION
    assert client.get("/api/v1/system/version").status_code == 401


def test_upgrades_version_endpoint(client, auth_headers):
    r = client.get("/api/v1/upgrades/version", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["version"] == CURRENT_VERSION


def test_login_token_carries_superadmin_role_claim(client, auth_headers):
    # UPGRADER_CONTRACT.md §2 stage 1: fresh logins carry a `role`
    # claim (new RBAC name) so the upgrader can authorise without the DB.
    from jose import jwt as _jwt
    from backend.app.config import get_settings
    r = client.post("/api/v1/auth/login",
                    data={"username": "admin", "password": "Str0ngPass!"})
    assert r.status_code == 200, r.text
    payload = _jwt.decode(r.json()["access_token"], get_settings().SECRET_KEY,
                          algorithms=[get_settings().JWT_ALGORITHM])
    assert payload["role"] == "superadmin"
    assert payload["sub"] == "admin"


# --- snapshot manifest + verification (pure functions) ------------------------

def _write_archive(path: Path, *, db_bytes: int = 123, manifest: dict | None = None):
    manifest = manifest or {"snapshot_id": "snap-test", "version": "1.5.0",
                            "alembic_revision": "0015",
                            "row_counts": {"devices": 1, "scans": 0, "users": 1, "ports": 0},
                            "db_bytes": db_bytes}
    with tarfile.open(path, "w:gz") as tf:
        import io
        db_data = b"x" * db_bytes
        info = tarfile.TarInfo("db.sql")
        info.size = len(db_data)
        tf.addfile(info, io.BytesIO(db_data))
        m_data = json.dumps(manifest).encode()
        info = tarfile.TarInfo("manifest.json")
        info.size = len(m_data)
        tf.addfile(info, io.BytesIO(m_data))
    return manifest


def test_snapshot_manifest_build_and_verify(tmp_path):
    from backend.app.services.snapshots import (
        build_manifest, verify_snapshot_archive)
    manifest = build_manifest(snapshot_id="snap-20261128-000000", version="1.5.0",
                              alembic_revision="0015", images="unknown",
                              row_counts={"devices": 2, "scans": 1, "users": 1, "ports": 3},
                              db_bytes=456)
    assert manifest["snapshot_id"] == "snap-20261128-000000"
    assert manifest["images"] == "unknown"  # best-effort, never a failure
    archive = tmp_path / "snap-20261128-000000.tar.gz"
    _write_archive(archive, manifest=manifest)
    ok, detail = verify_snapshot_archive(archive)
    assert ok, detail
    from backend.app.services.snapshots import read_manifest_from_archive
    assert read_manifest_from_archive(archive)["snapshot_id"] == "snap-20261128-000000"


def test_snapshot_verify_rejects_empty_db_and_bad_manifest(tmp_path):
    from backend.app.services.snapshots import verify_snapshot_archive
    empty_db = tmp_path / "empty.tar.gz"
    _write_archive(empty_db, db_bytes=0)
    ok, detail = verify_snapshot_archive(empty_db)
    assert not ok and "empty" in detail
    bad_manifest = tmp_path / "bad.tar.gz"
    _write_archive(bad_manifest, manifest={"snapshot_id": "snap-test"})
    ok, detail = verify_snapshot_archive(bad_manifest)
    assert not ok and "missing fields" in detail
    ok, _ = verify_snapshot_archive(tmp_path / "nope.tar.gz")
    assert not ok


def test_snapshot_prune_keeps_last_3_verified_and_never_protected(db, tmp_path):
    from backend.app.services.snapshots import prune_snapshots
    from datetime import datetime
    s = SessionLocal()
    try:
        for i in range(5):
            s.add(AppSnapshot(name=f"snap-2026112{i}-000000", app_version="1.5.0",
                              backup_path=str(tmp_path / f"snap-2026112{i}-000000.tar.gz"),
                              created_at=datetime(2026, 11, 20 + i),
                              verified=True))
            (tmp_path / f"snap-2026112{i}-000000.tar.gz").write_bytes(b"x")
        s.commit()
        # Protect the OLDEST snapshot: it must survive the prune.
        (tmp_path / ".protected").write_text("snap-20261120-000000\n")
        result = prune_snapshots(s, snapshots_dir_=tmp_path)
        assert result["pruned"] == 1  # 5 rows - 3 newest verified - 1 protected
        remaining = {r.name for r in s.query(AppSnapshot).all()}
        assert "snap-20261120-000000" in remaining  # protected survives
        assert "snap-20261121-000000" not in remaining  # oldest unprotected pruned
        assert len(remaining) == 4
    finally:
        s.close()


# --- disk guard ---------------------------------------------------------------

def test_disk_guard_ok_on_tmp_and_refuses_when_full(monkeypatch, tmp_path):
    """The 1 GiB guard, both directions (via a stubbed disk_usage —
    /tmp on this build environment is a 512 MB tmpfs, so a real-path assertion
    about free space would be environment-dependent)."""
    from backend.app.services import snapshots as snap_mod

    class _Usage:
        def __init__(self, free):
            self.total = 10 ** 12
            self.used = 10 ** 12 - free
            self.free = free

    monkeypatch.setattr(snap_mod.shutil, "disk_usage", lambda p: _Usage(5 * 10 ** 9))
    ok, free = snap_mod.disk_guard_ok(tmp_path)
    assert ok and free == 5 * 10 ** 9
    monkeypatch.setattr(snap_mod.shutil, "disk_usage", lambda p: _Usage(10))
    ok, free = snap_mod.disk_guard_ok(tmp_path)
    assert not ok and free == 10
    # A stat failure fails closed (refusal, 0 free) rather than raising.
    monkeypatch.setattr(snap_mod.shutil, "disk_usage", lambda p: (_ for _ in ()).throw(OSError("nope")))
    ok, free = snap_mod.disk_guard_ok(tmp_path)
    assert not ok and free == 0


def test_disk_guard_threshold_is_1gib_unified(monkeypatch, tmp_path):
    """Deploy fix 2026-11-28: the threshold is 1 GiB = 1,073,741,824
    bytes everywhere (backend + upgrader DISK_MIN_FREE_KB=1048576).
    The backend previously used 1,000,000,000 (decimal GB), ~7%
    looser — a value between the two (e.g. 1,050,000,000) must now
    refuse, and the boundary itself must pass."""
    from backend.app.services import snapshots as snap_mod

    assert snap_mod.UPGRADE_MIN_FREE_BYTES == 1_073_741_824

    class _Usage:
        def __init__(self, free):
            self.total = 10 ** 12
            self.used = 10 ** 12 - free
            self.free = free

    # Between the old decimal value and 1 GiB: must refuse now.
    monkeypatch.setattr(snap_mod.shutil, "disk_usage", lambda p: _Usage(1_050_000_000))
    ok, _ = snap_mod.disk_guard_ok(tmp_path)
    assert not ok
    # Exactly 1 GiB - 1 byte: refuse; exactly 1 GiB: pass.
    monkeypatch.setattr(snap_mod.shutil, "disk_usage", lambda p: _Usage(1_073_741_823))
    assert not snap_mod.disk_guard_ok(tmp_path)[0]
    monkeypatch.setattr(snap_mod.shutil, "disk_usage", lambda p: _Usage(1_073_741_824))
    assert snap_mod.disk_guard_ok(tmp_path)[0]


def test_python_snapshot_fallback_includes_version_file(monkeypatch, tmp_path):
    """Deploy fix 2026-11-28: the pure-Python snapshot fallback must
    capture the VERSION file itself (same as scripts/snapshot.sh),
    so a rollback from a fallback snapshot restores the version."""
    from backend.app.services import snapshots as snap_mod

    src = (Path(__file__).resolve().parents[1] / "backend" / "app" / "services" / "snapshots.py").read_text()
    assert '"VERSION"' in src and "VERSION" in src.split("def create_snapshot_python")[1].split("def ")[0]
    # Static check on the members list: VERSION must be archived.
    fallback = src.split("def create_snapshot_python")[1]
    assert '".env", "docker-compose.yml", "nginx", "VERSION"' in fallback


# --- state machine ------------------------------------------------------------

def test_upgrade_state_machine_transitions():
    from backend.app.services.upgrade_state import (
        InvalidTransition, get_state, is_running, reset_state, set_state)
    reset_state()
    assert get_state()["state"] == "idle"
    assert not is_running()
    set_state("snapshotting", operation_id="op-1", log="snapshotting")
    assert is_running()
    set_state("upgrading", step="rebuild", log="rebuilding")
    set_state("health_checking", step="health_checks")
    set_state("done", step="done", log="succeeded")
    assert not is_running()
    # done -> idle is NOT a legal transition (only a new operation or reset).
    with pytest.raises(InvalidTransition):
        set_state("idle")
    reset_state()
    assert get_state()["state"] == "idle"


def test_upgrade_state_machine_run_upgrade_sequence():
    """The run_upgrade task path: upgrading (cancel_scans) ->
    snapshotting (pre-upgrade snapshot) -> upgrading (handoff) ->
    health_checking -> done. The upgrading->snapshotting step was
    initially missing from the transition map and would have failed
    every snapshot-first upgrade."""
    from backend.app.services.upgrade_state import reset_state, set_state, get_state
    reset_state()
    set_state("upgrading", step="cancel_scans", operation_id="op-2",
              target_version="9.9.9")
    set_state("snapshotting", step="snapshot", operation_id="op-2")
    set_state("upgrading", step="handoff", operation_id="op-2")
    set_state("health_checking", step="health_checks")
    set_state("done", step="done")
    assert get_state()["state"] == "done"
    reset_state()


def test_upgrade_state_machine_rejects_idle_to_done():
    from backend.app.services.upgrade_state import (
        InvalidTransition, reset_state, set_state)
    reset_state()
    with pytest.raises(InvalidTransition):
        set_state("done")


# --- API: auth + validation ---------------------------------------------------

def test_upgrades_endpoints_require_auth(client):
    for url in ("/api/v1/upgrades/version", "/api/v1/upgrades/snapshots",
                "/api/v1/upgrades/history", "/api/v1/upgrades/status"):
        assert client.get(url).status_code == 401
    assert client.post("/api/v1/upgrades/upgrade", json={}).status_code == 401


def test_upgrades_reads_allowed_for_manager_but_not_junior(client, auth_headers):
    mgr = _make_user_headers(client, auth_headers, "mgr1", "manager")
    junior = _make_user_headers(client, auth_headers, "jun1", "junior")
    for url in ("/api/v1/upgrades/version", "/api/v1/upgrades/snapshots",
                "/api/v1/upgrades/history", "/api/v1/upgrades/status"):
        assert client.get(url, headers=mgr).status_code == 200, url
        assert client.get(url, headers=junior).status_code == 403, url


def test_upgrades_mutations_forbidden_for_manager_and_junior(client, auth_headers):
    mgr = _make_user_headers(client, auth_headers, "mgr2", "manager")
    junior = _make_user_headers(client, auth_headers, "jun2", "junior")
    for headers in (mgr, junior):
        r = client.post("/api/v1/upgrades/upgrade",
                        json={"target_version": "9.9.9", "bundle_id": "9.9.9", "confirm": True},
                        headers=headers)
        assert r.status_code == 403, r.text
        r = client.post("/api/v1/upgrades/rollback",
                        json={"snapshot_id": "snap-nope", "confirm": True}, headers=headers)
        assert r.status_code == 403, r.text
        r = client.post("/api/v1/upgrades/snapshots", json={}, headers=headers)
        assert r.status_code == 403, r.text


def test_upgrade_validation_errors(client, auth_headers, monkeypatch, tmp_path):
    from backend.app.api.v1 import upgrades as upg
    monkeypatch.setattr(upg.settings, "RELEASES_DIR", str(tmp_path))
    (tmp_path / "mosnic-9.9.9.tar.gz").write_bytes(b"fake-bundle")
    base = {"target_version": "9.9.9", "bundle_id": "9.9.9"}
    # confirm is required
    r = client.post("/api/v1/upgrades/upgrade", json=base, headers=auth_headers)
    assert r.status_code == 400
    # target == current version is refused
    r = client.post("/api/v1/upgrades/upgrade",
                    json={"target_version": CURRENT_VERSION, "bundle_id": "9.9.9", "confirm": True},
                    headers=auth_headers)
    assert r.status_code == 400
    # unknown bundle -> 404
    r = client.post("/api/v1/upgrades/upgrade",
                    json={"target_version": "9.9.9", "bundle_id": "8.8.8", "confirm": True},
                    headers=auth_headers)
    assert r.status_code == 404
    # unknown snapshot -> 404
    r = client.post("/api/v1/upgrades/upgrade",
                    json={**base, "snapshot_id": "snap-nope", "confirm": True},
                    headers=auth_headers)
    assert r.status_code == 404


def test_upgrade_disk_guard_refuses_409(client, auth_headers, monkeypatch, tmp_path):
    from backend.app.api.v1 import upgrades as upg
    monkeypatch.setattr(upg.settings, "RELEASES_DIR", str(tmp_path))
    (tmp_path / "mosnic-9.9.9.tar.gz").write_bytes(b"fake-bundle")
    monkeypatch.setattr(upg, "disk_guard_ok", lambda p: (False, 123))
    r = client.post("/api/v1/upgrades/upgrade",
                    json={"target_version": "9.9.9", "bundle_id": "9.9.9", "confirm": True},
                    headers=auth_headers)
    assert r.status_code == 409
    assert "1 GiB" in r.text or "1000000000" in r.text


def test_upgrade_enqueues_and_records_history(client, auth_headers, monkeypatch, tmp_path):
    from backend.app.api.v1 import upgrades as upg
    monkeypatch.setattr(upg.settings, "RELEASES_DIR", str(tmp_path))
    (tmp_path / "mosnic-9.9.9.tar.gz").write_bytes(b"fake-bundle")
    seen = {}
    monkeypatch.setattr(upg, "_enqueue_upgrade", lambda **kw: seen.update(kw))
    r = client.post("/api/v1/upgrades/upgrade",
                    json={"target_version": "9.9.9", "bundle_id": "9.9.9", "confirm": True},
                    headers=auth_headers)
    assert r.status_code == 202, r.text
    assert seen["target_version"] == "9.9.9"
    assert seen["operation_id"] == r.json()["operation_id"]
    assert seen["token"]  # caller's JWT is forwarded to the task
    s = SessionLocal()
    try:
        row = s.query(UpgradeHistory).filter(
            UpgradeHistory.id == uuid.UUID(r.json()["history_id"])).first()
        assert row is not None and row.status == "started"
        assert row.from_version == CURRENT_VERSION and row.to_version == "9.9.9"
    finally:
        s.close()


def test_upgrade_conflict_while_running(client, auth_headers, monkeypatch, tmp_path):
    from backend.app.api.v1 import upgrades as upg
    from backend.app.services.upgrade_state import reset_state, set_state
    monkeypatch.setattr(upg.settings, "RELEASES_DIR", str(tmp_path))
    (tmp_path / "mosnic-9.9.9.tar.gz").write_bytes(b"fake-bundle")
    set_state("upgrading", operation_id="op-running", target_version="9.9.9")
    try:
        r = client.post("/api/v1/upgrades/upgrade",
                        json={"target_version": "9.9.9", "bundle_id": "9.9.9", "confirm": True},
                        headers=auth_headers)
        assert r.status_code == 409
    finally:
        reset_state()


def test_rollback_missing_snapshot_404(client, auth_headers):
    r = client.post("/api/v1/upgrades/rollback",
                    json={"snapshot_id": "snap-does-not-exist", "confirm": True},
                    headers=auth_headers)
    assert r.status_code == 404


def test_rollback_enqueues_for_known_snapshot(client, auth_headers, monkeypatch):
    from backend.app.api.v1 import upgrades as upg
    _, name = _seed_snapshot()
    seen = {}
    monkeypatch.setattr(upg, "_enqueue_rollback", lambda **kw: seen.update(kw))
    r = client.post("/api/v1/upgrades/rollback",
                    json={"snapshot_id": name, "confirm": True}, headers=auth_headers)
    assert r.status_code == 202, r.text
    assert seen["snapshot_id"] == name
    assert seen["operation_id"] == r.json()["operation_id"]


def test_check_for_updates_local_bundles(client, auth_headers, monkeypatch, tmp_path):
    from backend.app.api.v1 import upgrades as upg
    monkeypatch.setattr(upg.settings, "RELEASES_DIR", str(tmp_path))
    monkeypatch.setattr(upg.settings, "RELEASE_SOURCE_URL", "")
    # Older bundle is ignored; newer one is reported with its notes.
    # (9.9.9 is used as the "newer" bundle so this stays true across
    # version bumps; 1.0.0 is older than any current release.)
    for version in ("1.0.0", "9.9.9"):
        bundle = tmp_path / f"mosnic-{version}.tar.gz"
        with tarfile.open(bundle, "w:gz") as tf:
            import io
            v_data = f"{version}\n".encode()
            info = tarfile.TarInfo("VERSION")
            info.size = len(v_data)
            tf.addfile(info, io.BytesIO(v_data))
            m_data = json.dumps({"version": version, "alembic_head": "0016",
                                 "release_notes": f"notes for {version}"}).encode()
            info = tarfile.TarInfo("manifest.json")
            info.size = len(m_data)
            tf.addfile(info, io.BytesIO(m_data))
    r = client.post("/api/v1/upgrades/check", headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["current_version"] == CURRENT_VERSION
    assert body["available_version"] == "9.9.9"
    assert body["release_notes"] == "notes for 9.9.9"
    assert body["bundle_path"] == str(tmp_path / "mosnic-9.9.9.tar.gz")
    assert body["source"] == "local"


def test_snapshot_list_and_status_shape(client, auth_headers):
    _seed_snapshot()
    r = client.get("/api/v1/upgrades/snapshots", headers=auth_headers)
    assert r.status_code == 200
    snap = r.json()["snapshots"][0]
    assert snap["verified"] is True and snap["app_version"] == "1.5.0"
    assert snap["size_bytes"] is None  # /tmp path does not exist
    r = client.get("/api/v1/upgrades/status", headers=auth_headers)
    assert r.status_code == 200
    assert r.json()["state"] in ("idle", "upgrading")
    assert r.json()["current_version"] == CURRENT_VERSION
    r = client.get("/api/v1/upgrades/history", headers=auth_headers)
    assert r.status_code == 200 and r.json()["history"] == []


def test_snapshot_create_conflict_while_running(client, auth_headers):
    from backend.app.services.upgrade_state import reset_state, set_state
    set_state("snapshotting", operation_id="op-snap")
    try:
        r = client.post("/api/v1/upgrades/snapshots", json={}, headers=auth_headers)
        assert r.status_code == 409
    finally:
        reset_state()


# --- worker: cancel running scans --------------------------------------------

def test_cancel_running_scans_marks_cancelled_without_killing(db):
    from worker.tasks import _cancel_running_scans
    s = SessionLocal()
    try:
        scan = Scan(scan_type="quick", targets=["127.0.0.1"], status=ScanStatus.RUNNING,
                    stage="running")
        done = Scan(scan_type="quick", targets=["127.0.0.1"], status=ScanStatus.COMPLETED)
        s.add_all([scan, done])
        s.commit()
        assert _cancel_running_scans(s) == 1
        s.refresh(scan)
        s.refresh(done)
        assert scan.status == ScanStatus.CANCELLED and scan.stage == "cancelled"
        assert done.status == ScanStatus.COMPLETED
    finally:
        s.close()
