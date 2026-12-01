"""FIX-2 regression tests (2026-11-28): scan cancel must actually stop
the runner, and device deletes must not be blocked by history FKs.

Background (found live in Verification Pass 2, scan 96484f96): the
cancel endpoint did os.kill(scan.worker_pid, SIGTERM) from the
BACKEND container, but worker_pid is the nmap PID inside the SCANNER
container's private PID namespace — it could never reach nmap and
instead killed an unrelated backend-container process (the backend
exited 0 right after the cancel) while nmap ran to COMPLETED and
wrote 1,200 posture_history rows + 200 host_lost history rows.

The fix under test:
  * cancel = DB status flag + best-effort Celery revoke; NO os.kill
    anywhere in the cancel path (asserted by reading the source);
  * the runner re-reads the scan row mid-run and terminates nmap in
    its OWN namespace, leaving the scan CANCELLED and writing no
    results / history / posture rows for the cancelled run;
  * Alembic 0017 gives posture_history.device_id ON DELETE CASCADE
    and vulnerability_findings / metasploit_sessions .device_id
    ON DELETE SET NULL, so deleting a device is no longer blocked
    by the history FKs.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest
from sqlalchemy import text

from backend.app.database import SessionLocal
from backend.app.models import (
    Device, DeviceHistory, MetasploitSession, Port, PostureHistory,
    Scan, ScanStatus, VulnerabilityFinding,
)

ROOT = Path(__file__).resolve().parents[1]


# --- helpers ---------------------------------------------------------------

class _FakeProc:
    """Stand-in for subprocess.Popen running nmap. stdout yields fake
    nmap -v lines; after `flip_after` lines it flips the scan row to
    CANCELLED through a SEPARATE session — exactly what the cancel
    endpoint does from the backend container while the runner runs."""

    def __init__(self, scan_id, total_lines=45, flip_after=25):
        self.scan_id = scan_id
        self.total_lines = total_lines
        self.flip_after = flip_after
        self.pid = 4242
        self.terminate_calls = 0
        self._terminated = False
        self._flipped = False

    @property
    def stdout(self):
        return self._lines()

    def _lines(self):
        for i in range(self.total_lines):
            if i == self.flip_after and not self._flipped:
                self._flipped = True
                other = SessionLocal()
                try:
                    row = other.query(Scan).filter(Scan.id == self.scan_id).first()
                    row.status = ScanStatus.CANCELLED
                    row.stage = "cancelled"
                    other.commit()
                finally:
                    other.close()
            yield f"fake nmap line {i}\n"

    def poll(self):
        return 0 if self._terminated else None

    def wait(self, timeout=None):
        return 0

    def terminate(self):
        self.terminate_calls += 1
        self._terminated = True

    def kill(self):
        self._terminated = True


def _make_scan(status=ScanStatus.PENDING, **kwargs):
    db = SessionLocal()
    try:
        scan = Scan(scan_type="quick", targets=["192.168.1.10"],
                    status=status, **kwargs)
        db.add(scan)
        db.commit()
        return scan.id
    finally:
        db.close()


def _reload_scan(scan_id):
    import uuid as _uuid_mod
    db = SessionLocal()
    try:
        db.expire_all()
        # UUID(as_uuid=True) columns need a uuid.UUID object to bind:
        # a plain str raises StatementError on SQLite (Postgres
        # coerces it — same pattern as worker/tasks.py).
        return db.query(Scan).filter(
            Scan.id == _uuid_mod.UUID(str(scan_id))).first()
    finally:
        db.close()


# --- 1. the cancel endpoint no longer kills a foreign-namespace PID --------

def test_cancel_path_contains_no_os_kill():
    """The 96484f96 root cause, asserted on the source itself: no
    os.kill anywhere in the cancel endpoint's module, and the endpoint
    revokes the Celery task instead."""
    src = (ROOT / "backend" / "app" / "api" / "v1" / "scans.py").read_text()
    # No os.kill CALL anywhere in the module (the explanatory comment
    # says "NEVER os.kill." in prose — no parenthesis — that is fine).
    assert "os.kill(" not in src
    cancel_src = src.split("def cancel_scan")[1].split("def restart_scan")[0]
    # The old `if scan.worker_pid: os.kill(...)` block must be gone
    # (the explanatory comment still names worker_pid in prose).
    assert "if scan.worker_pid" not in cancel_src
    assert "celery_app.control.revoke" in src


def test_cancel_endpoint_revokes_and_marks_cancelled(client, auth_headers, monkeypatch):
    """POST /cancel on a pending scan: 200, status cancelled, and the
    stored Celery task id is revoked (terminate=False — a running
    task's worker process is never killed)."""
    import worker.celery_app as celery_mod

    revoked = {}

    class _FakeControl:
        def revoke(self, task_id, terminate=False):
            revoked["task_id"] = task_id
            revoked["terminate"] = terminate

    class _FakeCeleryApp:
        control = _FakeControl()

    monkeypatch.setattr(celery_mod, "celery_app", _FakeCeleryApp())
    r = client.post("/api/v1/scans", json={"targets": ["192.168.1.1"], "scan_type": "quick"},
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    scan_id = r.json()["id"]
    # The broker is down in tests, so no task id was stored at
    # enqueue time — store one as the live path would have.
    import uuid as _uuid_mod
    db = SessionLocal()
    try:
        row = db.query(Scan).filter(Scan.id == _uuid_mod.UUID(scan_id)).first()
        row.celery_task_id = "fake-task-id-123"
        db.commit()
    finally:
        db.close()
    r = client.post(f"/api/v1/scans/{scan_id}/cancel", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "cancelled"
    assert revoked == {"task_id": "fake-task-id-123", "terminate": False}
    scan = _reload_scan(scan_id)
    assert scan.status == ScanStatus.CANCELLED
    assert scan.end_time is not None  # no runner will ever set it


def test_cancel_endpoint_without_task_id_still_cancels(client, auth_headers):
    """A scan with no stored task id (broker was down at enqueue, or a
    scheduled scan) still cancels via the status flag alone."""
    r = client.post("/api/v1/scans", json={"targets": ["192.168.1.1"], "scan_type": "quick"},
                    headers=auth_headers)
    scan_id = r.json()["id"]
    r = client.post(f"/api/v1/scans/{scan_id}/cancel", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert _reload_scan(scan_id).status == ScanStatus.CANCELLED


# --- 2. the runner stops mid-run on the flag -------------------------------

def test_runner_stops_mid_run_on_cancel(db, monkeypatch):
    """Fake nmap streams 45 lines; the scan row is flipped to
    CANCELLED after line 25 (separate session, as the API does).
    The runner must terminate nmap, leave the scan CANCELLED (never
    COMPLETED), and write no devices/ports/history/posture rows."""
    from scanner.nmap_runner import run_scan as _run_scan

    scan_id = _make_scan()
    proc = _FakeProc(scan_id)
    monkeypatch.setattr("subprocess.Popen", lambda *a, **k: proc)
    out = _run_scan(scan_id)
    assert out.get("cancelled") is True, out
    assert proc.terminate_calls == 1, "nmap must be terminated in the runner's own namespace"
    scan = _reload_scan(scan_id)
    assert scan.status == ScanStatus.CANCELLED, scan.status
    assert scan.status != ScanStatus.COMPLETED
    assert scan.stage == "cancelled"
    assert scan.worker_pid is None
    check = SessionLocal()
    try:
        assert check.query(Device).count() == 0
        assert check.query(Port).count() == 0
        assert check.query(DeviceHistory).count() == 0
        assert check.query(PostureHistory).count() == 0
        assert check.query(VulnerabilityFinding).count() == 0
    finally:
        check.close()


def test_runner_does_not_start_a_cancelled_scan(db, monkeypatch):
    """Cancelled while queued: run_scan must return the cancelled
    summary WITHOUT spawning nmap at all."""
    from scanner.nmap_runner import run_scan as _run_scan

    scan_id = _make_scan(status=ScanStatus.CANCELLED)
    calls = []
    monkeypatch.setattr("subprocess.Popen", lambda *a, **k: calls.append(True))
    out = _run_scan(scan_id)
    assert out.get("cancelled") is True, out
    assert calls == [], "nmap must not be spawned for an already-cancelled scan"
    scan = _reload_scan(scan_id)
    assert scan.status == ScanStatus.CANCELLED
    check = SessionLocal()
    try:
        assert check.query(Device).count() == 0
    finally:
        check.close()


# --- 3. Alembic 0017: device deletes no longer blocked by history FKs ------

def _load_migration(name):
    path = ROOT / "backend" / "alembic" / "versions" / name
    spec = importlib.util.spec_from_file_location(f"mig_{path.stem}", str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_migration_0017_chain():
    mod = _load_migration("0017_cancel_fk_cascade.py")
    assert mod.revision == "0017"
    assert mod.down_revision == "0016"
    prev = _load_migration("0016_upgrade_snapshots_history.py")
    assert prev.revision == "0016"


def test_device_delete_cascades_posture_and_nulls_proof_rows(db):
    """The scale-proof cleanup (DELETE FROM devices WHERE ...) failed
    with posture_history_device_id_fkey. With 0017's FK actions:
    posture rows die with the device; findings/sessions survive
    with device_id NULL (their host IP stays on the row)."""
    s = SessionLocal()
    try:
        s.execute(text("PRAGMA foreign_keys=ON"))
        dev = Device(ip="192.168.99.99", hostname="scale-test", notes="SCALE-TEST-20261128")
        s.add(dev)
        s.commit()
        dev_id = dev.id
        s.add(PostureHistory(device_id=dev_id, score=80))
        finding = VulnerabilityFinding(device_id=dev_id, host="192.168.99.99",
                                       template_id="t1", name="n1", severity="high")
        s.add(finding)
        sess = MetasploitSession(device_id=dev_id, host="192.168.99.99")
        s.add(sess)
        s.commit()
        finding_id, sess_id = finding.id, sess.id
        # The exact statement the scale-proof cleanup runs:
        s.execute(text("DELETE FROM devices WHERE notes='SCALE-TEST-20261128'"))
        s.commit()
        assert s.query(Device).filter(Device.ip == "192.168.99.99").first() is None
        # Scoped to THIS device's rows (1.14.0 fix): the old global
        # PostureHistory count failed in full-suite runs whenever an
        # earlier test left an unrelated posture row behind — the
        # cascade itself was never broken (passes in isolation).
        assert s.query(PostureHistory).filter(
            PostureHistory.device_id == dev_id).count() == 0, "posture rows must cascade"
        finding = s.query(VulnerabilityFinding).filter(
            VulnerabilityFinding.id == finding_id).first()
        assert finding is not None and finding.device_id is None
        assert finding.host == "192.168.99.99"
        sess = s.query(MetasploitSession).filter(
            MetasploitSession.id == sess_id).first()
        assert sess is not None and sess.device_id is None
        # Clean up the surviving proof rows so the next test sees a
        # clean table (they proved survival; they need not linger).
        s.query(VulnerabilityFinding).filter(
            VulnerabilityFinding.id == finding_id).delete()
        s.query(MetasploitSession).filter(
            MetasploitSession.id == sess_id).delete()
        s.commit()
    finally:
        s.close()
