"""Masscan/ZMap hard-timeout removal (MosNIC 1.10.1, item 7).

The user's /24 masscan (stock rate 100/s, ports 1-1024, ~44 min)
FAILED at 30 minutes: "masscan timed out after 1800s (hard
timeout — the tool was killed; this is a safety bound, not a scan
cap)". The 1800 s came from the shipped docker-compose default
for MASSCAN_TIMEOUT_SECONDS, read by the runner in preference to
its 3600 s constant. That contradicts the user's no-limits
instruction, so 1.10.1 removes the hard timeout for both engines:

- `run_process` accepts timeout=None (no deadline; cancel
  polling still applies, so a run can always be stopped).
- masscan/ZMap resolve their timeout from the Settings keys
  `masscan_timeout_seconds` / `zmap_timeout_seconds` (0 = no
  timeout, the default, no upper bound). The environment variables
  are no longer read at all — no deployment default can
  re-impose a kill.
- ZMap's own -t cap (`zmap_max_runtime_seconds`) also defaults
  to 0, which omits -t entirely; the old 300 s default stopped
  long low-rate runs after 5 minutes. Migration 0029 resets a
  stored "300" (the shipped default) to "0".

The negative controls below prove the timeout is really gone:
a slow fake binary that takes 3 s completes with no timeout
configured, and FAILS when a 1 s timeout is set — i.e. the test
fails if the old behaviour is restored.
"""
import importlib.util
import os
import subprocess
import sys
import time
import uuid
from pathlib import Path

import pytest
from sqlalchemy import create_engine, inspect

from backend.app.database import SessionLocal
from backend.app.models import Scan, ScanStatus, Setting
from scanner import engine_common
from scanner.engine_common import run_process
from scanner.masscan_runner import resolve_masscan_timeout, run_masscan_scan
from scanner.zmap_runner import build_zmap_args, resolve_zmap_timeout


def _write_script(path: Path, text: str) -> str:
    path.write_text(text)
    os.chmod(path, 0o755)
    return str(path)


def _set_setting(key: str, value: str) -> None:
    db = SessionLocal()
    try:
        row = db.query(Setting).filter(Setting.key == key).first()
        if row is None:
            db.add(Setting(key=key, value=value))
        else:
            row.value = value
        db.commit()
    finally:
        db.close()


def _make_scan(targets, ports, scan_type="masscan"):
    db = SessionLocal()
    try:
        scan = Scan(scan_type=scan_type, targets=list(targets), ports=ports,
                    status=ScanStatus.PENDING, masscan_rate=100.0,
                    masscan_banners=False, expanded_targets=list(targets))
        db.add(scan)
        db.commit()
        return str(scan.id)
    finally:
        db.close()


FAKE_MASSCAN_SLOW = '''#!/usr/bin/env python3
import json, sys, time
argv = sys.argv[1:]
out = argv[argv.index("-oJ") + 1]
time.sleep(3)
data = [{"ip": "192.168.1.10", "timestamp": "1", "ports": [
    {"port": 22, "proto": "tcp", "status": "open", "reason": "syn-ack", "ttl": 64}]}]
with open(out, "w") as f:
    json.dump(data, f)
'''


# --- run_process: timeout=None means no deadline -------------------------

def test_run_process_no_timeout_lets_slow_command_finish(db, tmp_path):
    scan_id = _make_scan(["192.168.1.10"], "22")
    s = SessionLocal()
    try:
        scan = s.query(Scan).filter(Scan.id == uuid.UUID(scan_id)).first()
        started = time.monotonic()
        proc = run_process(s, scan, [sys.executable, "-c",
                                     "import time; time.sleep(2)"],
                           timeout=None)
        assert time.monotonic() - started >= 2
        assert proc.returncode == 0
    finally:
        s.close()


def test_run_process_short_timeout_still_kills(db, tmp_path):
    scan_id = _make_scan(["192.168.1.10"], "22")
    s = SessionLocal()
    try:
        scan = s.query(Scan).filter(Scan.id == uuid.UUID(scan_id)).first()
        with pytest.raises(RuntimeError, match="timed out after 1s"):
            run_process(s, scan, [sys.executable, "-c",
                                  "import time; time.sleep(30)"],
                        timeout=1)
    finally:
        s.close()


# --- timeout resolution: Settings only, env var ignored ------------------

def test_masscan_timeout_resolution_defaults_to_none(db, monkeypatch):
    assert resolve_masscan_timeout(SessionLocal()) is None
    _set_setting("masscan_timeout_seconds", "0")
    assert resolve_masscan_timeout(SessionLocal()) is None
    _set_setting("masscan_timeout_seconds", "3600")
    assert resolve_masscan_timeout(SessionLocal()) == 3600
    _set_setting("masscan_timeout_seconds", "not-a-number")
    assert resolve_masscan_timeout(SessionLocal()) is None
    # REGRESSION: the old kill vector. The shipped compose set
    # MASSCAN_TIMEOUT_SECONDS=1800; the runner must ignore it now.
    _set_setting("masscan_timeout_seconds", "0")
    monkeypatch.setenv("MASSCAN_TIMEOUT_SECONDS", "1800")
    assert resolve_masscan_timeout(SessionLocal()) is None


def test_zmap_timeout_resolution_defaults_to_none(db, monkeypatch):
    assert resolve_zmap_timeout(SessionLocal()) is None
    _set_setting("zmap_timeout_seconds", "0")
    assert resolve_zmap_timeout(SessionLocal()) is None
    _set_setting("zmap_timeout_seconds", "7200")
    assert resolve_zmap_timeout(SessionLocal()) == 7200
    # REGRESSION: same as masscan — the env var must be ignored.
    _set_setting("zmap_timeout_seconds", "0")
    monkeypatch.setenv("ZMAP_TIMEOUT_SECONDS", "1800")
    assert resolve_zmap_timeout(SessionLocal()) is None


# --- ZMap -t: omitted when the cap is 0 -----------------------------------

def test_zmap_build_args_omits_t_when_max_runtime_zero():
    argv = build_zmap_args(targets=["192.168.1.10"], ports="22",
                           rate=10000, blacklist_file="/tmp/bl.txt",
                           output_file="/tmp/out.json")
    assert "-t" not in argv
    argv = build_zmap_args(targets=["192.168.1.10"], ports="22",
                           rate=10000, max_runtime=300,
                           blacklist_file="/tmp/bl.txt",
                           output_file="/tmp/out.json")
    assert argv[argv.index("-t") + 1] == "300"


# --- Settings validation: 0 allowed, no upper bound -----------------------

def test_settings_timeout_keys_accept_zero_and_huge_reject_negative(client, auth_headers):
    for key in ("masscan_timeout_seconds", "zmap_timeout_seconds",
                "zmap_max_runtime_seconds"):
        r = client.put("/api/v1/settings", json={key: "0"}, headers=auth_headers)
        assert r.status_code == 200, f"{key}=0: {r.text}"
        assert r.json()[key] == "0"
        r = client.put("/api/v1/settings", json={key: "999999999"},
                       headers=auth_headers)
        assert r.status_code == 200, f"{key}=huge: {r.text}"
        r = client.put("/api/v1/settings", json={key: "-1"}, headers=auth_headers)
        assert r.status_code == 400, f"{key}=-1: {r.text}"
        r = client.put("/api/v1/settings", json={key: "abc"}, headers=auth_headers)
        assert r.status_code == 400, f"{key}=abc: {r.text}"


# --- Runner level: slow fake binary completes / is killed -----------------

def test_masscan_slow_fake_completes_with_no_timeout(db, tmp_path, monkeypatch):
    fake = _write_script(tmp_path / "fake-masscan-slow", FAKE_MASSCAN_SLOW)
    monkeypatch.setenv("MASSCAN_PATH", fake)
    monkeypatch.setenv("SCAN_OUTPUT_DIR", str(tmp_path))
    scan_id = _make_scan(["192.168.1.10"], "22")
    out = run_masscan_scan(scan_id, db_factory=SessionLocal)
    assert out["status"] == "completed", out


def test_masscan_slow_fake_fails_when_a_short_timeout_is_set(db, tmp_path, monkeypatch):
    # Negative control: the same 3 s fake with a 1 s timeout must
    # fail with the timeout error — proving the timeout path still
    # works when the user sets one, and that the test above is not
    # vacuous (it fails if the old always-on timeout returns).
    fake = _write_script(tmp_path / "fake-masscan-slow", FAKE_MASSCAN_SLOW)
    monkeypatch.setenv("MASSCAN_PATH", fake)
    monkeypatch.setenv("SCAN_OUTPUT_DIR", str(tmp_path))
    _set_setting("masscan_timeout_seconds", "1")
    scan_id = _make_scan(["192.168.1.10"], "22")
    out = run_masscan_scan(scan_id, db_factory=SessionLocal)
    assert out["status"] == "failed", out
    s = SessionLocal()
    try:
        scan = s.query(Scan).filter(Scan.id == uuid.UUID(scan_id)).first()
        assert scan.error and "timed out after 1s" in scan.error
    finally:
        s.close()


# --- Migration 0029 round-trip on SQLite ----------------------------------

def _load_migration(name: str):
    path = Path(__file__).resolve().parents[1] / "backend" / "alembic" / "versions" / name
    spec = importlib.util.spec_from_file_location(f"mig_{path.stem}", str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_migration_0029_resets_shipped_zmap_default_only():
    from sqlalchemy import text as sa_text
    from alembic.operations import Operations
    from alembic.runtime.migration import MigrationContext
    mod = _load_migration("0029_masscan_zmap_no_timeout_1_10_1.py")
    assert mod.revision == "0029" and mod.down_revision == "0028"

    def run_with(seed_value):
        engine = create_engine("sqlite://")
        with engine.begin() as conn:
            conn.execute(sa_text(
                "CREATE TABLE settings (key VARCHAR(100) PRIMARY KEY, value TEXT)"))
            conn.execute(sa_text(
                "INSERT INTO settings (key, value) VALUES "
                "('zmap_max_runtime_seconds', :v)"), {"v": seed_value})
            conn.execute(sa_text(
                "INSERT INTO settings (key, value) VALUES "
                "('masscan_default_rate', '100')"))
        with engine.connect() as conn:
            ctx = MigrationContext.configure(conn)
            with ctx.begin_transaction(_per_migration=True):
                with Operations.context(ctx):
                    mod.upgrade()
        with engine.connect() as conn:
            row = conn.execute(sa_text(
                "SELECT value FROM settings WHERE key='zmap_max_runtime_seconds'"
            )).scalar_one()
            other = conn.execute(sa_text(
                "SELECT value FROM settings WHERE key='masscan_default_rate'"
            )).scalar_one()
        return row, other

    # The shipped 1.10.0 default is reset to 0 (no cap).
    assert run_with("300") == ("0", "100")
    # A value the user deliberately set is left alone.
    assert run_with("600") == ("600", "100")


def test_migration_0029_downgrade_restores_shipped_default():
    """0029's downgrade is the exact inverse of its upgrade:
    up ("300" -> "0") -> down ("0" -> "300") -> up ("300" -> "0").
    Any other value is untouched by both directions."""
    from sqlalchemy import text as sa_text
    from alembic.operations import Operations
    from alembic.runtime.migration import MigrationContext
    mod = _load_migration("0029_masscan_zmap_no_timeout_1_10_1.py")

    def run_round_trip(seed_value):
        engine = create_engine("sqlite://")
        with engine.begin() as conn:
            conn.execute(sa_text(
                "CREATE TABLE settings (key VARCHAR(100) PRIMARY KEY, value TEXT)"))
            conn.execute(sa_text(
                "INSERT INTO settings (key, value) VALUES "
                "('zmap_max_runtime_seconds', :v)"), {"v": seed_value})

        def _run(direction):
            with engine.connect() as conn:
                ctx = MigrationContext.configure(conn)
                with ctx.begin_transaction(_per_migration=True):
                    with Operations.context(ctx):
                        getattr(mod, direction)()

        def _value():
            with engine.connect() as conn:
                return conn.execute(sa_text(
                    "SELECT value FROM settings "
                    "WHERE key='zmap_max_runtime_seconds'")).scalar_one()

        seen = [_value()]
        _run("upgrade"); seen.append(_value())
        _run("downgrade"); seen.append(_value())
        _run("upgrade"); seen.append(_value())
        return seen

    # Shipped default round-trips: 300 -> 0 -> 300 -> 0.
    assert run_round_trip("300") == ["300", "0", "300", "0"]
    # A deliberate value is untouched by upgrade and downgrade alike.
    assert run_round_trip("600") == ["600", "600", "600", "600"]
