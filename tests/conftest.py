"""Test setup: SQLite file DB, app imported after env is set.
DATABASE_URL must be set before backend.app.database is imported.

The DB file is per-process (pid-suffixed): the fixtures drop/recreate
every table for every test, so two suite runs sharing one file corrupt
each other mid-run (one process's drop_all deletes the other's rows —
seen 2026-11-28 as flaky 404s and "attempt to write a readonly
database" teardown errors when a second run overlapped the first).
/tmp is tmpfs and wiped on reboot, so the per-run files need no cleanup.
"""
import os
import sys
from pathlib import Path

os.environ["DATABASE_URL"] = f"sqlite:////tmp/mosnic_test_{os.getpid()}.db"
os.environ["REDIS_URL"] = "redis://localhost:6379/15"
os.environ["CELERY_BROKER_URL"] = "redis://localhost:6379/15"
os.environ["SECRET_KEY"] = "test-secret-key-for-mosnic-tests-only"
# Rate limits OFF in tests: slowapi's in-memory bucket is shared
# across the whole pytest process, so a suite that logs in / creates
# scans often trips the 30/min login and 20/min scan limits with
# 429s. Production default is limits ON (see backend/app/ratelimit.py).
os.environ["MOSNIC_DISABLE_RATE_LIMITS"] = "1"

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "backend") not in sys.path:
    sys.path.insert(0, str(ROOT / "backend"))

import pytest  # noqa: E402

from backend.app.database import Base, SessionLocal, engine  # noqa: E402
from backend.app.main import app  # noqa: E402
from backend.app.services.seed import seed_profiles  # noqa: E402


@pytest.fixture()
def db():
    # Fresh schema per test module run; drop/create is cheap on SQLite.
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    s = SessionLocal()
    seed_profiles(s)
    s.close()
    yield
    Base.metadata.drop_all(bind=engine)


@pytest.fixture()
def client(db):
    from fastapi.testclient import TestClient
    with TestClient(app) as c:
        yield c


@pytest.fixture()
def admin_token(client):
    r = client.post("/api/v1/setup", json={
        "username": "admin", "email": "admin@example.com", "password": "Str0ngPass!"})
    assert r.status_code in (200, 201), r.text
    r = client.post("/api/v1/auth/login", data={"username": "admin", "password": "Str0ngPass!"})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


@pytest.fixture()
def auth_headers(admin_token):
    return {"Authorization": f"Bearer {admin_token}"}


@pytest.fixture(autouse=True)
def _clear_perf_caches():
    """1.35.3 in-process response caches (topology/overview/docker)
    must not leak across tests — each test gets a fresh DB, so a
    cached payload from the previous test would be stale data."""
    def _clear():
        try:
            from backend.app.api.v1 import syslog_ingest as _si
            _si._OVERVIEW_CACHE.clear()
        except Exception:
            pass
        try:
            from backend.app.api.v1 import topology as _topo
            _topo._TOPOLOGY_CACHE.clear()
            _topo._MAP_CACHE.clear()
        except Exception:
            pass
        try:
            from backend.app.api.v1 import traffic as _tr
            _tr._OVERVIEW_CACHE.clear()
        except Exception:
            pass
        try:
            from backend.app.services import docker_stats as _ds
            _ds._COLLECT_CACHE.clear()
            _ds._INSPECT_CACHE.clear()
        except Exception:
            pass
    _clear()
    yield
    _clear()
