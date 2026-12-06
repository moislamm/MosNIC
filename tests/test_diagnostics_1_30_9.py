"""Superadmin diagnostics endpoint (1.30.9 — backend memory fix):
GET /api/v1/system/process-metrics is superadmin-only via the
require_superadmin role check (no new RBAC key), returns RSS +
high-water mark + cgroup headroom + GC + per-cache sizes, and
never leaks secrets. tracemalloc is on demand, never at startup.
"""
import json
import re
import tracemalloc

import pytest


@pytest.fixture(autouse=True)
def _restore_tracemalloc():
    """tracemalloc must not leak out of this file: with tracing on,
    every allocation records a 25-frame traceback (~25-50 us each),
    which makes the bulk upserts in the traffic/syslog suites crawl
    (a 2 s syslog tick took >5 min with tracing left on — proven
    with faulthandler, stuck in SQLAlchemy's multi-row VALUES
    build). Restore the pre-test state even if a test fails."""
    was_tracing = tracemalloc.is_tracing()
    yield
    if tracemalloc.is_tracing() and not was_tracing:
        tracemalloc.stop()
    elif was_tracing and not tracemalloc.is_tracing():
        tracemalloc.start(25)


def _role_headers(client, admin_headers, role):
    username = f"diag_{role}"
    r = client.post("/api/v1/users", json={
        "username": username, "email": f"{username}@example.com",
        "password": "Str0ngPass!", "role": role}, headers=admin_headers)
    assert r.status_code == 201, r.text
    r = client.post("/api/v1/auth/login",
                    data={"username": username, "password": "Str0ngPass!"})
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def test_process_metrics_superadmin_only(client, auth_headers):
    junior = _role_headers(client, auth_headers, "junior")
    senior = _role_headers(client, auth_headers, "senior")
    for h in (junior, senior):
        r = client.get("/api/v1/system/process-metrics", headers=h)
        assert r.status_code == 403, (h, r.text)


def test_process_metrics_shape(client, auth_headers):
    r = client.get("/api/v1/system/process-metrics", headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert set(body) == {"pid", "uptime_seconds", "version", "memory",
                         "gc", "tracemalloc", "caches"}
    assert body["version"] == "1.30.10"
    assert body["pid"] > 0
    assert body["uptime_seconds"] >= 0
    mem = body["memory"]
    assert set(mem) == {"rss_bytes", "rss_peak_bytes",
                        "ru_maxrss_bytes", "cgroup_limit_bytes",
                        "cgroup_usage_bytes"}
    assert mem["rss_bytes"] and mem["rss_bytes"] > 0
    assert mem["rss_peak_bytes"] and mem["rss_peak_bytes"] > 0
    # The test env has no cgroup cap — the key exists, the value
    # may be null; never assert the value here.
    assert "cgroup_limit_bytes" in mem
    gc_ = body["gc"]
    assert len(gc_["counts"]) == 3
    assert gc_["objects"] > 0
    assert gc_["collected_on_demand"] is False
    assert body["tracemalloc"]["enabled"] is False
    caches = body["caches"]
    assert caches["ioc"]["form"] == "compact-tuple"
    assert isinstance(caches["ioc"]["indicators"], int)
    assert caches["ioc"]["indicators"] >= 0
    assert isinstance(caches["ioc"]["estimated_bytes"], int)
    assert isinstance(caches["oui_vendors"], int)
    assert isinstance(caches["kev_ids"], int)
    # No secrets anywhere in the payload.
    blob = json.dumps(body)
    assert not re.search(r"token|secret|password|api_key", blob,
                         re.IGNORECASE)


def test_process_metrics_tracemalloc_and_gc(client, auth_headers):
    r = client.get("/api/v1/system/process-metrics?tracemalloc=1",
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["tracemalloc"]["enabled"] is True
    r = client.get("/api/v1/system/process-metrics?snapshot=1",
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    # A fresh trace may have an empty top-10 — assert the type,
    # not the content.
    assert isinstance(r.json()["tracemalloc"]["top"], list)
    r = client.get("/api/v1/system/process-metrics?gc_collect=1",
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["gc"]["collected_on_demand"] is True
    # Off-switch: tracing must not be left on after diagnosis.
    r = client.get("/api/v1/system/process-metrics?tracemalloc=0",
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["tracemalloc"]["enabled"] is False
