"""Docker stats (Health page) + host CPU first-call value.

Regression (2026-11-28): GET /system/docker took ~21 s because each
one-shot /stats call blocks ~2 s on the daemon and the calls ran
sequentially for 11 containers — the Health page's Docker table sat on
its spinner, and under the UI's 15 s poll the requests queued until a
poll hung for 90 s+. The fetches now run in parallel (~2 s total).
Also: _cpu_percent() returned None on the first call after every
backend restart, hiding the CPU card — it now measures over a 0.1 s
window instead.
"""
import time

import backend.app.services.docker_stats as ds
import backend.app.api.v1.system as system_mod


def _stats_payload(cpu=1000, precpu=900, system=10000, presystem=9000, online=1):
    # cpu_delta 100 / system_delta 1000 * 1 cpu * 100 = 10.0%
    return {
        "cpu_stats": {
            "cpu_usage": {"total_usage": cpu, "percpu_usage": [500, 500]},
            "system_cpu_usage": system, "online_cpus": online,
        },
        "precpu_stats": {
            "cpu_usage": {"total_usage": precpu},
            "system_cpu_usage": presystem,
        },
        "memory_stats": {"usage": 100 * 1024 * 1024, "limit": 1024 * 1024 * 1024},
    }


def test_cpu_percent_from_one_shot_stats():
    assert ds.cpu_percent(_stats_payload()) == 10.0
    assert ds.cpu_percent({}) is None
    assert ds.cpu_percent(_stats_payload(system=9900, presystem=9900)) is None


def test_collect_runs_containers_in_parallel(monkeypatch):
    """5 containers x (inspect + stats) at 0.3 s per call: sequential
    would be 3.0 s; parallel must finish well under that."""
    listed = [
        {"Id": "id%d" % i, "Names": ["/mosnic-c%d" % i],
         "Image": "img", "State": "running", "Status": "Up"}
        for i in range(5)
    ]
    # One non-MosNIC container must never be fetched or surfaced.
    listed.append({"Id": "other", "Names": ["/netbox"],
                   "Image": "img", "State": "running", "Status": "Up"})
    calls = []

    def fake_get(path, url, timeout=3.0):
        calls.append(url)
        time.sleep(0.3)
        if url == "/containers/json?all=1":
            return listed
        if url.endswith("/json"):
            return {"State": {"StartedAt": "2026-11-28T10:00:00.000000000Z"}}
        return _stats_payload()

    monkeypatch.setattr(ds, "docker_get", fake_get)
    monkeypatch.setattr(ds.os.path, "exists", lambda p: True)
    t0 = time.time()
    out = ds.collect_docker_containers()
    elapsed = time.time() - t0
    assert out["available"] is True
    assert [c["name"] for c in out["containers"]] == ["mosnic-c%d" % i for i in range(5)]
    assert all(c["cpu_percent"] == 10.0 for c in out["containers"])
    assert not any("other" in u or "netbox" in u for u in calls)
    assert elapsed < 2.0, "took %.2fs — fetches are not parallel" % elapsed


def test_collect_tolerates_a_dead_stats_call(monkeypatch):
    listed = [
        {"Id": "ok", "Names": ["/mosnic-ok"], "Image": "img", "State": "running", "Status": "Up"},
        {"Id": "bad", "Names": ["/mosnic-bad"], "Image": "img", "State": "running", "Status": "Up"},
    ]

    def fake_get(path, url, timeout=3.0):
        if url == "/containers/json?all=1":
            return listed
        if url.endswith("/json"):
            return {"State": {"StartedAt": "2026-11-28T10:00:00.000000000Z"}}
        if "/bad/" in url:
            raise OSError("daemon hiccup")
        return _stats_payload()

    monkeypatch.setattr(ds, "docker_get", fake_get)
    monkeypatch.setattr(ds.os.path, "exists", lambda p: True)
    out = ds.collect_docker_containers()
    assert out["available"] is True
    by_name = {c["name"]: c for c in out["containers"]}
    assert by_name["mosnic-ok"]["cpu_percent"] == 10.0
    assert by_name["mosnic-bad"]["cpu_percent"] is None
    assert by_name["mosnic-bad"]["uptime_seconds"] is not None


def test_cpu_percent_first_call_returns_a_value(monkeypatch):
    """First call after a (simulated) restart must return a float, not
    None — the old code seeded _LAST_CPU and returned None."""
    monkeypatch.setattr(system_mod, "_LAST_CPU", None)
    first = system_mod._cpu_percent()
    assert isinstance(first, float), first
    assert 0.0 <= first <= 100.0
    second = system_mod._cpu_percent()
    assert isinstance(second, float), second
