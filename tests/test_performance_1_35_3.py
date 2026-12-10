"""1.35.3 backend performance wins — regression evidence.

Docker single-flight/inspect cache, topology 30 s cache + SQL
finding aggregation, scoped device loads, overview caches,
traffic unidentified anti-join, purge throttle/set-based DNS,
DB pool/app-name, API-key last_used throttle, settings batch,
composite indexes (0054).
"""
import threading
import time
import uuid
from datetime import datetime, timedelta

from backend.app.database import SessionLocal, engine
from backend.app.models import (
    ApiKey, ArpEntry, ArpSource, Device, Port, Setting,
    SyslogDnsCache, TrafficRollup5m, User)


def _stats():
    return {"cpu_stats": {"cpu_usage": {"total_usage": 1000},
                          "system_cpu_usage": 10000, "online_cpus": 1},
            "precpu_stats": {"cpu_usage": {"total_usage": 900},
                             "system_cpu_usage": 9000},
            "memory_stats": {"usage": 10, "limit": 100}}


def test_docker_single_flight_and_inspect_cache(monkeypatch):
    import backend.app.services.docker_stats as ds
    listed = [{"Id": f"id{i}", "Names": [f"/mosnic-c{i}"], "Image": "img",
               "State": "running", "Status": "Up"} for i in range(4)]
    calls = []
    lock = threading.Lock()

    def fake_get(path, url, timeout=3.0):
        with lock:
            calls.append(url)
        time.sleep(0.05)
        if url == "/containers/json?all=1":
            return listed
        if url.endswith("/json"):
            return {"State": {"StartedAt": "2026-11-28T10:00:00Z"}}
        return _stats()

    monkeypatch.setattr(ds, "docker_get", fake_get)
    monkeypatch.setattr(ds.os.path, "exists", lambda p: True)
    assert ds._DOCKER_WORKERS == 32
    assert ds._INSPECT_CACHE_TTL == 25.0
    results = []
    threads = [threading.Thread(
        target=lambda: results.append(ds.collect_docker_containers()))
        for _ in range(6)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert len(results) == 6
    assert all(len(r["containers"]) == 4 for r in results)
    # Single-flight: one list call for six concurrent misses.
    assert calls.count("/containers/json?all=1") == 1
    inspect_calls = sum(1 for u in calls if u.endswith("/json")
                        and "containers/json" not in u)
    assert inspect_calls == 4
    # Expire collect cache only: stats re-fetched, inspect reused.
    ds._COLLECT_CACHE.clear()
    calls.clear()
    ds.collect_docker_containers()
    assert sum(1 for u in calls if u.endswith("/json")
               and "containers/json" not in u) == 0
    assert sum(1 for u in calls if "stats" in u) == 4


def test_posture_aggregated_finding_count_equivalence():
    from backend.app.services.posture import compute_device_score
    device = {"last_seen": datetime.utcnow()}
    expanded = (
        [{"severity": "high", "source": "metasploit", "session_id": 1,
          "name": "x"}] * 3
        + [{"severity": "critical", "source": "nuclei",
            "name": "default credential found"}] * 2)
    aggregated = [
        {"severity": "high", "source": "metasploit", "session_id": 1,
         "name": "finding", "count": 3},
        {"severity": "critical", "source": "nuclei",
         "name": "default credential", "count": 2}]
    assert (compute_device_score(device, expanded, [])["score"]
            == compute_device_score(device, aggregated, [])["score"])


def test_scoped_port_counts_and_latest_arp(db):
    from backend.app.api.v1.devices import _open_port_counts
    from backend.app.services.inventory_columns import latest_arp_by_ip
    s = SessionLocal()
    try:
        a = Device(ip="192.168.1.10")
        b = Device(ip="192.168.1.11")
        s.add_all([a, b])
        s.flush()
        s.add_all([Port(device_id=a.id, port=22, state="open"),
                   Port(device_id=a.id, port=80, state="closed"),
                   Port(device_id=b.id, port=443, state="open")])
        src = ArpSource(name="fw", kind="opnsense", method="api", host="192.168.1.1")
        s.add(src)
        s.flush()
        now = datetime.utcnow()
        for i in range(20):  # history rows the old query hydrated
            s.add(ArpEntry(ip=a.ip, mac="AA:BB:CC:DD:EE:FF",
                           source_id=src.id, interface=f"old{i}",
                           last_seen_at=now - timedelta(hours=i + 1)))
        s.add(ArpEntry(ip=a.ip, mac="AA:BB:CC:DD:EE:FF",
                       source_id=src.id, interface="lan",
                       last_seen_at=now))
        s.commit()
        assert _open_port_counts(s, [a.id]) == {a.id: 1}
        arp = latest_arp_by_ip(s, [a.ip, a.ip, b.ip])
        assert arp[a.ip]["interface"] == "lan"
        assert arp[a.ip]["source"] == "fw"
        assert b.ip not in arp
    finally:
        s.close()


def test_topology_cache_30s(client, auth_headers):
    from backend.app.api.v1 import topology as topo
    s = SessionLocal()
    try:
        s.add(Device(ip="192.168.1.10", hostname="a"))
        s.commit()
    finally:
        s.close()
    r1 = client.get("/api/v1/topology", headers=auth_headers)
    assert r1.status_code == 200, r1.text
    assert len(r1.json()["nodes"]) == 1
    s = SessionLocal()
    try:
        s.add(Device(ip="192.168.1.11", hostname="b"))
        s.commit()
    finally:
        s.close()
    r2 = client.get("/api/v1/topology", headers=auth_headers)
    assert len(r2.json()["nodes"]) == 1  # 30 s cache
    topo._TOPOLOGY_CACHE.clear()
    r3 = client.get("/api/v1/topology", headers=auth_headers)
    assert len(r3.json()["nodes"]) == 2


def _rollup(src_ip, bucket, nbytes=1000):
    return TrafficRollup5m(
        bucket_5m=bucket, src_ip=src_ip, dst_ip="93.184.216.34",
        dst_port=443, protocol=6, ownership="outbound",
        app_label="HTTPS", bytes=nbytes, packets=1, flow_count=1,
        first_seen=bucket, last_seen=bucket)


def test_traffic_unidentified_anti_join_and_overview_cache(
        client, auth_headers):
    from backend.app.services import traffic as svc
    s = SessionLocal()
    try:
        s.add(Setting(key="traffic_enabled", value="true"))
        s.add(Device(ip="192.168.1.10"))
        now = datetime.utcnow()
        bucket = now.replace(minute=(now.minute // 5) * 5, second=0,
                             microsecond=0)
        s.add_all([_rollup("192.168.1.10", bucket),
                   _rollup("192.168.1.99", bucket, 500),
                   _rollup("192.168.1.98", bucket, 400)])
        s.commit()
        start, end = now - timedelta(hours=24), now + timedelta(minutes=5)
        assert svc.unidentified_count(s, start=start, end=end) == 2
        rows = svc.unidentified_devices(s, start=start, end=end)
        assert [r["ip"] for r in rows] == ["192.168.1.99",
                                           "192.168.1.98"]
        assert rows[0]["top_ports"] == [443]
    finally:
        s.close()
    r1 = client.get("/api/v1/traffic/overview", headers=auth_headers)
    assert r1.status_code == 200, r1.text
    assert r1.json()["unidentified_count"] == 2
    s = SessionLocal()
    try:
        now = datetime.utcnow()
        bucket = now.replace(minute=(now.minute // 5) * 5, second=0,
                             microsecond=0)
        s.add(_rollup("192.168.1.97", bucket, 300))
        s.commit()
    finally:
        s.close()
    r2 = client.get("/api/v1/traffic/overview", headers=auth_headers)
    assert r2.json()["unidentified_count"] == 2  # 60 s cache


def test_syslog_overview_cache(client, auth_headers):
    from backend.app.models import SyslogMinuteRollup
    now = datetime.utcnow().replace(second=0, microsecond=0)

    def add(count):
        s = SessionLocal()
        try:
            s.add(SyslogMinuteRollup(
                source_id=uuid.uuid4(), minute=now, src_ip="192.168.1.5",
                ownership="internal", count=count,
                first_seen=now, last_seen=now))
            s.commit()
        finally:
            s.close()

    add(5)
    r1 = client.get("/api/v1/syslog-ingest/overview",
                    headers=auth_headers)
    assert r1.status_code == 200, r1.text
    total1 = sum(x["count"] for x in r1.json()["series"])
    add(7)
    r2 = client.get("/api/v1/syslog-ingest/overview",
                    headers=auth_headers)
    assert sum(x["count"] for x in r2.json()["series"]) == total1


def test_purge_throttle_and_set_based_dns(db):
    from backend.app.services import syslog_ingest as si
    from backend.app.services import traffic as tsvc
    s = SessionLocal()
    try:
        now = datetime.utcnow()
        s.add(SyslogDnsCache(
            ip="192.0.2.1", resolved_at=now - timedelta(days=2),
            ttl_seconds=3600))
        s.add(SyslogDnsCache(ip="192.0.2.2", resolved_at=now,
                             ttl_seconds=86400))
        s.commit()
        out = si.purge_syslog_data(s, now=now)
        assert out["dns_deleted"] == 1
        # Automatic re-run inside 15 min throttles; force runs.
        out2 = si.purge_syslog_data(s, now=now + timedelta(minutes=1))
        assert out2.get("skipped") == "throttled"
        out3 = si.purge_syslog_data(
            s, now=now + timedelta(minutes=1), force=True)
        assert "skipped" not in out3
        # Traffic purge throttles the same way (30 min).
        t1 = tsvc.purge_traffic_data(s, now=now)
        assert "skipped" not in t1
        t2 = tsvc.purge_traffic_data(s, now=now + timedelta(minutes=5))
        assert t2.get("skipped") == "throttled"
    finally:
        s.close()


def test_api_key_last_used_throttle(db):
    from backend.app.auth import _user_from_api_key, generate_api_key
    s = SessionLocal()
    try:
        from backend.app.models import Role
        role = s.query(Role).first()
        if role is None:
            role = Role(name="junior", permissions=[])
            s.add(role)
            s.flush()
        user = User(username="k", email="k@example.com",
                    hashed_password="x", is_active=True, role_id=role.id)
        s.add(user)
        s.flush()
        full, hashed = generate_api_key()
        recent = datetime.utcnow() - timedelta(minutes=1)
        row = ApiKey(user_id=user.id, name="t", key_hash=hashed, prefix=full[7:15],
                     last_used_at=recent)
        s.add(row)
        s.commit()
        assert _user_from_api_key(full, s) is not None
        s.refresh(row)
        assert row.last_used_at == recent  # no write inside 5 min
        row.last_used_at = datetime.utcnow() - timedelta(minutes=10)
        s.commit()
        assert _user_from_api_key(full, s) is not None
        s.refresh(row)
        assert row.last_used_at > datetime.utcnow() - timedelta(minutes=1)
    finally:
        s.close()


def test_database_app_name_and_pool_helpers():
    from backend.app.database import _application_name, _pool_int
    assert _application_name(["uvicorn", "app"], {}) == "mosnic-backend"
    assert _application_name(["celery", "-A", "worker"], {}) == "mosnic-worker"
    assert _application_name([], {"MOSNIC_APP_NAME": "custom"}) == "custom"
    assert _pool_int("MOSNIC_DB_POOL_SIZE_X", 5, 1, 50) == 5


def test_settings_get_is_one_batched_load(db):
    from sqlalchemy import event
    from backend.app.api.v1.settings import get_settings_api
    s = SessionLocal()
    try:
        s.add_all([Setting(key="smtp_host", value="mail.example.com"),
                   Setting(key="nvd_api_key", value="secret-value")])
        s.commit()
        statements = []

        def _count(conn, cursor, statement, params, context, many):
            if "FROM settings" in statement:
                statements.append(statement)

        event.listen(engine, "before_cursor_execute", _count)
        try:
            out = get_settings_api(db=s, user=None)
        finally:
            event.remove(engine, "before_cursor_execute", _count)
        assert out["smtp_host"] == "mail.example.com"
        assert out["nvd_api_key"] != "secret-value"  # masked
        assert len(statements) == 1, statements
    finally:
        s.close()


def test_perf_indexes_in_metadata():
    from backend.app.database import Base
    names = {i.name for t in Base.metadata.tables.values()
             for i in t.indexes}
    for expected in ("ix_ports_device_state",
                     "ix_vuln_findings_device_archived",
                     "ix_arp_entries_ip_last_seen",
                     "ix_syslog_minute_rollups_minute_src",
                     "ix_flow_records_src_dst",
                     "ix_traffic_rollups_5m_bucket_src",
                     "ix_config_drift_status_device"):
        assert expected in names
