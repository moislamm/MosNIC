"""API tests (SQLite, TestClient). No live nmap, Redis or Postgres needed:
scan creation is validated but Celery dispatch is best-effort and the
broker being down leaves the scan pending."""
import uuid


def test_health(client):
    assert client.get("/health").json() == {"status": "ok"}
    assert client.get("/api/v1/health").json() == {"status": "ok"}


def test_nginx_health_route_does_not_hijack_spa():
    """Regression (found live 2026-11-28): nginx proxied `location =
    /health` to the backend, so the SPA System Health page could never
    load on direct visit/refresh — it returned backend JSON
    {"status":"ok"} instead of index.html. Liveness through nginx
    must be served at /api/health; /health must fall through to the
    frontend. The backend's own /health (tested above) is unchanged —
    the compose healthcheck, healthcheck.sh and the upgrader hit it
    directly, never via nginx."""
    from pathlib import Path
    conf = (Path(__file__).resolve().parents[1] / "nginx" / "default.conf").read_text()
    # Active (non-comment) location lines only — the comments in the
    # file discuss the old route, so commented lines must not count.
    active = [ln.strip() for ln in conf.splitlines()
              if ln.strip() and not ln.strip().startswith("#")]
    assert not any(ln.startswith("location = /health") for ln in active)
    assert any(ln.startswith("location = /api/health") for ln in active)
    assert "rewrite ^ /health break;" in conf
    assert "proxy_pass $backend_upstream;" in conf
    assert "resolver 127.0.0.11" in conf


def test_setup_status_and_first_admin(client):
    assert client.get("/api/v1/setup/status").json() == {"setup_completed": False}
    r = client.post("/api/v1/setup", json={
        "username": "admin", "email": "admin@example.com", "password": "Str0ngPass!"})
    assert r.status_code == 201, r.text
    assert client.get("/api/v1/setup/status").json() == {"setup_completed": True}
    # Second setup must be refused — no second admin via wizard.
    r = client.post("/api/v1/setup", json={
        "username": "admin2", "email": "a2@example.com", "password": "Str0ngPass!"})
    assert r.status_code == 403


def test_login_me_and_unauthenticated(client, admin_token):
    assert client.get("/api/v1/auth/me").status_code == 401
    r = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {admin_token}"})
    assert r.status_code == 200 and r.json()["username"] == "admin"
    # Wrong password fails (and counts toward lockout).
    r = client.post("/api/v1/auth/login", data={"username": "admin", "password": "wrongpass"})
    assert r.status_code == 401


def test_profiles_seeded(client, auth_headers):
    r = client.get("/api/v1/profiles", headers=auth_headers)
    assert r.status_code == 200, r.text
    names = {p["name"] for p in r.json()}
    assert {"Quick Discovery", "Network Inventory", "Standard TCP Scan", "Full TCP Scan",
            "UDP Discovery", "Service Identification", "Operating System Discovery",
            "Comprehensive Assessment"} <= names


def test_dashboard_stats_shape(client, auth_headers):
    r = client.get("/api/v1/dashboard/stats", headers=auth_headers)
    assert r.status_code == 200, r.text
    for k in ("total_devices", "active_hosts", "total_open_ports", "total_services",
              "completed_scans", "running_scans", "failed_scans", "recent_scans",
              "top_ports", "os_distribution", "discovery_trend", "latest_devices"):
        assert k in r.json()


def test_scan_create_accepts_public_target(client, auth_headers):
    # Public scope checks were removed 2026-11-29: a public target is
    # accepted like any other — no toggle, no confirmation, any role
    # that may create scans (junior holds scans.create by default).
    r = client.post("/api/v1/scans", json={"targets": ["8.8.8.8"], "scan_type": "standard"},
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    assert r.json()["status"] == "pending"
    r = client.post("/api/v1/users",
                    json={"username": "junior-pub", "email": "jp@example.com",
                          "password": "Str0ngPass!", "role": "junior"},
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    r = client.post("/api/v1/auth/login",
                    data={"username": "junior-pub", "password": "Str0ngPass!"})
    assert r.status_code == 200, r.text
    junior = {"Authorization": f"Bearer {r.json()['access_token']}"}
    r = client.post("/api/v1/scans", json={"targets": ["8.8.8.8"], "scan_type": "quick"},
                    headers=junior)
    assert r.status_code == 201, r.text


def test_scan_create_and_get(client, auth_headers):
    r = client.post("/api/v1/scans", json={"targets": ["192.168.1.1"], "scan_type": "quick"},
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    scan_id = r.json()["id"]
    assert r.json()["status"] == "pending"
    r = client.get(f"/api/v1/scans/{scan_id}", headers=auth_headers)
    assert r.status_code == 200
    r = client.get("/api/v1/scans", headers=auth_headers)
    assert r.status_code == 200 and len(r.json()) >= 1
    r = client.get(f"/api/v1/scans/{scan_id}/output", headers=auth_headers)
    assert r.status_code == 200 and "live_output" in r.json()


def test_scan_cancel(client, auth_headers):
    r = client.post("/api/v1/scans", json={"targets": ["192.168.1.1"], "scan_type": "quick"},
                    headers=auth_headers)
    scan_id = r.json()["id"]
    r = client.post(f"/api/v1/scans/{scan_id}/cancel", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "cancelled"


def test_devices_ports_services_empty(client, auth_headers):
    assert client.get("/api/v1/devices", headers=auth_headers).json() == []
    assert client.get("/api/v1/ports", headers=auth_headers).json() == []
    assert client.get("/api/v1/services", headers=auth_headers).json() == []


def test_users_admin_only(client, auth_headers):
    r = client.get("/api/v1/users", headers=auth_headers)
    assert r.status_code == 200 and len(r.json()) == 1
    r = client.post("/api/v1/users", json={"username": "reader", "email": "ro@example.com",
                                           "password": "Str0ngPass!", "role": "junior"},
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    assert r.json()["role"]["name"] == "junior"
    assert "scans.view" in r.json()["permissions"]
    uid = r.json()["id"]
    r = client.put(f"/api/v1/users/{uid}", json={"role": "senior"}, headers=auth_headers)
    assert r.status_code == 200 and r.json()["role"]["name"] == "senior"
    assert "scans.delete" in r.json()["permissions"]
    r = client.delete(f"/api/v1/users/{uid}", headers=auth_headers)
    assert r.status_code == 200


def test_schedules_crud_and_run_now(client, auth_headers):
    r = client.post("/api/v1/schedules", json={"name": "daily", "targets": ["192.168.1.0/24"],
                                               "schedule_type": "daily"}, headers=auth_headers)
    assert r.status_code == 201, r.text
    sid = r.json()["id"]
    assert r.json()["next_run"]
    r = client.post(f"/api/v1/schedules/{sid}/run-now", headers=auth_headers)
    assert r.status_code == 200 and "scan_id" in r.json()
    assert client.get(f"/api/v1/schedules/{sid}/runs", headers=auth_headers).status_code == 200
    assert client.delete(f"/api/v1/schedules/{sid}", headers=auth_headers).status_code == 200


def test_reports_real_exports(client, auth_headers):
    for fmt in ("csv", "pdf"):
        r = client.post("/api/v1/reports", json={"report_type": "scan_summary", "format": fmt},
                        headers=auth_headers)
        assert r.status_code == 201, (fmt, r.text)
        rid = r.json()["id"]
        dl = client.get(f"/api/v1/reports/{rid}/download?format={fmt}", headers=auth_headers)
        assert dl.status_code == 200, (fmt, dl.text)
        assert len(dl.content) > 0
    # Removed formats (xlsx/json/xml) are rejected with 400, both on
    # create and on download regeneration — never silently substituted.
    for fmt in ("xlsx", "json", "xml"):
        r = client.post("/api/v1/reports", json={"report_type": "scan_summary", "format": fmt},
                        headers=auth_headers)
        assert r.status_code == 400, (fmt, r.text)
        assert "pdf" in r.text and "csv" in r.text
    r = client.post("/api/v1/reports", json={"report_type": "inventory", "format": "pdf"},
                    headers=auth_headers)
    rid = r.json()["id"]
    dl = client.get(f"/api/v1/reports/{rid}/download?format=xlsx", headers=auth_headers)
    assert dl.status_code == 400, dl.text


def test_logs_settings_system(client, auth_headers):
    assert client.get("/api/v1/logs", headers=auth_headers).status_code == 200
    r = client.get("/api/v1/settings", headers=auth_headers)
    assert r.status_code == 200 and "max_concurrent_scans" in r.json()
    r = client.put("/api/v1/settings", json={"scan_retention_days": "30"}, headers=auth_headers)
    assert r.status_code == 200 and r.json()["scan_retention_days"] == "30"
    r = client.get("/api/v1/system/health", headers=auth_headers)
    assert r.status_code == 200 and "services" in r.json() and "disk" in r.json()


def test_notifications(client, auth_headers):
    r = client.post("/api/v1/notifications/settings",
                    json={"channel": "webhook", "event_type": "scan_completed",
                          "config": {"url": "https://example.invalid/hook"}}, headers=auth_headers)
    assert r.status_code == 201, r.text
    assert client.get("/api/v1/notifications/settings", headers=auth_headers).status_code == 200


def test_openapi_docs(client):
    r = client.get("/openapi.json")
    assert r.status_code == 200
    paths = r.json()["paths"]
    assert "/api/v1/scans" in paths and "/api/v1/dashboard/stats" in paths


def test_schedules_interval_and_cron(client, auth_headers):
    # NOTE: these tests run on SQLite, which stores the schedule_type enum
    # as plain text and does NOT enforce Postgres enum labels. The live
    # Postgres failure "invalid input value for enum scheduletype: CRON"
    # (2026-11-28, Pass 2) came from migration 0002 adding lowercase
    # values while SQLAlchemy stores member NAMES (uppercase) — only a
    # live Postgres check catches that. See the project notes.
    r = client.post("/api/v1/schedules", json={"name": "every-30", "targets": ["192.168.1.0/24"],
                                               "schedule_type": "interval", "interval_minutes": 30},
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    assert r.json()["interval_minutes"] == 30
    assert r.json()["next_run"]
    sid = r.json()["id"]
    assert client.delete(f"/api/v1/schedules/{sid}", headers=auth_headers).status_code == 200
    r = client.post("/api/v1/schedules", json={"name": "nightly", "targets": ["192.168.1.0/24"],
                                               "schedule_type": "cron", "cron_expression": "0 2 * * *"},
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    assert r.json()["cron_expression"] == "0 2 * * *"
    sid = r.json()["id"]
    assert client.delete(f"/api/v1/schedules/{sid}", headers=auth_headers).status_code == 200
    # Interval without minutes defaults to 60; bad cron is a 422, never a 500.
    r = client.post("/api/v1/schedules", json={"name": "dflt", "targets": ["192.168.1.0/24"],
                                               "schedule_type": "interval"}, headers=auth_headers)
    assert r.status_code == 201 and r.json()["interval_minutes"] == 60, r.text
    assert client.delete(f"/api/v1/schedules/{r.json()['id']}", headers=auth_headers).status_code == 200
    r = client.post("/api/v1/schedules", json={"name": "bad", "targets": ["192.168.1.0/24"],
                                               "schedule_type": "cron", "cron_expression": "not a cron"},
                    headers=auth_headers)
    assert r.status_code == 422, r.text
    r = client.post("/api/v1/schedules", json={"name": "bad2", "targets": ["192.168.1.0/24"],
                                               "schedule_type": "fortnightly"}, headers=auth_headers)
    assert r.status_code == 422, r.text


def test_scans_search_and_total_header(client, auth_headers):
    client.post("/api/v1/scans", json={"targets": ["192.168.1.1"], "scan_type": "quick"}, headers=auth_headers)
    client.post("/api/v1/scans", json={"targets": ["192.168.1.5"], "scan_type": "standard"}, headers=auth_headers)
    r = client.get("/api/v1/scans?search=192.168.1.5", headers=auth_headers)
    assert r.status_code == 200 and r.headers["X-Total-Count"] == "1", r.text
    assert len(r.json()) == 1 and r.json()[0]["targets"] == ["192.168.1.5"]
    r = client.get("/api/v1/scans?search=PENDING", headers=auth_headers)
    assert r.status_code == 200 and int(r.headers["X-Total-Count"]) >= 2
    r = client.get("/api/v1/scans?search=quick&skip=0&limit=1", headers=auth_headers)
    assert r.status_code == 200 and int(r.headers["X-Total-Count"]) >= 1 and len(r.json()) == 1


def test_settings_reject_unknown_keys(client, auth_headers):
    r = client.put("/api/v1/settings", json={"scan_timeout_seconds": 3600}, headers=auth_headers)
    assert r.status_code == 400, r.text
    r = client.put("/api/v1/settings",
                   json={"max_concurrent_scans": 5, "scan_retention_days": 30,
                         "allowed_target_networks": "10.0.0.0/8,192.168.0.0/16"}, headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["max_concurrent_scans"] == "5"
    assert r.json()["allowed_target_networks"] == "10.0.0.0/8,192.168.0.0/16"
    r = client.get("/api/v1/settings", headers=auth_headers)
    assert r.json()["allowed_target_networks"] == "10.0.0.0/8,192.168.0.0/16"
    # Junk that is not any accepted shape (CIDR / IP / IP range /
    # hostname / PQDN / domain / wildcard) is a 400 naming the entry.
    # NOTE: a syntactically valid single-label hostname such as
    # "not-a-network" is NOT junk — it is a PQDN, and it is accepted
    # when it resolves (the allowlist reuses the scan-target parser
    # since 2026-11-29). Do not use a bare hostname here: this VM's
    # DNS wildcard-resolves every name, so it would pass.
    r = client.put("/api/v1/settings", json={"allowed_target_networks": "not a network"}, headers=auth_headers)
    assert r.status_code == 400, r.text
    assert "not a network" in r.text
    r = client.put("/api/v1/settings", json={"allowed_target_networks": "10.0.0.0/33"}, headers=auth_headers)
    assert r.status_code == 400, r.text


def test_system_health_uptime_and_services(client, auth_headers):
    r = client.get("/api/v1/system/health", headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert isinstance(body["uptime_seconds"], int) and body["uptime_seconds"] >= 0
    assert body["services"]["database"]["ok"] is True
    assert body["database"]["ok"] is True and body["redis"]["ok"] in (True, False)
    assert "total_bytes" in body["disk"] and "free_bytes" in body["disk"]
    assert "memory_percent" in body and "cpu_percent" in body


def test_ports_summary_and_filters(client, auth_headers):
    assert client.get("/api/v1/ports/summary", headers=auth_headers).json() == []
    r = client.get("/api/v1/ports?port=22&state=open&protocol=tcp&service=ssh", headers=auth_headers)
    assert r.status_code == 200 and r.json() == []
    r = client.get("/api/v1/ports?search=22", headers=auth_headers)
    assert r.status_code == 200


def test_notifications_update_delete_and_honest_test(client, auth_headers):
    r = client.post("/api/v1/notifications/settings",
                    json={"channel": "webhook", "event_type": "scan_completed",
                          "config": {"url": "https://example.invalid/hook"}}, headers=auth_headers)
    assert r.status_code == 201, r.text
    nid = r.json()["id"]
    r = client.put(f"/api/v1/notifications/settings/{nid}",
                   json={"channel": "webhook", "event_type": "new_host", "enabled": False,
                         "config": {"url": "https://example.invalid/hook2"}}, headers=auth_headers)
    assert r.status_code == 200 and r.json()["event_type"] == "new_host" and r.json()["enabled"] is False, r.text
    # Partial update: toggling just `enabled` must work (used to 422 on the
    # missing `channel` — found live 2026-11-28, Pass 2). Other fields stay.
    r = client.put(f"/api/v1/notifications/settings/{nid}",
                   json={"enabled": True}, headers=auth_headers)
    assert r.status_code == 200 and r.json()["enabled"] is True, r.text
    assert r.json()["event_type"] == "new_host" and r.json()["channel"] == "webhook", r.text
    # Webhook with no URL: honest 400, not fake success.
    r = client.post("/api/v1/notifications/test", json={"channel": "webhook", "config": {}},
                    headers=auth_headers)
    assert r.status_code == 400, r.text
    # Email with no SMTP configured: honest 400, never a fake "ok".
    r = client.post("/api/v1/notifications/test",
                    json={"channel": "email", "config": {"to": "noc@example.com"}}, headers=auth_headers)
    assert r.status_code == 400 and "SMTP" in r.text, r.text
    r = client.delete(f"/api/v1/notifications/settings/{nid}", headers=auth_headers)
    assert r.status_code == 200, r.text
    r = client.post("/api/v1/notifications/settings",
                    json={"channel": "smoke-signal", "event_type": "scan_completed"}, headers=auth_headers)
    assert r.status_code == 400, r.text


def test_narrow_scan_keeps_unprobed_ports_open(client, auth_headers):
    """Regression test for the inventory-corruption bug: a port-22-only
    scan must NOT close ports 3001/8001 that it never probed."""
    from types import SimpleNamespace

    from backend.app.database import SessionLocal
    from backend.app.models import Device, DeviceHistory, Port
    from scanner.nmap_runner import _upsert_results

    db = SessionLocal()
    try:
        dev = Device(ip="192.168.1.10", hostname="host.local", status="active")
        db.add(dev)
        db.flush()
        for p in (22, 3001, 8001):
            db.add(Port(device_id=dev.id, port=p, protocol="tcp", state="open",
                        service_name="ssh" if p == 22 else "http"))
        db.commit()
        scan = SimpleNamespace(targets=["192.168.1.10"], scan_type="quick", ports="22")
        result = {"hosts": [{"ip": "192.168.1.10", "hostname": "host.local", "mac": None,
                             "mac_vendor": None, "os_name": None, "os_confidence": None,
                             "ports": [{"port": 22, "protocol": "tcp", "state": "open",
                                        "service": "ssh", "product": None, "version": None,
                                        "banner": None}]}]}
        _upsert_results(db, scan, result)
        db.commit()
        states = {p.port: p.state for p in db.query(Port).filter(Port.device_id == dev.id).all()}
        assert states == {22: "open", 3001: "open", 8001: "open"}, states
        closed = db.query(DeviceHistory).filter(
            DeviceHistory.device_id == dev.id, DeviceHistory.event_type == "port_closed").all()
        assert closed == []
        # A full scan (1-65535) that only finds 22 genuinely closes the rest.
        scan2 = SimpleNamespace(targets=["192.168.1.10"], scan_type="full", ports="1-65535")
        _upsert_results(db, scan2, result)
        db.commit()
        states = {p.port: p.state for p in db.query(Port).filter(Port.device_id == dev.id).all()}
        assert states == {22: "open", 3001: "closed", 8001: "closed"}, states
        # ...and the device now reports open_ports == 1 via the API.
        r = client.get("/api/v1/devices", headers=auth_headers)
        assert r.status_code == 200, r.text
        row = next(d for d in r.json() if d["ip"] == "192.168.1.10")
        assert row["open_ports"] == 1, row
        # A ping-only scan closes nothing either.
        db.query(Port).filter(Port.device_id == dev.id, Port.port == 3001).update({"state": "open"})
        db.commit()
        scan3 = SimpleNamespace(targets=["192.168.1.10"], scan_type="quick", ports=None)
        result3 = {"hosts": [{"ip": "192.168.1.10", "hostname": "host.local", "mac": None,
                              "mac_vendor": None, "os_name": None, "os_confidence": None, "ports": []}]}
        _upsert_results(db, scan3, result3)
        db.commit()
        states = {p.port: p.state for p in db.query(Port).filter(Port.device_id == dev.id).all()}
        assert states[3001] == "open", states
    finally:
        db.close()


def test_vuln_scan_create_normalises_type(client, auth_headers):
    r = client.post("/api/v1/scans", json={"targets": ["192.168.1.1"], "scan_type": "vulnerability"},
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    assert r.json()["scan_type"] == "vuln"


def test_check_due_schedules_dispatches_and_skips_overlap(client, auth_headers):
    """Regression test: scheduled scans must actually fire.

    Live (2026-11-28, Pass 2) a due 1-minute interval schedule never
    fired: check_due_schedules compared the JSON `targets` column in SQL
    (`Scan.targets == sched.targets`), and Postgres has no `json = json`
    operator, so the whole task died with ProgrammingError on every beat
    tick. SQLite accepts the comparison, so this only shows up live —
    the fix compares targets in Python. The test stubs out the Celery
    send so no broker is needed.
    """
    from datetime import datetime, timedelta

    from backend.app.database import SessionLocal
    from backend.app.models import Scan, ScanStatus, ScheduledScan
    from scheduler.scheduler import check_due_schedules

    sent: list[str] = []
    import worker.celery_app as ca
    orig = ca.celery_app.send_task
    ca.celery_app.send_task = lambda *a, **k: sent.append(a[1][0] if len(a) > 1 else k.get("args", [None])[0])  # type: ignore
    try:
        db = SessionLocal()
        try:
            past = datetime.utcnow() - timedelta(minutes=5)
            s1 = ScheduledScan(name="tick", targets=["192.168.1.0/24"],
                               schedule_type="interval", interval_minutes=1,
                               enabled=True, next_run=past)
            db.add(s1)
            db.commit()
            out = check_due_schedules()
            assert str(s1.id) in out["dispatched"], out
            assert str(s1.id) in sent, sent
            db.refresh(s1)
            assert s1.last_status == "queued", s1.last_status
            assert s1.next_run and s1.next_run > past, s1.next_run
            # Overlap: a pending scan with the same targets blocks a
            # second due schedule (allow_overlap=False).
            db.add(Scan(scan_type="quick", targets=["192.168.1.0/24"],
                        status=ScanStatus.PENDING, stage="queued"))
            s2 = ScheduledScan(name="tick2", targets=["192.168.1.0/24"],
                               schedule_type="interval", interval_minutes=1,
                               enabled=True, next_run=past)
            db.add(s2)
            db.commit()
            out2 = check_due_schedules()
            assert str(s2.id) in out2["skipped"], out2
            db.refresh(s2)
            assert s2.last_status == "skipped_overlap", s2.last_status
        finally:
            db.close()
        # The runs endpoint must not 500 either (same JSON-comparison bug).
        r = client.get("/api/v1/schedules", headers=auth_headers)
        assert r.status_code == 200, r.text
        sid = r.json()[0]["id"]
        r = client.get(f"/api/v1/schedules/{sid}/runs", headers=auth_headers)
        assert r.status_code == 200, r.text
    finally:
        ca.celery_app.send_task = orig  # type: ignore
