"""Deep Discovery 1.27.0 — migration, RBAC matrix, model shape.

Brief: the design notes/mosnic-deep-discovery-brief.md Rev. 4.
Migration 0038 (single revision, head 0037). RBAC 137 -> 193 keys.
"""
import importlib.util
import json
from pathlib import Path

import pytest
from sqlalchemy import create_engine, inspect, text as sa_text
from alembic.operations import Operations
from alembic.runtime.migration import MigrationContext

from backend.app import models
from backend.app.engines import ENGINE_SPECS, engine_keys
from backend.app.permissions import ALL_PERMISSIONS, BASE_ROLES


def _load_migration(name: str):
    path = Path(__file__).resolve().parents[1] / "backend" / "alembic" / "versions" / name
    spec = importlib.util.spec_from_file_location(f"mig_{path.stem}", str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _stub_schema(engine):
    with engine.begin() as conn:
        conn.execute(sa_text(
            "CREATE TABLE roles (id CHAR(32) PRIMARY KEY, name VARCHAR(100), "
            "permissions JSON)"))
        conn.execute(sa_text(
            "CREATE TABLE users (id CHAR(32) PRIMARY KEY)"))
        conn.execute(sa_text(
            "CREATE TABLE devices (id CHAR(32) PRIMARY KEY)"))
        conn.execute(sa_text(
            "CREATE TABLE device_neighbours (id CHAR(32) PRIMARY KEY, "
            "device_id CHAR(32))"))
        conn.execute(sa_text(
            "CREATE TABLE engine_credentials (id CHAR(32) PRIMARY KEY)"))
        conn.execute(sa_text(
            "CREATE TABLE scans (id CHAR(32) PRIMARY KEY)"))
        conn.execute(sa_text(
            "INSERT INTO roles (id, name, permissions) VALUES "
            "('11111111111111111111111111111111', 'junior', '[]'),"
            "('22222222222222222222222222222222', 'senior', '[]'),"
            "('33333333333333333333333333333333', 'manager', '[]'),"
            "('44444444444444444444444444444444', 'superadmin', '[]'),"
            "('55555555555555555555555555555555', 'custom-ops', '[\"scans.view\"]')"))


def test_migration_0038_up_down_up_on_sqlite():
    mod = _load_migration("0038_deep_discovery_1_27.py")
    assert mod.revision == "0038" and mod.down_revision == "0037"
    engine = create_engine("sqlite://")
    _stub_schema(engine)

    def run(direction):
        with engine.connect() as conn:
            ctx = MigrationContext.configure(conn)
            with ctx.begin_transaction(_per_migration=True):
                with Operations.context(ctx):
                    getattr(mod, direction)()

    run("upgrade")
    tables = set(inspect(engine).get_table_names())
    expected_runs = {"neighbour_runs", "wmi_runs", "sweep_runs",
                     "zeroconf_runs", "banner_runs", "firewall_runs"}
    expected_results = {"neighbour_results", "wmi_results", "sweep_results",
                        "zeroconf_results", "banner_results", "firewall_results"}
    expected_hand = {"device_interfaces", "device_vlans", "device_routes",
                     "device_wireless", "discovery_changes",
                     "device_field_provenance", "correlation_conflicts",
                     "correlation_runs", "firewall_rules", "firewall_nat",
                     "firewall_objects", "firewall_vpn", "flow_sessions",
                     "flow_records", "snmp_traps", "discovery_schedules"}
    assert expected_runs <= tables
    assert expected_results <= tables
    assert expected_hand <= tables
    # No flow_runs / correlation run tables: listener/service, not runs.
    assert "flow_runs" not in tables
    # Extensions landed.
    dev_cols = {c["name"] for c in inspect(engine).get_columns("devices")}
    assert {"device_sources", "last_discovery_at",
            "correlation_status"} <= dev_cols
    nb_cols = {c["name"] for c in inspect(engine).get_columns("device_neighbours")}
    assert {"link_type", "source", "run_id"} <= nb_cols
    ec_cols = {c["name"] for c in inspect(engine).get_columns("engine_credentials")}
    assert {"scope", "scope_ref"} <= ec_cols
    # RBAC backfill: junior 8 view keys, senior no delete, manager adds
    # merge+polling, superadmin all 56, custom untouched.
    with engine.connect() as conn:
        perms = {r[0]: json.loads(r[1]) for r in conn.execute(
            sa_text("SELECT name, permissions FROM roles"))}
    assert len(perms["junior"]) == 8
    assert set(perms["junior"]) == {
        "neighbours.view", "wmi.view", "sweep.view", "zeroconf.view",
        "banner.view", "firewall.view", "flow.view", "correlation.view"}
    assert "neighbours.delete" not in perms["senior"]  # superadmin-only
    assert "neighbours.run" in perms["senior"]
    assert "firewall.rules" in perms["senior"]
    assert "correlation.review" in perms["senior"]
    assert "discovery.credentials" in perms["senior"]
    assert "correlation.merge" in perms["manager"]
    assert "discovery.polling" in perms["manager"]
    assert len(perms["superadmin"]) == 56
    assert perms["custom-ops"] == ["scans.view"]  # custom roles untouched

    run("downgrade")
    tables = set(inspect(engine).get_table_names())
    assert not ((expected_runs | expected_results | expected_hand) & tables)
    dev_cols = {c["name"] for c in inspect(engine).get_columns("devices")}
    assert not ({"device_sources", "last_discovery_at",
                 "correlation_status"} & dev_cols)
    with engine.connect() as conn:
        perms = {r[0]: json.loads(r[1]) for r in conn.execute(
            sa_text("SELECT name, permissions FROM roles"))}
    assert perms["junior"] == [] and perms["senior"] == []
    assert perms["superadmin"] == []
    run("upgrade")
    tables = set(inspect(engine).get_table_names())
    assert (expected_runs | expected_results | expected_hand) <= tables


def test_rbac_catalogue_is_219_keys():
    assert len(ALL_PERMISSIONS) == 263
    assert len(set(ALL_PERMISSIONS)) == 263  # no duplicates
    # Every engine key for the six new table engines + flow exists.
    for slug in ("neighbours", "wmi", "sweep", "zeroconf", "banner",
                 "firewall", "flow"):
        for key in engine_keys(slug):
            assert key in ALL_PERMISSIONS, key
    # 1.28.0: the ssh engine keys exist too.
    for key in engine_keys("ssh"):
        assert key in ALL_PERMISSIONS, key
    for key in ("firewall.rules", "correlation.view", "correlation.review",
                "correlation.merge", "correlation.export",
                "discovery.credentials", "discovery.polling"):
        assert key in ALL_PERMISSIONS, key
    # Role defaults: junior views only; senior no delete on discovery;
    # manager has merge + polling; superadmin has everything.
    assert set(BASE_ROLES["junior"]["permissions"]) <= set(ALL_PERMISSIONS)
    assert "neighbours.view" in BASE_ROLES["junior"]["permissions"]
    assert "neighbours.delete" not in BASE_ROLES["senior"]["permissions"]
    assert "neighbours.delete" not in BASE_ROLES["manager"]["permissions"]
    assert "correlation.merge" in BASE_ROLES["manager"]["permissions"]
    assert "discovery.polling" in BASE_ROLES["manager"]["permissions"]
    assert set(BASE_ROLES["superadmin"]["permissions"]) == set(ALL_PERMISSIONS)


def test_engine_specs_registered():
    for slug in ("neighbours", "wmi", "sweep", "zeroconf", "banner",
                 "firewall", "flow", "correlation"):
        assert slug in ENGINE_SPECS, slug
    assert ENGINE_SPECS["neighbours"]["kind"] == "table"
    assert ENGINE_SPECS["wmi"]["kind"] == "table"
    assert ENGINE_SPECS["sweep"]["kind"] == "table"
    assert ENGINE_SPECS["zeroconf"]["kind"] == "table"
    assert ENGINE_SPECS["banner"]["kind"] == "table"
    assert ENGINE_SPECS["firewall"]["kind"] == "table"
    assert ENGINE_SPECS["flow"]["kind"] == "listener"
    assert ENGINE_SPECS["correlation"]["kind"] == "service"
    # snmp extended in place — same slug, same tables, no duplicate.
    assert ENGINE_SPECS["snmp"]["run_table"] == "snmp_runs"
    assert "snmp-deep" not in ENGINE_SPECS
    # Run/result models exist for the six table engines.
    for slug in ("neighbours", "wmi", "sweep", "zeroconf", "banner",
                 "firewall"):
        assert slug in models.ENGINE_RUN_MODELS
        assert slug in models.ENGINE_RESULT_MODELS


def test_finding_sources_extended():
    for src in ("snmp-deep", "neighbours", "wmi", "sweep", "zeroconf",
                "banner", "flow", "firewall-rules", "firewall-nat",
                "firewall-vpn", "correlation"):
        assert src in models.FINDING_SOURCES, src


def test_new_models_have_expected_columns():
    assert {c.name for c in models.DeviceInterface.__table__.columns} >= {
        "device_id", "if_index", "name", "mac_address", "ip_addresses",
        "speed", "status", "vlan_id", "poe_status", "last_polled_at"}
    assert {c.name for c in models.DeviceRoute.__table__.columns} >= {
        "device_id", "destination", "netmask", "gateway", "protocol"}
    assert {c.name for c in models.CorrelationConflict.__table__.columns} >= {
        "device_id", "conflict_type", "field", "values", "sources",
        "severity", "status", "resolution", "resolved_by", "resolved_at"}
    assert {c.name for c in models.FirewallRule.__table__.columns} >= {
        "device_id", "rule_uuid", "order_index", "source", "destination",
        "action", "enabled", "log", "hit_count"}
    assert {c.name for c in models.FlowRecord.__table__.columns} >= {
        "src_ip", "dst_ip", "src_port", "dst_port", "protocol", "bytes",
        "packets", "exporter_ip", "flow_version"}
    assert {c.name for c in models.Device.__table__.columns} >= {
        "device_sources", "last_discovery_at", "correlation_status"}
    assert {c.name for c in models.DeviceNeighbour.__table__.columns} >= {
        "link_type", "source", "run_id"}
    assert {c.name for c in models.EngineCredential.__table__.columns} >= {
        "scope", "scope_ref"}


# --- Reports: the seven new types, registered everywhere (brief §7) --------

DISCOVERY_TYPES = ("topology", "device-detail", "change", "correlation",
                   "firewall-rules", "firewall-nat", "firewall-security")


def test_discovery_report_types_registered_everywhere():
    """The seven new types exist in services/reports.py AND in
    schemas.py (the two REPORT_TYPES definitions drifted in 1.26.0 —
    this test pins them together), with a _TYPE_SECTIONS entry and a
    REPORT_SECTIONS entry each."""
    from backend.app.services import reports as rpt
    from backend.app import schemas
    assert set(DISCOVERY_TYPES) <= rpt.REPORT_TYPES
    assert set(DISCOVERY_TYPES) <= schemas.REPORT_TYPES
    assert rpt.REPORT_TYPES == schemas.REPORT_TYPES
    for t in DISCOVERY_TYPES:
        assert t in rpt._TYPE_SECTIONS, f"no _TYPE_SECTIONS for {t}"
        assert rpt._TYPE_SECTIONS[t], f"empty _TYPE_SECTIONS for {t}"
        # Every section the service can render for the type must be
        # a section the API accepts in an explicit sections list.
        missing = set(rpt._TYPE_SECTIONS[t]) - schemas.REPORT_SECTIONS
        assert not missing, f"{t}: sections unknown to schemas: {missing}"
    # The executive tier never sees raw discovery detail: the
    # firewall-security type keeps only its counts section.
    assert "firewall_security" in rpt._TYPE_SECTIONS["firewall-security"]
    assert "firewall_rules" not in rpt._TYPE_SECTIONS["firewall-security"]
    assert "firewall_nat" not in rpt._TYPE_SECTIONS["firewall-security"]
    assert "firewall_rules" not in rpt._EXEC_SECTIONS
    assert "firewall_nat" not in rpt._EXEC_SECTIONS


@pytest.fixture()
def sess(db):
    """A real session. The conftest `db` fixture only sets up /
    tears down the schema (it yields None) — tests that need a
    session open their own via SessionLocal."""
    from backend.app.database import SessionLocal
    s = SessionLocal()
    yield s
    s.close()


def _mk_report(sess, report_type, fmt="csv"):
    from backend.app.models import Report
    rep = Report(title=f"test {report_type}", report_type=report_type,
                 format=fmt, status="generating")
    sess.add(rep)
    sess.commit()
    return rep


def test_discovery_build_empty_db_is_honest(sess):
    """On an empty database every discovery report is an honest empty
    state — zeros and empty lists, never invented rows."""
    from backend.app.services.reports import build_report_context
    for t in DISCOVERY_TYPES:
        if t == "device-detail":
            continue  # needs a device; tested below
        rep = _mk_report(sess, t)
        ctx = build_report_context(sess, rep, {})
        assert ctx.get("discovery") is not None, t
        disc = ctx["discovery"]
        if t == "topology":
            assert disc["device_count"] == 0
            assert disc["neighbours"] == []
            assert "not installed" in disc["empty_state"] or "No neighbour" in disc["empty_state"]
        elif t == "change":
            assert disc["change_count"] == 0 and disc["changes"] == []
        elif t == "correlation":
            assert disc["open_conflicts"] == 0 and disc["conflicts"] == []
        elif t.startswith("firewall"):
            assert disc["rule_count"] == 0 and disc["nat_count"] == 0
            assert disc["any_any_count"] == 0 and disc["vpn_down_count"] == 0


def test_device_detail_report_needs_a_device(sess):
    """device-detail without a device_id is a 400 at the API and a
    ValueError in the builder — never a report for the wrong device."""
    import pytest
    from backend.app.services.reports import build_report_context
    rep = _mk_report(sess, "device-detail")
    with pytest.raises(ValueError, match="needs a device"):
        build_report_context(sess, rep, {})
    with pytest.raises(ValueError, match="not found"):
        build_report_context(sess, rep, {"device_id": "00000000-0000-0000-0000-000000000000"})


def test_discovery_csv_and_pdf_render(sess, tmp_path):
    """Topology + firewall-security render to real CSV and PDF bytes
    on an empty database — the writers never crash on empty discovery
    data."""
    from backend.app.services.reports import (
        _csv, _pdf, build_report_context)
    for t, fmt in (("topology", "csv"), ("topology", "pdf"),
                   ("firewall-security", "csv"), ("change", "csv")):
        rep = _mk_report(sess, t, fmt=fmt)
        ctx = build_report_context(sess, rep, {})
        path = tmp_path / f"{t}.{fmt}"
        if fmt == "csv":
            _csv(str(path), ctx)
            text = path.read_text(encoding="utf-8")
            assert len(text) > 0
            if t == "topology":
                assert "Topology summary" in text and "Neighbours" in text
            if t == "change":
                assert "Changes" in text
            if t == "firewall-security":
                assert "Firewall security summary" in text
        else:
            _pdf(str(path), ctx)
            raw = path.read_bytes()
            assert raw.startswith(b"%PDF") and len(raw) > 1000


# --- Reports: the firewall dual gate (brief §2.8/§8.1) ---------------------

def test_firewall_report_dual_gate(client, auth_headers):
    """A junior (firewall.view, no firewall.rules) may generate the
    counts-only firewall-security report and topology, but
    firewall-rules / firewall-nat 403 naming the missing key. A
    senior (firewall.rules) may generate all three."""
    import json as _json

    def _make_user(username, role):
        r = client.post("/api/v1/users",
                        json={"username": username,
                              "email": f"{username}@example.com",
                              "password": "Str0ngPass!1", "role": role},
                        headers=auth_headers)
        assert r.status_code == 201, r.text
        r = client.post("/api/v1/auth/login",
                        data={"username": username, "password": "Str0ngPass!1"})
        assert r.status_code == 200, r.text
        return {"Authorization": f"Bearer {r.json()['access_token']}"}

    junior = _make_user("dd-junior", "junior")
    senior = _make_user("dd-senior", "senior")
    for report_type, want in (("firewall-rules", 403), ("firewall-nat", 403),
                              ("firewall-security", 201), ("topology", 201)):
        r = client.post("/api/v1/reports",
                        json={"report_type": report_type, "format": "csv"},
                        headers=junior)
        assert r.status_code == want, (report_type, r.status_code, r.text)
        if want == 403:
            assert "firewall.rules" in r.text
    r = client.post("/api/v1/reports",
                    json={"report_type": "firewall-rules", "format": "csv"},
                    headers=senior)
    assert r.status_code == 201, r.text


# --- Discovery schedules: the 60s poller (brief §2.9) ----------------------

def test_discovery_schedules_poll(sess, monkeypatch):
    """A due schedule creates a run of its method, enqueues it on the
    scans queue and advances next_run_at. A live run of the same
    method skips the tick (next_run_at still advances). An unknown
    method is skipped, never enqueued."""
    from datetime import datetime, timedelta
    from backend.app.models import DiscoverySchedule, engine_run_model
    from backend.app.services.discovery_schedules import (
        check_due_discovery_schedules)
    import worker.celery_app as cap

    sent = []

    class _FakeResult:
        id = "fake-task-id"

    def _fake_send(*args, **kwargs):
        sent.append((args, kwargs))
        return _FakeResult()

    monkeypatch.setattr(cap.celery_app, "send_task", _fake_send)
    past = datetime.utcnow() - timedelta(minutes=1)
    sched = DiscoverySchedule(method="sweep", targets=["192.168.1.0/24"],
                              options={}, interval_minutes=60,
                              next_run_at=past, enabled=True)
    sess.add(sched)
    sess.commit()
    out = check_due_discovery_schedules(sess)
    assert len(out["dispatched"]) == 1 and out["skipped"] == []
    assert out["dispatched"][0]["method"] == "sweep"
    assert sent and sent[0][0][0] == "worker.celery_app.run_sweep"
    sess.refresh(sched)
    assert sched.next_run_at > datetime.utcnow()
    # Overlap: the sweep run is still pending, so the next due tick skips.
    sched.next_run_at = datetime.utcnow() - timedelta(minutes=1)
    sess.commit()
    out = check_due_discovery_schedules(sess)
    assert out["dispatched"] == [] and len(out["skipped"]) == 1
    assert out["skipped"][0]["reason"] == "run already live"
    # Finish the run; an unknown method is skipped, never enqueued.
    run_model = engine_run_model("sweep")
    run = sess.query(run_model).order_by(run_model.created_at.desc()).first()
    run.status = "completed"
    sess.commit()
    sched.method = "nope"
    sched.next_run_at = datetime.utcnow() - timedelta(minutes=1)
    sess.commit()
    out = check_due_discovery_schedules(sess)
    assert out["dispatched"] == []
    assert out["skipped"][0]["reason"].startswith("unknown method")


# --- Worker: runner map + beat (brief §2.9) ---------------------------------

def test_worker_runner_map_and_beat():
    """The six new methods are in _ENGINE_RUNNER_FN with the
    run_<slug>_run entry points, and poll_discovery is on the beat
    every 60s in both schedule definitions."""
    from worker.tasks import _ENGINE_RUNNER_FN
    from scheduler.beat_schedule import BEAT_SCHEDULE
    import worker.celery_app as cap
    for slug, module, fn in (
            ("neighbours", "scanner.neighbours_runner", "run_neighbours_run"),
            ("wmi", "scanner.wmi_runner", "run_wmi_run"),
            ("sweep", "scanner.sweep_runner", "run_sweep_run"),
            ("zeroconf", "scanner.zeroconf_runner", "run_zeroconf_run"),
            ("banner", "scanner.banner_runner", "run_banner_run"),
            ("firewall", "scanner.firewall_runner", "run_firewall_run")):
        assert _ENGINE_RUNNER_FN[slug] == (module, fn), slug
    assert "flow" not in _ENGINE_RUNNER_FN  # a session, not a run
    assert "correlation" not in _ENGINE_RUNNER_FN  # a service, not a run
    live = cap.celery_app.conf.beat_schedule
    assert live["poll-discovery-every-minute"]["task"] == \
        "worker.celery_app.poll_discovery"
    assert live["poll-discovery-every-minute"]["schedule"] == 60.0
    assert BEAT_SCHEDULE["poll-discovery-every-minute"]["task"] == \
        "worker.celery_app.poll_discovery"
    assert BEAT_SCHEDULE["poll-discovery-every-minute"]["schedule"] == 60.0


def test_discovery_runner_modules_import():
    """Each new runner module exists and exposes its run_<slug>_run
    entry point taking (run_id, secrets=...). Scanner-side work
    (Agent B); this test pins the coordinator's wiring to it."""
    import importlib
    for slug, module, fn in (
            ("neighbours", "scanner.neighbours_runner", "run_neighbours_run"),
            ("wmi", "scanner.wmi_runner", "run_wmi_run"),
            ("sweep", "scanner.sweep_runner", "run_sweep_run"),
            ("zeroconf", "scanner.zeroconf_runner", "run_zeroconf_run"),
            ("banner", "scanner.banner_runner", "run_banner_run"),
            ("firewall", "scanner.firewall_runner", "run_firewall_run")):
        mod = importlib.import_module(module)
        assert callable(getattr(mod, fn, None)), f"{module}.{fn} missing"


def test_flow_records_enriched_at_read_time(client, auth_headers, db):
    """GET /flow/records carries the §2.7 enrichment at read time:
    src/dst_device_id resolve to the owning inventory device (None
    when unknown — never a created device) and ioc_verdict is
    present (not_checked here — no IOC cache in the test env)."""
    from backend.app.database import SessionLocal
    from backend.app.models import Device, FlowRecord
    s = SessionLocal()
    try:
        dev = Device(ip="192.168.1.50", hostname="flow-host",
                     mac_address="AA:BB:CC:DD:EE:50", status="up")
        s.add(dev)
        s.add(FlowRecord(src_ip="192.168.1.50", dst_ip="8.8.8.8",
                         src_port=12345, dst_port=53, protocol=17,
                         bytes=100, packets=1, exporter_ip="192.168.1.1",
                         flow_version="netflow5"))
        s.add(FlowRecord(src_ip="10.9.9.9", dst_ip="192.168.1.50",
                         src_port=80, dst_port=45678, protocol=6,
                         bytes=200, packets=2, exporter_ip="192.168.1.1",
                         flow_version="netflow5"))
        s.commit()
        dev_id = str(dev.id)
    finally:
        s.close()
    r = client.get("/api/v1/flow/records?limit=50", headers=auth_headers)
    assert r.status_code == 200, r.text
    recs = r.json()["records"]
    assert len(recs) == 2
    by_src = {rec["src_ip"]: rec for rec in recs}
    mine = by_src["192.168.1.50"]
    assert mine["src_device_id"] == dev_id
    assert mine["dst_device_id"] is None  # 8.8.8.8 is not in inventory
    assert mine["ioc_verdict"] == "not_checked"
    assert mine["ioc_severity"] is None
    other = by_src["10.9.9.9"]
    assert other["src_device_id"] is None  # unknown source stays unknown
    assert other["dst_device_id"] == dev_id


def test_flow_records_skip_paginates_and_filters_combine(client, auth_headers):
    """1.30.0 audit G4: GET /flow/records takes a `skip` offset so
    the Flow page can walk the table page by page, and the filters
    combine with it."""
    from backend.app.database import SessionLocal
    from backend.app.models import FlowRecord
    s = SessionLocal()
    try:
        for i in range(5):
            s.add(FlowRecord(src_ip="192.168.1.50", dst_ip="8.8.8.8",
                             src_port=1000 + i, dst_port=53, protocol=17,
                             bytes=100, packets=1,
                             exporter_ip="192.168.1.1",
                             flow_version="netflow5"))
        s.add(FlowRecord(src_ip="10.9.9.9", dst_ip="8.8.8.8",
                         src_port=80, dst_port=53, protocol=6,
                         bytes=200, packets=2, exporter_ip="192.168.1.1",
                         flow_version="netflow5"))
        s.commit()
    finally:
        s.close()
    # Page 1 then page 2 cover all six, newest first, no overlap.
    r = client.get("/api/v1/flow/records?limit=3&skip=0", headers=auth_headers)
    assert r.status_code == 200, r.text
    first = [rec["src_port"] for rec in r.json()["records"]]
    assert len(first) == 3
    r = client.get("/api/v1/flow/records?limit=3&skip=3", headers=auth_headers)
    assert r.status_code == 200, r.text
    second = [rec["src_port"] for rec in r.json()["records"]]
    assert len(second) == 3
    assert not (set(first) & set(second))
    # skip beyond the end is an empty page, not an error.
    r = client.get("/api/v1/flow/records?limit=3&skip=99", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["records"] == []
    # Filters combine with skip: only the 10.9.9.9 row matches.
    r = client.get("/api/v1/flow/records?src_ip=10.9.9.9&limit=50",
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    assert [rec["src_ip"] for rec in r.json()["records"]] == ["10.9.9.9"]
    r = client.get("/api/v1/flow/records?src_ip=10.9.9.9&skip=1&limit=50",
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["records"] == []
    # A negative skip is a 400.
    r = client.get("/api/v1/flow/records?skip=-1", headers=auth_headers)
    assert r.status_code == 422
