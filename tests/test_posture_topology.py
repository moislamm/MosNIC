"""WS-B: posture scoring (formula, caps, proven weighting, staleness),
posture history recording, topology endpoint shape, migration 0012.
Runs ONLY this file's tests; other workstreams share the test DB.
"""
import importlib.util
import os
import shutil
import sys
from datetime import datetime, timedelta
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]

from backend.app.database import SessionLocal  # noqa: E402
from backend.app.models import Device, Port, PostureHistory, VulnerabilityFinding  # noqa: E402
from backend.app.services.posture import (  # noqa: E402
    compute_device_score, record_all_posture, score_band)


def _device(ip="192.168.1.10", hostname="host.local", last_seen=None):
    db = SessionLocal()
    try:
        d = Device(ip=ip, hostname=hostname, os_name="Linux", status="active",
                   last_seen=last_seen or datetime.utcnow())
        db.add(d)
        db.commit()
        db.refresh(d)
        return d.id
    finally:
        db.close()


def _finding(device_id, severity="high", source="nuclei", session_id=None,
             name="Test finding", template_id="test/template", reference=None):
    db = SessionLocal()
    try:
        f = VulnerabilityFinding(device_id=device_id, host="192.168.1.10",
                                 template_id=template_id, name=name,
                                 severity=severity, source=source,
                                 session_id=session_id, reference=reference)
        db.add(f)
        db.commit()
        return f.id
    finally:
        db.close()


def _port(device_id, port, service=None):
    db = SessionLocal()
    try:
        p = Port(device_id=device_id, port=port, protocol="tcp", state="open",
                 service_name=service)
        db.add(p)
        db.commit()
        return p.id
    finally:
        db.close()


def _load(db):
    return db.query(Device).first()


# --- Scorer math ---------------------------------------------------------------

def test_clean_device_scores_100_with_empty_breakdown(db):
    did = _device()
    s = SessionLocal()
    try:
        d = s.query(Device).filter(Device.id == did).first()
        r = compute_device_score(d, [], [])
        assert r["score"] == 100
        assert r["breakdown"] == []
    finally:
        s.close()


def test_severity_deductions_and_finding_cap(db):
    did = _device()
    # 4x critical = -80 raw, capped at -60.
    for i in range(4):
        _finding(did, severity="critical", template_id=f"t/crit-{i}",
                 reference="CVE-2021-1234")
    s = SessionLocal()
    try:
        d = s.query(Device).filter(Device.id == did).first()
        fs = s.query(VulnerabilityFinding).filter(
            VulnerabilityFinding.device_id == did).all()
        r = compute_device_score(d, fs, [])
        assert r["score"] == 40, r
        assert any(b["points"] == -60 and "capped" in b["reason"] for b in r["breakdown"])
    finally:
        s.close()


def test_severity_points_individually(db):
    did = _device()
    _finding(did, severity="high")
    _finding(did, severity="medium", template_id="t/med")
    _finding(did, severity="low", template_id="t/low")
    _finding(did, severity="info", template_id="t/info")
    s = SessionLocal()
    try:
        d = s.query(Device).filter(Device.id == did).first()
        fs = s.query(VulnerabilityFinding).filter(
            VulnerabilityFinding.device_id == did).all()
        r = compute_device_score(d, fs, [])
        # high -10, medium -5, low -2, info 0 -> 83
        assert r["score"] == 83, r
    finally:
        s.close()


def test_proven_metasploit_and_zap_extra_capped(db):
    did = _device()
    # 3 proven metasploit findings: severity high -10 each + proven
    # -10 each = -60, proven part capped at -20 (so -30 severity + -20).
    for i in range(3):
        _finding(did, severity="high", source="metasploit", session_id=1,
                 template_id=f"t/msf-{i}")
    # A ZAP high finding is also proven (-10 severity + -10 proven).
    _finding(did, severity="high", source="zap", template_id="t/zap-1")
    # An unproven metasploit check (no session) is NOT proven.
    _finding(did, severity="medium", source="metasploit", template_id="t/msf-check")
    s = SessionLocal()
    try:
        d = s.query(Device).filter(Device.id == did).first()
        fs = s.query(VulnerabilityFinding).filter(
            VulnerabilityFinding.device_id == did).all()
        r = compute_device_score(d, fs, [])
        # severity: 4x high -10 + medium -5 = -45; proven: 4 proven
        # findings but capped at -20 -> total -65 -> score 35.
        assert r["score"] == 35, r
        proven = [b for b in r["breakdown"] if b["reason"].startswith("proven exploit")]
        assert sum(b["points"] for b in proven) == -20
    finally:
        s.close()


def test_risky_ports_and_other_port_cap(db):
    did = _device()
    _port(did, 23, "telnet")   # -10
    _port(did, 445, "smb")     # -8
    _port(did, 161, "snmp")    # -5
    for p in (8000, 8001, 8002, 8003, 8004, 8005, 8006, 8007, 8008, 8009,
              8010, 8011, 8012):
        _port(did, p, "http-alt")  # 13 others -> -1 each, capped at -10
    s = SessionLocal()
    try:
        d = s.query(Device).filter(Device.id == did).first()
        ps = s.query(Port).filter(Port.device_id == did).all()
        r = compute_device_score(d, [], ps)
        # -10 -8 -5 -10 = -33 -> 67
        assert r["score"] == 67, r
    finally:
        s.close()


def test_default_credential_finding(db):
    did = _device()
    _finding(did, severity="high", source="nse",
             name="Default credentials in use",
             template_id="t/default-login")
    s = SessionLocal()
    try:
        d = s.query(Device).filter(Device.id == did).first()
        fs = s.query(VulnerabilityFinding).filter(
            VulnerabilityFinding.device_id == did).all()
        r = compute_device_score(d, fs, [])
        # high -10 + default-cred -15 = 75
        assert r["score"] == 75, r
        assert any(b["points"] == -15 for b in r["breakdown"])
    finally:
        s.close()


def test_stale_device_penalty(db):
    did = _device(last_seen=datetime.utcnow() - timedelta(days=40))
    s = SessionLocal()
    try:
        d = s.query(Device).filter(Device.id == did).first()
        r = compute_device_score(d, [], [])
        assert r["score"] == 95, r
        assert any("stale" in b["reason"] for b in r["breakdown"])
    finally:
        s.close()


def test_score_never_below_zero(db):
    did = _device(last_seen=datetime.utcnow() - timedelta(days=90))
    for i in range(5):
        _finding(did, severity="critical", source="metasploit", session_id=1,
                 template_id=f"t/c-{i}", name="Default credentials exposed")
    for p in range(8000, 8015):
        _port(did, p, "http-alt")
    _port(did, 23, "telnet")
    s = SessionLocal()
    try:
        d = s.query(Device).filter(Device.id == did).first()
        fs = s.query(VulnerabilityFinding).filter(
            VulnerabilityFinding.device_id == did).all()
        ps = s.query(Port).filter(Port.device_id == did).all()
        r = compute_device_score(d, fs, ps)
        # severity capped -60 + proven capped -20 + default-cred 5x -15
        # + other ports capped -10 + telnet -10 + stale -5 = way past -100
        assert r["score"] == 0, r
    finally:
        s.close()


def test_score_band():
    assert score_band(100) == "good" and score_band(80) == "good"
    assert score_band(79) == "fair" and score_band(60) == "fair"
    assert score_band(59) == "poor" and score_band(40) == "poor"
    assert score_band(39) == "critical" and score_band(0) == "critical"


# --- History recording ---------------------------------------------------------

def test_record_all_posture_writes_device_and_network_rows(db):
    good = _device(ip="192.168.1.10")
    bad = _device(ip="192.168.1.11", hostname="bad.local")
    _finding(bad, severity="critical")
    s = SessionLocal()
    try:
        out = record_all_posture(s)
        assert out is not None
        assert out["device_count"] == 2
        # mean of 100 and 80 = 90
        assert out["score"] == 90.0, out
        rows = s.query(PostureHistory).all()
        assert len(rows) == 3  # 2 devices + 1 network (NULL device_id)
        net = [r for r in rows if r.device_id is None]
        assert len(net) == 1 and net[0].score == 90
        dev_rows = {str(r.device_id): r.score for r in rows if r.device_id}
        assert dev_rows[str(good)] == 100 and dev_rows[str(bad)] == 80
    finally:
        s.close()


# --- API -----------------------------------------------------------------------

def test_posture_endpoints(client, auth_headers, db):
    did = _device()
    _finding(did, severity="high")
    _port(did, 22, "ssh")
    r = client.get("/api/v1/posture", headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["score"] == 89.0  # high -10, ssh -1 (other port)
    assert body["device_count"] == 1
    assert body["devices"][0]["score"] == 89
    assert "mean of device scores" in body["note"]
    assert body["history"] == []  # nothing recorded yet (no scan ran)

    r = client.get(f"/api/v1/devices/{did}/posture", headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["score"] == 89
    assert any(b["points"] == -10 for b in body["breakdown"])
    assert any("How is this scored" in body["note"] for _ in [0])

    r = client.get("/api/v1/devices/00000000-0000-0000-0000-000000000000/posture",
                   headers=auth_headers)
    assert r.status_code == 404


def test_posture_requires_auth(client, db):
    assert client.get("/api/v1/posture").status_code == 401
    assert client.get("/api/v1/topology").status_code == 401


def test_topology_endpoint_shape(client, auth_headers, db):
    a = _device(ip="192.168.1.10", hostname="a.local")
    b = _device(ip="192.168.1.11", hostname="b.local")
    c = _device(ip="192.168.2.10", hostname="c.local")
    _port(a, 22, "ssh")
    _port(b, 22, "ssh")
    _port(c, 80, "http")
    r = client.get("/api/v1/topology", headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert {n["ip"] for n in body["nodes"]} == {
        "192.168.1.10", "192.168.1.11", "192.168.2.10"}
    node = {n["ip"]: n for n in body["nodes"]}
    assert node["192.168.1.10"]["open_ports"] == 1
    assert node["192.168.1.10"]["score"] == 99  # one other open port -1
    assert node["192.168.1.10"]["subnet"] == "192.168.1.0/24"
    # Honest edges only: same-subnet + shared ssh:22 between .10/.11.
    edges = body["edges"]
    kinds = {(e["kind"], e["label"]) for e in edges}
    assert ("subnet", "same subnet 192.168.1.0/24") in kinds
    assert ("service", "shares ssh:22/tcp") in kinds
    # .2.10 shares nothing and is in another /24: no edge touches it.
    assert all(str(c) not in (e["from"], e["to"]) for e in edges)
    assert "not inferred" in body["edge_meaning"]


def test_topology_empty_state(client, auth_headers, db):
    r = client.get("/api/v1/topology", headers=auth_headers)
    assert r.status_code == 200
    body = r.json()
    assert body["display"]["totals"]["devices"] == 0
    assert body["display"]["facets"]["vendor"]["values"] == []
    assert {k: body[k] for k in ("nodes", "edges", "edge_meaning")} == {"nodes": [], "edges": [],
                        # A9 (Alembic 0022): neighbour edges added —
                        # 'neighbour (CDP/LLDP)' links devices whose
                        # neighbour tables name each other (read over SNMP).
                        "edge_meaning": "Edges are real, not inferred: 'same subnet' links "
                                        "devices in the same /24; 'shares <service>:<port>' links "
                                        "devices with the same service open on the same port; "
                                        "'neighbour (CDP/LLDP)' links devices whose neighbour "
                                        "tables name each other (read over SNMP — see seed "
                                        "discovery). Devices with neither appear unlinked."}


def test_delete_device_with_posture_history(client, auth_headers, db):
    """Deleting a device that has recorded posture scores must not 500:
    the PostureHistory rows are unlinked (device_id NULL), not left
    blocking the delete (found live 2026-11-28 — test-device cleanup
    500'd until PostureHistory was added to _unlink_device_rows)."""
    did = _device(ip="192.168.1.99")
    s = SessionLocal()
    try:
        s.add(PostureHistory(device_id=did, score=90))
        s.commit()
    finally:
        s.close()
    r = client.delete(f"/api/v1/devices/{did}", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert client.get(f"/api/v1/devices/{did}", headers=auth_headers).status_code == 404
    s = SessionLocal()
    try:
        rows = s.query(PostureHistory).filter(PostureHistory.score == 90).all()
        assert rows and all(row.device_id is None for row in rows)
    finally:
        s.close()


# --- Migration 0012 ------------------------------------------------------------

def _load_migration_0012():
    spec = importlib.util.spec_from_file_location(
        "m0012_posture", str(ROOT / "backend/alembic/versions/0012_posture_history.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_migration_0012_creates_table_on_sqlite():
    """Execute the real 0012 upgrade()/downgrade() against SQLite."""
    from sqlalchemy import create_engine, inspect, text
    from alembic.runtime.migration import MigrationContext
    from alembic.operations import Operations

    mod = _load_migration_0012()
    assert mod.revision == "0012"
    eng = create_engine("sqlite://")
    with eng.begin() as conn:
        conn.execute(text("CREATE TABLE devices (id CHAR(32) PRIMARY KEY)"))
        ctx = MigrationContext.configure(conn)
        with ctx.begin_transaction():
            with Operations.context(ctx):
                mod.upgrade()
        insp = inspect(eng)
        assert "posture_history" in insp.get_table_names()
        cols = {c["name"] for c in insp.get_columns("posture_history")}
        assert cols == {"id", "device_id", "score", "computed_at", "breakdown"}, cols
        with ctx.begin_transaction():
            with Operations.context(ctx):
                mod.downgrade()
        insp = inspect(eng)
        assert "posture_history" not in insp.get_table_names()
