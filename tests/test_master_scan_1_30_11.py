"""Master Scan backend (1.30.11, migration 0048) — §12 local suite.

Plan validation (bad mode, disabled engine, missing permission
naming the key, both fast scanners, empty engine list, unwired
rules, SNMP secrets in the plan), rule evaluation against fake
stage rows (each §4 rule fires / doesn't fire with the right data),
poller state machine (stage completes → next starts; stage fails →
dependents skipped; task gone → stage failed), funnel builder
(counts reconcile with stage result_counts), RBAC matrix via the
API (junior view-only, senior run, bulk delete superadmin-only),
the master report endpoint, and migration 0048 up/down/up on
SQLite (the test_migration_0047_1_30_6.py pattern).

Stage execution is faked the same way test_engines_1_10.py fakes
it: engine run rows + result rows are inserted directly, Scan
rows carry fake masscan_output JSON, Port rows stand in for Nmap
output. No binary is ever run and no task is ever enqueued for
real (enqueue fails silently without a broker).
"""
from __future__ import annotations

import importlib.util
import json
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from fastapi import HTTPException
from sqlalchemy import create_engine, text as sa_text
from alembic.operations import Operations
from alembic.runtime.migration import MigrationContext

from backend.app.database import SessionLocal
from backend.app.models import (
    Device, MasterRun, MasterStage, Port, Scan, ScanStatus, User,
    engine_result_model, engine_run_model,
)
from backend.app.services.master_scan import (
    apply_rule_actions, build_master_funnel, cancel_master_run,
    create_master_run, evaluate_rules, master_scan_defaults,
    poll_master_run, stages_of, validate_plan,
)

ROOT = Path(__file__).resolve().parents[1]
TARGET_IP = "192.168.1.10"


# --- helpers ---------------------------------------------------------------

def _login(client, username: str, password: str = "Str0ngPass!"):
    r = client.post("/api/v1/auth/login",
                    data={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _make_user_headers(client, auth_headers, username: str, role: str):
    r = client.post("/api/v1/users", json={
        "username": username, "email": f"{username}@example.com",
        "password": "Str0ngPass!", "role": role}, headers=auth_headers)
    assert r.status_code == 201, r.text
    return _login(client, username)


def _enable(client, auth_headers, settings: dict):
    r = client.put("/api/v1/settings", json=settings, headers=auth_headers)
    assert r.status_code == 200, r.text
    return r


def _user(db, username: str) -> User:
    """Load a user bound to the caller's session — has_permission
    lazy-loads user.role, so a detached instance fails."""
    return db.query(User).filter(User.username == username).first()


def _plan(db, *, targets=None, engines=None, mode="smart",
          handoffs=None, engine_options=None, fast_scanner="masscan"):
    """A frozen plan dict (the validate_plan shape) without going
    through the API — used by the rule/poller tests, where the
    targets are domains no DNS lookup should ever touch."""
    defaults = master_scan_defaults(db)
    plan = {
        "mode": mode,
        "targets": targets or [TARGET_IP],
        "engines": engines or ["masscan", "nmap"],
        "fast_scanner": fast_scanner,
        "handoffs": {**defaults["handoffs"], **(handoffs or {})},
        "engine_options": engine_options or {},
        "parallel_groups": [],
        "max_parallel": 3,
        "timeout_hours": 12,
    }
    return plan


def _make_run(db, user, plan, *, name="test master"):
    return create_master_run(db, plan, user, name=name)


def _fake_engine_run(db, slug: str, target: str, *, status="completed",
                     hosts=0, ips=0, results=0):
    model = engine_run_model(slug)
    row = model(target=target, status=status, hosts_found=hosts,
                ips_found=ips, results_count=results)
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def _add_result(db, slug: str, run_id, kind: str, value: str, extra=None):
    model = engine_result_model(slug)
    row = model(run_id=run_id, kind=kind, value=value,
                source=slug, extra=extra or {})
    db.add(row)
    db.commit()
    return row


def _set_stage(db, stage: MasterStage, *, status: str, run_id=None,
               scan_id=None, result_counts=None, error=None):
    stage.status = status
    if run_id is not None:
        stage.run_id = run_id
    if scan_id is not None:
        stage.scan_id = scan_id
    if result_counts is not None:
        stage.result_counts = result_counts
    if error is not None:
        stage.error = error
    db.commit()
    db.refresh(stage)
    return stage


def _fake_scan(db, *, targets=None, status=ScanStatus.PENDING,
               masscan_output=None, hosts=0, ports=0):
    scan = Scan(scan_type="service", targets=targets or [TARGET_IP],
                status=status, hosts_discovered=hosts, ports_found=ports,
                masscan_output=masscan_output)
    db.add(scan)
    db.commit()
    db.refresh(scan)
    return scan


def _complete_scan(db, scan, *, hosts=1, ports=0):
    scan.status = ScanStatus.COMPLETED
    scan.hosts_discovered = hosts
    scan.ports_found = ports
    db.commit()
    return scan


def _fail_scan(db, scan):
    scan.status = ScanStatus.FAILED
    scan.error = "fake failure"
    db.commit()
    return scan


# --- plan validation (§3.8) ------------------------------------------------

def test_plan_bad_mode_400s(client, auth_headers):
    _enable(client, auth_headers, {"masterscan_enabled": True,
                                   "masscan_enabled": True})
    db = SessionLocal()
    admin = _user(db, "admin")
    try:
        with pytest.raises(HTTPException) as ei:
            validate_plan(db, {"targets": [TARGET_IP],
                               "engines": ["masscan"], "mode": "turbo"},
                          admin)
        assert ei.value.status_code == 400
        assert "mode must be one of" in ei.value.detail
    finally:
        db.close()


def test_plan_empty_engines_400s(client, auth_headers):
    _enable(client, auth_headers, {"masterscan_enabled": True})
    db = SessionLocal()
    admin = _user(db, "admin")
    try:
        with pytest.raises(HTTPException) as ei:
            validate_plan(db, {"targets": [TARGET_IP], "engines": []}, admin)
        assert ei.value.status_code == 400
        assert "at least one engine" in ei.value.detail
    finally:
        db.close()


def test_plan_both_fast_scanners_400s(client, auth_headers):
    _enable(client, auth_headers, {"masterscan_enabled": True})
    db = SessionLocal()
    admin = _user(db, "admin")
    try:
        with pytest.raises(HTTPException) as ei:
            validate_plan(db, {"targets": [TARGET_IP],
                               "engines": ["masscan", "zmap"]}, admin)
        assert ei.value.status_code == 400
        assert "one fast scanner" in ei.value.detail
    finally:
        db.close()


def test_plan_unknown_engine_400s(client, auth_headers):
    _enable(client, auth_headers, {"masterscan_enabled": True})
    db = SessionLocal()
    admin = _user(db, "admin")
    try:
        with pytest.raises(HTTPException) as ei:
            validate_plan(db, {"targets": [TARGET_IP],
                               "engines": ["prowler"]}, admin)
        assert ei.value.status_code == 400
        assert "unknown master-scan engine" in ei.value.detail
    finally:
        db.close()


def test_plan_disabled_engine_403s(client, auth_headers):
    # masscan is OFF by default (ENGINE_SETTINGS) — the plan is
    # refused naming the engine, not the permission.
    _enable(client, auth_headers, {"masterscan_enabled": True})
    db = SessionLocal()
    admin = _user(db, "admin")
    try:
        with pytest.raises(HTTPException) as ei:
            validate_plan(db, {"targets": [TARGET_IP],
                               "engines": ["masscan"]}, admin)
        assert ei.value.status_code == 403
        assert "masscan is disabled" in ei.value.detail
    finally:
        db.close()


def test_plan_missing_permission_names_the_key(client, auth_headers):
    _enable(client, auth_headers, {"masterscan_enabled": True,
                                   "masscan_enabled": True})
    junior_h = _make_user_headers(client, auth_headers, "ms-junior", "junior")
    db = SessionLocal()
    junior = _user(db, "ms-junior")
    try:
        with pytest.raises(HTTPException) as ei:
            validate_plan(db, {"targets": [TARGET_IP],
                               "engines": ["masscan"]}, junior)
        assert ei.value.status_code == 403
        # The scans.py:88-108 pattern — the missing key is named.
        assert ei.value.detail == "Requires permission 'masscan.run'"
    finally:
        db.close()


def test_plan_unwired_rule_cannot_be_enabled(client, auth_headers):
    _enable(client, auth_headers, {"masterscan_enabled": True,
                                   "masscan_enabled": True})
    db = SessionLocal()
    admin = _user(db, "admin")
    try:
        for rule in ("R17", "R18"):
            with pytest.raises(HTTPException) as ei:
                validate_plan(db, {"targets": [TARGET_IP],
                                   "engines": ["masscan"],
                                   "handoffs": {rule: True}}, admin)
            assert ei.value.status_code == 400
            assert "not wired in v1" in ei.value.detail
    finally:
        db.close()


def test_plan_snmp_communities_refused(client, auth_headers):
    _enable(client, auth_headers, {"masterscan_enabled": True,
                                   "snmp_enabled": True})
    db = SessionLocal()
    admin = _user(db, "admin")
    try:
        with pytest.raises(HTTPException) as ei:
            validate_plan(db, {"targets": [TARGET_IP],
                               "engines": ["snmp"],
                               "engine_options": {
                                   "snmp": {"communities": ["public"]}}},
                          admin)
        assert ei.value.status_code == 400
        assert "must not be sent in the plan" in ei.value.detail
    finally:
        db.close()


def test_plan_out_of_scope_target_400s(client, auth_headers):
    _enable(client, auth_headers, {"masterscan_enabled": True,
                                   "masscan_enabled": True})
    db = SessionLocal()
    admin = _user(db, "admin")
    try:
        # Loopback is always blocked (scope.py BLOCKED_NETWORKS).
        with pytest.raises(HTTPException) as ei:
            validate_plan(db, {"targets": ["127.0.0.1"],
                               "engines": ["masscan"]}, admin)
        assert ei.value.status_code == 400
        # A public IP is NOT out of scope — the allowlist is not an
        # owned-networks check, so it validates clean.
        plan = validate_plan(db, {"targets": ["8.8.8.8"],
                                  "engines": ["masscan"]}, admin)
        assert plan["targets"] == ["8.8.8.8"]
    finally:
        db.close()


def test_plan_ok_and_smart_head(client, auth_headers):
    _enable(client, auth_headers, {"masterscan_enabled": True,
                                   "masscan_enabled": True})
    db = SessionLocal()
    admin = _user(db, "admin")
    try:
        plan = validate_plan(db, {"targets": [TARGET_IP],
                                  "engines": ["masscan", "nmap"],
                                  "mode": "smart"}, admin)
        assert plan["mode"] == "smart"
        assert plan["engines"] == ["masscan", "nmap"]
        assert plan["handoffs"]["R1"] is True
        assert plan["handoffs"]["R7"] is False  # off by default
        assert plan["handoffs"]["R11"] is False  # off by default
        run = create_master_run(db, plan, admin)
        # Smart mode creates only the chain head at creation: the
        # fast scanner (no OSINT in this plan) — Nmap comes from R3.
        stages = stages_of(db, run)
        assert [s.engine for s in stages] == ["masscan"]
        assert stages[0].status == "pending"
        assert stages[0].targets is None  # deferred — R2 fills them
    finally:
        db.close()


def test_plan_sequential_creates_all_stages_up_front(client, auth_headers):
    _enable(client, auth_headers, {"masterscan_enabled": True,
                                   "masscan_enabled": True})
    db = SessionLocal()
    admin = _user(db, "admin")
    try:
        plan = validate_plan(db, {"targets": [TARGET_IP],
                                  "engines": ["masscan", "nmap"],
                                  "mode": "sequential"}, admin)
        run = create_master_run(db, plan, admin)
        stages = stages_of(db, run)
        assert [s.engine for s in stages] == ["masscan", "nmap"]
        # Sequential stages chain via depends_on_seq.
        assert stages[0].depends_on_seq is None
        assert stages[1].depends_on_seq == 0
        assert all(s.targets == [TARGET_IP] for s in stages)
    finally:
        db.close()


# --- rule evaluation (§4) ---------------------------------------------------

def _rule_run(db, user, *, engines, targets=None, handoffs=None,
              mode="smart"):
    plan = _plan(db, targets=targets or ["example.com"], engines=engines,
                 mode=mode, handoffs=handoffs)
    return _make_run(db, user, plan)


def _rule_actions(db, run, stage):
    return evaluate_rules(db, run, stage)


def _triggers(actions):
    return [(a.get("trigger"), a.get("engine"), a.get("action"))
            for a in actions]


def test_rule_r1_amass_fallback_only_when_harvester_found_nothing(client, auth_headers):
    _enable(client, auth_headers, {"masterscan_enabled": True})
    db = SessionLocal()
    admin = _user(db, "admin")
    try:
        run = _rule_run(db, admin, engines=["harvester", "amass", "masscan"])
        stages = stages_of(db, run)
        # Smart head already holds a pending amass stage, so the
        # dedupe guard correctly suppresses R1 while it is live.
        harvester, amass, _fast = stages
        hrun = _fake_engine_run(db, "harvester", "example.com")
        _set_stage(db, harvester, status="completed", run_id=hrun.id)
        assert not [a for a in _rule_actions(db, run, harvester)
                    if a.get("trigger") == "R1"]
        # Once that amass stage is dead (failed), the fallback fires.
        _set_stage(db, amass, status="failed", error="amass timed out")
        actions = _rule_actions(db, run, harvester)
        assert ("R1", "amass", "create") in _triggers(actions)
        # Harvester found a host -> R1 does NOT fire, R15 does.
        hrun2 = _fake_engine_run(db, "harvester", "example.com")
        _add_result(db, "harvester", hrun2.id, "host", "sub.example.com",
                    {"ips": ["93.184.216.34"]})
        harvester.run_id = hrun2.id
        db.commit()
        actions = _rule_actions(db, run, harvester)
        assert ("R1", "amass", "create") not in _triggers(actions)
    finally:
        db.close()


def test_rule_r15_subfinder_second_source(client, auth_headers):
    _enable(client, auth_headers, {"masterscan_enabled": True})
    db = SessionLocal()
    admin = _user(db, "admin")
    try:
        run = _rule_run(db, admin,
                        engines=["harvester", "subfinder", "masscan"])
        stages = stages_of(db, run)
        harvester, subfinder, _fast = stages
        hrun = _fake_engine_run(db, "harvester", "example.com")
        _add_result(db, "harvester", hrun.id, "host", "sub.example.com",
                    {"ips": ["93.184.216.34"]})
        _set_stage(db, harvester, status="completed", run_id=hrun.id)
        # The pending head subfinder stage suppresses the duplicate.
        assert not [a for a in _rule_actions(db, run, harvester)
                    if a.get("trigger") == "R15"]
        # Once it is dead, R15 fires as a second passive source.
        _set_stage(db, subfinder, status="failed", error="subfinder died")
        actions = _rule_actions(db, run, harvester)
        assert ("R15", "subfinder", "create") in _triggers(actions)
        # No hosts -> no R15.
        hrun2 = _fake_engine_run(db, "harvester", "example.com")
        harvester.run_id = hrun2.id
        db.commit()
        actions = _rule_actions(db, run, harvester)
        assert ("R15", "subfinder", "create") not in _triggers(actions)
    finally:
        db.close()


def test_rule_r16_unresolved_hostnames_to_massdns(client, auth_headers):
    _enable(client, auth_headers, {"masterscan_enabled": True})
    db = SessionLocal()
    admin = _user(db, "admin")
    try:
        run = _rule_run(db, admin,
                        engines=["harvester", "massdns", "masscan"])
        stage = stages_of(db, run)[0]
        hrun = _fake_engine_run(db, "harvester", "example.com")
        # One resolved host (has ips) + one unresolved (no ips).
        _add_result(db, "harvester", hrun.id, "host", "www.example.com",
                    {"ips": ["93.184.216.34"]})
        _add_result(db, "harvester", hrun.id, "host", "mail.example.com", {})
        _set_stage(db, stage, status="completed", run_id=hrun.id)
        actions = _rule_actions(db, run, stage)
        r16 = [a for a in actions if a.get("trigger") == "R16"]
        assert len(r16) == 1
        assert r16[0]["engine"] == "massdns"
        assert r16[0]["targets"] == ["mail.example.com"]
    finally:
        db.close()


def test_rule_r2_retargets_deferred_fast_scanner(client, auth_headers):
    _enable(client, auth_headers, {"masterscan_enabled": True})
    db = SessionLocal()
    admin = _user(db, "admin")
    try:
        run = _rule_run(db, admin, engines=["harvester", "masscan"])
        stages = stages_of(db, run)
        assert [s.engine for s in stages] == ["harvester", "masscan"]
        fast = stages[1]
        assert fast.targets is None  # deferred
        hrun = _fake_engine_run(db, "harvester", "example.com")
        _add_result(db, "harvester", hrun.id, "host", "sub.example.com",
                    {"ips": ["93.184.216.34"]})
        _set_stage(db, stages[0], status="completed", run_id=hrun.id)
        actions = _rule_actions(db, run, stages[0])
        r2 = [a for a in actions if a.get("trigger") == "R2"]
        assert len(r2) == 1
        assert r2[0]["action"] == "retarget"
        assert r2[0]["targets"] == ["93.184.216.34"]
        # Applying the retarget fills the pending stage's targets.
        apply_rule_actions(db, run, actions)
        db.refresh(fast)
        assert fast.targets == ["93.184.216.34"]
        assert fast.trigger == "R2"
    finally:
        db.close()


def test_rule_r2_no_resolved_ips_no_action(client, auth_headers):
    _enable(client, auth_headers, {"masterscan_enabled": True})
    db = SessionLocal()
    admin = _user(db, "admin")
    try:
        run = _rule_run(db, admin, engines=["harvester", "masscan"])
        stage = stages_of(db, run)[0]
        hrun = _fake_engine_run(db, "harvester", "example.com")
        _add_result(db, "harvester", hrun.id, "host", "mail.example.com", {})
        _set_stage(db, stage, status="completed", run_id=hrun.id)
        actions = _rule_actions(db, run, stage)
        assert not [a for a in actions if a.get("trigger") == "R2"]
    finally:
        db.close()


def test_rule_r3_open_ports_to_nmap(client, auth_headers):
    _enable(client, auth_headers, {"masterscan_enabled": True})
    db = SessionLocal()
    admin = _user(db, "admin")
    try:
        run = _rule_run(db, admin, engines=["masscan", "nmap"],
                        targets=[TARGET_IP])
        stage = stages_of(db, run)[0]
        scan = _fake_scan(db, masscan_output=json.dumps([
            {"ip": TARGET_IP, "ports": [
                {"port": 80, "proto": "tcp", "status": "open"},
                {"port": 443, "proto": "tcp", "status": "open"}]}]),
            hosts=1, ports=2)
        _set_stage(db, stage, status="completed", run_id=scan.id,
                   scan_id=scan.id)
        actions = _rule_actions(db, run, stage)
        r3 = [a for a in actions if a.get("trigger") == "R3"]
        assert len(r3) == 1
        assert r3[0]["engine"] == "nmap"
        assert r3[0]["targets"] == [TARGET_IP]
        assert r3[0]["trigger_detail"]["host_ports"] == [
            f"{TARGET_IP}:80", f"{TARGET_IP}:443"]
        # No open ports -> no R3.
        scan2 = _fake_scan(db, masscan_output=json.dumps([]),
                           hosts=1, ports=0)
        stage.run_id = scan2.id
        stage.scan_id = scan2.id
        db.commit()
        assert not [a for a in _rule_actions(db, run, stage)
                    if a.get("trigger") == "R3"]
    finally:
        db.close()


def test_rule_r4_web_ports_to_whatweb_and_r10_zap_pass(client, auth_headers):
    _enable(client, auth_headers, {"masterscan_enabled": True})
    db = SessionLocal()
    admin = _user(db, "admin")
    try:
        run = _rule_run(db, admin,
                        engines=["nmap", "whatweb"], targets=[TARGET_IP])
        stage = stages_of(db, run)[0]
        assert stage.engine == "nmap"
        dev = Device(ip=TARGET_IP, hostname="web-01")
        db.add(dev)
        db.commit()
        db.add(Port(device_id=dev.id, port=80, protocol="tcp",
                    state="open", service_name="http"))
        db.add(Port(device_id=dev.id, port=22, protocol="tcp",
                    state="open", service_name="ssh"))
        db.commit()
        scan = _fake_scan(db)
        _set_stage(db, stage, status="completed", run_id=scan.id,
                   scan_id=scan.id)
        actions = _rule_actions(db, run, stage)
        r4 = [a for a in actions if a.get("trigger") == "R4"]
        assert len(r4) == 1
        assert r4[0]["engine"] == "whatweb"
        assert r4[0]["targets"] == [f"http://{TARGET_IP}:80"]
        # R10 (on by default) adds a second Nmap pass carrying ZAP.
        r10 = [a for a in actions if a.get("trigger") == "R10"]
        assert len(r10) == 1
        assert r10[0]["engine"] == "nmap"
        assert r10[0]["options"].get("zap_scan") is True
    finally:
        db.close()


def test_rule_r8_port_161_to_snmp(client, auth_headers):
    _enable(client, auth_headers, {"masterscan_enabled": True})
    db = SessionLocal()
    admin = _user(db, "admin")
    try:
        run = _rule_run(db, admin, engines=["nmap", "snmp"],
                        targets=[TARGET_IP])
        stage = stages_of(db, run)[0]
        dev = Device(ip=TARGET_IP, hostname="router-01")
        db.add(dev)
        db.commit()
        db.add(Port(device_id=dev.id, port=161, protocol="udp",
                    state="open", service_name="snmp"))
        db.commit()
        scan = _fake_scan(db)
        _set_stage(db, stage, status="completed", run_id=scan.id,
                   scan_id=scan.id)
        actions = _rule_actions(db, run, stage)
        r8 = [a for a in actions if a.get("trigger") == "R8"]
        assert len(r8) == 1
        assert r8[0]["engine"] == "snmp"
        assert r8[0]["targets"] == [TARGET_IP]
    finally:
        db.close()


def test_rule_r5_r6_whatweb_chain(client, auth_headers):
    _enable(client, auth_headers, {"masterscan_enabled": True})
    db = SessionLocal()
    admin = _user(db, "admin")
    try:
        run = _rule_run(db, admin,
                        engines=["whatweb", "nikto", "gobuster"],
                        targets=[f"http://{TARGET_IP}:80"])
        stage = stages_of(db, run)[0]
        assert stage.engine == "whatweb"
        wrun = _fake_engine_run(db, "whatweb", f"http://{TARGET_IP}:80")
        _add_result(db, "whatweb", wrun.id, "technology", "nginx",
                    {"url": f"http://{TARGET_IP}:80"})
        _set_stage(db, stage, status="completed", run_id=wrun.id)
        actions = _rule_actions(db, run, stage)
        # R5: WhatWeb technologies -> Nikto; R6: real site -> Gobuster.
        assert ("R5", "nikto", "create") in _triggers(actions)
        assert ("R6", "gobuster", "create") in _triggers(actions)
        # No technologies -> neither fires.
        wrun2 = _fake_engine_run(db, "whatweb", f"http://{TARGET_IP}:80")
        stage.run_id = wrun2.id
        db.commit()
        actions = _rule_actions(db, run, stage)
        assert not [a for a in actions if a.get("trigger") in ("R5", "R6")]
    finally:
        db.close()


def test_rule_r6_nikto_completion_to_gobuster(client, auth_headers):
    _enable(client, auth_headers, {"masterscan_enabled": True})
    db = SessionLocal()
    admin = _user(db, "admin")
    try:
        run = _rule_run(db, admin, engines=["nikto", "gobuster"],
                        targets=[f"http://{TARGET_IP}:80"])
        stage = stages_of(db, run)[0]
        assert stage.engine == "nikto"
        nrun = _fake_engine_run(db, "nikto", f"http://{TARGET_IP}:80")
        _add_result(db, "nikto", nrun.id, "finding", "Server leaks version",
                    {"url": f"http://{TARGET_IP}:80"})
        _set_stage(db, stage, status="completed", run_id=nrun.id)
        actions = _rule_actions(db, run, stage)
        assert ("R6", "gobuster", "create") in _triggers(actions)
    finally:
        db.close()


def test_rule_r7_ffuf_off_by_default_on_when_enabled(client, auth_headers):
    _enable(client, auth_headers, {"masterscan_enabled": True})
    db = SessionLocal()
    admin = _user(db, "admin")
    try:
        # Default: R7 OFF — Gobuster paths do NOT spawn ffuf.
        run = _rule_run(db, admin, engines=["gobuster", "ffuf"],
                        targets=[f"http://{TARGET_IP}:80"])
        stage = stages_of(db, run)[0]
        grun = _fake_engine_run(db, "gobuster", f"http://{TARGET_IP}:80")
        _add_result(db, "gobuster", grun.id, "path", "admin",
                    {"url": f"http://{TARGET_IP}:80"})
        _set_stage(db, stage, status="completed", run_id=grun.id)
        assert not [a for a in _rule_actions(db, run, stage)
                    if a.get("trigger") == "R7"]
        # R7 ON: the same rows spawn ffuf.
        run2 = _rule_run(db, admin, engines=["gobuster", "ffuf"],
                         targets=[f"http://{TARGET_IP}:80"],
                         handoffs={"R7": True})
        stage2 = stages_of(db, run2)[0]
        grun2 = _fake_engine_run(db, "gobuster", f"http://{TARGET_IP}:80")
        _add_result(db, "gobuster", grun2.id, "path", "admin",
                    {"url": f"http://{TARGET_IP}:80"})
        _set_stage(db, stage2, status="completed", run_id=grun2.id)
        r7 = [a for a in _rule_actions(db, run2, stage2)
              if a.get("trigger") == "R7"]
        assert len(r7) == 1
        assert r7[0]["engine"] == "ffuf"
        assert r7[0]["targets"] == [f"http://{TARGET_IP}:80/FUZZ"]
    finally:
        db.close()


def test_rule_r11_metasploit_off_by_default(client, auth_headers):
    _enable(client, auth_headers, {"masterscan_enabled": True})
    db = SessionLocal()
    admin = _user(db, "admin")
    try:
        run = _rule_run(db, admin, engines=["nmap"], targets=[TARGET_IP])
        stage = stages_of(db, run)[0]
        dev = Device(ip=TARGET_IP, hostname="srv-01")
        db.add(dev)
        db.commit()
        db.add(Port(device_id=dev.id, port=22, protocol="tcp",
                    state="open", service_name="ssh"))
        db.commit()
        scan = _fake_scan(db)
        _set_stage(db, stage, status="completed", run_id=scan.id,
                   scan_id=scan.id)
        assert not [a for a in _rule_actions(db, run, stage)
                    if a.get("trigger") == "R11"]
        run2 = _rule_run(db, admin, engines=["nmap"], targets=[TARGET_IP],
                         handoffs={"R11": True})
        stage2 = stages_of(db, run2)[0]
        _set_stage(db, stage2, status="completed", run_id=scan.id,
                   scan_id=scan.id)
        r11 = [a for a in _rule_actions(db, run2, stage2)
               if a.get("trigger") == "R11"]
        assert len(r11) == 1
        assert r11[0]["options"].get("metasploit_checks") is True
        assert r11[0]["options"].get("metasploit_mode") == "check"
    finally:
        db.close()


def test_rule_r13_snmp_answered_to_nmap_seed_pass(client, auth_headers):
    _enable(client, auth_headers, {"masterscan_enabled": True})
    db = SessionLocal()
    admin = _user(db, "admin")
    try:
        # Sequential mode: both planned stages exist up front, so the
        # snmp stage is there to complete (smart mode's head would
        # only hold the first canonical engine here).
        run = _rule_run(db, admin, engines=["snmp", "nmap"],
                        targets=[TARGET_IP], mode="sequential")
        stage = next(s for s in stages_of(db, run) if s.engine == "snmp")
        assert stage.engine == "snmp"
        srun = _fake_engine_run(db, "snmp", TARGET_IP)
        _add_result(db, "snmp", srun.id, "sysdescr", "Cisco IOS",
                    {"sysdescr": "Cisco IOS Software"})
        _set_stage(db, stage, status="completed", run_id=srun.id)
        actions = _rule_actions(db, run, stage)
        r13 = [a for a in actions if a.get("trigger") == "R13"]
        assert len(r13) == 1
        assert r13[0]["engine"] == "nmap"
        assert r13[0]["options"].get("snmp_discovery") is True
    finally:
        db.close()


def test_rule_r14_inventory_action_and_apply(client, auth_headers):
    _enable(client, auth_headers, {"masterscan_enabled": True})
    db = SessionLocal()
    admin = _user(db, "admin")
    try:
        run = _rule_run(db, admin, engines=["harvester", "masscan"])
        stage = stages_of(db, run)[0]
        hrun = _fake_engine_run(db, "harvester", "example.com")
        _add_result(db, "harvester", hrun.id, "host", "sub.example.com",
                    {"ips": ["93.184.216.34"]})
        _set_stage(db, stage, status="completed", run_id=hrun.id)
        actions = _rule_actions(db, run, stage)
        r14 = [a for a in actions if a.get("trigger") == "R14"]
        assert len(r14) == 1
        assert r14[0]["action"] == "inventory"
        apply_rule_actions(db, run, actions)
        db.refresh(run)
        assert any("inventory" in (w or "") for w in (run.warnings or []))
        dev = db.query(Device).filter(Device.ip == "93.184.216.34").first()
        assert dev is not None
    finally:
        db.close()


def test_rules_never_create_engines_outside_the_plan(client, auth_headers):
    _enable(client, auth_headers, {"masterscan_enabled": True})
    db = SessionLocal()
    admin = _user(db, "admin")
    try:
        # Plan has harvester + masscan only: even with hosts found,
        # no subfinder/massdns/amass stage may be created.
        run = _rule_run(db, admin, engines=["harvester", "masscan"])
        stage = stages_of(db, run)[0]
        hrun = _fake_engine_run(db, "harvester", "example.com")
        _add_result(db, "harvester", hrun.id, "host", "sub.example.com",
                    {"ips": ["93.184.216.34"]})
        _add_result(db, "harvester", hrun.id, "host", "mail.example.com", {})
        _set_stage(db, stage, status="completed", run_id=hrun.id)
        actions = _rule_actions(db, run, stage)
        assert all(a.get("engine") in ("masscan",) or
                   a.get("action") == "inventory" for a in actions)
        created = apply_rule_actions(db, run, actions)
        assert created == []  # R2 retargets (no create); R14 is bookkeeping
    finally:
        db.close()


def test_apply_rule_actions_is_idempotent(client, auth_headers):
    _enable(client, auth_headers, {"masterscan_enabled": True})
    db = SessionLocal()
    admin = _user(db, "admin")
    try:
        run = _rule_run(db, admin, engines=["masscan", "nmap"],
                        targets=[TARGET_IP])
        stage = stages_of(db, run)[0]
        scan = _fake_scan(db, masscan_output=json.dumps([
            {"ip": TARGET_IP, "ports": [
                {"port": 80, "proto": "tcp", "status": "open"}]}]),
            hosts=1, ports=1)
        _set_stage(db, stage, status="completed", run_id=scan.id,
                   scan_id=scan.id)
        actions = _rule_actions(db, run, stage)
        first = apply_rule_actions(db, run, actions)
        assert len(first) == 1
        assert first[0].engine == "nmap"
        # Applying the same actions again creates nothing.
        second = apply_rule_actions(db, run, actions)
        assert second == []
        assert len(stages_of(db, run)) == 2
    finally:
        db.close()


# --- funnel (§7.1) -----------------------------------------------------------

def test_funnel_reconciles_with_stage_counts(client, auth_headers):
    _enable(client, auth_headers, {"masterscan_enabled": True,
                                   "masscan_enabled": True})
    db = SessionLocal()
    admin = _user(db, "admin")
    try:
        plan = validate_plan(db, {"targets": [TARGET_IP],
                                  "engines": ["masscan", "nmap"],
                                  "mode": "sequential"}, admin)
        run = create_master_run(db, plan, admin)
        stages = stages_of(db, run)
        _set_stage(db, stages[0], status="completed",
                   result_counts={"hosts": 1, "ports": 2, "results": 2})
        _set_stage(db, stages[1], status="completed",
                   result_counts={"hosts": 1, "ports": 2, "results": 2})
        funnel = build_master_funnel(db, run)
        assert funnel["totals"] == {"hosts": 2, "ips": 0, "ports": 4,
                                    "findings": 0, "results": 4}
        assert len(funnel["stages"]) == 2
        assert funnel["stages"][0]["engine"] == "masscan"
        assert funnel["stages"][0]["counts"]["ports"] == 2
        assert any("masscan scanned 1 host(s), found 2 open port(s)"
                   in line for line in funnel["lines"])
        assert any("nmap fingerprinted 2 service(s) on 1 host(s)"
                   in line for line in funnel["lines"])
    finally:
        db.close()


def test_funnel_pending_and_failed_lines(client, auth_headers):
    _enable(client, auth_headers, {"masterscan_enabled": True,
                                   "masscan_enabled": True})
    db = SessionLocal()
    admin = _user(db, "admin")
    try:
        plan = validate_plan(db, {"targets": [TARGET_IP],
                                  "engines": ["masscan", "nmap"],
                                  "mode": "sequential"}, admin)
        run = create_master_run(db, plan, admin)
        stages = stages_of(db, run)
        _set_stage(db, stages[0], status="failed", error="masscan timed out")
        _set_stage(db, stages[1], status="skipped",
                   error="needs masscan output")
        funnel = build_master_funnel(db, run)
        assert any("masscan: failed" in line for line in funnel["lines"])
        assert any("nmap: skipped" in line for line in funnel["lines"])
        assert funnel["totals"]["ports"] == 0
    finally:
        db.close()


# --- poller state machine (§1.2/§1.4) ----------------------------------------

def _poll_run(db, *, engines=("masscan", "nmap"), mode="sequential",
              targets=None):
    admin = _user(db, "admin")
    plan = validate_plan(db, {"targets": targets or [TARGET_IP],
                              "engines": list(engines), "mode": mode},
                         admin)
    return create_master_run(db, plan, admin)


def test_poller_stage_completes_then_next_starts(client, auth_headers):
    _enable(client, auth_headers, {"masterscan_enabled": True,
                                   "masscan_enabled": True})
    db = SessionLocal()
    try:
        run = _poll_run(db)
        out = poll_master_run(db, run)
        assert out["started"] == 1
        stages = stages_of(db, run)
        assert stages[0].status == "running"
        assert stages[0].run_id is not None
        assert stages[1].status == "pending"
        # The masscan Scan row completes -> next poll finishes the
        # stage and starts Nmap (sequential: one stage per pass).
        scan = db.query(Scan).filter(Scan.id == stages[0].run_id).first()
        assert scan is not None
        _complete_scan(db, scan, hosts=1, ports=2)
        out = poll_master_run(db, run)
        assert out["advanced"] == 1
        stages = stages_of(db, run)
        assert stages[0].status == "completed"
        assert stages[0].result_counts["ports"] == 2
        assert stages[1].status == "running"
        # Nmap completes -> the run completes.
        scan2 = db.query(Scan).filter(Scan.id == stages[1].run_id).first()
        _complete_scan(db, scan2, hosts=1, ports=2)
        out = poll_master_run(db, run)
        db.refresh(run)
        assert run.status == "completed"
        assert run.has_failures is False
    finally:
        db.close()


def test_poller_stage_fails_dependents_skipped(client, auth_headers):
    _enable(client, auth_headers, {"masterscan_enabled": True,
                                   "masscan_enabled": True})
    db = SessionLocal()
    try:
        run = _poll_run(db)
        poll_master_run(db, run)
        stages = stages_of(db, run)
        scan = db.query(Scan).filter(Scan.id == stages[0].run_id).first()
        _fail_scan(db, scan)
        poll_master_run(db, run)
        stages = stages_of(db, run)
        assert stages[0].status == "failed"
        assert stages[1].status == "skipped"
        assert "masscan failed" in (stages[1].error or "")
        db.refresh(run)
        assert run.status == "failed"  # nothing completed
        assert run.has_failures is True
    finally:
        db.close()


def test_poller_task_gone_marks_stage_failed(client, auth_headers):
    _enable(client, auth_headers, {"masterscan_enabled": True,
                                   "masscan_enabled": True})
    db = SessionLocal()
    try:
        run = _poll_run(db, engines=("masscan",), mode="sequential")
        stage = stages_of(db, run)[0]
        # A running stage whose Celery task died (FAILURE) with no
        # run row at all — the poller fails it from the task state.
        stage.status = "running"
        stage.stage = "scanning"
        stage.started_at = datetime.utcnow()
        stage.celery_task_id = "dead-task-id"
        db.commit()
        out = poll_master_run(db, run, task_state_fn=lambda tid: "FAILURE")
        assert out["failed"] == 1
        db.refresh(stage)
        assert stage.status == "failed"
        assert "worker task ended without completing" in (stage.error or "")
        db.refresh(run)
        assert run.status == "failed"
    finally:
        db.close()


def test_poller_locked_run_is_skipped(client, auth_headers):
    _enable(client, auth_headers, {"masterscan_enabled": True,
                                   "masscan_enabled": True})
    db = SessionLocal()
    try:
        run = _poll_run(db)
        run.locked_until = datetime.utcnow() + timedelta(seconds=120)
        db.commit()
        out = poll_master_run(db, run)
        assert out["action"] == "locked"
        assert stages_of(db, run)[0].status == "pending"
        # An expired lock does not block the next pass.
        run.locked_until = datetime.utcnow() - timedelta(seconds=1)
        db.commit()
        out = poll_master_run(db, run)
        assert out["started"] == 1
    finally:
        db.close()


def test_poller_terminal_run_is_noop(client, auth_headers):
    _enable(client, auth_headers, {"masterscan_enabled": True,
                                   "masscan_enabled": True})
    db = SessionLocal()
    try:
        run = _poll_run(db)
        run.status = "cancelled"
        db.commit()
        out = poll_master_run(db, run)
        assert out["action"] == "none"
        assert stages_of(db, run)[0].status == "pending"
    finally:
        db.close()


def test_poller_wall_clock_timeout_fails_run(client, auth_headers):
    _enable(client, auth_headers, {"masterscan_enabled": True,
                                   "masscan_enabled": True})
    db = SessionLocal()
    try:
        run = _poll_run(db)
        run.started_at = datetime.utcnow() - timedelta(hours=13)
        run.status = "running"
        db.commit()
        out = poll_master_run(db, run)
        db.refresh(run)
        assert run.status == "failed"
        assert "timeout" in (run.error or "").lower()
        assert out["status"] == "failed"
    finally:
        db.close()


def test_cancel_marks_run_and_skips_pending(client, auth_headers):
    _enable(client, auth_headers, {"masterscan_enabled": True,
                                   "masscan_enabled": True})
    db = SessionLocal()
    try:
        run = _poll_run(db)
        admin = _user(db, "admin")
        cancel_master_run(db, run, admin, ip_address="127.0.0.1")
        db.refresh(run)
        assert run.status == "cancelled"
        assert run.ended_at is not None
        stages = stages_of(db, run)
        assert all(s.status == "skipped" for s in stages)
        # Cancelling a terminal run is a 400.
        with pytest.raises(HTTPException) as ei:
            cancel_master_run(db, run, admin, ip_address="127.0.0.1")
        assert ei.value.status_code == 400
    finally:
        db.close()


# --- RBAC matrix + API (§8/§11) ----------------------------------------------

def test_api_disabled_gate_403s(client, auth_headers):
    # masterscan_enabled is OFF by default — even the superadmin
    # gets the disabled message, not a run.
    r = client.post("/api/v1/master-scans",
                    json={"targets": [TARGET_IP], "engines": ["masscan"]},
                    headers=auth_headers)
    assert r.status_code == 403, r.text
    assert "Master Scan is disabled" in r.text


def test_api_junior_view_only(client, auth_headers):
    _enable(client, auth_headers, {"masterscan_enabled": True,
                                   "masscan_enabled": True})
    junior_h = _make_user_headers(client, auth_headers, "ms-junior2", "junior")
    r = client.get("/api/v1/master-scans", headers=junior_h)
    assert r.status_code == 200, r.text
    assert r.json() == []
    # Junior holds masterscan.view only — creation is a 403.
    r = client.post("/api/v1/master-scans",
                    json={"targets": [TARGET_IP], "engines": ["masscan"]},
                    headers=junior_h)
    assert r.status_code == 403, r.text
    r = client.get("/api/v1/master-scans/00000000-0000-0000-0000-000000000000",
                   headers=junior_h)
    assert r.status_code == 404, r.text


def test_api_senior_can_run_but_not_bulk_delete(client, auth_headers):
    _enable(client, auth_headers, {"masterscan_enabled": True,
                                   "masscan_enabled": True})
    senior_h = _make_user_headers(client, auth_headers, "ms-senior", "senior")
    r = client.post("/api/v1/master-scans",
                    json={"targets": [TARGET_IP],
                          "engines": ["masscan", "nmap"],
                          "mode": "sequential"},
                    headers=senior_h)
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["mode"] == "sequential"
    assert body["status"] == "pending"
    assert [s["engine"] for s in body["stages"]] == ["masscan", "nmap"]
    # Senior holds masterscan.delete but bulk delete is
    # superadmin-only on top of it.
    r = client.post("/api/v1/master-scans/bulk-delete",
                    json={"ids": [body["id"]]}, headers=senior_h)
    assert r.status_code == 403, r.text


def test_api_create_validation_errors(client, auth_headers):
    _enable(client, auth_headers, {"masterscan_enabled": True,
                                   "masscan_enabled": True})
    # Both fast scanners.
    r = client.post("/api/v1/master-scans",
                    json={"targets": [TARGET_IP],
                          "engines": ["masscan", "zmap"]},
                    headers=auth_headers)
    assert r.status_code == 400, r.text
    assert "one fast scanner" in r.text
    # Empty engine list.
    r = client.post("/api/v1/master-scans",
                    json={"targets": [TARGET_IP], "engines": []},
                    headers=auth_headers)
    assert r.status_code == 400, r.text


def test_api_cancel_restart_delete_flow(client, auth_headers):
    _enable(client, auth_headers, {"masterscan_enabled": True,
                                   "masscan_enabled": True})
    r = client.post("/api/v1/master-scans",
                    json={"targets": [TARGET_IP], "engines": ["masscan"]},
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    run_id = r.json()["id"]
    # A running/pending run cannot be deleted.
    r = client.delete(f"/api/v1/master-scans/{run_id}", headers=auth_headers)
    assert r.status_code == 400, r.text
    # Cancel it, then delete works.
    r = client.post(f"/api/v1/master-scans/{run_id}/cancel", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "cancelled"
    # Restart makes a NEW run from the same frozen plan.
    r = client.post(f"/api/v1/master-scans/{run_id}/restart", headers=auth_headers)
    assert r.status_code == 201, r.text
    new_id = r.json()["id"]
    assert new_id != run_id
    assert r.json()["status"] == "pending"
    # The cancelled run deletes cleanly now.
    r = client.delete(f"/api/v1/master-scans/{run_id}", headers=auth_headers)
    assert r.status_code == 200, r.text
    r = client.get(f"/api/v1/master-scans/{run_id}", headers=auth_headers)
    assert r.status_code == 404, r.text
    # The restarted run is still there.
    r = client.get(f"/api/v1/master-scans/{new_id}", headers=auth_headers)
    assert r.status_code == 200, r.text


def test_api_bulk_delete_superadmin_only_and_skips_pending(client, auth_headers):
    _enable(client, auth_headers, {"masterscan_enabled": True,
                                   "masscan_enabled": True})
    r = client.post("/api/v1/master-scans",
                    json={"targets": [TARGET_IP], "engines": ["masscan"]},
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    run_id = r.json()["id"]
    # Pending runs are skipped, not deleted.
    r = client.post("/api/v1/master-scans/bulk-delete",
                    json={"ids": [run_id], "confirmation": "DELETE"},
                    headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["deleted"] == 0
    assert len(r.json()["skipped"]) == 1
    # Cancel, then bulk delete removes it.
    client.post(f"/api/v1/master-scans/{run_id}/cancel", headers=auth_headers)
    r = client.post("/api/v1/master-scans/bulk-delete",
                    json={"ids": [run_id], "confirmation": "DELETE"},
                    headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["deleted"] == 1
    assert r.json()["ids"] == [run_id]


def test_api_detail_includes_funnel(client, auth_headers):
    _enable(client, auth_headers, {"masterscan_enabled": True,
                                   "masscan_enabled": True})
    r = client.post("/api/v1/master-scans",
                    json={"targets": [TARGET_IP],
                          "engines": ["masscan", "nmap"],
                          "mode": "sequential"},
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    run_id = r.json()["id"]
    r = client.get(f"/api/v1/master-scans/{run_id}", headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert "funnel" in body
    assert body["funnel"]["totals"] == {"hosts": 0, "ips": 0, "ports": 0,
                                        "findings": 0, "results": 0}
    assert len(body["funnel"]["stages"]) == 2
    # Graph endpoint: one stage node per stage, no invented edges.
    r = client.get(f"/api/v1/master-scans/{run_id}/graph", headers=auth_headers)
    assert r.status_code == 200, r.text
    nodes = r.json()["nodes"]
    assert {n["id"] for n in nodes} == {"master:stage:0", "master:stage:1"}


def test_api_contract_handoffs_engine_options_and_rule_firings(client, auth_headers):
    _enable(client, auth_headers, {"masterscan_enabled": True,
                                   "masscan_enabled": True})
    r = client.post("/api/v1/master-scans", json={
        "targets": [TARGET_IP], "engines": ["masscan", "nmap"],
        "mode": "smart", "fast_scanner": "masscan",
        "handoffs": {"R7": False},
        "engine_options": {"nmap": {
            "scan_type": "service", "vulnerability_scan": True,
            "snmp_discovery": True}},
    }, headers=auth_headers)
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["plan"]["handoffs"]["R7"] is False
    assert body["plan"]["engine_options"]["nmap"]["snmp_discovery"] is True
    assert len(body["rule_firings"]) == 20
    by_rule = {row["rule"]: row for row in body["rule_firings"]}
    assert by_rule["R7"]["fired"] is False
    assert by_rule["R7"]["reason"] == "Switched off in this run's plan"
    assert by_rule["R9"]["fired"] is True
    assert "progress_note" in body["stages"][0]

def test_api_report_endpoint_creates_master_report(client, auth_headers):
    _enable(client, auth_headers, {"masterscan_enabled": True,
                                   "masscan_enabled": True})
    r = client.post("/api/v1/master-scans",
                    json={"targets": [TARGET_IP], "engines": ["masscan"]},
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    run_id = r.json()["id"]
    # CSV: generation falls back to sync without a broker, so the
    # file exists by the time the endpoint returns.
    r = client.get(f"/api/v1/master-scans/{run_id}/report?format=csv&tier=senior",
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["report_type"] == "master"
    assert body["master_run_id"] == run_id
    # The generated file is readable through the normal reports
    # API (there is no GET /reports/{id} — the download endpoint
    # is the read path for one report).
    r = client.get(f"/api/v1/reports/{body['id']}/download",
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    assert b"Master scan funnel" in r.content


def test_api_report_endpoint_needs_reports_generate(client, auth_headers):
    _enable(client, auth_headers, {"masterscan_enabled": True,
                                   "masscan_enabled": True})
    r = client.post("/api/v1/master-scans",
                    json={"targets": [TARGET_IP], "engines": ["masscan"]},
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    run_id = r.json()["id"]
    # A custom role with masterscan.view + masterscan.run but no
    # reports.generate: it can create and see its own run, so the
    # dual gate itself is what 403s (not owner visibility).
    r = client.post("/api/v1/roles",
                    json={"name": "ms-viewer",
                          "permissions": ["masterscan.view", "masterscan.run",
                                          "masscan.run"]},
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    r = client.post("/api/v1/users", json={
        "username": "ms-viewer", "email": "ms-viewer@example.com",
        "password": "Str0ngPass!", "role": "ms-viewer"},
        headers=auth_headers)
    assert r.status_code == 201, r.text
    viewer_h = _login(client, "ms-viewer")
    r = client.post("/api/v1/master-scans",
                    json={"targets": [TARGET_IP], "engines": ["masscan"]},
                    headers=viewer_h)
    assert r.status_code == 201, r.text
    own_run = r.json()["id"]
    r = client.get(f"/api/v1/master-scans/{own_run}/report", headers=viewer_h)
    assert r.status_code == 403, r.text
    assert "reports.generate" in r.text


# --- migration 0048 up/down/up (the 0047 pattern) ----------------------------

def _load_migration_0048():
    path = ROOT / "backend" / "alembic" / "versions" / "0048_master_scan.py"
    spec = importlib.util.spec_from_file_location("mig_0048_master_scan", str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _stub_schema_0048(engine):
    from backend.app.permissions import BASE_ROLES
    with engine.begin() as conn:
        conn.execute(sa_text(
            "CREATE TABLE roles (id CHAR(32) PRIMARY KEY, name VARCHAR(100), "
            "permissions JSON)"))
        # The pre-1.30.11 state: the 7 masterscan keys are in NO role
        # row (masterscan.view was catalogued but ungranted).
        stale = {
            "junior": [k for k in BASE_ROLES["junior"]["permissions"]
                       if not k.startswith("masterscan.")],
            "senior": [k for k in BASE_ROLES["senior"]["permissions"]
                       if not k.startswith("masterscan.")],
            "manager": [k for k in BASE_ROLES["manager"]["permissions"]
                        if not k.startswith("masterscan.")],
            "superadmin": [k for k in BASE_ROLES["superadmin"]["permissions"]
                           if not k.startswith("masterscan.")],
        }
        assert len(stale["junior"]) == 47
        assert len(stale["senior"]) == 218
        assert len(stale["manager"]) == 239
        assert len(stale["superadmin"]) == 256
        assert all(not k.startswith("masterscan.")
                   for p in stale.values() for k in p)
        for i, (name, perms) in enumerate(stale.items()):
            conn.execute(sa_text(
                "INSERT INTO roles (id, name, permissions) VALUES "
                "(:id, :name, :perms)"),
                {"id": f"{i + 1}" * 32, "name": name,
                 "perms": json.dumps(perms)})
        conn.execute(sa_text(
            "INSERT INTO roles (id, name, permissions) VALUES "
            "('55555555555555555555555555555555', 'custom-ops', "
            "'[\"scans.view\"]')"))
        # The tables 0048 alters: stub columns only.
        conn.execute(sa_text(
            "CREATE TABLE reports (id CHAR(32) PRIMARY KEY)"))
        conn.execute(sa_text(
            "CREATE TABLE scheduled_reports (id CHAR(32) PRIMARY KEY)"))
        conn.execute(sa_text(
            "CREATE TABLE vulnerability_findings (id CHAR(32) PRIMARY KEY)"))


def _run_0048(engine, mod, direction):
    with engine.connect() as conn:
        ctx = MigrationContext.configure(conn)
        with ctx.begin_transaction(_per_migration=True):
            with Operations.context(ctx):
                getattr(mod, direction)()


def _role_perms_0048(engine):
    with engine.connect() as conn:
        return {r[0]: json.loads(r[1]) for r in conn.execute(
            sa_text("SELECT name, permissions FROM roles"))}


def test_migration_0048_backfills_masterscan_keys():
    from backend.app.permissions import BASE_ROLES
    engine = create_engine("sqlite://")
    _stub_schema_0048(engine)
    mod = _load_migration_0048()
    assert mod.revision == "0048"
    assert mod.down_revision == "0047"
    _run_0048(engine, mod, "upgrade")
    perms = _role_perms_0048(engine)
    # Junior gains view only; senior/manager/superadmin gain all 7.
    assert sorted(perms["junior"]) == sorted(
        BASE_ROLES["junior"]["permissions"])
    assert len(perms["junior"]) == 48
    assert len(perms["senior"]) == 225
    assert len(perms["manager"]) == 246
    assert len(perms["superadmin"]) == 263
    assert sorted(perms["senior"]) == sorted(BASE_ROLES["senior"]["permissions"])
    assert sorted(perms["manager"]) == sorted(BASE_ROLES["manager"]["permissions"])
    assert sorted(perms["superadmin"]) == sorted(
        BASE_ROLES["superadmin"]["permissions"])
    assert "masterscan.view" in perms["junior"]
    assert "masterscan.run" not in perms["junior"]
    assert "masterscan.delete" in perms["senior"]
    # Custom roles are untouched.
    assert perms["custom-ops"] == ["scans.view"]
    # The tables + columns exist.
    from sqlalchemy import inspect as sa_inspect
    tables = set(sa_inspect(engine).get_table_names())
    assert "master_runs" in tables
    assert "master_stages" in tables
    cols = {c["name"] for c in sa_inspect(engine).get_columns("reports")}
    assert "master_run_id" in cols
    cols = {c["name"] for c in
            sa_inspect(engine).get_columns("scheduled_reports")}
    assert "master_run_id" in cols
    cols = {c["name"] for c in
            sa_inspect(engine).get_columns("vulnerability_findings")}
    assert "engine_run_id" in cols


def test_migration_0048_up_down_up():
    # Up/down/up: the RBAC backfill itself is idempotent (merge
    # only), and the schema round-trips. (A bare up/up is not
    # meaningful for a create_table migration — the second create
    # fails, as it would for every other schema migration.)
    engine = create_engine("sqlite://")
    _stub_schema_0048(engine)
    mod = _load_migration_0048()
    _run_0048(engine, mod, "upgrade")
    first = _role_perms_0048(engine)
    _run_0048(engine, mod, "downgrade")
    _run_0048(engine, mod, "upgrade")
    assert _role_perms_0048(engine) == first
    assert len(first["superadmin"]) == 263


def test_migration_0048_downgrade_removes_everything():
    from sqlalchemy import inspect as sa_inspect
    engine = create_engine("sqlite://")
    _stub_schema_0048(engine)
    mod = _load_migration_0048()
    _run_0048(engine, mod, "upgrade")
    _run_0048(engine, mod, "downgrade")
    perms = _role_perms_0048(engine)
    assert len(perms["junior"]) == 47
    assert len(perms["senior"]) == 218
    assert len(perms["manager"]) == 239
    assert len(perms["superadmin"]) == 256
    assert all(not k.startswith("masterscan.")
               for p in perms.values() for k in p)
    assert perms["custom-ops"] == ["scans.view"]
    tables = set(sa_inspect(engine).get_table_names())
    assert "master_runs" not in tables
    assert "master_stages" not in tables
    cols = {c["name"] for c in sa_inspect(engine).get_columns("reports")}
    assert "master_run_id" not in cols
    cols = {c["name"] for c in
            sa_inspect(engine).get_columns("vulnerability_findings")}
    assert "engine_run_id" not in cols
    _run_0048(engine, mod, "upgrade")
    assert len(_role_perms_0048(engine)["superadmin"]) == 263
