"""Scanning scope — backend tests.

Public scope checks were REMOVED 2026-11-29 (user request): the
allowlist no longer gates anything, there is no public toggle and no
per-scan public confirmation. These tests assert the NEW behaviour —
public targets are accepted like any other, by any role, with no
confirmation — while the kept rules (blocked ranges, host-count cap,
name resolution) are still enforced.

Covers backend/app/services/scope.py (parsing, classification, blocked
ranges, enforcement, host-count cap, settings-table scope), the settings
keys (+ the ADMIN-only split for scope keys), the dry-run
validation endpoint, ScanCreate.public_confirmed (inert), target presets
(CRUD + preset at scan time), and scheduler re-validation.

The scope module itself needs no Postgres (SQLite-safe); the API
tests use the shared fixtures (fresh SQLite schema per test, so
Setting rows set in one test never leak into the next).
"""
import socket

import pytest

from backend.app.services.scope import (
    TargetValidationError, classify_ip, enforce, estimate_hosts,
    load_scope, parse_target, validate_preview,
)
from scanner.nmap_runner import validate_targets


# --- helpers -----------------------------------------------------------

def _set_scope(db, *, allowed=None, allow_public=None, max_hosts=None):
    from backend.app.models import Setting
    rows = {}
    if allowed is not None:
        rows["allowed_target_networks"] = allowed
    if allow_public is not None:
        rows["allow_public_targets"] = "true" if allow_public else "false"
    if max_hosts is not None:
        rows["max_scan_hosts"] = str(max_hosts)
    for k, v in rows.items():
        row = db.query(Setting).filter(Setting.key == k).first()
        if row:
            row.value = v
        else:
            db.add(Setting(key=k, value=v))
    db.commit()


def _db_session():
    from backend.app.database import SessionLocal
    return SessionLocal()


class _FakeAddrInfo:
    """socket.getaddrinfo stub: hostname -> fixed IPs (or gaierror)."""

    def __init__(self, mapping):
        self.mapping = mapping

    def __call__(self, host, port, *args, **kwargs):
        if host not in self.mapping:
            raise socket.gaierror(f"Name or service not known: {host}")
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "",
                 (ip, 0)) for ip in self.mapping[host]]


# --- parsing -----------------------------------------------------------

def test_parse_cidr_ip_range():
    e = parse_target("10.0.0.0/24")
    assert (e.kind, e.classification, e.hosts) == ("cidr", "private", 256)
    e = parse_target("192.168.1.5")
    assert (e.kind, e.classification, e.hosts) == ("ip", "private", 1)
    e = parse_target("10.0.0.1-10.0.0.50")
    assert (e.kind, e.classification, e.hosts) == ("range", "private", 50)
    assert e.resolved == ["10.0.0.1", "10.0.0.50"]
    e = parse_target("8.8.8.8")
    assert (e.kind, e.classification, e.hosts) == ("ip", "public", 1)


def test_parse_rejects_shell_chars_and_empty():
    for bad in ("", "   ", "192.168.1.1; rm -rf /", "10.0.0.0/24 | cat /etc/passwd",
                "192.168.1.1`id`", "10.0.0.0/24\n8.8.8.8"):
        with pytest.raises(TargetValidationError):
            parse_target(bad)
    with pytest.raises(TargetValidationError):
        parse_target("999.999.999.999")
    with pytest.raises(TargetValidationError):
        parse_target("10.0.0.50-10.0.0.1")  # start after end
    with pytest.raises(TargetValidationError):
        parse_target("10.0.0.1-2001:db8::1")  # mixed IP versions


def test_parse_range_en_dash_is_not_a_range():
    # En-dash (U+2013) looks like a hyphen but is NOT a range separator.
    with pytest.raises(TargetValidationError):
        parse_target("10.0.0.1\u201310.0.0.50")


def test_parse_hostname_resolves(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo",
                        _FakeAddrInfo({"nas.corp.example": ["192.168.1.10"]}))
    e = parse_target("nas.corp.example")
    # Three-label name = FQDN (was "hostname" before scan-by-name).
    assert (e.kind, e.classification) == ("fqdn", "private")
    assert e.resolved == ["192.168.1.10"] and e.hosts == 1


def test_parse_hostname_unresolvable_names_the_entry(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", _FakeAddrInfo({}))
    with pytest.raises(TargetValidationError) as ei:
        parse_target("no-such-host.corp.example")
    assert "no-such-host.corp.example" in str(ei.value)


# --- classification ----------------------------------------------------

@pytest.mark.parametrize("ip,expected", [
    ("10.0.0.1", "private"), ("172.16.0.1", "private"),
    ("172.31.255.255", "private"), ("192.168.1.1", "private"),
    ("8.8.8.8", "public"), ("1.1.1.1", "public"),
    ("100.64.0.1", "cgnat"), ("100.127.255.255", "cgnat"),
    ("127.0.0.1", "blocked"), ("127.5.6.7", "blocked"),
    ("0.0.0.0", "blocked"), ("0.1.2.3", "blocked"),
    ("169.254.1.1", "blocked"), ("224.0.0.1", "blocked"),
    ("240.0.0.1", "blocked"), ("::1", "blocked"),
    ("fe80::1", "blocked"), ("ff02::1", "blocked"),
    ("fc00::1", "private"), ("fd12:3456::1", "private"),
    ("2001:4860:4860::8888", "public"),
    ("192.0.2.1", "blocked"),  # TEST-NET-1: not routable, never public
])
def test_classify_ip(ip, expected):
    assert classify_ip(ip) == expected


def test_classify_ipv4_mapped_ipv6():
    assert classify_ip("::ffff:192.168.0.1") == "private"
    assert classify_ip("::ffff:8.8.8.8") == "public"


# --- host counting -----------------------------------------------------

def test_estimate_hosts_dedups_overlaps():
    assert estimate_hosts(["192.168.1.0/24", "192.168.1.0/25"]) == 256
    assert estimate_hosts(["10.0.0.1-10.0.0.10", "10.0.0.5"]) == 10
    assert estimate_hosts(["192.168.1.0/24"]) == 256


# --- enforcement -------------------------------------------------------

def test_enforce_private_ok_and_allowlist_is_inert(db):
    # The allowlist no longer gates anything (2026-11-29): narrowing
    # it changes nothing — private targets still enforce fine.
    s = _db_session()
    try:
        enforce(["192.168.1.5", "10.0.0.0/24"], db=s)
        _set_scope(s, allowed="10.0.0.0/8")
        enforce(["192.168.1.5"], db=s)
        enforce(["10.1.2.3"], db=s)
    finally:
        s.close()


def test_enforce_blocked_ranges_always_rejected(db):
    s = _db_session()
    try:
        for target in ("127.0.0.1", "127.0.0.0/8", "0.0.0.0/8",
                       "169.254.1.1", "224.0.0.1", "240.0.0.1", "::1",
                       "127.0.0.1-127.0.0.10"):
            with pytest.raises(TargetValidationError) as ei:
                enforce([target], db=s)
            assert "blocked" in str(ei.value).lower(), target
        # Even an explicit allowlist entry cannot unblock loopback.
        _set_scope(s, allowed="127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16")
        with pytest.raises(TargetValidationError) as ei:
            enforce(["127.0.0.1"], db=s)
        assert "127.0.0.0/8" in str(ei.value)
    finally:
        s.close()


def test_enforce_public_accepted_without_toggle_or_confirmation(db):
    # Public targets are accepted with the toggle OFF (default) and
    # no confirmation (2026-11-29): no 400, no 422, no role gate.
    s = _db_session()
    try:
        entries = enforce(["8.8.8.8"], db=s)
        assert entries[0].classification == "public"
        # ... and for every role, with or without public_confirmed.
        for role in ("junior", "senior", "manager", "superadmin",
                     "readonly", "network_admin", "admin"):
            enforce(["8.8.8.8"], role=role, db=s)
            enforce(["8.8.4.4"], role=role, public_confirmed=True, db=s)
        # Toggling the (inert) setting on changes nothing either.
        _set_scope(s, allow_public=True)
        enforce(["1.1.1.1"], db=s)
        _set_scope(s, allow_public=False)
        enforce(["1.1.1.1"], db=s)
    finally:
        s.close()


def test_enforce_cgnat_accepted(db):
    s = _db_session()
    try:
        entries = enforce(["100.64.0.5"], db=s)
        assert entries[0].classification == "cgnat"
    finally:
        s.close()


def test_enforce_host_count_cap(db):
    s = _db_session()
    try:
        _set_scope(s, max_hosts=10)
        with pytest.raises(TargetValidationError) as ei:
            enforce(["192.168.1.0/24"], db=s)
        assert "256" in str(ei.value) and "10" in str(ei.value)
        assert "Max scan hosts" in str(ei.value)
        enforce(["192.168.1.1-192.168.1.10"], db=s)  # exactly at the cap
    finally:
        s.close()


def test_load_scope_reads_settings_table(db):
    s = _db_session()
    try:
        _set_scope(s, allowed="10.0.0.0/8", allow_public=True, max_hosts=42)
        scope = load_scope(s)
        assert scope.allowed_networks == ["10.0.0.0/8"]
        assert scope.allow_public is True
        assert scope.max_hosts == 42
    finally:
        s.close()


def test_validate_targets_uses_scope_engine(db):
    # The runner's validate_targets() delegates to the scope engine:
    # loopback is blocked, public is ACCEPTED (2026-11-29), and the
    # host cap still applies.
    with pytest.raises(TargetValidationError):
        validate_targets(["127.0.0.1"])
    validate_targets(["8.8.8.8"])
    validate_targets(["192.168.1.5"])
    with pytest.raises(TargetValidationError):
        validate_targets(["192.168.1.0/24", "10.0.0.0/8"],
                         public_confirmed=False)  # over the 1024 cap


# --- dry-run preview ---------------------------------------------------

def test_validate_preview_contract(db):
    s = _db_session()
    try:
        out = validate_preview(["192.168.1.0/24"], db=s)
        assert out["allowed"] is True and out["total_hosts"] == 256
        assert out["errors"] == [] and out["out_of_scope"] == []
        assert out["requires_public_confirmation"] is False
        e = out["entries"][0]
        assert e["kind"] == "cidr" and e["classification"] == "private"
        assert e["resolved"] == ["192.168.1.0", "192.168.1.255"]
        assert e["hosts"] == 256
        # Public targets pass the dry-run now; only the blocked
        # loopback and the unparsable entry fail.
        out = validate_preview(["127.0.0.1", "8.8.8.8", "not a host!!"], db=s)
        assert out["allowed"] is False
        assert len(out["errors"]) == 2
        assert set(out["out_of_scope"]) == {"127.0.0.1", "not a host!!"}
        out = validate_preview(["8.8.8.8"], db=s)
        assert out["requires_public_confirmation"] is False
        assert out["allowed"] is True and out["errors"] == []
        out = validate_preview(["8.8.8.8"], public_confirmed=True,
                               role="superadmin", db=s)
        assert out["allowed"] is True
    finally:
        s.close()


# --- settings API ------------------------------------------------------

def test_settings_new_keys_and_validation(client, auth_headers):
    r = client.get("/api/v1/settings", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["allow_public_targets"] == "false"
    assert r.json()["max_scan_hosts"] == "1024"
    r = client.put("/api/v1/settings", json={"max_scan_hosts": "2048"},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["max_scan_hosts"] == "2048"
    r = client.put("/api/v1/settings", json={"allow_public_targets": True},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["allow_public_targets"] == "true"
    for bad in ({"max_scan_hosts": "0"}, {"max_scan_hosts": "100001"},
                {"max_scan_hosts": "ten"}, {"allow_public_targets": "yes"}):
        r = client.put("/api/v1/settings", json=bad, headers=auth_headers)
        assert r.status_code == 400, (bad, r.text)


def _make_user(client, auth_headers, username, role):
    r = client.post("/api/v1/users",
                    json={"username": username, "email": f"{username}@example.com",
                          "password": "Str0ngPass!", "role": role},
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    r = client.post("/api/v1/auth/login",
                    data={"username": username, "password": "Str0ngPass!"})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def test_settings_scope_keys_require_admin(client, auth_headers):
    # Under RBAC, PUT /settings needs settings.edit, which only
    # superadmin holds — so a senior gets 403 on every settings key,
    # scope keys included. The in-endpoint superadmin check for scope
    # keys is defence-in-depth on top of that (see settings.py).
    senior = _make_user(client, auth_headers, "senior1", "senior")
    for payload in ({"max_concurrent_scans": 4},
                    {"allowed_target_networks": "10.0.0.0/8"},
                    {"allow_public_targets": True},
                    {"max_scan_hosts": "512"}):
        r = client.put("/api/v1/settings", json=payload, headers=senior)
        assert r.status_code == 403, (payload, r.text)
    # The superadmin can still change them.
    r = client.put("/api/v1/settings",
                   json={"allowed_target_networks": "10.0.0.0/8"},
                   headers=auth_headers)
    assert r.status_code == 200, r.text


# --- scans: public confirmation + loopback -----------------------------

def test_scan_validate_endpoint(client, auth_headers):
    r = client.post("/api/v1/scans/validate",
                    json={"targets": ["192.168.1.0/24"]}, headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["allowed"] is True and body["total_hosts"] == 256
    assert body["entries"][0]["classification"] == "private"
    # Unauthenticated -> 401; any role may call it (junior included).
    assert client.post("/api/v1/scans/validate",
                       json={"targets": ["192.168.1.1"]}).status_code == 401
    junior = _make_user(client, auth_headers, "junior1", "junior")
    r = client.post("/api/v1/scans/validate",
                    json={"targets": ["192.168.1.1"]}, headers=junior)
    assert r.status_code == 200, r.text


def test_scan_public_target_accepted_no_confirmation(client, auth_headers):
    # Public targets need no toggle and no confirmation (2026-11-29):
    # a plain POST creates the scan, and the public scan is still
    # audit-logged (scan_created_public).
    r = client.post("/api/v1/scans", json={"targets": ["8.8.8.8"]},
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    r = client.get("/api/v1/logs?limit=50", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert any(row.get("action") == "scan_created_public"
               for row in r.json()), r.text


def test_scan_loopback_now_blocked(client, auth_headers):
    r = client.post("/api/v1/scans", json={"targets": ["127.0.0.1"]},
                    headers=auth_headers)
    assert r.status_code == 400, r.text
    assert "blocked" in r.text.lower()


# --- target presets ----------------------------------------------------

def test_presets_crud(client, auth_headers):
    r = client.post("/api/v1/target-presets",
                    json={"name": "lan", "targets": ["192.168.1.0/24"],
                          "description": "LAN"}, headers=auth_headers)
    assert r.status_code == 201, r.text
    pid = r.json()["id"]
    assert r.json()["targets"] == ["192.168.1.0/24"]
    r = client.get("/api/v1/target-presets", headers=auth_headers)
    assert r.status_code == 200 and len(r.json()) == 1
    r = client.get(f"/api/v1/target-presets/{pid}", headers=auth_headers)
    assert r.status_code == 200, r.text
    # Duplicate name -> 400; blocked targets -> 400; public targets
    # are accepted (2026-11-29).
    r = client.post("/api/v1/target-presets",
                    json={"name": "lan", "targets": ["10.0.0.0/8"]},
                    headers=auth_headers)
    assert r.status_code == 400, r.text
    r = client.post("/api/v1/target-presets",
                    json={"name": "wan", "targets": ["8.8.8.8"]},
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    r = client.post("/api/v1/target-presets",
                    json={"name": "loop", "targets": ["127.0.0.1"]},
                    headers=auth_headers)
    assert r.status_code == 400, r.text
    # Update + delete.
    r = client.put(f"/api/v1/target-presets/{pid}",
                   json={"targets": ["10.0.0.0/24"]}, headers=auth_headers)
    assert r.status_code == 200 and r.json()["targets"] == ["10.0.0.0/24"], r.text
    r = client.delete(f"/api/v1/target-presets/{pid}", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert client.get(f"/api/v1/target-presets/{pid}",
                      headers=auth_headers).status_code == 404


def test_presets_require_network_admin_or_admin(client, auth_headers):
    junior = _make_user(client, auth_headers, "junior2", "junior")
    r = client.post("/api/v1/target-presets",
                    json={"name": "x", "targets": ["192.168.1.1"]},
                    headers=junior)
    assert r.status_code == 403, r.text


def test_preset_scan_still_works_after_allowlist_change(client, auth_headers):
    # The allowlist is inert (2026-11-29): narrowing it must NOT
    # break a preset scan.
    r = client.post("/api/v1/target-presets",
                    json={"name": "lan", "targets": ["192.168.1.0/24"]},
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    pid = r.json()["id"]
    r = client.post("/api/v1/scans", json={"preset_id": pid},
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    assert r.json()["targets"] == ["192.168.1.0/24"]
    r = client.put("/api/v1/settings",
                   json={"allowed_target_networks": "10.0.0.0/8"},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    r = client.post("/api/v1/scans", json={"preset_id": pid},
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    assert r.json()["targets"] == ["192.168.1.0/24"]


# --- schedules: creation + run-time re-validation ----------------------

def test_schedule_public_target_needs_no_confirmation(client, auth_headers):
    # Public schedules need no toggle and no confirmation (2026-11-29).
    r = client.post("/api/v1/schedules",
                    json={"name": "wan", "targets": ["8.8.8.8"],
                          "schedule_type": "daily"}, headers=auth_headers)
    assert r.status_code == 201, r.text


def test_scheduler_revalidates_before_dispatch(client, auth_headers):
    """A schedule whose targets are BLOCKED must fail loudly at dispatch
    (last_status failed + notification), not silently skip and not
    dispatch. Narrowing the (inert) allowlist must NOT stop a dispatch
    any more (2026-11-29)."""
    from datetime import datetime, timedelta

    from backend.app.database import SessionLocal
    from backend.app.models import ScheduledScan
    from scheduler.scheduler import check_due_schedules

    import worker.celery_app as ca
    orig = ca.celery_app.send_task
    sent: list = []
    ca.celery_app.send_task = lambda *a, **k: sent.append(a)  # type: ignore
    try:
        db = SessionLocal()
        try:
            past = datetime.utcnow() - timedelta(minutes=5)
            s = ScheduledScan(name="lan-daily", targets=["192.168.1.0/24"],
                              schedule_type="interval", interval_minutes=60,
                              enabled=True, next_run=past)
            db.add(s)
            db.commit()
            # In scope: dispatches.
            out = check_due_schedules()
            assert str(s.id) in out["dispatched"], out
            assert sent, sent
            # Narrow the allowlist: dispatch must STILL happen.
            _set_scope(db, allowed="10.0.0.0/8")
            sent.clear()
            s.next_run = datetime.utcnow() - timedelta(minutes=5)
            s.last_status = "queued"
            db.commit()
            out = check_due_schedules()
            assert str(s.id) in out["dispatched"], out
            assert sent, sent
            # A blocked target fails loudly instead.
            s.targets = ["127.0.0.1"]
            sent.clear()
            s.next_run = datetime.utcnow() - timedelta(minutes=5)
            s.last_status = "queued"
            db.commit()
            out = check_due_schedules()
            assert str(s.id) not in out["dispatched"], out
            assert str(s.id) in out["skipped"], out
            assert not [a for a in sent if "run_scheduled_scan" in str(a)], sent
            db.refresh(s)
            assert s.last_status == "failed", s.last_status
        finally:
            db.close()
    finally:
        ca.celery_app.send_task = orig  # type: ignore


def test_run_scheduled_scan_revalidates(client, auth_headers):
    """worker run_scheduled_scan must also re-validate before creating
    the scan row: a BLOCKED-target schedule fails loudly, no scan row.
    (Narrowing the allowlist no longer fails anything — 2026-11-29.)"""
    from datetime import datetime, timedelta

    from backend.app.database import SessionLocal
    from backend.app.models import Scan, ScheduledScan
    from worker.tasks import run_scheduled_scan

    import worker.celery_app as ca
    orig = ca.celery_app.send_task
    ca.celery_app.send_task = lambda *a, **k: None  # type: ignore
    try:
        db = SessionLocal()
        try:
            s = ScheduledScan(name="lan-once", targets=["127.0.0.1"],
                              schedule_type="once", enabled=True,
                              next_run=datetime.utcnow() - timedelta(minutes=1))
            db.add(s)
            db.commit()
            with pytest.raises(RuntimeError, match="scope"):
                run_scheduled_scan.run(str(s.id))
            db.refresh(s)
            assert s.last_status == "failed", s.last_status
            assert db.query(Scan).filter(
                Scan.targets == ["127.0.0.1"]).count() == 0
        finally:
            db.close()
    finally:
        ca.celery_app.send_task = orig  # type: ignore


# --- run-time re-validation still uses the stored scan context --------
# Live bug 2026-11-28: a confirmed public scan (da2164b9) was created
# fine (201) but FAILED at run time, because build_nmap_args() called
# validate_targets() bare and the post-Nmap stages did the same. The
# stored confirmation and creator role are still threaded through
# every call on the run path (scope.scan_validation_kwargs) — and
# since the public checks were removed (2026-11-29) a public scan
# must complete whether or not that context is passed.

_FAKE_PUBLIC_NMAP_XML = '''<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" version="7.95">
<host><status state="up"/><address addr="80.195.187.87" addrtype="ipv4"/>
<hostnames><hostname name="public.example" type="PTR"/></hostnames>
<ports>
<port protocol="tcp" portid="80"><state state="open"/><service name="http" product="nginx" version="1.18.0"/></port>
</ports></host>
<runstats><finished time="1793000001" elapsed="1.00" exit="success"/><hosts up="1" down="0" total="1"/></runstats>
</nmaprun>
'''

_FAKE_NMAP_SCRIPT = '''#!/usr/bin/env python3
import sys
argv = sys.argv[1:]
out = argv[argv.index("-oX") + 1]
with open(out, "w") as f:
    f.write(open(%r).read())
print("Nmap scan report")
'''


def test_build_nmap_args_passes_scan_context(db):
    from scanner.nmap_runner import build_nmap_args
    s = _db_session()
    try:
        # Public targets build with no context at all now (2026-11-29).
        argv = build_nmap_args(targets=["8.8.8.8"], scan_type="quick")
        assert "8.8.8.8" in argv and "-sn" in argv
        # ... and with the scan's context (superadmin + confirmed).
        argv = build_nmap_args(targets=["8.8.8.8"], scan_type="quick",
                               role="superadmin", public_confirmed=True, db=s)
        assert "8.8.8.8" in argv and "-sn" in argv
        # Blocked targets still fail at build time.
        with pytest.raises(TargetValidationError, match="blocked"):
            build_nmap_args(targets=["127.0.0.1"], scan_type="quick")
    finally:
        s.close()


def test_scan_validation_kwargs_resolves_creator(client, auth_headers):
    from backend.app.models import Scan, ScanStatus, User
    from backend.app.services.scope import scan_validation_kwargs
    s = _db_session()
    try:
        admin = s.query(User).filter(User.username == "admin").first()
        assert admin is not None
        scan = Scan(scan_type="quick", targets=["8.8.8.8"],
                    status=ScanStatus.PENDING, public_confirmed=True,
                    created_by=admin.id)
        s.add(scan)
        s.commit()
        ctx = scan_validation_kwargs(s, scan)
        assert ctx["public_confirmed"] is True
        assert ctx["user"] is not None and ctx["user"].id == admin.id
        _set_scope(s, allow_public=True)
        validate_targets(["8.8.8.8"], **ctx)  # must not raise
    finally:
        s.close()


def test_stage_validators_accept_scan_context(db):
    from scanner.nuclei_runner import validate_nuclei_targets
    from scanner.zap_runner import validate_zap_targets
    s = _db_session()
    try:
        # Public targets validate bare now (2026-11-29), and with context.
        validate_nuclei_targets(["http://8.8.8.8:80"])
        validate_nuclei_targets(["http://8.8.8.8:80"], role="superadmin",
                                public_confirmed=True, db=s)
        zap_target = [{"host": "8.8.8.8", "port": 80,
                       "url": "http://8.8.8.8:80", "scheme": "http"}]
        validate_zap_targets(zap_target)
        validate_zap_targets(zap_target, role="manager",
                             public_confirmed=True, db=s)
        # Blocked targets still fail.
        with pytest.raises(TargetValidationError, match="blocked"):
            validate_nuclei_targets(["http://127.0.0.1:80"])
        with pytest.raises(TargetValidationError, match="blocked"):
            validate_zap_targets([{"host": "127.0.0.1", "port": 80,
                                  "url": "http://127.0.0.1:80",
                                  "scheme": "http"}])
    finally:
        s.close()


def test_run_scan_public_target_completes(
        client, auth_headers, tmp_path, monkeypatch):
    """End-to-end regression test for the live da2164b9 failure: a
    public scan must COMPLETE, not fail at run time in
    build_nmap_args' re-validation. (Public checks removed 2026-11-29,
    so no confirmation is needed any more — the stored
    public_confirmed=True here is inert.)"""
    from backend.app.models import Device, Scan, ScanStatus, User
    from scanner.nmap_runner import run_scan as _run_scan

    xml_path = tmp_path / "fake.xml"
    xml_path.write_text(_FAKE_PUBLIC_NMAP_XML)
    fake_nmap = tmp_path / "fake-nmap"
    fake_nmap.write_text(_FAKE_NMAP_SCRIPT % str(xml_path))
    fake_nmap.chmod(0o755)
    monkeypatch.setenv("NMAP_PATH", str(fake_nmap))
    monkeypatch.setenv("SCAN_OUTPUT_DIR", str(tmp_path))
    db = _db_session()
    try:
        _set_scope(db, allow_public=True)
        admin = db.query(User).filter(User.username == "admin").first()
        assert admin is not None
        scan = Scan(scan_type="quick", targets=["80.195.187.87"],
                    status=ScanStatus.PENDING, public_confirmed=True,
                    created_by=admin.id)
        db.add(scan)
        db.commit()
        scan_id = scan.id
        out = _run_scan(scan_id)
        assert out["hosts"] == 1 and out["ports"] == 1, out
        db.expire_all()
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        assert scan.status == ScanStatus.COMPLETED, scan.error
        dev = db.query(Device).filter(Device.ip == "80.195.187.87").first()
        assert dev is not None
    finally:
        db.close()
