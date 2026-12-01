"""WS-D tests: default-credential checks + external exposure.

No real network calls anywhere: login attempts are monkeypatched
fakes, the public-IP lookup uses an injectable opener, and port
connects use an injectable connector. The SSH path is tested both
ways — with a fake paramiko module injected into sys.modules, and
without paramiko (banner-only, "not testable").
"""
import importlib.util
import sys
import types
import uuid
from pathlib import Path

import pytest

from backend.app.database import SessionLocal
from backend.app.models import Device, ExposureCheck, Port, Scan, ScanStatus, VulnerabilityFinding
from backend.app.schemas import ScanCreate
from scanner import default_creds as dc
from scanner.default_creds import (
    DEFAULT_CREDENTIALS, MAX_ATTEMPTS_PER_SERVICE, build_default_creds_targets,
    check_service, run_default_creds_stage,
)

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture()
def auth_override(client, db):
    """Auth for the API tests below WITHOUT going through POST /login.

    These tests verify WS-D endpoints, not login, so they create the
    admin via POST /setup and override get_current_user — which
    require_permission() also depends on — with that user (role
    eager-loaded, since the permission check reads user.role).
    """
    from sqlalchemy.orm import joinedload

    from backend.app.auth import get_current_user
    from backend.app.main import app
    from backend.app.models import User

    r = client.post("/api/v1/setup", json={
        "username": "admin", "email": "admin@example.com", "password": "Str0ngPass!"})
    assert r.status_code in (200, 201), r.text
    session = SessionLocal()
    user = (session.query(User).options(joinedload(User.role))
            .filter(User.username == "admin").first())
    assert user is not None
    session.expunge(user)
    session.close()
    app.dependency_overrides[get_current_user] = lambda: user
    yield {"Authorization": "Bearer test-override"}
    app.dependency_overrides.clear()


# --- The credential list + caps -------------------------------------------------

def test_default_credential_list_is_exactly_the_documented_eight():
    assert DEFAULT_CREDENTIALS == (
        ("admin", "admin"),
        ("admin", "password"),
        ("root", "root"),
        ("admin", "1234"),
        ("admin", "admin123"),
        ("user", "user"),
        ("root", "password"),
        ("admin", "12345"),
    )
    assert MAX_ATTEMPTS_PER_SERVICE == 3


def test_build_targets_only_open_ports_on_known_services():
    hosts = [
        {"ip": "192.168.1.10", "ports": [
            {"port": 22, "protocol": "tcp", "state": "open", "service": "ssh"},
            {"port": 80, "protocol": "tcp", "state": "open", "service": "http"},
            {"port": 443, "protocol": "tcp", "state": "closed", "service": "https"},
            {"port": 9999, "protocol": "tcp", "state": "open", "service": "unknown"},
            {"port": 53, "protocol": "udp", "state": "open", "service": "domain"},
        ]},
        {"ip": "192.168.1.11", "ports": [
            {"port": 21, "protocol": "tcp", "state": "open", "service": "ftp"},
        ]},
    ]
    assert build_default_creds_targets(hosts) == [
        {"host": "192.168.1.10", "port": 22, "service": "ssh", "use_tls": None},
        {"host": "192.168.1.10", "port": 80, "service": "http", "use_tls": None},
        {"host": "192.168.1.11", "port": 21, "service": "ftp", "use_tls": None},
    ]


def test_build_targets_falls_back_to_detected_service_name():
    """A port outside SERVICE_PORTS is still tested when nmap identified
    the service on it as one of the four testable families (live gap:
    an HTTP admin panel on 18080 was skipped even though nmap reported
    service=http). Unknown/unidentified services are still skipped."""
    hosts = [
        {"ip": "192.168.1.10", "ports": [
            {"port": 18080, "protocol": "tcp", "state": "open", "service": "http"},
            {"port": 18081, "protocol": "tcp", "state": "open", "service": "https"},
            {"port": 2222, "protocol": "tcp", "state": "open", "service": "ssh"},
            {"port": 18082, "protocol": "tcp", "state": "open", "service": "mysql"},
            {"port": 18083, "protocol": "tcp", "state": "open", "service": ""},
            {"port": 18084, "protocol": "tcp", "state": "open"},
        ]},
    ]
    assert build_default_creds_targets(hosts) == [
        {"host": "192.168.1.10", "port": 18080, "service": "http", "use_tls": False},
        {"host": "192.168.1.10", "port": 18081, "service": "http", "use_tls": True},
        {"host": "192.168.1.10", "port": 2222, "service": "ssh", "use_tls": False},
    ]


def test_build_targets_alt_http_ports():
    """8000/9000 are in SERVICE_PORTS (common alt-HTTP admin ports)."""
    hosts = [{"ip": "192.168.1.10", "ports": [
        {"port": 8000, "protocol": "tcp", "state": "open", "service": "http-alt"},
        {"port": 9000, "protocol": "tcp", "state": "open", "service": "http"},
    ]}]
    assert build_default_creds_targets(hosts) == [
        {"host": "192.168.1.10", "port": 8000, "service": "http", "use_tls": None},
        {"host": "192.168.1.10", "port": 9000, "service": "http", "use_tls": None},
    ]


def test_http_tls_selection(monkeypatch):
    """use_tls=True forces HTTPS, False forces plain HTTP, None keeps
    the old port rule (443 -> TLS, 18080 -> plain)."""
    import http.client

    seen: list[str] = []

    class FakeResp:
        status = 401

        def getheader(self, name):
            return "Basic realm=\"x\"" if name == "WWW-Authenticate" else None

        def read(self):
            return b""

    def make_conn(kind):
        class FakeConn:
            def __init__(self, *a, **k):
                seen.append(kind)

            def request(self, *a, **k):
                pass

            def getresponse(self):
                return FakeResp()

            def close(self):
                pass

        return FakeConn

    monkeypatch.setattr(http.client, "HTTPConnection", make_conn("http"))
    monkeypatch.setattr(http.client, "HTTPSConnection", make_conn("https"))
    assert dc._http_advertises_basic_auth("192.168.1.10", 18081, use_tls=True) is True
    assert dc._http_advertises_basic_auth("192.168.1.10", 443, use_tls=False) is True
    assert dc._http_advertises_basic_auth("192.168.1.10", 443) is True
    assert dc._http_advertises_basic_auth("192.168.1.10", 18080) is True
    assert seen == ["https", "http", "https", "http"]


# --- Attempt cap + stop-at-first-success --------------------------------------

def test_attempt_cap_enforced(monkeypatch):
    """At most 3 attempts per service, even though the list has 8."""
    monkeypatch.setattr(dc, "ATTEMPT_DELAY_SECONDS", 0)
    calls: list[tuple[str, str]] = []

    def fake_ftp(host, port, user, password):
        calls.append((user, password))
        return False

    monkeypatch.setattr(dc, "_try_ftp", fake_ftp)
    out = check_service("192.168.1.10", 21, "ftp")
    assert out["outcome"] == "auth_failed"
    assert out["attempts"] == 3
    assert calls == list(DEFAULT_CREDENTIALS[:3])


def test_stop_at_first_success(monkeypatch):
    monkeypatch.setattr(dc, "ATTEMPT_DELAY_SECONDS", 0)
    calls: list[tuple[str, str]] = []

    def fake_ftp(host, port, user, password):
        calls.append((user, password))
        return len(calls) == 2  # second pair works

    monkeypatch.setattr(dc, "_try_ftp", fake_ftp)
    out = check_service("192.168.1.10", 21, "ftp")
    assert out["outcome"] == "success"
    assert out["username"] == "admin" and out["attempts"] == 2
    assert len(calls) == 2  # stopped — the remaining pairs were never tried


def test_connection_failure_is_not_testable_not_a_finding(monkeypatch):
    monkeypatch.setattr(dc, "_try_ftp", lambda *a: None)
    out = check_service("192.168.1.10", 21, "ftp")
    assert out["outcome"] == "not_testable"
    assert out["attempts"] == 1  # stops at once — retrying would fail the same way


# --- SSH: paramiko present vs absent ------------------------------------------

def _install_fake_paramiko(monkeypatch, *, succeed: bool):
    fake = types.ModuleType("paramiko")

    class AuthenticationException(Exception):
        pass

    class AutoAddPolicy:
        pass

    class FakeClient:
        def set_missing_host_key_policy(self, policy):
            pass

        def connect(self, *a, **k):
            if not succeed:
                raise AuthenticationException("auth failed")

        def close(self):
            pass

    fake.AuthenticationException = AuthenticationException
    fake.AutoAddPolicy = AutoAddPolicy
    fake.SSHClient = FakeClient
    monkeypatch.setitem(sys.modules, "paramiko", fake)
    return fake


def test_ssh_login_via_paramiko_success_and_auth_failure(monkeypatch):
    _install_fake_paramiko(monkeypatch, succeed=True)
    assert dc._try_ssh("192.168.1.10", 22, "admin", "admin") is True
    _install_fake_paramiko(monkeypatch, succeed=False)
    assert dc._try_ssh("192.168.1.10", 22, "admin", "admin") is False


def test_ssh_without_paramiko_is_banner_only_not_testable(monkeypatch):
    # Simulate paramiko being absent by patching the availability check
    # itself: deleting sys.modules does NOT block a fresh import when
    # paramiko IS installed (it is, via backend/requirements.txt), so
    # the old delitem approach passed only in venvs without it.
    monkeypatch.setattr(dc, "_paramiko_available", lambda: False)
    assert dc._paramiko_available() is False
    monkeypatch.setattr(dc, "_ssh_banner", lambda h, p: "SSH-2.0-OpenSSH_9.6")
    out = check_service("192.168.1.10", 22, "ssh")
    assert out["outcome"] == "not_testable"
    assert out["attempts"] == 0
    assert "paramiko" in (out["reason"] or "")
    # And when even the banner cannot be read, it is still not_testable.
    monkeypatch.setattr(dc, "_ssh_banner", lambda h, p: None)
    out = check_service("192.168.1.10", 22, "ssh")
    assert out["outcome"] == "not_testable" and out["attempts"] == 0


# --- HTTP Basic: only when advertised ------------------------------------------

def test_http_only_tested_when_basic_auth_advertised(monkeypatch):
    monkeypatch.setattr(dc, "_http_advertises_basic_auth", lambda h, p, **k: False)
    called: list = []
    monkeypatch.setattr(dc, "_try_http_basic",
                        lambda *a, **k: called.append(a) or True)
    out = check_service("192.168.1.10", 80, "http")
    assert out["outcome"] == "not_testable"
    assert called == []  # no credential was ever sent
    assert "Basic auth" in (out["reason"] or "")


# --- Severity -------------------------------------------------------------------

def test_severity_critical_for_root_admin_on_ssh_telnet_http():
    assert dc._severity_for("ssh", "root") == "critical"
    assert dc._severity_for("ssh", "admin") == "critical"
    assert dc._severity_for("telnet", "admin") == "critical"
    assert dc._severity_for("http", "admin") == "critical"
    assert dc._severity_for("ftp", "admin") == "high"
    assert dc._severity_for("ssh", "user") == "high"
    assert dc._severity_for("http", "user") == "high"


# --- Stage: skip-when-finding-exists + finding storage -------------------------

def _seed_scan(db):
    dev = Device(ip="192.168.1.10", hostname="nas.local", status="active")
    db.add(dev)
    scan = Scan(scan_type="standard", targets=["192.168.1.10"],
                status=ScanStatus.RUNNING, default_creds_check=True)
    db.add(scan)
    db.commit()
    return scan


def test_stage_stores_finding_and_skips_when_open_finding_exists(db, monkeypatch):
    monkeypatch.setattr(dc, "ATTEMPT_DELAY_SECONDS", 0)
    monkeypatch.setattr(dc, "_try_ftp", lambda *a: True)  # admin/admin works
    hosts = [{"ip": "192.168.1.10", "ports": [
        {"port": 21, "protocol": "tcp", "state": "open", "service": "ftp"}]}]
    session = SessionLocal()
    try:
        scan = _seed_scan(session)
        out = run_default_creds_stage(session, scan, hosts)
        assert out["findings"] == 1 and out["tested"] == 1 and out["skipped"] == 0
        row = session.query(VulnerabilityFinding).filter(
            VulnerabilityFinding.source == "default-creds").first()
        assert row is not None
        assert row.severity == "high"  # ftp + admin -> high, not critical
        assert row.template_id == "default-creds/ftp"
        assert row.host == "192.168.1.10" and row.port == 21
        assert row.remediation.startswith("Change the default password immediately")
        assert "CWE-798" in (row.reference or "")
        # Second run: the open finding exists, so the service is skipped
        # and no second finding is stored.
        out2 = run_default_creds_stage(session, scan, hosts)
        assert out2["findings"] == 0 and out2["skipped"] == 1 and out2["tested"] == 0
        assert session.query(VulnerabilityFinding).filter(
            VulnerabilityFinding.source == "default-creds").count() == 1
        # Archiving the finding re-opens the service for testing.
        row.archived = True
        session.commit()
        out3 = run_default_creds_stage(session, scan, hosts)
        assert out3["findings"] == 1 and out3["skipped"] == 0
    finally:
        session.close()


def test_stage_critical_for_root_ssh_and_never_fails_on_untestable(db, monkeypatch):
    monkeypatch.setattr(dc, "ATTEMPT_DELAY_SECONDS", 0)
    monkeypatch.setattr(dc, "_paramiko_available", lambda: True)
    # root/root is the 3rd pair: first two fail, third succeeds.
    monkeypatch.setattr(dc, "_try_ssh",
                        lambda h, p, u, pw: (u, pw) == ("root", "root"))
    # FTP is unreachable: not testable, must not fail the stage.
    monkeypatch.setattr(dc, "_try_ftp", lambda *a: None)
    hosts = [{"ip": "192.168.1.10", "ports": [
        {"port": 22, "protocol": "tcp", "state": "open", "service": "ssh"},
        {"port": 21, "protocol": "tcp", "state": "open", "service": "ftp"},
    ]}]
    session = SessionLocal()
    try:
        scan = _seed_scan(session)
        out = run_default_creds_stage(session, scan, hosts)
        assert out["findings"] == 1 and out["not_testable"] == 1
        row = session.query(VulnerabilityFinding).filter(
            VulnerabilityFinding.source == "default-creds").first()
        assert row.severity == "critical"  # root on SSH
        assert "root" in (row.plain_summary or "")
    finally:
        session.close()


def test_stage_accepts_public_target(db, monkeypatch):
    # Public scope checks were removed 2026-11-29: a public target no
    # longer raises before any login attempt — the stage runs. The
    # credential check itself is faked (no real network in tests).
    calls = []

    def fake_check(host, port, service, use_tls=None):
        calls.append((host, port, service))
        return {"outcome": "not_testable", "reason": "fake: no network in tests"}

    monkeypatch.setattr(dc, "check_service", fake_check)
    session = SessionLocal()
    try:
        scan = _seed_scan(session)
        out = run_default_creds_stage(session, scan, [{"ip": "8.8.8.8", "ports": [
            {"port": 22, "protocol": "tcp", "state": "open", "service": "ssh"}]}])
        assert calls == [("8.8.8.8", 22, "ssh")], "stage must reach the check for a public target"
        assert out["targets"] == 1 and out["not_testable"] == 1, out
        assert out["findings"] == 0
    finally:
        session.close()


# --- ScanCreate default: ON for vuln scans, OFF otherwise ----------------------

def test_scan_create_default_creds_default():
    assert ScanCreate(targets=["192.168.1.10"], scan_type="vuln").default_creds_check is True
    assert ScanCreate(targets=["192.168.1.10"], scan_type="vulnerability").default_creds_check is True
    assert ScanCreate(targets=["192.168.1.10"], scan_type="standard",
                      vulnerability_scan=True).default_creds_check is True
    assert ScanCreate(targets=["192.168.1.10"], scan_type="standard").default_creds_check is False
    assert ScanCreate(targets=["192.168.1.10"], scan_type="quick").default_creds_check is False
    # An explicit value always wins over the default.
    assert ScanCreate(targets=["192.168.1.10"], scan_type="vuln",
                      default_creds_check=False).default_creds_check is False
    assert ScanCreate(targets=["192.168.1.10"], scan_type="standard",
                      default_creds_check=True).default_creds_check is True


def test_scan_create_api_echoes_default_creds_flag(client, auth_override):
    # NOTE: 127.0.0.1 is blocked by the scope policy (another
    # workstream: loopback is never scannable), so this uses a LAN IP.
    r = client.post("/api/v1/scans", json={"targets": ["192.168.1.10"], "scan_type": "vuln"},
                    headers=auth_override)
    assert r.status_code == 201, r.text
    assert r.json()["default_creds_check"] is True
    assert r.json()["vulnerability_scan"] is True


def test_findings_source_filter_accepts_default_creds(client, auth_override, db):
    session = SessionLocal()
    try:
        scan = _seed_scan(session)
        session.add(VulnerabilityFinding(
            scan_id=scan.id, host="192.168.1.10", port=22,
            template_id="default-creds/ssh", name="Default credentials work on ssh",
            severity="critical", source="default-creds"))
        session.commit()
    finally:
        session.close()
    r = client.get("/api/v1/findings?source=default-creds", headers=auth_override)
    assert r.status_code == 200, r.text
    assert len(r.json()) == 1 and r.json()[0]["source"] == "default-creds"
    r = client.get("/api/v1/findings/summary", headers=auth_override)
    assert r.status_code == 200, r.text
    assert r.json()["by_source"]["default-creds"] == 1


# --- Exposure: port validation ---------------------------------------------------

def test_validate_ports():
    from backend.app.services.exposure import MAX_PORTS_PER_CHECK, validate_ports

    assert validate_ports([22, 80, 443]) == [22, 80, 443]
    assert validate_ports([80, 80, 22]) == [80, 22]
    assert validate_ports(None) == []
    for bad in (0, 65536, -1, "abc", 22.5, True):
        with pytest.raises(ValueError):
            validate_ports([bad])
    with pytest.raises(ValueError):
        validate_ports("22,80")
    with pytest.raises(ValueError):
        validate_ports(list(range(1, MAX_PORTS_PER_CHECK + 2)))


# --- Exposure: public-IP lookup --------------------------------------------------

class _FakeResp:
    def __init__(self, text):
        self._text = text

    def read(self):
        return self._text.encode()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def test_lookup_public_ip_ipify_then_fallback():
    from backend.app.services.exposure import lookup_public_ip

    def opener_ipify(url, timeout=None):
        assert "ipify" in url
        return _FakeResp("203.0.113.7\n")

    assert lookup_public_ip(opener=opener_ipify) == "203.0.113.7"

    def opener_fallback(url, timeout=None):
        if "ipify" in url:
            raise ConnectionError("ipify down")
        assert "amazonaws" in url
        return _FakeResp("198.51.100.42")

    assert lookup_public_ip(opener=opener_fallback) == "198.51.100.42"

    def opener_bad(url, timeout=None):
        return _FakeResp("not-an-ip")

    assert lookup_public_ip(opener=opener_bad) is None


# --- Exposure: check + recording --------------------------------------------------

def test_exposure_check_records_results_and_warns_on_risky(db):
    from backend.app.services.exposure import run_exposure_check

    def opener(url, timeout=None):
        return _FakeResp("203.0.113.7")

    def connector(addr, timeout=None):
        port = addr[1]
        if port in (23, 80):
            class Sock:
                def close(self):
                    pass
            return Sock()
        raise OSError("refused")

    session = SessionLocal()
    try:
        dev = Device(ip="192.168.1.10", hostname="nas.local", status="active")
        session.add(dev)
        session.flush()
        session.add(Port(device_id=dev.id, port=23, protocol="tcp", state="open",
                         service_name="telnet"))
        session.add(Port(device_id=dev.id, port=80, protocol="tcp", state="open",
                         service_name="http"))
        session.commit()
        out = run_exposure_check(session, ports=[23, 80, 443],
                                 opener=opener, connector=connector)
        assert out["public_ip"] == "203.0.113.7"
        by_port = {r["port"]: r for r in out["results"]}
        assert by_port[23]["reachable"] is True and by_port[23]["risky"] is True
        assert by_port[23]["known_on_lan"] is True
        assert by_port[80]["reachable"] is True and by_port[80]["risky"] is False
        assert by_port[443]["reachable"] is False
        assert any("23" in w and "Telnet" in w for w in out["warnings"])
        assert "can still be open to the outside" in out["caveat"]
        rows = session.query(ExposureCheck).all()
        assert len(rows) == 3
        assert {r.port for r in rows} == {23, 80, 443}
        assert all(r.public_ip == "203.0.113.7" for r in rows)
        assert session.query(ExposureCheck).filter(
            ExposureCheck.port == 23).first().reachable is True
    finally:
        session.close()


def test_exposure_check_defaults_to_known_lan_ports(db):
    from backend.app.services.exposure import run_exposure_check

    def opener(url, timeout=None):
        return _FakeResp("203.0.113.7")

    session = SessionLocal()
    try:
        dev = Device(ip="192.168.1.10", hostname="nas.local", status="active")
        session.add(dev)
        session.flush()
        session.add(Port(device_id=dev.id, port=8080, protocol="tcp", state="open"))
        session.add(Port(device_id=dev.id, port=22, protocol="tcp", state="closed"))
        session.commit()
        out = run_exposure_check(session, opener=opener,
                                 connector=lambda *a, **k: (_ for _ in ()).throw(OSError("x")))
        assert [r["port"] for r in out["results"]] == [8080]
    finally:
        session.close()


def test_exposure_check_fails_without_public_ip():
    from backend.app.services.exposure import run_exposure_check

    session = SessionLocal()
    try:
        with pytest.raises(RuntimeError, match="public IP"):
            run_exposure_check(session, ports=[80],
                               opener=lambda *a, **k: (_ for _ in ()).throw(OSError("down")))
    finally:
        session.close()


# --- Exposure API: rejection + latest -------------------------------------------

def test_exposure_api_rejects_other_ip_and_serves_latest(client, auth_override, monkeypatch):
    import backend.app.api.v1.exposure as exposure_api
    from backend.app.auth import get_current_user
    from backend.app.main import app

    monkeypatch.setattr(exposure_api, "lookup_public_ip", lambda: "203.0.113.7")
    # Unauthenticated -> 401 (drop the test override for this one call).
    saved = app.dependency_overrides.pop(get_current_user)
    assert client.get("/api/v1/exposure").status_code == 401
    app.dependency_overrides[get_current_user] = saved
    # No check has run yet.
    r = client.get("/api/v1/exposure", headers=auth_override)
    assert r.status_code == 200, r.text
    assert r.json()["has_check"] is False
    assert r.json()["public_ip"] == "203.0.113.7"
    # A request naming any other IP/host is rejected 400.
    for body in ({"ports": [80], "ip": "8.8.8.8"},
                 {"ports": [80], "host": "example.com"},
                 {"ports": [80], "ip": "198.51.100.1"}):
        r = client.post("/api/v1/exposure/check", json=body, headers=auth_override)
        assert r.status_code == 400, (body, r.text)
    # Bad ports -> 400.
    r = client.post("/api/v1/exposure/check", json={"ports": [0]}, headers=auth_override)
    assert r.status_code == 400, r.text
    # Naming the looked-up public IP itself is allowed.
    monkeypatch.setattr(exposure_api, "run_exposure_check",
                        lambda db, ports=None, public_ip=None: {
                            "public_ip": "203.0.113.7", "checked_at": "2026-11-28T00:00:00",
                            "results": [{"port": 80, "protocol": "tcp", "reachable": False,
                                         "known_on_lan": True, "risky": False, "service": "HTTP"}],
                            "warnings": [], "caveat": "caveat text"})
    r = client.post("/api/v1/exposure/check", json={"ports": [80], "ip": "203.0.113.7"},
                    headers=auth_override)
    assert r.status_code == 200, r.text
    assert r.json()["public_ip"] == "203.0.113.7"
    assert r.json()["results"][0]["port"] == 80


def test_exposure_api_get_returns_latest_stored_check(client, auth_override, monkeypatch, db):
    import backend.app.api.v1.exposure as exposure_api

    monkeypatch.setattr(exposure_api, "lookup_public_ip", lambda: "203.0.113.7")
    session = SessionLocal()
    try:
        from datetime import datetime as _dt

        session.add(ExposureCheck(public_ip="203.0.113.7", port=23, protocol="tcp",
                                  reachable=True, checked_at=_dt(2026, 11, 28)))
        session.add(ExposureCheck(public_ip="203.0.113.7", port=80, protocol="tcp",
                                  reachable=False, checked_at=_dt(2026, 11, 28)))
        session.commit()
    finally:
        session.close()
    r = client.get("/api/v1/exposure", headers=auth_override)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["has_check"] is True
    assert [x["port"] for x in body["results"]] == [23, 80]
    assert body["results"][0]["reachable"] is True
    assert any("23" in w for w in body["warnings"])
    assert "can still be open to the outside" in body["caveat"]


# --- Migration 0014 ---------------------------------------------------------------

def _load_migration_0014():
    spec = importlib.util.spec_from_file_location(
        "m0014_ws_d", str(ROOT / "backend/alembic/versions/0014_default_creds_exposure.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_migration_0014_creates_table_and_column_on_sqlite():
    """Execute the real 0014 upgrade()/downgrade() against SQLite.
    Chain wired by the coordinator 2026-11-28 (0013 -> 0014) — this
    asserts the reserved number and the DDL, not the chain position."""
    from sqlalchemy import create_engine, inspect, text
    from alembic.runtime.migration import MigrationContext
    from alembic.operations import Operations

    mod = _load_migration_0014()
    assert mod.revision == "0014"
    assert mod.down_revision == "0013"  # wired by coordinator 2026-11-28
    eng = create_engine("sqlite://")
    with eng.begin() as conn:
        conn.execute(text("CREATE TABLE scans (id CHAR(32) PRIMARY KEY, scan_type VARCHAR(50))"))
        ctx = MigrationContext.configure(conn)
        with ctx.begin_transaction():
            with Operations.context(ctx):
                mod.upgrade()
        insp = inspect(eng)
        assert "exposure_checks" in insp.get_table_names()
        cols = {c["name"] for c in insp.get_columns("exposure_checks")}
        assert cols == {"id", "public_ip", "port", "protocol", "reachable",
                        "checked_at", "scan_id"}, cols
        assert "default_creds_check" in {c["name"] for c in insp.get_columns("scans")}
        with ctx.begin_transaction():
            with Operations.context(ctx):
                mod.downgrade()
        insp = inspect(eng)
        assert "exposure_checks" not in insp.get_table_names()
        assert "default_creds_check" not in {c["name"] for c in insp.get_columns("scans")}
