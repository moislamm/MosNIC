"""Scan-engine runs (masscan / ZMap) by hostname: PQDN / FQDN /
domain / wildcard (MosNIC 1.10.1).

The create path already expanded names via scope.expand_targets +
enforce (backend/app/api/v1/_scan_engine_factory.py create_run) and
stored them on scans.expanded_targets — these tests prove that end
to end through the API, for BOTH engines, and prove the new
POST /{slug}-runs/validate preview endpoint mirrors
POST /scans/validate, and that _scan_out returns expanded_targets.

DNS and crt.sh are stubbed throughout — no real network is touched.
The resolver stub is socket.getaddrinfo (the API path uses the
system resolver: scope.default_resolver -> _resolve_via_system),
the search domains are stubbed via system_search_domains, and CT
via fetch_ct_subdomains — the same stub pattern as
tests/test_name_targets.py, but at the HTTP layer so the whole
create/validate path is exercised.
"""
import socket

import pytest

import backend.app.services.scope as scope_mod
from backend.app.services.scope import DNSConfig  # noqa: F401  (re-export check)


_LAN = {
    "webserver.corp.example": ["192.168.1.19"],
    "corp.example": ["192.168.1.1"],
    "www.corp.example": ["192.168.1.2"],
    "mail.corp.example": ["192.168.1.3"],
    "nas.corp.example": ["192.168.1.4"],
    "evil.corp.example": ["127.0.0.1"],
}

_CT = {"corp.example": ["www.corp.example", "mail.corp.example"]}


@pytest.fixture()
def stub_dns(monkeypatch):
    """Stub DNS + CT the way the Nmap name-target tests do, but at
    the level the API path actually uses (getaddrinfo /
    system_search_domains / fetch_ct_subdomains)."""

    def _fake_getaddrinfo(host, port, *args, **kwargs):
        if host in _LAN:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "",
                     (ip, 0)) for ip in _LAN[host]]
        raise socket.gaierror(f"Name or service not known: {host}")

    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo)
    monkeypatch.setattr(scope_mod, "system_search_domains",
                        lambda: ["corp.example"])
    monkeypatch.setattr(scope_mod, "fetch_ct_subdomains",
                        lambda domain, timeout=15.0: list(_CT.get(domain, [])))
    return _LAN


def _make_user_headers(client, auth_headers, username: str, role: str):
    r = client.post("/api/v1/users", json={
        "username": username, "email": f"{username}@example.com",
        "password": "Str0ngPass!", "role": role}, headers=auth_headers)
    assert r.status_code == 201, r.text
    r = client.post("/api/v1/auth/login",
                    data={"username": username, "password": "Str0ngPass!"})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _enable_engine(client, auth_headers, slug: str):
    r = client.put("/api/v1/settings", json={f"{slug}_enabled": True},
                   headers=auth_headers)
    assert r.status_code == 200, r.text


def _create(client, headers, slug, targets):
    return client.post(f"/api/v1/{slug}-runs",
                       json={"targets": targets, "ports": "22", "rate": 100},
                       headers=headers)


# --- create by name ------------------------------------------------------

@pytest.mark.parametrize("slug", ["masscan", "zmap"])
def test_create_by_pqdn_resolves_and_stores_expanded(
        client, auth_headers, stub_dns, slug):
    senior = _make_user_headers(client, auth_headers, f"sen-{slug}-pqdn", "senior")
    _enable_engine(client, auth_headers, slug)
    r = _create(client, senior, slug, ["webserver"])
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["targets"] == ["webserver"]  # name as typed is kept
    assert body["expanded_targets"] == ["192.168.1.19"]
    # GET returns expanded_targets too (_scan_out).
    r = client.get(f"/api/v1/{slug}-runs/{body['id']}", headers=senior)
    assert r.status_code == 200, r.text
    assert r.json()["expanded_targets"] == ["192.168.1.19"]


@pytest.mark.parametrize("slug", ["masscan", "zmap"])
@pytest.mark.parametrize("targets,expanded", [
    (["webserver.corp.example"], ["192.168.1.19"]),  # FQDN
    # Domain: apex + CT www/mail + wordlist nas (own domain).
    (["corp.example"], ["192.168.1.1", "192.168.1.2", "192.168.1.3",
                     "192.168.1.4"]),
    # Wildcard: CT www/mail + wordlist nas; apex NOT included.
    (["*.corp.example"], ["192.168.1.2", "192.168.1.3", "192.168.1.4"]),
])
def test_create_by_name_forms(client, auth_headers, stub_dns, slug,
                              targets, expanded):
    senior = _make_user_headers(client, auth_headers,
                                f"sen-{slug}-{targets[0][:6]}", "senior")
    _enable_engine(client, auth_headers, slug)
    r = _create(client, senior, slug, targets)
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["targets"] == targets
    assert body["expanded_targets"] == expanded


@pytest.mark.parametrize("slug", ["masscan", "zmap"])
def test_create_unresolvable_name_400s_naming_entry(
        client, auth_headers, stub_dns, slug):
    senior = _make_user_headers(client, auth_headers, f"sen-{slug}-ghost", "senior")
    _enable_engine(client, auth_headers, slug)
    r = _create(client, senior, slug, ["ghost"])
    assert r.status_code == 400, r.text
    assert "ghost" in r.text  # names the entry (and ghost.corp.example)


@pytest.mark.parametrize("slug", ["masscan", "zmap"])
def test_create_loopback_refused_by_ip_and_by_name(
        client, auth_headers, stub_dns, slug):
    senior = _make_user_headers(client, auth_headers, f"sen-{slug}-lo", "senior")
    _enable_engine(client, auth_headers, slug)
    for targets in (["127.0.0.1"], ["evil.corp.example"]):
        r = _create(client, senior, slug, targets)
        assert r.status_code == 400, r.text
        assert "blocked" in r.text.lower()


@pytest.mark.parametrize("slug", ["masscan", "zmap"])
def test_create_over_cap_refused(client, auth_headers, stub_dns, slug):
    senior = _make_user_headers(client, auth_headers, f"sen-{slug}-cap", "senior")
    _enable_engine(client, auth_headers, slug)
    r = client.put("/api/v1/settings", json={"max_scan_hosts": 3},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    # corp.example expands to 4 hosts — over the cap of 3.
    r = _create(client, senior, slug, ["corp.example"])
    assert r.status_code == 400, r.text
    assert "more than 3 hosts" in r.text


# --- validate preview endpoint ------------------------------------------
# Mirrors POST /scans/validate: 200 with {entries, total_hosts,
# allowed, errors, ...} — a bad name is allowed=False + errors
# naming the entry, NOT a 400 (the form shows the preview).

@pytest.mark.parametrize("slug", ["masscan", "zmap"])
def test_validate_resolves_names(client, auth_headers, stub_dns, slug):
    senior = _make_user_headers(client, auth_headers, f"sen-{slug}-val", "senior")
    _enable_engine(client, auth_headers, slug)
    r = client.post(f"/api/v1/{slug}-runs/validate",
                    json={"targets": ["webserver"]}, headers=senior)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["allowed"] is True
    assert body["total_hosts"] == 1
    assert body["entries"][0]["resolved"] == ["192.168.1.19"]
    assert body["entries"][0]["kind"] == "pqdn"
    assert body["errors"] == []
    # Domain preview: total + per-entry expansion.
    r = client.post(f"/api/v1/{slug}-runs/validate",
                    json={"targets": ["corp.example"]}, headers=senior)
    assert r.status_code == 200, r.text
    assert r.json()["total_hosts"] == 4
    assert r.json()["entries"][0]["resolved"] == [
        "192.168.1.1", "192.168.1.2", "192.168.1.3", "192.168.1.4"]


@pytest.mark.parametrize("slug", ["masscan", "zmap"])
def test_validate_unresolvable_is_not_allowed_naming_entry(
        client, auth_headers, stub_dns, slug):
    senior = _make_user_headers(client, auth_headers, f"sen-{slug}-val2", "senior")
    _enable_engine(client, auth_headers, slug)
    r = client.post(f"/api/v1/{slug}-runs/validate",
                    json={"targets": ["ghost"]}, headers=senior)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["allowed"] is False
    assert any("ghost" in e for e in body["errors"])
    assert body["entries"][0]["kind"] == "invalid"


@pytest.mark.parametrize("slug", ["masscan", "zmap"])
def test_validate_over_cap_and_blocked_are_not_allowed(
        client, auth_headers, stub_dns, slug):
    senior = _make_user_headers(client, auth_headers, f"sen-{slug}-val3", "senior")
    _enable_engine(client, auth_headers, slug)
    r = client.put("/api/v1/settings", json={"max_scan_hosts": 3},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    r = client.post(f"/api/v1/{slug}-runs/validate",
                    json={"targets": ["corp.example"]}, headers=senior)
    assert r.status_code == 200, r.text
    assert r.json()["allowed"] is False
    # The cap fires inside the domain expansion itself, so the
    # entry is invalid with the expansion naming the cap.
    assert any("more than 3 hosts" in e for e in r.json()["errors"])
    r = client.post(f"/api/v1/{slug}-runs/validate",
                    json={"targets": ["127.0.0.1"]}, headers=senior)
    assert r.status_code == 200, r.text
    assert r.json()["allowed"] is False
    assert any("blocked" in e.lower() for e in r.json()["errors"])


def test_validate_open_to_any_authenticated_role(
        client, auth_headers, stub_dns):
    # Like POST /scans/validate: a dry run sends no packets, so a
    # junior may call it (the engine just has to be enabled).
    junior = _make_user_headers(client, auth_headers, "jun-masscan-val", "junior")
    _enable_engine(client, auth_headers, "masscan")
    r = client.post("/api/v1/masscan-runs/validate",
                    json={"targets": ["192.168.1.10"]}, headers=junior)
    assert r.status_code == 200, r.text
    assert r.json()["allowed"] is True
