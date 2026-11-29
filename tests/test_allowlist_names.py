"""Allowlist entries that are names (2026-11-28).

The System Settings allowlist accepts the same forms as scan targets
(CIDR / IP / IP range / PQDN / FQDN / domain / wildcard). Name entries
are resolved through the shared scope parser and re-resolved at
enforcement time; a name resolving to public IPs still needs the
public toggle + confirmation, exactly like a public IP target.

DNS and crt.sh are stubbed throughout (same stubs as
test_name_targets) — no real network is touched, except the
resolve-endpoint tests which stub socket.getaddrinfo.
"""
import socket

import pytest

from backend.app.services.scope import (
    DNSConfig, TargetValidationError, clear_allowlist_cache,
    effective_allowed_networks, enforce, load_scope,
    resolve_allowlist_entry, validate_preview,
)
from tests.test_name_targets import _StubCT, _StubResolver, _cfg
from tests.test_scope import _db_session, _make_user, _set_scope

_LAN = {
    "host.example.com": ["192.168.1.5"],
    "www.example.com": ["192.168.1.6"],
    "mail.example.com": ["192.168.1.7"],
    "example.com": ["192.168.1.5"],
}


@pytest.fixture(autouse=True)
def _fresh_cache():
    clear_allowlist_cache()
    yield
    clear_allowlist_cache()


# --- resolve_allowlist_entry ------------------------------------------

def test_resolve_cidr_ip_range_shapes():
    nets, summary = resolve_allowlist_entry("10.0.0.0/24")
    assert summary["kind"] == "cidr" and summary["hosts"] == 256
    assert [str(n) for n in nets] == ["10.0.0.0/24"]
    nets, summary = resolve_allowlist_entry("192.168.1.5")
    assert summary["kind"] == "ip" and summary["hosts"] == 1
    nets, summary = resolve_allowlist_entry("10.0.0.1-10.0.0.50")
    assert summary["kind"] == "range" and summary["hosts"] == 50
    # A range is covered by its summarised networks, middle included.
    assert any(n.prefixlen < 32 for n in nets)
    from backend.app.services.scope import _net_in_allowlist
    import ipaddress
    assert _net_in_allowlist(ipaddress.ip_network("10.0.0.25/32"), nets)
    assert not _net_in_allowlist(ipaddress.ip_network("10.0.0.60/32"), nets)


def test_resolve_fqdn_uses_shared_parser():
    res = _StubResolver(_LAN)
    nets, summary = resolve_allowlist_entry(
        "host.example.com", dns=_cfg(), resolver=res, ct_fetcher=_StubCT({}))
    assert summary["kind"] == "fqdn"
    assert summary["resolved"] == ["192.168.1.5"]
    assert [str(n) for n in nets] == ["192.168.1.5/32"]


def test_resolve_domain_expands_via_ct():
    res = _StubResolver(_LAN)
    ct = _StubCT({"example.com": ["www.example.com", "mail.example.com"]})
    nets, summary = resolve_allowlist_entry(
        "example.com", dns=_cfg(), resolver=res, ct_fetcher=ct)
    assert summary["kind"] == "domain"
    assert summary["resolved"] == ["192.168.1.5", "192.168.1.6",
                                   "192.168.1.7"]
    assert summary["expanded_names"] == ["example.com", "www.example.com",
                                         "mail.example.com"]


def test_resolve_unresolvable_fails_loudly_naming_entry():
    res = _StubResolver({})
    with pytest.raises(TargetValidationError) as ei:
        resolve_allowlist_entry("ghost.example.com", dns=_cfg(),
                                resolver=res, ct_fetcher=_StubCT({}))
    assert "ghost.example.com" in str(ei.value)


def test_resolve_invalid_shape_fails_with_accepted_forms():
    with pytest.raises(TargetValidationError) as ei:
        resolve_allowlist_entry("not a network!!!")
    assert "CIDR" in str(ei.value) and "wildcard" in str(ei.value)


# --- enforcement against a name allowlist ------------------------------

def test_allowlist_fqdn_entry_no_longer_gates(db):
    # The allowlist is inert (2026-11-29): an FQDN entry neither
    # admits nor excludes anything — any parsable target enforces.
    db = _db_session()
    try:
        _set_scope(db, allowed="host.example.com")
        res = _StubResolver(_LAN)
        entries = enforce(["192.168.1.5"], db=db, dns=_cfg(),
                          resolver=res, ct_fetcher=_StubCT({}))
        assert entries[0].classification == "private"
        entries = enforce(["192.168.1.6"], db=db, dns=_cfg(),
                          resolver=res, ct_fetcher=_StubCT({}))
        assert entries[0].classification == "private"
    finally:
        db.close()


def test_allowlist_range_entry_no_longer_gates(db):
    # The allowlist is inert (2026-11-29): a range entry no longer
    # excludes addresses outside it.
    db = _db_session()
    try:
        _set_scope(db, allowed="10.0.0.1-10.0.0.50")
        enforce(["10.0.0.25"], db=db, dns=_cfg(),
                resolver=_StubResolver({}), ct_fetcher=_StubCT({}))
        enforce(["10.0.0.60"], db=db, dns=_cfg(),
                resolver=_StubResolver({}), ct_fetcher=_StubCT({}))
    finally:
        db.close()


def test_allowlist_domain_entry_covers_subdomain_ip(db):
    db = _db_session()
    try:
        _set_scope(db, allowed="example.com")
        res = _StubResolver(_LAN)
        ct = _StubCT({"example.com": ["www.example.com"]})
        entries = enforce(["192.168.1.6"], db=db, dns=_cfg(),
                          resolver=res, ct_fetcher=ct)
        assert entries[0].classification == "private"
    finally:
        db.close()


def test_allowlist_unresolvable_entry_no_longer_fails_scans(db):
    # The allowlist is inert (2026-11-29): a stale/unresolvable entry
    # can no longer fail a scan. (resolve_allowlist_entry itself still
    # raises when asked to resolve the entry directly — see
    # test_resolve_unresolvable_entry_fails_loudly.)
    db = _db_session()
    try:
        _set_scope(db, allowed="ghost.example.com")
        res = _StubResolver({})
        entries = enforce(["192.168.1.5"], db=db, dns=_cfg(),
                          resolver=res, ct_fetcher=_StubCT({}))
        assert entries[0].classification == "private"
    finally:
        db.close()


def test_allowlist_junk_entry_skipped_like_before(db):
    # Legacy junk that was never a valid shape is still skipped
    # (load_scope used to drop it silently); the valid entry works.
    db = _db_session()
    try:
        _set_scope(db, allowed="not a network!!!,10.0.0.0/8")
        enforce(["10.1.2.3"], db=db, dns=_cfg(),
                resolver=_StubResolver({}), ct_fetcher=_StubCT({}))
    finally:
        db.close()


def test_allowlist_public_name_accepted_without_toggle(db):
    # The allowlist is inert (2026-11-29): a name entry resolving to
    # a public IP is scanned with no toggle and no confirmation,
    # whether or not it is in the allowlist.
    db = _db_session()
    try:
        _set_scope(db, allowed="example.com", allow_public=False)
        res = _StubResolver({"example.com": ["93.184.216.34"]})
        entries = enforce(["example.com"], db=db, dns=_cfg(), resolver=res,
                          ct_fetcher=_StubCT({}))
        assert entries[0].classification == "public"
        _set_scope(db, allowed="10.0.0.0/8", allow_public=False)
        entries = enforce(["example.com"], db=db, dns=_cfg(), resolver=res,
                          ct_fetcher=_StubCT({}))
        assert entries[0].classification == "public"
    finally:
        db.close()


def test_dry_run_ignores_broken_allowlist_entry(db):
    # The allowlist is inert (2026-11-29): an unresolvable allowlist
    # entry can no longer fail a dry-run — only the targets matter.
    db = _db_session()
    try:
        _set_scope(db, allowed="ghost.example.com")
        res = _StubResolver({})
        out = validate_preview(["192.168.1.5"], db=db, dns=_cfg(),
                               resolver=res, ct_fetcher=_StubCT({}))
        assert out["allowed"] is True
        assert out["errors"] == []
    finally:
        db.close()


def test_allowlist_resolution_cached_then_cleared(monkeypatch):
    # Production path (no injected stubs): the second resolve of the
    # same entry makes no new DNS queries; clearing the cache
    # re-resolves. (Injected resolvers bypass the cache by design —
    # tests stub DNS per test — so the bypass is covered by the
    # tests above calling their stubs every time.)
    from tests.test_scope import _FakeAddrInfo
    calls = {"n": 0}
    real = _FakeAddrInfo(_LAN)

    def counting(host, port, *a, **k):
        calls["n"] += 1
        return real(host, port, *a, **k)

    monkeypatch.setattr(socket, "getaddrinfo", counting)
    resolve_allowlist_entry("host.example.com", dns=_cfg())
    first = calls["n"]
    assert first >= 1
    resolve_allowlist_entry("host.example.com", dns=_cfg())
    assert calls["n"] == first  # cache hit: no new DNS queries
    clear_allowlist_cache()
    resolve_allowlist_entry("host.example.com", dns=_cfg())
    assert calls["n"] > first  # cache cleared: resolves again


# --- settings API: resolve endpoint + PUT validation -------------------

def test_resolve_endpoint_accepts_fqdn_and_shows_ips(
        client, auth_headers, monkeypatch):
    from tests.test_scope import _FakeAddrInfo
    monkeypatch.setattr(
        socket, "getaddrinfo",
        _FakeAddrInfo({"host.example.com": ["93.184.216.34"]}))
    r = client.post("/api/v1/settings/scope/resolve",
                    json={"entries": ["host.example.com"]},
                    headers=auth_headers)
    assert r.status_code == 200, r.text
    entry = r.json()["entries"][0]
    assert entry["kind"] == "fqdn"
    assert entry["resolved"] == ["93.184.216.34"]
    assert entry["error"] is None


def test_resolve_endpoint_ghost_fails_loudly_per_entry(
        client, auth_headers, monkeypatch):
    from tests.test_scope import _FakeAddrInfo
    monkeypatch.setattr(socket, "getaddrinfo", _FakeAddrInfo({}))
    r = client.post("/api/v1/settings/scope/resolve",
                    json={"entries": ["ghost.example.com", "10.0.0.0/8"]},
                    headers=auth_headers)
    assert r.status_code == 200, r.text
    by_input = {e["input"]: e for e in r.json()["entries"]}
    assert by_input["ghost.example.com"]["error"] is not None
    assert "ghost.example.com" in by_input["ghost.example.com"]["error"]
    assert by_input["10.0.0.0/8"]["error"] is None
    assert by_input["10.0.0.0/8"]["kind"] == "cidr"


def test_resolve_endpoint_requires_superadmin(client, auth_headers):
    junior = _make_user(client, auth_headers, "junior1", "junior")
    r = client.post("/api/v1/settings/scope/resolve",
                    json={"entries": ["10.0.0.0/8"]}, headers=junior)
    assert r.status_code == 403, r.text


def test_put_settings_accepts_resolvable_name(
        client, auth_headers, monkeypatch):
    from tests.test_scope import _FakeAddrInfo
    monkeypatch.setattr(
        socket, "getaddrinfo",
        _FakeAddrInfo({"host.example.com": ["192.168.1.5"]}))
    r = client.put("/api/v1/settings",
                   json={"allowed_target_networks":
                         "10.0.0.0/8,host.example.com"},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["allowed_target_networks"] == \
        "10.0.0.0/8,host.example.com"


def test_put_settings_rejects_unresolvable_name(
        client, auth_headers, monkeypatch):
    from tests.test_scope import _FakeAddrInfo
    monkeypatch.setattr(socket, "getaddrinfo", _FakeAddrInfo({}))
    r = client.put("/api/v1/settings",
                   json={"allowed_target_networks":
                         "10.0.0.0/8,ghost.example.com"},
                   headers=auth_headers)
    assert r.status_code == 400, r.text
    assert "ghost.example.com" in r.json()["detail"]
