"""Scan targets by name: PQDN / FQDN / domain / wildcard (2026-11-28).

Covers backend/app/services/scope.py name-target parsing + expansion
(Certificate Transparency via a stubbed fetcher, wordlist probing for
own domains only), scope enforcement on expanded addresses, the
dry-run shape, the host cap on expansions, and the nmap-ready
(expanded) target list handed to the scanner.

DNS and crt.sh are stubbed throughout — no real network is touched.
The resolver stub maps a name to IP strings (raising socket.gaierror
for unknown names, like getaddrinfo); the CT stub maps a domain to
its subdomain names.
"""
import socket

import pytest

from backend.app.services.scope import (
    DNSConfig, TargetValidationError, enforce, expand_targets,
    nmap_targets_for, parse_target, validate_preview,
)
from scanner.nmap_runner import build_nmap_args

from tests.test_scope import _db_session, _set_scope


# --- stubs -------------------------------------------------------------

class _StubResolver:
    """(name) -> [ip-strings]; records every name asked for."""

    def __init__(self, mapping):
        self.mapping = mapping
        self.asked: list[str] = []

    def __call__(self, name):
        self.asked.append(name)
        if name not in self.mapping:
            raise socket.gaierror(f"Name or service not known: {name}")
        return list(self.mapping[name])


class _StubCT:
    """(domain) -> [subdomain names]; records every domain asked for."""

    def __init__(self, mapping):
        self.mapping = mapping
        self.asked: list[str] = []

    def __call__(self, domain):
        self.asked.append(domain)
        return list(self.mapping.get(domain, []))


def _cfg(**overrides):
    kw = {"search_domains": ["corp.example"], "max_hosts": 1024}
    kw.update(overrides)
    return DNSConfig(**kw)


_LAN = {
    "webserver.corp.example": ["192.168.1.19"],
    "corp.example": ["192.168.1.1"],
    "www.corp.example": ["192.168.1.2"],
    "mail.corp.example": ["192.168.1.3"],
    "nas.corp.example": ["192.168.1.4"],
}


# --- PQDN --------------------------------------------------------------

def test_pqdn_appends_search_domain():
    res = _StubResolver(_LAN)
    e = parse_target("webserver", dns=_cfg(), resolver=res, ct_fetcher=_StubCT({}))
    assert (e.kind, e.classification) == ("pqdn", "private")
    assert e.resolved == ["192.168.1.19"] and e.hosts == 1
    assert e.expanded_names == ["webserver.corp.example"]
    assert e.notes == ["Resolved as webserver.corp.example"]
    # Bare name tried first (system resolver would append the search
    # domain itself), then the suffixed candidate.
    assert res.asked[0] == "webserver"
    assert "webserver.corp.example" in res.asked


def test_pqdn_uses_configured_search_domain_not_system():
    res = _StubResolver({"printer.office.lan": ["10.0.0.9"]})
    e = parse_target("printer", dns=_cfg(search_domains=["office.lan"]),
                     resolver=res, ct_fetcher=_StubCT({}))
    assert e.kind == "pqdn" and e.resolved == ["10.0.0.9"]
    assert "printer.office.lan" in res.asked


def test_pqdn_unresolvable_fails_loudly_naming_tried_names():
    res = _StubResolver({})
    with pytest.raises(TargetValidationError) as ei:
        parse_target("ghost", dns=_cfg(), resolver=res, ct_fetcher=_StubCT({}))
    msg = str(ei.value)
    assert "ghost" in msg and "ghost.corp.example" in msg


# --- FQDN --------------------------------------------------------------

def test_fqdn_resolves_via_dns():
    e = parse_target("nas.corp.example", dns=_cfg(),
                     resolver=_StubResolver(_LAN), ct_fetcher=_StubCT({}))
    assert (e.kind, e.classification) == ("fqdn", "private")
    assert e.resolved == ["192.168.1.4"] and e.hosts == 1
    assert e.expanded_names == ["nas.corp.example"]


def test_fqdn_unresolvable_fails_loudly():
    with pytest.raises(TargetValidationError) as ei:
        parse_target("no-such-host.corp.example", dns=_cfg(),
                     resolver=_StubResolver({}), ct_fetcher=_StubCT({}))
    assert "no-such-host.corp.example" in str(ei.value)


# --- domain ------------------------------------------------------------

def test_domain_resolves_apex_plus_ct_subdomains():
    ct = _StubCT({"corp.example": ["www.corp.example", "mail.corp.example"]})
    e = parse_target("corp.example", dns=_cfg(),
                     resolver=_StubResolver(_LAN), ct_fetcher=ct)
    assert e.kind == "domain"
    # Apex + CT www/mail + wordlist nas (own domain: corp.example).
    assert e.resolved == ["192.168.1.1", "192.168.1.2", "192.168.1.3",
                          "192.168.1.4"]
    assert e.hosts == 4
    assert e.expanded_names == ["corp.example", "www.corp.example", "mail.corp.example",
                                "nas.corp.example"]
    assert ct.asked == ["corp.example"]


def test_domain_empty_expansion_fails_loudly():
    # Apex does not resolve, CT finds nothing, wordlist finds nothing.
    with pytest.raises(TargetValidationError) as ei:
        parse_target("empty.example", dns=_cfg(search_domains=["corp.example"]),
                     resolver=_StubResolver({}), ct_fetcher=_StubCT({}))
    assert "expanded to no resolvable hosts" in str(ei.value)


def test_domain_apex_down_but_subdomains_up_still_scans():
    mapping = {"www.corp.example": ["192.168.1.2"]}
    ct = _StubCT({"corp.example": ["www.corp.example"]})
    e = parse_target("corp.example", dns=_cfg(),
                     resolver=_StubResolver(mapping), ct_fetcher=ct)
    assert e.kind == "domain" and e.resolved == ["192.168.1.2"]
    assert "corp.example" in e.failed_names
    assert any("did not resolve" in n for n in e.notes)


def test_domain_ct_failure_falls_back_to_dns_only():
    def _boom(domain):
        raise RuntimeError("crt.sh down")

    mapping = {"corp.example": ["192.168.1.1"], "www.corp.example": ["192.168.1.2"]}
    e = parse_target("corp.example", dns=_cfg(),
                     resolver=_StubResolver(mapping), ct_fetcher=_boom)
    # Apex + wordlist www resolved; CT failure is a note, not a failure.
    assert e.resolved == ["192.168.1.1", "192.168.1.2"]
    assert any("Certificate Transparency" in n for n in e.notes)


def test_wordlist_only_for_own_domains():
    # example.com is NOT the search domain: CT names resolve, but the
    # wordlist must never be tried against it.
    res = _StubResolver({"example.com": ["93.184.216.34"],
                         "www.example.com": ["93.184.216.34"]})
    ct = _StubCT({"example.com": ["www.example.com"]})
    e = parse_target("example.com", dns=_cfg(),
                     resolver=res, ct_fetcher=ct)
    assert e.resolved == ["93.184.216.34"]
    assert "mail.example.com" not in res.asked
    assert "www.example.com" in res.asked  # CT name, not wordlist


def test_wordlist_probes_own_domain():
    res = _StubResolver(_LAN)
    ct = _StubCT({"corp.example": []})
    e = parse_target("corp.example", dns=_cfg(), resolver=res, ct_fetcher=ct)
    # www/mail/nas resolve from the wordlist (CT found nothing).
    assert "www.corp.example" in e.expanded_names
    assert "mail.corp.example" in e.expanded_names
    assert "nas.corp.example" in e.expanded_names
    # Wordlist misses are probes, not failures — not in failed_names.
    assert "vpn.corp.example" not in e.failed_names


# --- wildcard ----------------------------------------------------------

def test_wildcard_expands_via_ct_without_apex():
    ct = _StubCT({"corp.example": ["www.corp.example", "mail.corp.example"]})
    e = parse_target("*.corp.example", dns=_cfg(),
                     resolver=_StubResolver(_LAN), ct_fetcher=ct)
    assert e.kind == "wildcard"
    # CT www/mail + wordlist nas (own domain); apex NOT included.
    assert e.resolved == ["192.168.1.2", "192.168.1.3", "192.168.1.4"]
    assert "corp.example" not in e.expanded_names  # apex NOT included
    assert e.hosts == 3


def test_wildcard_empty_expansion_fails_loudly():
    with pytest.raises(TargetValidationError) as ei:
        parse_target("*.empty.example", dns=_cfg(search_domains=["corp.example"]),
                     resolver=_StubResolver({}), ct_fetcher=_StubCT({}))
    assert "expanded to no resolvable hosts" in str(ei.value)


def test_wildcard_invalid_base_rejected():
    for bad in ("*.", "*.com", "*.*.example.com", "*.exa_mple.com"):
        with pytest.raises(TargetValidationError):
            parse_target(bad, dns=_cfg(), resolver=_StubResolver({}),
                         ct_fetcher=_StubCT({}))


# --- scope enforcement on expanded addresses -------------------------

def test_domain_expanding_to_public_ip_accepted(db):
    # A domain resolving to a public IP is accepted with the toggle
    # OFF, with no confirmation, and for any role (2026-11-29).
    db = _db_session()
    try:
        _set_scope(db, allow_public=False)
        res = _StubResolver({"example.com": ["93.184.216.34"]})
        entries = enforce(["example.com"], db=db, dns=_cfg(),
                          resolver=res, ct_fetcher=_StubCT({}))
        assert entries[0].classification == "public"
        for role in ("junior", "superadmin", "manager"):
            entries = enforce(["example.com"], db=db, dns=_cfg(),
                              role=role, resolver=res,
                              ct_fetcher=_StubCT({}))
            assert entries[0].classification == "public"
        entries = enforce(["example.com"], db=db, dns=_cfg(),
                          role="junior", public_confirmed=True,
                          resolver=res, ct_fetcher=_StubCT({}))
        assert entries[0].classification == "public"
    finally:
        db.close()


def test_wildcard_expanding_to_blocked_ip_refused():
    # A subdomain resolving to loopback must be blocked, not scanned.
    db = _db_session()
    try:
        res = _StubResolver({"evil.corp.example": ["127.0.0.1"]})
        ct = _StubCT({"corp.example": ["evil.corp.example"]})
        with pytest.raises(TargetValidationError) as ei:
            enforce(["*.corp.example"], db=db, dns=_cfg(),
                    resolver=res, ct_fetcher=ct)
        assert "blocked" in str(ei.value)
    finally:
        db.close()


# --- dry-run shape -----------------------------------------------------

def test_dry_run_shows_expansion_and_failed_names(db):
    db = _db_session()
    try:
        _set_scope(db, allow_public=False)
        res = _StubResolver(_LAN)
        ct = _StubCT({"corp.example": ["www.corp.example", "gone.corp.example"]})
        out = validate_preview(["corp.example", "ghost"], db=db, dns=_cfg(),
                               resolver=res, ct_fetcher=ct)
        assert out["total_hosts"] == 4  # apex + www + mail + nas
        assert out["allowed"] is False  # ghost is unresolvable
        by_input = {e["input"]: e for e in out["entries"]}
        dom = by_input["corp.example"]
        assert dom["kind"] == "domain"
        assert dom["resolved"] == ["192.168.1.1", "192.168.1.2",
                                   "192.168.1.3", "192.168.1.4"]
        assert "www.corp.example" in dom["expanded_names"]
        assert "gone.corp.example" in dom["failed_names"]
        ghost = by_input["ghost"]
        assert ghost["kind"] == "invalid"
        assert ghost["input"] in ghost["failed_names"]
        assert any("ghost" in e for e in out["errors"])
    finally:
        db.close()


# --- host cap on expansions -------------------------------------------

def test_host_cap_enforced_on_large_expansion(db):
    db = _db_session()
    try:
        _set_scope(db, max_hosts=3)
        mapping = {f"h{i}.corp.example": [f"192.168.1.{10 + i}"]
                   for i in range(5)}
        mapping["corp.example"] = ["192.168.1.1"]
        ct = _StubCT({"corp.example": [f"h{i}.corp.example" for i in range(5)]})
        with pytest.raises(TargetValidationError) as ei:
            enforce(["corp.example"], db=db, dns=_cfg(max_hosts=3),
                    resolver=_StubResolver(mapping), ct_fetcher=ct)
        assert "more than 3 hosts" in str(ei.value)
    finally:
        db.close()


# --- nmap receives expanded IPs, never names -------------------------

def test_nmap_targets_for_replaces_names_with_ips():
    e = parse_target("corp.example", dns=_cfg(),
                     resolver=_StubResolver(_LAN),
                     ct_fetcher=_StubCT({"corp.example": ["www.corp.example"]}))
    # Apex + CT www + wordlist mail/nas (own domain).
    assert nmap_targets_for(e) == ["192.168.1.1", "192.168.1.2",
                                   "192.168.1.3", "192.168.1.4"]
    assert nmap_targets_for(parse_target("192.168.1.0/24")) == ["192.168.1.0/24"]
    assert nmap_targets_for(parse_target("10.0.0.1-10.0.0.5")) == ["10.0.0.1-10.0.0.5"]


def test_expand_targets_dedupes_across_entries():
    ready, parsed = expand_targets(
        ["webserver", "webserver.corp.example"], dns=_cfg(),
        resolver=_StubResolver(_LAN), ct_fetcher=_StubCT({}))
    assert ready == ["192.168.1.19"]
    assert [p.kind for p in parsed] == ["pqdn", "fqdn"]


def test_build_nmap_args_receives_ips_not_names(monkeypatch):
    # build_nmap_args validates + expands: nmap must get the IPs.
    def _fake_getaddrinfo(host, port, *args, **kwargs):
        if host == "webserver.corp.example":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "",
                     ("192.168.1.19", 0))]
        raise socket.gaierror(f"no such host: {host}")

    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo)
    monkeypatch.setattr(
        "backend.app.services.scope.system_search_domains",
        lambda: ["corp.example"])
    monkeypatch.setattr(
        "backend.app.services.scope.fetch_ct_subdomains", lambda d, timeout=15: [])
    argv = build_nmap_args(targets=["webserver"], scan_type="quick")
    assert "webserver" not in argv
    assert "192.168.1.19" in argv
