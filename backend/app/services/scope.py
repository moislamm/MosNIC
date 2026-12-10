"""Scanning scope engine (RFC1918 + public) — the single source of truth
for what MosNIC may scan.

Replaces the old env-only allowlist check in scanner/nmap_runner.py
(which read ALLOWED_TARGET_NETWORKS and rejected anything over /16,
with no IP-range support, and which still accepted loopback scans).

Rules (2026-11-28):
- Targets may be a CIDR (10.0.0.0/24), a single IP, an IP range
  "10.0.0.1-10.0.0.50" (hyphen only — an en-dash is NOT a range
  separator and is rejected), or a hostname/FQDN (DNS-resolved; a
  resolution failure is a clear error naming the entry). Anything with
  shell characters is rejected (same SHELL_CHARS rule as the runner).
  Empty entries are rejected.
- Name targets (2026-11-28, scan-by-name): in ADDITION to the above,
  a target may be a PQDN (bare hostname, e.g. "webserver" — resolved by
  appending the configured DNS search domain, defaulting to the
  system's search domains from /etc/resolv.conf), an FQDN
  ("host.example.com" — resolved via DNS), a domain (a two-label name
  such as "example.com" or "corp.example" — its apex is resolved PLUS its
  subdomains are enumerated, see below), or a wildcard
  ("*.example.com" — expanded to the domain's subdomains; the apex
  itself is NOT included, which is what a wildcard means).
  Kind rule (deterministic, documented in the UI): a single label is
  a PQDN; a two-label dotted name is a domain; three or more labels
  is an FQDN; a leading "*." is a wildcard. A two-label name is
  treated as a domain rather than a bare FQDN because that is the
  only reading under which "scan the domain" means anything — its
  apex still resolves exactly as an FQDN would, and the extra
  subdomains are listed in the dry-run so the user sees them.
- Subdomain enumeration (domain / wildcard): Certificate Transparency
  logs are the primary source (crt.sh API, public, passive — no
  probing of the target). DNS candidate resolution against a small
  built-in wordlist (www, mail, api, vpn, ...) runs ONLY for the
  user's own domains (the domain is the configured search domain or
  a subdomain of it) — never for arbitrary public domains, so query
  volume stays bounded. DNS zone transfers (AXFR) are NEVER
  attempted. Expansion is bounded (max 200 CT names, max_hosts IPs)
  and time-boxed (15 s CT timeout, 2 s per query to a configured
  DNS server); an expansion that yields nothing fails LOUDLY
  ("expanded to no resolvable hosts") instead of silently scanning
  zero hosts.
- DESIGN DECISION (deterministic enforcement): expansion happens at
  creation/validation time and the EXPANDED, nmap-ready target list
  (CIDR/range entries verbatim, name entries replaced by their
  resolved IPs) is STORED on the scan row (scans.expanded_targets,
  Alembic 0026). The runner scans the stored list — it never
  re-resolves names at run time in a way that could change scope.
  Scheduled scans are the deliberate exception: they store the NAME
  form and re-expand from it on every run (run_scan computes and
  stores the expansion when the row has none), so a schedule tracks
  a changing domain instead of a frozen IP list — and the re-expansion
  is re-validated against the CURRENT scope at run time, so it can
  still only ever shrink or fail, never widen silently past the
  allowlist / public toggle.
- Classification per resolved IP: private (RFC1918 10/8, 172.16/12,
  192.168/16; IPv6 ULA fc00::/7), loopback, link-local, CGNAT
  100.64.0.0/10, multicast, reserved, public (everything else,
  including IPv6 global unicast).
- BLOCKED always, regardless of the allowlist: 0.0.0.0/8, 127.0.0.0/8,
  169.254.0.0/16, 224.0.0.0/4, 240.0.0.0/4, ::1/128. This deliberately
  changes prior behaviour: 127.0.0.1 scans used to be accepted, but
  nmap against localhost from inside the scanner container is
  meaningless, and loopback scanning is now refused.
- Scope is read from the settings table (keys max_scan_hosts,
  dns_search_domain, dns_server — plus the inert
  allowed_target_networks / allow_public_targets) with env/config
  fallback when no row exists (see load_scope()).
- Allowlist entries may be ANY target form (CIDR / IP / IP range /
  hostname / PQDN / FQDN / domain / wildcard — the same parser as
  scan targets, see resolve_allowlist_entry). Since 2026-11-29 the
  allowlist is only resolved for display (Settings scope-resolve
  endpoint); it no longer gates scans, so a stale entry can no
  longer fail a scan. Entries that are not any valid shape are
  skipped (legacy junk, exactly as load_scope used to skip
  non-network values).
- PUBLIC SCOPE CHECKS REMOVED (2026-11-29, user request): the
  allowed-networks allowlist no longer gates anything, there is no
  public-target toggle, and no per-scan public confirmation. Any
  target that parses and resolves may be scanned, public or private,
  by any role that may scan at all. The settings keys
  allowed_target_networks / allow_public_targets are still accepted
  and stored (backward compatibility) but are INERT — enforce() and
  validate_preview() never read them. `public_confirmed` is accepted
  wherever it was sent and ignored. The allowlist helpers
  (resolve_allowlist_entry / effective_allowed_networks) remain for
  the Settings scope-resolve endpoint only.
- What is KEPT: the always-blocked ranges (loopback, link-local,
  multicast, reserved — see BLOCKED_NETWORKS), name resolution
  (PQDN/FQDN/domain/wildcard expansion, unresolvable names fail
  loudly), and the expanded host count cap max_scan_hosts
  (default 1024).

This module has no backend imports at module level (only stdlib), so
it is importable from the scanner image and unit-testable against
SQLite without Postgres. The settings-table read and the
TargetValidationError class are resolved lazily inside the functions
that need them.
"""
from __future__ import annotations

import ipaddress
import json
import re
import socket
import struct
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field

# Same shell-character rule as scanner/nmap_runner.py (kept in sync;
# do not loosen either copy without loosening both).
SHELL_CHARS = set(";|&$`\\\"\n\r<>")
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z0-9-]{1,63}(?<!-))*$")

try:  # The runner owns the exception type; reuse it so every caller
    # catches one class. Falls back to a local twin when scanner/ is
    # not importable (standalone use of this module).
    from scanner.nmap_runner import TargetValidationError
except Exception:  # pragma: no cover - scanner/ absent
    class TargetValidationError(ValueError):
        """Raised when a target fails scope validation."""

# Ranges that are never scannable, whatever the allowlist says.
# (label is used in error messages so the user sees WHY it is blocked.)
BLOCKED_NETWORKS: tuple[tuple[str, str], ...] = (
    ("0.0.0.0/8", "this-network / software scope"),
    ("127.0.0.0/8", "loopback"),
    ("169.254.0.0/16", "link-local"),
    ("224.0.0.0/4", "multicast"),
    ("240.0.0.0/4", "reserved"),
    ("::1/128", "IPv6 loopback"),
)
_BLOCKED_NETS = tuple(
    (ipaddress.ip_network(cidr), label) for cidr, label in BLOCKED_NETWORKS
)
_CGNAT = ipaddress.ip_network("100.64.0.0/10")
# Documentation / test / benchmarking ranges: Python reports them as
# "private", but they are not real private networks and are not
# globally routable either — never public, never scannable.
_DOC_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),    # TEST-NET-1
    ipaddress.ip_network("198.51.100.0/24"),  # TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),  # TEST-NET-3
    ipaddress.ip_network("198.18.0.0/15"),   # benchmarking
    ipaddress.ip_network("2001:db8::/32"),   # IPv6 documentation
)
_RFC1918 = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)
_ULA = ipaddress.ip_network("fc00::/7")

DEFAULT_ALLOWED_NETWORKS = (
    "127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"
)
# NOTE: the default allowlist still lists loopback, but the blocked-range
# rule above wins — 127.0.0.0/8 can never be scanned. The default is kept
# as-is for the private networks.
DEFAULT_ALLOW_PUBLIC = False
DEFAULT_MAX_HOSTS = 1024

# Retained for reference only: the public-target role gate was
# removed 2026-11-29 (user request) — no role check is applied to
# public targets any more. Kept so older imports do not break.
PUBLIC_ALLOWED_ROLES = ("superadmin", "manager")

# Legacy role names -> current built-in names. Mirrors
# backend/app/permissions.py LEGACY_ROLE_MAP; kept local so this module
# stays importable without the backend package.
_LEGACY_ROLE_MAP = {
    "admin": "superadmin",
    "network_admin": "senior",
    "readonly": "junior",
}
_KNOWN_ROLES = ("junior", "senior", "manager", "superadmin")


@dataclass
class Scope:
    allowed_networks: list[str] = field(default_factory=list)
    allow_public: bool = DEFAULT_ALLOW_PUBLIC
    max_hosts: int = DEFAULT_MAX_HOSTS
    # Name-target DNS settings (settings keys dns_search_domain /
    # dns_server, "" = system defaults — see DNSConfig).
    dns_search_domain: str = ""
    dns_server: str = ""


def dns_config_for_scope(scope: Scope) -> DNSConfig:
    """DNSConfig for an effective Scope: the stored search domain
    (comma-separated, "" = system) and DNS server ("" = system)."""
    domains = [p.strip().rstrip(".") for p in
               str(scope.dns_search_domain or "").split(",") if p.strip()]
    return DNSConfig(search_domains=domains,
                     dns_server=str(scope.dns_server or "").strip(),
                     max_hosts=scope.max_hosts)


@dataclass
class ParsedTarget:
    """One target entry, parsed. `networks` / `intervals` are the
    enforcement inputs; the API layer serialises the rest."""
    input: str
    kind: str  # cidr | ip | range | hostname | pqdn | fqdn | domain | wildcard
    classification: str  # private | public | cgnat | blocked
    resolved: list[str] = field(default_factory=list)
    hosts: int = 0
    networks: list = field(default_factory=list)  # ipaddress networks
    intervals: list = field(default_factory=list)  # (start_int, end_int, version)
    # Name targets only: the DNS names that resolved (apex + subdomains
    # for domain/wildcard), the names tried that did not resolve, and
    # human-readable notes (e.g. "apex did not resolve", "CT lookup
    # failed — DNS only"). The dry-run surfaces all three.
    expanded_names: list[str] = field(default_factory=list)
    failed_names: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


@dataclass
class DNSConfig:
    """How name targets are resolved. `search_domains` empty means
    "use the system's search domains from /etc/resolv.conf";
    `dns_server` empty means "use the system resolver"
    (getaddrinfo, which already honours resolv.conf). A configured
    server is queried directly over UDP (stdlib only, 2 s timeout)
    — it exists for networks whose LAN domain the container's
    resolver cannot see. LIVE 2026-11-28: the backend container's
    resolv.conf already has `search vpn.example corp.example` and
    resolves webserver.corp.example (and bare webserver) to 192.168.1.19,
    so both settings default to empty (system) and normally need no
    configuration at all."""
    search_domains: list[str] = field(default_factory=list)
    dns_server: str = ""
    max_hosts: int = DEFAULT_MAX_HOSTS
    ct_timeout: float = 15.0


# Certificate Transparency: at most this many subdomain names from
# crt.sh are even attempted (the rest are dropped, with a note).
CT_MAX_NAMES = 200
# DNS candidate wordlist for the user's OWN domains only (see
# _is_own_domain). Bounded and time-boxed by construction: 16 names.
SUBDOMAIN_WORDLIST = (
    "www", "mail", "api", "vpn", "nas", "printer", "router", "gateway",
    "files", "media", "cam", "hass", "homeassistant", "pihole", "dns",
    "dc",
)


def system_search_domains() -> list[str]:
    """Search domains from /etc/resolv.conf (`search` line, else
    `domain` line). Never raises — no file / no line means []."""
    try:
        with open("/etc/resolv.conf", encoding="utf-8") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 2 and parts[0] in ("search", "domain"):
                    return [p.strip().rstrip(".") for p in parts[1:]
                            if p.strip()]
    except OSError:
        pass
    return []


def system_nameservers() -> list[str]:
    """Nameservers from /etc/resolv.conf (`nameserver` lines, in
    order, de-duplicated). Never raises — no file / no line means [].
    Added 1.17.9 (WHOIS/DNS info): the DNS-info path always uses the
    UDP client, so it needs the system servers explicitly — scope.py
    previously read only the search/domain lines."""
    servers: list[str] = []
    try:
        with open("/etc/resolv.conf", encoding="utf-8") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    candidate = parts[1].strip()
                    try:
                        ipaddress.ip_address(candidate)
                    except ValueError:
                        continue
                    if candidate not in servers:
                        servers.append(candidate)
    except OSError:
        pass
    return servers


def effective_nameservers(cfg: DNSConfig) -> list[str]:
    """The DNS servers to query, in order: the configured `dns_server`
    when set, else the system nameservers from /etc/resolv.conf."""
    if cfg.dns_server:
        return [cfg.dns_server]
    return system_nameservers()


def effective_search_domains(cfg: DNSConfig) -> list[str]:
    """Configured search domains, else the system's. Deduplicated,
    order preserved."""
    raw = list(cfg.search_domains) if cfg.search_domains \
        else system_search_domains()
    return list(dict.fromkeys(d.strip().rstrip(".") for d in raw if d.strip()))


def _is_own_domain(domain: str, cfg: DNSConfig) -> bool:
    """True when `domain` is one of the search domains or a subdomain
    of one — i.e. the user's own LAN domain, where wordlist probing
    is acceptable. Public domains are never wordlist-probed."""
    domain = domain.lower().rstrip(".")
    for sd in effective_search_domains(cfg):
        sd = sd.lower()
        if domain == sd or domain.endswith("." + sd):
            return True
    return False


# --- Minimal stdlib DNS client (custom dns_server only) --------------
# The system resolver path uses socket.getaddrinfo and needs none of
# this. A configured server is queried directly over UDP: one A and
# one AAAA query, 2 s each, compression pointers handled. No zone
# transfers, no TCP fallback — a server that needs TCP is reported
# as a resolution failure, loudly.

def _dns_build_query(name: str, qtype: int, txid: int) -> bytes:
    labels = b"".join(
        bytes([len(part)]) + part.encode("ascii")
        for part in name.rstrip(".").split(".") if part)
    return (struct.pack(">HHHHHH", txid, 0x0100, 1, 0, 0, 0)
            + labels + b"\x00" + struct.pack(">HH", qtype, 1))


def _dns_read_name(msg: bytes, off: int) -> tuple[str, int]:
    labels: list[str] = []
    jumped = False
    end = off
    for _ in range(128):  # pointer loops cannot hang us
        if off >= len(msg):
            break
        length = msg[off]
        if length == 0:
            off += 1
            if not jumped:
                end = off
            break
        if length & 0xC0 == 0xC0:  # compression pointer
            if off + 1 >= len(msg):
                break
            ptr = ((length & 0x3F) << 8) | msg[off + 1]
            if not jumped:
                end = off + 2
            jumped = True
            off = ptr
            continue
        off += 1
        labels.append(msg[off:off + length].decode("ascii", "replace"))
        off += length
    return ".".join(labels), (end if jumped else off)


def _dns_query_udp(server: str, name: str, qtype: int,
                   timeout: float = 2.0) -> list[str]:
    """One DNS question over UDP. Returns IP strings (A or AAAA).
    Raises socket.gaierror / OSError / ValueError on any failure —
    the caller turns that into a resolution failure naming the name."""
    import random
    txid = random.randint(0, 0xFFFF)
    query = _dns_build_query(name, qtype, txid)
    sock = socket.socket(socket.AF_INET6 if ":" in server else socket.AF_INET,
                         socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(query, (server, 53))
        msg, _addr = sock.recvfrom(4096)
    finally:
        sock.close()
    if len(msg) < 12:
        raise ValueError("short DNS response")
    _rxid, _flags, qdcount, ancount, _ns, _ar = struct.unpack(">HHHHHH", msg[:12])
    if _rxid != txid:
        raise ValueError("DNS transaction id mismatch")
    off = 12
    for _ in range(qdcount):  # skip the question section
        _qname, off = _dns_read_name(msg, off)
        off += 4
    out: list[str] = []
    for _ in range(ancount):
        _rname, off = _dns_read_name(msg, off)
        if off + 10 > len(msg):
            break
        rtype, _rclass, _ttl, rdlen = struct.unpack(">HHIH", msg[off:off + 10])
        off += 10
        rdata = msg[off:off + rdlen]
        off += rdlen
        if rtype == 1 and len(rdata) == 4:  # A
            out.append(socket.inet_ntoa(rdata))
        elif rtype == 28 and len(rdata) == 16:  # AAAA
            out.append(socket.inet_ntop(socket.AF_INET6, rdata))
    return out


# --- Typed DNS records (1.17.9 WHOIS/DNS info) ------------------------
# _dns_query_udp above answers only "which IPs" (A/AAAA). The intel
# endpoints need every record type with its TTL, so this section
# parses rdata per type. The two functions share the query builder
# and the name reader; _dns_query_udp keeps its exact contract (its
# callers resolve scan targets and must not change).

# DNS type codes the intel endpoints ask about.
DNS_QTYPES: dict[str, int] = {
    "A": 1, "AAAA": 28, "MX": 15, "NS": 2, "TXT": 16, "CNAME": 5,
    "SOA": 6, "PTR": 12,
}
DNS_RECORD_TYPES: tuple[str, ...] = ("A", "AAAA", "MX", "NS", "TXT",
                                     "CNAME", "SOA")


def _dns_parse_rdata(msg: bytes, rdata_off: int, rtype: int,
                     rdata: bytes) -> dict | None:
    """One answer's rdata as a record dict, or None when the rdata is
    malformed for its type. A/AAAA/NS/CNAME/PTR/TXT records are
    {"value": str, "ttl": int} (ttl filled in by the caller); MX adds
    preference/exchange; SOA carries its seven fields. A multi-string
    TXT record is joined into one value (RFC 1035: the character
    strings of one TXT record concatenate)."""
    try:
        if rtype == 1 and len(rdata) == 4:  # A
            return {"value": socket.inet_ntoa(rdata)}
        if rtype == 28 and len(rdata) == 16:  # AAAA
            return {"value": socket.inet_ntop(socket.AF_INET6, rdata)}
        if rtype in (2, 5, 12):  # NS / CNAME / PTR: a domain name
            name, _end = _dns_read_name(msg, rdata_off)
            return {"value": name} if name else None
        if rtype == 15 and len(rdata) >= 3:  # MX: preference + exchange
            preference = struct.unpack(">H", rdata[:2])[0]
            exchange, _end = _dns_read_name(msg, rdata_off + 2)
            if not exchange:
                return None
            return {"value": f"{preference} {exchange}",
                    "preference": preference, "exchange": exchange}
        if rtype == 16:  # TXT: length-prefixed strings, joined
            parts: list[str] = []
            pos = 0
            while pos < len(rdata):
                n = rdata[pos]
                pos += 1
                parts.append(rdata[pos:pos + n].decode("utf-8", "replace"))
                pos += n
            return {"value": "".join(parts)}
        if rtype == 6 and len(rdata) >= 22:  # SOA
            mname, off = _dns_read_name(msg, rdata_off)
            rname, off = _dns_read_name(msg, off)
            serial, refresh, retry, expire, minimum = struct.unpack(
                ">IIIII", msg[off:off + 20])
            return {"mname": mname, "rname": rname, "serial": serial,
                    "refresh": refresh, "retry": retry, "expire": expire,
                    "minimum": minimum}
    except Exception:
        return None
    return None


def _dns_parse_records_response(msg: bytes, txid: int,
                                qtype: int) -> tuple[list[dict], int]:
    """Parse one DNS response message into (records, rcode): records
    are the answer-section records whose type matches the question,
    each with its TTL; rcode is the response code (0 = NOERROR,
    3 = NXDOMAIN). Raises ValueError on a short response, a
    transaction-id mismatch, or a truncated (TC) reply — a TC reply
    is a failure here, not a partial answer; the caller retries it
    over TCP (RFC 7766)."""
    if len(msg) < 12:
        raise ValueError("short DNS response")
    _rxid, flags, qdcount, ancount, _ns, _ar = struct.unpack(
        ">HHHHHH", msg[:12])
    if _rxid != txid:
        raise ValueError("DNS transaction id mismatch")
    if flags & 0x0200:  # TC — truncated, the answer may be incomplete
        raise ValueError("truncated DNS response")
    rcode = flags & 0x000F
    off = 12
    for _ in range(qdcount):  # skip the question section
        _qname, off = _dns_read_name(msg, off)
        off += 4
    out: list[dict] = []
    for _ in range(ancount):
        _rname, off = _dns_read_name(msg, off)
        if off + 10 > len(msg):
            break
        rtype, _rclass, ttl, rdlen = struct.unpack(">HHIH", msg[off:off + 10])
        off += 10
        rdata_off = off
        rdata = msg[off:off + rdlen]
        off += rdlen
        if rtype != qtype:
            continue
        record = _dns_parse_rdata(msg, rdata_off, rtype, rdata)
        if record is not None:
            record["ttl"] = ttl
            out.append(record)
    return out, rcode


def _recv_exact(sock, n: int) -> bytes:
    """Read exactly n bytes from a stream socket, or raise ValueError
    if the peer closes early. recv() may return short reads."""
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ValueError("DNS TCP connection closed early")
        buf += chunk
    return buf


def _dns_query_tcp_records(server: str, name: str, qtype: int,
                           timeout: float = 2.0) -> tuple[list[dict], int]:
    """One DNS question over TCP (RFC 7766: 2-byte length prefix,
    then the message). Same return and failure contract as the UDP
    path; a truncated TCP reply raises ValueError like the UDP one."""
    import random
    txid = random.randint(0, 0xFFFF)
    query = _dns_build_query(name, qtype, txid)
    sock = socket.create_connection((server, 53), timeout=timeout)
    try:
        sock.sendall(struct.pack(">H", len(query)) + query)
        (length,) = struct.unpack(">H", _recv_exact(sock, 2))
        msg = _recv_exact(sock, length)
    finally:
        sock.close()
    return _dns_parse_records_response(msg, txid, qtype)


def _dns_query_records(server: str, name: str, qtype: int,
                       timeout: float = 2.0) -> tuple[list[dict], int]:
    """One DNS question over UDP, typed answers. Returns
    (records, rcode): records are the answer-section records whose
    type matches the question, each with its TTL; rcode is the
    response code (0 = NOERROR, 3 = NXDOMAIN). Raises socket.gaierror
    / OSError / ValueError on any failure (timeout, short response,
    transaction-id mismatch) — the caller marks that type
    "unavailable", never "no records". A truncated (TC) UDP reply is
    retried over TCP (RFC 7766) instead of failing: some names (e.g.
    google.com TXT, 17 records) do not fit in a 512-byte UDP answer.
    Only if the TCP reply also fails or truncates is the type a
    failure."""
    import random
    txid = random.randint(0, 0xFFFF)
    query = _dns_build_query(name, qtype, txid)
    sock = socket.socket(socket.AF_INET6 if ":" in server else socket.AF_INET,
                         socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(query, (server, 53))
        msg, _addr = sock.recvfrom(4096)
    finally:
        sock.close()
    try:
        return _dns_parse_records_response(msg, txid, qtype)
    except ValueError as e:
        if str(e) != "truncated DNS response":
            raise
    return _dns_query_tcp_records(server, name, qtype, timeout=timeout)


def lookup_dns_records(name: str, cfg: DNSConfig,
                       *, query_fn=None) -> dict:
    """All DNS record types for one name (1.17.9 intel endpoint).
    Returns {"records": {type: list[dict] | None}, "unavailable_types":
    [...], "nxdomain": bool, "dns_server": str | None}. One UDP query
    per type, 2 s each, in parallel (bounded pool, max 4). A type that
    times out is None + listed in unavailable_types — "looked up, no
    answer" is never confused with "no records". NXDOMAIN (rcode 3)
    means the name does not exist: every list is empty. Servers are
    tried in order (configured dns_server, else system nameservers);
    the first server that answers any type wins. Raises
    socket.gaierror when no server answers at all, and ValueError
    when the name is not a valid hostname. `query_fn` is the test hook:
    (server, name, qtype) -> (records, rcode)."""
    if not isinstance(name, str) or not _HOSTNAME_RE.match(name.strip()):
        raise ValueError(f"Invalid hostname: {name!r}")
    target = name.strip().rstrip(".")
    servers = effective_nameservers(cfg)
    if not servers:
        raise socket.gaierror("No DNS server configured — set one in "
                               "Settings or check /etc/resolv.conf")
    ask = query_fn or _dns_query_records
    from concurrent.futures import ThreadPoolExecutor

    for server in servers:
        results: dict[str, list[dict] | None] = {}
        unavailable: list[str] = []
        nxdomain = False
        answered = False

        def _ask_one(rtype_name: str):
            qtype = DNS_QTYPES[rtype_name]
            try:
                records, rcode = ask(server, target, qtype)
            except Exception:
                return rtype_name, None, None
            return rtype_name, records, rcode

        with ThreadPoolExecutor(max_workers=4) as pool:
            for rtype_name, records, rcode in pool.map(
                    _ask_one, DNS_RECORD_TYPES):
                if records is None:
                    unavailable.append(rtype_name)
                    continue
                answered = True
                if rcode == 3:
                    nxdomain = True
                results[rtype_name] = list(records)
        if not answered:
            continue  # this server answered nothing — try the next
        if nxdomain:
            return {"records": {t: [] for t in DNS_RECORD_TYPES},
                    "unavailable_types": [],
                    "nxdomain": True, "dns_server": server}
        for t in DNS_RECORD_TYPES:
            if t not in results:
                results[t] = None
        return {"records": results,
                "unavailable_types": unavailable,
                "nxdomain": False, "dns_server": server}
    raise socket.gaierror(
        "DNS servers did not answer: "
        + ", ".join(servers))


def _resolve_via_server(server: str, name: str) -> list[str]:
    """Resolve via a configured DNS server (A + AAAA). Raises
    socket.gaierror when nothing answers / nothing resolves."""
    ips: list[str] = []
    errors: list[str] = []
    for qtype in (1, 28):
        try:
            ips.extend(_dns_query_udp(server, name, qtype))
        except Exception as e:  # noqa: BLE001 - any failure is "no answer"
            errors.append(str(e))
    ips = list(dict.fromkeys(ips))
    if not ips:
        raise socket.gaierror(
            f"DNS server {server} did not resolve {name!r}"
            + (f" ({errors[0]})" if errors else ""))
    return ips


def _resolve_via_system(name: str) -> list[str]:
    """Resolve via the system resolver (getaddrinfo — honours
    /etc/resolv.conf search domains). Raises socket.gaierror."""
    infos = socket.getaddrinfo(name, None)
    ips: list = []
    for _fam, _t, _p, _c, sockaddr in infos:
        try:
            ips.append(ipaddress.ip_address(sockaddr[0]))
        except ValueError:
            continue
    ips = list(dict.fromkeys(ips))
    if not ips:
        raise socket.gaierror(f"Name or service not known: {name}")
    return [str(a) for a in ips]


def default_resolver(name: str, cfg: DNSConfig) -> list[str]:
    """Resolve one DNS name to IP strings with the configured
    resolver. Raises socket.gaierror on failure. Signature is
    (name, cfg) so tests can pass a stub as `resolver` instead —
    the stub takes just (name)."""
    if cfg.dns_server:
        return _resolve_via_server(cfg.dns_server, name)
    return _resolve_via_system(name)


# --- Certificate Transparency (crt.sh) -------------------------------
# Passive, public, no probing of the target: crt.sh indexes the
# public CT logs. `%.example.com` returns every certificate issued
# for the domain or any subdomain. Never raises for a bad HTTP
# status — the caller records a note and continues with DNS only.

def fetch_ct_subdomains(domain: str, timeout: float = 15.0) -> list[str]:
    """Subdomain names for `domain` from crt.sh. Returns bare names
    (leading "*." stripped), deduplicated, order preserved, capped
    at CT_MAX_NAMES. Raises on network/HTTP/JSON failure."""
    url = ("https://crt.sh/?q=%25." + urllib.parse.quote(domain)
           + "&output=json")
    req = urllib.request.Request(url, headers={"User-Agent": "MosNIC/1.7"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    names: list[str] = []
    for row in data if isinstance(data, list) else []:
        raw = row.get("name_value", "") if isinstance(row, dict) else ""
        for part in str(raw).splitlines():
            name = part.strip().lower().rstrip(".")
            if name.startswith("*."):
                name = name[2:]
            if name and name.endswith("." + domain.lower()) and name != domain.lower():
                if name not in names:
                    names.append(name)
    return names[:CT_MAX_NAMES]


def _expand_name_set(domain: str, cfg: DNSConfig, *, include_apex: bool,
                     resolver, ct_fetcher) -> tuple[list[str], list[str],
                                                    list[str], list[str]]:
    """Expand a domain/wildcard: apex (if include_apex) + CT
    subdomains + wordlist candidates (own domains only). Returns
    (resolved_ip_strings, expanded_names, failed_names, notes).
    Raises TargetValidationError when NOTHING resolves (loud, with
    counts) or when the expansion exceeds cfg.max_hosts."""
    notes: list[str] = []
    candidates: list[str] = []
    wordlist_names: set[str] = set()
    if include_apex:
        candidates.append(domain)
    ct_names: list[str] = []
    try:
        ct_names = ct_fetcher(domain)
    except Exception as e:  # noqa: BLE001 - CT is best-effort, DNS decides
        notes.append(f"Certificate Transparency lookup for {domain!r} "
                     f"failed ({e}) — continuing with DNS only")
    for n in ct_names:
        if n not in candidates:
            candidates.append(n)
    if _is_own_domain(domain, cfg):
        for word in SUBDOMAIN_WORDLIST:
            cand = f"{word}.{domain}"
            if cand not in candidates:
                candidates.append(cand)
                wordlist_names.add(cand)
    resolved: list[str] = []
    expanded_names: list[str] = []
    failed_names: list[str] = []
    for name in candidates:
        try:
            ips = resolver(name)
        except Exception:  # noqa: BLE001 - any failure is "did not resolve"
            # Wordlist candidates are probes, not requested names:
            # a miss is expected, so it is not reported as a failure.
            if name not in wordlist_names:
                failed_names.append(name)
            continue
        if not ips:
            if name not in wordlist_names:
                failed_names.append(name)
            continue
        expanded_names.append(name)
        for ip in ips:
            if ip not in resolved:
                resolved.append(ip)
        if len(resolved) > cfg.max_hosts:
            raise _fail(
                f"Target {domain!r} expands to more than "
                f"{cfg.max_hosts} hosts — narrow the target or raise "
                f"'Max scan hosts' in Settings (admin only)")
    if not resolved:
        detail = f"Certificate Transparency found {len(ct_names)} subdomain(s)" \
            if ct_names else "Certificate Transparency found no subdomains"
        raise _fail(
            f"Target {domain!r} expanded to no resolvable hosts "
            f"({detail}; apex "
            f"{'did not resolve' if include_apex else 'not included'}) — "
            f"nothing to scan")
    return resolved, expanded_names, failed_names, notes


def _fail(message: str, code: str | None = None) -> TargetValidationError:
    err = TargetValidationError(message)
    err.code = code  # type: ignore[attr-defined]
    return err


def http_status_for(error: TargetValidationError) -> int:
    """HTTP status for a scope failure: always 400. The old 422
    (public-target confirmation missing) is gone with the public
    checks (2026-11-29); kept as a function so call sites need no
    change."""
    return 400


def canonical_role_name(value) -> str | None:
    """Best-effort role-name resolution for a User, a Role row, a legacy
    enum member, or a plain string. Returns the current built-in name
    (junior/senior/manager/superadmin), the unknown name unchanged, or
    None when nothing usable was given. Never raises."""
    try:
        if value is None:
            return None
        # A User (or anything with a .role attribute): recurse into it.
        role = getattr(value, "role", None)
        if role is not None and value is not role:
            # Distinguish a User (role is a row/enum/string) from a Role
            # row itself (which has .name/.permissions, not .role).
            return canonical_role_name(role)
        name = getattr(value, "name", None) or getattr(value, "value", None)
        if name is None:
            name = value if isinstance(value, str) else None
        if name is None:
            return None
        name = str(name).strip()
        if not name:
            return None
        if name in _LEGACY_ROLE_MAP:
            return _LEGACY_ROLE_MAP[name]
        return name
    except Exception:
        return None


def _role_name(user=None, role=None) -> str | None:
    if role is not None:
        name = canonical_role_name(role)
        if name is not None:
            return name
    return canonical_role_name(user)


def classify_ip(ip) -> str:
    """Classify one IP address: private | public | cgnat | blocked.

    Order matters: blocked ranges first, CGNAT before is_private
    (Python reports 100.64.0.0/10 as private), RFC1918/ULA next, then
    global-unicast as public. Anything left — documentation/test nets
    and other non-routable space — is blocked, never public.
    """
    if isinstance(ip, str):
        ip = ipaddress.ip_address(ip)
    # IPv4-mapped IPv6 (e.g. ::ffff:192.168.0.1): judge the v4 address.
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None:
        ip = mapped
    for net, _label in _BLOCKED_NETS:
        if ip.version == net.version and ip in net:
            return "blocked"
    if ip.is_multicast or ip.is_loopback or ip.is_link_local \
            or ip.is_unspecified or ip.is_reserved:
        return "blocked"
    if any(ip.version == net.version and ip in net for net in _DOC_NETS):
        return "blocked"
    if ip.version == 4 and ip in _CGNAT:
        return "cgnat"
    if any(ip.version == net.version and ip in net for net in _RFC1918) \
            or (ip.version == 6 and ip in _ULA) or ip.is_private:
        return "private"
    if ip.is_global:
        return "public"
    return "blocked"


def blocked_range_for(ip) -> str | None:
    """The BLOCKED_NETWORKS entry covering `ip`, e.g.
    "127.0.0.0/8 (loopback)", or None when no blocked range covers it."""
    if isinstance(ip, str):
        ip = ipaddress.ip_address(ip)
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None:
        ip = mapped
    for net, label in _BLOCKED_NETS:
        if ip.version == net.version and ip in net:
            return f"{net} ({label})"
    return None


def _worst_classification(classifications) -> str:
    order = {"blocked": 0, "public": 1, "cgnat": 2, "private": 3}
    return min(classifications, key=lambda c: order.get(c, 0))


def _parsed_from_ips(input_: str, kind: str, ips: list,
                     *, expanded_names=None, failed_names=None,
                     notes=None) -> ParsedTarget:
    """ParsedTarget for a name target from its resolved IPs."""
    ips = list(dict.fromkeys(ips))
    classification = _worst_classification(
        [classify_ip(a) for a in ips])
    return ParsedTarget(
        input=input_, kind=kind, classification=classification,
        resolved=[str(a) for a in ips], hosts=len(ips),
        networks=[ipaddress.ip_network(
            f"{a}/{a.max_prefixlen}") for a in ips],
        intervals=[(int(a), int(a), a.version) for a in ips],
        expanded_names=list(expanded_names or []),
        failed_names=list(failed_names or []),
        notes=list(notes or []))


def parse_target(entry, *, dns: DNSConfig | None = None,
                 resolver=None, ct_fetcher=None) -> ParsedTarget:
    """Parse one target entry. Raises TargetValidationError naming the
    entry on: empty entry, shell characters, bad range, unresolvable
    hostname, empty domain/wildcard expansion, or anything that is
    not a CIDR / IP / range / PQDN / FQDN / domain / wildcard.

    `dns` is the DNSConfig (default: system resolver + system search
    domains, 1024-host cap). `resolver` is an injectable
    (name) -> [ip-strings] (tests stub DNS); `ct_fetcher` an
    injectable (domain) -> [subdomain names] (tests stub crt.sh).
    Defaults resolve for real."""
    if not isinstance(entry, str) or not entry.strip():
        raise _fail(f"Invalid target: {entry!r}")
    raw = entry.strip()
    if any(c in SHELL_CHARS for c in raw):
        raise _fail(f"Invalid characters in target: {raw!r}")
    cfg = dns or DNSConfig()
    resolve = resolver or (lambda name: default_resolver(name, cfg))
    fetch_ct = ct_fetcher or (lambda domain: fetch_ct_subdomains(
        domain, timeout=cfg.ct_timeout))
    # Wildcard "*.example.com" — expand to the domain's subdomains
    # (apex NOT included: that is what a wildcard means).
    if raw.startswith("*."):
        base = raw[2:]
        if "." not in base or not _HOSTNAME_RE.match(base):
            raise _fail(f"Invalid target: {raw!r}")
        resolved, expanded, failed, notes = _expand_name_set(
            base.lower(), cfg, include_apex=False,
            resolver=resolve, ct_fetcher=fetch_ct)
        ips = [ipaddress.ip_address(a) for a in resolved]
        return _parsed_from_ips(raw, "wildcard", ips,
                                expanded_names=expanded,
                                failed_names=failed, notes=notes)
    # CIDR or single IP (with or without an explicit prefix).
    try:
        net = ipaddress.ip_network(raw, strict=False)
    except ValueError:
        net = None
    if net is not None:
        if "/" in raw and net.prefixlen < net.max_prefixlen:
            kind = "cidr"
        else:
            kind = "ip"
        ips = [net.network_address, net.broadcast_address]
        classification = _worst_classification(
            [classify_ip(a) for a in ips])
        resolved = [str(a) for a in dict.fromkeys(ips)]
        return ParsedTarget(input=raw, kind=kind, classification=classification,
                            resolved=resolved, hosts=net.num_addresses,
                            networks=[net],
                            intervals=[(int(net.network_address),
                                        int(net.broadcast_address),
                                        net.version)])
    # IP range "start-end" — hyphen only (an en-dash is not a separator:
    # it fails the hostname check below with a clear error). Both sides
    # must be IPs of the same version, start <= end.
    if "-" in raw:
        parts = raw.split("-")
        if len(parts) == 2:
            try:
                start = ipaddress.ip_address(parts[0].strip())
                end = ipaddress.ip_address(parts[1].strip())
            except ValueError:
                start = end = None
            if start is not None and end is not None:
                if start.version != end.version:
                    raise _fail(
                        f"Invalid IP range {raw!r}: start and end must be "
                        f"the same IP version")
                if int(start) > int(end):
                    raise _fail(
                        f"Invalid IP range {raw!r}: start is after end")
                classification = _worst_classification(
                    [classify_ip(start), classify_ip(end)])
                return ParsedTarget(
                    input=raw, kind="range", classification=classification,
                    resolved=[str(start), str(end)],
                    hosts=int(end) - int(start) + 1,
                    networks=[ipaddress.ip_network(
                        f"{start}/{start.max_prefixlen}"),
                        ipaddress.ip_network(f"{end}/{end.max_prefixlen}")],
                    intervals=[(int(start), int(end), start.version)])
    # A dotted-numeric string is an attempted IP literal, not a hostname:
    # glibc's getaddrinfo() "resolves" 999.999.999.999 to a nonsense
    # address, so it must be rejected here, before DNS is consulted.
    if re.fullmatch(r"[0-9.]+", raw):
        raise _fail(f"Invalid target: {raw!r}")
    # Name targets — kind by shape (see the module docstring):
    # single label = PQDN, two labels = domain, three+ = FQDN.
    if not _HOSTNAME_RE.match(raw):
        raise _fail(f"Invalid target: {raw!r}")
    if "." not in raw:
        # PQDN: try the bare name (the system resolver already
        # appends search domains), then name + each search domain
        # explicitly, so the tried names are visible in the error.
        tried = [raw] + [f"{raw}.{d}" for d in effective_search_domains(cfg)]
        ips: list = []
        failed: list[str] = []
        succeeded: list[str] = []
        for cand in dict.fromkeys(tried):
            try:
                got = [ipaddress.ip_address(s) for s in resolve(cand)]
            except Exception:  # noqa: BLE001 - any failure is "did not resolve"
                failed.append(cand)
                continue
            if got:
                succeeded.append(cand)
                for ip in got:
                    if ip not in ips:
                        ips.append(ip)
        if not ips:
            raise _fail(
                f"Cannot resolve hostname: {raw!r} (tried "
                f"{', '.join(tried)} — set the DNS search domain in "
                f"Settings if this host lives in another domain)")
        notes = ([f"Resolved as {succeeded[0]}"] if succeeded and succeeded[0] != raw else [])
        return _parsed_from_ips(raw, "pqdn", ips,
                                expanded_names=succeeded,
                                failed_names=[f for f in failed if f != raw],
                                notes=notes)
    if raw.count(".") == 1:
        # Domain: apex PLUS subdomain enumeration (CT primary,
        # wordlist for own domains only). The apex failing does not
        # fail the target by itself — the subdomains may still
        # resolve — but it is recorded in failed_names / notes.
        resolved, expanded, failed, notes = _expand_name_set(
            raw.lower(), cfg, include_apex=True,
            resolver=resolve, ct_fetcher=fetch_ct)
        ips = [ipaddress.ip_address(a) for a in resolved]
        if raw.lower() in failed:
            notes.append(f"Apex {raw!r} did not resolve — scanning "
                         f"its subdomains only")
        return _parsed_from_ips(raw, "domain", ips,
                                expanded_names=expanded,
                                failed_names=failed, notes=notes)
    # FQDN (three or more labels): resolve the name itself.
    try:
        ip_strs = resolve(raw)
    except Exception:  # noqa: BLE001 - any failure is "did not resolve"
        raise _fail(f"Cannot resolve hostname: {raw!r}")
    resolved_ips = []
    for ip_str in ip_strs:
        try:
            resolved_ips.append(ipaddress.ip_address(ip_str))
        except ValueError:
            continue
    resolved_ips = list(dict.fromkeys(resolved_ips))
    if not resolved_ips:
        raise _fail(f"Cannot resolve hostname: {raw!r}")
    return _parsed_from_ips(raw, "fqdn", resolved_ips,
                            expanded_names=[raw])


def nmap_targets_for(parsed: ParsedTarget) -> list[str]:
    """The nmap-ready target list for one parsed entry: CIDR / IP /
    range entries verbatim (nmap expands them); name entries replaced
    by their resolved IPs, so nmap never re-resolves a name at run
    time in a way that could bypass scope."""
    if parsed.kind in ("cidr", "ip", "range"):
        return [parsed.input]
    return list(parsed.resolved)


def expand_targets(targets, *, db=None, dns: DNSConfig | None = None,
                   resolver=None, ct_fetcher=None
                   ) -> tuple[list[str], list[ParsedTarget]]:
    """Parse `targets` and return (nmap-ready target list, parsed
    entries). The nmap-ready list is what is STORED on the scan row
    (scans.expanded_targets) and handed to nmap — see the design
    decision in the module docstring. `db` (when given) reads the
    DNS settings from the settings table; otherwise the system
    defaults apply."""
    if dns is None and db is not None:
        dns = dns_config_for_scope(load_scope(db))
    parsed = parse_targets(targets, dns=dns, resolver=resolver,
                           ct_fetcher=ct_fetcher)
    ready: list[str] = []
    for entry in parsed:
        for target in nmap_targets_for(entry):
            if target not in ready:
                ready.append(target)
    return ready, parsed


def parse_targets(targets, *, dns: DNSConfig | None = None,
                  resolver=None, ct_fetcher=None) -> list[ParsedTarget]:
    """Parse every entry; raises on the first bad one."""
    if not targets:
        raise _fail("At least one target is required")
    return [parse_target(t, dns=dns, resolver=resolver,
                         ct_fetcher=ct_fetcher) for t in targets]


def estimate_hosts(targets) -> int:
    """Total expanded host count, de-duplicated across overlapping
    entries (interval merge — cheap even for a /8, since it works on
    integer bounds, not per-host sets)."""
    entries = parse_targets(targets)
    return _merged_host_count(entries)


def _merged_host_count(entries: list[ParsedTarget]) -> int:
    intervals: list[tuple[int, int, int]] = []
    for e in entries:
        intervals.extend(e.intervals)
    total = 0
    for version in (4, 6):
        spans = sorted((s, e) for s, e, v in intervals if v == version)
        cur_start = cur_end = None
        for s, e in spans:
            if cur_start is None:
                cur_start, cur_end = s, e
            elif s <= cur_end + 1:
                cur_end = max(cur_end, e)
            else:
                total += cur_end - cur_start + 1
                cur_start, cur_end = s, e
        if cur_start is not None:
            total += cur_end - cur_start + 1
    return total


# --- Allowlist entries that are names ----------------------------------
# The allowlist holds the same forms as scan targets (CIDR / IP /
# range / PQDN / FQDN / domain / wildcard). Name entries are resolved
# through the SAME parser as scan targets (parse_target above — same
# resolver, same CT-log expansion for domain/wildcard, same no-AXFR
# rule), and re-resolved at enforcement time, since DNS answers
# change. Successful resolutions are cached briefly so a domain
# entry's CT expansion is not re-fetched for every validation call;
# failures are never cached and fail loudly, naming the entry.

ALLOWLIST_CACHE_TTL = 300.0
_ALLOWLIST_CACHE: dict = {}


def clear_allowlist_cache() -> None:
    """Drop the allowlist resolution cache (tests; and any caller
    that needs a guaranteed-fresh resolution)."""
    _ALLOWLIST_CACHE.clear()


def _allowlist_entry_shape(entry: str) -> str | None:
    """Kind of an allowlist entry by shape only (no I/O): "cidr" /
    "ip" / "range" / "name", or None when it is none of those
    (legacy junk — skipped at enforcement, exactly as load_scope
    used to skip non-network values)."""
    raw = entry.strip() if isinstance(entry, str) else ""
    if not raw:
        return None
    try:
        net = ipaddress.ip_network(raw, strict=False)
    except ValueError:
        net = None
    if net is not None:
        return "cidr" if "/" in raw and net.prefixlen < net.max_prefixlen else "ip"
    if "-" in raw:
        parts = raw.split("-")
        if len(parts) == 2:
            try:
                start = ipaddress.ip_address(parts[0].strip())
                end = ipaddress.ip_address(parts[1].strip())
            except ValueError:
                start = end = None
            if (start is not None and end is not None
                    and start.version == end.version
                    and int(start) <= int(end)):
                return "range"
    base = raw[2:] if raw.startswith("*.") else raw
    if _HOSTNAME_RE.match(base):
        return "name"
    return None


def resolve_allowlist_entry(entry, dns: DNSConfig | None = None,
                            *, resolver=None, ct_fetcher=None):
    """Resolve one allowlist entry to (networks, summary). Networks
    are the ipaddress objects a target must sit inside; summary is
    the display dict (kind / classification / resolved IPs /
    expanded names / failed names / notes). Raises
    TargetValidationError naming the entry when it is an invalid
    shape or does not resolve. Name resolutions are cached briefly
    (ALLOWLIST_CACHE_TTL); injected resolvers bypass the cache
    (tests stub DNS per test)."""
    raw = entry.strip() if isinstance(entry, str) else ""
    shape = _allowlist_entry_shape(raw)
    if shape is None:
        raise _fail(
            f"Invalid allowlist entry: {raw!r} — entries may be a CIDR, "
            f"IP, IP range, hostname, domain or wildcard (*.example.com)")
    cfg = dns or DNSConfig()
    cache_key = None
    if resolver is None and ct_fetcher is None and shape == "name":
        cache_key = (raw, cfg.dns_server, tuple(cfg.search_domains),
                     cfg.max_hosts)
        hit = _ALLOWLIST_CACHE.get(cache_key)
        if hit is not None:
            stamp, nets, summary = hit
            if time.monotonic() - stamp < ALLOWLIST_CACHE_TTL:
                return list(nets), dict(summary)
    parsed = parse_target(raw, dns=cfg, resolver=resolver,
                          ct_fetcher=ct_fetcher)
    if parsed.kind == "range":
        # parse_target stores a range as its two /32 endpoints; the
        # allowlist needs the covering networks, not the endpoints.
        s, e, _v = parsed.intervals[0]
        nets = list(ipaddress.summarize_address_range(
            ipaddress.ip_address(s), ipaddress.ip_address(e)))
    else:
        nets = list(parsed.networks)
    summary = {"input": parsed.input, "kind": parsed.kind,
               "classification": parsed.classification,
               "resolved": list(parsed.resolved), "hosts": parsed.hosts,
               "expanded_names": list(parsed.expanded_names),
               "failed_names": list(parsed.failed_names),
               "notes": list(parsed.notes)}
    if cache_key is not None:
        _ALLOWLIST_CACHE[cache_key] = (time.monotonic(), list(nets),
                                       dict(summary))
    return nets, summary


def effective_allowed_networks(scope: Scope, dns: DNSConfig | None = None,
                               *, resolver=None, ct_fetcher=None):
    """The allowlist as IP networks, re-resolved now: CIDR/IP/range
    entries verbatim (ranges summarised to their covering networks),
    name entries replaced by their resolved IPs. Raises
    TargetValidationError naming the entry when a name entry cannot
    be resolved — a stale allowlist entry must fail loudly, never
    silently shrink the scope. Entries that are not any valid shape
    are skipped (legacy junk, as load_scope used to skip them)."""
    cfg = dns or dns_config_for_scope(scope)
    nets: list = []
    for raw in scope.allowed_networks:
        if _allowlist_entry_shape(raw) is None:
            continue
        try:
            entry_nets, _summary = resolve_allowlist_entry(
                raw, dns=cfg, resolver=resolver, ct_fetcher=ct_fetcher)
        except TargetValidationError as e:
            raise _fail(
                f"Allowlist entry {raw!r} could not be resolved ({e}) — "
                f"fix or remove it in Settings (System settings → "
                f"Scanning scope)")
        nets.extend(entry_nets)
    return nets


def _setting_rows(db) -> dict:
    """Read the settings table into {key: value}. Never raises — a
    missing table / dead DB means 'no rows' and the caller falls back
    to env/config."""
    try:
        from backend.app.models import Setting
        return {r.key: r.value for r in db.query(Setting).all()}
    except Exception:
        return {}


def _env_or_config(key: str, default: str) -> str:
    import os
    if key in os.environ:
        return os.environ[key]
    try:
        from backend.app.config import get_settings
        return str(getattr(get_settings(), key, default))
    except Exception:
        return default


def scan_validation_kwargs(db, scan) -> dict:
    """Resolve the validate_targets kwargs for a stored Scan row: the
    creator's User row, the scan's stored public confirmation (inert
    since the public checks were removed 2026-11-29 — kept so stored
    rows still re-validate), and the DB session (so scope is read
    from the settings table, not env vars)."""
    creator = None
    created_by = getattr(scan, "created_by", None)
    if created_by is not None and db is not None:
        from backend.app.models import User
        creator = db.query(User).filter(User.id == created_by).first()
    return {"user": creator,
            "public_confirmed": bool(getattr(scan, "public_confirmed", False)),
            "db": db}


def load_scope(db=None) -> Scope:
    """The effective scanning scope: settings-table rows win; env /
    config values fill in any key with no row. When no DB session is
    available a short-lived one is opened (and closed) so the scanner
    still reads the table; any failure there falls back to env/config,
    never to an exception — a settings read must not fail a scan by
    itself (the old env-only behaviour is the fallback).

    Since 2026-11-29 the allowlist (allowed_target_networks) and the
    public toggle (allow_public_targets) are read but INERT — nothing
    enforces them. Still live: max_scan_hosts and the DNS settings."""
    rows: dict = {}
    if db is not None:
        rows = _setting_rows(db)
    else:
        try:
            from backend.app.database import SessionLocal
            session = SessionLocal()
            try:
                rows = _setting_rows(session)
            finally:
                session.close()
        except Exception:
            rows = {}

    raw_allowed = rows.get("allowed_target_networks") or _env_or_config(
        "ALLOWED_TARGET_NETWORKS", DEFAULT_ALLOWED_NETWORKS)
    # Kept verbatim (CIDR / IP / range / name forms) — the shape
    # check and resolution happen at enforcement time
    # (effective_allowed_networks), so a stored name is never
    # silently dropped here the way non-network values used to be.
    allowed: list[str] = []
    for part in str(raw_allowed).split(","):
        part = part.strip()
        if part:
            allowed.append(part)
    if not allowed:
        allowed = [p.strip() for p in DEFAULT_ALLOWED_NETWORKS.split(",")]

    raw_public = rows.get("allow_public_targets")
    if raw_public is None:
        raw_public = _env_or_config("ALLOW_PUBLIC_TARGETS", "false")
    allow_public = str(raw_public).strip().lower() in ("true", "1", "yes")

    raw_max = rows.get("max_scan_hosts")
    if raw_max is None:
        raw_max = _env_or_config("MAX_SCAN_HOSTS", str(DEFAULT_MAX_HOSTS))
    try:
        max_hosts = int(str(raw_max).strip())
    except (TypeError, ValueError):
        max_hosts = DEFAULT_MAX_HOSTS
    max_hosts = max(1, min(100000, max_hosts))
    raw_search = rows.get("dns_search_domain")
    if raw_search is None:
        raw_search = _env_or_config("DNS_SEARCH_DOMAIN", "")
    raw_server = rows.get("dns_server")
    if raw_server is None:
        raw_server = _env_or_config("DNS_SERVER", "")
    return Scope(allowed_networks=allowed, allow_public=allow_public,
                 max_hosts=max_hosts,
                 dns_search_domain=str(raw_search or "").strip(),
                 dns_server=str(raw_server or "").strip())


def _net_in_allowlist(net, allowed_nets) -> bool:
    for a in allowed_nets:
        if a.version != net.version:
            continue  # subnet_of() raises TypeError across versions
        if net.subnet_of(a) or net.network_address in a:
            return True
    return False


def enforce(targets, *, user=None, role=None, public_confirmed: bool = False,
            db=None, exclude=None, dns: DNSConfig | None = None,
            resolver=None, ct_fetcher=None) -> list[ParsedTarget]:
    """Enforce the scope for a scan/schedule/preset. Returns the parsed
    entries on success; raises TargetValidationError naming the
    offending target AND how to allow it on any failure. `user` /
    `role` / `public_confirmed` are accepted for backward
    compatibility and ignored (public checks removed 2026-11-29).
    Exclude entries are validated with the same rules but do not
    count towards the host cap.
    `dns`/`resolver`/`ct_fetcher` are the name-target hooks (tests
    stub DNS / crt.sh through them); production callers leave them
    unset and the DNS settings come from the settings table."""
    scope = load_scope(db)
    if dns is None:
        dns = dns_config_for_scope(scope)
    entries = parse_targets(targets, dns=dns, resolver=resolver,
                            ct_fetcher=ct_fetcher)
    # Public checks REMOVED 2026-11-29 (user request): no allowlist
    # gate, no public toggle, no per-scan confirmation, no role gate.
    # `user` / `role` / `public_confirmed` are accepted and ignored.
    # Remaining enforcement: always-blocked ranges + host cap.

    def _check(parsed: list[ParsedTarget], *, count_hosts: bool) -> None:
        for e in parsed:
            if e.classification == "blocked":
                offender = next(
                    (ip for ip in e.resolved if classify_ip(ip) == "blocked"),
                    e.resolved[0] if e.resolved else e.input)
                blocked = blocked_range_for(offender)
                detail = f" ({blocked})" if blocked else ""
                raise _fail(
                    f"Target {e.input!r} is blocked{detail} — scanning "
                    f"this range is never allowed")
        if count_hosts:
            total = _merged_host_count(parsed)
            if total > scope.max_hosts:
                raise _fail(
                    f"Scan would cover {total} hosts, over the limit of "
                    f"{scope.max_hosts} — narrow the targets or raise "
                    f"'Max scan hosts' in Settings (admin only)")

    _check(entries, count_hosts=True)
    if exclude:
        _check(parse_targets(exclude, dns=dns, resolver=resolver,
                             ct_fetcher=ct_fetcher), count_hosts=False)
    return entries


_PRIVATE_LAN_NETS = _RFC1918 + (_CGNAT, _ULA)


def ip_is_private_lan(value) -> bool:
    """True only for RFC1918, CGNAT/tailnet or IPv6 ULA addresses."""
    try:
        ip = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return False
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None:
        ip = mapped
    return any(ip.version == net.version and ip in net
               for net in _PRIVATE_LAN_NETS)


def enforce_private_lan_targets(targets, *, db=None, dns=None,
                                resolver=None, ct_fetcher=None):
    """Nuclei Full mode scope (1.33.1): every parsed target interval
    and every resolved address must be private-LAN only. This is
    deliberately stricter than general scan scope, whose public
    checks were removed in 2026-11-29."""
    if dns is None and db is not None:
        dns = dns_config_for_scope(load_scope(db))
    entries = parse_targets(targets, dns=dns, resolver=resolver,
                            ct_fetcher=ct_fetcher)
    for entry in entries:
        for raw in entry.resolved or []:
            if not ip_is_private_lan(raw):
                raise _fail(
                    "Nuclei Full mode only runs against your own LAN; "
                    f"target {entry.input!r} resolves outside it ({raw})")
        for start, end, version in entry.intervals or []:
            first = ipaddress.ip_address(start)
            last = ipaddress.ip_address(end)
            if not any(first.version == net.version
                       and first in net and last in net
                       for net in _PRIVATE_LAN_NETS):
                raise _fail(
                    "Nuclei Full mode only runs against your own LAN; "
                    f"target {entry.input!r} is outside it")
        if not entry.resolved and not entry.intervals:
            raise _fail(
                "Nuclei Full mode only runs against your own LAN; "
                f"target {entry.input!r} could not be verified")
    return entries


def validate_preview(targets, *, user=None, role=None,
                     public_confirmed: bool = False, db=None,
                     exclude=None, dns: DNSConfig | None = None,
                     resolver=None, ct_fetcher=None) -> dict:
    """Dry-run validation for POST /api/v1/scans/validate: the same
    rules as enforce(), but collecting errors instead of raising on the
    first one. Returns the exact contract the frontend builds against:
    {entries, total_hosts, allowed, errors, requires_public_confirmation,
    out_of_scope}. `entries` covers every input (an unparsable entry
    appears with kind "invalid" and classification "blocked"); `errors`
    is the list of human-readable messages; `out_of_scope` is the list
    of inputs that fail scope (blocked ranges only, since the public
    checks were removed 2026-11-29). Each entry also carries
    `expanded_names` (the DNS names that resolved), `failed_names`
    (names tried that did not resolve) and `notes` — so the dry-run
    shows the resolved expansion BEFORE the scan runs.
    `requires_public_confirmation` is always False now (kept in the
    contract so existing clients do not break); `public_confirmed`
    is accepted and ignored."""
    scope = load_scope(db)
    if dns is None:
        dns = dns_config_for_scope(scope)
    entries_out: list[dict] = []
    errors: list[str] = []
    out_of_scope: list[str] = []
    requires_public_confirmation = False
    parsed_ok: list[ParsedTarget] = []

    def _preview_one(raw_entry, *, count: bool) -> ParsedTarget | None:
        try:
            parsed = parse_target(raw_entry, dns=dns, resolver=resolver,
                                  ct_fetcher=ct_fetcher)
        except TargetValidationError as e:
            entries_out.append({"input": str(raw_entry), "kind": "invalid",
                                "classification": "blocked", "resolved": [],
                                "hosts": 0, "expanded_names": [],
                                "failed_names": [str(raw_entry)], "notes": []})
            errors.append(str(e))
            out_of_scope.append(str(raw_entry))
            return None
        entries_out.append({"input": parsed.input, "kind": parsed.kind,
                            "classification": parsed.classification,
                            "resolved": list(parsed.resolved),
                            "hosts": parsed.hosts,
                            "expanded_names": list(parsed.expanded_names),
                            "failed_names": list(parsed.failed_names),
                            "notes": list(parsed.notes)})
        if parsed.classification == "blocked":
            offender = next(
                (ip for ip in parsed.resolved
                 if classify_ip(ip) == "blocked"),
                parsed.resolved[0] if parsed.resolved else parsed.input)
            blocked = blocked_range_for(offender)
            detail = f" ({blocked})" if blocked else ""
            errors.append(
                f"Target {parsed.input!r} is blocked{detail} — scanning "
                f"this range is never allowed")
            out_of_scope.append(parsed.input)
        # Public / CGNAT / private targets: no gate any more
        # (2026-11-29) — only blocked ranges and the host cap apply.
        if count:
            parsed_ok.append(parsed)
        return parsed

    if not targets:
        errors.append("At least one target is required")
    for t in list(targets or []):
        _preview_one(t, count=True)
    for t in list(exclude or []):
        _preview_one(t, count=False)
    total_hosts = _merged_host_count(parsed_ok)
    if parsed_ok and total_hosts > scope.max_hosts:
        errors.append(
            f"Scan would cover {total_hosts} hosts, over the limit of "
            f"{scope.max_hosts} — narrow the targets or raise 'Max scan "
            f"hosts' in Settings (admin only)")
    allowed = not errors
    return {"entries": entries_out, "total_hosts": total_hosts,
            "allowed": allowed, "errors": errors,
            "requires_public_confirmation": requires_public_confirmation,
            "out_of_scope": out_of_scope}
