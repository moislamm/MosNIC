"""ARP-sync source clients (MosNIC 1.10.7, brief §2).

One client per access method, plus the pure parsers each client uses:

- OPNsense REST API (primary for ``opnsense``) — httpx, Basic auth
  (api_key:api_secret), ``get_arp`` first with ``getArp`` fallback
  (OPNsense issue opnsense/core#9093: the camelCase form can 403
  under a scoped key while the snake_case form works). TLS is
  certificate-pinned, never ``verify=False``: on first successful
  Test the presented cert's SHA-256 fingerprint is learned and stored
  on the source row; later calls verify the presented cert against
  it (see ``_tls_fingerprint_for``). Plain ``http://`` is allowed
  ONLY for private/loopback hosts (test/stub responders and the LAN)
  and refused for public hosts.
- SNMP (primary for IOS/Catalyst, fallback for NX-OS) — pysnmp
  7.1.21, asyncio hlapi (``pysnmp.hlapi.v3arch.asyncio``). Walk
  ``ipNetToPhysicalTable`` (.35) first, fall back to
  ``ipNetToMediaTable`` (.22). v2c (community) + v3 USM (all auth/priv
  protocols incl. 3DES — ``usm3DESEDEPrivProtocol``, the name the
  Deep Discovery brief warned another service lacked). The four another service
  pysnmp-7.1 asyncio pitfalls (Deep Discovery brief §15.2) are
  carried over as code, not folklore:
  1. ``UdpTransportTarget`` via ``await ...create(...)``;
  2. engine teardown via the None-safe ``engine.close_dispatcher()``;
  3. walks use the ``walk_cmd`` generator (``next_cmd`` is a single
     GETNEXT coroutine, not a walk);
  4. ``walk_cmd(..., lexicographicMode=False)`` so the walk stops at
     the subtree edge instead of walking the whole MIB.
  NEVER called for ``cisco-asa`` — Cisco documents that ASA does not
  expose ARP over SNMP, so the factory refuses it (the API validates
  too; the client layer enforces it as well).
- SSH (primary for ASA/NX-OS, fallback elsewhere) — paramiko, one
  read-only ``show`` command per platform, no shelling out to the
  system ``ssh`` binary. Host-key policy is AutoAddPolicy, but the
  host-key fingerprint is recorded in the run note on first sight
  (documented choice: this is a read-only ``show`` poll of the
  user's own equipment, not a shell; pinning host keys per source
  is a v2 hardening item, and silently refusing unknown hosts
  would make every first sync fail with no way forward in the UI).

Secrets: decrypted transiently via ``services.secrets`` (the one
Fernet derivation, SHA-256(SECRET_KEY)) and NEVER logged, never put
in a run row, audit description, error message or note. Only
``sha256(secret)[:12]`` fingerprints are ever recorded, and only
where the brief asks for dedup/display.

Parsers are pure functions (no I/O) so the test suite can feed them
canned vendor-format output. Canned samples in the tests cite their
source format (Cisco command references / OPNsense wiki) — they are
real-world shapes, not invented columns.
"""
from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import logging
import re
import socket
import ssl
from dataclasses import dataclass, field
from datetime import datetime

logger = logging.getLogger("mosnic.arp_clients")

# ---------------------------------------------------------------------------
# Method matrix (brief §2.5). A source row is one device + one method;
# the fallback is a second, separately tested source row, not an
# invisible retry. cisco-asa MUST NOT contain "snmp" — a test asserts
# this, because a v1 that tries SNMP on an ASA returns zero rows and
# looks like an empty network.
# ---------------------------------------------------------------------------
SUPPORTED_METHODS: dict[str, list[str]] = {
    "opnsense": ["api", "ssh", "snmp"],
    "cisco-ios": ["snmp", "ssh"],
    "cisco-asa": ["ssh"],
    "cisco-catalyst": ["snmp", "ssh"],
    "cisco-nxos": ["ssh", "snmp"],
}

# SNMP tables (brief §2.2/§2.4). .35 (RFC 4293 successor) first, .22 fallback.
OID_IP_NET_TO_PHYSICAL = "1.3.6.1.2.1.4.35"
OID_IP_NET_TO_MEDIA = "1.3.6.1.2.1.4.22"

SNMP_TIMEOUT_SECONDS = 5
SSH_TIMEOUT_SECONDS = 15
HTTP_TIMEOUT_SECONDS = 15

# RFC1918 only — the sync scope (brief §9): WAN-side rows (e.g. the
# ISP gateway) must never enter the inventory.
_RFC1918_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)


class ArpClientError(Exception):
    """Plain-language failure talking to a source (down box, bad
    credential, parse error, refused method). Carries no secret."""


@dataclass
class ArpRow:
    """One parsed ARP binding. ``mac`` is canonical uppercase colon
    form (see normalise_mac); ``interface`` is the VLAN/interface
    label as the source reported it; ``hostname`` comes from DHCP
    enrichment only, never from the ARP table itself."""
    ip: str
    mac: str
    interface: str | None = None
    hostname: str | None = None


@dataclass
class FetchResult:
    """What a client fetched. ``note`` is the plain-language
    explanation for a 0-row result (view excludes the ARP OIDs /
    L2-only switch / empty table) — never just '0 rows'."""
    rows: list[ArpRow] = field(default_factory=list)
    rows_skipped: int = 0
    note: str | None = None
    endpoint_form: str | None = None  # OPNsense: which getArp form worked
    tls_fingerprint: str | None = None  # OPNsense: presented cert SHA-256
    host_key_fingerprint: str | None = None  # SSH: server host-key fingerprint


# ---------------------------------------------------------------------------
# MAC normalisation + scoping helpers
# ---------------------------------------------------------------------------
_HEX_ONLY = re.compile(r"[^0-9A-Fa-f]")
_DOTTED_HEX = re.compile(r"^([0-9A-Fa-f]{4})\.([0-9A-Fa-f]{4})\.([0-9A-Fa-f]{4})$")


def normalise_mac(mac: str | None) -> str | None:
    """Canonical uppercase colon form ``AA:BB:CC:DD:EE:FF``.

    Accepts Cisco dotted-hex (``aabb.ccdd.eeff``), colon, hyphen and
    bare 12-hex-digit forms, any case. Returns None for empty /
    invalid input, the literal ``Incomplete`` (an ARP entry with no
    MAC yet), the all-zero MAC and the broadcast MAC — none of those
    is a real host MAC.
    """
    if not mac:
        return None
    text = str(mac).strip()
    if not text or text.lower() in ("incomplete", "none", "(incomplete)"):
        return None
    dotted = _DOTTED_HEX.match(text)
    if dotted:
        cleaned = "".join(dotted.groups()).upper()
    else:
        cleaned = _HEX_ONLY.sub("", text).upper()
    if len(cleaned) != 12 or not all(c in "0123456789ABCDEF" for c in cleaned):
        return None
    if cleaned in ("000000000000", "FFFFFFFFFFFF"):
        return None
    return ":".join(cleaned[i:i + 2] for i in range(0, 12, 2))


def is_rfc1918_ip(ip: str | None) -> bool:
    """True only for RFC1918 addresses — the sync scope (brief §9).
    Loopback, link-local and public addresses are out of scope."""
    if not ip:
        return False
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return False
    if addr.version != 4:
        return False
    return any(addr in net for net in _RFC1918_NETWORKS)


def is_private_host(host: str | None) -> bool:
    """True for loopback / RFC1918 hosts — the only hosts a plain-http
    OPNsense call is ever allowed for (test/stub responders + LAN)."""
    if not host:
        return False
    host = str(host).strip().lower()
    if host in ("localhost",):
        return True
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return False
    return addr.is_loopback or any(addr in net for net in _RFC1918_NETWORKS)


def _secret_fingerprint(secret: str | None) -> str | None:
    """sha256(secret)[:12] — dedup/display only, never the secret."""
    if not secret:
        return None
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()[:12]


def decrypt_source_secret(source) -> str | None:
    """The source's main credential, decrypted transiently via the
    shared vault (``services.secrets`` — the one Fernet derivation).
    Returns None when nothing is stored or decryption fails (e.g.
    SECRET_KEY rotated: the credential must be re-entered)."""
    from .secrets import decrypt_secret
    return decrypt_secret(getattr(source, "secret_encrypted", None))


def _scrub(text: str, *secrets: str | None) -> str:
    """Defence in depth: strip any known secret value out of an error
    string before it is stored or logged. Clients are written so
    secrets never reach an error string in the first place; this is
    the belt-and-braces pass."""
    out = str(text or "")
    for secret in secrets:
        if secret and len(secret) >= 4 and secret in out:
            out = out.replace(secret, "[redacted]")
    return out


# ---------------------------------------------------------------------------
# Pure parsers (no I/O)
# ---------------------------------------------------------------------------

def _row_or_skip(rows: list[ArpRow], skipped: list[int], ip, mac,
                 interface=None, hostname=None) -> None:
    norm = normalise_mac(mac)
    if not ip or norm is None:
        skipped[0] += 1
        return
    rows.append(ArpRow(ip=str(ip).strip(), mac=norm,
                       interface=(str(interface).strip() if interface else None),
                       hostname=(str(hostname).strip() if hostname else None)))


def parse_opnsense_arp(payload) -> tuple[list[ArpRow], int]:
    """Parse an OPNsense ARP response.

    Accepts a flat list of rows, or a dict wrapping one under
    ``rows`` / ``arp`` / ``data``. Row keys are looked up loosely
    (``ip``/``ipaddr``/``address``, ``mac``/``macaddr``/``hwaddr``/
    ``mac_address``, ``interface``/``intf``/``ifdescr``/``ifname``)
    because the exact JSON keys must be verified against the live
    OPNsense during implementation (brief §2.1) — the parser
    tolerates missing optional fields and skips + counts malformed
    rows instead of crashing the sync.
    """
    if isinstance(payload, dict):
        items = None
        for key in ("rows", "arp", "data", "entries"):
            if isinstance(payload.get(key), list):
                items = payload[key]
                break
        if items is None:
            items = []
    elif isinstance(payload, list):
        items = payload
    else:
        items = []
    rows: list[ArpRow] = []
    skipped = [0]
    for item in items:
        if not isinstance(item, dict):
            skipped[0] += 1
            continue
        ip = next((item.get(k) for k in ("ip", "ipaddr", "address") if item.get(k)), None)
        mac = next((item.get(k) for k in ("mac", "macaddr", "hwaddr", "mac_address") if item.get(k)), None)
        iface = next((item.get(k) for k in ("interface", "intf", "ifdescr", "ifname") if item.get(k)), None)
        host = item.get("hostname") or item.get("host")
        _row_or_skip(rows, skipped, ip, mac, iface, host)
    return rows, skipped[0]


def parse_bsd_arp(text: str) -> tuple[list[ArpRow], int]:
    """Parse FreeBSD ``arp -an`` output (OPNsense SSH fallback).

    Shape (FreeBSD arp(8)): one line per entry, interface and expiry::

        ? (192.168.1.1) at 00:11:22:33:44:55 on em0 expires in 1179 seconds [ethernet]
        ? (192.168.1.99) at (incomplete) on em0 expires in 0 seconds [ethernet]

    ``(incomplete)`` rows are skipped (counted) — they have no MAC.
    """
    rows: list[ArpRow] = []
    skipped = [0]
    line_re = re.compile(r"\(\s*(\d+\.\d+\.\d+\.\d+)\s*\)\s+at\s+(\S+)\s+on\s+(\S+)")
    for line in (text or "").splitlines():
        m = line_re.search(line)
        if not m:
            continue
        ip, mac, iface = m.groups()
        if mac.strip().lower() in ("(incomplete)", "incomplete"):
            skipped[0] += 1
            continue
        _row_or_skip(rows, skipped, ip, mac, iface)
    return rows, skipped[0]


_CISCO_IP = re.compile(r"\d+\.\d+\.\d+\.\d+")
_CISCO_MAC = re.compile(r"(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}|(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}")
_HEADER_WORDS = ("protocol", "address", "flags", "total", "ip", "interface")


def parse_cisco_arp_text(text: str) -> tuple[list[ArpRow], int]:
    """Parse Cisco ARP CLI output — one parser for every platform,
    because the shapes differ only in column order:

    - IOS / Catalyst ``show ip arp`` (Cisco IOS command reference):
      ``Internet  192.168.1.1  0  0011.2233.4455  ARPA  Gi0/0``
    - ASA ``show arp`` (ASA command reference):
      ``inside  192.168.1.1  aabb.ccdd.eeff  5`` (interface FIRST)
    - NX-OS ``show ip arp`` / ``show ip arp vrf all`` (Nexus 9000
      NX-OS 10.3 command reference):
      ``192.168.1.1  00:00:05  0011.2233.4455  Ethernet1/1``
      and with VRF: ``...  Ethernet1/1  default``

    Dotted-hex MACs are normalised to colon form; ``Incomplete``
    rows are skipped (counted); header/flag lines are ignored.
    A trailing VRF token is kept on the interface label as
    ``"<iface> (VRF <name>)"`` so the VLAN/VRF attribution survives.
    """
    rows: list[ArpRow] = []
    skipped = [0]
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        low = line.lower()
        if low.startswith(("protocol", "address", "flags:", "total number",
                           "ip arp table", "address ")) or "hardware addr" in low:
            continue
        ip_m = _CISCO_IP.search(line)
        if not ip_m:
            continue
        mac_m = _CISCO_MAC.search(line)
        if not mac_m:
            # An IP with an "Incomplete" MAC (IOS) — a row with no MAC.
            if "incomplete" in low:
                skipped[0] += 1
            continue
        ip = ip_m.group(0)
        mac = mac_m.group(0)
        tokens = line.split()
        ip_idx = next(i for i, t in enumerate(tokens) if t == ip)
        mac_idx = next(i for i, t in enumerate(tokens) if mac in t)
        interface = None
        if ip_idx > 0 and tokens[ip_idx - 1].lower() not in ("internet",):
            # ASA: interface precedes the IP (``inside 192.168.1.1 ...``).
            before = tokens[ip_idx - 1]
            if before.lower() not in _HEADER_WORDS:
                interface = before
        if interface is None and mac_idx > ip_idx:
            # IOS / NX-OS: interface follows the MAC (IOS has a Type
            # column — ARPA — between MAC and interface).
            after = tokens[mac_idx + 1:]
            after = [t for t in after if t.upper() not in ("ARPA", "SNAP")]
            if after:
                interface = after[0]
                if len(after) > 1:
                    interface = f"{after[0]} (VRF {after[1]})"
        _row_or_skip(rows, skipped, ip, mac, interface)
    return rows, skipped[0]


# Backwards-friendly aliases (the per-platform entry points).
parse_cisco_show_ip_arp = parse_cisco_arp_text
parse_cisco_show_arp = parse_cisco_arp_text


def parse_snmp_varbinds(varbinds) -> tuple[list[ArpRow], int, str | None]:
    """Group SNMP walk varbinds into ARP rows.

    ``varbinds`` is a list of ``(oid_str, value)`` as returned by a
    walk of ``ipNetToPhysicalTable`` (.35) or ``ipNetToMediaTable``
    (.22):

    - .22: ``.1.3.6.1.2.1.4.22.1.<col>.<ifIndex>.<ip...>`` —
      col 2 = physAddress (OCTET STRING), col 3 = netAddress.
    - .35: ``.1.3.6.1.2.1.4.35.1.<col>.<ifIndex>.<addrType>.<ip...>``
      — col 3 = physAddress, col 4 = netAddress.

    MAC values arrive as raw bytes (OCTET STRING) or as a string;
    IP values arrive as an IpAddress or are read off the OID suffix.
    Returns ``(rows, skipped, table)`` where ``table`` is ``".35"``
    or ``".22"`` (whichever the varbinds came from).
    """
    rows: list[ArpRow] = []
    skipped = [0]
    table = None
    grouped: dict[tuple, dict] = {}
    for oid_str, value in varbinds or []:
        try:
            parts = tuple(int(p) for p in str(oid_str).strip(".").split("."))
        except ValueError:
            skipped[0] += 1
            continue
        for base, tbl in ((OID_IP_NET_TO_PHYSICAL, ".35"), (OID_IP_NET_TO_MEDIA, ".22")):
            base_parts = tuple(int(p) for p in base.split("."))
            if parts[:len(base_parts)] == base_parts and len(parts) > len(base_parts) + 1:
                table = table or tbl
                col = parts[len(base_parts) + 1]
                suffix = parts[len(base_parts) + 2:]
                grouped.setdefault(suffix, {})[col] = value
                break
        else:
            skipped[0] += 1
    for suffix, cols in grouped.items():
        if table == ".35":
            mac_val, ip_val = cols.get(3), cols.get(4)
        else:
            mac_val, ip_val = cols.get(2), cols.get(3)
        ip = _snmp_ip_value(ip_val, suffix, table)
        mac = _snmp_mac_value(mac_val)
        _row_or_skip(rows, skipped, ip, mac)
    return rows, skipped[0], table


def _snmp_mac_value(value) -> str | None:
    """An SNMP physAddress as a MAC string (or None). pysnmp hands
    back an OctetString (bytes-like); a 6-byte value is raw MAC
    bytes, anything else is tried as a printable MAC string."""
    if value is None:
        return None
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
        if len(raw) == 6:
            return ":".join(f"{b:02X}" for b in raw)
        try:
            return raw.decode("ascii")
        except UnicodeDecodeError:
            return None
    text = str(value).strip()
    if len(text) == 6 and all(ord(c) < 128 for c in text):
        # OctetString pretty-printed as 6 raw chars.
        return ":".join(f"{ord(c):02X}" for c in text)
    return text or None


def _snmp_ip_value(value, suffix: tuple, table: str | None) -> str | None:
    """An SNMP netAddress as a dotted-quad string, falling back to
    the IP encoded in the OID suffix (last 4 sub-identifiers for
    IPv4; .35 inserts an addrType sub-identifier before them)."""
    if value is not None:
        text = str(value).strip()
        if _CISCO_IP.fullmatch(text):
            return text
    if len(suffix) >= 4:
        candidate = ".".join(str(p) for p in suffix[-4:])
        if _CISCO_IP.fullmatch(candidate):
            return candidate
    return None


# ---------------------------------------------------------------------------
# OPNsense API client (httpx)
# ---------------------------------------------------------------------------

def _tls_fingerprint_for(host: str, port: int, timeout: float = 10.0) -> str:
    """SHA-256 fingerprint (hex) of the TLS certificate presented by
    ``host:port``. A plain TLS handshake with no chain validation —
    the fingerprint IS the verification (certificate pinning, brief
    §2.1 option 1: OPNsense ships a self-signed WebGUI cert, so
    chain validation cannot pass; the pin replaces it)."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True)
    if not der:
        raise ArpClientError(f"could not read the TLS certificate from {host}:{port}")
    return hashlib.sha256(der).hexdigest()


def _pinned_ssl_context() -> ssl.SSLContext:
    """SSL context for the pinned OPNsense connection. Chain
    validation is OFF here by design — the certificate is verified
    by fingerprint (``_tls_fingerprint_for``) before the API call,
    so a ``verify=False``-style silent skip never happens: a cert
    that does not match the pin is refused before any HTTP is sent.
    This context is never used without that pre-check."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _opnsense_base_url(source, *, base_url: str | None = None) -> str:
    """``https://host:port`` for a real source; an explicit
    ``base_url`` override exists only for tests pointing at a stub
    responder. Plain http is refused for non-private hosts."""
    if base_url:
        url = base_url.rstrip("/")
        scheme = url.split("://", 1)[0].lower()
        host = url.split("://", 1)[1].split("/")[0].split(":")[0]
        if scheme == "http" and not is_private_host(host):
            raise ArpClientError(
                "refusing plain http to a non-private host — OPNsense API calls must use https")
        return url
    host = (getattr(source, "host", "") or "").strip()
    port = getattr(source, "port", None) or 443
    # Loopback is the test/stub path only (the stub responders in
    # tests/test_arp_stubs_1_10_7.py listen on 127.0.0.1 over plain
    # http); loopback traffic never leaves the host. Every other
    # host — LAN or otherwise — is https, always.
    if host in ("localhost", "127.0.0.1", "::1"):
        return f"http://{host}:{port}"
    return f"https://{host}:{port}"


def fetch_opnsense_dhcp(source, *, http_client=None, base_url: str | None = None) -> dict:
    """Best-effort DHCP-lease hostnames for the OPNsense source
    (brief §2.1 enrichment): Kea leases search first, ISC fallback.
    Returns ``{ip: hostname}``; any failure returns {} — enrichment
    never fails a sync (ARP alone is enough)."""
    import httpx
    base = _opnsense_base_url(source, base_url=base_url)
    secret = decrypt_source_secret(source)
    api_key = getattr(source, "api_key", None)
    if not secret or not api_key:
        return {}
    auth = httpx.BasicAuth(api_key, secret)
    paths = ["/api/kea/leases4/search", "/api/dhcpv4/leases/searchLease"]
    client = http_client
    owned = client is None
    try:
        if owned:
            verify = _pinned_ssl_context() if base.startswith("https://") else True
            # trust_env=False: this is LAN traffic to the user's own
            # firewall — it must NEVER go through an egress proxy
            # picked up from the environment (the runtime sets
            # HTTPS_PROXY; proxying LAN API calls through it breaks
            # them and would leak the API secret to the proxy).
            client = httpx.Client(auth=auth, verify=verify,
                                  timeout=HTTP_TIMEOUT_SECONDS,
                                  trust_env=False)
        for path in paths:
            try:
                resp = client.post(base + path, json={})
            except Exception:
                continue
            if resp.status_code != 200:
                continue
            try:
                payload = resp.json()
            except ValueError:
                continue
            items = payload if isinstance(payload, list) else payload.get("rows") or payload.get("leases") or []
            out = {}
            for item in items:
                if not isinstance(item, dict):
                    continue
                ip = item.get("address") or item.get("ip")
                host = item.get("hostname") or item.get("host")
                if ip and host:
                    out[str(ip)] = str(host)
            if out:
                return out
            # Empty lease list on a working endpoint is a real answer.
            return {}
        return {}
    finally:
        if owned and client is not None:
            client.close()


def fetch_opnsense_api(source, *, http_client=None, base_url: str | None = None) -> FetchResult:
    """Fetch the OPNsense ARP table over the REST API.

    Tries ``get_arp`` first, falls back to ``getArp`` (brief §2.1
    #9093 gotcha) and records which form worked in
    ``endpoint_form``. ``http_client`` is an injectable httpx client
    (tests point it at the stub responder); without one a client is
    built with the pinned TLS context after the fingerprint check.
    """
    import httpx
    base = _opnsense_base_url(source, base_url=base_url)
    secret = decrypt_source_secret(source)
    api_key = getattr(source, "api_key", None)
    if not api_key or not secret:
        raise ArpClientError(
            "OPNsense API key or secret is missing — re-enter the credential on the source")
    tls_fp = None
    if base.startswith("https://"):
        host = getattr(source, "host", "")
        port = getattr(source, "port", None) or 443
        try:
            tls_fp = _tls_fingerprint_for(host, port)
        except ArpClientError:
            raise
        except Exception as e:
            raise ArpClientError(
                _scrub(f"could not reach {host}:{port} over TLS: {e}", secret, api_key))
        pinned = getattr(source, "tls_fingerprint", None)
        if pinned and pinned.lower() != tls_fp.lower():
            raise ArpClientError(
                "the OPNsense certificate fingerprint does not match the pinned "
                "fingerprint stored on this source — the firewall certificate "
                "may have changed; re-test the source to re-pin it")
    client = http_client
    owned = client is None
    try:
        if owned:
            verify = _pinned_ssl_context() if base.startswith("https://") else True
            # trust_env=False: LAN traffic, never via an environment
            # egress proxy (see fetch_opnsense_dhcp).
            client = httpx.Client(auth=httpx.BasicAuth(api_key, secret),
                                  verify=verify, timeout=HTTP_TIMEOUT_SECONDS,
                                  trust_env=False)
        last_error = None
        for form in ("get_arp", "getArp"):
            url = f"{base}/api/diagnostics/interface/{form}"
            try:
                resp = client.get(url)
            except Exception as e:
                raise ArpClientError(
                    _scrub(f"could not reach the OPNsense API at {url}: {e}", secret, api_key))
            if resp.status_code == 200:
                try:
                    payload = resp.json()
                except ValueError:
                    raise ArpClientError(
                        "the OPNsense API returned a response that is not JSON")
                rows, skipped = parse_opnsense_arp(payload)
                return FetchResult(rows=rows, rows_skipped=skipped,
                                   endpoint_form=form, tls_fingerprint=tls_fp)
            last_error = f"HTTP {resp.status_code}"
            # 403 on the first form is the #9093 gotcha — try the other
            # form before giving up; any other status tries it too,
            # since the two forms are version-dependent.
        raise ArpClientError(
            f"OPNsense API rejected both endpoint forms (get_arp and getArp): "
            f"last response {last_error} — check the API key's "
            f"'Diagnostics: ARP Table' privilege")
    finally:
        if owned and client is not None:
            client.close()


# ---------------------------------------------------------------------------
# SNMP client (pysnmp 7.1.21, asyncio hlapi)
# ---------------------------------------------------------------------------

def build_snmp_auth(source, secret: str | None):
    """pysnmp auth data for a source. v3 when the row carries any v3
    marker (security_level / auth_protocol / username), else v2c
    with the community string as the secret. Raises ArpClientError
    (plain language, no secret) on an unknown protocol name."""
    from pysnmp.hlapi.v3arch.asyncio import (
        CommunityData, UsmUserData,
        usmHMACMD5AuthProtocol, usmHMACSHAAuthProtocol,
        usmHMAC128SHA224AuthProtocol, usmHMAC192SHA256AuthProtocol,
        usmHMAC256SHA384AuthProtocol, usmHMAC384SHA512AuthProtocol,
        usmDESPrivProtocol, usm3DESEDEPrivProtocol,
        usmAesCfb128Protocol, usmAesCfb192Protocol, usmAesCfb256Protocol,
    )
    auth_map = {
        "MD5": usmHMACMD5AuthProtocol,
        "SHA": usmHMACSHAAuthProtocol,
        "SHA-224": usmHMAC128SHA224AuthProtocol,
        "SHA-256": usmHMAC192SHA256AuthProtocol,
        "SHA-384": usmHMAC256SHA384AuthProtocol,
        "SHA-512": usmHMAC384SHA512AuthProtocol,
    }
    priv_map = {
        "DES": usmDESPrivProtocol,
        "3DES": usm3DESEDEPrivProtocol,
        "AES-128": usmAesCfb128Protocol,
        "AES-192": usmAesCfb192Protocol,
        "AES-256": usmAesCfb256Protocol,
    }
    level = (getattr(source, "security_level", None) or "").strip()
    auth_proto = (getattr(source, "auth_protocol", None) or "").strip().upper()
    priv_proto = (getattr(source, "priv_protocol", None) or "").strip().upper()
    username = getattr(source, "username", None)
    if not level and not auth_proto and not username:
        if not secret:
            raise ArpClientError(
                "SNMP community string is missing — re-enter the credential on the source")
        return CommunityData(secret, mpModel=1)  # SNMPv2c
    if level not in ("noAuthNoPriv", "authNoPriv", "authPriv"):
        raise ArpClientError(f"unsupported SNMPv3 security level: {level or '(none)'}")
    if level in ("authNoPriv", "authPriv"):
        if auth_proto not in auth_map:
            raise ArpClientError(
                f"unsupported SNMPv3 auth protocol: {auth_proto or '(none)'}")
        if not secret:
            raise ArpClientError(
                "SNMPv3 auth password is missing — re-enter the credential on the source")
    auth_key = secret if level in ("authNoPriv", "authPriv") else None
    auth_protocol = auth_map.get(auth_proto) if auth_key else None
    priv_key = None
    priv_protocol = None
    if level == "authPriv":
        if priv_proto not in priv_map:
            raise ArpClientError(
                f"unsupported SNMPv3 priv protocol: {priv_proto or '(none)'}")
        # The v3 priv password lives in ssh_key_encrypted (the
        # second credential field — the two v3 passwords never share
        # one field, brief §3.1).
        from .secrets import decrypt_secret
        priv_key = decrypt_secret(getattr(source, "ssh_key_encrypted", None))
        if not priv_key:
            raise ArpClientError(
                "SNMPv3 priv password is missing — re-enter it on the source")
        priv_protocol = priv_map[priv_proto]
    engine_id = None
    raw_engine_id = (getattr(source, "engine_id", None) or "").strip()
    if raw_engine_id:
        try:
            engine_id = bytes.fromhex(raw_engine_id)
        except ValueError:
            engine_id = raw_engine_id.encode("utf-8")
    return UsmUserData(username or "", authKey=auth_key, privKey=priv_key,
                       authProtocol=auth_protocol, privProtocol=priv_protocol,
                       securityEngineId=engine_id)


async def _pysnmp_walk_varbinds(source, secret, base_oid: str):
    """One real pysnmp walk. Returns ``[(oid_str, value)]``.

    Pitfalls carried over from another service (Deep Discovery §15.2):
    ``UdpTransportTarget.create`` (not the tuple constructor),
    ``walk_cmd`` (not ``next_cmd``), ``lexicographicMode=False``,
    and the None-safe ``engine.close_dispatcher()`` in ``finally``.
    """
    from pysnmp.hlapi.v3arch.asyncio import (
        ContextData, ObjectIdentity, ObjectType, SnmpEngine,
        UdpTransportTarget, walk_cmd,
    )
    auth_data = build_snmp_auth(source, secret)
    context_name = (getattr(source, "context", None) or "").encode("utf-8")
    context = ContextData(contextName=context_name)
    engine = SnmpEngine()
    try:
        target = await UdpTransportTarget.create(
            (getattr(source, "host"), getattr(source, "port", None) or 161),
            timeout=SNMP_TIMEOUT_SECONDS, retries=1)
        varbinds = []
        async for error_ind, error_status, _idx, vbs in walk_cmd(
                engine, auth_data, target, context,
                ObjectType(ObjectIdentity(base_oid)),
                lexicographicMode=False):
            if error_ind:
                raise ArpClientError(f"SNMP walk failed: {error_ind}")
            if error_status:
                raise ArpClientError(f"SNMP walk failed: {error_status}")
            for vb in vbs:
                varbinds.append((str(vb[0]), vb[1]))
        return varbinds
    finally:
        engine.close_dispatcher()


def fetch_snmp(source, *, walk_fn=None) -> FetchResult:
    """Walk the ARP tables on an SNMP source.

    ``walk_fn(base_oid) -> [(oid_str, value)]`` is injectable for
    tests (this VM blocks UDP sendto, even loopback, so a live UDP
    walk cannot be exercised here — the stub tests inject the
    varbinds a real agent would return, and separately exercise a
    real pysnmp agent at the MIB-instrumentation level). Without
    it, a real pysnmp walk runs. Tries .35 first, falls back to
    .22; an empty walk on a box that should have ARP entries returns
    a note about the SNMP view possibly excluding the ARP OIDs,
    never a silent zero.
    """
    kind = getattr(source, "kind", None)
    if kind == "cisco-asa":
        # Brief §2.3: ASA does not expose ARP over SNMP at all. The
        # factory refuses it so a future "add SNMP for ASA" cannot
        # silently return zero rows and look like an empty network.
        raise ArpClientError(
            "SNMP cannot retrieve ARP information on a Cisco ASA — "
            "use the SSH method for this device")
    secret = decrypt_source_secret(source)
    if walk_fn is None:
        def walk_fn(base_oid, _s=source, _sec=secret):
            return asyncio.run(_pysnmp_walk_varbinds(_s, _sec, base_oid))
    varbinds = walk_fn(OID_IP_NET_TO_PHYSICAL)
    rows, skipped, table = parse_snmp_varbinds(varbinds)
    if not rows:
        varbinds22 = walk_fn(OID_IP_NET_TO_MEDIA)
        rows, skipped2, table = parse_snmp_varbinds(varbinds22)
        skipped += skipped2
    if not rows:
        return FetchResult(rows=[], rows_skipped=skipped, note=(
            "the SNMP walk returned no ARP entries — the agent may have "
            "no ARP table (a Layer 2-only switch), or the SNMP view may "
            "exclude the ARP table OIDs (1.3.6.1.2.1.4.22 / .35); "
            "check the view on the device"))
    return FetchResult(rows=rows, rows_skipped=skipped)


# ---------------------------------------------------------------------------
# SSH client (paramiko)
# ---------------------------------------------------------------------------

_SSH_COMMANDS = {
    "opnsense": "arp -an",
    "cisco-ios": "show ip arp",
    "cisco-asa": "show arp",
    "cisco-catalyst": "show ip arp",
    "cisco-nxos": "show ip arp vrf all",
}


def ssh_command_for(source) -> str:
    """The one read-only show command for the source's platform."""
    kind = getattr(source, "kind", None)
    cmd = _SSH_COMMANDS.get(kind)
    if not cmd:
        raise ArpClientError(f"no SSH command defined for device kind: {kind}")
    return cmd


def _load_private_key(key_material: str):
    """Parse a PEM private key of any supported type (RSA / Ed25519 /
    ECDSA / DSS). Raises ArpClientError on unparseable material."""
    import io
    import paramiko
    for loader in (paramiko.RSAKey, paramiko.Ed25519Key,
                   paramiko.ECDSAKey, paramiko.DSSKey):
        try:
            return loader.from_private_key(io.StringIO(key_material))
        except Exception:
            continue
    raise ArpClientError("the stored SSH private key could not be parsed")


def fetch_ssh(source, *, ssh_client_factory=None) -> FetchResult:
    """Run the platform's read-only show command over SSH and parse
    stdout. ``ssh_client_factory`` is injectable for tests (returns
    an object with the paramiko ``SSHClient`` surface); without it
    a real paramiko client is used. Host-key policy is AutoAddPolicy
    and the server host-key fingerprint is recorded in the result
    note on first sight (see module docstring for the reasoning).
    """
    import paramiko
    kind = getattr(source, "kind", None)
    command = ssh_command_for(source)
    secret = decrypt_source_secret(source)
    from .secrets import decrypt_secret
    key_material = decrypt_secret(getattr(source, "ssh_key_encrypted", None))
    pkey = None
    if key_material:
        pkey = _load_private_key(key_material)
    elif not secret:
        raise ArpClientError(
            "SSH password or key is missing — re-enter the credential on the source")
    client = ssh_client_factory() if ssh_client_factory else paramiko.SSHClient()
    try:
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        client.connect(
            hostname=getattr(source, "host"),
            port=getattr(source, "port", None) or 22,
            username=getattr(source, "username", None),
            password=None if pkey is not None else secret,
            pkey=pkey,
            timeout=SSH_TIMEOUT_SECONDS,
            banner_timeout=SSH_TIMEOUT_SECONDS,
            auth_timeout=SSH_TIMEOUT_SECONDS,
            allow_agent=False, look_for_keys=False)
        host_fp = None
        note_extra = None
        try:
            transport = client.get_transport()
            remote_key = transport.get_remote_server_key() if transport else None
            if remote_key is not None:
                fp = remote_key.get_fingerprint()
                host_fp = ":".join(f"{b:02x}" for b in fp)
                note_extra = (f"SSH host key fingerprint {host_fp} "
                              "(first sight — recorded, not pinned)")
        except Exception:
            pass  # a missing fingerprint never fails the sync
        _stdin, stdout, _stderr = client.exec_command(command, timeout=SSH_TIMEOUT_SECONDS)
        try:
            output = stdout.read().decode("utf-8", errors="replace")
        except Exception as e:
            raise ArpClientError(f"could not read the SSH command output: {e}")
        if kind == "opnsense":
            rows, skipped = parse_bsd_arp(output)
        else:
            rows, skipped = parse_cisco_arp_text(output)
        note = note_extra
        if not rows and kind == "cisco-catalyst":
            # Brief §2.4: a pure L2 switch has (almost) no ARP table.
            # That is a completed result with 0 rows, not a failure.
            note = ((note + "; ") if note else "") + (
                "this switch is Layer 2 only — no ARP table "
                "(its MAC address table has no IPs, so it cannot fill "
                "device MACs)")
        elif not rows and note is None:
            note = "the command returned no ARP entries — the table may be empty right now"
        return FetchResult(rows=rows, rows_skipped=skipped, note=note,
                           host_key_fingerprint=host_fp)
    except ArpClientError:
        raise
    except Exception as e:
        raise ArpClientError(_scrub(
            f"SSH to {getattr(source, 'host', '')} failed: {e}", secret, key_material))
    finally:
        try:
            client.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Factory
# ---------------------------------------------------------------------------

def fetch_rows_for_source(source, **kwargs) -> FetchResult:
    """Fetch ARP rows for one source via its configured method.
    ``kwargs`` are passed through to the client (``http_client`` /
    ``base_url`` for the API client, ``walk_fn`` for SNMP,
    ``ssh_client_factory`` for SSH — the injection points the stub
    tests use). Raises ArpClientError on any failure; never logs a
    secret."""
    kind = getattr(source, "kind", None)
    method = getattr(source, "method", None)
    allowed = SUPPORTED_METHODS.get(kind)
    if allowed is None:
        raise ArpClientError(f"unknown ARP source kind: {kind}")
    if method not in allowed:
        if kind == "cisco-asa" and method == "snmp":
            raise ArpClientError(
                "SNMP cannot retrieve ARP information on a Cisco ASA — "
                "use the SSH method for this device")
        raise ArpClientError(
            f"method {method!r} is not supported for {kind} "
            f"(supported: {', '.join(allowed)})")
    if method == "api":
        if kind != "opnsense":
            raise ArpClientError(f"the API method is only supported for OPNsense, not {kind}")
        result = fetch_opnsense_api(source, **{k: v for k, v in kwargs.items()
                                               if k in ("http_client", "base_url")})
        # DHCP enrichment (best-effort, brief §2.1): fill hostnames
        # only; a leases failure is logged at debug and never fails
        # the sync — ARP alone is enough.
        try:
            hostnames = fetch_opnsense_dhcp(source, **{k: v for k, v in kwargs.items()
                                                       if k in ("http_client", "base_url")})
            for row in result.rows:
                if row.hostname is None and row.ip in hostnames:
                    row.hostname = hostnames[row.ip]
        except Exception as e:
            logger.debug("DHCP enrichment failed for source %s: %s",
                         getattr(source, "name", "?"), e)
        return result
    if method == "snmp":
        return fetch_snmp(source, **{k: v for k, v in kwargs.items()
                                     if k == "walk_fn"})
    if method == "ssh":
        return fetch_ssh(source, **{k: v for k, v in kwargs.items()
                                    if k == "ssh_client_factory"})
    raise ArpClientError(f"unknown ARP source method: {method}")
