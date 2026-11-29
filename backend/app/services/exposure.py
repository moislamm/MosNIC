"""External exposure check — is anything on this network reachable
from the internet?

SAFETY FIRST: only ever the user's OWN public IP. The public IP is
looked up with https://api.ipify.org (5 s timeout), falling back to
https://checkip.amazonaws.com — both return the caller's own address
and nothing else. No third-party port-scanning service is used (not
approved). A request that names any IP/host other than the looked-up
public IP is rejected 400 by the API layer (see api/v1/exposure.py);
this service never connects to an address it did not look up itself.

METHOD (and its honest limit): the check connects from the MosNIC host
to {public_ip}:{port} with a short timeout and records
reachable/unreachable per port. The MosNIC host sits INSIDE the network
behind the same router, so a port that answers here is genuinely
exposed, but a port that does NOT answer here can still be open to
the outside (hairpin/NAT behaviour differs by router). Every API
response and the UI carry this caveat verbatim:
    "Tested from inside your network via your internet connection —
    a port showing closed here can still be open to the outside;
    confirm with an external check if unsure."

The public IP is the user's own address: showing it in the UI is
fine, but it is never written to log lines or audit descriptions —
only into exposure_checks rows, which ARE the check itself.

Ports checked come only from (a) the user's explicit list in the
request, or (b) ports MosNIC already knows are open on LAN devices
(Port.state == 'open'). Every port is validated 1-65535, at most
MAX_PORTS_PER_CHECK per check, and checks run concurrently with a
bounded thread pool so a wall of timeouts cannot stall the request.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import socket
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

logger = logging.getLogger("mosnic.exposure")

IPIFY_URL = "https://api.ipify.org"
CHECKIP_URL = "https://checkip.amazonaws.com"
PUBLIC_IP_TIMEOUT_SECONDS = 5
CONNECT_TIMEOUT_SECONDS = 3
MAX_PORTS_PER_CHECK = 64

EXPOSURE_CAVEAT = (
    "Tested from inside your network via your internet connection — "
    "a port showing closed here can still be open to the outside; "
    "confirm with an external check if unsure."
)

# Ports whose exposure is a prominent warning when reachable:
# remote-admin / file-sharing / database services that must never face
# the internet on a home network.
RISKY_PORTS: dict[int, str] = {
    21: "FTP",
    23: "Telnet (unencrypted remote shell)",
    445: "SMB file sharing",
    3389: "Remote Desktop (RDP)",
    3306: "MySQL database",
    5432: "PostgreSQL database",
    6379: "Redis",
    27017: "MongoDB",
}
# Well-known service names for the ports MosNIC most often sees open.
KNOWN_SERVICES: dict[int, str] = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS",
    445: "SMB", 631: "Printing", 993: "IMAPS", 995: "POP3S",
    1883: "MQTT", 3000: "HTTP", 3001: "MosNIC frontend",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5433: "MosNIC database",
    6379: "Redis", 8000: "HTTP", 8001: "MosNIC API", 8080: "HTTP",
    8123: "Home Assistant", 8443: "HTTPS", 9000: "HTTP", 9090: "HTTP",
}


def _fetch_ip(url: str, *, opener=None) -> str | None:
    """Fetch one line of text from an IP-echo service. `opener` is an
    injectable urlopen-compatible callable (tests pass a fake — no
    real network call in tests)."""
    open_fn = opener or urllib.request.urlopen
    try:
        with open_fn(url, timeout=PUBLIC_IP_TIMEOUT_SECONDS) as resp:
            text = resp.read().decode("ascii", errors="ignore").strip()
    except Exception:
        return None
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return None
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        return None
    return str(ip)


def lookup_public_ip(*, opener=None) -> str | None:
    """The user's own public IP, via ipify with an AWS fallback.
    Returns None when neither service answers with a usable address."""
    ip = _fetch_ip(IPIFY_URL, opener=opener)
    if ip:
        return ip
    return _fetch_ip(CHECKIP_URL, opener=opener)


def validate_ports(ports) -> list[int]:
    """Validate an explicit port list: ints 1-65535, de-duplicated in
    request order, at most MAX_PORTS_PER_CHECK. Raises ValueError."""
    if ports is None:
        return []
    if isinstance(ports, (str, bytes)) or not isinstance(ports, (list, tuple, set)):
        raise ValueError("ports must be a list of port numbers")
    out: list[int] = []
    for p in ports:
        if isinstance(p, bool):
            raise ValueError(f"invalid port: {p!r}")
        try:
            n = int(p)
        except (TypeError, ValueError):
            raise ValueError(f"invalid port: {p!r}")
        if str(p).strip() != str(n):
            raise ValueError(f"invalid port: {p!r}")
        if not 1 <= n <= 65535:
            raise ValueError(f"port out of range (1-65535): {n}")
        if n not in out:
            out.append(n)
    if len(out) > MAX_PORTS_PER_CHECK:
        raise ValueError(f"at most {MAX_PORTS_PER_CHECK} ports per check")
    return out


def known_lan_ports(db) -> list[int]:
    """Ports MosNIC already knows are open on LAN devices (Port rows
    with state 'open'), sorted. These are the default check set when
    the user does not name ports explicitly."""
    from backend.app.models import Port

    rows = (db.query(Port.port).filter(Port.state == "open")
            .distinct().order_by(Port.port).all())
    return [int(r[0]) for r in rows]


def _check_one(public_ip: str, port: int, *,
               connector=None) -> bool:
    """True if {public_ip}:{port} accepts a TCP connection within the
    timeout. `connector` is injectable for tests."""
    connect = connector or socket.create_connection
    try:
        sock = connect((public_ip, port), timeout=CONNECT_TIMEOUT_SECONDS)
    except OSError:
        return False
    try:
        sock.close()
    except OSError:
        pass
    return True


def run_exposure_check(db, *, ports: list[int] | None = None,
                       scan_id=None, public_ip: str | None = None,
                       opener=None, connector=None) -> dict:
    """Run one exposure check and store one exposure_checks row per
    port. `ports` is the user's explicit list (validated); when None
    the ports MosNIC knows are open on the LAN are used. `public_ip`
    may be injected by the API layer (which already looked it up) to
    avoid a second lookup; `opener`/`connector` are test hooks.
    Returns {"public_ip", "checked_at", "results": [...], "warnings":
    [...], "caveat": str}. Raises ValueError for bad ports and
    RuntimeError when the public IP cannot be determined."""
    checked_ports = validate_ports(ports) if ports is not None else known_lan_ports(db)
    ip = public_ip or lookup_public_ip(opener=opener)
    if not ip:
        raise RuntimeError("Could not determine your public IP address — "
                           "the lookup services did not answer")
    checked_at = datetime.utcnow()
    lan_ports = set(known_lan_ports(db))
    results: list[dict] = []
    if checked_ports:
        with ThreadPoolExecutor(max_workers=10) as pool:
            reached = list(pool.map(
                lambda p: _check_one(ip, p, connector=connector), checked_ports))
    else:
        reached = []
    from backend.app.models import ExposureCheck

    warnings: list[str] = []
    for port, reachable in zip(checked_ports, reached):
        risky = port in RISKY_PORTS
        results.append({
            "port": port,
            "protocol": "tcp",
            "reachable": bool(reachable),
            "known_on_lan": port in lan_ports,
            "risky": risky,
            "service": KNOWN_SERVICES.get(port),
        })
        db.add(ExposureCheck(
            public_ip=ip, port=port, protocol="tcp",
            reachable=bool(reachable), checked_at=checked_at, scan_id=scan_id))
        if reachable and risky:
            warnings.append(
                f"Port {port} ({RISKY_PORTS[port]}) is reachable from your "
                f"internet connection — this service should not be exposed.")
    db.commit()
    if not checked_ports:
        warnings.append("No open LAN ports are known, so there was nothing to check.")
    # Never log the public IP (see module docstring).
    logger.info("Exposure check: %d port(s) checked, %d reachable",
                len(checked_ports), sum(1 for r in results if r["reachable"]))
    return {"public_ip": ip, "checked_at": checked_at, "results": results,
            "warnings": warnings, "caveat": EXPOSURE_CAVEAT}


def latest_exposure(db) -> dict | None:
    """The most recent stored check (all rows sharing the latest
    checked_at), or None when no check has ever run. The per-port
    rows are re-joined with the current LAN-open set so the UI can
    show reachable vs LAN-only."""
    from backend.app.models import ExposureCheck

    last = (db.query(ExposureCheck.checked_at)
            .order_by(ExposureCheck.checked_at.desc()).first())
    if not last:
        return None
    checked_at = last[0]
    rows = (db.query(ExposureCheck)
            .filter(ExposureCheck.checked_at == checked_at)
            .order_by(ExposureCheck.port).all())
    if not rows:
        return None
    lan_ports = set(known_lan_ports(db))
    results = [{
        "port": r.port,
        "protocol": r.protocol or "tcp",
        "reachable": bool(r.reachable),
        "known_on_lan": r.port in lan_ports,
        "risky": r.port in RISKY_PORTS,
        "service": KNOWN_SERVICES.get(r.port),
    } for r in rows]
    warnings = [
        f"Port {r['port']} ({RISKY_PORTS[r['port']]}) is reachable from your "
        f"internet connection — this service should not be exposed."
        for r in results if r["reachable"] and r["risky"]
    ]
    return {"public_ip": rows[0].public_ip, "checked_at": checked_at,
            "results": results, "warnings": warnings,
            "caveat": EXPOSURE_CAVEAT}
