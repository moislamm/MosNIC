"""Traceroute destination/option policy (MosNIC 1.34.0).

Shared by API creation and scanner execution. One destination only;
public destinations require the setting, RBAC key (checked by API)
and explicit confirmation naming the destination.
"""
from __future__ import annotations

import ipaddress
import re
import socket
from urllib.parse import urlparse

PROBE_TYPES = ("icmp", "udp", "tcp", "http", "https", "dns")
_BLOCKED = tuple(ipaddress.ip_network(x) for x in (
    "0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4",
    "240.0.0.0/4", "192.0.2.0/24", "198.51.100.0/24",
    "203.0.113.0/24", "198.18.0.0/15", "::1/128", "fe80::/10",
    "ff00::/8", "2001:db8::/32", "::/128"))
_PRIVATE = tuple(ipaddress.ip_network(x) for x in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"))
_CGNAT = ipaddress.ip_network("100.64.0.0/10")
_HOST_RE = re.compile(r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z0-9-]{1,63}(?<!-))*$")


def classify_ip(value: str) -> str:
    ip = ipaddress.ip_address(str(value).strip())
    if any(ip in n for n in _BLOCKED if ip.version == n.version):
        return "blocked"
    if ip.version == 4 and ip in _CGNAT:
        return "cgnat"
    if any(ip in n for n in _PRIVATE if ip.version == n.version):
        return "private"
    return "public"


def parse_destination(raw: str, options: dict | None = None) -> dict:
    options = dict(options or {})
    text = str(raw or "").strip()
    if not text:
        raise ValueError("destination is required")
    if any(c in text for c in " \t\r\n,;|&$`\\\"'<>"):
        raise ValueError("traceroute takes one destination only — no lists, ranges or shell characters")
    probe = str(options.get("probe_type") or "").strip().lower()
    port = options.get("destination_port")
    host = text
    if "://" in text:
        parts = urlparse(text)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError("URL destination must be http:// or https:// with a host")
        host = parts.hostname
        probe = probe or parts.scheme
        if port in (None, "") and parts.port:
            port = parts.port
    elif "/" in text:
        raise ValueError("traceroute destination must be one hostname or IP, not a CIDR/range")
    # host:port for IPv4/hostname convenience; bracketed IPv6.
    if host.startswith("[") and "]" in host:
        inner, _, rest = host[1:].partition("]")
        host = inner
        if rest.startswith(":") and port in (None, ""):
            port = rest[1:]
    elif host.count(":") == 1:
        maybe_host, maybe_port = host.rsplit(":", 1)
        if maybe_port.isdigit():
            host = maybe_host
            if port in (None, ""):
                port = maybe_port
    return {"destination_input": text, "host": host,
            "probe_type": probe, "destination_port": port}


def resolve_destination(host: str, family: str = "auto") -> tuple[str, str]:
    family = str(family or "auto").lower()
    if family not in ("auto", "ipv4", "ipv6", "4", "6"):
        raise ValueError("address_family must be auto, ipv4 or ipv6")
    try:
        ip = ipaddress.ip_address(host)
        fam = "ipv4" if ip.version == 4 else "ipv6"
        if family in ("ipv4", "4") and fam != "ipv4":
            raise ValueError("destination is IPv6 but IPv4 was selected")
        if family in ("ipv6", "6") and fam != "ipv6":
            raise ValueError("destination is IPv4 but IPv6 was selected")
        return str(ip), fam
    except ValueError as e:
        if "selected" in str(e):
            raise
    if not _HOST_RE.fullmatch(host):
        raise ValueError(f"not a valid hostname or IP: {host!r}")
    af = socket.AF_UNSPEC
    if family in ("ipv4", "4"):
        af = socket.AF_INET
    elif family in ("ipv6", "6"):
        af = socket.AF_INET6
    try:
        infos = socket.getaddrinfo(host, None, af, socket.SOCK_STREAM)
    except OSError as e:
        raise ValueError(f"cannot resolve destination {host!r}: {e}") from e
    candidates = []
    for info in infos:
        ip = info[4][0]
        fam = "ipv4" if info[0] == socket.AF_INET else "ipv6"
        if (ip, fam) not in candidates:
            candidates.append((ip, fam))
    if not candidates:
        raise ValueError(f"cannot resolve destination {host!r}")
    # Auto prefers IPv4 (scanner routing is proven there); explicit
    # IPv6 never silently falls back.
    candidates.sort(key=lambda x: 0 if x[1] == "ipv4" else 1)
    return candidates[0]


def _int(options, key, default, lo, hi):
    raw = options.get(key, default)
    try:
        value = int(raw)
    except (TypeError, ValueError):
        raise ValueError(f"{key} must be an integer")
    if not lo <= value <= hi:
        raise ValueError(f"{key} must be between {lo} and {hi}")
    return value


def _float(options, key, default, lo, hi):
    raw = options.get(key, default)
    try:
        value = float(raw)
    except (TypeError, ValueError):
        raise ValueError(f"{key} must be a number")
    if not lo <= value <= hi:
        raise ValueError(f"{key} must be between {lo} and {hi}")
    return value


def _bool(value, default=False):
    if value is None:
        return default
    if isinstance(value, str):
        return value.strip().lower() in ("true", "1", "yes", "on")
    return bool(value)


def validate_traceroute_request(target: str, options: dict | None = None,
                                *, public_enabled: bool = False,
                                defaults: dict | None = None) -> dict:
    options = dict(options or {})
    defaults = dict(defaults or {})
    parsed = parse_destination(target, options)
    probe = str(parsed["probe_type"] or options.get("probe_type")
                or defaults.get("probe_type") or "icmp").lower()
    if probe not in PROBE_TYPES:
        raise ValueError(f"probe_type must be one of {', '.join(PROBE_TYPES)}")
    family_req = str(options.get("address_family")
                     or defaults.get("address_family") or "auto").lower()
    ip, family = resolve_destination(parsed["host"], family_req)
    scope = classify_ip(ip)
    if scope == "blocked":
        raise ValueError(f"destination {ip} is blocked (loopback/link-local/multicast/reserved/documentation)")
    if scope == "cgnat":
        raise ValueError(f"destination {ip} is CGNAT/provider-local and is blocked as a traceroute destination")
    if scope == "public":
        if not public_enabled:
            raise ValueError("public traceroute destinations are disabled — enable traceroute_public_enabled in Settings first")
        confirmed = _bool(options.get("public_confirmed", options.get("confirmed")))
        confirm = str(options.get("confirm_destination") or "").strip()
        if not confirmed or confirm not in (parsed["destination_input"], parsed["host"], ip):
            raise ValueError("public traceroute requires confirmation naming the destination")
    dns_transport = str(options.get("dns_transport") or "udp").lower()
    if dns_transport not in ("udp", "tcp"):
        raise ValueError("dns_transport must be udp or tcp")
    transport = {"icmp": "icmp", "udp": "udp", "tcp": "tcp",
                 "http": "tcp", "https": "tcp",
                 "dns": dns_transport}[probe]
    default_port = {"udp": 33434, "tcp": 443, "http": 80,
                    "https": 443, "dns": 53}.get(probe)
    raw_port = parsed["destination_port"]
    if raw_port in (None, ""):
        raw_port = options.get("destination_port", default_port)
    if probe == "icmp":
        port = None
    else:
        try:
            port = int(raw_port)
        except (TypeError, ValueError):
            raise ValueError("destination_port must be an integer")
        if not 1 <= port <= 65535:
            raise ValueError("destination_port must be between 1 and 65535")
        if probe in ("http", "https", "dns") and options.get("destination_port") in (None, ""):
            port = default_port
    merged = dict(defaults)
    merged.update(options)
    max_hops = _int(merged, "max_hops", 30, 1, 64)
    first_ttl = _int(merged, "first_ttl", 1, 1, 64)
    if first_ttl > max_hops:
        raise ValueError("first_ttl must not exceed max_hops")
    probes = _int(merged, "probes_per_hop", 10, 1, 200)
    if max_hops * probes > 6400:
        raise ValueError("max_hops × probes_per_hop must not exceed 6400 probes")
    timeout = _float(merged, "timeout_seconds", 2 if scope == "public" else 1, 0.2, 5)
    interval = _int(merged, "interval_ms", 50, 10, 5000)
    packet_size = _int(merged, "packet_size", 64, 28, 512)
    source_node_id = options.get("source_node_id") or None
    if source_node_id not in (None, "", "local", "central"):
        raise ValueError("source_node_id is not available yet — distributed worker nodes are not enrolled")
    return {
        "destination_input": parsed["destination_input"],
        "destination_host": parsed["host"],
        "destination_ip": ip,
        "address_family": family,
        "destination_scope": scope,
        "probe_type": probe,
        "transport": transport,
        "dns_transport": dns_transport if probe == "dns" else None,
        "destination_port": port,
        "max_hops": max_hops,
        "first_ttl": first_ttl,
        "probes_per_hop": probes,
        "timeout_seconds": timeout,
        "interval_ms": interval,
        "packet_size": packet_size,
        "paris_mode": _bool(merged.get("paris_mode"), True),
        "reverse_dns": _bool(merged.get("reverse_dns"), True),
        "source_node_id": None,
        "source_label": "This MosNIC server",
        "public_confirmed": bool(scope == "public"),
        "confirm_destination": str(options.get("confirm_destination") or ""),
    }
