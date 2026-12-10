"""Syslog ingest (1.18.0) — inbound log collection / lightweight SIEM.

This is INBOUND syslog (devices send logs TO MosNIC) — distinct from
the 1.12.0 outbound SIEM streaming (`services/syslog.py`, `syslog.*`
keys). Never confuse the two: this module owns the `syslog_ingest.*`
slug, keys and tables only.

Contents:
  - envelope parsers (RFC 5424 / 3164 / CEF / JSON) — §4.1
  - appliance parsers (OPNsense filterlog, Suricata EVE, Unbound) — §4.2
  - owned-vs-not-owned classification — §5.2
  - the per-minute aggregator (watermark, rollups, purge) — §3.2/§3.3
  - DNS on demand (rDNS + Team Cymru ASN) — §6
  - the disk guard — §3.3
  - the rsyslog config generator — §2.2

Parsers are pure functions, unit-testable without a broker or a socket
(the 1.12.0 §4 pattern). No DNS lookup happens at ingest time — ever
(§6.1); the aggregator makes zero DNS calls (a test asserts this).
"""
from __future__ import annotations

import ipaddress
import json
import logging
import re
import socket
import uuid
from datetime import datetime, timedelta

logger = logging.getLogger("mosnic.syslog_ingest")

# Parser version (§12): bumped when any parser changes shape, so the
# Updates row can say whether the running parser is the newest.
PARSER_VERSION = "1.20.0"

# The receiver's listen ports inside the container (§2.2) and the
# published host ports (compose). The host ports bind to the LAN IP
# only — never 0.0.0.0 (§8.1).
RECEIVER_PORT_UDP = 514
RECEIVER_PORT_TCP = 514
RECEIVER_PORT_TLS = 6514
HOST_PORT_UDP = 5514
HOST_PORT_TCP = 5514
HOST_PORT_TLS = 6514

# Disk-guard thresholds (§3.3): L1 pauses raw capture below 2 GiB
# (auto-resume above 3 GiB); L2 pauses the receiver below 500 MiB
# (manual resume only).
DISK_GUARD_L1_BYTES = 2 * 1024 * 1024 * 1024
DISK_GUARD_L1_RESUME_BYTES = 3 * 1024 * 1024 * 1024
DISK_GUARD_L2_BYTES = 500 * 1024 * 1024

# Raw-line cap (§3.3): 8 KiB, the 1.12.0 §2.5 cap, reused.
RAW_MESSAGE_MAX_BYTES = 8192

# Where the backend writes the generated receiver config (the shared
# named volume, mounted rw in the backend container). Overridable in
# tests via the SYSLOG_CONFIG_DIR env var.
import os as _os
SYSLOG_CONFIG_DIR = _os.environ.get("SYSLOG_CONFIG_DIR", "/srv/syslog-config")

# Alert kinds (§7.2) and review kinds (§5.3).
ALERT_KINDS = ("rate", "flood", "silent", "parse_failures", "receiver_down")
REVIEW_KINDS = ("owned_no_device", "external_in_owned_range",
                "trusted_device_hammering")


# ---------------------------------------------------------------- settings

def get_syslog_ingest_setting(db, key: str, default: str = "") -> str:
    """Read one syslog_ingest_* setting; fall back to the DEFAULT_SETTINGS
    value (or `default`) when no row is stored. Never raises."""
    try:
        from backend.app.models import Setting
        row = db.query(Setting).filter(Setting.key == key).first()
        if row is not None and row.value is not None:
            return str(row.value)
    except Exception:
        pass
    try:
        from backend.app.api.v1.settings import DEFAULT_SETTINGS
        return str(DEFAULT_SETTINGS.get(key, default))
    except Exception:
        return default


def get_syslog_ingest_int(db, key: str, default: int) -> int:
    """One syslog_ingest_* integer setting, with a safe fallback."""
    try:
        return int(get_syslog_ingest_setting(db, key, str(default)))
    except (TypeError, ValueError):
        return default


def get_syslog_ingest_bool(db, key: str, default: bool) -> bool:
    """One syslog_ingest_* boolean setting, with a safe fallback."""
    v = get_syslog_ingest_setting(db, key, "true" if default else "false")
    return str(v).strip().lower() == "true"


# ------------------------------------------------------- owned networks (§5)

_LABELLED_ENTRY = re.compile(r'^"([^"]+)"\s*:\s*(.+)$')


def parse_owned_networks(value) -> list[dict]:
    """Parse the `syslog_ingest_owned_networks` setting into
    [{label, network}] (label "" when unlabelled). Accepts a string,
    a list of strings, or a JSON object/list. Never raises — a bad
    entry is returned with network="" so the caller can skip it."""
    entries: list[str] = []
    if value is None:
        return []
    if isinstance(value, dict):
        # {"Label": "network", ...}
        return [{"label": str(k), "network": str(v).strip()}
                for k, v in value.items()]
    if isinstance(value, (list, tuple)):
        entries = []
        for p in value:
            if isinstance(p, dict):
                entries.append({"label": str(p.get("label") or ""),
                                "network": str(p.get("network") or "").strip()})
            elif str(p).strip():
                entries.append(str(p).strip())
        return [{"label": e["label"] if isinstance(e, dict) else "",
                 "network": e["network"] if isinstance(e, dict) else e}
                for e in entries]
    elif isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return []
        try:
            parsed = json.loads(stripped)
        except ValueError:
            parsed = None
        if isinstance(parsed, dict):
            return [{"label": str(k), "network": str(v).strip()}
                    for k, v in parsed.items()]
        if isinstance(parsed, list):
            entries = [str(p).strip() for p in parsed if str(p).strip()]
        else:
            entries = [p.strip() for p in stripped.split(",") if p.strip()]
    else:
        return []
    out: list[dict] = []
    for part in entries:
        m = _LABELLED_ENTRY.match(part)
        if m:
            out.append({"label": m.group(1).strip(),
                        "network": m.group(2).strip()})
        else:
            out.append({"label": "", "network": part})
    return out


def seed_owned_networks_from_inventory(db) -> str:
    """Seed the owned list from the subnets present in the inventory
    (§5.1): the /24s (or /64s for IPv6) of all Device.ip values,
    de-duplicated, comma-joined. Returns "" when there is nothing to
    seed. The seed source is named in the Settings help text."""
    try:
        from backend.app.models import Device
        ips = [r[0] for r in db.query(Device.ip).filter(
            Device.ip.isnot(None)).all()]
    except Exception:
        return ""
    nets: set[str] = set()
    for raw in ips:
        try:
            addr = ipaddress.ip_address(str(raw).strip())
        except ValueError:
            continue
        if addr.version == 4:
            nets.add(str(ipaddress.ip_network(f"{addr}/24", strict=False)))
        else:
            nets.add(str(ipaddress.ip_network(f"{addr}/64", strict=False)))
    return ",".join(sorted(nets))


def resolve_owned_networks(db, entries: list[dict] | None = None,
                           *, resolver=None, ct_fetcher=None) -> list:
    """Resolve owned-network entries to ipaddress network objects
    (CIDR / IP / range / FQDN / domain / wildcard — the shared scope
    parser, §5.1). `entries` defaults to the global setting. Name
    entries that cannot resolve are SKIPPED here (the 400 at save
    time is the loud failure; aggregation must never crash on a stale
    entry) and logged. Returns [] when nothing resolves."""
    from backend.app.services.scope import resolve_allowlist_entry
    if entries is None:
        entries = parse_owned_networks(
            get_syslog_ingest_setting(db, "syslog_ingest_owned_networks", ""))
    nets: list = []
    for entry in entries:
        if isinstance(entry, str):
            network = entry.strip()
        elif isinstance(entry, dict):
            network = str(entry.get("network") or "").strip()
        else:
            continue
        if not network:
            continue
        try:
            resolved, _summary = resolve_allowlist_entry(
                network, resolver=resolver, ct_fetcher=ct_fetcher)
            nets.extend(resolved)
        except Exception as e:
            logger.warning("syslog ingest: owned network %r skipped: %s",
                           network, e)
    return nets


def owned_network_label(ip: str, entries: list[dict] | None,
                        nets: list | None = None) -> str | None:
    """The label of the owned network covering `ip`, or None. Labels
    are display-only (§5.1)."""
    if not entries:
        return None
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return None
    if nets is None:
        nets = []
        for entry in entries:
            try:
                nets.append((entry, ipaddress.ip_network(
                    entry.get("network") or "", strict=False)))
            except ValueError:
                continue
    for entry, net in nets:
        if isinstance(net, tuple):
            continue
        try:
            if addr.version == net.version and addr in net:
                return str(entry.get("label") or "")
        except TypeError:
            continue
    return None


def classify_syslog_ip(ip: str, owned_nets: list | None = None) -> str:
    """Four classes, one function (§5.2), built on scope.classify_ip:
    owned (in an owned network), external (global-unicast public,
    not owned), unknown (private/CGNAT, not owned — never silently
    treated as owned or external), blocked (loopback/link-local/
    multicast/reserved/documentation — classify_ip says blocked)."""
    from backend.app.services.scope import classify_ip
    if ip is None:
        return "unknown"
    raw = str(ip).strip()
    if not raw:
        return "unknown"
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError:
        return "unknown"
    if classify_ip(addr) == "blocked":
        return "blocked"
    for net in owned_nets or []:
        try:
            if addr.version == net.version and addr in net:
                return "owned"
        except TypeError:
            continue
    if classify_ip(addr) == "public":
        return "external"
    return "unknown"


# ------------------------------------------------------------ envelope (§4.1)

_RFC5424 = re.compile(
    r"^<(\d{1,3})>(\d) (\S+) (\S+) (\S+) (\S+) (\S+) (\[.*?\]|-)(?: (.*))?$",
    re.DOTALL)
_RFC3164 = re.compile(
    r"^<(\d{1,3})>([A-Z][a-z]{2})\s+(\d{1,2}) (\d{2}):(\d{2}):(\d{2}) (\S+) (\S+?): ?(.*)$",
    re.DOTALL)
_MONTHS = {"Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
           "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12}


def _pri_facility_severity(pri: int) -> tuple[int, int]:
    return pri // 8, pri % 8


# Secrets never land in a rollup (§5.3/§8.2): the parsers only copy a
# fixed whitelist of fields into `extra`, but `sample_msg` is the raw
# line — and a log line can carry a credential (a CEF extension, a
# URL query string, a Suricata HTTP field). Scrub secret-looking
# k=v pairs from the stored sample before it is written; the parse
# itself still sees the original line. The value is replaced, the
# key is kept (so the shape of the line stays readable).
_SECRET_KV = re.compile(
    r"((?:password|passwd|pwd|secret|token|api[-_]?key|auth|credential|private[-_]?key)\s*[:=]\s*)"
    r"(\"[^\"]*\"|'[^']*'|[^\s,;\"']+)",
    re.IGNORECASE)


def scrub_sample(text: str | None) -> str | None:
    """Redact credential values from a stored sample line."""
    if not text:
        return text
    return _SECRET_KV.sub(lambda m: m.group(1) + "[redacted]", str(text))


def _hour_bucket(db, column):
    """Per-hour bucket expression, portable across Postgres (live)
    and SQLite (test suite): date_trunc on Postgres, strftime on
    SQLite (which has no date_trunc — the 1.18.0 targeted tests
    caught this: the overview and the syslog report both 500'd on
    SQLite before this helper). Returns a datetime on Postgres and
    a "YYYY-MM-DD HH:00:00" string on SQLite; callers pass the value
    through _dt_out, which accepts both."""
    from sqlalchemy import func as _func
    if db.bind is not None and getattr(db.bind.dialect, "name", "") == "sqlite":
        return _func.strftime("%Y-%m-%d %H:00:00", column)
    return _func.date_trunc("hour", column)


def parse_syslog_line(raw: str) -> dict | None:
    """Parse one raw line's envelope (§4.1), tried in order: RFC 5424,
    RFC 3164, CEF, JSON. Returns {timestamp, hostname, app, facility,
    severity, message, structured_data, envelope} or None when the line
    matches no envelope — the caller keeps it as raw text with
    parsed=False, never drops it, never crashes on it."""
    if raw is None:
        return None
    line = str(raw).strip("\r\n")
    if not line:
        return None
    m = _RFC5424.match(line)
    if m:
        pri = int(m.group(1))
        facility, severity = _pri_facility_severity(pri)
        return {"timestamp": m.group(3), "hostname": m.group(4),
                "app": m.group(5), "facility": facility,
                "severity": severity,
                "message": (m.group(9) or ""),
                "structured_data": m.group(8),
                "envelope": "rfc5424"}
    m = _RFC3164.match(line)
    if m:
        pri = int(m.group(1))
        facility, severity = _pri_facility_severity(pri)
        month = _MONTHS.get(m.group(2))
        ts = None
        if month:
            now = datetime.utcnow()
            try:
                ts = datetime(now.year, month, int(m.group(3)),
                              int(m.group(4)), int(m.group(5)),
                              int(m.group(6))).isoformat()
            except ValueError:
                ts = None
        return {"timestamp": ts, "hostname": m.group(7),
                "app": m.group(8), "facility": facility,
                "severity": severity, "message": (m.group(9) or ""),
                "structured_data": None, "envelope": "rfc3164"}
    if line.startswith("CEF:"):
        parts = line.split("|", 7)
        if len(parts) == 8:
            try:
                severity = int(parts[6])
            except ValueError:
                severity = 5
            return {"timestamp": None, "hostname": None,
                    "app": parts[2] or None, "facility": 16,
                    "severity": severity,
                    "message": parts[7] or "",
                    "structured_data": {"cef_vendor": parts[1],
                                        "cef_product": parts[2],
                                        "cef_version": parts[3],
                                        "cef_signature": parts[4],
                                        "cef_name": parts[5]},
                    "envelope": "cef"}
    if line.lstrip().startswith("{"):
        try:
            obj = json.loads(line)
        except ValueError:
            obj = None
        if isinstance(obj, dict):
            return {"timestamp": obj.get("timestamp") or obj.get("@timestamp"),
                    "hostname": obj.get("host") or obj.get("hostname"),
                    "app": obj.get("app") or obj.get("program"),
                    "facility": obj.get("facility"),
                    "severity": obj.get("severity"),
                    "message": obj.get("message") or line,
                    "structured_data": obj,
                    "envelope": "json"}
    return None


# ------------------------------------------------------------ appliance (§4.2)

_KNOWN_PROTOCOLS = {"tcp", "udp", "icmp", "icmp6", "tcp6", "udp6",
                    "gre", "esp", "ah", "sctp", "ospf", "igmp", "pim",
                    "vrrp", "carp", "pfsync", "ipv6", "ipv6-icmp"}
# pf protocol numbers (filterlog layout A carries the number, not the
# name): 1 icmp, 6 tcp, 17 udp, 58 icmp6, 47 gre, 50 esp, 51 ah.
_PROTOCOL_NUMBERS = {"1": "icmp", "6": "tcp", "17": "udp",
                     "58": "icmp6", "47": "gre", "50": "esp",
                     "51": "ah", "89": "ospf", "2": "igmp"}


def _is_ip(value: str | None) -> bool:
    if not value:
        return False
    try:
        ipaddress.ip_address(str(value).strip())
        return True
    except ValueError:
        return False


def parse_opnsense_filterlog(message: str) -> dict | None:
    """Parse an OPNsense filterlog body (§4.2): split on commas after
    the `filterlog:` tag. Two layouts are tried, because the exact
    field order could not be verified against a live line at build
    time (no OPNsense access — PLAN.md §1.7): layout A is the brief's
    documented order (rule, subrule, anchor, tracker, interface,
    reason, action, direction, ip_version, tos, ttl, packet_id,
    protocol, length, src, dst, sport, dport, tcp_flags); layout B is
    the real pf order (… tos, ecn, ttl, id, offset, flags, protocol_id,
    protocol, length, src, dst, sport, dport, …). A layout is accepted
    only when its protocol is a known protocol and its src/dst are
    valid IPs — otherwise the line stays raw. Returns {action,
    direction, interface, protocol, src_ip, dst_ip, src_port,
    dst_port, rule, extra} or None."""
    if not message:
        return None
    body = str(message)
    if "filterlog:" in body:
        body = body.split("filterlog:", 1)[1]
    fields = [f.strip() for f in body.strip().split(",")]
    if len(fields) < 19:
        return None
    # Layout A (brief order): protocol at 12, src at 14, dst at 15.
    candidates = [
        {"protocol_idx": 12, "src_idx": 14, "dst_idx": 15,
         "sport_idx": 16, "dport_idx": 17, "flags_idx": 18},
        # Layout B (real pf order): protocol at 16, src at 18, dst 19.
        {"protocol_idx": 16, "src_idx": 18, "dst_idx": 19,
         "sport_idx": 20, "dport_idx": 21, "flags_idx": 23},
    ]
    for cand in candidates:
        if len(fields) <= max(cand["sport_idx"], cand["dport_idx"]):
            continue
        protocol = (fields[cand["protocol_idx"]] or "").strip().lower()
        protocol = _PROTOCOL_NUMBERS.get(protocol, protocol)
        src_ip = fields[cand["src_idx"]].strip()
        dst_ip = fields[cand["dst_idx"]].strip()
        if protocol not in _KNOWN_PROTOCOLS and not protocol.isdigit():
            continue
        if not _is_ip(src_ip) or not _is_ip(dst_ip):
            continue
        try:
            src_port = int(fields[cand["sport_idx"]])
        except (ValueError, IndexError):
            src_port = None
        try:
            dst_port = int(fields[cand["dport_idx"]])
        except (ValueError, IndexError):
            dst_port = None
        flags = None
        if len(fields) > cand["flags_idx"]:
            flags = fields[cand["flags_idx"]].strip() or None
        return {"action": (fields[6] or "").strip().lower() or None,
                "direction": (fields[7] or "").strip().lower() or None,
                "interface": (fields[4] or "").strip() or None,
                "protocol": protocol,
                "src_ip": src_ip, "dst_ip": dst_ip,
                "src_port": src_port, "dst_port": dst_port,
                "rule": (fields[0] or "").strip() or None,
                "extra": {"filterlog_flags": flags,
                          "filterlog_tracker": (fields[3] or "").strip() or None,
                          "filterlog_layout": "A" if cand["protocol_idx"] == 12 else "B"}}
    return None


def parse_suricata_eve(message: str) -> dict | None:
    """Parse a Suricata EVE JSON line (§4.2): `alert` (signature,
    category, severity), `dns` (query name, type, answer),
    `http`/`tls`/`flow` (src/dst + metadata). Alerts become rollup
    rows keyed on src_ip with kind="suricata_alert" and the signature
    in extra — they are NOT MosNIC vulnerability findings. Returns
    {kind, src_ip, dst_ip, dst_port, protocol, action, extra} or None
    when the message is not EVE JSON.

    1.30.5 NetFlow (brief §4.2/§4.3): the traffic aggregator joins
    flows to apps/domains from these rollups, so the parse also
    carries what the join needs in `extra`:
      * `suricata_app_proto` — the EVE app_proto field (tls/http/
        flow/ssh/smtp rows), the tier-2 app label;
      * `suricata_sni` — the TLS SNI hostname (tls rows) and
        `suricata_http_host` — the HTTP Host header (http rows),
        the domain join for a flow;
      * `suricata_dns_answers` — the answer IPs of a dns record,
        the DNS join (a DNS answer maps a queried name to the IP
        the flow then talks to).
    None of these change the rollup key or the existing fields —
    they are additive extras only."""
    if not message:
        return None
    try:
        obj = json.loads(str(message))
    except ValueError:
        return None
    if not isinstance(obj, dict) or "event_type" not in obj:
        return None
    event_type = str(obj.get("event_type") or "")
    src_ip = obj.get("src_ip")
    dst_ip = obj.get("dest_ip") or obj.get("dst_ip")
    try:
        dst_port = int(obj.get("dest_port") or obj.get("dst_port"))
    except (TypeError, ValueError):
        dst_port = None
    protocol = str(obj.get("proto") or "").lower() or None
    if event_type == "alert":
        alert = obj.get("alert") or {}
        return {"kind": "suricata_alert", "src_ip": src_ip,
                "dst_ip": dst_ip, "dst_port": dst_port,
                "protocol": protocol, "action": "alert",
                "extra": {"suricata_signature": alert.get("signature"),
                          "suricata_signature_id": alert.get("signature_id"),
                          "suricata_category": alert.get("category"),
                          "suricata_severity": alert.get("severity")}}
    if event_type == "dns":
        dns = obj.get("dns") or {}
        answers = []
        for ans in (dns.get("answers") or []):
            if isinstance(ans, dict):
                rdata = str(ans.get("rdata") or "").strip()
                if _is_ip(rdata):
                    answers.append(rdata)
        return {"kind": "suricata_dns", "src_ip": src_ip,
                "dst_ip": dst_ip, "dst_port": dst_port,
                "protocol": protocol, "action": "dns",
                "extra": {"suricata_qname": (lambda q: (q or "").rstrip(".") or None)(
                              (dns.get("query") or [{}])[0].get("rrname")
                              if isinstance(dns.get("query"), list) else dns.get("rrname")),
                          "suricata_qtype": (dns.get("query") or [{}])[0].get("rrtype")
                          if isinstance(dns.get("query"), list) else dns.get("type"),
                          "suricata_dns_answers": answers}}
    if event_type in ("http", "tls", "flow", "ssh", "smtp"):
        # 1.30.5: app_proto / SNI / HTTP host for the traffic join.
        tls = obj.get("tls") or {}
        http = obj.get("http") or {}
        sni = tls.get("sni") if isinstance(tls, dict) else None
        host = http.get("hostname") if isinstance(http, dict) else None
        app_proto = obj.get("app_proto")
        # A bare tls/http/ssh/smtp record often carries no top-level
        # app_proto — the event type IS the app protocol there (a
        # tls record observed TLS). A flow record has no such
        # fallback: "flow" is not an app.
        if not app_proto and event_type in ("http", "tls", "ssh", "smtp"):
            app_proto = event_type
        return {"kind": f"suricata_{event_type}", "src_ip": src_ip,
                "dst_ip": dst_ip, "dst_port": dst_port,
                "protocol": protocol, "action": event_type,
                "extra": {"suricata_event_type": event_type,
                          "suricata_app_proto": (
                              str(app_proto).strip().lower()
                              if app_proto else None),
                          "suricata_sni": (
                              str(sni).rstrip(".").lower() or None
                              if sni else None),
                          "suricata_http_host": (
                              str(host).rstrip(".").lower() or None
                              if host else None)}}
    return {"kind": f"suricata_{event_type}", "src_ip": src_ip,
            "dst_ip": dst_ip, "dst_port": dst_port,
            "protocol": protocol, "action": event_type, "extra": {}}


_UNBOUND_QUERY = re.compile(
    r"(?:info|query|reply):\s+(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]+)\s+"
    r"(\S+?)\s+([A-Z0-9]+)\s+IN\b")
_UNBOUND_REPLY = re.compile(
    r"reply:\s+(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]+)\s+"
    r"(\S+?)\s+([A-Z0-9]+)\s+IN\b")
# 1.30.5: the answer IP after IN on a reply line
# ("reply: <client> <qname> <type> IN <answer-ip> ..."). Only an
# IP-looking token counts — a CNAME target or a bare reply line
# (no answer) yields no answer, never a wrong one.
_UNBOUND_ANSWER = re.compile(
    r"reply:\s+(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]+)\s+"
    r"\S+?\s+[A-Z0-9]+\s+IN\s+"
    r"(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]+)\b")


def parse_unbound(message: str) -> dict | None:
    """Parse an Unbound DNS line (§4.2): extract (client IP, queried
    name, qtype) where the line shape matches (`info: <ip> <name>
    <TYPE> IN` / `query:` / `reply:`). Unparseable Unbound lines stay
    raw (return None).

    1.30.5 NetFlow (brief §4.3): a reply line's answer IP is also
    captured as `unbound_answer_ip` in `extra` — the DNS join maps
    (client IP, answer IP) to the queried name, so a flow to that
    answer IP gets its domain."""
    if not message:
        return None
    body = str(message)
    m = _UNBOUND_QUERY.search(body) or _UNBOUND_REPLY.search(body)
    if not m:
        return None
    client_ip, qname, qtype = m.group(1), m.group(2), m.group(3)
    if not _is_ip(client_ip):
        return None
    answer = None
    am = _UNBOUND_ANSWER.search(body)
    if am and _is_ip(am.group(1)):
        answer = am.group(1)
    # 1.30.5: a reply line is a reply, not a query — the kind feeds
    # the syslog UI's kind filter, and the traffic join reads the
    # answer IP from extra either way.
    is_reply = body.lstrip().startswith("reply:")
    return {"kind": "unbound_reply" if is_reply else "unbound_query",
            "src_ip": client_ip,
            "dst_ip": None, "dst_port": None, "protocol": "udp",
            "action": "reply" if is_reply else "query",
            "extra": {"unbound_qname": qname.rstrip("."),
                      "unbound_qtype": qtype,
                      "unbound_answer_ip": answer}}


_CEF_KV = re.compile(r"(\w+)=((?:\\.|[^ ])+)")


def parse_cef_extensions(message: str) -> dict | None:
    """Parse CEF extensions (space-separated k=v pairs) into the
    rollup fields when src/dst/dpt/proto/act are present. Returns
    {src_ip, dst_ip, dst_port, protocol, action, extra} or None."""
    if not message:
        return None
    pairs = dict(_CEF_KV.findall(str(message)))
    if not pairs:
        return None
    src_ip = pairs.get("src")
    if not src_ip or not _is_ip(src_ip):
        return None
    try:
        dst_port = int(pairs["dpt"]) if pairs.get("dpt") else None
    except ValueError:
        dst_port = None
    return {"src_ip": src_ip,
            "dst_ip": pairs.get("dst") if _is_ip(pairs.get("dst")) else None,
            "dst_port": dst_port,
            "protocol": (pairs.get("proto") or "").lower() or None,
            "action": pairs.get("act"),
            "extra": {"cef_signature": pairs.get("sigId"),
                      "cef_name": pairs.get("msg")}}


# ------------------------------------------- enterprise vendors (§3.2, 1.19.0)
# Six new parsers + one vendor-neutral key=value extension. Same shape
# as the existing five: return {src_ip, dst_ip, dst_port, protocol,
# action, extra, kind} or None. A parser NEVER raises on a line it
# cannot read — it returns None and the dispatch falls through. Every
# parser is wrapped in try/except as a belt-and-braces guarantee of
# that rule (D9). All formats below are from the brief's documented
# field orders (§3.2); no vendor except OPNsense has live proof, so
# these are "parser written, live proof pending" until a real sample
# or live device arrives for that vendor (§10).

def _int_or_none(value) -> int | None:
    """int(value) or None — ports, byte counts, session ids."""
    if value is None:
        return None
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _proto_name(value) -> str | None:
    """Normalise a protocol token: lower-cased name, or a protocol
    number mapped through _PROTOCOL_NUMBERS (FortiGate sends 6/17)."""
    if value is None:
        return None
    token = str(value).strip().lower()
    if not token:
        return None
    return _PROTOCOL_NUMBERS.get(token, token)


_KV_PAIR = re.compile(r"(\w+)=(\"[^\"]*\"|\S+)")


def _kv_pairs(message: str) -> dict:
    """Split a space-separated key=value body (quoted values may
    contain spaces). Last occurrence wins, matching dict() over the
    CEF pairs. Never raises."""
    pairs: dict = {}
    try:
        for key, value in _KV_PAIR.findall(str(message)):
            if len(value) >= 2 and value.startswith('"') and value.endswith('"'):
                value = value[1:-1]
            pairs[key] = value
    except Exception:
        return {}
    return pairs


def _kv_value(body: str, key: str) -> str | None:
    """One space- or equals-separated key's value (JunOS RT_FLOW
    lines are space-separated, not equals-separated)."""
    m = re.search(r"(?:^|\s)" + re.escape(key) + r"[= ](\S+)", str(body))
    if not m:
        return None
    return m.group(1).strip('"')


_ARROW_PAIR = re.compile(
    r"(\d{1,3}(?:\.\d{1,3}){3})(?:\((\d+)\)|/(\d+))?\s*->\s*"
    r"(\d{1,3}(?:\.\d{1,3}){3})(?:\((\d+)\)|/(\d+))?")
# Groups: 1 src, 2 sport (paren form, Cisco ACL), 3 sport (slash
# form, JunOS), 4 dst, 5 dport (paren), 6 dport (slash).
_IPV4_RE = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")

# A Cisco mnemonic tag the RFC 3164 envelope parse eats as the `app`
# field ("%SEC-6-IPACCESSLOGP", "%ASA-4-106023"): parse_parsed_line
# re-attaches it to the message so these parsers see the full line.
_CISCO_APP_TAG = re.compile(r"^(%[A-Z][A-Z0-9_]*-\d-[A-Z0-9_]+):?$")


_CISCO_MNEMONIC = re.compile(
    r"^%([A-Z][A-Z0-9_]*)-(\d)-([A-Z0-9_]+):\s*(.*)$", re.DOTALL)
_CISCO_ACL_FLOW = re.compile(
    r"list\s+(\S+)\s+(permitted|denied)\s+([A-Za-z0-9]+)\s+"
    r"(\d{1,3}(?:\.\d{1,3}){3})(?:\((\d+)\))?\s*->\s*"
    r"(\d{1,3}(?:\.\d{1,3}){3})(?:\((\d+)\))?")
_CISCO_USER_KV = re.compile(
    r"(?:user|username)\s*[:=]\s*\[?([A-Za-z0-9_.\-@]+)\]?")
_CISCO_USER_SPACE = re.compile(r"\b[Uu]ser\s+([A-Za-z0-9_.\-@]+)")


def parse_cisco_ios(message: str) -> dict | None:
    """Cisco IOS / IOS-XE + NX-OS mnemonic lines (§3.2): the shared
    `%FACILITY-SEVERITY-MNEMONIC:` prefix, then ACL log lines
    (`%SEC-6-IPACCESSLOGP`, `%ACLLOG-...`) with an IP pair, and login
    lines (`%SEC_LOGIN-4-LOGIN_FAILED`, `%VSHD-...-LOGIN`) with a
    username + source IP. Returns None when the line has no mnemonic
    prefix or no usable IP (pair for ACL/flow lines, source IP for
    login lines)."""
    if not message:
        return None
    try:
        body = str(message).strip()
        m = _CISCO_MNEMONIC.match(body)
        if not m:
            return None
        facility, mnemonic = m.group(1), m.group(3)
        rest = m.group(4) or ""
        extra: dict = {"cisco_facility": facility,
                       "cisco_mnemonic": mnemonic}
        acl = _CISCO_ACL_FLOW.search(rest)
        if acl:
            acl_name, verdict, proto, src, _sport, dst, dport = acl.groups()
            if not _is_ip(src) or not _is_ip(dst):
                return None
            extra["cisco_acl"] = acl_name
            return {"src_ip": src, "dst_ip": dst,
                    "dst_port": _int_or_none(dport),
                    "protocol": _proto_name(proto),
                    "action": "permit" if verdict == "permitted" else "deny",
                    "extra": extra, "kind": "cisco_ios"}
        low = rest.lower()
        if "login" in mnemonic.lower() or "login" in low:
            um = _CISCO_USER_KV.search(rest) or _CISCO_USER_SPACE.search(rest)
            user = um.group(1).strip("[]") if um else None
            ip_m = re.search(
                r"[Ss]ource\s*:\s*(\d{1,3}(?:\.\d{1,3}){3})", rest)
            src_ip = ip_m.group(1) if ip_m else None
            if src_ip is None:
                first = _IPV4_RE.search(rest)
                src_ip = first.group(0) if first else None
            if src_ip is None or not _is_ip(src_ip):
                return None
            if user:
                extra["cisco_user"] = user
            if "fail" in low:
                action = "login_failed"
            elif "success" in low or "logged in" in low:
                action = "login_success"
            else:
                action = "login"
            return {"src_ip": src_ip, "dst_ip": None, "dst_port": None,
                    "protocol": None, "action": action,
                    "extra": extra, "kind": "cisco_ios"}
        arrow = _ARROW_PAIR.search(rest)
        if arrow:
            src, _sp1, _sp2, dst, _dp1, _dp2 = arrow.groups()
            if not _is_ip(src) or not _is_ip(dst):
                return None
            pm = re.search(r"\b(tcp|udp|icmp|gre|esp|ah)\b", low)
            action = None
            if "permitted" in low:
                action = "permit"
            elif "denied" in low:
                action = "deny"
            return {"src_ip": src, "dst_ip": dst,
                    "dst_port": _int_or_none(_dp1 or _dp2),
                    "protocol": pm.group(1) if pm else None,
                    "action": action, "extra": extra, "kind": "cisco_ios"}
        return None
    except Exception:
        return None


_ASA_MSG = re.compile(r"^%ASA-(\d)-(\d{6}):\s*(.*)$", re.DOTALL)
_ASA_CONN = re.compile(
    r"(Built|Teardown)\s+(?:(inbound|outbound)\s+)?(\w+)\s+connection\s+(\d+)\s+"
    r"for\s+\S+:(\d{1,3}(?:\.\d{1,3}){3})/(\d+).*?"
    r"to\s+\S+:(\d{1,3}(?:\.\d{1,3}){3})/(\d+)",
    re.DOTALL | re.IGNORECASE)
_ASA_DENY_SRC = re.compile(
    r"Deny\s+(\w+)\s+src\s+\S+:(\d{1,3}(?:\.\d{1,3}){3})/(\d+)\s+"
    r"dst\s+\S+:(\d{1,3}(?:\.\d{1,3}){3})/(\d+)", re.IGNORECASE)
_ASA_DENY_FROM = re.compile(
    r"Deny\s+(\w+).*?from\s+(\d{1,3}(?:\.\d{1,3}){3})/(\d+)\s+"
    r"to\s+(\d{1,3}(?:\.\d{1,3}){3})/(\d+)", re.IGNORECASE | re.DOTALL)
_ASA_VPN = re.compile(
    r"Group\s+(\S+)\s+User\s+(\S+)\s+IP\s+(\d{1,3}(?:\.\d{1,3}){3})")
_ASA_RULE = re.compile(r'by access-(?:group|list)\s+"?([^"\s\]]+)"?')
_ASA_BYTES = re.compile(r"\bbytes\s+(\d+)")


def parse_cisco_asa(message: str) -> dict | None:
    """Cisco ASA / FTD `%ASA-n-nnnnnn` messages (§3.2): 302013/302014/
    302015/302016 connection built/torn down (connection id, bytes on
    302016 teardown), 106023/106015 deny (ACL/rule id), 113039 VPN
    group user (username). Returns None when there is no %ASA-
    prefix or no usable fields."""
    if not message:
        return None
    try:
        body = str(message).strip()
        m = _ASA_MSG.match(body)
        if not m:
            return None
        msg_id, rest = m.group(2), (m.group(3) or "")
        extra: dict = {"asa_message_id": msg_id}
        conn = _ASA_CONN.search(rest)
        if conn:
            verb, direction, proto, conn_id, src, _sport, dst, dport = \
                conn.groups()
            if not _is_ip(src) or not _is_ip(dst):
                return None
            extra["asa_connection_id"] = conn_id
            extra["asa_direction"] = direction.lower() if direction else None
            bm = _ASA_BYTES.search(rest)
            if bm:
                extra["asa_bytes"] = int(bm.group(1))
            return {"src_ip": src, "dst_ip": dst,
                    "dst_port": _int_or_none(dport),
                    "protocol": _proto_name(proto),
                    "action": "built" if verb.lower() == "built" else "teardown",
                    "extra": extra, "kind": "cisco_asa"}
        deny = _ASA_DENY_SRC.search(rest) or _ASA_DENY_FROM.search(rest)
        if deny:
            proto, src, _sport, dst, dport = deny.groups()
            if not _is_ip(src) or not _is_ip(dst):
                return None
            rm = _ASA_RULE.search(rest)
            if rm:
                extra["asa_rule"] = rm.group(1)
            return {"src_ip": src, "dst_ip": dst,
                    "dst_port": _int_or_none(dport),
                    "protocol": _proto_name(proto), "action": "deny",
                    "extra": extra, "kind": "cisco_asa"}
        vpn = _ASA_VPN.search(rest)
        if vpn:
            group, user, ip = vpn.groups()
            if not _is_ip(ip):
                return None
            extra["asa_vpn_group"] = group
            extra["asa_user"] = user
            return {"src_ip": ip, "dst_ip": None, "dst_port": None,
                    "protocol": None, "action": "login",
                    "extra": extra, "kind": "cisco_asa"}
        return None
    except Exception:
        return None


# PAN-OS fixed-order comma-delimited syslog (§3.2). 0-based indices
# per the documented field order: receive time 0, serial 1, type 2,
# subtype 3, config 4, generate time 5, src 6, dst 7, NAT src/dst
# 8/9, rule 10, src user 11, dst user 12, application 13, vsys 14,
# src zone 15, dst zone 16, in/out interface 17/18, log action 19,
# time 20, session id 21, repeat 22, src port 23, dst port 24, NAT
# ports 25/26, flags 27, protocol 28, action 29. TRAFFIC then has
# bytes 30 / bytes sent 31 / bytes received 32 / packets 33 / start
# 34 / elapsed 35 / category 36; THREAT has URL/filename 30, threat
# name 31, category 32, severity 33, direction 34.
_PAN_TYPES = {"TRAFFIC", "THREAT", "CONFIG", "SYSTEM", "HIP-MATCH",
              "CORRELATION", "URL", "WILDFIRE", "DATA", "TUNNEL",
              "AUTH", "DECRYPTION", "GLOBALPROTECT", "USERID", "IPTAG",
              "GT", "DOS", "NETWORK"}


def _pan_field(fields: list, idx: int):
    return fields[idx] if 0 <= idx < len(fields) else None


def parse_paloalto(message: str) -> dict | None:
    """Palo Alto PAN-OS comma-delimited syslog (§3.2), TRAFFIC and
    THREAT types. A CEF line is NOT parsed here — it returns None so
    the existing parse_cef_extensions handles it. Guarded heavily:
    the field count must be plausible, the type must be a known
    PAN-OS log type, and src/dst must be valid IPs."""
    if not message:
        return None
    try:
        body = str(message).strip()
        if body.startswith("CEF:"):
            return None
        fields = [f.strip() for f in body.split(",")]
        if len(fields) < 30:
            return None
        log_type = (fields[2] or "").upper()
        if log_type not in _PAN_TYPES:
            return None
        src, dst = fields[6], fields[7]
        if not _is_ip(src) or not _is_ip(dst):
            return None
        extra: dict = {
            "pan_type": log_type,
            "pan_subtype": _pan_field(fields, 3) or None,
            "pan_rule": _pan_field(fields, 10) or None,
            "pan_user": _pan_field(fields, 11) or None,
            "pan_application": _pan_field(fields, 13) or None,
            "pan_src_zone": _pan_field(fields, 15) or None,
            "pan_dst_zone": _pan_field(fields, 16) or None,
            "pan_session_id": _pan_field(fields, 21) or None,
        }
        if log_type == "THREAT":
            extra["pan_threat_url"] = _pan_field(fields, 30) or None
            extra["pan_threat_name"] = _pan_field(fields, 31) or None
            extra["pan_category"] = _pan_field(fields, 32) or None
            extra["pan_severity"] = _pan_field(fields, 33) or None
            extra["pan_threat_id"] = _pan_field(fields, 68) or None
        else:
            extra["pan_bytes"] = _int_or_none(_pan_field(fields, 30))
            extra["pan_category"] = _pan_field(fields, 36) or None
        return {"src_ip": src, "dst_ip": dst,
                "dst_port": _int_or_none(_pan_field(fields, 24)),
                "protocol": _proto_name(_pan_field(fields, 28)),
                "action": (_pan_field(fields, 29) or "").lower() or None,
                "extra": extra, "kind": "paloalto"}
    except Exception:
        return None


def parse_fortigate(message: str) -> dict | None:
    """Fortinet FortiGate key=value body (§3.2): date= time= devname=
    logid= type=traffic subtype=forward level=notice srcip= srcport=
    dstip= dstport= proto= action=accept/deny policyid= policyname=
    ... Same key=value split shape as parse_cef_extensions. Action
    is normalised to lower case; proto may be a number (6 = tcp).
    Returns None when there is no usable srcip."""
    if not message:
        return None
    try:
        pairs = _kv_pairs(message)
        src = pairs.get("srcip")
        if not src or not _is_ip(src):
            return None
        dst = pairs.get("dstip")
        if dst and not _is_ip(dst):
            dst = None
        sent = _int_or_none(pairs.get("sentbyte"))
        rcvd = _int_or_none(pairs.get("rcvdbyte"))
        total = _int_or_none(pairs.get("bytes"))
        if total is None and (sent is not None or rcvd is not None):
            total = (sent or 0) + (rcvd or 0)
        extra: dict = {
            "fortigate_logid": pairs.get("logid"),
            "fortigate_type": pairs.get("type"),
            "fortigate_subtype": pairs.get("subtype"),
            "fortigate_policy_id": pairs.get("policyid"),
            "fortigate_policy": pairs.get("policyname"),
            "fortigate_user": (pairs.get("user") or pairs.get("username")
                               or pairs.get("srcname")),
            "fortigate_service": pairs.get("service"),
            "fortigate_bytes": total,
            "fortigate_devname": pairs.get("devname"),
        }
        return {"src_ip": src, "dst_ip": dst,
                "dst_port": _int_or_none(pairs.get("dstport")),
                "protocol": _proto_name(pairs.get("proto")),
                "action": (pairs.get("action") or "").lower() or None,
                "extra": extra, "kind": "fortigate"}
    except Exception:
        return None


def parse_juniper(message: str) -> dict | None:
    """Juniper JunOS / SRX RT_FLOW lines (§3.2): RT_FLOW_SESSION_
    CREATE/CLOSE/DENY, in the space-separated key=value-ish shape
    (source-address / destination-address / service-name /
    policy-name / username) and in the classic arrow shape
    (`src/port->dst/port service policy`). The dst port comes from
    the `destination-port` key or from a port carried in
    service-name, else None. Returns None when the line is not an
    RT_FLOW line or has no usable IP pair."""
    if not message:
        return None
    try:
        body = str(message)
        if "RT_FLOW" not in body:
            return None
        tag_m = re.search(r"RT_FLOW_SESSION_(CREATE|CLOSE|DENY)", body)
        if tag_m:
            action = {"CREATE": "create", "CLOSE": "close",
                      "DENY": "deny"}[tag_m.group(1)]
            tag = "RT_FLOW_SESSION_" + tag_m.group(1)
        else:
            action = None
            tag = "RT_FLOW"
        src = _kv_value(body, "source-address")
        dst = _kv_value(body, "destination-address")
        service = _kv_value(body, "service-name")
        policy = _kv_value(body, "policy-name")
        user = _kv_value(body, "username") or _kv_value(body, "user")
        dport = _int_or_none(_kv_value(body, "destination-port"))
        nbytes = _int_or_none(_kv_value(body, "bytes")
                              or _kv_value(body, "byte-count"))
        if dport is None and service:
            sm = re.search(r"(?:\((\d+)\)|[-/](\d+))$", service)
            if sm:
                dport = int(sm.group(1) or sm.group(2))
        if not src or not dst:
            arrows = list(_ARROW_PAIR.finditer(body))
            if arrows:
                first = arrows[0]
                src, dst = first.group(1), first.group(4)
                if dport is None:
                    dport = _int_or_none(first.group(5) or first.group(6))
                after = body[first.end():].strip().split()
                if after and not _is_ip(after[0].split("/")[0]):
                    service = service or after[0]
                if len(arrows) > 1:
                    after2 = body[arrows[1].end():].strip().split()
                    if after2 and after2[0] != "None":
                        policy = policy or after2[0]
        if not src or not dst or not _is_ip(src) or not _is_ip(dst):
            return None
        extra: dict = {"juniper_message": tag,
                       "juniper_service": service,
                       "juniper_policy": policy,
                       "juniper_user": user,
                       "juniper_bytes": nbytes}
        return {"src_ip": src, "dst_ip": dst, "dst_port": dport,
                "protocol": None, "action": action,
                "extra": extra, "kind": "juniper"}
    except Exception:
        return None


_MERAKI_SERIAL = re.compile(r"\b([A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4})\b")


def parse_meraki(message: str) -> dict | None:
    """Meraki (§3.2): `flows` lines (src= dst= protocol= sport=
    dport= — allowed traffic, so action is `allow`, device serial
    into extra) plus event-log lines (device/user/SSID events — the
    user is extracted where present, else None). Returns None when
    neither shape matches."""
    if not message:
        return None
    try:
        body = str(message)
        pairs = _kv_pairs(body)
        serial = pairs.get("serial")
        if not serial:
            sm = _MERAKI_SERIAL.search(body)
            serial = sm.group(1) if sm else None
        low = body.lower()
        if re.search(r"\bflows\b", low):
            src = pairs.get("src")
            dst = pairs.get("dst")
            if not src or not dst or not _is_ip(src) or not _is_ip(dst):
                return None
            extra: dict = {"meraki_serial": serial,
                           "meraki_pattern": pairs.get("pattern")}
            return {"src_ip": src, "dst_ip": dst,
                    "dst_port": _int_or_none(pairs.get("dport")),
                    "protocol": _proto_name(pairs.get("protocol")),
                    "action": "allow",
                    "extra": extra, "kind": "meraki"}
        if re.search(r"\bevents\b", low):
            user = pairs.get("user") or pairs.get("username")
            if not user:
                um = re.search(r"\b[Uu]ser\s+([A-Za-z0-9_.\-@]+)", body)
                user = um.group(1) if um else None
            ssid = pairs.get("ssid")
            ip = pairs.get("ip") or pairs.get("client_ip") or pairs.get("src")
            if not user and not ip:
                return None
            if "auth" in low:
                action = "auth"
            elif "disassociation" in low:
                action = "disassociate"
            elif "association" in low:
                action = "associate"
            elif "dhcp" in low:
                action = "dhcp"
            else:
                action = "event"
            extra = {"meraki_serial": serial, "meraki_user": user,
                     "meraki_ssid": ssid, "meraki_event": "events"}
            return {"src_ip": ip if ip and _is_ip(ip) else None,
                    "dst_ip": None, "dst_port": None, "protocol": None,
                    "action": action, "extra": extra, "kind": "meraki"}
        return None
    except Exception:
        return None


def parse_keyvalue(message: str) -> dict | None:
    """Vendor-neutral key=value extension (§3.2, Sophos XG): maps
    BOTH key spellings — src/src_ip/srcip, dst/dst_ip/dstip,
    dpt/dst_port/dstport, sport/src_port, proto/protocol,
    act/action — plus fw_rule_id/policyid as the rule and
    sentbyte+rcvdbyte as bytes. Tried after CEF. Returns None when
    there is no usable source IP."""
    if not message:
        return None
    try:
        pairs = _kv_pairs(message)
        src = (pairs.get("src_ip") or pairs.get("srcip")
               or pairs.get("src"))
        if not src or not _is_ip(src):
            return None
        dst = (pairs.get("dst_ip") or pairs.get("dstip")
               or pairs.get("dst"))
        if dst and not _is_ip(dst):
            dst = None
        sent = _int_or_none(pairs.get("sentbyte"))
        rcvd = _int_or_none(pairs.get("rcvdbyte"))
        total = _int_or_none(pairs.get("bytes"))
        if total is None and (sent is not None or rcvd is not None):
            total = (sent or 0) + (rcvd or 0)
        extra: dict = {
            "keyvalue_rule": (pairs.get("fw_rule_id")
                              or pairs.get("rule_id")
                              or pairs.get("policyid")
                              or pairs.get("policy_id")
                              or pairs.get("rule")),
            "keyvalue_policy": pairs.get("policyname"),
            "keyvalue_user": (pairs.get("user") or pairs.get("username")
                              or pairs.get("srcname")),
            "keyvalue_bytes": total,
        }
        return {"src_ip": src, "dst_ip": dst,
                "dst_port": _int_or_none(pairs.get("dst_port")
                                         or pairs.get("dstport")
                                         or pairs.get("dpt")),
                "protocol": _proto_name(pairs.get("protocol")
                                        or pairs.get("proto")),
                "action": (pairs.get("action") or pairs.get("act")
                           or "").lower() or None,
                "extra": extra, "kind": "keyvalue"}
    except Exception:
        return None


_SYSLOG_PARSER_BY_NAME = {
    "filterlog": parse_opnsense_filterlog,
    "eve": parse_suricata_eve,
    "unbound": parse_unbound,
    "cef": parse_cef_extensions,
    "cisco_ios": parse_cisco_ios,
    "cisco_asa": parse_cisco_asa,
    "paloalto": parse_paloalto,
    "fortigate": parse_fortigate,
    "juniper": parse_juniper,
    "meraki": parse_meraki,
    "keyvalue": parse_keyvalue,
}

# New parsers tried in the fall-through tail for every kind (after
# the kind-first parser and the existing filterlog/eve/unbound
# fall-through), in canonical order.
_SYSLOG_NEW_PARSER_ORDER = ("cisco_ios", "cisco_asa", "paloalto",
                            "fortigate", "juniper", "meraki", "keyvalue")


def parse_parsed_line(envelope: dict, source_kind: str) -> dict | None:
    """Run the appliance parsers over an already-enveloped line (§4.2)
    and return the rollup fields {src_ip, dst_ip, dst_port, protocol,
    action, extra, kind} — or None when no appliance parser matches
    (the rollup is then keyed on the sender IP only). `source_kind`
    picks the parser first (an opnsense source tries filterlog first,
    a suricata source tries EVE first, an unbound source tries
    Unbound first, a cisco-ios source tries the Cisco mnemonic parser
    first, a checkpoint source tries CEF first, a sophos source tries
    CEF then keyvalue); every line then falls through the existing
    filterlog/eve/unbound parsers, the CEF-envelope branch (CEF, then
    keyvalue), and the remaining new vendor parsers, because one
    source can carry several log shapes and a vendor line fed to the
    wrong kind must still parse. A Cisco mnemonic tag eaten by the
    RFC 3164 envelope parse (app == "%SEC-6-IPACCESSLOGP") is
    re-attached to the message first, so the Cisco parsers still see
    the full line the device sent."""
    message = str(envelope.get("message") or "")
    app = str(envelope.get("app") or "")
    if app and not message.startswith("%"):
        tag_m = _CISCO_APP_TAG.match(app.strip())
        if tag_m:
            message = f"{tag_m.group(1)}: {message}"
    first: list[str] = []
    if source_kind in ("cisco-ios", "cisco-nxos"):
        first = ["cisco_ios"]
    elif source_kind == "cisco-asa":
        first = ["cisco_asa"]
    elif source_kind == "paloalto":
        first = ["paloalto"]
    elif source_kind == "fortigate":
        first = ["fortigate"]
    elif source_kind == "juniper":
        first = ["juniper"]
    elif source_kind == "meraki":
        first = ["meraki"]
    elif source_kind == "checkpoint":
        first = ["cef"]
    elif source_kind == "sophos":
        first = ["cef", "keyvalue"]
    if source_kind in ("opnsense", "pfsense"):
        order = ["filterlog", "unbound", "eve"]
    elif source_kind == "suricata":
        order = ["eve", "filterlog", "unbound"]
    elif source_kind == "unbound":
        order = ["unbound", "filterlog", "eve"]
    else:
        order = ["filterlog", "eve", "unbound"]
    if "filterlog" in app.lower() or app.lower() == "filterlog":
        order = ["filterlog"] + [o for o in order if o != "filterlog"]
    tried: set[str] = set()
    for name in first + order:
        if name in tried:
            continue
        tried.add(name)
        parsed = _SYSLOG_PARSER_BY_NAME[name](message)
        if parsed:
            if name == "filterlog":
                parsed["kind"] = "filterlog"
            elif name == "cef":
                parsed["kind"] = "cef"
            return parsed
    if envelope.get("envelope") == "cef":
        parsed = parse_cef_extensions(message)
        if parsed:
            parsed["kind"] = "cef"
            return parsed
        parsed = parse_keyvalue(message)
        if parsed:
            return parsed
    for name in _SYSLOG_NEW_PARSER_ORDER:
        if name in tried:
            continue
        tried.add(name)
        parsed = _SYSLOG_PARSER_BY_NAME[name](message)
        if parsed:
            return parsed
    if envelope.get("envelope") == "json":
        sd = envelope.get("structured_data")
        if isinstance(sd, dict) and sd.get("event_type"):
            parsed = parse_suricata_eve(message)
            if parsed:
                return parsed
    return None


def upsert_minute_rollups(db, values: list[dict],
                          commit: bool = True) -> int:
    """Upsert minute rollups (one multi-row INSERT ... ON CONFLICT
    per chunk — set-based, no read-modify-write). Shared by the
    aggregator and the file import (§11). `values` are rollup dicts
    with the SyslogMinuteRollup columns; `imported` marks file-import
    rows. Returns the number of rows upserted."""
    from backend.app.models import SyslogMinuteRollup
    from sqlalchemy.dialects.postgresql import insert as pg_insert
    if not values:
        return 0
    for i in range(0, len(values), 2000):
        chunk = values[i:i + 2000]
        stmt = pg_insert(SyslogMinuteRollup).values(chunk)
        stmt = stmt.on_conflict_do_update(
            index_elements=["source_id", "minute", "src_ip", "dst_ip",
                            "dst_port", "action", "protocol"],
            set_={"count": SyslogMinuteRollup.count + stmt.excluded.count,
                  "last_seen": stmt.excluded.last_seen,
                  "sample_msg": stmt.excluded.sample_msg})
        db.execute(stmt)
    if commit:
        db.commit()
    return len(values)


def import_syslog_lines(db, *, source_id, lines: list[str],
                        now: datetime | None = None) -> dict:
    """Import saved syslog lines into minute rollups (§11): the same
    parsers and classification as live ingestion, but the rows are
    marked `imported: true` so the UI can tell them apart. Returns
    {lines, parsed, rollups, parse_failures} plus `rollup_keys` —
    the distinct rollup cells this call touched, so a caller that
    imports in several batches (the streamed endpoint, 1.30.9) can
    report distinct cells instead of summing per-batch counts."""
    from backend.app.models import SyslogIngestSource
    now = now or _now()
    source = db.query(SyslogIngestSource).filter(
        SyslogIngestSource.id == source_id).first()
    if source is None:
        raise ValueError("source not found")
    owned_entries = parse_owned_networks(
        get_syslog_ingest_setting(db, "syslog_ingest_owned_networks", ""))
    global_nets = resolve_owned_networks(db, owned_entries)
    if source.owned_networks is not None:
        try:
            entries = source.owned_networks
            if isinstance(entries, str):
                entries = parse_owned_networks(entries)
            nets = resolve_owned_networks(db, entries)
        except Exception:
            nets = global_nets
    else:
        nets = global_nets
    grouped: dict[tuple, dict] = {}
    parse_failures = 0
    src_ips: set[str] = set()
    for raw in lines:
        line = str(raw or "").strip("\r\n")
        if not line:
            continue
        envelope = parse_syslog_line(line)
        if envelope is None:
            parse_failures += 1
            src_ip = None
            parsed = None
        else:
            parsed = parse_parsed_line(envelope, source.kind or "generic")
            src_ip = (parsed or {}).get("src_ip")
        # Imported lines have no receipt time — the minute is the
        # current minute (the import is a backfill, not a replay).
        minute = now.replace(second=0, microsecond=0)
        src_ip = src_ip or source.host
        dst_ip = (parsed or {}).get("dst_ip")
        try:
            dst_port = (parsed or {}).get("dst_port")
            dst_port = int(dst_port) if dst_port is not None else None
        except (TypeError, ValueError):
            dst_port = None
        key = _rollup_key(source_id, minute, src_ip, dst_ip, dst_port,
                          (parsed or {}).get("action"),
                          (parsed or {}).get("protocol"))
        cell = grouped.get(key)
        if cell is None:
            cell = {"source_id": source_id, "minute": minute,
                    "src_ip": src_ip, "dst_ip": dst_ip,
                    "dst_port": dst_port,
                    "action": (parsed or {}).get("action"),
                    "protocol": (parsed or {}).get("protocol"),
                    "count": 0, "bytes": None,
                    "first_seen": now, "last_seen": now,
                    "sample_msg": scrub_sample(line[:500]),
                    "extra": (parsed or {}).get("extra") or None,
                    "imported": True}
            grouped[key] = cell
        cell["count"] += 1
        src_ips.add(src_ip)
        if dst_ip:
            src_ips.add(dst_ip)
    devices = _device_map(db, src_ips)
    values = []
    for cell in grouped.values():
        values.append({
            "source_id": cell["source_id"], "minute": cell["minute"],
            "src_ip": cell["src_ip"], "dst_ip": cell["dst_ip"],
            "dst_port": cell["dst_port"], "action": cell["action"],
            "protocol": cell["protocol"],
            "ownership": classify_syslog_ip(cell["src_ip"], nets),
            "device_id": devices.get(cell["src_ip"]),
            "count": cell["count"], "bytes": cell["bytes"],
            "first_seen": cell["first_seen"],
            "last_seen": cell["last_seen"],
            "sample_msg": cell["sample_msg"],
            "extra": cell["extra"], "imported": True})
    upsert_minute_rollups(db, values)
    return {"lines": len(lines), "parsed": len(lines) - parse_failures,
            "rollups": len(values), "parse_failures": parse_failures,
            "rollup_keys": list(grouped.keys())}


# ------------------------------------------------------------------- meta

def get_meta(db, key: str, default=None):
    """Read one syslog_ingest_meta value (JSON). Never raises."""
    try:
        from backend.app.models import SyslogIngestMeta
        row = db.query(SyslogIngestMeta).filter(
            SyslogIngestMeta.key == key).first()
        if row is None:
            return default
        return row.value if row.value is not None else default
    except Exception:
        return default


def set_meta(db, key: str, value) -> None:
    """Upsert one syslog_ingest_meta value (JSON). Commits."""
    from backend.app.models import SyslogIngestMeta
    row = db.query(SyslogIngestMeta).filter(
        SyslogIngestMeta.key == key).first()
    if row is None:
        db.add(SyslogIngestMeta(key=key, value=value))
    else:
        row.value = value
    db.commit()


def _set_meta_nocommit(db, key: str, value) -> None:
    """Upsert one syslog_ingest_meta value WITHOUT committing —
    for the per-chunk aggregation transaction (upsert + mark
    processed + watermark land in ONE commit). The caller owns
    the commit."""
    from backend.app.models import SyslogIngestMeta
    row = db.query(SyslogIngestMeta).filter(
        SyslogIngestMeta.key == key).first()
    if row is None:
        db.add(SyslogIngestMeta(key=key, value=value))
    else:
        row.value = value


# Aggregation chunk size (1.30.9): one chunk of Core column tuples
# is ~5-10 MiB (message text dominates) — far under the 512 MiB
# cap — while keeping the per-chunk query/upsert count low (50
# chunks for a full 500k-row tick). Tests monkeypatch it small to
# force multi-chunk behaviour on a small fixture.
_AGGREGATE_CHUNK_ROWS = 10000


def _now() -> datetime:
    return datetime.utcnow()


# ------------------------------------------------------------- aggregation (§3.2)

def _device_map(db, ips: set[str]) -> dict:
    """Map ip -> device id for the given IPs (one query)."""
    if not ips:
        return {}
    from backend.app.models import Device
    rows = db.query(Device.ip, Device.id).filter(
        Device.ip.in_(list(ips))).all()
    return {ip: dev_id for ip, dev_id in rows}


def _rollup_key(source_id, minute, src_ip, dst_ip, dst_port, action,
                protocol) -> tuple:
    return (str(source_id), minute, src_ip, dst_ip, dst_port, action,
            protocol)


def aggregate_syslog_minutes(db, now: datetime | None = None,
                             *, force: bool = False,
                             max_rows: int = 500000) -> dict:
    """One aggregation tick (§3.2). Reads staging rows since the
    watermark, parses each line, upserts minute rollups (one multi-row
    INSERT ... ON CONFLICT per chunk — set-based, no read-modify-
    write; the parse + group happens in Python because the parsers
    are Python), rolls the previous completed hour into hourly
    rollups, advances the watermark, purges, records the run, checks
    alerts + reviews + the disk guard. Returns a summary dict. The
    watermark lock means a tick never piles up on a running one."""
    from backend.app.models import (SyslogEventRaw, SyslogIngestSource,
                                    SyslogMinuteRollup)
    started = _now()
    now = now or started
    result = {"status": "ok", "rows_read": 0, "rows_aggregated": 0,
              "parse_failures": 0, "seconds": 0.0, "skipped": False}
    if not get_syslog_ingest_bool(db, "syslog_ingest_enabled", False) \
            and not force:
        result["status"] = "disabled"
        return result
    # Watermark lock (§3.2): one task at a time.
    lock = get_meta(db, "aggregation_lock")
    if lock and isinstance(lock, dict):
        locked_at = lock.get("at")
        try:
            locked_dt = datetime.fromisoformat(str(locked_at))
        except (TypeError, ValueError):
            locked_dt = None
        if locked_dt and (started - locked_dt) < timedelta(minutes=10):
            result["status"] = "skipped"
            result["skipped"] = True
            logger.info("syslog ingest: aggregation skipped, previous "
                        "tick still running (locked %s)", locked_at)
            return result
    set_meta(db, "aggregation_lock", {"at": started.isoformat()})
    try:
        return _aggregate_locked(db, now, started, result, max_rows)
    finally:
        try:
            set_meta(db, "aggregation_lock", None)
        except Exception:
            pass


def _aggregate_locked(db, now, started, result, max_rows) -> dict:
    from backend.app.models import (SyslogEventRaw, SyslogIngestSource,
                                    SyslogMinuteRollup)
    from sqlalchemy import and_, or_, select
    # (1) Receiver heartbeat: stale > 5 min while enabled → a
    # receiver_down status + alert, but aggregation continues from
    # what is already in staging (§3.2 step 1).
    heartbeat = get_meta(db, "receiver_heartbeat") or {}
    if get_syslog_ingest_bool(db, "syslog_ingest_enabled", False):
        hb_at = heartbeat.get("at") if isinstance(heartbeat, dict) else None
        stale = True
        if hb_at:
            try:
                stale = (started - datetime.fromisoformat(str(hb_at))
                         > timedelta(minutes=5))
            except (TypeError, ValueError):
                stale = True
        if stale:
            _raise_alert(db, "receiver_down", None, None,
                         threshold=None, observed=0,
                         detail="receiver heartbeat stale over 5 minutes")
    # Quarantined/throttled sources: their rows sit in staging until
    # the rate falls or a senior user presses Resume (§8.2).
    paused_source_ids = {
        str(r[0]) for r in db.query(SyslogIngestSource.id).filter(
            SyslogIngestSource.status.in_(("throttled", "quarantined"))).all()}
    # (2) Watermark.
    watermark = get_meta(db, "watermark")
    watermark_dt = None
    if watermark and isinstance(watermark, dict) and watermark.get("at"):
        try:
            watermark_dt = datetime.fromisoformat(str(watermark["at"]))
        except (TypeError, ValueError):
            watermark_dt = None
    # Sources + owned networks, once per tick (the unknown-source
    # map is repaired per chunk below, as before).
    sources = {str(s.id): s for s in db.query(SyslogIngestSource).all()}
    owned_entries = parse_owned_networks(
        get_syslog_ingest_setting(db, "syslog_ingest_owned_networks", ""))
    global_nets = resolve_owned_networks(db, owned_entries)
    source_nets: dict[str, list] = {}
    for sid, src in sources.items():
        if src.owned_networks is not None:
            try:
                entries = src.owned_networks
                if isinstance(entries, str):
                    entries = parse_owned_networks(entries)
                source_nets[sid] = resolve_owned_networks(db, entries)
            except Exception:
                source_nets[sid] = global_nets
        else:
            source_nets[sid] = global_nets
    # Source ids the tick's map did not know, resolved once each
    # (a source created mid-tick is missing from the map).
    _unknown_sources: dict = {}
    # (3) Read staging rows since the watermark, oldest first, in
    # keyset-paginated chunks of Core column tuples (1.30.9 — the
    # old .all() of ORM objects loaded up to 500k rows plus a full
    # identity map). One transaction per chunk: upsert + mark
    # processed + watermark commit together (the old three-commit
    # sequence had the same double-count / loss hole as traffic).
    # Per-source counts accumulate across chunks and are applied
    # once at the end, as before. The lock is refreshed after every
    # chunk so a long backlog tick is not mistaken for a dead one.
    total_read = 0
    # Distinct rollup cells touched this tick. A cell can be
    # upserted in several chunks (a minute bucket straddles a
    # chunk boundary), so the per-chunk upsert counts must NOT be
    # summed — the pre-patch single-pass tick reported the number
    # of distinct cells, and this metric is user-visible (health
    # detail "last aggregation N …").
    seen_keys: set[tuple] = set()
    total_parse_failures = 0
    total_orphaned = 0
    per_source: dict = {}
    last_received = None
    last_id = None
    while total_read < max_rows:
        chunk_n = min(_AGGREGATE_CHUNK_ROWS, max_rows - total_read)
        stmt = (select(SyslogEventRaw.id, SyslogEventRaw.source_id,
                       SyslogEventRaw.received_at,
                       SyslogEventRaw.sender_ip, SyslogEventRaw.message)
                .where(SyslogEventRaw.processed == False)  # noqa: E712
                .where(SyslogEventRaw.received_at.isnot(None)))
        if watermark_dt is not None:
            stmt = stmt.where(SyslogEventRaw.received_at > watermark_dt)
        if last_received is not None:
            stmt = stmt.where(or_(
                SyslogEventRaw.received_at > last_received,
                and_(SyslogEventRaw.received_at == last_received,
                     SyslogEventRaw.id > last_id)))
        stmt = stmt.order_by(SyslogEventRaw.received_at,
                             SyslogEventRaw.id).limit(chunk_n)
        chunk = db.execute(stmt).all()
        if not chunk:
            break
        grouped: dict[tuple, dict] = {}
        parse_failures = 0
        chunk_max_received = watermark_dt
        src_ips: set[str] = set()
        orphaned_skipped = 0
        # Ids to mark processed, built during the loop (before any
        # commit — a commit expires every loaded row object, so
        # reading r.id after the upsert would lazy-load all 120k
        # rows one SELECT at a time; with tuples there is nothing
        # to expire, and the ids come from the tuples directly).
        processed_ids: list = []
        orphan_ids: list = []
        for row_id, row_source_id, received_at, sender_ip, message in chunk:
            if chunk_max_received is None or received_at > chunk_max_received:
                chunk_max_received = received_at
            if str(row_source_id) in paused_source_ids:
                continue  # quarantined: stays in staging, unprocessed
            sid = str(row_source_id)
            if sid not in sources:
                # 1.18.5: orphan check. The tick's source map was
                # loaded before these rows were read, so a source
                # created mid-tick is missing from it — resolve it
                # once per unknown id. If it exists now, the row is
                # processed normally (its per-source owned networks
                # fall back to the global list for this one tick;
                # _ownership defaults to global_nets). If it does
                # not exist, the source was deleted: rows older
                # than 5 minutes are skipped for good (marked
                # processed below, purged by age); a fresher orphan
                # is left alone — dead data the delete was supposed
                # to purge, cleaned up by the purge (the watermark
                # may pass it, which is acceptable: it belongs to
                # no source).
                if sid not in _unknown_sources:
                    _unknown_sources[sid] = db.query(
                        SyslogIngestSource).filter(
                        SyslogIngestSource.id == row_source_id).first()
                found = _unknown_sources[sid]
                if found is not None:
                    sources[sid] = found
                else:
                    if received_at is None or (
                            received_at < now - timedelta(minutes=5)):
                        orphaned_skipped += 1
                        orphan_ids.append(row_id)
                    continue
            processed_ids.append(row_id)
            envelope = parse_syslog_line(message or "")
            if envelope is None:
                parse_failures += 1
                src_ip = sender_ip
                parsed = None
            else:
                src_kind = sources.get(str(row_source_id))
                parsed = parse_parsed_line(
                    envelope, src_kind.kind if src_kind else "generic")
                src_ip = (parsed or {}).get("src_ip") or sender_ip
            minute = (received_at or now).replace(second=0, microsecond=0)
            dst_ip = (parsed or {}).get("dst_ip")
            try:
                dst_port = (parsed or {}).get("dst_port")
                dst_port = int(dst_port) if dst_port is not None else None
            except (TypeError, ValueError):
                dst_port = None
            action = (parsed or {}).get("action")
            protocol = (parsed or {}).get("protocol")
            key = _rollup_key(row_source_id, minute, src_ip, dst_ip,
                              dst_port, action, protocol)
            cell = grouped.get(key)
            if cell is None:
                cell = {"source_id": row_source_id, "minute": minute,
                        "src_ip": src_ip, "dst_ip": dst_ip,
                        "dst_port": dst_port, "action": action,
                        "protocol": protocol, "count": 0, "bytes": None,
                        "first_seen": received_at or now,
                        "last_seen": received_at or now,
                        "sample_msg": scrub_sample((message or "")[:500]),
                        "extra": (parsed or {}).get("extra") or None,
                        "kind": (parsed or {}).get("kind")}
                grouped[key] = cell
            cell["count"] += 1
            if received_at and received_at > cell["last_seen"]:
                cell["last_seen"] = received_at
            if received_at and received_at < cell["first_seen"]:
                cell["first_seen"] = received_at
            src_ips.add(src_ip)
            if dst_ip:
                src_ips.add(dst_ip)
        # Ownership + device correlation, once per distinct IP (§5.2).
        devices = _device_map(db, src_ips)
        ownership_cache: dict[str, str] = {}

        def _ownership(ip: str, sid: str) -> str:
            if ip not in ownership_cache:
                ownership_cache[ip] = classify_syslog_ip(
                    ip, source_nets.get(str(sid), global_nets))
            return ownership_cache[ip]

        # (4) Upsert minute rollups, one multi-row statement per
        # chunk. 1.18.5 (review hardening): re-check which sources
        # are still alive BEFORE the upsert — per chunk now, not
        # once per tick, so a source deleted during chunk 3 must
        # not have chunk 3's cells upserted under the dead id.
        # Dropped cells are counted as orphaned; their rows are
        # already in processed_ids, so they are marked processed
        # and never spin.
        live_ids = {str(r[0]) for r in db.query(
            SyslogIngestSource.id).all()}
        for key in [k for k, c in grouped.items()
                    if str(c["source_id"]) not in live_ids]:
            orphaned_skipped += grouped[key]["count"]
            del grouped[key]
        # Distinct cells upserted this chunk (after the
        # dead-source drop above — dropped cells are not counted).
        seen_keys.update(grouped.keys())
        values = []
        for cell in grouped.values():
            values.append({
                "source_id": cell["source_id"], "minute": cell["minute"],
                "src_ip": cell["src_ip"], "dst_ip": cell["dst_ip"],
                "dst_port": cell["dst_port"], "action": cell["action"],
                "protocol": cell["protocol"],
                "ownership": _ownership(cell["src_ip"], cell["source_id"]),
                "device_id": devices.get(cell["src_ip"]),
                "count": cell["count"], "bytes": cell["bytes"],
                "first_seen": cell["first_seen"],
                "last_seen": cell["last_seen"],
                "sample_msg": cell["sample_msg"],
                "extra": cell["extra"], "imported": False})
        upsert_minute_rollups(db, values, commit=False)
        # Mark the processed rows (all rows read this chunk,
        # including the quarantined ones' watermark position —
        # quarantined rows stay processed=False so they are picked
        # up after resume). 1.18.5: skipped orphans are marked
        # processed too — their source is gone, so they are dead
        # data (the purge removes them by age).
        mark_ids = processed_ids + orphan_ids
        if mark_ids:
            db.query(SyslogEventRaw).filter(
                SyslogEventRaw.id.in_(mark_ids)).update(
                {"processed": True}, synchronize_session=False)
        # One commit: upsert + marking + watermark for exactly
        # this chunk's rows. Per-chunk max_received covers ALL
        # rows read in the chunk (including quarantined), while
        # the marking list excludes them — preserved from the
        # single-pass code.
        if chunk_max_received is not None:
            _set_meta_nocommit(db, "watermark",
                               {"at": chunk_max_received.isoformat()})
        db.commit()
        total_read += len(chunk)
        total_parse_failures += parse_failures
        total_orphaned += orphaned_skipped
        last_received, last_id = chunk[-1][2], chunk[-1][0]
        try:
            set_meta(db, "aggregation_lock", {"at": _now().isoformat()})
        except Exception:
            pass
        # Per-source counts accumulate across chunks (bounded by
        # source count, tiny), applied once at the end below.
        for cell in grouped.values():
            entry = per_source.setdefault(str(cell["source_id"]),
                                          {"count": 0, "last_seen": None})
            entry["count"] += cell["count"]
            if (entry["last_seen"] is None
                    or cell["last_seen"] > entry["last_seen"]):
                entry["last_seen"] = cell["last_seen"]
    result["rows_read"] = total_read
    result["rows_aggregated"] = len(seen_keys)
    result["parse_failures"] = total_parse_failures
    result["orphaned_rows_skipped"] = total_orphaned
    # 1.18.5: update the source rows for what just landed —
    # messages_received, last_seen_at and status. The ingest path
    # (ompgsql, straight from rsyslog) never touches the source
    # row, so without this a source that had received thousands of
    # messages still read status 'never' / messages_received 0
    # (proven live 2026-12-02). A source moves 'never' -> 'ok' on
    # its first aggregated rows; throttled/quarantined/silent are
    # never overwritten here. The id column is a UUID type, so the
    # string key must be converted back (passing a str makes
    # SQLAlchemy try .hex on it).
    for sid, entry in per_source.items():
        src = db.get(SyslogIngestSource, uuid.UUID(sid))
        if src is None:
            continue
        src.messages_received = (src.messages_received or 0) + entry["count"]
        if entry["last_seen"] is not None:
            if (src.last_seen_at is None
                    or entry["last_seen"] > src.last_seen_at):
                src.last_seen_at = entry["last_seen"]
        if src.status == "never":
            src.status = "ok"
    if per_source:
        db.commit()
    # (5) Roll the previous completed hour into hourly rollups
    # (only when this tick read rows — the old empty-tick path
    # skipped the roll, and the finish step below is the same).
    if total_read:
        _roll_hourly(db, now)
    # (6) Purge + run record + alerts/reviews + disk guard.
    _finish_aggregation(db, now, started, result, max_rows)
    return result


def _roll_hourly(db, now: datetime) -> None:
    """Roll the previous completed hour from minute rollups into
    hourly rollups (§3.2 step 5)."""
    from backend.app.models import SyslogHourlyRollup, SyslogMinuteRollup
    from sqlalchemy.dialects.postgresql import insert as pg_insert
    from sqlalchemy import func
    hour_start = now.replace(minute=0, second=0, microsecond=0) - timedelta(hours=1)
    hour_end = hour_start + timedelta(hours=1)
    existing = db.query(SyslogHourlyRollup).filter(
        SyslogHourlyRollup.hour == hour_start).first()
    if existing is not None:
        return  # already rolled
    rows = db.query(
        SyslogMinuteRollup.source_id, SyslogMinuteRollup.src_ip,
        SyslogMinuteRollup.dst_ip, SyslogMinuteRollup.dst_port,
        SyslogMinuteRollup.action, SyslogMinuteRollup.protocol,
        SyslogMinuteRollup.ownership, SyslogMinuteRollup.device_id,
        func.sum(SyslogMinuteRollup.count).label("total"),
        func.min(SyslogMinuteRollup.first_seen).label("first_seen"),
        func.max(SyslogMinuteRollup.last_seen).label("last_seen"),
    ).filter(SyslogMinuteRollup.minute >= hour_start,
             SyslogMinuteRollup.minute < hour_end).group_by(
        SyslogMinuteRollup.source_id, SyslogMinuteRollup.src_ip,
        SyslogMinuteRollup.dst_ip, SyslogMinuteRollup.dst_port,
        SyslogMinuteRollup.action, SyslogMinuteRollup.protocol,
        SyslogMinuteRollup.ownership,
        SyslogMinuteRollup.device_id).all()
    if not rows:
        return
    values = [{
        "source_id": r.source_id, "hour": hour_start, "src_ip": r.src_ip,
        "dst_ip": r.dst_ip, "dst_port": r.dst_port, "action": r.action,
        "protocol": r.protocol, "ownership": r.ownership,
        "device_id": r.device_id, "count": int(r.total or 0),
        "bytes": None, "first_seen": r.first_seen,
        "last_seen": r.last_seen, "sample_msg": None, "extra": None,
        "imported": False} for r in rows]
    stmt = pg_insert(SyslogHourlyRollup).values(values)
    stmt = stmt.on_conflict_do_update(
        index_elements=["source_id", "hour", "src_ip", "dst_ip",
                        "dst_port", "action", "protocol"],
        set_={"count": SyslogHourlyRollup.count + stmt.excluded.count,
              "last_seen": stmt.excluded.last_seen})
    db.execute(stmt)
    db.commit()


def _finish_aggregation(db, now, started, result, max_rows) -> None:
    """Steps 7–8: purge, then record the run in meta (§3.2)."""
    result["seconds"] = round((datetime.utcnow() - started).total_seconds(), 2)
    purge_syslog_data(db, now=now)
    set_meta(db, "last_aggregation", {
        "at": now.isoformat(), "rows_read": result["rows_read"],
        "rows_aggregated": result["rows_aggregated"],
        "parse_failures": result["parse_failures"],
        "seconds": result["seconds"]})
    _check_alerts_and_reviews(db, now, result)
    _check_disk_guard(db, now)


_PURGE_THROTTLE = timedelta(minutes=15)


def purge_syslog_data(db, now: datetime | None = None,
                      force: bool = False) -> dict:
    """The purge step only (§3.3): raw lines past their retention or
    over the row cap (ring — oldest first), minute/hourly rollups past
    their retention, expired DNS cache rows + the 10k cap. Never
    deletes rollups inside their retention window, and never deletes
    a source's data except through the delete endpoints (§1)."""
    from backend.app.models import (SyslogDnsCache, SyslogEventRaw,
                                    SyslogHourlyRollup, SyslogMinuteRollup)
    now = now or _now()
    out = {"raw_deleted": 0, "minute_deleted": 0, "hourly_deleted": 0,
           "dns_deleted": 0}
    # 1.35.3: automatic purge (every aggregation minute) throttles
    # to 15 min via meta; manual purge-now forces. Retention is
    # hours/days, so a 15-minute delay changes nothing material,
    # while the full-table deletes + counts ran 60x/hour.
    if not force:
        raw_meta = get_meta(db, "last_purge") or {}
        at = raw_meta.get("at") if isinstance(raw_meta, dict) else None
        if at:
            try:
                if (now - datetime.fromisoformat(str(at))) < _PURGE_THROTTLE:
                    out["skipped"] = "throttled"
                    return out
            except ValueError:
                pass
    raw_hours = get_syslog_ingest_int(db, "syslog_ingest_raw_retention_hours", 24)
    raw_cap = get_syslog_ingest_int(db, "syslog_ingest_raw_cap_rows", 500000)
    minute_days = get_syslog_ingest_int(db, "syslog_ingest_minute_retention_days", 90)
    hourly_days = get_syslog_ingest_int(db, "syslog_ingest_hourly_retention_days", 365)
    if raw_hours > 0:
        cutoff = now - timedelta(hours=raw_hours)
        out["raw_deleted"] += db.query(SyslogEventRaw).filter(
            SyslogEventRaw.received_at < cutoff).delete(
            synchronize_session=False)
    elif raw_hours == 0:
        # 0 = keep no raw lines beyond aggregation — rollups only.
        out["raw_deleted"] += db.query(SyslogEventRaw).filter(
            SyslogEventRaw.processed == True).delete(  # noqa: E712
            synchronize_session=False)
    if raw_cap > 0:
        total = db.query(SyslogEventRaw).count()
        if total > raw_cap:
            excess = total - raw_cap
            oldest = db.query(SyslogEventRaw.id).order_by(
                SyslogEventRaw.received_at).limit(excess).subquery()
            out["raw_deleted"] += db.query(SyslogEventRaw).filter(
                SyslogEventRaw.id.in_(oldest)).delete(
                synchronize_session=False)
    if minute_days > 0:
        cutoff = now - timedelta(days=minute_days)
        out["minute_deleted"] = db.query(SyslogMinuteRollup).filter(
            SyslogMinuteRollup.minute < cutoff).delete(
            synchronize_session=False)
    if hourly_days > 0:
        cutoff = now - timedelta(days=hourly_days)
        out["hourly_deleted"] = db.query(SyslogHourlyRollup).filter(
            SyslogHourlyRollup.hour < cutoff).delete(
            synchronize_session=False)
    # DNS cache: expired rows first (TTL is per-row, rDNS 24 h),
    # then the 10k cap (oldest out). 1.35.3: column-only scan +
    # set-based deletes (was ORM hydration + one delete per row).
    expired = [ip for ip, resolved_at, ttl in db.query(
        SyslogDnsCache.ip, SyslogDnsCache.resolved_at,
        SyslogDnsCache.ttl_seconds).all()
        if resolved_at is not None and (
            resolved_at + timedelta(seconds=int(ttl or 86400))) < now]
    if expired:
        out["dns_deleted"] += db.query(SyslogDnsCache).filter(
            SyslogDnsCache.ip.in_(expired)).delete(
            synchronize_session=False)
    total_dns = db.query(SyslogDnsCache).count()
    if total_dns > 10000:
        oldest = db.query(SyslogDnsCache.ip).order_by(
            SyslogDnsCache.resolved_at).limit(
            total_dns - 10000).subquery()
        out["dns_deleted"] += db.query(SyslogDnsCache).filter(
            SyslogDnsCache.ip.in_(oldest)).delete(
            synchronize_session=False)
    db.commit()
    try:
        set_meta(db, "last_purge", {"at": now.isoformat()})
    except Exception:
        pass
    return out


# ---------------------------------------------------------- alerts + reviews

def _raise_alert(db, kind: str, source_id, src_ip, *, threshold,
                 observed: int, detail: str = "") -> dict | None:
    """Create or update an alert (§7.2). Cooldown is enforced via
    notified_at: an alert firing during its cooldown updates the
    existing row (observed count rises) instead of sending again.
    Returns the alert dict, or None when a cooldown update happened
    (no new notification). The caller delivers the notification for a
    NEW alert."""
    from backend.app.models import SyslogAlert
    cooldown = get_syslog_ingest_int(
        db, "syslog_ingest_alert_cooldown_minutes", 15)
    now = _now()
    existing = db.query(SyslogAlert).filter(
        SyslogAlert.kind == kind,
        SyslogAlert.status == "active",
        SyslogAlert.source_id == source_id if source_id else SyslogAlert.source_id.is_(None),
        SyslogAlert.src_ip == src_ip if src_ip else SyslogAlert.src_ip.is_(None),
    ).order_by(SyslogAlert.started_at.desc()).first()
    if existing is not None:
        existing.observed = int(observed)
        if existing.notified_at and cooldown > 0 and (
                now - existing.notified_at) < timedelta(minutes=cooldown):
            db.commit()
            return None  # cooldown: updated, not re-sent
        existing.notified_at = now
        db.commit()
        return {"id": str(existing.id), "kind": kind, "new": False,
                "observed": int(observed)}
    row = SyslogAlert(source_id=source_id, kind=kind, src_ip=src_ip,
                      threshold=threshold, observed=int(observed),
                      started_at=now, notified_at=now, status="active")
    db.add(row)
    db.commit()
    return {"id": str(row.id), "kind": kind, "new": True,
            "observed": int(observed)}


def _notify_syslog_event(db, event: str, payload: dict) -> None:
    """Deliver a syslog event through the existing notification paths
    (webhook / Telegram / email — the notifications service). Never
    raises: a notification failure must never fail aggregation."""
    try:
        from backend.app.services.notifications import (
            deliver_event_notifications)
        deliver_event_notifications(db, event, payload)
    except Exception as e:
        logger.warning("syslog ingest: notification %s failed: %s", event, e)


def _check_alerts_and_reviews(db, now: datetime, result: dict) -> None:
    """Alert + review checks at the end of an aggregation (§7.2,
    §5.3). Thresholds are settings keys, 0 = off."""
    from backend.app.models import (SyslogIngestSource, SyslogMinuteRollup)
    from sqlalchemy import func
    rate_threshold = get_syslog_ingest_int(
        db, "syslog_ingest_rate_threshold", 500)
    rate_window = get_syslog_ingest_int(
        db, "syslog_ingest_rate_window_minutes", 5)
    flood_threshold = get_syslog_ingest_int(
        db, "syslog_ingest_flood_threshold", 10000)
    silent_minutes = get_syslog_ingest_int(
        db, "syslog_ingest_silent_minutes", 30)
    window_start = now - timedelta(minutes=max(rate_window, 1))
    # Rate: one external IP over the threshold in the window.
    if rate_threshold > 0:
        rows = db.query(
            SyslogMinuteRollup.src_ip, SyslogMinuteRollup.source_id,
            func.sum(SyslogMinuteRollup.count).label("total"),
        ).filter(SyslogMinuteRollup.minute >= window_start,
                 SyslogMinuteRollup.ownership == "external").group_by(
            SyslogMinuteRollup.src_ip,
            SyslogMinuteRollup.source_id).having(
            func.sum(SyslogMinuteRollup.count) > rate_threshold).all()
        for src_ip, source_id, total in rows:
            alert = _raise_alert(db, "rate", source_id, src_ip,
                                 threshold=rate_threshold,
                                 observed=int(total or 0))
            if alert and alert.get("new"):
                _notify_syslog_event(db, "syslog_rate_alert", {
                    "src_ip": src_ip, "observed": int(total or 0),
                    "threshold": rate_threshold,
                    "window_minutes": rate_window})
    # Flood: total volume over the threshold in the last minute.
    if flood_threshold > 0:
        minute_start = now.replace(second=0, microsecond=0)
        total = db.query(func.sum(SyslogMinuteRollup.count)).filter(
            SyslogMinuteRollup.minute >= minute_start).scalar() or 0
        if int(total) > flood_threshold:
            alert = _raise_alert(db, "flood", None, None,
                                 threshold=flood_threshold,
                                 observed=int(total))
            if alert and alert.get("new"):
                _notify_syslog_event(db, "syslog_flood_alert", {
                    "observed": int(total), "threshold": flood_threshold})
    # Parse failures: over 100 in one aggregation (§4.4).
    if result.get("parse_failures", 0) >= 100:
        alert = _raise_alert(db, "parse_failures", None, None,
                             threshold=100,
                             observed=int(result["parse_failures"]))
        if alert and alert.get("new"):
            _notify_syslog_event(db, "syslog_parse_failures", {
                "observed": int(result["parse_failures"]),
                "threshold": 100})
    # Silence: an enabled source that has not been heard from.
    if silent_minutes > 0:
        cutoff = now - timedelta(minutes=silent_minutes)
        for src in db.query(SyslogIngestSource).filter(
                SyslogIngestSource.enabled == True).all():  # noqa: E712
            if src.last_seen_at is None or src.last_seen_at < cutoff:
                alert = _raise_alert(db, "silent", src.id, None,
                                     threshold=silent_minutes, observed=0)
                if alert and alert.get("new"):
                    _notify_syslog_event(db, "syslog_source_silent", {
                        "source_id": str(src.id), "source_name": src.name,
                        "silent_minutes": silent_minutes})
    _check_reviews(db, now, rate_threshold, rate_window)


def _create_review(db, kind: str, src_ip: str, detail: dict) -> None:
    """Create a review item (§5.3) unless an identical pending one
    already exists."""
    from backend.app.models import SyslogReview
    existing = db.query(SyslogReview).filter(
        SyslogReview.kind == kind, SyslogReview.src_ip == src_ip,
        SyslogReview.status == "pending").first()
    if existing is not None:
        return
    db.add(SyslogReview(kind=kind, src_ip=src_ip, detail=detail,
                        status="pending"))
    db.commit()


def _check_reviews(db, now: datetime, rate_threshold: int,
                   rate_window: int) -> None:
    """Review triggers (§5.3): owned IP with no device at a rate above
    the threshold; an unknown LAN IP the internet talks back to
    (external_in_owned_range); a trusted device hammering."""
    from backend.app.models import Device, SyslogMinuteRollup
    from sqlalchemy import func
    if rate_threshold <= 0:
        return
    window_start = now - timedelta(minutes=max(rate_window, 1))
    # Owned, no device, over the threshold.
    rows = db.query(
        SyslogMinuteRollup.src_ip,
        func.sum(SyslogMinuteRollup.count).label("total"),
    ).filter(SyslogMinuteRollup.minute >= window_start,
             SyslogMinuteRollup.ownership == "owned",
             SyslogMinuteRollup.device_id.is_(None)).group_by(
        SyslogMinuteRollup.src_ip).having(
        func.sum(SyslogMinuteRollup.count) > rate_threshold).all()
    for src_ip, total in rows:
        _create_review(db, "owned_no_device", src_ip, {
            "count": int(total or 0), "window_minutes": rate_window,
            "note": "Owned IP with no inventory device, sourcing "
                    "above the rate threshold."})
    # External talking back to an owned IP with no device.
    rows = db.query(
        SyslogMinuteRollup.dst_ip, SyslogMinuteRollup.src_ip,
        func.sum(SyslogMinuteRollup.count).label("total"),
    ).filter(SyslogMinuteRollup.minute >= window_start,
             SyslogMinuteRollup.ownership == "external",
             SyslogMinuteRollup.dst_ip.isnot(None)).group_by(
        SyslogMinuteRollup.dst_ip, SyslogMinuteRollup.src_ip).all()
    owned_entries = parse_owned_networks(
        get_syslog_ingest_setting(db, "syslog_ingest_owned_networks", ""))
    owned_nets = resolve_owned_networks(db, owned_entries)
    for dst_ip, src_ip, total in rows:
        if classify_syslog_ip(dst_ip, owned_nets) != "owned":
            continue
        device = db.query(Device).filter(Device.ip == dst_ip).first()
        if device is not None:
            continue
        _create_review(db, "external_in_owned_range", dst_ip, {
            "external_src_ip": src_ip, "count": int(total or 0),
            "note": "An external IP talked to an owned IP that has "
                    "no inventory device — spoofed or misconfigured."})
    # Trusted device hammering.
    rows = db.query(
        SyslogMinuteRollup.src_ip, SyslogMinuteRollup.device_id,
        func.sum(SyslogMinuteRollup.count).label("total"),
    ).filter(SyslogMinuteRollup.minute >= window_start,
             SyslogMinuteRollup.device_id.isnot(None)).group_by(
        SyslogMinuteRollup.src_ip,
        SyslogMinuteRollup.device_id).having(
        func.sum(SyslogMinuteRollup.count) > rate_threshold).all()
    for src_ip, device_id, total in rows:
        device = db.query(Device).filter(Device.id == device_id).first()
        if device is None or not device.trusted:
            continue
        _create_review(db, "trusted_device_hammering", src_ip, {
            "device_id": str(device_id),
            "device_hostname": device.hostname,
            "count": int(total or 0), "window_minutes": rate_window,
            "note": "A trusted device sourced above the rate threshold."})


def reclassify_rollups(db, *, from_dt: datetime | None = None,
                       to_dt: datetime | None = None) -> dict:
    """Re-run classification over retained rollups for a range (§5.2):
    a manual action with a progress note, not a silent rewrite. The
    old classification is not kept as a second truth."""
    from backend.app.models import SyslogMinuteRollup, SyslogIngestSource
    owned_entries = parse_owned_networks(
        get_syslog_ingest_setting(db, "syslog_ingest_owned_networks", ""))
    global_nets = resolve_owned_networks(db, owned_entries)
    sources = {str(s.id): s for s in db.query(SyslogIngestSource).all()}
    query = db.query(SyslogMinuteRollup)
    if from_dt is not None:
        query = query.filter(SyslogMinuteRollup.minute >= from_dt)
    if to_dt is not None:
        query = query.filter(SyslogMinuteRollup.minute < to_dt)
    rows = query.all()
    changed = 0
    for row in rows:
        sid = str(row.source_id)
        src = sources.get(sid)
        nets = global_nets
        if src is not None and src.owned_networks is not None:
            try:
                entries = src.owned_networks
                if isinstance(entries, str):
                    entries = parse_owned_networks(entries)
                nets = resolve_owned_networks(db, entries)
            except Exception:
                nets = global_nets
        new_class = classify_syslog_ip(row.src_ip, nets)
        if new_class != row.ownership:
            row.ownership = new_class
            changed += 1
    db.commit()
    return {"examined": len(rows), "changed": changed}


# ---------------------------------------------------------------- DNS (§6)

def resolve_ip(ip: str, db, *, dns_enabled: bool | None = None,
               resolver=None, whois_fn=None) -> dict:
    """Click-to-resolve (§6): rDNS via the system resolver + ASN via
    Team Cymru (port-43 whois form, stdlib socket — no key, no
    account). Results are cached in syslog_dns_cache (rDNS 24 h; the
    row TTL is 24 h, so ASN answers are re-fetched with the row —
    the 7-day ASN TTL is a cache-policy detail, not a second
    timestamp). Returns {ip, ptr, asn, asn_org, prefix, country,
    cached}. When dns_enabled is False, no lookup is made anywhere."""
    from backend.app.models import SyslogDnsCache
    if dns_enabled is None:
        dns_enabled = get_syslog_ingest_bool(
            db, "syslog_ingest_dns_enabled", True)
    if not dns_enabled:
        return {"ip": ip, "ptr": None, "asn": None, "asn_org": None,
                "prefix": None, "country": None, "cached": False,
                "disabled": True}
    now = _now()
    cached = db.query(SyslogDnsCache).filter(
        SyslogDnsCache.ip == ip).first()
    if cached is not None:
        try:
            expiry = cached.resolved_at + timedelta(
                seconds=int(cached.ttl_seconds or 86400))
        except Exception:
            expiry = None
        if expiry is not None and expiry > now:
            return {"ip": ip, "ptr": cached.ptr, "asn": cached.asn,
                    "asn_org": cached.asn_org, "prefix": cached.prefix,
                    "country": cached.country, "cached": True,
                    "disabled": False}
    ptr = None
    if resolver is not None:
        try:
            ptr = resolver(ip)
        except Exception:
            ptr = None
    else:
        try:
            ptr = socket.gethostbyaddr(ip)[0]
        except Exception:
            ptr = None
    asn = asn_org = prefix = country = None
    try:
        if whois_fn is not None:
            asn, asn_org, prefix, country = whois_fn(ip)
        else:
            asn, asn_org, prefix, country = _cymru_whois(ip)
    except Exception as e:
        logger.warning("syslog ingest: Team Cymru lookup for %s failed: %s",
                       ip, e)
    if cached is None:
        total = db.query(SyslogDnsCache).count()
        if total >= 10000:
            oldest = db.query(SyslogDnsCache).order_by(
                SyslogDnsCache.resolved_at).first()
            if oldest is not None:
                db.delete(oldest)
        cached = SyslogDnsCache(ip=ip)
        db.add(cached)
    cached.ptr = ptr
    cached.asn = asn
    cached.asn_org = asn_org
    cached.prefix = prefix
    cached.country = country
    cached.resolved_at = now
    cached.ttl_seconds = 86400
    db.commit()
    return {"ip": ip, "ptr": ptr, "asn": asn, "asn_org": asn_org,
            "prefix": prefix, "country": country, "cached": False,
            "disabled": False}


def _cymru_whois(ip: str, *, timeout: float = 5.0) -> tuple:
    """Team Cymru IP-to-ASN via the port-43 whois form (§6.2):
    one TCP connection to whois.cymru.com, `begin / verbose / <ip> /
    end`. Returns (asn, asn_org, prefix, country) — asn as "AS12345".
    Raises on any failure (the caller logs and continues with None)."""
    query = f"begin\nverbose\n{ip}\nend\n"
    with socket.create_connection(("whois.cymru.com", 43),
                                  timeout=timeout) as sock:
        sock.sendall(query.encode("ascii"))
        data = b""
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
            if len(data) > 65536:
                break
    text = data.decode("utf-8", errors="replace")
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(("AS ", "Bulk", "---")):
            continue
        parts = [p.strip() for p in line.split("|")]
        if len(parts) >= 7 and parts[0].isdigit():
            return (f"AS{parts[0]}", parts[6] or None,
                    parts[2] or None, parts[3] or None)
    return (None, None, None, None)


# ------------------------------------------------------------ disk guard (§3.3)

def _check_disk_guard(db, now: datetime | None = None) -> dict:
    """Disk guard (§3.3), run at the end of every aggregation. L1
    (free < 2 GiB): raw capture pauses (rollups continue), audit +
    banner, auto-resume above 3 GiB. L2 (free < 500 MiB): pause the
    receiver via the upgrader reload path, audit + banner + alert,
    manual Resume only. Returns {level, free_bytes}."""
    import shutil
    from backend.app.services.audit import write_audit
    now = now or _now()
    try:
        free = shutil.disk_usage("/").free
    except Exception as e:
        logger.warning("syslog ingest: disk_usage failed: %s", e)
        return {"level": 0, "free_bytes": None}
    state = get_meta(db, "disk_guard") or {}
    level = int(state.get("level", 0)) if isinstance(state, dict) else 0
    new_level = level
    if free < DISK_GUARD_L2_BYTES:
        new_level = 2
    elif free < DISK_GUARD_L1_BYTES:
        new_level = 1 if level != 2 else 2  # never auto-drop from L2
    elif free > DISK_GUARD_L1_RESUME_BYTES:
        new_level = 0
    if new_level != level:
        set_meta(db, "disk_guard", {"level": new_level,
                                    "free_bytes": free,
                                    "at": now.isoformat()})
        if new_level == 1:
            write_audit(db, action="syslog_disk_guard",
                        component="syslog_ingest", severity="warning",
                        description="Disk low — raw log capture paused "
                                    "(rollups continue). Free space "
                                    f"{free // (1024 * 1024)} MiB.")
        elif new_level == 2:
            write_audit(db, action="syslog_disk_guard",
                        component="syslog_ingest", severity="error",
                        description="Disk critically low — pausing the "
                                    "syslog receiver. Free space "
                                    f"{free // (1024 * 1024)} MiB. "
                                    "Manual Resume only.")
            _notify_syslog_event(db, "syslog_disk_guard", {
                "free_bytes": free, "level": 2})
            _pause_receiver_for_disk_guard(db)
        elif new_level == 0:
            write_audit(db, action="syslog_disk_guard",
                        component="syslog_ingest",
                        description="Disk recovered — raw log capture "
                                    "resumed automatically. Free space "
                                    f"{free // (1024 * 1024)} MiB.")
    return {"level": new_level, "free_bytes": free}


def _pause_receiver_for_disk_guard(db) -> None:
    """L2 pause (§3.3): regenerate the receiver config in discard-all
    mode and reload it via the upgrader, using the system-token
    pattern (the MSF-update precedent in vuln_updates.py). Never
    raises — a failed pause is logged loudly and retried next tick."""
    try:
        generate_syslog_config(db, disk_guard_active=True)
        from backend.app.auth import create_access_token
        token = create_access_token(subject="system", role="superadmin",
                                    expires_minutes=60)
        import uuid
        from backend.app.services.upgrader_client import start_syslog_reload
        start_syslog_reload(token=token,
                            operation_id=str(uuid.uuid4()))
        logger.warning("syslog ingest: receiver paused for disk guard L2")
    except Exception as e:
        logger.error("syslog ingest: disk-guard receiver pause failed: %s", e)


# ------------------------------------------------------- config generation (§2.2)

def normalise_sender(sender: str) -> str:
    """Canonical form of an allowed_sender for duplicate comparison
    (1.18.4): a plain IP canonicalises to itself, a CIDR to its
    canonical network string. Two sources whose senders normalise
    to the same string are the same sender — the receiver's lookup
    table is keyed on the exact string, so a duplicate silently
    drops one source's messages (proven live in 1.18.3). Unparseable
    input is returned stripped (validation rejects it elsewhere)."""
    value = str(sender or "").strip()
    try:
        if "/" in value:
            return str(ipaddress.ip_network(value, strict=False))
        return str(ipaddress.ip_address(value))
    except ValueError:
        return value


def generate_syslog_config(db, *, disk_guard_active: bool = False) -> dict:
    """Generate the receiver config into the shared volume (§2.2):
    rsyslog.conf + sender_to_source.lkp (JSON lookup table) + a
    per-source ruleset. Bumps config_version in meta. The previous
    config is kept as rsyslog.conf.prev (the reload path restores it
    on validation failure). The generated config contains the
    Postgres password (ompgsql needs it) — written mode 0600 on the
    host-local named volume. Returns {config_version, sources, path}."""
    import os
    from backend.app.models import SyslogIngestSource
    config_dir = SYSLOG_CONFIG_DIR
    os.makedirs(config_dir, exist_ok=True)
    sources = db.query(SyslogIngestSource).filter(
        SyslogIngestSource.enabled == True).order_by(  # noqa: E712
        SyslogIngestSource.name).all()
    # 1.18.4: dedupe by allowed_sender (first source by name wins).
    # Save-time validation rejects new duplicates, but rows created
    # before 1.18.4 (or by any other path) must never reach the
    # generated config: rsyslog's lookup returns the LAST duplicate
    # key while the rulesets are emitted per source, so the losing
    # source's messages fell to the trailing discard (proven live
    # in the 1.18.3 verification). The skip is logged, never silent.
    _seen_senders: dict[str, str] = {}
    _deduped = []
    for _src in sources:
        _key = normalise_sender(str(_src.allowed_sender))
        if _key in _seen_senders:
            logger.warning(
                "syslog ingest: source %r shares allowed_sender %r "
                "with %r — skipped in generated config (first wins)",
                _src.name, _src.allowed_sender, _seen_senders[_key])
            continue
        _seen_senders[_key] = _src.name
        _deduped.append(_src)
    sources = _deduped
    # The DB credentials for ompgsql come from the backend's own
    # DATABASE_URL (postgres://user:pass@host/db); POSTGRES_* env vars
    # are the fallback (the receiver image's entrypoint uses them).
    pg_host, pg_db, pg_user, pg_password = (
        "postgres", "nnic", "nnic", "")
    db_url = os.environ.get("DATABASE_URL", "")
    if db_url:
        from urllib.parse import unquote, urlparse
        parsed = urlparse(db_url)
        pg_host = parsed.hostname or pg_host
        pg_db = (parsed.path or "/nnic").lstrip("/") or pg_db
        pg_user = unquote(parsed.username or pg_user)
        pg_password = unquote(parsed.password or "")
    else:
        pg_host = os.environ.get("POSTGRES_HOST", pg_host)
        pg_db = os.environ.get("POSTGRES_DB", pg_db)
        pg_user = os.environ.get("POSTGRES_USER", pg_user)
        pg_password = os.environ.get("POSTGRES_PASSWORD", "")
    spool_dir = "/var/spool/rsyslog"
    conf_path = os.path.join(config_dir, "rsyslog.conf")
    prev_path = os.path.join(config_dir, "rsyslog.conf.prev")
    if os.path.exists(conf_path):
        try:
            with open(conf_path, "rb") as f:
                old = f.read()
            with open(prev_path, "wb") as f:
                f.write(old)
        except OSError as e:
            logger.warning("syslog ingest: could not back up config: %s", e)
    # Lookup table: sender IP -> source id (JSON format, §8.2).
    # 1.18.5: keep the previous lookup as sender_to_source.lkp.prev
    # (same pattern as rsyslog.conf.prev) — the reload script's
    # revert must restore the lookup TOGETHER with the config, or
    # the gate and the rulesets disagree after a revert (in 1.18.4
    # the gate still passed for a deleted source while its ruleset
    # was gone, so its messages fell to the trailing discard).
    lookup_path = os.path.join(config_dir, "sender_to_source.lkp")
    if os.path.exists(lookup_path):
        try:
            with open(lookup_path, "rb") as f:
                old_lookup = f.read()
            with open(lookup_path + ".prev", "wb") as f:
                f.write(old_lookup)
        except OSError as e:
            logger.warning("syslog ingest: could not back up lookup: %s", e)
    lookup = {"version": 1, "nomatch": "", "type": "string", "table": []}
    for src in sources:
        lookup["table"].append({"index": str(src.allowed_sender),
                                "value": str(src.id)})
    with open(lookup_path, "w") as f:
        json.dump(lookup, f, indent=2)
    # TLS: fingerprints of every source that has one (the allowlist
    # for the TLS listener — §8.2; when any fingerprint is set, only
    # listed fingerprints may connect over TLS).
    fingerprints = [s.tls_client_fingerprint for s in sources
                    if s.tls_client_fingerprint]
    # 1.30.1 D5: renamed from syslog_ingest_per_source_rate_cap —
    # the value was always the GLOBAL cap (enforced per listener
    # below); the per-source cap never existed as enforcement.
    global_cap = get_syslog_ingest_int(
        db, "syslog_ingest_global_rate_cap", 5000)
    version = get_meta(db, "config_version")
    version = (int(version) + 1) if isinstance(version, int) else 1
    conf = _render_rsyslog_conf(
        sources=sources, pg_host=pg_host, pg_db=pg_db, pg_user=pg_user,
        pg_password=pg_password, spool_dir=spool_dir,
        config_dir=config_dir, fingerprints=fingerprints,
        global_cap=global_cap, config_version=version,
        disk_guard_active=disk_guard_active)
    with open(conf_path, "w") as f:
        f.write(conf)
    try:
        os.chmod(conf_path, 0o600)
    except OSError:
        pass
    set_meta(db, "config_version", version)
    return {"config_version": version, "sources": len(sources),
            "path": conf_path}


def _render_rsyslog_conf(*, sources, pg_host, pg_db, pg_user, pg_password,
                         spool_dir, config_dir, fingerprints, global_cap,
                         config_version, disk_guard_active) -> str:
    """Render rsyslog.conf from the template (§2.2). One ruleset per
    source, each with its own ompgsql action and its own queue file.
    1.18.3: rsyslog 8.2302.0 has NO action-level rate limiting
    (`ratelimit.*` / `action.ratelimit.*` / `action.rateLimit.*`
    are all "not known" — proven live with rsyslogd -N1), so no
    per-source cap exists in the generated config — 1.30.1 D5
    deleted the per-source cap (rate_cap_override column +
    syslog_ingest_per_source_rate_cap setting) outright. The GLOBAL
    cap (syslog_ingest_global_rate_cap) IS enforced per INPUT
    (ratelimit.interval/burst on the three listeners, 0 = no cap).
    The lookup table gates senders:
    anything not in it is discarded at the ruleset by an omfile
    action to /dev/null (1.18.3: rsyslog 8.2302.0 has no
    dyn_stats(), so the drop is no longer counted — see the notes
    in the generator body). The message stored is the full raw line
    (`%rawmsg%`), SQL-escaped by the template-level
    `option.stdsql="on"`, the id is `gen_random_uuid()`, and the
    boolean columns take `false, false` (migration 0036 types them
    boolean)."""
    lines = [
        "# MosNIC syslog ingest receiver config — GENERATED, do not edit "
        "by hand.",
        f"# config_version={config_version} (regenerated by the backend "
        "on every source/settings change).",
        "# Listeners: 514 UDP, 514 TCP, 6514 TLS (LAN-only binding is "
        "the compose publish rule, §8.1).",
        "module(load=\"imudp\")",
        "module(load=\"imtcp\")",
        "module(load=\"ompgsql\")",
        "module(load=\"imuxsock\")",
        # 1.18.3: impstats has NO bare `file` parameter in rsyslog
        # 8.2302.0 (Debian bookworm) — `file=` is a hard parse error
        # (2207). The file output is `log.file` (proven live with
        # rsyslogd -N1 in the 1.18.2 verification).
        "module(load=\"impstats\" interval=\"60\" format=\"json\" "
        "log.file=\"/var/log/rsyslog/impstats.json\")",
        "global(workDirectory=\"/var/spool/rsyslog\")",
        "",
        # 1.18.3: paths embedded in this config must be the RECEIVER's
        # view of the shared volume (/etc/rsyslog.d). The backend
        # writes the file at /srv/syslog-config (its own mount), but
        # the receiver mounts the same volume at /etc/rsyslog.d — the
        # 1.18.2 config used the backend path, so the receiver could
        # not open the lookup table (error 2040) or the TLS files.
        "lookup_table(name=\"sender_to_source\" "
        f"file=\"/etc/rsyslog.d/sender_to_source.lkp\" reloadOnHUP=\"on\")",
        "",
        "# TLS server material (generated at first start, §2.2).",
        "global(",
        "  DefaultNetstreamDriver=\"gtls\"",
        "  DefaultNetstreamDriverCAFile=\"/etc/rsyslog.d/ca.crt\"",
        "  DefaultNetstreamDriverCertFile=\"/etc/rsyslog.d/server.crt\"",
        "  DefaultNetstreamDriverKeyFile=\"/etc/rsyslog.d/server.key\"",
        ")",
        "",
        # The INSERT template.
        # 1.18.3, proven live with rsyslogd -N1, omfile rendering,
        # and against the live Postgres 18:
        # - Escaping is the TEMPLATE-level `option.stdsql="on"`
        #   (STANDARD SQL — doubles a quote: `it''s`). The MySQL
        #   `option.sql="on"` backslash-escapes instead (`it\'s`),
        #   which Postgres rejects with standard_conforming_strings
        #   =on (the default) — and worse, it ALSO escapes values
        #   already doubled by RainerScript replace(), so replace()
        #   must NOT be combined with it. The `:sql:` / `:stdsql:`
        #   property options are no-ops in rsyslog 8.2302.0.
        #   `option.stdsql` also satisfies ompgsql's gate (error
        #   2008 names "the SQL or stdSQL option").
        # - The message stored is `%rawmsg%` (the FULL line: PRI +
        #   header + MSG), NOT `%msg%` (MSG part only) — the backend
        #   parsers (parse_syslog_line) expect the envelope, and
        #   with `%msg%` every line failed to parse (src fell back
        #   to sender_ip, filterlog never parsed, ownership stayed
        #   'unknown').
        # - `id` is `gen_random_uuid()`: the 0036 column is uuid NOT
        #   NULL with NO server default (the ORM's Python-side uuid4
        #   default does not apply to a raw SQL INSERT).
        # - `parsed`/`processed` are BOOLEAN, so `false, false`
        #   (the 1.18.2 `0, 0` failed every INSERT too).
        "template(name=\"pgInsert\" type=\"string\" string=\"INSERT INTO "
        "syslog_events_raw (id, received_at, sender_ip, source_id, "
        "facility, severity, program, message, parsed, processed) "
        "VALUES (gen_random_uuid(), '%timegenerated:::date-pgsql%', "
        "'%fromhost-ip%', '%$.source_id%', %syslogfacility%, "
        "%syslogseverity%, '%programname%', '%rawmsg%', "
        "false, false)\" option.stdsql=\"on\")",
        "",
    ]
    if disk_guard_active:
        lines += [
            "# DISK GUARD L2 ACTIVE: intake is paused — every accepted "
            "line is discarded and counted, nothing is staged.",
            "ruleset(name=\"syslog_ingest\") {",
            # 1.18.3: no `stop` anywhere in a generated config —
            # rsyslogd -N1 warns on every `stop` and escalates the
            # warning to failure (2207). The discard is an omfile
            # action to /dev/null (same C1 shape as the Dockerfile
            # probe and the entrypoint default): the message ends
            # here, nothing is written anywhere, nothing grows.
            "  action(type=\"omfile\" file=\"/dev/null\")",
            "}",
        ]
    else:
        lines += [
            "ruleset(name=\"syslog_ingest\") {",
            "  # Sender gate (§8.2): only senders in the lookup table "
            "are accepted.",
            "  set $.source_id = lookup(\"sender_to_source\", $fromhost-ip);",
            "  if $.source_id == \"\" then {",
            # 1.18.3: no dyn_stats() in rsyslog 8.2302.0 and no `stop`
            # anywhere (see above) — unknown senders are discarded
            # by an omfile action to /dev/null; the
            # dropped_unknown_sender counter reads 0 until a counter
            # source is restored (impstats 'discarded' candidate).
            "    action(type=\"omfile\" file=\"/dev/null\")",
            "  }",
        ]
        for src in sources:
            sid = str(src.id)
            lines += [
                f"  if $.source_id == \"{sid}\" then {{",
                f"    call rs_{sid.replace('-', '_')}",
                "  }",
            ]
        # Discard here: without it the message would fall through to
        # the main ruleset and be written to the local log file as
        # well. 1.18.3: an omfile action to /dev/null, NOT `stop` —
        # rsyslogd -N1 warns on every `stop` (see above).
        lines += ["  action(type=\"omfile\" file=\"/dev/null\")", "}"]
        for src in sources:
            sid = str(src.id)
            rule = f"rs_{sid.replace('-', '_')}"
            # 1.18.3: NO rate-limit params on the action (none exist
            # in rsyslog 8.2302.0 — see the docstring). The queue
            # filename MUST be unique per action: two actions sharing
            # `pgq` fail validation ("already used", proven live).
            lines += [
                "",
                f"ruleset(name=\"{rule}\") {{",
                "  action(type=\"ompgsql\" "
                f"server=\"{pg_host}\" db=\"{pg_db}\" uid=\"{pg_user}\" "
                f"pwd=\"{pg_password}\" template=\"pgInsert\" "
                "queue.type=\"LinkedList\" "
                f"queue.filename=\"pgq_{sid.replace('-', '_')}\" "
                f"queue.spoolDirectory=\"{spool_dir}\" "
                "queue.size=\"100000\" queue.maxDiskSpace=\"1g\" "
                "queue.saveOnShutdown=\"on\" "
                "action.resumeRetryCount=\"-1\")",
                "}",
            ]
    # 1.18.3: the global cap is enforced per INPUT (the only rate
    # limiting rsyslog 8.2302.0 offers). 0 = no cap (params omitted).
    in_rate = (f" ratelimit.interval=\"60\" "
               f"ratelimit.burst=\"{global_cap}\""
               if global_cap and int(global_cap) > 0 else "")
    lines += [
        "",
        "# Inputs (all bound to the syslog_ingest ruleset).",
        "input(type=\"imudp\" port=\"514\" ruleset=\"syslog_ingest\""
        f"{in_rate})",
        "input(type=\"imtcp\" port=\"514\" ruleset=\"syslog_ingest\""
        f"{in_rate})",
    ]
    if fingerprints:
        peers = ", ".join(f'"{fp}"' for fp in fingerprints)
        lines += [
            "# TLS: client certificates must be signed by the receiver "
            "CA, and the fingerprint must be one of the listed ones.",
            "input(type=\"imtcp\" port=\"6514\" ruleset=\"syslog_ingest\"",
            "  StreamDriver.Name=\"gtls\" StreamDriver.Mode=\"1\"",
            "  StreamDriver.AuthMode=\"x509/fingerprint\"",
            f"  PermittedPeer=[{peers}]{in_rate})",
        ]
    else:
        lines += [
            "# TLS: a client certificate signed by the receiver CA is "
            "required (no fingerprint allowlist configured).",
            "input(type=\"imtcp\" port=\"6514\" ruleset=\"syslog_ingest\"",
            "  StreamDriver.Name=\"gtls\" StreamDriver.Mode=\"1\"",
            f"  StreamDriver.AuthMode=\"x509/certvalid\"{in_rate})",
        ]
    lines += [
        "",
        "# Local messages (rsyslog's own) go to the console log.",
        "*.* /var/log/rsyslog/syslog.log",
        "",
    ]
    return "\n".join(lines) + "\n"
