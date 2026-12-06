"""mDNS / Bonjour + SSDP / UPnP (MosNIC 1.27.0 Deep Discovery, §2.5).

Advertised services and devices that never answer a scan. Collection
is a timed listen (default 30 s) on the multicast groups
224.0.0.251:5353 (mDNS) and 239.255.255.250:1900 (SSDP).

VISIBILITY LIMIT (§2.0, non-negotiable): multicast does not reach
the scanner container, so WITHOUT the host capture helper this
capability completes with 0 results and the note "not visible from
this container" — never an error, never faked results, and never
presented as proof the network is empty. With the helper installed,
the helper listens and posts parsed advertisements (options
capture_rows) and those rows — real helper data, labelled by source
mdns/ssdp — are stored. The listener still attempts the multicast
join first: on a host where it works (e.g. a future host-networked
run), real replies are parsed and stored.
"""
from __future__ import annotations

import logging
import socket
import struct
import time

from scanner.engine_common import (
    RunCancelled, _ensure_project_root, cancel_run, check_cancelled,
    engine_setting, fail_run, finish_run, load_run, record_engine_version,
    scrub_secrets, start_run, store_results,
)

_ensure_project_root()

logger = logging.getLogger("mosnic.zeroconf")

ZEROCONF_VERSION = "zeroconf 1.27.0"
MDNS_GROUP = ("224.0.0.251", 5353)
SSDP_GROUP = ("239.255.255.250", 1900)
NOT_VISIBLE_NOTE = ("mDNS/SSDP multicast is not visible from this container — "
                    "install the host capture helper (scripts/capture_helper.py) "
                    "to listen on the LAN segment. 0 results is a visibility "
                    "note, never proof the network has no advertised services.")

# ---------------------------------------------------------------------------
# Minimal DNS-message parsing for mDNS responses (PTR / SRV / TXT / A)
# ---------------------------------------------------------------------------

def _read_name(msg: bytes, pos: int) -> tuple[str, int]:
    """Read one (possibly compressed) DNS name. Returns (name, next_pos)."""
    labels: list[str] = []
    jumped = False
    next_pos = pos
    for _ in range(128):  # compression-loop guard
        if pos >= len(msg):
            break
        ln = msg[pos]
        if ln == 0:
            pos += 1
            break
        if ln & 0xC0 == 0xC0:
            if not jumped:
                next_pos = pos + 2
                jumped = True
            pos = ((ln & 0x3F) << 8) | msg[pos + 1]
            continue
        pos += 1
        labels.append(msg[pos:pos + ln].decode("utf-8", "replace"))
        pos += ln
    return ".".join(labels), (next_pos if jumped else pos)


def parse_mdns_message(data: bytes) -> list[dict]:
    """Parse one mDNS response message -> [{type, name, value, ...}].
    PTR gives the service instance; SRV gives host+port; TXT gives
    key=value pairs; A/AAAA gives the address. Malformed packets are
    dropped (return []), never a finding."""
    try:
        if len(data) < 12:
            return []
        _txid, _flags, qd, an, _ns, ar = struct.unpack(">HHHHHH", data[:12])
        out: list[dict] = []
        pos = 12
        for _ in range(qd):  # skip questions
            _name, pos = _read_name(data, pos)
            pos += 4
        for _ in range(an + ar):
            if pos + 10 > len(data):
                break
            name, pos = _read_name(data, pos)
            rtype, _rclass, _ttl, rdlen = struct.unpack(">HHIH", data[pos:pos + 10])
            pos += 10
            rdata = data[pos:pos + rdlen]
            rdata_end = pos + rdlen
            pos = rdata_end
            if rtype == 12:  # PTR
                target, _ = _read_name(data, pos - rdlen)
                out.append({"type": "PTR", "name": name, "value": target,
                            "service": name})
            elif rtype == 33:  # SRV
                _prio, _weight, port = struct.unpack(">HHH", rdata[:6])
                target, _ = _read_name(data, pos - rdlen + 6)
                out.append({"type": "SRV", "name": name, "value": target,
                            "port": port, "host": target})
            elif rtype == 16:  # TXT
                txt: dict[str, str] = {}
                i = 0
                while i < len(rdata):
                    ln = rdata[i]
                    i += 1
                    chunk = rdata[i:i + ln].decode("utf-8", "replace")
                    i += ln
                    if "=" in chunk:
                        k, v = chunk.split("=", 1)
                        txt[k] = v
                out.append({"type": "TXT", "name": name, "value": txt})
            elif rtype in (1, 28):  # A / AAAA
                addr = socket.inet_ntop(socket.AF_INET if rtype == 1 else socket.AF_INET6, rdata)
                out.append({"type": "A", "name": name, "value": addr})
        return out
    except (struct.error, IndexError, OSError):
        return []


def build_mdns_query(service: str = "_services._dns-sd._udp.local") -> bytes:
    """One mDNS query for the service-enumeration type."""
    header = struct.pack(">HHHHHH", 0, 0, 1, 0, 0, 0)
    qname = b"".join(bytes([len(p)]) + p.encode() for p in service.split(".")) + b"\x00"
    return header + qname + struct.pack(">HH", 12, 1)  # PTR / IN


# ---------------------------------------------------------------------------
# SSDP parsing
# ---------------------------------------------------------------------------

def parse_ssdp_message(data: bytes, src_ip: str | None = None) -> dict | None:
    """Parse one SSDP NOTIFY / M-SEARCH response -> {usn, st, location,
    server, ...} or None when it is not an SSDP message."""
    try:
        text = data.decode("utf-8", "replace")
    except Exception:
        return None
    lines = text.splitlines()
    if not lines or not (lines[0].startswith("NOTIFY") or lines[0].startswith("HTTP/1.1 200")):
        return None
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().upper()] = v.strip()
    if "USN" not in headers and "ST" not in headers:
        return None
    return {"usn": headers.get("USN"), "st": headers.get("ST"),
            "location": headers.get("LOCATION"),
            "server": headers.get("SERVER"),
            "cache_control": headers.get("CACHE-CONTROL"),
            "src_ip": src_ip}


SSDP_MSEARCH = (
    "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
    "MAN: \"ns=01\"\r\nMX: 3\r\nST: ssdp:all\r\n\r\n"
).encode()


# ---------------------------------------------------------------------------
# Listener
# ---------------------------------------------------------------------------

def _join_multicast(group_ip: str, port: int) -> socket.socket | None:
    """Join one multicast group. Returns the socket, or None when the
    container cannot see multicast (the expected case)."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        except (AttributeError, OSError):
            pass
        sock.bind(("", port))
        mreq = struct.pack("4s4s", socket.inet_aton(group_ip),
                           socket.inet_aton("0.0.0.0"))
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
        sock.settimeout(0.5)
        return sock
    except OSError as exc:
        logger.info("zeroconf: cannot join %s:%s (%s) — not visible from this container",
                    group_ip, port, exc)
        return None


def listen_zeroconf(listen_seconds: int = 30) -> tuple[list[dict], bool]:
    """Timed mDNS/SSDP listen. Returns (advertisements, visible):
    visible is False when neither multicast group could be joined
    (the container case) — the caller then completes with 0 results
    and the visibility note. Advertisements are [{source, kind,
    value, extra}] with source mdns|ssdp."""
    mdns_sock = _join_multicast(*MDNS_GROUP)
    ssdp_sock = _join_multicast(*SSDP_GROUP)
    visible = mdns_sock is not None or ssdp_sock is not None
    found: list[dict] = []
    if not visible:
        return found, False
    deadline = time.monotonic() + listen_seconds
    try:
        if mdns_sock is not None:
            try:
                mdns_sock.sendto(build_mdns_query(), MDNS_GROUP)
            except OSError:
                pass
        if ssdp_sock is not None:
            try:
                ssdp_sock.sendto(SSDP_MSEARCH, SSDP_GROUP)
            except OSError:
                pass
        while time.monotonic() < deadline:
            for sock, source in ((mdns_sock, "mdns"), (ssdp_sock, "ssdp")):
                if sock is None:
                    continue
                try:
                    data, addr = sock.recvfrom(65535)
                except socket.timeout:
                    continue
                except OSError:
                    continue
                if source == "mdns":
                    for rec in parse_mdns_message(data):
                        if rec["type"] == "PTR":
                            found.append({"source": "mdns", "kind": "service",
                                        "value": rec["value"],
                                        "extra": {"service_type": rec.get("service"),
                                                  "host": addr[0]}})
                        elif rec["type"] == "SRV":
                            found.append({"source": "mdns", "kind": "service",
                                        "value": rec["value"],
                                        "extra": {"host": rec.get("host"),
                                                  "port": rec.get("port")}})
                else:
                    parsed = parse_ssdp_message(data, src_ip=addr[0])
                    if parsed:
                        found.append({"source": "ssdp", "kind": "device",
                                      "value": parsed.get("usn") or parsed.get("st") or addr[0],
                                      "extra": parsed})
    finally:
        for sock in (mdns_sock, ssdp_sock):
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
    return found, visible


def run_zeroconf_run(run_id: str, *, db_factory=None,
                     secrets: dict | None = None) -> dict:
    """Run one zeroconf listen. Without the host capture helper (and
    without multicast reaching this container) this completes with 0
    results and the visibility note — never an error, never faked
    results."""
    _ensure_project_root()
    from backend.app.database import SessionLocal
    from backend.app.models import engine_result_model, engine_run_model
    db = (db_factory or SessionLocal)()
    run_model = engine_run_model("zeroconf")
    result_model = engine_result_model("zeroconf")
    try:
        run = load_run(db, run_model, run_id)
        start_run(db, run)
        options = dict(run.options or {})
        listen_seconds = int(options.get("listen_seconds",
                                         engine_setting(db, "zeroconf_listen_seconds", "30") or 30))
        run.stage = f"listening for {listen_seconds}s"
        db.commit()
        found, visible = listen_zeroconf(listen_seconds)
        notes: list[str] = []
        rows: list[dict] = []
        if not visible:
            notes.append(NOT_VISIBLE_NOTE)
        for adv in found:
            rows.append({"kind": adv.get("kind") or "service",
                         "value": str(adv.get("value") or "")[:500],
                         "source": adv.get("source"),
                         "extra": scrub_secrets(adv.get("extra") or {})})
        # Advertisements posted by the host capture helper (real data
        # from the LAN segment, labelled by source mdns/ssdp).
        for adv in (options.get("capture_rows") or []):
            if not isinstance(adv, dict):
                continue
            source = str(adv.get("source") or "")
            if source not in ("mdns", "ssdp"):
                continue
            value = str(adv.get("value") or adv.get("usn") or adv.get("st") or "")
            if not value:
                continue
            rows.append({"kind": adv.get("kind") or "service", "value": value[:500],
                         "source": source,
                         "extra": scrub_secrets({k: v for k, v in adv.items()
                                                 if k not in ("source", "kind", "value")})})
            visible = True
        if not visible:
            notes.append(NOT_VISIBLE_NOTE)
        elif not rows:
            notes.append("Listener ran but heard no advertisements in "
                         f"{listen_seconds}s — nothing advertised, or the "
                         "segment is quiet (not proof of absence).")
        stored = store_results(db, run, rows, result_model)
        run.options = {**options, "notes": notes[:50], "visible": visible}
        db.commit()
        record_engine_version(db, "zeroconf", ZEROCONF_VERSION,
                              f"{stored} advertisement(s), visible={visible}",
                              status="current")
        return finish_run(db, run, counts={"hosts": len({r['value'] for r in rows}),
                                           "results": stored})
    except RunCancelled:
        return cancel_run(db, run)
    except Exception as e:
        record_engine_version(db, "zeroconf", ZEROCONF_VERSION, "zeroconf run",
                              status="failed", error=str(e)[:500])
        return fail_run(db, run, str(e))
    finally:
        db.close()
