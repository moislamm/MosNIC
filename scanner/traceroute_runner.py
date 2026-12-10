"""Native bounded traceroute/MTR runner (MosNIC 1.34.0).

No mtr/traceroute/scamper binary is present in the scanner image and
no capability is widened: probes use the scanner's existing
NET_RAW/NET_ADMIN. HTTP/HTTPS presets are TCP SYN probes to 80/443 —
no HTTP request or TLS handshake is sent as a hop probe.
"""
from __future__ import annotations

import concurrent.futures
import json
import ipaddress
import os
import re
import select
import socket
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scanner.engine_common import (  # noqa: E402
    RunCancelled, cancel_run, check_cancelled, engine_setting,
    fail_run, finish_run, load_run, record_engine_version, start_run,
    store_results)
from scanner.traceroute_policy import (  # noqa: E402
    classify_ip, validate_traceroute_request)

TRACEROUTE_VERSION = "native-1.34.0"


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return (~total) & 0xFFFF


def _pseudo(src: str, dst: str, proto: int, length: int) -> bytes:
    if ":" in src:
        return (socket.inet_pton(socket.AF_INET6, src)
                + socket.inet_pton(socket.AF_INET6, dst)
                + struct.pack("!I3xB", length, proto))
    return (socket.inet_aton(src) + socket.inet_aton(dst)
            + struct.pack("!xBH", proto, length))


def icmp_echo(src, dst, ident, seq, size):
    v6 = ":" in dst
    typ = 128 if v6 else 8
    payload_len = max(0, size - (48 if v6 else 28) - 8)
    payload = (b"MosNIC traceroute " + bytes([seq & 0xFF])) * 4
    payload = payload[:payload_len].ljust(payload_len, b"\x00")
    header = struct.pack("!BBHHH", typ, 0, 0, ident, seq)
    proto = socket.IPPROTO_ICMPV6 if v6 else socket.IPPROTO_ICMP
    csum = _checksum(_pseudo(src, dst, proto, len(header) + len(payload))
                     + header + payload) if v6 else _checksum(header + payload)
    return struct.pack("!BBHHH", typ, 0, csum, ident, seq) + payload


def udp_packet(src, dst, sport, dport, size, dns_id=None):
    payload_len = max(0, size - (48 if ":" in dst else 28) - 8)
    if dns_id is not None:
        # Root NS query; only for the DNS preset.
        payload = struct.pack("!HHHHHH", dns_id, 0x0100, 1, 0, 0, 0)
        payload += b"\x00\x00\x02\x00\x01"
    else:
        payload = (b"MosNIC traceroute probe " * 4)[:payload_len]
        payload = payload.ljust(payload_len, b"\x00")
    length = 8 + len(payload)
    header = struct.pack("!HHHH", sport, dport, length, 0)
    csum = _checksum(_pseudo(src, dst, socket.IPPROTO_UDP, length)
                     + header + payload) or 0xFFFF
    return struct.pack("!HHHH", sport, dport, length, csum) + payload


def tcp_syn(src, dst, sport, dport, seq):
    offset_flags = (5 << 12) | 0x02
    header = struct.pack("!HHIIHHHH", sport, dport, seq, 0,
                         offset_flags, 64240, 0, 0)
    csum = _checksum(_pseudo(src, dst, socket.IPPROTO_TCP, len(header))
                     + header)
    return struct.pack("!HHIIHHHH", sport, dport, seq, 0,
                       offset_flags, 64240, csum, 0)


def ipv4_packet(src, dst, proto, payload, ttl, ident):
    total = 20 + len(payload)
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, ident,
                         0x4000, ttl, proto, 0,
                         socket.inet_aton(src), socket.inet_aton(dst))
    csum = _checksum(header)
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, ident,
                         0x4000, ttl, proto, csum,
                         socket.inet_aton(src), socket.inet_aton(dst))
    return header + payload


def parse_ipv4(data: bytes):
    if len(data) < 20 or data[0] >> 4 != 4:
        return None
    ihl = (data[0] & 0x0F) * 4
    if len(data) < ihl:
        return None
    return {"src": socket.inet_ntoa(data[12:16]),
            "dst": socket.inet_ntoa(data[16:20]),
            "proto": data[9], "payload": data[ihl:]}


def parse_ipv6(data: bytes):
    if len(data) < 40 or data[0] >> 4 != 6:
        return None
    return {"src": socket.inet_ntop(socket.AF_INET6, data[8:24]),
            "dst": socket.inet_ntop(socket.AF_INET6, data[24:40]),
            "proto": data[6], "payload": data[40:]}


def parse_reply(data: bytes, family: str, proto_hint: int):
    """Return responder/reply-type/match fields or None."""
    if family == "ipv4":
        pkt = parse_ipv4(data)
        if not pkt:
            return None
        src, proto, payload = pkt["src"], pkt["proto"], pkt["payload"]
    else:
        # Raw ICMPv6/TCP sockets deliver payload without IPv6 header;
        # caller supplies source separately via recvfrom.
        src, proto, payload = None, proto_hint, data
    if proto in (socket.IPPROTO_ICMP, socket.IPPROTO_ICMPV6):
        if len(payload) < 8:
            return None
        typ, code = payload[0], payload[1]
        echo_reply = 129 if family == "ipv6" else 0
        time_exceeded = 3 if family == "ipv6" else 11
        unreachable = 1 if family == "ipv6" else 3
        if typ == echo_reply:
            ident, seq = struct.unpack("!HH", payload[4:8])
            return {"src": src, "reply_type": "icmp-echo-reply",
                    "terminal": True, "icmp_id": ident, "icmp_seq": seq}
        if typ in (time_exceeded, unreachable):
            inner = payload[8:]
            if family == "ipv4":
                ip = parse_ipv4(inner)
                if not ip:
                    return None
                inner_proto, inner_payload = ip["proto"], ip["payload"]
            else:
                ip = parse_ipv6(inner)
                if not ip:
                    return None
                inner_proto, inner_payload = ip["proto"], ip["payload"]
            out = {"src": src, "terminal": typ == unreachable,
                   "reply_type": ("icmp-time-exceeded" if typ == time_exceeded
                                  else f"icmp-unreachable-{code}"),
                   "inner_proto": inner_proto}
            if inner_proto in (socket.IPPROTO_ICMP, socket.IPPROTO_ICMPV6) \
                    and len(inner_payload) >= 8:
                out["icmp_id"], out["icmp_seq"] = struct.unpack(
                    "!HH", inner_payload[4:8])
            elif inner_proto in (socket.IPPROTO_UDP, socket.IPPROTO_TCP) \
                    and len(inner_payload) >= 4:
                out["src_port"], out["dst_port"] = struct.unpack(
                    "!HH", inner_payload[:4])
                if inner_proto == socket.IPPROTO_TCP and len(inner_payload) >= 8:
                    out["tcp_seq"] = struct.unpack("!I", inner_payload[4:8])[0]
            return out
        return {"src": src, "reply_type": f"icmp-{typ}-{code}",
                "terminal": False}
    if proto == socket.IPPROTO_TCP and len(payload) >= 20:
        sport, dport, seq, ack = struct.unpack("!HHII", payload[:12])
        flags = payload[13]
        kind = "tcp-syn-ack" if flags & 0x12 == 0x12 else \
            "tcp-rst" if flags & 0x04 else f"tcp-flags-{flags:02x}"
        return {"src": src, "reply_type": kind,
                "terminal": kind in ("tcp-syn-ack", "tcp-rst"),
                "src_port": sport, "dst_port": dport,
                "tcp_ack": ack}
    if proto == socket.IPPROTO_UDP and len(payload) >= 8:
        sport, dport = struct.unpack("!HH", payload[:4])
        return {"src": src, "reply_type": "udp-reply", "terminal": True,
                "src_port": sport, "dst_port": dport}
    return None


def compute_stats(latencies: list[float], sent: int) -> dict:
    received = len(latencies)
    if not latencies:
        return {"sent": sent, "received": 0, "loss_pct": 100.0,
                "last_ms": None, "avg_ms": None, "best_ms": None,
                "worst_ms": None, "jitter_ms": None}
    jitter = None
    if len(latencies) > 1:
        jitter = round(sum(abs(b - a) for a, b in
                           zip(latencies, latencies[1:]))
                       / (len(latencies) - 1), 3)
    return {"sent": sent, "received": received,
            "loss_pct": round(100.0 * (sent - received) / sent, 2),
            "last_ms": round(latencies[-1], 3),
            "avg_ms": round(sum(latencies) / received, 3),
            "best_ms": round(min(latencies), 3),
            "worst_ms": round(max(latencies), 3),
            "jitter_ms": jitter}


def _source_ip(dst: str, family: str) -> str:
    af = socket.AF_INET6 if family == "ipv6" else socket.AF_INET
    sock = socket.socket(af, socket.SOCK_DGRAM)
    try:
        sock.connect((dst, 33434))
        return sock.getsockname()[0]
    except OSError as e:
        raise RuntimeError(
            f"no route to {dst} over {family}: {e}") from e
    finally:
        sock.close()


def _reverse_dns(ip: str) -> str | None:
    def lookup():
        return socket.getnameinfo((ip, 0), socket.NI_NAMEREQD)[0]
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        try:
            return pool.submit(lookup).result(timeout=1.0)
        except Exception:
            return None


def probe_path(opts: dict, *, progress=None, cancelled=None,
               on_hops=None) -> dict:
    dst = opts["destination_ip"]
    family = opts["address_family"]
    transport = opts["transport"]
    src = _source_ip(dst, family)
    base_id = 0x4D4E
    base_sport = 33434
    base_seq = 0x4D4E0000
    af = socket.AF_INET6 if family == "ipv6" else socket.AF_INET
    receivers = []
    try:
        icmp_proto = socket.IPPROTO_ICMPV6 if family == "ipv6" else socket.IPPROTO_ICMP
        receivers.append((socket.socket(af, socket.SOCK_RAW, icmp_proto), icmp_proto))
        if transport == "tcp":
            receivers.append((socket.socket(af, socket.SOCK_RAW, socket.IPPROTO_TCP),
                              socket.IPPROTO_TCP))
        if transport == "udp":
            receivers.append((socket.socket(af, socket.SOCK_RAW, socket.IPPROTO_UDP),
                              socket.IPPROTO_UDP))
    except PermissionError as e:
        for sock, _ in receivers:
            sock.close()
        raise RuntimeError(
            "raw socket permission denied in scanner (NET_RAW required)") from e
    send_sock = None
    try:
        if family == "ipv4":
            send_sock = socket.socket(af, socket.SOCK_RAW, socket.IPPROTO_RAW)
            send_sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        elif transport == "icmp":
            send_sock = socket.socket(af, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
        elif transport == "udp":
            send_sock = socket.socket(af, socket.SOCK_RAW, socket.IPPROTO_UDP)
        else:
            send_sock = socket.socket(af, socket.SOCK_RAW, socket.IPPROTO_TCP)
            try:
                send_sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_HDRINCL, 1)
            except (AttributeError, OSError):
                pass
    except PermissionError as e:
        for sock, _ in receivers:
            sock.close()
        raise RuntimeError(
            "raw socket permission denied in scanner (NET_RAW required)") from e

    hops = []
    reached = False
    try:
        for ttl in range(opts["first_ttl"], opts["max_hops"] + 1):
            if cancelled and cancelled():
                raise RunCancelled()
            if progress:
                progress(ttl, opts["max_hops"])
            sent_at = {}
            replies = {}
            terminal_seen = False
            for idx in range(opts["probes_per_hop"]):
                flow = 0 if opts["paris_mode"] else idx
                ident = (base_id + flow) & 0xFFFF
                sport = base_sport + flow
                seq_no = ((ttl << 8) | idx) & 0xFFFF
                tcp_seq = (base_seq + flow) & 0xFFFFFFFF
                if transport == "icmp":
                    payload = icmp_echo(src, dst, ident, seq_no,
                                        opts["packet_size"])
                    proto = icmp_proto
                elif transport == "udp":
                    payload = udp_packet(
                        src, dst, sport, opts["destination_port"],
                        opts["packet_size"],
                        dns_id=ident if opts["probe_type"] == "dns" else None)
                    proto = socket.IPPROTO_UDP
                else:
                    payload = tcp_syn(src, dst, sport,
                                      opts["destination_port"], tcp_seq)
                    proto = socket.IPPROTO_TCP
                key = (ident, seq_no, sport, tcp_seq)
                sent_at[key] = time.monotonic()
                try:
                    if family == "ipv4":
                        packet = ipv4_packet(src, dst, proto, payload, ttl,
                                             (base_id + ttl * 256 + idx) & 0xFFFF)
                        send_sock.sendto(packet, (dst, 0))
                    else:
                        send_sock.setsockopt(socket.IPPROTO_IPV6,
                                             socket.IPV6_UNICAST_HOPS, ttl)
                        if transport == "tcp":
                            # IPv6 header for HDRINCL where supported.
                            header = struct.pack(
                                "!IHBB16s16s", 0x60000000, len(payload),
                                socket.IPPROTO_TCP, ttl,
                                socket.inet_pton(af, src),
                                socket.inet_pton(af, dst))
                            try:
                                send_sock.sendto(header + payload, (dst, 0))
                            except OSError:
                                send_sock.sendto(payload, (dst, 0))
                        else:
                            send_sock.sendto(payload, (dst, 0))
                except OSError as e:
                    raise RuntimeError(f"probe send failed at TTL {ttl}: {e}") from e
                if idx + 1 < opts["probes_per_hop"]:
                    time.sleep(opts["interval_ms"] / 1000.0)
            deadline = time.monotonic() + opts["timeout_seconds"]
            answered = set()
            while time.monotonic() < deadline and len(answered) < len(sent_at):
                wait = max(0.0, deadline - time.monotonic())
                ready, _, _ = select.select([s for s, _ in receivers], [], [], wait)
                if not ready:
                    break
                for sock in ready:
                    proto_hint = dict(receivers)[sock]
                    try:
                        data, addr = sock.recvfrom(65535)
                    except OSError:
                        continue
                    parsed = parse_reply(data, family, proto_hint)
                    if not parsed:
                        continue
                    responder = parsed.get("src") or addr[0]
                    matched = None
                    for key in sent_at:
                        ident, seq_no, sport, tcp_seq = key
                        if transport == "icmp":
                            if parsed.get("icmp_id") == ident and \
                                    parsed.get("icmp_seq") == seq_no:
                                matched = key
                        elif transport == "udp":
                            if parsed.get("src_port") == sport or \
                                    parsed.get("dst_port") == sport:
                                # Inner error carries our sport as
                                # src_port; direct UDP reply carries
                                # it as dst_port.
                                if parsed["reply_type"] == "udp-reply" and \
                                        parsed.get("dst_port") != sport:
                                    continue
                                matched = key
                        else:
                            if parsed.get("src_port") == sport or \
                                    parsed.get("dst_port") == sport:
                                matched = key
                        if matched:
                            break
                    if not matched or matched in answered:
                        continue
                    # TCP direct reply must come from destination.
                    if parsed["reply_type"] in ("tcp-syn-ack", "tcp-rst",
                                                "udp-reply",
                                                "icmp-echo-reply") \
                            and responder != dst:
                        continue
                    answered.add(matched)
                    latency = (time.monotonic() - sent_at[matched]) * 1000.0
                    entry = replies.setdefault(responder, {
                        "latencies": [], "reply_types": []})
                    entry["latencies"].append(latency)
                    if parsed["reply_type"] not in entry["reply_types"]:
                        entry["reply_types"].append(parsed["reply_type"])
                    if parsed.get("terminal") and responder == dst:
                        terminal_seen = True
            if replies:
                for responder, entry in replies.items():
                    hops.append({"ttl": ttl, "responder_ip": responder,
                                 "latencies": entry["latencies"],
                                 "reply_types": entry["reply_types"],
                                 "is_destination": responder == dst})
            else:
                hops.append({"ttl": ttl, "responder_ip": None,
                             "latencies": [], "reply_types": [],
                             "is_destination": False})
            if on_hops:
                # Live geo-map: hand the hops discovered so far to the
                # caller so partial rows persist (and plot) while the
                # run continues; a persistence hiccup must not kill
                # the probe, so the caller guards its own errors.
                on_hops(list(hops))
            if terminal_seen:
                reached = True
                break
    finally:
        send_sock.close()
        for sock, _ in receivers:
            sock.close()
    return {"source_ip": src, "hops": hops, "reached": reached}


def enrich_hops(hops: list[dict], opts: dict,
                name_cache: dict | None = None) -> list[dict]:
    public_ips = []
    for hop in hops:
        ip = hop.get("responder_ip")
        if ip and classify_ip(ip) == "public" and ip not in public_ips:
            public_ips.append(ip)
    geo = {}
    if public_ips:
        try:
            from backend.app.services.geo import resolve_geo_many
            geo = resolve_geo_many(public_ips) or {}
        except Exception:
            geo = {}
    rows = []
    prev_avg = None
    prev_asn = None
    prev_scope = None
    for hop in hops:
        ip = hop.get("responder_ip")
        scope = classify_ip(ip) if ip else "silent"
        stats = compute_stats(hop["latencies"], opts["probes_per_hop"])
        g = geo.get(ip) or {} if ip else {}
        annotations = []
        if not ip:
            annotations.append("No reply — the hop may filter or rate-limit probe replies; this does not prove the path is down.")
        if prev_scope == "private" and scope == "public":
            annotations.append("Path leaves the private network here.")
        asn = g.get("asn")
        if asn and prev_asn and asn != prev_asn:
            annotations.append(f"Network changes from {prev_asn} to {asn}.")
        if stats["avg_ms"] is not None and prev_avg is not None \
                and stats["avg_ms"] - prev_avg >= 20 \
                and stats["avg_ms"] >= prev_avg * 2:
            annotations.append("Latency rises sharply here; ICMP/control-plane replies can be deprioritised, so treat this as a clue, not proof of congestion.")
        if hop.get("is_destination"):
            annotations.append("Destination reached.")
        if ip and opts.get("reverse_dns"):
            if name_cache is not None and ip in name_cache:
                name = name_cache[ip]
            else:
                name = _reverse_dns(ip)
                if name_cache is not None:
                    name_cache[ip] = name
        else:
            name = None
        extra = {
            "ttl": hop["ttl"], "responder_ip": ip,
            "responder_name": name,
            "address_family": opts["address_family"], "scope": scope,
            **stats, "hop_sent": opts["probes_per_hop"],
            "reply_types": hop["reply_types"],
            "asn": asn, "asn_org": g.get("asn_org") or g.get("org"),
            "country_code": g.get("country_code"),
            "country_name": g.get("country_name") or g.get("country"),
            "city": g.get("city"), "region": g.get("region"),
            "latitude": g.get("latitude"),
            "longitude": g.get("longitude"),
            "geo_placement": (g.get("placement")
                              if scope == "public" else "not_applicable"),
            "geo_edition": g.get("edition") or g.get("geo_edition"),
            "is_destination": bool(hop.get("is_destination")),
            "is_private": scope in ("private", "cgnat"),
            "annotations": annotations,
        }
        rows.append({"kind": "hop",
                     "value": f"{hop['ttl']}:{ip or '*'}",
                     "source": opts["probe_type"], "extra": extra})
        if stats["avg_ms"] is not None:
            prev_avg = stats["avg_ms"]
        if asn:
            prev_asn = asn
        if scope != "silent":
            prev_scope = scope
    return rows


def summarise(rows: list[dict], opts: dict, reached: bool) -> dict:
    extras = [r["extra"] for r in rows]
    final = next((e for e in reversed(extras) if e["is_destination"]), None)
    asn_path = []
    for e in extras:
        if e.get("asn") and (not asn_path or asn_path[-1] != e["asn"]):
            asn_path.append(e["asn"])
    notes = [
        "Loss is probe-reply loss, not necessarily forwarded-traffic loss.",
        "Silent hops are shown as * / No reply and are not invented routers.",
    ]
    if opts["probe_type"] in ("http", "https"):
        notes.append(f"{opts['probe_type'].upper()} preset is a TCP SYN probe to port {opts['destination_port']}; no HTTP request or TLS handshake was sent.")
    if not opts["paris_mode"]:
        notes.append("Varied-flow mode may reveal ECMP branches; multiple responders at one TTL are separate paths, not one router.")
    if not reached:
        notes.append("Destination was not reached within the hop limit or did not reply to this probe type.")
    return {"reached": reached,
            "hop_count": max((e["ttl"] for e in extras), default=0),
            "final_avg_ms": final["avg_ms"] if final else None,
            "final_loss_pct": final["loss_pct"] if final else None,
            "silent_hops": sum(1 for e in extras if not e["responder_ip"]),
            "asn_path": asn_path, "notes": notes,
            "geo_attribution": "IP Geolocation by DB-IP"}


_IMPORT_RE = re.compile(
    r"^\s*(\d+)\s+(?:(\S+)\s+\(([^)]+)\)|(\S+)|(\*))(?:\s+([\d.]+)\s*ms)?")


def parse_traceroute_text(text: str) -> list[dict]:
    stripped = str(text or "").lstrip()
    if stripped.startswith("{"):
        try:
            payload = json.loads(stripped)
        except ValueError as e:
            raise ValueError(f"traceroute JSON import is not valid JSON: {e}")
        results = payload.get("results") if isinstance(payload, dict) else None
        if not isinstance(results, list):
            raise ValueError("traceroute JSON import must be a MosNIC export with a results list")
        rows = []
        for item in results:
            if not isinstance(item, dict) or item.get("kind") != "hop":
                continue
            extra = dict(item.get("extra") or {})
            ttl = extra.get("ttl")
            if not isinstance(ttl, int):
                continue
            ip = extra.get("responder_ip")
            rows.append({"kind": "hop", "value": f"{ttl}:{ip or '*'}",
                         "source": "import",
                         "extra": {**extra, "annotations": list(extra.get("annotations") or []) + ["Imported result."]}})
        if not rows:
            raise ValueError("no traceroute hop rows found in the JSON export")
        return rows
    rows = []
    for line in str(text or "").splitlines():
        m = _IMPORT_RE.match(line)
        if not m:
            continue
        ttl = int(m.group(1))
        host = m.group(2)
        ip = m.group(3) or m.group(4)
        if m.group(5) or ip == "*":
            ip = None
        elif ip:
            try:
                ipaddress.ip_address(ip)
            except ValueError:
                host, ip = ip, None
        latency = float(m.group(6)) if m.group(6) else None
        stats = compute_stats([latency] if latency is not None else [], 1)
        rows.append({"kind": "hop", "value": f"{ttl}:{ip or '*'}",
                     "source": "import",
                     "extra": {"ttl": ttl, "responder_ip": ip,
                               "responder_name": host,
                               "scope": classify_ip(ip) if ip else "silent",
                               **stats, "reply_types": [],
                               "annotations": ["Imported result."]}})
    if not rows:
        raise ValueError("no traceroute hop lines found in the file")
    return rows


def run_traceroute_run(run_id: str, *, db_factory=None,
                       secrets: dict | None = None) -> dict:
    from backend.app.database import SessionLocal
    from backend.app.models import engine_result_model, engine_run_model
    db = (db_factory or SessionLocal)()
    run = None
    try:
        run = load_run(db, engine_run_model("traceroute"), run_id)
        start_run(db, run)
        public_enabled = str(engine_setting(
            db, "traceroute_public_enabled", "false")).lower() in (
                "true", "1", "yes", "on")
        defaults = {
            "probe_type": engine_setting(db, "traceroute_default_probe_type", "https"),
            "max_hops": engine_setting(db, "traceroute_default_max_hops", "30"),
            "probes_per_hop": engine_setting(db, "traceroute_default_probes_per_hop", "10"),
            "timeout_seconds": engine_setting(db, "traceroute_default_timeout_seconds", "2"),
            "interval_ms": engine_setting(db, "traceroute_default_interval_ms", "50"),
        }
        opts = validate_traceroute_request(
            run.target, dict(run.options or {}),
            public_enabled=public_enabled, defaults=defaults)

        def progress(ttl, maximum):
            run.stage = f"probing hop {ttl}/{maximum}"
            db.commit()

        name_cache: dict = {}

        def on_hops(partial):
            # Persist hops as they are discovered so the live geo map
            # plots hop-by-hop (EnginePage polls results every 5 s).
            # store_results skips rows already stored, so the final
            # write below only adds anything new; cancelled/failed
            # runs keep their partial path.
            try:
                partial_rows = enrich_hops(partial, opts,
                                           name_cache=name_cache)
                store_results(db, run, partial_rows,
                              engine_result_model("traceroute"))
                db.commit()
            except Exception:
                db.rollback()

        result = probe_path(
            opts, progress=progress,
            cancelled=lambda: _is_cancelled(db, run), on_hops=on_hops)
        rows = enrich_hops(result["hops"], opts, name_cache=name_cache)
        stored = store_results(db, run, rows,
                               engine_result_model("traceroute"))
        summary = summarise(rows, opts, result["reached"])
        run.options = {**opts, "source_ip": result["source_ip"],
                       "summary": summary}
        db.commit()
        record_engine_version(db, "traceroute", TRACEROUTE_VERSION,
                              f"{opts['probe_type']} to {opts['destination_ip']}, "
                              f"{summary['hop_count']} hop(s)",
                              status="current")
        responders = {r["extra"]["responder_ip"] for r in rows
                      if r["extra"]["responder_ip"]}
        return finish_run(db, run, counts={
            "hosts": 1, "ips": len(responders), "results": len(rows)})
    except RunCancelled:
        return cancel_run(db, run)
    except Exception as e:
        try:
            record_engine_version(db, "traceroute", TRACEROUTE_VERSION,
                                  "traceroute run", status="failed",
                                  error=str(e)[:500])
        except Exception:
            db.rollback()
        return fail_run(db, run, str(e))
    finally:
        db.close()


def _is_cancelled(db, run) -> bool:
    try:
        check_cancelled(db, run)
        return False
    except RunCancelled:
        return True
